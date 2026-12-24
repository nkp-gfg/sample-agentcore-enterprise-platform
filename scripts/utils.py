#!/usr/bin/env python3
# Adapted from fullstack-solution-template-for-agentcore
"""
Shared utilities for test scripts

Provides essential functions for SSM parameter discovery, AWS resource fetching, and authentication.
Uses /{project}/{env}/ SSM parameter path convention.
"""

import base64
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from colorama import Fore, Style, init

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from infra_utils.platform_config import load_platform_config, resolve_region

init(autoreset=True)

DEFAULT_PROJECT = "agentcore-workshop"
DEFAULT_ENV = "dev"


def get_ssm_prefix(project: str | None = None, env: str | None = None) -> str:
    """Return SSM prefix /{project}/{env}."""
    project = project or os.environ.get("PROJECT_NAME", DEFAULT_PROJECT)
    env = env or os.environ.get("ENVIRONMENT", DEFAULT_ENV)
    return f"/{project}/{env}"


def get_ssm_param(name: str, project: str | None = None, env: str | None = None) -> str:
    """Fetch a single SSM parameter under /{project}/{env}/{name}."""
    ssm = boto3.client("ssm", region_name=resolve_region())
    full_name = f"{get_ssm_prefix(project, env)}/{name}"
    try:
        return ssm.get_parameter(Name=full_name)["Parameter"]["Value"]
    except Exception as e:  # noqa: BLE001 — test helper: report any fetch failure and exit
        print_msg(f"Failed to fetch SSM parameter {full_name}: {e}", "error")
        sys.exit(1)


def get_ssm_params(
    *param_names: str, project: str | None = None, env: str | None = None
) -> dict[str, str]:
    """Fetch multiple SSM parameters under /{project}/{env}/."""
    return {name: get_ssm_param(name, project, env) for name in param_names}


def get_workshop_config(project: str | None = None, env: str | None = None) -> dict:
    """
    Get workshop configuration from SSM parameters and environment.

    Returns dict with project, env, region, and a helper to fetch SSM params.
    """
    project = project or os.environ.get("PROJECT_NAME", DEFAULT_PROJECT)
    env = env or os.environ.get("ENVIRONMENT", DEFAULT_ENV)
    region = resolve_region()

    return {
        "project": project,
        "env": env,
        "region": region,
        "ssm_prefix": get_ssm_prefix(project, env),
    }


def get_m2m_token(
    project: str | None = None, env: str | None = None, region: str | None = None
) -> str:
    """
    Get an M2M access token via the Cognito client_credentials grant (scope agentcore/invoke).

    Reads user-pool-id, m2m-client-id, and the Secrets Manager reference from
    SSM, then POSTs to the Cognito hosted domain token endpoint
    https://{project}-{env}-{account}.auth.{region}.amazoncognito.com/oauth2/token.
    Deployments created before the secret reference existed fall back to
    DescribeUserPoolClient for compatibility.
    """
    project = project or os.environ.get("PROJECT_NAME", DEFAULT_PROJECT)
    env = env or os.environ.get("ENVIRONMENT", DEFAULT_ENV)
    region = region or resolve_region()

    if auth_mode(project, env) == "direct":
        return _get_direct_m2m_token(project, env, region)

    pool_id = get_ssm_param("auth/user-pool-id", project, env)
    client_id = get_ssm_param("auth/m2m-client-id", project, env)
    secret_name = _optional_ssm_param(
        "auth/m2m-client-secret-name",
        project,
        env,
        region,
    )
    if secret_name:
        client_secret = boto3.client(
            "secretsmanager", region_name=region
        ).get_secret_value(SecretId=secret_name)["SecretString"]
    else:
        client_secret = boto3.client(
            "cognito-idp", region_name=region
        ).describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)[
            "UserPoolClient"
        ]["ClientSecret"]

    # The Cognito domain prefix includes the account ID (see auth stack)
    account = boto3.client("sts", region_name=region).get_caller_identity()["Account"]
    token_url = f"https://{project}-{env}-{account}.auth.{region}.amazoncognito.com/oauth2/token"

    basic_auth = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    data = urllib.parse.urlencode(
        {"grant_type": "client_credentials", "scope": "agentcore/invoke"}
    ).encode()
    req = urllib.request.Request(
        token_url,
        data=data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {basic_auth}",
        },
    )
    resp = urllib.request.urlopen(req).read()  # nosec B310 — https URL built above
    return json.loads(resp)["access_token"]


def _optional_ssm_param(
    name: str,
    project: str,
    env: str,
    region: str,
) -> str | None:
    """Read an optional compatibility parameter without hiding access errors."""
    full_name = f"{get_ssm_prefix(project, env)}/{name}"
    try:
        return boto3.client("ssm", region_name=region).get_parameter(Name=full_name)[
            "Parameter"
        ]["Value"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ParameterNotFound":
            return None
        raise


def auth_mode(project: str, env: str) -> str:
    """'brokered' (Cognito issues tokens) or 'direct' (the IdP does). The
    parameter is absent on platforms deployed before it existed — those are
    brokered by construction. Reads SSM directly: get_ssm_param exits the
    process on a miss, and a miss is the expected answer here."""
    ssm = boto3.client("ssm", region_name=resolve_region())
    try:
        return ssm.get_parameter(Name=f"{get_ssm_prefix(project, env)}/auth/mode")[
            "Parameter"
        ]["Value"]
    except Exception:  # noqa: BLE001 — ParameterNotFound on an older deployment
        return "brokered"


ENTRA_HOST = "login.microsoftonline.com"
_ENTRA_TENANT = r"[0-9A-Za-z][0-9A-Za-z.-]*"
_ENTRA_ISSUER_RE = re.compile(
    rf"https://{re.escape(ENTRA_HOST)}/(?P<tenant>{_ENTRA_TENANT})/v2\.0/?"
)
_ENTRA_TOKEN_RE = re.compile(
    rf"https://{re.escape(ENTRA_HOST)}/{_ENTRA_TENANT}/oauth2/v2\.0/token"
)


def _design_identity(project: str, env: str) -> dict[str, str]:
    """The identity block this deployment was built from, NOT the published
    SSM interface: env vars (deploy.sh / verify.py export them) win, then
    platform.yaml when it describes this project/env, then workshop.env."""
    design = {
        "tenant_id": os.environ.get("IDP_TENANT_ID", ""),
        "client_secret_name": os.environ.get("IDP_CLIENT_SECRET_NAME", ""),
    }
    root = Path(__file__).resolve().parents[1]
    manifest = Path(os.environ.get("PLATFORM_CONFIG") or root / "platform.yaml")
    if manifest.exists():
        try:
            config = load_platform_config(manifest)
        except Exception:  # noqa: BLE001 — fall through to the next source
            config = None
        if config and (config.project, config.environment) == (project, env):
            for key, value in design.items():
                design[key] = value or getattr(config.identity, key)
    saved = root / "workshop.env"
    if not design["tenant_id"] and saved.exists():
        match = re.search(
            r"^IDP_TENANT_ID=([0-9A-Za-z.-]+)$", saved.read_text(), re.MULTILINE
        )
        if match:
            design["tenant_id"] = match.group(1)
    # deploy.sh upsert_idp_secret's name when the operator configured none.
    design["client_secret_name"] = (
        design["client_secret_name"] or f"{project}-{env}-idp-client-secret"
    )
    return design


def _trusted_direct_issuer(issuer: str, expected_tenant: str = "") -> str:
    """Refuse any direct-mode issuer that is not Entra's v2.0 issuer (the only
    direct IdP the auth stack builds), and any tenant other than the design's."""
    match = _ENTRA_ISSUER_RE.fullmatch(issuer)
    if not match:
        raise ValueError(
            f"direct-mode issuer is not an Entra ID v2.0 issuer: {issuer!r}"
        )
    if expected_tenant and match.group("tenant") != expected_tenant:
        raise ValueError(
            f"direct-mode issuer tenant {match.group('tenant')!r} is not the "
            f"configured tenant {expected_tenant!r}"
        )
    return issuer.rstrip("/")


def _get_direct_m2m_token(project: str, env: str, region: str) -> str:
    """client_credentials straight against the IdP (identity.mode: direct).

    The /auth/* interface the auth stack published supplies the issuer (its
    discovery document names the token endpoint — Entra's is not derivable
    from the issuer by concatenation), the client id, the scope, and the NAME
    of the Secrets Manager secret holding the client secret. SSM is not the
    deployment's own record, so the issuer, the discovered token endpoint and
    the secret name are each read once and checked against Entra and the
    design before the secret is fetched or sent anywhere.
    """
    design = _design_identity(project, env)
    issuer = get_ssm_param("auth/issuer-url", project, env)
    client_id = get_ssm_param("auth/m2m-client-id", project, env)
    scope = get_ssm_param("auth/m2m-scope", project, env)
    secret_name = get_ssm_param("auth/m2m-client-secret-name", project, env)

    issuer = _trusted_direct_issuer(issuer, design["tenant_id"])
    token_url = oidc_discovery(issuer, design["tenant_id"])["token_endpoint"]
    if not isinstance(token_url, str) or not _ENTRA_TOKEN_RE.fullmatch(token_url):
        raise ValueError(f"discovered token endpoint is not Entra ID's: {token_url!r}")
    if secret_name != design["client_secret_name"]:
        raise ValueError(
            f"auth/m2m-client-secret-name {secret_name!r} is not the configured "
            f"IdP client secret {design['client_secret_name']!r} "
            "(set IDP_CLIENT_SECRET_NAME or identity.client_secret_name)"
        )
    client_secret = boto3.client("secretsmanager", region_name=region).get_secret_value(
        SecretId=secret_name
    )["SecretString"]
    data = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
        }
    ).encode()
    req = urllib.request.Request(
        token_url,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    resp = urllib.request.urlopen(req).read()  # nosec B310 — https URL from OIDC discovery
    return json.loads(resp)["access_token"]


def oidc_discovery(issuer: str, expected_tenant: str = "") -> dict:
    """The direct-mode issuer's OpenID configuration document. Only Entra ID
    issuers are fetched: the issuer comes from SSM, not from the design."""
    issuer = _trusted_direct_issuer(issuer, expected_tenant)
    url = f"{issuer}/.well-known/openid-configuration"
    return json.loads(urllib.request.urlopen(url).read())  # nosec B310 — Entra https issuer checked above


def _compute_secret_hash(username: str, client_id: str, client_secret: str) -> str:
    """Compute Cognito SECRET_HASH = Base64(HMAC_SHA256(client_secret, username + client_id))."""
    import hashlib
    import hmac

    message = username + client_id
    dig = hmac.new(
        client_secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).digest()
    return base64.b64encode(dig).decode()


def authenticate_cognito(
    user_pool_id: str, client_id: str, username: str, password: str
) -> tuple[str, str, str]:
    """
    Authenticate with Cognito and return (access_token, id_token, user_id).
    Handles app clients with or without a client secret.
    """
    print("\nAuthenticating...")
    cognito = boto3.client("cognito-idp", region_name=resolve_region())

    try:
        try:
            cognito.admin_get_user(UserPoolId=user_pool_id, Username=username)
        except cognito.exceptions.UserNotFoundException:
            print_msg(f"User '{username}' does not exist", "error")
            sys.exit(1)

        auth_params = {"USERNAME": username, "PASSWORD": password}

        # If the app client has a secret, compute SECRET_HASH
        try:
            client_desc = cognito.describe_user_pool_client(
                UserPoolId=user_pool_id, ClientId=client_id
            )["UserPoolClient"]
            client_secret = client_desc.get("ClientSecret")
            if client_secret:
                auth_params["SECRET_HASH"] = _compute_secret_hash(
                    username, client_id, client_secret
                )
        except Exception:  # noqa: BLE001, S110 — fall back to auth without SECRET_HASH
            pass  # If we can't describe the client, try without SECRET_HASH

        response = cognito.initiate_auth(
            AuthFlow="USER_PASSWORD_AUTH",
            ClientId=client_id,
            AuthParameters=auth_params,
        )

        access_token = response["AuthenticationResult"]["AccessToken"]
        id_token = response["AuthenticationResult"]["IdToken"]

        payload = id_token.split(".")[1]
        payload += "=" * (4 - len(payload) % 4)
        token_data = json.loads(base64.b64decode(payload))
        user_id = token_data.get("sub")

        print_msg("Authentication successful")
        print(f"  User ID: {user_id}")
        return access_token, id_token, user_id

    except Exception as e:  # noqa: BLE001 — test helper: report any auth failure and exit
        print_msg(f"Authentication failed: {e}", "error")
        sys.exit(1)


def create_bedrock_client(region: str) -> boto3.client:
    """Create bedrock-agentcore client."""
    return boto3.client("bedrock-agentcore", region_name=region)


def generate_session_id() -> str:
    """Generate UUID4 session ID."""
    return str(uuid.uuid4())


def print_msg(message: str, level: str = "info") -> None:
    """Print formatted message."""
    prefixes = {
        "success": f"{Fore.GREEN}✓ ",
        "error": f"{Fore.RED}✗ ",
        "info": f"{Fore.YELLOW}ℹ ",
    }
    print(f"{prefixes.get(level, '')}{message}{Style.RESET_ALL}")


def print_section(title: str, width: int = 60) -> None:
    """Print section header."""
    print("\n" + "=" * width)
    print(title)
    print("=" * width + "\n")


def create_mock_jwt(user_id: str) -> str:
    """Create a mock unsigned JWT with user_id as 'sub' claim for local testing."""
    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        .rstrip(b"=")
        .decode()
    )
    payload = (
        base64.urlsafe_b64encode(json.dumps({"sub": user_id}).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{payload}."
