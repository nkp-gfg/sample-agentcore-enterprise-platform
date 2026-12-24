"""JWT claim validation for agent identity.

Deliberately imports nothing beyond the standard library — no PyJWT, no
bedrock_agentcore — so the rules that decide whether a caller is who they claim
to be can be unit-tested anywhere (see tests/test_jwt_claims.py).

auth.py verifies the token's *signature* against the issuer's JWKS; this module
checks that the verified token is one we should accept: right issuer, an access
token issued to and requested by one of our clients, and an identity to act as.
"""


def gateway_token_scopes(env: dict | None = None) -> list[str]:
    """Scopes an agent requests for its Gateway M2M token.

    Empty (the Cognito default) means "whatever the client is assigned". An
    IdP issuing directly (Entra) refuses a client_credentials request with no
    scope, so app.py sets GATEWAY_TOKEN_SCOPES to the app's own `.default`.
    """
    import os

    raw = (env if env is not None else os.environ).get("GATEWAY_TOKEN_SCOPES", "")
    return [s for s in raw.split(",") if s]


def jwks_uri(issuer_url: str, discovery: dict | None = None) -> str:
    """Where the issuer publishes its signing keys.

    Cognito's is `<issuer>/.well-known/jwks.json`; Entra's is
    `.../discovery/v2.0/keys`, so the only honest source is the `jwks_uri`
    field of the OIDC discovery document. The Cognito shape is the fallback
    for callers that could not fetch discovery.
    """
    if discovery and discovery.get("jwks_uri"):
        return discovery["jwks_uri"]
    return f"{issuer_url.rstrip('/')}/.well-known/jwks.json"


class TokenRejected(ValueError):
    """The token was well-formed and signed but must not be trusted."""


def _client_id(claims: dict) -> str | None:
    """The OAuth client the token was issued to.

    Cognito puts it in `aud` for user-pool ID/access tokens obtained by a user,
    and in `client_id` for client_credentials (M2M) access tokens. Checking only
    `aud` silently accepts every M2M token in the account.
    """
    audience = claims.get("aud")
    if isinstance(audience, list):
        return audience[0] if audience else None
    return audience or claims.get("client_id")


# Claims naming the application that *requested* the token, as opposed to the
# audience it was issued for: Entra v2 access tokens carry azp, v1 carry appid,
# Cognito access tokens carry client_id. In Entra direct mode the audience is
# our app for any application granted our API, so the audience alone does not
# say the caller is one of our clients.
_CALLER_CLAIMS = ("azp", "appid", "client_id")


def _is_entra(claims: dict) -> bool:
    return "ver" in claims or "tid" in claims


def _reject_entra_identity_token(claims: dict) -> None:
    """Entra identity tokens share aud with our access tokens; refuse them.

    An Entra access token always names its requesting application in azp (v2)
    or appid (v1) and never carries a nonce; an identity token carries no
    caller claim and usually a nonce. Cognito tokens have neither ver nor tid
    and are left to the token_use-agnostic rule below.
    """
    if not _is_entra(claims):
        return
    if "nonce" in claims or not any(c in claims for c in ("azp", "appid")):
        raise TokenRejected(
            "Token is an Entra identity token, not an access token for this API"
        )


def validate_claims(
    claims: dict, expected_issuer: str, allowed_clients: tuple[str, ...] = ()
) -> str:
    """Return the subject of an acceptable token, or raise TokenRejected.

    allowed_clients empty means "any client from the expected issuer", which is
    the issuer's own trust boundary — narrower than accepting any issuer, wider
    than pinning to our clients. Callers that know their client IDs should pass
    them.
    """
    issuer = claims.get("iss")
    if not expected_issuer:
        raise TokenRejected(
            "No expected issuer configured, so no token can be validated. Set "
            "COGNITO_ISSUER_URL on the runtime (RuntimeStack passes it when the "
            "auth stack is deployed)."
        )
    if issuer != expected_issuer:
        raise TokenRejected(f"Token issuer {issuer!r} is not {expected_issuer!r}")

    _reject_entra_identity_token(claims)

    if allowed_clients:
        client_id = _client_id(claims)
        if client_id not in allowed_clients:
            raise TokenRejected(
                f"Token client {client_id!r} is not one of this deployment's clients"
            )
        # Every caller claim the token carries must be ours, not just one.
        for name in _CALLER_CLAIMS:
            if name in claims and claims[name] not in allowed_clients:
                raise TokenRejected(
                    f"Token {name} {claims[name]!r} is not one of this "
                    "deployment's clients"
                )

    # token_use tells a Cognito access token from an ID token; both carry sub,
    # and either is fine for identifying the caller. Refresh tokens are not JWTs.
    # Entra identity tokens are refused above: in direct mode their aud is our
    # client id, so they would otherwise pass as an access token for this API.
    subject = claims.get("sub")
    if not subject:
        raise TokenRejected(
            "Token has no 'sub' claim, so there is no identity to act as."
        )
    return subject
