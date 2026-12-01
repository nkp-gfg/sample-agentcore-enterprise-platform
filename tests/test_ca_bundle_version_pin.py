"""The migration network probe must trust the CA bundle version the approver recorded.

Cutover records ``migration.network.receipt.ca_bundle_version_id`` and copies
that plan digest into the network gate. These tests are the behavior that
record has to have:

- The probe requests that exact Secrets Manager version. An empty invocation
  and a missing ``MIGRATION_CA_BUNDLE_VERSION_ID`` must not fall back to the
  current version.
- When the version is supplied, a certificate from that bundle verifies, and
  a certificate that is trusted only by a later current version does not.
- A current-version lookup that happens after a describe still reported the
  approved version must not become the trust store.
- ``check_network.py`` passes the signed version into the probe and fails
  when the current version id is different, including when the pinned
  handshake would still succeed.
- The networking stack publishes the signed version to the probe, and the
  CDK app forwards the receipt field into that stack.

The tests fail while the probe calls ``GetSecretValue`` with only the secret
name. ``migrate readiness`` stays a configuration check and is not asked to
call Secrets Manager.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import socket
import ssl
import subprocess
import sys
import threading
import uuid
from io import BytesIO
from pathlib import Path

from aws_cdk import App, Environment
from aws_cdk.assertions import Template
from botocore.exceptions import ClientError

from stacks.networking_stack import NetworkingStack

REPO = Path(__file__).resolve().parents[1]
PROBE_PATH = REPO / "migration" / "network-probe" / "handler.py"
HOST = "git.corp.internal"
SECRET_NAME = "migration/private-ca"
APPROVED_VERSION_ID = "a" * 32
ROTATED_VERSION_ID = "b" * 32
ENV = Environment(account="111111111111", region="us-east-1")


def _openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _certificate_material(tmp: Path) -> dict[str, str]:
    """Two private CAs and one server certificate from each.

    The rotated bundle is the approved CA plus the added authority. Real
    Secrets Manager versions are immutable, so the two bundles are what
    ``GetSecretValue`` returns for the two version ids.
    """
    san = tmp / "san.cnf"
    san.write_text(f"subjectAltName=DNS:{HOST}\n")
    _openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "approved.key",
        "-out",
        "approved.pem",
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=Approved CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        cwd=tmp,
    )
    _openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "extra.key",
        "-out",
        "extra.pem",
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=Added CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        cwd=tmp,
    )
    for name, ca in (("approved-server", "approved"), ("extra-server", "extra")):
        _openssl(
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            f"{name}.key",
            "-out",
            f"{name}.csr",
            "-nodes",
            "-subj",
            f"/CN={HOST}",
            cwd=tmp,
        )
        _openssl(
            "x509",
            "-req",
            "-in",
            f"{name}.csr",
            "-CA",
            f"{ca}.pem",
            "-CAkey",
            f"{ca}.key",
            "-CAcreateserial",
            "-out",
            f"{name}.pem",
            "-days",
            "1",
            "-extfile",
            "san.cnf",
            cwd=tmp,
        )
    approved = (tmp / "approved.pem").read_text()
    extra = (tmp / "extra.pem").read_text()
    return {
        "approved_bundle": approved,
        "extra_bundle": extra,
        "expanded_bundle": approved + extra,
        "approved_cert": str(tmp / "approved-server.pem"),
        "approved_key": str(tmp / "approved-server.key"),
        "extra_cert": str(tmp / "extra-server.pem"),
        "extra_key": str(tmp / "extra-server.key"),
    }


class AnsweredDependency:
    """Serve the certificate the probe connects to after name resolution."""

    def __init__(self, certfile: str, keyfile: str):
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(certfile, keyfile)
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self.port = self._listener.getsockname()[1]
        self._closed = False
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self) -> None:
        while not self._closed:
            try:
                connection, _address = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                tls = self._context.wrap_socket(connection, server_side=True)
                try:
                    tls.recv(1)
                finally:
                    tls.close()
            except OSError:
                pass
            finally:
                connection.close()

    def close(self) -> None:
        self._closed = True
        self._thread.join(timeout=1)
        self._listener.close()


class VersionedCaSecret:
    """Secrets Manager behavior the probe and the checker actually depend on.

    Botocore 1.44.16 serializes only the members the caller passed
    (``JSONSerializer._serialize_type_structure``) and the secretsmanager
    model says omitting ``VersionId`` and ``VersionStage`` returns the
    ``AWSCURRENT`` version. ``describe_secret`` reports that label through
    ``VersionIdsToStages``. The first describe can still report the approved
    version so a later current-version read is a separate lookup.
    """

    def __init__(
        self,
        *,
        approved_bundle: str,
        current_bundle: str,
        stale_describe: bool = False,
    ):
        self.approved_bundle = approved_bundle
        self.current_bundle = current_bundle
        self.stale_describe = stale_describe
        self.describe_calls = 0
        self.gets: list[dict] = []

    def describe_secret(self, SecretId: str, **_kwargs):
        self._known(SecretId)
        self.describe_calls += 1
        if self.stale_describe and self.describe_calls == 1:
            current = APPROVED_VERSION_ID
        else:
            current = ROTATED_VERSION_ID
        stages = {current: ["AWSCURRENT"]}
        if current != APPROVED_VERSION_ID:
            stages[APPROVED_VERSION_ID] = ["AWSPREVIOUS"]
        return {"Name": SecretId, "VersionIdsToStages": stages}

    def get_secret_value(
        self,
        SecretId: str,
        VersionId: str | None = None,
        VersionStage: str | None = None,
        **_kwargs,
    ):
        self._known(SecretId)
        self.gets.append(
            {
                "SecretId": SecretId,
                "VersionId": VersionId,
                "VersionStage": VersionStage,
            }
        )
        if VersionId is not None and VersionStage not in (None, ""):
            raise self._error("InvalidParameterException", "GetSecretValue")
        if VersionId == APPROVED_VERSION_ID:
            stages = ["AWSPREVIOUS"]
            bundle = self.approved_bundle
            version = APPROVED_VERSION_ID
        elif VersionId == ROTATED_VERSION_ID or (
            VersionId is None and VersionStage in (None, "AWSCURRENT")
        ):
            stages = ["AWSCURRENT"]
            bundle = self.current_bundle
            version = ROTATED_VERSION_ID
        else:
            raise self._error("ResourceNotFoundException", "GetSecretValue")
        return {
            "Name": SecretId,
            "SecretString": bundle,
            "VersionId": version,
            "VersionStages": stages,
        }

    def _known(self, secret_id: str) -> None:
        if secret_id != SECRET_NAME:
            raise self._error("ResourceNotFoundException", "GetSecretValue")

    @staticmethod
    def _error(code: str, operation: str) -> ClientError:
        return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def _load_probe(monkeypatch, *, version_id: str | None):
    monkeypatch.setenv("MIGRATION_DEPENDENCY_HOSTS_JSON", json.dumps([HOST]))
    monkeypatch.setenv("MIGRATION_CA_BUNDLE_SECRET_NAME", SECRET_NAME)
    if version_id is None:
        monkeypatch.delenv("MIGRATION_CA_BUNDLE_VERSION_ID", raising=False)
    else:
        monkeypatch.setenv("MIGRATION_CA_BUNDLE_VERSION_ID", version_id)
    spec = importlib.util.spec_from_file_location(
        f"ca_bundle_probe_{uuid.uuid4().hex}", PROBE_PATH
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _point_probe_at(probe, server: AnsweredDependency, monkeypatch) -> None:
    def getaddrinfo(host, port, *args, **kwargs):
        assert host == HOST and port == 443
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", server.port))]

    # socket.create_connection connects to whatever getaddrinfo returns.
    monkeypatch.setattr(probe.socket, "getaddrinfo", getaddrinfo)


def _install_secret(monkeypatch, probe, store: VersionedCaSecret):
    def client(service, **_kwargs):
        assert service == "secretsmanager"
        return store

    monkeypatch.setattr(probe.boto3, "client", client)


def _probe(
    monkeypatch,
    *,
    version_id: str | None,
    event: dict,
    server_cert: str,
    server_key: str,
    store: VersionedCaSecret,
):
    probe = _load_probe(monkeypatch, version_id=version_id)
    server = AnsweredDependency(server_cert, server_key)
    _point_probe_at(probe, server, monkeypatch)
    _install_secret(monkeypatch, probe, store)
    try:
        return probe.handler(event, None), store
    finally:
        server.close()


def _manifest(tmp: Path) -> Path:
    path = tmp / "platform.yaml"
    path.write_text(
        "\n".join(
            [
                "project: proj",
                "environment: dev",
                "region: us-east-1",
                "security:",
                "  networking: true",
                "migration:",
                "  source:",
                "    platform: openshift",
                "    build:",
                "      context: ./app",
                "      dockerfile: Dockerfile",
                "    port: 8000",
                "    invoke_path: /run",
                "    health_path: /healthz",
                "    trigger: http",
                "  target:",
                "    runtime: agentcore",
                "    mode: adapter",
                "  network:",
                "    private_dependencies: [git.corp.internal]",
                "    connectivity: vpn",
                f"    ca_bundle_secret_name: {SECRET_NAME}",
                "    receipt:",
                f"      ca_bundle_version_id: {APPROVED_VERSION_ID}",
                "",
            ]
        )
    )
    return path


def _load_checker(monkeypatch, manifest: Path):
    monkeypatch.setenv("PLATFORM_CONFIG", str(manifest))
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("PROJECT_NAME", "proj")
    monkeypatch.setenv("ENVIRONMENT", "dev")
    monkeypatch.delenv("MIGRATION_PRIVATE_DEPENDENCIES", raising=False)
    scripts = REPO / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        if "check_network" in sys.modules:
            del sys.modules["check_network"]
        import check_network
    finally:
        sys.path.remove(str(scripts))
    return check_network


def test_empty_invocation_trusts_an_authority_added_after_approval(monkeypatch, tmp_path):
    material = _certificate_material(tmp_path)
    store = VersionedCaSecret(
        approved_bundle=material["approved_bundle"],
        current_bundle=material["expanded_bundle"],
        stale_describe=True,
    )
    result, _store = _probe(
        monkeypatch,
        version_id=None,
        event={},
        server_cert=material["extra_cert"],
        server_key=material["extra_key"],
        store=store,
    )

    assert result.get("ok") is not True
    assert result.get("results", [{}])[0].get("status") != "PASS"


def test_env_version_keeps_the_approved_certificate_verifiable(monkeypatch, tmp_path):
    material = _certificate_material(tmp_path)
    store = VersionedCaSecret(
        approved_bundle=material["approved_bundle"],
        current_bundle=material["extra_bundle"],
    )
    result, store = _probe(
        monkeypatch,
        version_id=APPROVED_VERSION_ID,
        event={},
        server_cert=material["approved_cert"],
        server_key=material["approved_key"],
        store=store,
    )

    assert result == {"ok": True, "results": [{"host": HOST, "status": "PASS"}]}
    assert {"SecretId": SECRET_NAME, "VersionId": APPROVED_VERSION_ID, "VersionStage": None} in store.gets


def test_event_version_keeps_the_approved_certificate_verifiable(monkeypatch, tmp_path):
    material = _certificate_material(tmp_path)
    store = VersionedCaSecret(
        approved_bundle=material["approved_bundle"],
        current_bundle=material["extra_bundle"],
    )
    result, store = _probe(
        monkeypatch,
        version_id=None,
        event={"caBundleVersionId": APPROVED_VERSION_ID},
        server_cert=material["approved_cert"],
        server_key=material["approved_key"],
        store=store,
    )

    assert result == {"ok": True, "results": [{"host": HOST, "status": "PASS"}]}
    assert {"SecretId": SECRET_NAME, "VersionId": APPROVED_VERSION_ID, "VersionStage": None} in store.gets


def test_later_current_read_does_not_replace_the_approved_bundle(
    monkeypatch, tmp_path
):
    material = _certificate_material(tmp_path)
    store = VersionedCaSecret(
        approved_bundle=material["approved_bundle"],
        current_bundle=material["expanded_bundle"],
        stale_describe=True,
    )
    loaded: list = []
    original = ssl.SSLContext.load_verify_locations

    def spy(self, cafile=None, capath=None, cadata=None):
        if cadata is not None:
            loaded.append(cadata)
        return original(self, cafile, capath, cadata)

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", spy)
    result, _store = _probe(
        monkeypatch,
        version_id=APPROVED_VERSION_ID,
        event={},
        server_cert=material["extra_cert"],
        server_key=material["extra_key"],
        store=store,
    )

    assert result == {"ok": False, "results": [{"host": HOST, "status": "TLS_FAILED"}]}
    assert loaded == [material["approved_bundle"]]


def test_network_verification_rejects_the_added_authority(monkeypatch, tmp_path):
    material = _certificate_material(tmp_path)
    store = VersionedCaSecret(
        approved_bundle=material["approved_bundle"],
        current_bundle=material["expanded_bundle"],
        stale_describe=True,
    )
    probe = _load_probe(monkeypatch, version_id=None)
    server = AnsweredDependency(material["extra_cert"], material["extra_key"])
    _point_probe_at(probe, server, monkeypatch)
    checker = _load_checker(monkeypatch, _manifest(tmp_path))
    invokes: list[dict] = []
    results: list[dict] = []

    class Ssm:
        def get_parameter(self, **_kwargs):
            return {"Parameter": {"Value": "migration-network-probe"}}

    class Lambda:
        def invoke(self, **kwargs):
            event = json.loads(kwargs["Payload"])
            invokes.append(event)
            result = probe.handler(event, None)
            results.append(result)
            return {"Payload": BytesIO(json.dumps(result).encode())}

    def client(service, **_kwargs):
        if service == "ssm":
            return Ssm()
        if service == "lambda":
            return Lambda()
        if service == "secretsmanager":
            return store
        raise AssertionError(service)

    monkeypatch.setattr(checker.boto3, "client", client)
    monkeypatch.setattr(probe.boto3, "client", client)
    try:
        try:
            checker.check_private_dependencies()
        except SystemExit as exc:
            code = exc.code
        else:
            code = None
    finally:
        server.close()

    assert results[0]["results"][0]["status"] != "PASS"
    assert invokes[0].get("caBundleVersionId") == APPROVED_VERSION_ID
    assert code not in (0, None)


def test_network_verification_fails_when_the_live_version_moved(
    monkeypatch, tmp_path
):
    material = _certificate_material(tmp_path)
    store = VersionedCaSecret(
        approved_bundle=material["approved_bundle"],
        current_bundle=material["expanded_bundle"],
    )
    probe = _load_probe(monkeypatch, version_id=APPROVED_VERSION_ID)
    server = AnsweredDependency(material["approved_cert"], material["approved_key"])
    _point_probe_at(probe, server, monkeypatch)
    checker = _load_checker(monkeypatch, _manifest(tmp_path))
    results: list[dict] = []

    class Ssm:
        def get_parameter(self, **_kwargs):
            return {"Parameter": {"Value": "migration-network-probe"}}

    class Lambda:
        def invoke(self, **kwargs):
            event = json.loads(kwargs["Payload"])
            result = probe.handler(event, None)
            results.append(result)
            return {"Payload": BytesIO(json.dumps(result).encode())}

    def client(service, **_kwargs):
        if service == "ssm":
            return Ssm()
        if service == "lambda":
            return Lambda()
        if service == "secretsmanager":
            return store
        raise AssertionError(service)

    monkeypatch.setattr(checker.boto3, "client", client)
    monkeypatch.setattr(probe.boto3, "client", client)
    try:
        try:
            checker.check_private_dependencies()
        except SystemExit as exc:
            code = exc.code
        else:
            code = None
    finally:
        server.close()

    assert results == [{"ok": True, "results": [{"host": HOST, "status": "PASS"}]}]
    assert code not in (0, None)


def test_probe_lambda_publishes_the_approved_bundle_version():
    app = App()
    stack = NetworkingStack(
        app,
        "MigrationNetwork",
        project_name="migrationtest",
        environment="dev",
        migration_private_dependencies=[HOST],
        migration_ca_bundle_secret_name=SECRET_NAME,
        migration_ca_bundle_version_id=APPROVED_VERSION_ID,
        env=ENV,
    )
    template = Template.from_stack(stack).to_json()
    function = next(
        resource
        for resource in template["Resources"].values()
        if resource["Type"] == "AWS::Lambda::Function"
    )
    variables = function["Properties"]["Environment"]["Variables"]
    assert variables["MIGRATION_CA_BUNDLE_SECRET_NAME"] == SECRET_NAME
    assert variables["MIGRATION_CA_BUNDLE_VERSION_ID"] == APPROVED_VERSION_ID


def test_application_forwards_the_recorded_bundle_version():
    source = (REPO / "app.py").read_text()
    tree = ast.parse(source)
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id == "NetworkingStack")
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "NetworkingStack"
            )
        )
    ]
    assert len(calls) == 1
    keywords = {keyword.arg for keyword in calls[0].keywords}
    assert "migration_ca_bundle_version_id" in keywords
    assert "ca_bundle_version_id" in source
