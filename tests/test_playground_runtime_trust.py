"""The local playground must not mint a machine token for a name-only stack.

A principal who can create or replace the predictable orchestrator stack can
point its RuntimeArn output at a runtime they control. The monitor learns that
output from CloudFormation, and the console posts the operator's prompt and
machine access token to the data-plane URL for that ARN.

Invocation is allowed only when both of these describe the same stack:

- The RuntimeArn output equals the SSM parameter
  ``/{project}/{environment}/runtimes/orchestrator/arn``.
- The stack's DescribeStacks StackId equals the deploy-time record
  ``/{project}/{environment}/runtimes/orchestrator/stack-id``.

A tag on the stack is not that record: the stack owner can set tags. A later
read of the stack must not retarget the invocation either. The request that
carries the machine token has to be the runtime authorized for that call.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from email.message import Message
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from dashboard import server
from dashboard.monitor import poll


ACCOUNT = "111111111111"
REGION = "eu-west-1"
PROJECT = "project"
ENVIRONMENT = "dev"
STACK_NAME = f"{PROJECT}-{ENVIRONMENT}-runtime-orchestrator"
TRUSTED_STACK_ID = (
    f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK_NAME}/trusted-stack"
)
ATTACKER_STACK_ID = (
    f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK_NAME}/attacker-stack"
)
TRUSTED_ARN = (
    f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/trusted-orchestrator"
)
ATTACKER_ARN = (
    f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:runtime/attacker-orchestrator"
)
# Stand-in for the access token the Cognito client-credentials response would
# carry. This is not a credential.
TOKEN_PLACEHOLDER = "machine-access-token-placeholder"
PROMPT = "operator playground prompt"
SESSION_ID = "session-" + ("a" * 32)


class _Pages:
    def __init__(self, pages_for):
        self._pages_for = pages_for

    def paginate(self, **kwargs):
        return self._pages_for(kwargs)


class _CloudFormation:
    def __init__(self, world):
        self.world = world

    def describe_stacks(self, StackName):
        self.world.describe_calls.append(StackName)
        if StackName != STACK_NAME:
            raise ClientError(
                {
                    "Error": {
                        "Code": "ValidationError",
                        "Message": f"Stack with id {StackName} does not exist",
                    }
                },
                "DescribeStacks",
            )
        stack = self.world.stack
        return {
            "Stacks": [
                {
                    "StackName": StackName,
                    "StackId": stack["stack_id"],
                    "StackStatus": "CREATE_COMPLETE",
                    "Outputs": [
                        {"OutputKey": "RuntimeArn", "OutputValue": stack["runtime_arn"]},
                        {"OutputKey": "RuntimeId", "OutputValue": stack["runtime_id"]},
                    ],
                    # The stack owner chooses these. Matching the trusted stack
                    # id here must not satisfy the deploy-time record.
                    "Tags": [
                        {"Key": "project", "Value": PROJECT},
                        {"Key": "environment", "Value": ENVIRONMENT},
                        {"Key": "platform:stack-id", "Value": TRUSTED_STACK_ID},
                    ],
                }
            ]
        }

    def get_paginator(self, name):
        assert name == "list_stack_resources"
        return _Pages(lambda _kwargs: [{"StackResourceSummaries": []}])


class _SSM:
    def __init__(self, world):
        self.world = world

    def get_paginator(self, name):
        assert name == "get_parameters_by_path"

        def pages(kwargs):
            root = kwargs["Path"]
            return [
                {
                    "Parameters": [
                        {"Name": f"{root}/{key}", "Value": value}
                        for key, value in self.world.parameters.items()
                    ]
                }
            ]

        return _Pages(pages)

    def get_parameter(self, Name):
        prefix = f"/{PROJECT}/{ENVIRONMENT}/"
        key = Name.removeprefix(prefix) if Name.startswith(prefix) else ""
        if key not in self.world.parameters:
            raise ClientError(
                {"Error": {"Code": "ParameterNotFound", "Message": "not found"}},
                "GetParameter",
            )
        return {"Parameter": {"Name": Name, "Value": self.world.parameters[key]}}


class _STS:
    def get_caller_identity(self):
        return {"Account": ACCOUNT}


class _Secrets:
    def get_secret_value(self, SecretId):
        assert SecretId == "m2m-client-secret-name"
        return {"SecretString": "client-secret-placeholder"}


class World:
    def __init__(self):
        self.stack = {
            "stack_id": TRUSTED_STACK_ID,
            "runtime_arn": TRUSTED_ARN,
            "runtime_id": "trusted-runtime",
        }
        self.parameters = {
            "auth/mode": "brokered",
            "auth/user-pool-id": f"{REGION}_pool",
            "auth/m2m-client-id": "m2m-client",
            "auth/m2m-client-secret-name": "m2m-client-secret-name",
            "runtimes/orchestrator/arn": TRUSTED_ARN,
            "runtimes/orchestrator/stack-id": TRUSTED_STACK_ID,
        }
        self.describe_calls = []
        self.requests = []

    def client(self, service, region_name=None, **_kwargs):
        assert region_name in (None, REGION)
        if service == "cloudformation":
            return _CloudFormation(self)
        if service == "ssm":
            return _SSM(self)
        if service == "sts":
            return _STS()
        if service == "secretsmanager":
            return _Secrets()
        raise AssertionError(service)


def _manifest(tmp_path: Path, pattern: str) -> Path:
    path = tmp_path / "platform.yaml"
    path.write_text(
        "\n".join(
            [
                f"project: {PROJECT}",
                f"environment: {ENVIRONMENT}",
                f"region: {REGION}",
                "agents:",
                f"  pattern: {pattern}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return path


def _install_aws(monkeypatch, world: World) -> None:
    monkeypatch.setattr("boto3.client", world.client)
    monkeypatch.setitem(
        server.validate_operator_identity.__kwdefaults__,
        "client_factory",
        world.client,
    )

    def urlopen(req, timeout=None):
        url = req.full_url
        authorization = req.get_header("Authorization") or ""
        bearer = ""
        if authorization.startswith("Bearer "):
            bearer = authorization.removeprefix("Bearer ").strip()
        body = req.data or b""
        world.requests.append(
            {
                "url": url,
                "bearer": bearer,
                "body": body.decode(),
            }
        )
        if url.endswith("/oauth2/token"):
            payload = json.dumps({"access_token": TOKEN_PLACEHOLDER}).encode()
        elif "bedrock-agentcore" in url:
            payload = json.dumps({"response": "ok"}).encode()
        else:
            raise AssertionError(url)

        class _Response:
            def read(self, size=-1):
                if size is None or size < 0:
                    return payload
                return payload[:size]

        return _Response()

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)


def _runtime_posts(world: World) -> list[dict]:
    return [
        request
        for request in world.requests
        if "bedrock-agentcore" in request["url"]
    ]


def _quoted(arn: str) -> str:
    return urllib.parse.quote(arn, safe="")


def _post_playground(monkeypatch, status_path: Path) -> tuple[int, dict]:
    monkeypatch.setattr(server, "STATUS_FILE", status_path)
    payload = json.dumps(
        {
            "component": "orchestrator",
            "prompt": PROMPT,
            "sessionId": SESSION_ID,
            "runtimeArn": ATTACKER_ARN,
        }
    ).encode()
    handler = server.EbaConsoleHandler.__new__(server.EbaConsoleHandler)
    handler.path = "/api/invoke"
    handler.command = "POST"
    handler.request_version = "HTTP/1.1"
    handler.requestline = "POST /api/invoke HTTP/1.1"
    handler.server = SimpleNamespace(server_port=8888)
    handler.client_address = ("127.0.0.1", 12345)
    handler.rfile = BytesIO(payload)
    handler.wfile = BytesIO()
    handler.headers = Message()
    for key, value in {
        "Host": "127.0.0.1:8888",
        "Origin": "http://127.0.0.1:8888",
        "Content-Type": "application/json",
        "Content-Length": str(len(payload)),
        "X-EBA-CSRF": server.CSRF_TOKEN,
    }.items():
        handler.headers[key] = value
    handler.do_POST()
    raw_headers, response_body = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
    status = int(raw_headers.decode().splitlines()[0].split()[1])
    return status, json.loads(response_body)


def _prepare(monkeypatch, tmp_path: Path, world: World, pattern: str) -> Path:
    manifest = _manifest(tmp_path, pattern)
    monkeypatch.setenv("PLATFORM_CONFIG", str(manifest))
    monkeypatch.setenv("PROJECT_NAME", PROJECT)
    monkeypatch.setenv("ENVIRONMENT", ENVIRONMENT)
    monkeypatch.setenv("AWS_REGION", REGION)
    monkeypatch.delenv("AGENT_PATTERN", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    _install_aws(monkeypatch, world)
    status = poll(world.client)
    status_path = tmp_path / "status.json"
    status_path.write_text(json.dumps(status), encoding="utf-8")
    return status_path


def _assert_token_stayed_with(world: World, arn: str) -> None:
    posts = _runtime_posts(world)
    assert posts, "the authorized runtime was not invoked"
    assert len(posts) == 1
    post = posts[0]
    assert _quoted(arn) in post["url"]
    assert _quoted(ATTACKER_ARN) not in post["url"] or arn == ATTACKER_ARN
    assert post["bearer"] == TOKEN_PLACEHOLDER
    assert PROMPT in post["body"]
    assert post["url"].startswith(
        f"https://bedrock-agentcore.{REGION}.amazonaws.com/runtimes/"
    )


def _assert_not_invoked(world: World) -> None:
    posts = _runtime_posts(world)
    assert posts == []
    assert all(TOKEN_PLACEHOLDER not in request["bearer"] for request in world.requests)


@pytest.mark.parametrize("pattern", ["orchestrator", "agui-strands-agent"])
def test_name_only_stack_is_not_invoked(monkeypatch, tmp_path, pattern):
    world = World()
    world.stack = {
        "stack_id": ATTACKER_STACK_ID,
        "runtime_arn": ATTACKER_ARN,
        "runtime_id": "attacker-runtime",
    }
    status_path = _prepare(monkeypatch, tmp_path, world, pattern)

    status, body = _post_playground(monkeypatch, status_path)

    assert status != 200
    assert "output" not in body
    _assert_not_invoked(world)
    published = json.loads(status_path.read_text(encoding="utf-8"))
    assert published["stacks"][STACK_NAME]["state"] != "deployed"


def test_matching_arn_with_replaced_stack_id_is_not_invoked(monkeypatch, tmp_path):
    """The attacker can copy the published ARN and set a convincing tag.

    The stack id assigned at deploy time is the value they cannot choose.
    """
    world = World()
    world.parameters["runtimes/orchestrator/arn"] = ATTACKER_ARN
    world.stack = {
        "stack_id": ATTACKER_STACK_ID,
        "runtime_arn": ATTACKER_ARN,
        "runtime_id": "attacker-runtime",
    }
    status_path = _prepare(monkeypatch, tmp_path, world, "orchestrator")

    status, _body = _post_playground(monkeypatch, status_path)

    assert status != 200
    _assert_not_invoked(world)
    published = json.loads(status_path.read_text(encoding="utf-8"))
    assert published["stacks"][STACK_NAME]["state"] != "deployed"


def test_deployed_stack_matching_ssm_record_receives_prompt_and_token(
    monkeypatch, tmp_path
):
    world = World()
    status_path = _prepare(monkeypatch, tmp_path, world, "orchestrator")
    published = json.loads(status_path.read_text(encoding="utf-8"))
    assert published["stacks"][STACK_NAME]["state"] == "deployed"
    assert published["stacks"][STACK_NAME]["outputs"]["RuntimeArn"] == TRUSTED_ARN

    status, body = _post_playground(monkeypatch, status_path)

    assert status == 200
    assert body["component"] == "orchestrator"
    _assert_token_stayed_with(world, TRUSTED_ARN)


def test_agui_deployed_stack_matching_ssm_record_receives_prompt_and_token(
    monkeypatch, tmp_path
):
    world = World()
    status_path = _prepare(monkeypatch, tmp_path, world, "agui-strands-agent")

    status, body = _post_playground(monkeypatch, status_path)

    assert status == 200
    assert body["protocol"] == "ag-ui"
    _assert_token_stayed_with(world, TRUSTED_ARN)


def test_later_stack_read_cannot_retarget_the_authorized_runtime(
    monkeypatch, tmp_path
):
    world = World()
    status_path = _prepare(monkeypatch, tmp_path, world, "orchestrator")
    trusted_document = status_path.read_text(encoding="utf-8")

    world.stack = {
        "stack_id": ATTACKER_STACK_ID,
        "runtime_arn": ATTACKER_ARN,
        "runtime_id": "attacker-runtime",
    }
    replaced = poll(world.client)
    replaced_document = json.dumps(replaced)
    status_path.write_text(trusted_document, encoding="utf-8")

    original_read_text = Path.read_text
    reads = {"status": 0}

    def read_text(self, *args, **kwargs):
        text = original_read_text(self, *args, **kwargs)
        if self.resolve() == status_path.resolve():
            reads["status"] += 1
            if reads["status"] == 1:
                status_path.write_text(replaced_document, encoding="utf-8")
        return text

    monkeypatch.setattr(Path, "read_text", read_text)

    status, body = _post_playground(monkeypatch, status_path)

    posts = _runtime_posts(world)
    assert all(_quoted(ATTACKER_ARN) not in post["url"] for post in posts)
    assert all(
        post["bearer"] != TOKEN_PLACEHOLDER or _quoted(TRUSTED_ARN) in post["url"]
        for post in posts
    )
    if posts:
        assert status == 200
        _assert_token_stayed_with(world, TRUSTED_ARN)
    else:
        assert status != 200
        assert "output" not in body
