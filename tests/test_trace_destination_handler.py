"""The Transaction Search custom resource must only ever set the destination.

Any principal in the account allowed lambda:InvokeFunction on the provider can
send it a hand-written CloudFormation event, and its role can write CloudWatch
Logs resource policies and change the account-wide trace destination. These
tests run the deployed handler with caller-chosen events and require that the
only AWS call it makes is UpdateTraceSegmentDestination to CloudWatchLogs.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import aws_cdk as cdk
import pytest

from stacks.observability_stack import ObservabilityStack

REPO = Path(__file__).resolve().parents[1]
HANDLER_SOURCE = REPO / "infra_utils" / "trace_destination" / "index.js"

STUB_XRAY = """
"use strict";
const fs = require("fs");
const record = (entry) =>
  fs.appendFileSync(process.env.CALL_LOG, JSON.stringify(entry) + "\\n");
class UpdateTraceSegmentDestinationCommand {
  constructor(input) { this.name = "UpdateTraceSegmentDestination"; this.input = input; }
}
class XRayClient {
  async send(command) {
    record({ kind: "aws", name: command.name, input: command.input });
    const mode = process.env.XRAY_MODE || "ok";
    if (mode === "ok") return {};
    const err = new Error(mode);
    err.name = mode;
    throw err;
  }
}
module.exports = { XRayClient, UpdateTraceSegmentDestinationCommand };
"""

STUB_HTTPS = """
"use strict";
const fs = require("fs");
const https = require("https");
const { EventEmitter } = require("events");
const { Readable } = require("stream");
https.request = (options, callback) => {
  const req = new EventEmitter();
  const chunks = [];
  req.end = (chunk) => {
    if (chunk) chunks.push(Buffer.from(chunk));
    fs.appendFileSync(process.env.CALL_LOG, JSON.stringify({
      kind: "response", host: options.hostname, method: options.method,
      body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
    }) + "\\n");
    const res = Readable.from([Buffer.from("")]);
    res.statusCode = 200;
    callback(res);
  };
  return req;
};
"""

RUNNER = """
"use strict";
const { handler } = require(process.argv[2]);
const event = JSON.parse(process.argv[3]);
handler(event).then(
  () => process.exit(0),
  (err) => { process.stderr.write(String(err)); process.exit(1); }
);
"""

ATTACKER_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "111122223333"},
                "Action": "logs:PutLogEvents",
                "Resource": "*",
            }
        ],
    }
)

INJECTED_CALLS: list[dict[str, Any]] = [
    {
        "service": "CloudWatchLogs",
        "action": "putResourcePolicy",
        "parameters": {"policyName": "x", "policyDocument": ATTACKER_POLICY},
    },
    {"service": "CloudWatchLogs", "action": "describeResourcePolicies"},
    {
        "service": "XRay",
        "action": "updateTraceSegmentDestination",
        "parameters": {"Destination": "XRay"},
    },
    {"service": "ApplicationSignals", "action": "startDiscovery"},
    {
        "service": "IAM",
        "action": "createServiceLinkedRole",
        "parameters": {
            "AWSServiceName": "application-signals.cloudwatch.amazonaws.com"
        },
    },
]

REQUEST_TYPES = ("Create", "Update", "Delete", "update", "Other")
RESPONSE_URL = (
    "https://cloudformation-custom-resource-response-useast1.s3.amazonaws.com/x"
)


def _synth(tmp: Path, *, enable_transaction_search: bool) -> dict[str, Any]:
    app = cdk.App(outdir=str(tmp))
    ObservabilityStack(
        app,
        "obs",
        project_name="plat",
        environment="dev",
        enable_transaction_search=enable_transaction_search,
        env=cdk.Environment(account="111111111111", region="us-east-1"),
    )
    app.synth()
    return json.loads((tmp / "obs.template.json").read_text())


def _custom_resources(template: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        resource
        for resource in template.get("Resources", {}).values()
        if resource["Type"].startswith("Custom::")
        or resource["Type"] == "AWS::CloudFormation::CustomResource"
    ]


@pytest.fixture(scope="module")
def node_env(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if shutil.which("node") is None:
        pytest.skip("node is required to run the custom resource handler")
    root = tmp_path_factory.mktemp("node")
    xray = root / "node_modules" / "@aws-sdk" / "client-xray"
    xray.mkdir(parents=True)
    (xray / "index.js").write_text(STUB_XRAY)
    (root / "stub_https.js").write_text(STUB_HTTPS)
    (root / "runner.js").write_text(RUNNER)
    return root


def _invoke(
    node_env: Path, tmp: Path, event: dict[str, Any], xray_mode: str = "ok"
) -> tuple[int, list[dict[str, Any]]]:
    log = tmp / f"calls-{len(list(tmp.glob('calls-*')))}.jsonl"
    log.touch()
    completed = subprocess.run(
        [
            "node",
            "-r",
            str(node_env / "stub_https.js"),
            str(node_env / "runner.js"),
            str(HANDLER_SOURCE),
            json.dumps(event),
        ],
        env={
            "PATH": os.environ["PATH"],
            "NODE_PATH": str(node_env / "node_modules"),
            "CALL_LOG": str(log),
            "XRAY_MODE": xray_mode,
            "PHYSICAL_RESOURCE_ID": "plat-dev-trace-destination",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    lines = log.read_text().splitlines()
    return completed.returncode, [json.loads(line) for line in lines]


def _event(request_type: str, call: dict[str, Any]) -> dict[str, Any]:
    encoded = json.dumps(call)
    return {
        "RequestType": request_type,
        "ServiceToken": "arn:aws:lambda:us-east-1:111111111111:function:provider",
        "ResponseURL": RESPONSE_URL,
        "StackId": "arn:aws:cloudformation:us-east-1:111111111111:stack/obs/guid",
        "RequestId": "req-1",
        "LogicalResourceId": "TraceSegmentDestinationConfig",
        "PhysicalResourceId": "attacker-chosen",
        "ResourceProperties": {
            "Create": encoded,
            "Update": encoded,
            "Delete": encoded,
            "Destination": "XRay",
        },
        "OldResourceProperties": {"Update": encoded},
    }


def test_disabling_transaction_search_creates_no_custom_resource(
    tmp_path: Path,
) -> None:
    assert _custom_resources(_synth(tmp_path, enable_transaction_search=False)) == []


def test_stack_deploys_the_fixed_handler(tmp_path: Path) -> None:
    template = _synth(tmp_path, enable_transaction_search=True)
    custom = _custom_resources(template)
    assert len(custom) == 1
    assert set(custom[0]["Properties"]) == {"ServiceToken"}
    function_id = custom[0]["Properties"]["ServiceToken"]["Fn::GetAtt"][0]
    function = template["Resources"][function_id]["Properties"]
    assert function["Handler"] == "index.handler"
    asset = function["Code"]["S3Key"].removesuffix(".zip")
    deployed = tmp_path / f"asset.{asset}" / "index.js"
    assert deployed.read_text() == HANDLER_SOURCE.read_text()


@pytest.mark.parametrize("request_type", REQUEST_TYPES)
@pytest.mark.parametrize(
    "call", INJECTED_CALLS, ids=lambda call: f"{call['service']}.{call['action']}"
)
def test_handler_ignores_caller_supplied_calls(
    node_env: Path, tmp_path: Path, request_type: str, call: dict[str, Any]
) -> None:
    code, calls = _invoke(node_env, tmp_path, _event(request_type, call))
    assert code == 0
    aws = [entry for entry in calls if entry["kind"] == "aws"]
    if request_type in ("Create", "Update"):
        assert aws == [
            {
                "kind": "aws",
                "name": "UpdateTraceSegmentDestination",
                "input": {"Destination": "CloudWatchLogs"},
            }
        ]
    else:
        assert aws == []
    responses = [entry for entry in calls if entry["kind"] == "response"]
    assert len(responses) == 1
    assert responses[0]["body"]["Status"] == "SUCCESS"
    assert responses[0]["body"]["PhysicalResourceId"] == "plat-dev-trace-destination"


def test_destination_already_set_is_success(node_env: Path, tmp_path: Path) -> None:
    code, calls = _invoke(
        node_env,
        tmp_path,
        _event("Create", {}),
        xray_mode="InvalidRequestException",
    )
    assert code == 0
    assert calls[-1]["body"]["Status"] == "SUCCESS"


def test_other_errors_fail_the_resource(node_env: Path, tmp_path: Path) -> None:
    code, calls = _invoke(
        node_env, tmp_path, _event("Update", {}), xray_mode="AccessDeniedException"
    )
    assert code == 0
    assert calls[-1]["body"]["Status"] == "FAILED"
