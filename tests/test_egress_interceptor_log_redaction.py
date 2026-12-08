"""Gateway egress interceptor must not write unredacted bodies to its log.

The interceptor is the Lambda `gateway_stack.py` deploys when the egress
filter is on. AgentCore invokes it with the MCP gateway request, and again
with the tool response. Bedrock Guardrails is supposed to mask or block
those bodies first. These tests fail while a log record still contains the
caller-supplied text.

The log sink below is the Lambda Python runtime's own path, copied from
aws-lambda-python-runtime-interface-client `awslambdaric/bootstrap.py`
(`LambdaLoggerHandler.emit`, `LambdaLoggerFilter.filter`, the plain-text
`Formatter`, and `StandardLogSink.log`). The managed runtime's default
format is plain text, and this stack does not set `AWS_LAMBDA_LOG_FORMAT`.
`StandardLogSink.log` writes the formatted record to stdout, which the
Lambda service ships to the function's CloudWatch log group.
"""

import importlib.util
import json
import logging
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import boto3
import pytest

REPO = Path(__file__).resolve().parents[1]
HANDLER_PATH = REPO / "tools" / "egress_interceptor" / "handler.py"

# Distinct from each other and free of JSON metacharacters, so they survive
# json.dumps unchanged and neither is a substring of the other.
HEAD_MARKER = "customer-confidential-head-marker"
TAIL_MARKER = "customer-confidential-tail-marker"
REDACTED = "[REDACTED]"

os.environ["GUARDRAIL_ID"] = "egress-guardrail-under-test"
os.environ["GUARDRAIL_VERSION"] = "1"
os.environ.setdefault("AWS_EC2_METADATA_DISABLED", "true")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

_BEDROCK = MagicMock()
_real_boto3_client = boto3.client
boto3.client = lambda *args, **kwargs: _BEDROCK
try:
    _spec = importlib.util.spec_from_file_location(
        "egress_interceptor_handler", HANDLER_PATH
    )
    interceptor = importlib.util.module_from_spec(_spec)
    sys.modules["egress_interceptor_handler"] = interceptor
    _spec.loader.exec_module(interceptor)
finally:
    boto3.client = _real_boto3_client


class LambdaLoggerFilter(logging.Filter):
    """Same contract as awslambdaric LambdaLoggerFilter.filter: keep the record."""

    def filter(self, record):
        record.aws_request_id = ""
        record.tenant_id = None
        return True


class LambdaLoggerHandler(logging.Handler):
    """Same contract as awslambdaric LambdaLoggerHandler.emit."""

    def __init__(self, log_sink):
        logging.Handler.__init__(self)
        self.log_sink = log_sink

    def emit(self, record):
        msg = self.format(record)
        self.log_sink.log(msg)


class StandardLogSink:
    """Same contract as awslambdaric StandardLogSink.log (writes stdout)."""

    def __init__(self):
        self.written = []

    def log(self, msg, frame_type=None):
        self.written.append(msg)
        sys.stdout.write(msg)

    def text(self):
        return "".join(self.written)


def _request_event(argument_text: str) -> dict:
    """MCP REQUEST interceptor input. Headers omitted: pass_request_headers is false."""
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "sample-tool___text_analysis_tool",
            "arguments": {"text": argument_text, "N": 3},
        },
    }
    return {
        "interceptorInputVersion": "1.0",
        "mcp": {
            "rawGatewayRequest": {"body": json.dumps(body)},
            "gatewayRequest": {
                "path": "/mcp",
                "httpMethod": "POST",
                "body": body,
            },
        },
    }


def _response_event(result_text: str, *, include_request: bool) -> dict:
    """MCP RESPONSE interceptor input.

    Live AgentCore response events include gatewayRequest as well as
    gatewayResponse. include_request=False isolates the handler's
    gatewayResponse branch.
    """
    request_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "sample-tool___text_analysis_tool",
            "arguments": {"text": "ordinary text", "N": 3},
        },
    }
    response_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"content": [{"type": "text", "text": result_text}]},
    }
    mcp = {
        "gatewayResponse": {
            "statusCode": 200,
            "body": response_body,
        }
    }
    if include_request:
        mcp = {
            "rawGatewayRequest": {"body": json.dumps(request_body)},
            "gatewayRequest": {
                "path": "/mcp",
                "httpMethod": "POST",
                "body": request_body,
            },
            "gatewayResponse": mcp["gatewayResponse"],
        }
    return {"interceptorInputVersion": "1.0", "mcp": mcp}


@pytest.fixture
def lambda_sink():
    """Install the runtime log handler for one call, then restore the root logger."""
    root = logging.getLogger()
    previous_level = root.level
    previous_handlers = list(root.handlers)
    for handler in previous_handlers:
        root.removeHandler(handler)
    sink = StandardLogSink()
    runtime_handler = LambdaLoggerHandler(sink)
    runtime_handler.setFormatter(
        logging.Formatter(
            "[%(levelname)s]\t%(asctime)s.%(msecs)03dZ\t%(aws_request_id)s\t%(message)s\n",
            "%Y-%m-%dT%H:%M:%S",
        )
    )
    runtime_handler.addFilter(LambdaLoggerFilter())
    root.addHandler(runtime_handler)
    root.setLevel(logging.INFO)
    yield sink
    root.removeHandler(runtime_handler)
    for handler in previous_handlers:
        root.addHandler(handler)
    root.setLevel(previous_level)


def _guardrail(sink: StandardLogSink, mode: str):
    """Stand-in for bedrock-runtime ApplyGuardrail.

    Returns the response shape `handler._apply_guardrail` actually branches on:
    a non-intervened action is kept, BLOCKED raises, and any other intervention
    is replaced by outputs[0].text. Records whether the runtime sink already
    held the caller text when ApplyGuardrail was entered.
    """
    state = {"logged_before_guardrail": False, "saw_marker": False}

    def apply_guardrail(**kwargs):
        text = kwargs["content"][0]["text"]["text"]
        if HEAD_MARKER in "".join(sink.written) or TAIL_MARKER in "".join(sink.written):
            state["logged_before_guardrail"] = True
        if HEAD_MARKER in text or TAIL_MARKER in text:
            state["saw_marker"] = True
            if mode == "block":
                return {
                    "action": "GUARDRAIL_INTERVENED",
                    "assessments": [
                        {
                            "sensitiveInformationPolicy": {
                                "piiEntities": [
                                    {
                                        "type": "US_SOCIAL_SECURITY_NUMBER",
                                        "action": "BLOCKED",
                                    }
                                ]
                            }
                        }
                    ],
                }
            masked = text.replace(HEAD_MARKER, REDACTED).replace(TAIL_MARKER, REDACTED)
            return {
                "action": "GUARDRAIL_INTERVENED",
                "assessments": [
                    {
                        "sensitiveInformationPolicy": {
                            "piiEntities": [{"type": "EMAIL", "action": "ANONYMIZED"}]
                        }
                    }
                ],
                "outputs": [{"text": masked}],
            }
        return {"action": "NONE"}

    _BEDROCK.apply_guardrail.side_effect = apply_guardrail
    return state


def _assert_body_not_logged(sink: StandardLogSink, state: dict, *markers: str):
    logged = sink.text()
    for marker in markers:
        assert marker not in logged, sink.text()
    assert state["logged_before_guardrail"] is False


def test_request_log_omits_tool_arguments_the_guardrail_masks(lambda_sink):
    event = _request_event(f"please file {HEAD_MARKER} with the tool")
    assert len(json.dumps(event)) <= 2000
    state = _guardrail(lambda_sink, "mask")

    result = interceptor.handler(event, None)

    returned = json.dumps(result)
    assert result["interceptorOutputVersion"] == "1.0"
    assert "transformedGatewayRequest" in result["mcp"]
    assert HEAD_MARKER not in returned
    assert REDACTED in returned
    assert state["saw_marker"] is True
    _assert_body_not_logged(lambda_sink, state, HEAD_MARKER)


def test_request_log_omits_tool_arguments_the_guardrail_blocks(lambda_sink):
    event = _request_event(f"account note {HEAD_MARKER}")
    assert len(json.dumps(event)) <= 2000
    state = _guardrail(lambda_sink, "block")

    result = interceptor.handler(event, None)

    blocked = result["mcp"]["transformedGatewayRequest"]
    assert blocked == {
        "content": [{"type": "text", "text": "Blocked by egress guardrail."}]
    }
    assert HEAD_MARKER not in json.dumps(result)
    assert state["saw_marker"] is True
    _assert_body_not_logged(lambda_sink, state, HEAD_MARKER)


def test_response_only_log_omits_tool_result_the_guardrail_masks(lambda_sink):
    event = _response_event(
        f"tool returned {HEAD_MARKER}", include_request=False
    )
    assert "gatewayRequest" not in event["mcp"]
    assert len(json.dumps(event)) <= 2000
    state = _guardrail(lambda_sink, "mask")

    result = interceptor.handler(event, None)

    returned = json.dumps(result)
    assert "transformedGatewayResponse" in result["mcp"]
    assert HEAD_MARKER not in returned
    assert REDACTED in returned
    assert state["saw_marker"] is True
    _assert_body_not_logged(lambda_sink, state, HEAD_MARKER)


def test_response_event_carrying_the_request_does_not_log_the_tool_result(lambda_sink):
    """AgentCore's response invocation includes both gatewayRequest and gatewayResponse."""
    event = _response_event(
        f"tool returned {HEAD_MARKER}", include_request=True
    )
    assert "gatewayRequest" in event["mcp"]
    assert "gatewayResponse" in event["mcp"]
    assert len(json.dumps(event)) <= 2000
    state = _guardrail(lambda_sink, "mask")

    result = interceptor.handler(event, None)

    assert result["interceptorOutputVersion"] == "1.0"
    _assert_body_not_logged(lambda_sink, state, HEAD_MARKER)


def test_log_omits_tool_text_past_the_2000_character_prefix(lambda_sink):
    """Logging a shorter prefix is not enough: the rest of the body stays out too."""
    argument = HEAD_MARKER + ("p" * 2500) + TAIL_MARKER
    event = _request_event(argument)
    dumped = json.dumps(event)
    assert dumped.find(HEAD_MARKER) < 2000
    assert dumped.find(TAIL_MARKER) >= 2000
    state = _guardrail(lambda_sink, "mask")

    result = interceptor.handler(event, None)

    assert HEAD_MARKER not in json.dumps(result)
    assert TAIL_MARKER not in json.dumps(result)
    assert state["saw_marker"] is True
    _assert_body_not_logged(lambda_sink, state, HEAD_MARKER, TAIL_MARKER)
