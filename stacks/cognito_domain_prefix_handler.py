"""Custom resource: a random Cognito hosted-domain prefix, chosen once.

Create draws the suffix from the OS CSPRNG and returns the prefix as the
physical resource id. Update and Delete keep that id, so the prefix stays
fixed for the life of the resource; a create that fails and rolls back draws
a fresh one on the next attempt. Inlined into the auth stack's Lambda.
"""

import json
import secrets
import urllib.request

SUFFIX_BYTES = 10


def handler(event, context):
    status, reason = "SUCCESS", ""
    prefix = event.get("PhysicalResourceId", "")
    try:
        if event["RequestType"] == "Create":
            label = event["ResourceProperties"]["Label"]
            prefix = f"{label}-{secrets.token_hex(SUFFIX_BYTES)}"
    except Exception as exc:  # noqa: BLE001 — every failure must reach CloudFormation
        status, reason = "FAILED", str(exc)
    _send(event, status, reason, prefix or context.log_stream_name)


def _send(event, status, reason, physical_id):
    url = event["ResponseURL"]
    if not url.startswith("https://"):
        raise ValueError("Response URL must use HTTPS")
    body = json.dumps(
        {
            "Status": status,
            "Reason": reason or "See CloudWatch",
            "PhysicalResourceId": physical_id,
            "StackId": event["StackId"],
            "RequestId": event["RequestId"],
            "LogicalResourceId": event["LogicalResourceId"],
            "Data": {"Prefix": physical_id} if status == "SUCCESS" else {},
        }
    ).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": ""}, method="PUT"
    )
    urllib.request.urlopen(req, timeout=30)  # nosec B310 — https checked above
