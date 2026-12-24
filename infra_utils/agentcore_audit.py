"""Sensitive AgentCore API calls shared by the security and observability stacks.

The observability stack's EventBridge rule only sees calls made in its own
region. The security stack's multi-region trail writes every region's calls
to one log group, and a metric filter on that group counts the same event
names so the alarm covers the regions the rule cannot.
"""

AGENTCORE_EVENT_SOURCE = "bedrock-agentcore.amazonaws.com"

SENSITIVE_AGENTCORE_EVENT_NAMES = (
    "CreateGateway",
    "UpdateGateway",
    "DeleteGateway",
    "DeleteMemory",
    "PutResourcePolicy",
    "DeleteResourcePolicy",
    "CreatePolicy",
    "DeletePolicy",
    "UpdatePolicyEngine",
)

SENSITIVE_CALLS_METRIC_NAME = "SensitiveAgentCoreApiCalls"


def audit_metric_namespace(prefix: str) -> str:
    return f"{prefix}/AgentCoreAudit"
