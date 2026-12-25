"""Trust principal for roles that AgentCore assumes on behalf of one resource.

CreateAgentRuntime and CreateGateway accept any role ARN, including one from
another account, so a bare bedrock-agentcore.amazonaws.com principal hands the
role to whatever runtime or gateway anyone points at it. The confused-deputy
guard is aws:SourceAccount plus an aws:SourceArn naming this stack's resource.

The resource's own ARN cannot be referenced here: the resource takes the role
ARN as input, so the role must exist first. AgentCore appends "-" and a
generated 10-character id to the name (AgentRuntimeArn / GatewayArn patterns in
the bedrock-agentcore-control model), so "<name>-??????????" matches only a
resource created with exactly this name. "<name>-*" would also match a gateway
named "<name>-anything", since gateway names may contain hyphens.
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import aws_iam as iam

AGENTCORE_SERVICE = "bedrock-agentcore.amazonaws.com"


def agentcore_principal_for(
    stack: cdk.Stack, resource_type: str, resource_name: str
) -> iam.IPrincipal:
    """bedrock-agentcore, only when acting for ``resource_type/resource_name-<id>``
    in this stack's account and region."""
    source_arn = stack.format_arn(
        service="bedrock-agentcore",
        resource=resource_type,
        resource_name=f"{resource_name}-??????????",
        arn_format=cdk.ArnFormat.SLASH_RESOURCE_NAME,
    )
    return iam.ServicePrincipal(AGENTCORE_SERVICE).with_conditions(
        {
            "StringEquals": {"aws:SourceAccount": stack.account},
            "ArnLike": {"aws:SourceArn": source_arn},
        }
    )
