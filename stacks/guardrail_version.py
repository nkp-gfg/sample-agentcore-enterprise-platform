"""Publish an immutable snapshot of a Bedrock guardrail.

AWS::Bedrock::Guardrail's Version attribute is always DRAFT, and DRAFT is
the document UpdateGuardrail rewrites in place. Anything enforcing a guardrail
must reference a numbered AWS::Bedrock::GuardrailVersion instead.
"""

import hashlib
import json

from aws_cdk import aws_bedrock as bedrock
from constructs import Construct


def publish_guardrail_version(
    scope: Construct,
    id: str,
    guardrail: bedrock.CfnGuardrail,
    guardrail_cfg: dict,
) -> bedrock.CfnGuardrailVersion:
    """Snapshot ``guardrail`` as a numbered version.

    GuardrailVersion properties are immutable, so the description carries a
    digest of the guardrail config: changing the control-library artifact
    replaces this resource, which publishes a new version after the DRAFT is
    updated, instead of leaving consumers on the old snapshot.
    """
    digest = hashlib.sha256(
        json.dumps(guardrail_cfg, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()[:16]
    return bedrock.CfnGuardrailVersion(
        scope,
        id,
        guardrail_identifier=guardrail.attr_guardrail_id,
        description=f"Published snapshot, config sha256:{digest}",
    )
