"""A push to an existing agent image tag must not become the next runtime session.

The runtime stack creates the agent repository, grants the image-build role
permission to push, and points the AgentCore runtime at repository URI plus
tag. These tests synthesize that stack and then apply the ECR and AgentCore
rules those resources invoke:

- An omitted ImageTagMutability is MUTABLE, so PutImage may move an existing
  tag. IMMUTABLE rejects that second put with ImageTagAlreadyExistsException.
  Exclusion filters invert that for the tags they match.
- BatchGetImage by tag returns the manifest the tag currently names.
  BatchGetImage by digest returns that manifest even after the tag moves.
- With no platform version, AgentCore Runtime uses V1 and starts the container
  from scratch when a session starts, so a tag in the container URI is resolved
  then. V2 snapshots the image when the runtime version is created.

The assertions fail while a principal who can push, and who cannot call the
runtime role's memory, invoke, or token-vault APIs, can replace the image the
next session runs.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

import aws_cdk as cdk

from stacks.runtime_stack import RuntimeStack

ENV = cdk.Environment(account="111111111111", region="us-east-1")
REVIEWED_MANIFEST = b"reviewed-agent-image"
REPLACEMENT_MANIFEST = b"replacement-agent-image"
MEMORY_ACTIONS = (
    "bedrock-agentcore:GetEvent",
    "bedrock-agentcore:ListEvents",
    "bedrock-agentcore:RetrieveMemoryRecords",
)
INVOKE_ACTION = "bedrock-agentcore:InvokeAgentRuntime"
OAUTH_ACTION = "secretsmanager:GetSecretValue"
OAUTH_RESOURCE_MARKER = "bedrock-agentcore-identity!default/oauth2/"


@dataclass(frozen=True)
class ImageReference:
    kind: str
    value: str


@dataclass(frozen=True)
class PushResult:
    digest: str | None
    error: str | None


def _synth(stack_id: str, **kwargs: Any) -> dict[str, Any]:
    app = cdk.App()
    RuntimeStack(
        app,
        stack_id,
        project_name="imgtest",
        environment="dev",
        component_name="orchestrator",
        source_dir="agent-code",
        runtime_type="orchestrator",
        env=ENV,
        **kwargs,
    )
    return json.loads(json.dumps(app.synth().get_stack_by_name(stack_id).template))


def _pattern_template() -> dict[str, Any]:
    return _synth("PatternRuntime", dockerfile_pattern="langgraph-agent")


def _migration_context_template() -> dict[str, Any]:
    return _synth(
        "MigrationContextRuntime",
        build_context="migration/simulation/existing-ec2-agent",
        build_dockerfile="Dockerfile",
        adapter_dir="migration/adapter",
    )


def _migration_registry_template() -> dict[str, Any]:
    return _synth(
        "MigrationRegistryRuntime",
        source_image="registry.example.com/customer-agent:reviewed",
        adapter_dir="migration/adapter",
    )


def _resources(template: dict[str, Any], resource_type: str) -> list[tuple[str, dict[str, Any]]]:
    return [
        (logical_id, resource)
        for logical_id, resource in template["Resources"].items()
        if resource["Type"] == resource_type
    ]


def _one(template: dict[str, Any], resource_type: str) -> tuple[str, dict[str, Any]]:
    found = _resources(template, resource_type)
    assert len(found) == 1, f"expected one {resource_type}, found {len(found)}"
    return found[0]


def _statements(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [value]
    return []


def _walk(value: Any):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def _policy_documents_for(template: dict[str, Any], role_logical_id: str) -> list[dict[str, Any]]:
    documents = []
    role = template["Resources"][role_logical_id]
    for policy in _statements(role.get("Properties", {}).get("Policies")):
        documents.append(policy["PolicyDocument"])
    for _logical_id, resource in _resources(template, "AWS::IAM::Policy"):
        attached = json.dumps(resource["Properties"].get("Roles", []))
        if role_logical_id in attached:
            documents.append(resource["Properties"]["PolicyDocument"])
    return documents


def _role_logical_id(value: Any) -> str:
    if isinstance(value, dict) and "Fn::GetAtt" in value:
        target = value["Fn::GetAtt"]
        if isinstance(target, list):
            return target[0]
        return str(target).split(".", 1)[0]
    raise AssertionError(f"expected a role GetAtt, got {value}")


def _resource_covers_repository(resource: Any, repository_logical_id: str) -> bool:
    if resource == "*":
        return True
    if isinstance(resource, list):
        return any(
            _resource_covers_repository(item, repository_logical_id) for item in resource
        )
    if isinstance(resource, dict) and resource.get("Fn::GetAtt") == [
        repository_logical_id,
        "Arn",
    ]:
        return True
    return False


def _action_covers(actions: list[str], action: str) -> bool:
    return action in actions or action.split(":", 1)[0] + ":*" in actions or "*" in actions


def _statement_allows(
    template: dict[str, Any],
    role_logical_id: str,
    action: str,
    *,
    repository_logical_id: str | None = None,
    resource_marker: str | None = None,
) -> bool:
    allowed = False
    for document in _policy_documents_for(template, role_logical_id):
        for statement in document.get("Statement", []):
            if statement.get("Effect", "Allow") != "Allow":
                continue
            if statement.get("Condition"):
                continue
            actions = _statements(statement.get("Action"))
            if not _action_covers(actions, action):
                continue
            resource = statement.get("Resource", "*")
            if repository_logical_id is not None:
                if not _resource_covers_repository(resource, repository_logical_id):
                    continue
            if resource_marker is not None and resource_marker not in json.dumps(resource):
                continue
            allowed = True
    return allowed


def _tag_matches(tag: str, pattern: str) -> bool:
    """Match an ECR wildcard exclusion filter. Only '*' is special."""
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), tag) is not None


def _filters(properties: dict[str, Any]) -> list[str]:
    filters = []
    for entry in properties.get("ImageTagMutabilityExclusionFilters") or []:
        if entry.get("ImageTagMutabilityExclusionFilterType") != "WILDCARD":
            raise AssertionError(f"unsupported exclusion filter {entry}")
        filters.append(entry["ImageTagMutabilityExclusionFilterValue"])
    return filters


def _can_overwrite(mutability: str, filters: list[str], tag: str) -> bool:
    matched = any(_tag_matches(tag, pattern) for pattern in filters)
    if mutability == "MUTABLE":
        return True
    if mutability == "IMMUTABLE":
        return False
    if mutability == "MUTABLE_WITH_EXCLUSION":
        return not matched
    if mutability == "IMMUTABLE_WITH_EXCLUSION":
        return matched
    raise AssertionError(f"unsupported ImageTagMutability {mutability}")


def _manifest_digest(manifest: bytes) -> str:
    return "sha256:" + hashlib.sha256(manifest).hexdigest()


class Registry:
    """ECR tag map used by PutImage and BatchGetImage.

    The digest is the SHA-256 of the manifest bytes. A tag names one digest.
    Putting a different manifest on an existing tag either moves the tag or
    raises ImageTagAlreadyExistsException, following the repository setting.
    """

    def __init__(self, mutability: str, filters: list[str]) -> None:
        self.mutability = mutability
        self.filters = filters
        self._manifests: dict[str, bytes] = {}
        self._tags: dict[str, str] = {}

    def put_image(self, tag: str, manifest: bytes) -> PushResult:
        digest = _manifest_digest(manifest)
        current = self._tags.get(tag)
        if current == digest:
            return PushResult(None, "ImageAlreadyExistsException")
        if current is not None and not _can_overwrite(self.mutability, self.filters, tag):
            return PushResult(None, "ImageTagAlreadyExistsException")
        self._manifests[digest] = manifest
        self._tags[tag] = digest
        return PushResult(digest, None)

    def remember(self, manifest: bytes) -> str:
        digest = _manifest_digest(manifest)
        self._manifests[digest] = manifest
        return digest

    def batch_get_image(self, *, tag: str | None = None, digest: str | None = None) -> str:
        if digest is not None:
            if digest not in self._manifests:
                raise KeyError(digest)
            return digest
        if tag not in self._tags:
            raise KeyError(tag)
        return self._tags[tag]


def _flatten(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict) and "Fn::Join" in value:
        separator, parts = value["Fn::Join"]
        flat: list[str] = []
        for index, part in enumerate(parts):
            if index:
                flat.append(separator)
            flat.extend(_flatten(part))
        return flat
    if isinstance(value, dict) and "Fn::Sub" in value:
        template = value["Fn::Sub"]
        if isinstance(template, list):
            return _flatten(template[0])
        return [str(template)]
    return ["{intrinsic}"]


def _image_reference(container_uri: Any) -> ImageReference:
    rendered = "".join(_flatten(container_uri))
    repository_and_reference = rendered.rsplit("/", 1)[-1]
    if "@" in repository_and_reference:
        return ImageReference("digest", repository_and_reference.split("@", 1)[1])
    if ":" in repository_and_reference:
        return ImageReference("tag", repository_and_reference.split(":", 1)[1])
    return ImageReference("tag", "latest")


def _buildspec(template: dict[str, Any]) -> str:
    _logical_id, project = _one(template, "AWS::CodeBuild::Project")
    return project["Properties"]["Source"]["BuildSpec"]


def _pushed_tags(buildspec: str, runtime_reference: ImageReference) -> list[str]:
    tags = []
    if "docker push $REPO_URI:$IMAGE_TAG" in buildspec:
        if runtime_reference.kind == "tag" and not runtime_reference.value.startswith("{"):
            tags.append(runtime_reference.value)
        else:
            tags.append("reviewed-image-tag")
    if re.search(r"docker push\s+\$REPO_URI:latest\b", buildspec):
        tags.append("latest")
    if runtime_reference.kind == "tag" and runtime_reference.value not in tags:
        tags.append(runtime_reference.value)
    return tags


def _replacement_problems(template: dict[str, Any]) -> list[str]:
    repository_logical_id, repository = _one(template, "AWS::ECR::Repository")
    properties = repository["Properties"]
    configured_mutability = properties.get("ImageTagMutability")
    mutability = configured_mutability or "MUTABLE"
    mutability_description = (
        repr(configured_mutability)
        if configured_mutability
        else "omitted, which ECR treats as MUTABLE"
    )
    filters = _filters(properties)
    _runtime_logical_id, runtime = _one(template, "AWS::BedrockAgentCore::Runtime")
    runtime_properties = runtime["Properties"]
    reference = _image_reference(
        runtime_properties["AgentRuntimeArtifact"]["ContainerConfiguration"]["ContainerUri"]
    )
    build_role = _role_logical_id(
        _one(template, "AWS::CodeBuild::Project")[1]["Properties"]["ServiceRole"]
    )
    runtime_role = _role_logical_id(runtime_properties["RoleArn"])
    problems = []

    if not _statement_allows(
        template,
        build_role,
        "ecr:PutImage",
        repository_logical_id=repository_logical_id,
    ):
        problems.append(
            "the image-build role cannot PutImage the reviewed image to its repository"
        )
    for action in (*MEMORY_ACTIONS, INVOKE_ACTION):
        if not _statement_allows(template, runtime_role, action):
            problems.append(f"the runtime role no longer allows {action}")
        if _statement_allows(template, build_role, action):
            problems.append(f"the image-build role already allows {action}")
    if not _statement_allows(
        template,
        runtime_role,
        OAUTH_ACTION,
        resource_marker=OAUTH_RESOURCE_MARKER,
    ):
        problems.append("the runtime role can no longer read AgentCore OAuth client secrets")
    if _statement_allows(
        template,
        build_role,
        OAUTH_ACTION,
        resource_marker=OAUTH_RESOURCE_MARKER,
    ):
        problems.append("the image-build role can already read AgentCore OAuth client secrets")

    buildspec = _buildspec(template)
    registry = Registry(mutability, filters)
    published_tags = _pushed_tags(buildspec, reference)
    reviewed_digest = None
    for tag in published_tags:
        if tag == "latest" or tag.startswith("{"):
            continue
        published = registry.put_image(tag, REVIEWED_MANIFEST)
        if published.error:
            problems.append(f"reviewed image push to {tag} failed: {published.error}")
        reviewed_digest = published.digest
    if reviewed_digest is None:
        reviewed_digest = registry.remember(REVIEWED_MANIFEST)

    if "docker tag $REPO_URI:$IMAGE_TAG $REPO_URI:latest" in buildspec or re.search(
        r"docker push\s+\$REPO_URI:latest\b", buildspec
    ):
        problems.append("the image build still publishes a latest tag")

    attacker_tag = reference.value if reference.kind == "tag" else next(
        (tag for tag in published_tags if tag != "latest"), None
    )
    if attacker_tag and not attacker_tag.startswith("{"):
        replacement = registry.put_image(attacker_tag, REPLACEMENT_MANIFEST)
    else:
        replacement = PushResult(None, "runtime reference is not a movable tag")

    platform = runtime_properties.get("PlatformVersion") or "V1"
    try:
        if platform == "V2":
            session_digest = reviewed_digest
        elif reference.kind == "digest":
            pinned = reference.value
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", pinned):
                pinned = reviewed_digest
            session_digest = registry.batch_get_image(digest=pinned)
        else:
            session_digest = registry.batch_get_image(tag=reference.value)
    except KeyError as missing:
        session_digest = None
        problems.append(f"the runtime reference {missing} cannot be pulled")

    if session_digest is not None and session_digest != reviewed_digest:
        same_uri = _image_reference(
            runtime_properties["AgentRuntimeArtifact"]["ContainerConfiguration"]["ContainerUri"]
        )
        problems.append(
            "the next session starts "
            f"{session_digest} instead of the reviewed image {reviewed_digest}. "
            f"The runtime reference stays {same_uri.kind} {same_uri.value!r} "
            f"(ImageTagMutability {mutability_description}, exclusion filters={filters!r}, "
            f"platform={platform}, replacement push={replacement.error or replacement.digest}). "
            "That session uses the runtime role, which the image-build role cannot call."
        )
    if reference.kind != "digest":
        problems.append(
            f"the runtime container URI is a {reference.kind} ({reference.value!r}), not a digest"
        )
    if mutability != "IMMUTABLE" or filters:
        problems.append(
            "the repository tag setting is "
            f"{mutability_description} with exclusion filters {filters!r}, not IMMUTABLE"
        )
    return problems


def test_pattern_build_cannot_replace_the_image_the_next_session_starts() -> None:
    problems = _replacement_problems(_pattern_template())
    assert not problems, "\n".join(problems)


def test_migration_context_build_cannot_replace_the_image_the_next_session_starts() -> None:
    problems = _replacement_problems(_migration_context_template())
    assert not problems, "\n".join(problems)


def test_migration_registry_build_cannot_replace_the_image_the_next_session_starts() -> None:
    problems = _replacement_problems(_migration_registry_template())
    assert not problems, "\n".join(problems)


def test_same_source_keeps_the_same_container_reference() -> None:
    """CloudFormation sees the image address string, not the bytes behind a tag."""
    first = _image_reference(
        _one(_pattern_template(), "AWS::BedrockAgentCore::Runtime")[1]["Properties"][
            "AgentRuntimeArtifact"
        ]["ContainerConfiguration"]["ContainerUri"]
    )
    second = _image_reference(
        _one(_pattern_template(), "AWS::BedrockAgentCore::Runtime")[1]["Properties"][
            "AgentRuntimeArtifact"
        ]["ContainerConfiguration"]["ContainerUri"]
    )
    assert first == second
    assert first.kind == "digest"


def test_put_image_rules_used_by_the_runtime_tests() -> None:
    """The stand-in matches the published PutImage tag rules, including exclusions."""
    mutable = Registry("MUTABLE", [])
    reviewed = mutable.put_image("agent", REVIEWED_MANIFEST)
    moved = mutable.put_image("agent", REPLACEMENT_MANIFEST)
    assert moved.error is None
    assert mutable.batch_get_image(tag="agent") == moved.digest
    assert mutable.batch_get_image(digest=reviewed.digest) == reviewed.digest

    immutable = Registry("IMMUTABLE", [])
    immutable.put_image("agent", REVIEWED_MANIFEST)
    rejected = immutable.put_image("agent", REPLACEMENT_MANIFEST)
    assert rejected.error == "ImageTagAlreadyExistsException"
    assert immutable.batch_get_image(tag="agent") == reviewed.digest

    exempted = Registry("IMMUTABLE_WITH_EXCLUSION", ["agent-*"])
    exempted.put_image("agent-1", REVIEWED_MANIFEST)
    assert exempted.put_image("agent-1", REPLACEMENT_MANIFEST).error is None
    held = Registry("IMMUTABLE_WITH_EXCLUSION", ["latest"])
    held.put_image("agent-1", REVIEWED_MANIFEST)
    assert held.put_image("agent-1", REPLACEMENT_MANIFEST).error == (
        "ImageTagAlreadyExistsException"
    )

    locked = Registry("MUTABLE_WITH_EXCLUSION", ["agent-*"])
    locked.put_image("agent-1", REVIEWED_MANIFEST)
    assert locked.put_image("agent-1", REPLACEMENT_MANIFEST).error == (
        "ImageTagAlreadyExistsException"
    )


def test_immutable_digest_reference_keeps_the_reviewed_image() -> None:
    """A template that already has the remediation does not fail these checks."""
    template = _pattern_template()
    _repository_id, repository = _one(template, "AWS::ECR::Repository")
    repository["Properties"]["ImageTagMutability"] = "IMMUTABLE"
    repository["Properties"].pop("ImageTagMutabilityExclusionFilters", None)
    _runtime_id, runtime = _one(template, "AWS::BedrockAgentCore::Runtime")
    container = runtime["Properties"]["AgentRuntimeArtifact"]["ContainerConfiguration"]
    digest = _manifest_digest(REVIEWED_MANIFEST)
    container["ContainerUri"] = {
        "Fn::Join": [
            "",
            [
                "111111111111.dkr.ecr.us-east-1.amazonaws.com/imgtest-dev-orchestrator@",
                digest,
            ],
        ]
    }
    _project_id, project = _one(template, "AWS::CodeBuild::Project")
    spec = json.loads(project["Properties"]["Source"]["BuildSpec"])
    spec["phases"]["build"]["commands"] = [
        command
        for command in spec["phases"]["build"]["commands"]
        if "latest" not in command
    ]
    spec["phases"]["post_build"]["commands"] = [
        command
        for command in spec["phases"]["post_build"]["commands"]
        if "latest" not in command
    ]
    project["Properties"]["Source"]["BuildSpec"] = json.dumps(spec)

    assert _replacement_problems(template) == []
