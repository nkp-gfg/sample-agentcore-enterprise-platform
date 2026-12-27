"""The LangGraph agent image must install only its hash-locked dependency set.

CodeBuild runs the Dockerfile's pip installs as root, and the image it pushes
serves signed-in users with the runtime role. A floating requirement lets
whatever the index serves at build time run in that image; pinned hashes make
pip reject any artifact other than the reviewed one before installing it.
"""

import shlex
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

REPO = Path(__file__).resolve().parents[1]
AGENT_DIR = REPO / "agent-code" / "langgraph-agent"


def _run_instructions(dockerfile: str) -> list[str]:
    instructions: list[str] = []
    current: list[str] = []
    for raw in dockerfile.splitlines():
        line = raw.strip()
        if line.startswith("#") and not current:
            continue
        if line.endswith("\\"):
            current.append(line[:-1].strip())
            continue
        current.append(line)
        text = " ".join(part for part in current if part)
        current = []
        if text.startswith("RUN "):
            instructions.append(text[len("RUN ") :])
    return instructions


def _pip_installs() -> list[list[str]]:
    dockerfile = (AGENT_DIR / "Dockerfile").read_text()
    installs = []
    for run in _run_instructions(dockerfile):
        for command in run.split("&&"):
            argv = shlex.split(command)
            if "pip" in argv and "install" in argv:
                installs.append(argv[argv.index("install") + 1 :])
    return installs


def _locked_requirements() -> dict[str, tuple[Requirement, list[str]]]:
    text = (AGENT_DIR / "requirements.txt").read_text()
    locked: dict[str, tuple[Requirement, list[str]]] = {}
    for entry in text.replace("\\\n", " ").splitlines():
        entry = entry.split("#", 1)[0].strip()
        if not entry:
            continue
        spec, *options = entry.split(" --")
        hashes = [opt[len("hash=") :] for opt in options if opt.startswith("hash=")]
        requirement = Requirement(spec.strip())
        locked[canonicalize_name(requirement.name)] = (requirement, hashes)
    return locked


def _direct_requirements() -> list[Requirement]:
    lines = (AGENT_DIR / "requirements.in").read_text().splitlines()
    return [
        Requirement(line.split("#", 1)[0].strip())
        for line in lines
        if line.split("#", 1)[0].strip()
    ]


def test_image_installs_only_the_hash_locked_requirements():
    installs = _pip_installs()
    assert installs, "the LangGraph image no longer pip-installs anything"
    for args in installs:
        assert "--require-hashes" in args, args
        assert "--only-binary=:all:" in args, args
        packages = [
            arg
            for i, arg in enumerate(args)
            if not arg.startswith("-") and args[i - 1] not in {"-r", "--requirement"}
        ]
        assert packages == [], f"packages installed outside the lock file: {packages}"
        assert args[args.index("-r") + 1] == "requirements.txt"


def test_every_locked_requirement_is_exact_and_hashed():
    locked = _locked_requirements()
    assert locked
    for name, (requirement, hashes) in locked.items():
        operators = [spec.operator for spec in requirement.specifier]
        assert operators == ["=="], f"{name} is not pinned exactly: {requirement}"
        assert hashes, f"{name} has no artifact hash"
        assert all(h.startswith("sha256:") for h in hashes), name


def test_http_stack_packages_are_pinned_in_the_lock():
    locked = _locked_requirements()
    for name in ("urllib3", "python-multipart", "requests"):
        assert name in locked, f"{name} missing from the hash-locked requirements"


def test_lock_matches_direct_requirements():
    """requirements.in is what humans edit; a stale lock would ship old pins."""
    locked = _locked_requirements()
    for direct in _direct_requirements():
        name = canonicalize_name(direct.name)
        assert name in locked, f"{name} is in requirements.in but not locked"
        (pinned,) = locked[name][0].specifier
        assert direct.specifier.contains(pinned.version), (
            f"{name}: lock has {pinned.version}, requirements.in wants "
            f"{direct.specifier}; regenerate requirements.txt"
        )
