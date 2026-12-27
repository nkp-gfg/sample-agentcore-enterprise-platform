"""The strands-agent image installs only its hash-locked dependency set.

production.yaml and federated.yaml select the strands-agent pattern, whose
Dockerfile CodeBuild builds into the runtime image. Every pip install in that
Dockerfile must resolve from a requirements file that pins each package to an
exact version and hash, so a newer or re-uploaded release cannot replace a
locked artifact on the next image build.
"""

import hashlib
import shlex
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from infra_utils.platform_config import load_platform_config, to_env

REPO = Path(__file__).resolve().parents[1]
AGENT_CODE = REPO / "agent-code"
IMAGE = AGENT_CODE / "strands-agent"
PROBE = "_unlocked_release_probe.py"


def _logical_lines(text: str) -> list[str]:
    lines, current = [], ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
            continue
        current = (current + stripped).strip()
        if current:
            lines.append(current)
        current = ""
    return lines


def _image_pip_installs() -> list[list[str]]:
    """Arguments after `pip install` for each install the Dockerfile runs, with
    requirement files resolved to their path in the build context."""
    lines = _logical_lines((IMAGE / "Dockerfile").read_text())
    copied = {}
    for line in lines:
        if line.startswith("COPY "):
            *sources, dest = [
                a for a in shlex.split(line)[1:] if not a.startswith("--")
            ]
            copied[dest] = sources[-1]
    installs = []
    for line in lines:
        if not line.startswith("RUN "):
            continue
        for command in line[4:].split("&&"):
            argv = shlex.split(command)
            if argv[:2] != ["pip", "install"]:
                continue
            args = argv[2:]
            for i, arg in enumerate(args[:-1]):
                if arg in ("-r", "--requirement"):
                    args[i + 1] = str(AGENT_CODE / copied.get(args[i + 1], args[i + 1]))
            installs.append(args)
    return installs


def _requirement_files(args: list[str]) -> list[Path]:
    return [
        Path(args[i + 1])
        for i, a in enumerate(args[:-1])
        if a in ("-r", "--requirement")
    ]


def _locked(path: Path) -> list[tuple[Requirement, list[str]]]:
    entries = []
    for line in _logical_lines(path.read_text()):
        parts = shlex.split(line)
        hashes = [p.removeprefix("--hash=") for p in parts if p.startswith("--hash=")]
        spec = " ".join(p for p in parts if not p.startswith("--hash="))
        entries.append((Requirement(spec), hashes))
    return entries


def _wheel(dest: Path, name: str, version: str) -> None:
    dist = canonicalize_name(name).replace("-", "_")
    info = f"{dist}-{version}.dist-info"
    files = {
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        PROBE: b"",
    }
    record = "".join(
        f"{arc},sha256={hashlib.sha256(data).hexdigest()},{len(data)}\n"
        for arc, data in files.items()
    )
    files[f"{info}/RECORD"] = (record + f"{info}/RECORD,,\n").encode()
    with zipfile.ZipFile(dest / f"{dist}-{version}-py3-none-any.whl", "w") as archive:
        for arc, data in files.items():
            archive.writestr(arc, data)


@pytest.mark.parametrize("preset", ["production", "federated"])
def test_preset_builds_the_locked_strands_image(preset):
    config = load_platform_config(REPO / "presets" / f"{preset}.yaml")
    assert to_env(config)["AGENT_PATTERN"] == IMAGE.name


def test_every_image_install_requires_hashes_from_a_lockfile():
    installs = _image_pip_installs()
    assert installs
    for args in installs:
        assert "--require-hashes" in args, args
        assert _requirement_files(args), args
        positional = [
            a
            for i, a in enumerate(args)
            if not a.startswith("-") and args[i - 1] not in ("-r", "--requirement")
        ]
        assert not positional, f"package installed outside a lockfile: {positional}"


def test_lockfiles_pin_every_package_to_a_version_and_hash():
    for args in _image_pip_installs():
        for path in _requirement_files(args):
            entries = _locked(path)
            assert entries, path
            for requirement, hashes in entries:
                (spec,) = requirement.specifier
                assert spec.operator == "==", requirement
                assert hashes, f"{requirement} in {path.name} has no hash"


def test_lockfile_satisfies_the_declared_direct_requirements():
    locked = {
        canonicalize_name(req.name): next(iter(req.specifier)).version
        for req, _ in _locked(IMAGE / "requirements.txt")
    }
    for line in _logical_lines((IMAGE / "requirements.in").read_text()):
        declared = Requirement(line)
        version = locked.get(canonicalize_name(declared.name))
        assert version, f"{declared.name} missing from requirements.txt"
        assert declared.specifier.contains(version, prereleases=True), declared


def test_image_install_refuses_newer_and_reuploaded_releases(tmp_path):
    """Offer the exact locked version and the next patch of every locked
    package from a local index; the image's installs must write neither."""
    links = tmp_path / "links"
    links.mkdir()
    for args in _image_pip_installs():
        for path in _requirement_files(args):
            for requirement, _ in _locked(path):
                version = next(iter(requirement.specifier)).version
                major, minor, *rest = (version.split(".") + ["0"])[:3]
                patch = int("".join(c for c in rest[0] if c.isdigit()) or 0) + 1
                for offered in {version, f"{major}.{minor}.{patch}"}:
                    _wheel(links, requirement.name, offered)

    target = tmp_path / "site"
    for args in _image_pip_installs():
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-index",
                "--find-links",
                str(links),
                "--target",
                str(target),
                *args,
            ],
            capture_output=True,
            check=False,
        )
    assert not (target / PROBE).exists()
    assert not list(target.glob("*.dist-info"))
