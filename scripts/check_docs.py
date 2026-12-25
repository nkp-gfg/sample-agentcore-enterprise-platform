"""Fail when the published documentation has broken local navigation."""

from __future__ import annotations

import errno
import os
import re
import stat
import sys
from collections import Counter
from collections.abc import Iterator
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_ROOT = REPO_ROOT / "docs"
MAX_DOCUMENT_BYTES = 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024
# The docs tree comes from pull-request contents, so a symlink or FIFO must
# never be followed or waited on; every open is relative to a directory
# descriptor that was itself opened without following links.
_FILE_OPEN_FLAGS = (
    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
)
_DIR_OPEN_FLAGS = (
    os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
)
LINK_RE = re.compile(
    r"!?\[[^\]]*]\((?P<target><[^>]+>|[^)\s]+)(?:\s+['\"][^)]*['\"])?\)"
)
FENCED_CODE_RE = re.compile(r"```.*?```|~~~.*?~~~", re.DOTALL)
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
EXTERNAL_SCHEMES = {"http", "https", "mailto", "tel"}
REQUIRED_SIDEBAR_ROUTES = {
    "home.md",
    "MIGRATION_RUNBOOK.md",
    "PLATFORM_YAML.md?id=migration",
}
REQUIRED_DOCSIFY_CONFIG = {
    '"/.*/_sidebar.md": "/_sidebar.md",',
    'const docsBasePath = window.location.pathname.replace(/[^/]*$/, "");',
    "basePath: docsBasePath,",
}


class _LocalAssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.assets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attribute = "href" if tag == "link" else "src" if tag == "script" else None
        if attribute is None:
            return
        values = dict(attrs)
        value = values.get(attribute)
        if value:
            self.assets.append(value)


class DocumentError(Exception):
    """A documentation path that the checker refuses to read."""


def _describe_open_error(exc: OSError) -> str:
    if exc.errno in (errno.ELOOP, errno.EMLINK):
        return "symbolic links are not allowed in docs"
    return exc.strerror or str(exc)


def _open_dir(name: str | Path, dir_fd: int | None = None) -> int:
    try:
        return os.open(name, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ENOTDIR:
            try:
                if stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode):
                    exc = OSError(errno.ELOOP, os.strerror(errno.ELOOP))
            except OSError:
                pass
        raise DocumentError(_describe_open_error(exc)) from exc


def _read_document(name: str, dir_fd: int) -> str:
    try:
        fd = os.open(name, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise DocumentError(_describe_open_error(exc)) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise DocumentError("not a regular file")
        chunks: list[bytes] = []
        remaining = MAX_DOCUMENT_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        if remaining <= 0:
            raise DocumentError(f"larger than {MAX_DOCUMENT_BYTES} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8")


def _read_docs_file(name: str) -> str:
    docs_fd = _open_dir(DOCS_ROOT)
    try:
        return _read_document(name, docs_fd)
    finally:
        os.close(docs_fd)


def _walk_markdown(
    dir_fd: int, directory: Path, errors: list[str]
) -> Iterator[tuple[Path, str]]:
    with os.scandir(dir_fd) as scanner:
        entries = sorted(scanner, key=lambda entry: entry.name)
    for entry in entries:
        path = directory / entry.name
        relative = path.relative_to(REPO_ROOT)
        if entry.is_symlink():
            errors.append(f"{relative}: symbolic links are not allowed in docs")
            continue
        try:
            if entry.is_dir(follow_symlinks=False):
                child_fd = _open_dir(entry.name, dir_fd)
                try:
                    yield from _walk_markdown(child_fd, path, errors)
                finally:
                    os.close(child_fd)
            elif entry.name.endswith(".md"):
                yield path, _read_document(entry.name, dir_fd)
        except DocumentError as exc:
            errors.append(f"{relative}: {exc}")


def _markdown_targets(text: str) -> list[str]:
    content = HTML_COMMENT_RE.sub("", FENCED_CODE_RE.sub("", text))
    return [
        match.group("target").removeprefix("<").removesuffix(">")
        for match in LINK_RE.finditer(content)
    ]


def _is_external(target: str) -> bool:
    parsed = urlsplit(target)
    return parsed.scheme.lower() in EXTERNAL_SCHEMES or target.startswith("//")


def _resolved_target(source: Path, target: str) -> Path | None:
    if _is_external(target) or target.startswith("#"):
        return None
    path = unquote(urlsplit(target).path)
    if not path:
        return None
    resolved = (source.parent / path).resolve()
    if resolved.is_dir():
        resolved /= "README.md"
    return resolved


def check_markdown_links() -> tuple[list[str], int, int]:
    errors: list[str] = []
    local_links = 0
    try:
        docs_fd = _open_dir(DOCS_ROOT)
    except DocumentError as exc:
        return [f"{DOCS_ROOT.relative_to(REPO_ROOT)}: {exc}"], 0, 0
    try:
        documents = sorted(_walk_markdown(docs_fd, DOCS_ROOT, errors))
    finally:
        os.close(docs_fd)

    for source, text in documents:
        for target in _markdown_targets(text):
            resolved = _resolved_target(source, target)
            if resolved is None:
                continue
            local_links += 1
            try:
                resolved.relative_to(REPO_ROOT)
            except ValueError:
                errors.append(
                    f"{source.relative_to(REPO_ROOT)}: link escapes the repository: {target}"
                )
                continue
            if not resolved.is_file():
                errors.append(
                    f"{source.relative_to(REPO_ROOT)}: missing local target: {target}"
                )

    return errors, len(documents), local_links


def check_sidebar() -> list[str]:
    try:
        sidebar_text = _read_docs_file("_sidebar.md")
    except DocumentError as exc:
        return [f"docs/_sidebar.md: {exc}"]
    targets = [
        target
        for target in _markdown_targets(sidebar_text)
        if not _is_external(target) and not target.startswith("#")
    ]
    errors = [
        f"docs/_sidebar.md: required route is missing: {route}"
        for route in sorted(REQUIRED_SIDEBAR_ROUTES - set(targets))
    ]
    for route, count in sorted(Counter(targets).items()):
        if count > 1:
            errors.append(f"docs/_sidebar.md: route appears {count} times: {route}")
    return errors


def check_site_assets() -> list[str]:
    errors: list[str] = []
    index = DOCS_ROOT / "index.html"
    try:
        index_text = _read_docs_file("index.html")
    except DocumentError as exc:
        return [f"docs/index.html: {exc}"]
    parser = _LocalAssetParser()
    parser.feed(index_text)
    for target in parser.assets:
        resolved = _resolved_target(index, target)
        if resolved is not None and not resolved.is_file():
            errors.append(f"docs/index.html: missing local asset: {target}")

    for snippet in sorted(REQUIRED_DOCSIFY_CONFIG):
        if snippet not in index_text:
            errors.append(
                "docs/index.html: missing project-path-safe Docsify configuration: "
                f"{snippet}"
            )

    if not (DOCS_ROOT / "_404.md").is_file():
        errors.append("docs/_404.md: required Docsify not-found page is missing")
    return errors


def main() -> int:
    link_errors, markdown_files, local_links = check_markdown_links()
    errors = link_errors + check_sidebar() + check_site_assets()
    if errors:
        print("Documentation integrity checks failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1

    print(
        "Documentation integrity checks passed "
        f"({markdown_files} Markdown files, {local_links} local links)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
