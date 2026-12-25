"""Source hashing for container rebuild triggers.

Deliberately free of CDK imports so it stays unit-testable without
aws-cdk-lib (see tests/test_runtime_image_tag.py).
"""

import errno
import hashlib
import os
import stat

# Per-file read cap. Source files are far smaller; anything past this is a
# build artifact or a non-file that would stall synthesis.
MAX_HASH_BYTES = 1024 * 1024

_EXCLUDED_SUFFIXES = (".pyc", ".log", ".DS_Store")

# O_NOFOLLOW makes the open itself refuse a symlink swapped in after lstat;
# O_NONBLOCK keeps a FIFO from blocking the open before fstat rejects it.
_OPEN_FLAGS = (
    os.O_RDONLY
    | os.O_NOFOLLOW
    | os.O_NONBLOCK
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
)


class SourceHashError(Exception):
    """The source tree holds something that must not be hashed."""


# Directories/extensions excluded from source hash computation
HASH_EXCLUDES = {
    "node_modules",
    "__pycache__",
    ".git",
    ".venv",
    ".next",
    ".terraform",
    ".DS_Store",
    ".pyc",
    ".log",
    ".egg-info",
    "dist",
    "build",
    "cdk.out",
}


def _refuse_symlink(name: str, dir_fd: int, rel: str) -> None:
    if stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode):
        raise SourceHashError(
            f"refusing to hash symbolic link {rel!r}: commit the file itself"
        )


def _hash_regular_file(name: str, dir_fd: int, rel: str) -> str:
    try:
        fd = os.open(name, _OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SourceHashError(
                f"refusing to hash symbolic link {rel!r}: commit the file itself"
            ) from exc
        raise
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise SourceHashError(f"refusing to hash non-regular file {rel!r}")
        if st.st_size > MAX_HASH_BYTES:
            raise SourceHashError(
                f"refusing to hash {rel!r}: {st.st_size} bytes exceeds the "
                f"{MAX_HASH_BYTES}-byte limit for source files"
            )
        h = hashlib.sha256()
        h.update(rel.encode())
        remaining = MAX_HASH_BYTES
        while True:
            chunk = f.read(min(8192, remaining + 1))
            if not chunk:
                break
            if len(chunk) > remaining:
                raise SourceHashError(
                    f"refusing to hash {rel!r}: grew past the "
                    f"{MAX_HASH_BYTES}-byte limit for source files"
                )
            remaining -= len(chunk)
            h.update(chunk)
        return h.hexdigest()


def compute_source_hash(source_path: str) -> str:
    """Stable SHA-256 over all source files, excluding non-source artifacts.

    Only regular files up to MAX_HASH_BYTES are read. Symbolic links anywhere
    in the walked tree raise SourceHashError instead of being followed.
    """
    if not os.path.isdir(source_path):
        return "placeholder"
    if os.path.islink(source_path):
        raise SourceHashError(
            f"refusing to hash {source_path!r}: source directory is a symbolic link"
        )
    file_hashes = []
    # fwalk hands back a directory fd, so every lstat/open below is relative to
    # the directory actually being walked and never re-resolves the full path.
    for root, dirs, files, root_fd in os.fwalk(source_path, follow_symlinks=False):
        # Prune excluded directories in-place
        dirs[:] = [d for d in sorted(dirs) if d not in HASH_EXCLUDES]
        for dname in dirs:
            rel = os.path.relpath(os.path.join(root, dname), source_path)
            _refuse_symlink(dname, root_fd, rel)
        for fname in sorted(files):
            rel = os.path.relpath(os.path.join(root, fname), source_path)
            _refuse_symlink(fname, root_fd, rel)
            if fname.endswith(_EXCLUDED_SUFFIXES):
                continue
            file_hashes.append(_hash_regular_file(fname, root_fd, rel))
    if not file_hashes:
        return "empty"
    combined = hashlib.sha256("".join(file_hashes).encode())
    return combined.hexdigest()[:16]


def component_image_tag(source_path: str, dockerfile_pattern: str = "") -> str:
    """Image tag / rebuild trigger: source content hash + the selected pattern.

    dockerfile_pattern selects WHICH Dockerfile is built out of the shared
    agent-code/ tree, so it has to be part of the tag. Hashing only file
    contents makes every pattern collide on one tag: switching agent_pattern
    leaves the trigger property unchanged (no CodeBuild run) and the runtime
    keeps serving the previously built pattern's image.
    """
    digest = compute_source_hash(source_path)
    if dockerfile_pattern:
        digest = hashlib.sha256(f"{digest}:{dockerfile_pattern}".encode()).hexdigest()[
            :16
        ]
    return digest
