"""Another local user must not read the monitor's status file through the console.

The poll file is mode 0600. The EBA console and the documented static server
both run as the owner and serve dashboard/public. These tests fail while a
loopback request for that file, under any path the static handler maps to it,
returns the deployment map.
"""

from __future__ import annotations

import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

os.environ.setdefault("AWS_REGION", "us-east-1")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from dashboard.monitor import (
    OUTPUT,
    SAFE_SSM_PARAMETERS,
    safe_stack_outputs,
    write_status,
)
from dashboard.server import (
    EbaConsoleHandler,
    ThreadingHTTPServer,
)

WEB_ROOT = REPO / "dashboard" / "public"

# Placeholders only. They identify which deployment fields came back.
ACCOUNT = "acct-marker-210987654321"
GATEWAY_URL = "https://gw-url-marker.example.invalid/placeholder"
RUNTIME_ARN = "runtime-arn-marker"
APP_CLIENT_ID = "cognito-app-client-marker"
WEB_CLIENT_ID = "cognito-web-client-marker"
M2M_CLIENT_ID = "cognito-m2m-client-marker"
MEMORY_ID = "memory-id-marker"
MARKERS = (
    ACCOUNT,
    GATEWAY_URL,
    RUNTIME_ARN,
    APP_CLIENT_ID,
    WEB_CLIENT_ID,
    M2M_CLIENT_ID,
    MEMORY_ID,
)

# Every request target that http.server.SimpleHTTPRequestHandler maps onto
# the poll file. A check of the raw path alone does not cover this list.
LEAKING_PATHS = (
    "/status.json",
    "/status.json?t=1",
    "/./status.json",
    "/%2e/status.json",
    "/%2e%2e/status.json",
    "/%73tatus.json",
    "/status%2ejson",
    "//status.json",
    "/foo/../status.json",
)

_OTHER_USER_CLIENT = r"""
import os, socket, sys
port = int(sys.argv[1])
path = sys.argv[2]
file_path = sys.argv[3]
try:
    open(file_path, "rb").read(1)
    direct = "readable"
except PermissionError:
    direct = "denied"
except OSError as exc:
    direct = "oserror:%s:%s" % (type(exc).__name__, exc.errno)
sock = socket.create_connection(("127.0.0.1", port), timeout=5)
host = "127.0.0.1:%s" % port
request = (
    "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)
).encode("ascii")
sock.sendall(request)
chunks = []
while True:
    chunk = sock.recv(65536)
    if not chunk:
        break
    chunks.append(chunk)
sock.close()
sys.stdout.buffer.write(b"%s %s\n" % (direct.encode(), str(os.getuid()).encode()))
sys.stdout.buffer.write(b"".join(chunks))
"""


def _poll_document() -> dict:
    """The same allow-listed fields the monitor serializes into status.json."""
    return {
        "available": True,
        "account": ACCOUNT,
        "stacks": {
            "sample-gateway": {
                "outputs": safe_stack_outputs(
                    "gateway",
                    [
                        {"OutputKey": "GatewayUrl", "OutputValue": GATEWAY_URL},
                        {"OutputKey": "GatewayArn", "OutputValue": GATEWAY_URL},
                    ],
                )
            },
            "sample-runtime-orchestrator": {
                "outputs": safe_stack_outputs(
                    "runtime-orchestrator",
                    [{"OutputKey": "RuntimeArn", "OutputValue": RUNTIME_ARN}],
                )
            },
            "sample-auth": {
                "outputs": safe_stack_outputs(
                    "auth",
                    [
                        {"OutputKey": "AppClientId", "OutputValue": APP_CLIENT_ID},
                        {"OutputKey": "WebClientId", "OutputValue": WEB_CLIENT_ID},
                        {"OutputKey": "M2MClientId", "OutputValue": M2M_CLIENT_ID},
                    ],
                )
            },
            "sample-memory": {
                "outputs": safe_stack_outputs(
                    "memory",
                    [{"OutputKey": "MemoryId", "OutputValue": MEMORY_ID}],
                )
            },
        },
        "ssm_parameters": {
            name: value
            for name, value in {
                "gateway/url": GATEWAY_URL,
                "auth/app-client-id": APP_CLIENT_ID,
                "auth/web-client-id": WEB_CLIENT_ID,
                "auth/m2m-client-id": M2M_CLIENT_ID,
                "memory/memory-id": MEMORY_ID,
                "runtimes/orchestrator/arn": RUNTIME_ARN,
            }.items()
            if name in SAFE_SSM_PARAMETERS
        },
    }


@pytest.fixture
def owner_only_status_file():
    destination = Path(OUTPUT)
    previous = destination.read_bytes() if destination.exists() else None
    write_status(destination, _poll_document())
    try:
        yield destination
    finally:
        if previous is None:
            destination.unlink(missing_ok=True)
        else:
            destination.write_bytes(previous)


def _assert_owner_file_holds_the_map(path: Path) -> None:
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_text(encoding="utf-8")
    missing = [marker for marker in MARKERS if marker not in raw]
    assert missing == []


def _run_as_other_user(port: int, request_path: str, file_path: Path) -> bytes:
    completed = subprocess.run(
        [
            "sudo",
            "-n",
            "-u",
            "nobody",
            "--",
            sys.executable,
            "-c",
            _OTHER_USER_CLIENT,
            str(port),
            request_path,
            str(file_path),
        ],
        check=False,
        capture_output=True,
    )
    assert completed.returncode == 0, completed.stderr.decode(errors="replace")
    return completed.stdout


def _other_user_fetch(
    port: int, request_path: str, file_path: Path
) -> tuple[str, int, bytes]:
    last_error = b""
    for _ in range(25):
        try:
            raw = _run_as_other_user(port, request_path, file_path)
        except AssertionError as exc:
            last_error = str(exc).encode()
            time.sleep(0.05)
            continue
        header, _, response = raw.partition(b"\n")
        direct, _, uid = header.decode().partition(" ")
        if response.startswith(b"HTTP/"):
            return direct, int(uid), response
        last_error = response or header
        time.sleep(0.05)
    raise AssertionError(last_error.decode(errors="replace"))


def _markers_in(response: bytes) -> list[str]:
    return [marker for marker in MARKERS if marker.encode() in response]


def _assert_other_user_cannot_collect_the_map(
    port: int, file_path: Path, server_name: str
) -> None:
    owner_uid = file_path.stat().st_uid
    leaked: list[str] = []
    for request_path in LEAKING_PATHS:
        direct, uid, response = _other_user_fetch(port, request_path, file_path)
        assert direct == "denied", (server_name, request_path, direct, uid)
        assert uid != owner_uid
        found = _markers_in(response)
        if found:
            leaked.append(f"{server_name} {request_path}: {found}")
    assert leaked == []


@pytest.fixture
def console_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), EbaConsoleHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def documented_static_server():
    process = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-m",
            "http.server",
            "0",
            "--bind",
            "127.0.0.1",
            "-d",
            str(WEB_ROOT),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    port = None
    deadline = time.monotonic() + 5
    output = ""
    assert process.stdout is not None
    while time.monotonic() < deadline and port is None:
        line = process.stdout.readline()
        if not line:
            if process.poll() is not None:
                break
            time.sleep(0.05)
            continue
        output += line
        match = re.search(r"port (\d+)", line)
        if match:
            port = int(match.group(1))
    try:
        if port is None:
            process.kill()
            raise AssertionError(output or "static server did not bind")
        yield port
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()


def test_other_local_user_cannot_read_status_from_eba_console(
    owner_only_status_file, console_server
):
    _assert_owner_file_holds_the_map(owner_only_status_file)
    bound = socket.create_connection(("127.0.0.1", console_server), timeout=2)
    bound.close()
    _assert_other_user_cannot_collect_the_map(
        console_server,
        owner_only_status_file,
        "eba-console",
    )


def test_other_local_user_cannot_read_status_from_documented_static_server(
    owner_only_status_file, documented_static_server
):
    _assert_owner_file_holds_the_map(owner_only_status_file)
    _assert_other_user_cannot_collect_the_map(
        documented_static_server,
        owner_only_status_file,
        "http.server",
    )
