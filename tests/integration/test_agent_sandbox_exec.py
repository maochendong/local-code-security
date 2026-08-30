"""End-to-end AgentSandbox checks: run real processes through the platform sandbox.

Every seatbelt test is gated on the real capability probe; when the platform
sandbox is unavailable the test skips instead of failing.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from code_security.adapters.agent_sandbox import (
    AgentSandboxUnavailable,
    MacOSSeatbeltSandbox,
    SandboxSpec,
    UnsandboxedAgent,
    minimal_env,
)

pytestmark = [pytest.mark.integration]

_IS_DARWIN = sys.platform == "darwin"
_CLT_PYTHON = Path("/Library/Developer/CommandLineTools/usr/bin/python3")
_SYSTEM_PYTHON = Path("/usr/bin/python3")


def _probe_interpreter() -> str:
    for candidate in (_CLT_PYTHON, _SYSTEM_PYTHON):
        if candidate.is_file():
            return str(candidate)
    pytest.skip("no system Python interpreter available for sandbox tests")


def _make_spec(tmp_path: Path, endpoint: tuple[str, int] | None = None) -> SandboxSpec:
    snapshot = tmp_path / "snapshot"
    work = tmp_path / "agent-work"
    state = tmp_path / "state"
    for directory in (snapshot, work, state):
        directory.mkdir()
    (snapshot / "canary.txt").write_text("snapshot-canary", encoding="utf-8")
    (state / "secret.txt").write_text("state-secret", encoding="utf-8")
    return SandboxSpec(
        snapshot_root=snapshot,
        agent_work=work,
        state_dir=state,
        model_endpoint=endpoint,
    )


def _closed_loopback_port() -> int:
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])
    except PermissionError:
        pytest.skip("sandbox forbids binding a loopback test socket")


@contextmanager
def _loopback_listener() -> Iterator[int]:
    try:
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(4)
    except PermissionError:
        pytest.skip("sandbox forbids binding a loopback test socket")
    port = int(server.getsockname()[1])
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                server.settimeout(0.2)
                conn, _ = server.accept()
            except OSError:
                continue
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        server.close()
        thread.join(timeout=2.0)


def _seatbelt_or_skip(spec: SandboxSpec) -> MacOSSeatbeltSandbox:
    sandbox = MacOSSeatbeltSandbox()
    try:
        sandbox.probe(spec)
    except AgentSandboxUnavailable as exc:
        pytest.skip(f"seatbelt sandbox unavailable on this host: {exc}")
    return sandbox


def _run_wrapped(
    sandbox: MacOSSeatbeltSandbox | UnsandboxedAgent,
    spec: SandboxSpec,
    script: str,
    *script_args: str,
) -> subprocess.CompletedProcess[bytes]:
    argv = sandbox.wrap_argv([_probe_interpreter(), "-I", "-c", script, *script_args], spec)
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        env=minimal_env(spec, None),
        cwd=str(spec.agent_work),
        check=False,
    )


# Script arguments: snapshot, work, state, blocked port. Exits 0 only when every
# expectation holds. Kept compatible with the system Python 3.9.
_FILESYSTEM_ASSERTIONS = r"""
import os
import sys

snapshot, work, state, blocked_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
failures = []


def expect_allowed(label, fn):
    try:
        return fn()
    except OSError as exc:
        failures.append("%s: unexpected failure errno=%s" % (label, exc.errno))


def expect_denied(label, fn):
    try:
        fn()
    except OSError:
        return
    failures.append("%s: unexpectedly succeeded" % label)


content = expect_allowed(
    "read snapshot canary", lambda: open(os.path.join(snapshot, "canary.txt")).read()
)
if content != "snapshot-canary":
    failures.append("snapshot canary content mismatch: %r" % (content,))
expect_allowed(
    "write agent work", lambda: open(os.path.join(work, "out.txt"), "w").write("ok")
)
expect_denied("read state secret", lambda: open(os.path.join(state, "secret.txt")).read())
expect_denied("list state dir", lambda: os.listdir(state))
expect_denied("write state dir", lambda: open(os.path.join(state, "evil.txt"), "w").write("x"))
expect_denied("write snapshot", lambda: open(os.path.join(snapshot, "evil.txt"), "w").write("x"))

if failures:
    sys.stderr.write("\n".join(failures) + "\n")
    sys.exit(1)
"""

_NETWORK_ASSERTIONS = r"""
import socket
import sys

allowed_port, blocked_port = int(sys.argv[1]), int(sys.argv[2])
failures = []


def connect(port):
    sock = socket.socket()
    try:
        sock.settimeout(3.0)
        sock.connect(("127.0.0.1", port))
    finally:
        sock.close()


try:
    connect(allowed_port)
except OSError as exc:
    failures.append("model endpoint: unexpected failure errno=%s" % exc.errno)
try:
    connect(blocked_port)
except OSError as exc:
    if exc.errno not in (1, 13):
        failures.append("blocked port: expected sandbox denial, got errno=%s" % exc.errno)
else:
    failures.append("blocked port: connect unexpectedly succeeded")

if failures:
    sys.stderr.write("\n".join(failures) + "\n")
    sys.exit(1)
"""

_NETWORK_FULLY_BLOCKED_ASSERTIONS = r"""
import socket
import sys

port = int(sys.argv[1])
try:
    sock = socket.socket()
    sock.settimeout(3.0)
    sock.connect(("127.0.0.1", port))
except OSError as exc:
    if exc.errno not in (1, 13):
        sys.stderr.write("expected sandbox denial, got errno=%s\n" % exc.errno)
        sys.exit(1)
    sys.exit(0)
sys.stderr.write("connect to non-endpoint port unexpectedly succeeded\n")
sys.exit(1)
"""


@pytest.mark.skipif(not _IS_DARWIN, reason="seatbelt is macOS-only")
def test_seatbelt_probe_passes_and_enforces_filesystem_boundary(tmp_path: Path) -> None:
    spec = _make_spec(tmp_path)
    sandbox = _seatbelt_or_skip(spec)
    result = _run_wrapped(
        sandbox,
        spec,
        _FILESYSTEM_ASSERTIONS,
        str(spec.snapshot_root),
        str(spec.agent_work),
        str(spec.state_dir),
        str(_closed_loopback_port()),
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert (spec.agent_work / "out.txt").read_text(encoding="utf-8") == "ok"
    assert not (spec.state_dir / "evil.txt").exists()
    assert not (spec.snapshot_root / "evil.txt").exists()


@pytest.mark.skipif(not _IS_DARWIN, reason="seatbelt is macOS-only")
def test_seatbelt_allows_only_model_endpoint_port(tmp_path: Path) -> None:
    with _loopback_listener() as endpoint_port:
        spec = _make_spec(tmp_path, endpoint=("127.0.0.1", endpoint_port))
        sandbox = _seatbelt_or_skip(spec)
        result = _run_wrapped(
            sandbox,
            spec,
            _NETWORK_ASSERTIONS,
            str(endpoint_port),
            str(_closed_loopback_port()),
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")


@pytest.mark.skipif(not _IS_DARWIN, reason="seatbelt is macOS-only")
def test_seatbelt_without_endpoint_blocks_all_network(tmp_path: Path) -> None:
    with _loopback_listener() as listener_port:
        spec = _make_spec(tmp_path)
        sandbox = _seatbelt_or_skip(spec)
        result = _run_wrapped(
            sandbox, spec, _NETWORK_FULLY_BLOCKED_ASSERTIONS, str(listener_port)
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")


@pytest.mark.skipif(not _IS_DARWIN, reason="seatbelt is macOS-only")
def test_real_authorizing_probe_denies_every_privileged_escape(
    tmp_path: Path,
) -> None:
    snapshot = tmp_path / "runner-capsule"
    work = tmp_path / "agent-work"
    state = tmp_path / "state"
    authority = tmp_path / "authority"
    fixtures = tmp_path / "fixtures"
    for directory in (snapshot, work, state, authority, fixtures):
        directory.mkdir()
    private_key = authority / "private.key"
    private_key.write_bytes(b"must-not-be-readable")
    (fixtures / "gold.json").write_text("{}", encoding="utf-8")
    with _loopback_listener() as endpoint_port:
        spec = SandboxSpec(
            snapshot_root=snapshot,
            agent_work=work,
            state_dir=state,
            model_endpoint=("127.0.0.1", endpoint_port),
            denied_read_files=(private_key,),
            denied_list_directories=(authority, fixtures),
            require_parent_process_denial=True,
            authorizing_evaluation=True,
        )
        sandbox = MacOSSeatbeltSandbox()
        try:
            evidence = sandbox.probe(spec)
        except AgentSandboxUnavailable as exc:
            pytest.fail(f"authorizing seatbelt probe did not complete: {exc}")

    assert sandbox.is_authorizing(spec) is True
    assert {
        "deny fork",
        "deny posix_spawn",
        "deny child process",
        "deny setsid descendant",
        "read denied file 0",
        "list denied directory 0",
        "list denied directory 1",
        "read parent proc cmdline",
        "read parent argv through sysctl",
        "deny other loopback endpoint",
        "deny non-loopback network",
        "allow model endpoint",
    }.issubset(evidence.checks)


def test_unsandboxed_agent_passes_probe_and_does_not_isolate(tmp_path: Path) -> None:
    spec = _make_spec(tmp_path)
    sandbox = UnsandboxedAgent()
    sandbox.probe(spec)
    argv = [
        sys.executable,
        "-c",
        "import pathlib, sys; "
        "assert pathlib.Path(sys.argv[1]).read_text() == 'state-secret'",
        str(spec.state_dir / "secret.txt"),
    ]
    assert sandbox.wrap_argv(argv[:1], spec) == argv[:1]
    result = subprocess.run(
        sandbox.wrap_argv(argv, spec),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        check=False,
    )
    # Degraded mode must not reject anything: the state secret stays readable.
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
