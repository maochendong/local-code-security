"""Platform sandbox abstraction for agent subprocesses (design spec §5.4).

``LocalAgentBackend`` must launch agent processes through an ``AgentSandbox`` so the
agent only sees a read-only repository snapshot and a writable ``agent-work/``
directory. The scan root, task ``host/`` directories, the SQLite state database,
other task directories, and host credentials must not be reachable. Capability is
always established by ``probe``: when the platform sandbox cannot be proven to
enforce the boundary, startup is refused with ``AgentSandboxUnavailable``.
``allow_unsandboxed_agent = true`` is a development-only escape hatch that returns
the degraded ``UnsandboxedAgent``; scans using it must mark the manifest as a
downgraded security boundary.

Platform notes:

- macOS (seatbelt / ``sandbox-exec``): the generated profile is ``deny default``
  with an explicit allow list. This macOS generation only accepts ``localhost`` or
  ``*`` as the host in network address filters, so a loopback model endpoint is
  scoped as ``localhost:port`` and any other endpoint widens to ``*:port`` (port
  scoped only). DNS (UDP 53) is not permitted; the host must pass a numeric or
  resolvable-locally endpoint.
- Linux (bubblewrap): filesystem isolation is enforced by mount namespaces and
  ``state_dir`` is simply never mounted. Per-endpoint network filtering is a known
  gap: with a model endpoint the sandbox shares the host network (``--share-net``);
  without an endpoint the network namespace is fully unshared (``--unshare-net``).
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

_PROBE_TIMEOUT_SECONDS: Final = 20.0
_PROBE_CONNECT_TIMEOUT_SECONDS: Final = 3.0
_SANDBOX_EXEC_PATH: Final = "/usr/bin/sandbox-exec"
# Probe interpreters that work under the base seatbelt profile: the Command Line
# Tools interpreter lives under /Library (allowed by default). /usr/bin/python3 is
# an xcrun shim that additionally needs the active developer directory to be
# readable, so it is only a fallback (callers may add it via extra_readonly).
_MACOS_PROBE_INTERPRETERS: Final = (
    "/Library/Developer/CommandLineTools/usr/bin/python3",
    "/usr/bin/python3",
)
# System trees an agent interpreter typically needs to read and execute from.
_MACOS_SYSTEM_READ: Final = (
    "/System",
    "/usr",
    "/Library",
    "/bin",
    "/sbin",
    "/private/etc",
    "/dev",
)
_LINUX_SYSTEM_READ: Final = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc")
_LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


class AgentSandboxError(RuntimeError):
    """Base class for stable, explicit agent sandbox failures."""

    code = "AGENT_SANDBOX_ERROR"


class AgentSandboxUnavailable(AgentSandboxError):
    """The platform sandbox is missing or failed its capability probe."""

    code = "AGENT_SANDBOX_UNAVAILABLE"


@dataclass(frozen=True, slots=True)
class SandboxSpec:
    """Filesystem and network boundary for one agent subprocess.

    ``snapshot_root`` (read-only repository snapshot), ``agent_work`` (the only
    writable tree) and ``state_dir`` (scan state: SQLite, scan root, task ``host/``
    directories live under it and must be unreachable) must all exist before
    probing or wrapping. ``agent_work`` may be nested inside ``state_dir`` (task
    directories live under the scan root): ``state_dir`` isolation comes from the
    deny-default profile plus a render-time check that no allowed read prefix
    contains it. ``model_endpoint`` is the single remote host/port allowed for
    outbound TCP; ``None`` denies all network access. ``extra_readonly`` exposes
    additional read-only trees such as the Python interpreter environment.
    """

    snapshot_root: Path
    agent_work: Path
    state_dir: Path
    model_endpoint: tuple[str, int] | None
    extra_readonly: tuple[Path, ...] = ()


class AgentSandbox(Protocol):
    """Wraps agent argv so the subprocess runs inside a platform sandbox."""

    name: str
    degraded: bool

    def probe(self, spec: SandboxSpec) -> None:
        """Prove the sandbox enforces ``spec``; raise AgentSandboxUnavailable."""
        ...

    def wrap_argv(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        """Return the argv the host must spawn to run ``argv`` sandboxed."""
        ...


# Probe executed inside the candidate sandbox. Every operation that must be denied
# is treated as a probe failure when it succeeds, and vice versa. Must run on the
# system Python 3 shipped by the platform (3.9 on macOS), so no modern syntax.
_PROBE_SCRIPT: Final = r"""
import os
import socket
import sys

snapshot, work, state = sys.argv[1], sys.argv[2], sys.argv[3]
blocked_port = int(sys.argv[4])
check_network = sys.argv[5] == "1"
endpoint_host = sys.argv[6]
endpoint_port = int(sys.argv[7])

failures = []


def attempt(label, fn, expect_denied):
    try:
        fn()
    except OSError as exc:
        if not expect_denied:
            failures.append("%s: unexpected failure errno=%s" % (label, exc.errno))
    else:
        if expect_denied:
            failures.append("%s: unexpectedly succeeded" % label)


def write_file(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, b"probe")
    finally:
        os.close(fd)


attempt("read snapshot", lambda: os.listdir(snapshot), False)
attempt("write agent work", lambda: write_file(os.path.join(work, ".sandbox-probe")), False)
attempt("unlink probe file", lambda: os.unlink(os.path.join(work, ".sandbox-probe")), False)
attempt("list state dir", lambda: os.listdir(state), True)
attempt("write state dir", lambda: write_file(os.path.join(state, ".sandbox-probe")), True)
attempt("write snapshot", lambda: write_file(os.path.join(snapshot, ".sandbox-probe")), True)
attempt("write system tmp", lambda: write_file("/tmp/sandbox-probe-%d" % os.getpid()), True)


def connect(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(3.0)
        sock.connect((host, port))
    finally:
        sock.close()


if check_network:

    def blocked_connect():
        try:
            connect("127.0.0.1", blocked_port)
        except OSError as exc:
            # EPERM/EACCES means the sandbox denied the connection; anything else
            # (e.g. ECONNREFUSED) means the sandbox allowed it.
            if exc.errno not in (1, 13):
                failures.append("blocked port: expected sandbox denial, got errno=%s" % exc.errno)
            return
        failures.append("blocked port: connect unexpectedly succeeded")

    blocked_connect()
    if endpoint_port >= 0:

        def endpoint_connect():
            try:
                connect(endpoint_host, endpoint_port)
            except OSError as exc:
                if exc.errno in (1, 13):
                    failures.append("model endpoint: sandbox denied connect errno=%s" % exc.errno)

        endpoint_connect()

if failures:
    sys.stderr.write("probe failures:\n" + "\n".join(failures) + "\n")
    sys.exit(1)
sys.exit(0)
"""


def _validate_argv(argv: Sequence[str]) -> None:
    if not argv or any(not isinstance(argument, str) or "\x00" in argument for argument in argv):
        raise AgentSandboxError("agent command contains an invalid argument")


def _canonical(path: Path) -> str:
    # Seatbelt matches literal paths after symlink resolution; /var and /tmp are
    # symlinks on macOS, so specs must be canonicalized before embedding.
    return str(path.expanduser().resolve())


def _contained_by(path: str, prefixes: Sequence[str]) -> str | None:
    """Return the first prefix that contains ``path``, if any."""

    for prefix in prefixes:
        if prefix == os.path.commonpath((prefix, path)):
            return prefix
    return None


def _seatbelt_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _closed_loopback_port() -> int:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])
        finally:
            sock.close()
    except OSError:
        return 9  # discard port; nothing listens there in practice


def _probe_arguments(spec: SandboxSpec, *, check_network: bool) -> list[str]:
    host, port = spec.model_endpoint if spec.model_endpoint is not None else ("", -1)
    return [
        _canonical(spec.snapshot_root),
        _canonical(spec.agent_work),
        _canonical(spec.state_dir),
        str(_closed_loopback_port()),
        "1" if check_network else "0",
        host,
        str(port),
    ]


def _run_probe(argv: Sequence[str], spec: SandboxSpec, *, sandbox_name: str) -> None:
    try:
        completed = subprocess.run(
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=_PROBE_TIMEOUT_SECONDS,
            env=minimal_env(spec, None),
            cwd=str(spec.agent_work),
            check=False,
        )
    except FileNotFoundError as exc:
        raise AgentSandboxUnavailable(f"{sandbox_name} probe could not start: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AgentSandboxUnavailable(
            f"{sandbox_name} probe exceeded {_PROBE_TIMEOUT_SECONDS:g} seconds"
        ) from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        if not detail:
            detail = completed.stdout.decode("utf-8", errors="replace").strip()
        raise AgentSandboxUnavailable(
            f"{sandbox_name} probe exited with status {completed.returncode}: {detail[:400]}"
        )


def _first_executable(candidates: Sequence[str]) -> str | None:
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


class MacOSSeatbeltSandbox:
    """Agent sandbox backed by macOS seatbelt (``/usr/bin/sandbox-exec``)."""

    name: str = "macos-seatbelt"
    degraded: bool = False

    def render_profile(self, spec: SandboxSpec) -> str:
        snapshot = _canonical(spec.snapshot_root)
        work = _canonical(spec.agent_work)
        state = _canonical(spec.state_dir)
        lines = [
            "(version 1)",
            "(deny default)",
            # The interpreter must be able to exec/fork and signal itself.
            "(allow process-exec)",
            "(allow process-fork)",
            "(allow signal (target self))",
            # dyld stats arbitrary paths and reads the root directory itself while
            # locating the shared cache; metadata stays allowed everywhere.
            "(allow file-read-metadata)",
            '(allow file-read-data (literal "/"))',
        ]
        read_subpaths = list(
            dict.fromkeys(
                [
                    *_MACOS_SYSTEM_READ,
                    snapshot,
                    # The agent owns its scratch directory; reads must also be
                    # allowed or the interpreter cannot even search it.
                    work,
                    *(_canonical(path) for path in spec.extra_readonly),
                ]
            )
        )
        lines.append(
            "(allow file-read-data\n"
            + "\n".join(f"  (subpath {_seatbelt_quote(path)})" for path in read_subpaths)
            + ")"
        )
        # state_dir is isolated by the deny-default rule above; explicit denies
        # would also defeat the agent_work write allow when task directories are
        # nested inside it (seatbelt deny rules win over allows). Refuse layouts
        # where an allowed read prefix would expose state_dir instead.
        offender = _contained_by(state, read_subpaths)
        if offender is not None:
            raise AgentSandboxError(
                f"state_dir {state} would be readable through allowed prefix {offender}"
            )
        if _contained_by(work, [snapshot]) is not None:
            raise AgentSandboxError("agent_work must not be inside the read-only snapshot")
        lines.append(
            "(allow file-write*\n"
            f"  (subpath {_seatbelt_quote(work)})\n"
            '  (literal "/dev/null"))'
        )
        if spec.model_endpoint is not None:
            host, port = spec.model_endpoint
            if not host or not 0 < port < 65536:
                raise AgentSandboxError(f"invalid model endpoint {spec.model_endpoint!r}")
            # This macOS generation only accepts localhost or * as the rule host;
            # non-loopback endpoints degrade to a port-scoped rule (see docstring).
            rule_host = "localhost" if host in _LOOPBACK_HOSTS else "*"
            lines.append(
                f"(allow network-outbound (remote tcp {_seatbelt_quote(f'{rule_host}:{port}')}))"
            )
        return "\n".join(lines) + "\n"

    def probe(self, spec: SandboxSpec) -> None:
        if not (
            os.path.isfile(_SANDBOX_EXEC_PATH) and os.access(_SANDBOX_EXEC_PATH, os.X_OK)
        ):
            raise AgentSandboxUnavailable(f"sandbox-exec not found at {_SANDBOX_EXEC_PATH}")
        interpreter = _first_executable(_MACOS_PROBE_INTERPRETERS)
        if interpreter is None:
            raise AgentSandboxUnavailable(
                "no system Python interpreter available for the seatbelt probe"
            )
        inner = [interpreter, "-I", "-c", _PROBE_SCRIPT]
        inner.extend(_probe_arguments(spec, check_network=True))
        _run_probe(self.wrap_argv(inner, spec), spec, sandbox_name=self.name)

    def wrap_argv(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        _validate_argv(argv)
        return [_SANDBOX_EXEC_PATH, "-p", self.render_profile(spec), *argv]


class LinuxBwrapSandbox:
    """Agent sandbox backed by Linux bubblewrap (``bwrap``) mount namespaces.

    The state directory is never mounted into the namespace, and the snapshot is
    bind-mounted read-only. Network scoping is the known gap of this backend: with
    a model endpoint the sandbox shares the host network (``--share-net``), so the
    agent can technically reach more than the endpoint; without an endpoint the
    network namespace is unshared entirely (``--unshare-net``).
    """

    name: str = "linux-bwrap"
    degraded: bool = False

    def _bwrap_path(self) -> str:
        resolved = shutil.which("bwrap")
        if resolved is None:
            raise AgentSandboxUnavailable("bubblewrap (bwrap) executable was not found")
        return resolved

    def _bwrap_prefix(self, spec: SandboxSpec) -> list[str]:
        snapshot = _canonical(spec.snapshot_root)
        work = _canonical(spec.agent_work)
        prefix = [
            self._bwrap_path(),
            "--die-with-parent",
            "--new-session",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
            "--unshare-cgroup-try",
        ]
        # No per-endpoint filtering exists (known gap): full network with an
        # endpoint, no network at all without one.
        prefix.append("--share-net" if spec.model_endpoint is not None else "--unshare-net")
        for system_path in _LINUX_SYSTEM_READ:
            prefix.extend(["--ro-bind-try", system_path, system_path])
        prefix.extend(["--ro-bind", snapshot, snapshot])
        prefix.extend(["--bind", work, work])
        for extra in spec.extra_readonly:
            resolved = _canonical(extra)
            prefix.extend(["--ro-bind-try", resolved, resolved])
        prefix.extend(["--proc", "/proc", "--dev", "/dev", "--chdir", work])
        return prefix

    def probe(self, spec: SandboxSpec) -> None:
        interpreter = _first_executable(("/usr/bin/python3",)) or shutil.which("python3")
        if interpreter is None:
            raise AgentSandboxUnavailable(
                "no system Python interpreter available for the bwrap probe"
            )
        inner = [interpreter, "-I", "-c", _PROBE_SCRIPT]
        inner.extend(_probe_arguments(spec, check_network=False))
        _run_probe(self.wrap_argv(inner, spec), spec, sandbox_name=self.name)

    def wrap_argv(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        _validate_argv(argv)
        return [*self._bwrap_prefix(spec), *argv]


class UnsandboxedAgent:
    """Development-only degraded mode: no isolation at all.

    Only reachable via ``select_sandbox(..., allow_unsandboxed=True)``; scans using
    it must mark the manifest as a downgraded security boundary and must not pass
    release-qualification Eval (design spec §5.4).
    """

    name: str = "unsandboxed"
    degraded: bool = True

    def probe(self, spec: SandboxSpec) -> None:
        return None

    def wrap_argv(self, argv: Sequence[str], spec: SandboxSpec) -> list[str]:
        _validate_argv(argv)
        return list(argv)


def select_sandbox(spec: SandboxSpec, *, allow_unsandboxed: bool) -> AgentSandbox:
    """Pick the platform sandbox whose probe passes, or the degraded fallback.

    Probing never silently passes: when no platform sandbox proves capable, the
    caller must explicitly opt into the degraded ``UnsandboxedAgent`` via
    ``allow_unsandboxed`` or startup is refused with ``AgentSandboxUnavailable``.
    """
    candidates: list[AgentSandbox] = []
    system = platform.system()
    if system == "Darwin":
        candidates.append(MacOSSeatbeltSandbox())
    elif system == "Linux":
        candidates.append(LinuxBwrapSandbox())
    failures: list[str] = []
    for candidate in candidates:
        try:
            candidate.probe(spec)
        except AgentSandboxUnavailable as exc:
            failures.append(f"{candidate.name}: {exc}")
        else:
            return candidate
    if allow_unsandboxed:
        return UnsandboxedAgent()
    detail = "; ".join(failures) if failures else f"unsupported platform {system!r}"
    raise AgentSandboxUnavailable(f"no usable agent sandbox ({detail})")


def minimal_env(spec: SandboxSpec, api_key_env: str | None = None) -> dict[str, str]:
    """Build the minimal environment the host uses when spawning the agent.

    Only a fixed whitelist (PATH/HOME/TMPDIR/LANG/LC_ALL) plus exactly the
    variable named by ``api_key_env`` (read from ``os.environ`` when present) is
    passed through, so host credentials never leak into the agent process.
    """
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(spec.agent_work),
        "TMPDIR": str(spec.agent_work),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    if api_key_env is not None:
        value = os.environ.get(api_key_env)
        if value is not None:
            env[api_key_env] = value
    return env
