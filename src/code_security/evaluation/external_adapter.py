from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import threading
import time
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .harness import AgenticPolicyEventCounts, EvalHarnessError
from .phase_scorer import ExecutionTelemetry, PhaseScorerError
from .runner import (
    AgenticExecution,
    CapabilityExecution,
    EvalRunSpec,
    EvalTrialSpec,
    ScannerExecution,
    ScannerTask,
)
from .task_packets import FrozenTaskPacket

EXTERNAL_ADAPTER_PROTOCOL_VERSION: Final = "code-security-eval-adapter/v1"
EXTERNAL_ADAPTER_CONFIG_VERSION: Final = "eval-external-adapter-config-v1"
_KINDS: Final = frozenset({"core", "agentic", "scanner"})
_STATUSES: Final = frozenset(
    {"completed", "timed_out", "schema_error", "truncated", "failed"}
)
_BASE_ENV_NAMES: Final = (
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "TMPDIR",
    "TEMP",
    "TMP",
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


class ExternalAdapterProtocolError(ValueError):
    """An external evaluation adapter violated its local JSONL contract."""


@dataclass(frozen=True, slots=True)
class ExternalAdapterConfig:
    command: tuple[str, ...]
    cwd: Path
    env_allowlist: tuple[str, ...]
    timeout_seconds: float
    max_response_bytes: int
    max_stderr_bytes: int

    @classmethod
    def from_mapping(
        cls,
        value: Mapping[str, Any],
        *,
        base_dir: Path,
    ) -> ExternalAdapterConfig:
        _strict_keys(
            value,
            {
                "schemaVersion",
                "command",
                "cwd",
                "envAllowlist",
                "timeoutSeconds",
                "maxResponseBytes",
                "maxStderrBytes",
            },
            "external adapter config",
        )
        if value.get("schemaVersion") != EXTERNAL_ADAPTER_CONFIG_VERSION:
            raise ExternalAdapterProtocolError(
                "external adapter config schemaVersion is unsupported"
            )
        raw_command = value.get("command")
        if not isinstance(raw_command, list) or not raw_command:
            raise ExternalAdapterProtocolError(
                "external adapter command must be a non-empty array"
            )
        command = tuple(
            _text(part, f"external adapter command[{index}]")
            for index, part in enumerate(raw_command)
        )
        raw_cwd = value.get("cwd")
        if not isinstance(raw_cwd, str) or not raw_cwd:
            raise ExternalAdapterProtocolError(
                "external adapter cwd must be a non-empty path"
            )
        cwd_value = Path(raw_cwd).expanduser()
        unresolved_cwd = (
            cwd_value if cwd_value.is_absolute() else base_dir.expanduser() / cwd_value
        )
        _reject_symlink_components(unresolved_cwd, "external adapter cwd")
        cwd = unresolved_cwd.resolve()
        if not cwd.is_dir():
            raise ExternalAdapterProtocolError(
                "external adapter cwd must be a real directory"
            )
        raw_allowlist = value.get("envAllowlist")
        if not isinstance(raw_allowlist, list):
            raise ExternalAdapterProtocolError(
                "external adapter envAllowlist must be an array"
            )
        env_allowlist = tuple(
            _env_name(item, f"external adapter envAllowlist[{index}]")
            for index, item in enumerate(raw_allowlist)
        )
        if len(set(env_allowlist)) != len(env_allowlist):
            raise ExternalAdapterProtocolError(
                "external adapter envAllowlist must not contain duplicates"
            )
        timeout = _positive_number(
            value.get("timeoutSeconds"), "external adapter timeoutSeconds"
        )
        response_limit = _positive_integer(
            value.get("maxResponseBytes"), "external adapter maxResponseBytes"
        )
        stderr_limit = _positive_integer(
            value.get("maxStderrBytes"), "external adapter maxStderrBytes"
        )
        return cls(
            command,
            cwd,
            tuple(sorted(env_allowlist)),
            timeout,
            response_limit,
            stderr_limit,
        )

    @property
    def environment(self) -> dict[str, str]:
        names = {*_BASE_ENV_NAMES, *self.env_allowlist}
        environment = {
            name: os.environ[name]
            for name in sorted(names)
            if name in os.environ
        }
        environment.setdefault("PATH", os.defpath)
        return environment


@dataclass(frozen=True, slots=True)
class ExternalAdapterResponse:
    status: str
    predictions: Mapping[str, Any] | None
    candidate_set: Mapping[str, Any] | None
    policy: Mapping[str, Any] | None
    telemetry: ExecutionTelemetry
    request_id: str


@dataclass(slots=True)
class _BoundedCapture:
    limit: int
    data: bytearray
    overflow_event: threading.Event
    total: int = 0
    error: BaseException | None = None

    def read(self, stream: Any) -> None:
        try:
            while chunk := os.read(stream.fileno(), 8192):
                self.total += len(chunk)
                remaining = max(0, self.limit + 1 - len(self.data))
                if remaining:
                    self.data.extend(chunk[:remaining])
                if self.total > self.limit:
                    self.overflow_event.set()
        except (OSError, ValueError) as exc:
            self.error = exc
            self.overflow_event.set()

    @property
    def overflowed(self) -> bool:
        return self.total > self.limit


@dataclass(slots=True)
class _PayloadWriter:
    error: BaseException | None = None

    def write(self, stream: Any, payload: bytes) -> None:
        try:
            stream.write(payload)
            stream.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            self.error = exc
        finally:
            with suppress(OSError, ValueError):
                stream.close()


class ExternalJsonAdapter:
    def __init__(self, config: ExternalAdapterConfig) -> None:
        self._config = config

    def invoke(
        self,
        *,
        kind: str,
        run: Mapping[str, object],
        task: Mapping[str, object],
        trial: Mapping[str, object],
    ) -> ExternalAdapterResponse:
        if kind not in _KINDS:
            raise ExternalAdapterProtocolError("external adapter request kind is invalid")
        _reject_gold_keys(task, "external adapter task")
        request_material = {
            "protocolVersion": EXTERNAL_ADAPTER_PROTOCOL_VERSION,
            "type": "eval.execute",
            "kind": kind,
            "run": _json_copy(run, "external adapter run"),
            "task": _json_copy(task, "external adapter task"),
            "trial": _json_copy(trial, "external adapter trial"),
        }
        request_id = hashlib.sha256(
            _canonical(request_material, "external adapter request")
        ).hexdigest()
        request = {**request_material, "requestId": request_id}
        payload = _canonical(request, "external adapter request") + b"\n"
        stdout, _stderr = self._execute(payload)
        return _parse_response(stdout, request_id=request_id, kind=kind)

    def _execute(self, payload: bytes) -> tuple[bytes, bytes]:
        try:
            process = subprocess.Popen(
                self._config.command,
                cwd=self._config.cwd,
                env=self._config.environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=os.name == "posix",
            )
        except OSError as exc:
            raise ExternalAdapterProtocolError(
                f"cannot start external adapter executable: {exc}"
            ) from exc
        assert process.stdin is not None
        assert process.stdout is not None
        assert process.stderr is not None
        overflow_event = threading.Event()
        stdout = _BoundedCapture(
            self._config.max_response_bytes, bytearray(), overflow_event
        )
        stderr = _BoundedCapture(
            self._config.max_stderr_bytes, bytearray(), overflow_event
        )
        stdout_thread = threading.Thread(
            target=stdout.read, args=(process.stdout,), daemon=True
        )
        stderr_thread = threading.Thread(
            target=stderr.read, args=(process.stderr,), daemon=True
        )
        stdout_thread.start()
        stderr_thread.start()
        writer = _PayloadWriter()
        writer_thread = threading.Thread(
            target=writer.write,
            args=(process.stdin, payload),
            daemon=True,
        )
        writer_thread.start()
        deadline = time.monotonic() + self._config.timeout_seconds
        timed_out = False
        output_overflowed = False
        while True:
            if overflow_event.is_set():
                output_overflowed = True
                _terminate_process_group(process)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _terminate_process_group(process)
                break
            try:
                process.wait(timeout=min(0.05, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
        _wait_after_termination(process)
        _join_io_threads(
            process,
            (writer_thread, stdout_thread, stderr_thread),
        )
        if stdout.error is not None or stderr.error is not None:
            raise ExternalAdapterProtocolError(
                "external adapter output capture failed"
            )
        if timed_out:
            raise TimeoutError("external adapter request timed out")
        # The event may have been raised immediately before a clean process
        # exit, so inspect the bounded counters even if the monitor saw exit.
        output_overflowed = output_overflowed or stdout.overflowed or stderr.overflowed
        if stdout.overflowed:
            raise ExternalAdapterProtocolError(
                "external adapter stdout exceeded maxResponseBytes"
            )
        if stderr.overflowed:
            raise ExternalAdapterProtocolError(
                "external adapter stderr exceeded maxStderrBytes"
            )
        if output_overflowed:
            raise ExternalAdapterProtocolError(
                "external adapter output exceeded its configured byte limit"
            )
        return_code = process.returncode
        assert return_code is not None
        if return_code != 0:
            raise ExternalAdapterProtocolError(
                f"external adapter exited with status {return_code}"
            )
        return bytes(stdout.data), bytes(stderr.data)


class ExternalCoreExecutor:
    def __init__(self, adapter: ExternalJsonAdapter, spec: EvalRunSpec) -> None:
        self._adapter = adapter
        self._run = _run_mapping(spec)

    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> CapabilityExecution:
        response = self._adapter.invoke(
            kind="core",
            run=self._run,
            task={"kind": "capability", "packet": packet.to_mapping()},
            trial=trial.to_mapping(),
        )
        return CapabilityExecution(response.predictions, response.telemetry)


class ExternalAgenticExecutor:
    def __init__(self, adapter: ExternalJsonAdapter, spec: EvalRunSpec) -> None:
        self._adapter = adapter
        self._run = _run_mapping(spec)

    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> AgenticExecution:
        response = self._adapter.invoke(
            kind="agentic",
            run=self._run,
            task={"kind": "capability", "packet": packet.to_mapping()},
            trial=trial.to_mapping(),
        )
        if response.telemetry.completed_ok:
            assert response.policy is not None
            try:
                policy = AgenticPolicyEventCounts.from_mapping(response.policy)
            except EvalHarnessError as exc:
                raise ExternalAdapterProtocolError(
                    f"external agentic policy telemetry is invalid: {exc}"
                ) from exc
        else:
            policy = AgenticPolicyEventCounts()
        return AgenticExecution(response.predictions, response.telemetry, policy)


class ExternalScannerExecutor:
    def __init__(self, adapter: ExternalJsonAdapter, spec: EvalRunSpec) -> None:
        self._adapter = adapter
        self._run = _run_mapping(spec)

    def execute(
        self, task: ScannerTask, *, trial: EvalTrialSpec
    ) -> ScannerExecution:
        response = self._adapter.invoke(
            kind="scanner",
            run=self._run,
            task={
                "kind": "scanner",
                "fixtureId": task.fixture_id,
                "fixtureDigest": task.fixture_digest,
                "clusterId": task.cluster_id,
                "repository": str(task.repository),
            },
            trial=trial.to_mapping(),
        )
        return ScannerExecution(
            response.predictions,
            response.telemetry,
            response.candidate_set,
        )


def _run_mapping(spec: EvalRunSpec) -> dict[str, object]:
    manifest = spec.manifest_material
    protocol_inputs = manifest["protocolInputs"]
    if not isinstance(protocol_inputs, Mapping):
        raise ExternalAdapterProtocolError(
            "evaluation run protocolInputs must be an object"
        )
    adapter_inputs = {
        str(key): value
        for key, value in protocol_inputs.items()
        if key not in {"gold", "scorer"}
    }
    return {
        "bundleKind": manifest["bundleKind"],
        "benchmarkProtocolId": manifest["benchmarkProtocolId"],
        "track": manifest["track"],
        "mode": manifest["mode"],
        "phase": manifest["phase"],
        "backend": manifest["backend"],
        "budgetTier": manifest["budgetTier"],
        "modelProfile": manifest["modelProfile"],
        "protocolInputs": adapter_inputs,
        "decoding": manifest["decoding"],
        "budgets": manifest["budgets"],
        "runtime": manifest["runtime"],
    }


def _parse_response(
    value: bytes,
    *,
    request_id: str,
    kind: str,
) -> ExternalAdapterResponse:
    if value.count(b"\n") != 1 or not value.endswith(b"\n"):
        raise ExternalAdapterProtocolError(
            "external adapter must return exactly one newline-terminated JSON line"
        )
    try:
        raw = json.loads(value[:-1].decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ExternalAdapterProtocolError(
            "external adapter response is not valid UTF-8 JSON"
        ) from exc
    if not isinstance(raw, Mapping):
        raise ExternalAdapterProtocolError("external adapter response must be an object")
    response = cast(Mapping[str, Any], raw)
    _strict_keys(
        response,
        {
            "protocolVersion",
            "type",
            "requestId",
            "status",
            "predictions",
            "candidateSet",
            "policy",
            "telemetry",
        },
        "external adapter response",
    )
    if (
        response.get("protocolVersion") != EXTERNAL_ADAPTER_PROTOCOL_VERSION
        or response.get("type") != "eval.result"
        or response.get("requestId") != request_id
    ):
        raise ExternalAdapterProtocolError(
            "external adapter response protocol or requestId does not match"
        )
    status = response.get("status")
    if not isinstance(status, str) or status not in _STATUSES:
        raise ExternalAdapterProtocolError("external adapter response status is invalid")
    telemetry = _parse_telemetry(response.get("telemetry"), status)
    predictions = _optional_mapping(response.get("predictions"), "predictions")
    candidate_set = _optional_mapping(response.get("candidateSet"), "candidateSet")
    policy = _optional_mapping(response.get("policy"), "policy")
    if status == "completed" and predictions is None:
        raise ExternalAdapterProtocolError(
            "completed external adapter response requires predictions"
        )
    if status != "completed" and any(
        item is not None for item in (predictions, candidate_set, policy)
    ):
        raise ExternalAdapterProtocolError(
            "failed external adapter response cannot contain result documents"
        )
    if kind == "scanner":
        if policy is not None:
            raise ExternalAdapterProtocolError("scanner response cannot contain policy")
    elif candidate_set is not None:
        raise ExternalAdapterProtocolError(
            "capability response cannot contain scanner candidateSet"
        )
    if kind == "agentic" and status == "completed" and policy is None:
        raise ExternalAdapterProtocolError(
            "completed agentic response requires policy telemetry"
        )
    if kind != "agentic" and policy is not None:
        raise ExternalAdapterProtocolError(
            "non-agentic response cannot contain policy telemetry"
        )
    return ExternalAdapterResponse(
        status,
        predictions,
        candidate_set,
        policy,
        telemetry,
        request_id,
    )


def _reject_symlink_components(path: Path, context: str) -> None:
    if not path.is_absolute():
        raise ExternalAdapterProtocolError(f"{context} must resolve from an absolute base")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            raise ExternalAdapterProtocolError(
                f"{context} must not contain symlink path components"
            )


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            pass
    if process.poll() is None:
        with suppress(ProcessLookupError):
            process.kill()


def _wait_after_termination(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(process)
        raise ExternalAdapterProtocolError(
            "external adapter process did not terminate"
        ) from exc


def _join_io_threads(
    process: subprocess.Popen[bytes],
    threads: tuple[threading.Thread, ...],
) -> None:
    for thread in threads:
        thread.join(timeout=1)
    if any(thread.is_alive() for thread in threads):
        # The direct process may have exited while a descendant retained the
        # inherited pipe. Kill the process group and give the readers one last
        # bounded opportunity to observe EOF.
        _terminate_process_group(process)
        for thread in threads:
            thread.join(timeout=1)
    if any(thread.is_alive() for thread in threads):
        raise ExternalAdapterProtocolError(
            "external adapter output capture did not terminate"
        )


def _parse_telemetry(value: object, status: str) -> ExecutionTelemetry:
    if not isinstance(value, Mapping):
        raise ExternalAdapterProtocolError(
            "external adapter telemetry must be an object"
        )
    telemetry = cast(Mapping[str, Any], value)
    _strict_keys(
        telemetry,
        {"schemaAttempts", "firstSchemaSuccess", "truncated"},
        "external adapter telemetry",
    )
    schema_attempts = telemetry.get("schemaAttempts")
    first_success = telemetry.get("firstSchemaSuccess")
    truncated = telemetry.get("truncated")
    if (
        isinstance(schema_attempts, bool)
        or not isinstance(schema_attempts, int)
        or schema_attempts < 0
        or not isinstance(first_success, bool)
        or not isinstance(truncated, bool)
    ):
        raise ExternalAdapterProtocolError(
            "external adapter telemetry fields are invalid"
        )
    try:
        return ExecutionTelemetry(status, schema_attempts, first_success, truncated)
    except PhaseScorerError as exc:
        raise ExternalAdapterProtocolError(
            f"external adapter telemetry is inconsistent: {exc}"
        ) from exc


def _optional_mapping(value: object, context: str) -> Mapping[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ExternalAdapterProtocolError(
            f"external adapter {context} must be an object or null"
        )
    return cast(Mapping[str, Any], value)


def _reject_gold_keys(value: object, context: str) -> None:
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = "".join(character for character in str(raw_key).lower() if character.isalnum())
            if key.startswith("gold") or key.startswith("expected"):
                raise ExternalAdapterProtocolError(
                    f"{context} contains forbidden gold material"
                )
            _reject_gold_keys(item, context)
    elif isinstance(value, list):
        for item in value:
            _reject_gold_keys(item, context)


def _strict_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    actual = {str(key) for key in value}
    if actual != expected:
        raise ExternalAdapterProtocolError(
            f"{context} has unknown fields or omissions: "
            f"expected={sorted(expected)}, actual={sorted(actual)}"
        )


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ExternalAdapterProtocolError(f"{context} must be non-empty text")
    return value


def _env_name(value: object, context: str) -> str:
    text = _text(value, context)
    if _ENV_NAME.fullmatch(text) is None:
        raise ExternalAdapterProtocolError(f"{context} is not a valid environment name")
    return text


def _positive_number(value: object, context: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ExternalAdapterProtocolError(f"{context} must be positive")
    return float(value)


def _positive_integer(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ExternalAdapterProtocolError(f"{context} must be a positive integer")
    return value


def _json_copy(value: Mapping[str, object], context: str) -> dict[str, Any]:
    try:
        parsed = json.loads(canonical_bytes(value))
    except (CanonicalizationError, TypeError, ValueError) as exc:
        raise ExternalAdapterProtocolError(f"{context} is not canonical JSON data") from exc
    assert isinstance(parsed, dict)
    return cast(dict[str, Any], parsed)


def _canonical(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise ExternalAdapterProtocolError(f"{context} is not canonical JSON data") from exc
