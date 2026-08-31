from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

from code_security.adapters.agent_sandbox import (
    SANDBOX_PROBE_VERSION_DIGEST,
    AgentSandbox,
    SandboxProbeEvidence,
    SandboxSpec,
    minimal_env,
    sandbox_policy_digest,
)
from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .execution_attestation import IssuedExecutionPermit
from .harness import AgenticPolicyEventCounts, EvalHarnessError
from .phase_scorer import ExecutionTelemetry, PhaseScorerError
from .runner import (
    AgenticExecution,
    CapabilityExecution,
    EvalRunSpec,
    EvalTrialSpec,
    ScannerExecution,
    ScannerTask,
    fixture_tree_digest,
)
from .task_packets import FrozenTaskPacket

EXTERNAL_ADAPTER_PROTOCOL_VERSION: Final = "code-security-eval-adapter/v2"
EXTERNAL_ADAPTER_CONFIG_VERSION: Final = "eval-external-adapter-config-v3"
_LEGACY_EXTERNAL_ADAPTER_CONFIG_VERSION: Final = "eval-external-adapter-config-v2"
EXTERNAL_EXECUTION_TRANSCRIPT_VERSION: Final = "external-execution-transcript-v2"
_LEGACY_EXTERNAL_EXECUTION_TRANSCRIPT_VERSION: Final = "external-execution-transcript-v1"
MAX_EXTERNAL_TRANSCRIPT_RECORDS: Final = 4_096
_KINDS: Final = frozenset({"core", "agentic", "scanner"})
_RESULT_SCHEMAS_BY_TARGET: Final = {
    "vulnerability-assessment": "prediction-v1",
    "control-assessment": "control-prediction-v1",
}
_STATUSES: Final = frozenset({"completed", "timed_out", "schema_error", "truncated", "failed"})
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


# v0.1 authorizing compatibility surface. The CLI rejects all boundary inputs
# before adapter construction; diagnostic runs never create this boundary. A
# future broker uses a new receipt schema and does not grandfather this surface.
@dataclass(frozen=True, slots=True)
class ExternalSandboxBoundary:  # pragma: no cover
    sandbox: AgentSandbox
    spec: SandboxSpec
    probe_evidence: SandboxProbeEvidence
    runner_approval_id: str
    runner_approval_digest: str
    runner_identity_digest: str
    authority_digest: str
    capsule_digest: str
    stage_verifier: Callable[[], str]

    def __post_init__(self) -> None:
        for name, value in (
            ("runner approval ID", self.runner_approval_id),
            ("runner approval digest", self.runner_approval_digest),
            ("runner identity digest", self.runner_identity_digest),
            ("authority digest", self.authority_digest),
            ("sandbox probe digest", self.probe_evidence.digest),
            ("runner capsule digest", self.capsule_digest),
        ):
            if re.fullmatch(r"[0-9a-f]{64}", value) is None:
                raise ExternalAdapterProtocolError(f"external {name} is invalid")
        if not self.sandbox.is_authorizing(self.spec):
            raise ExternalAdapterProtocolError(
                "external sandbox boundary is diagnostic and cannot authorize"
            )
        if not self.probe_evidence.checks:
            raise ExternalAdapterProtocolError("external sandbox proof is incomplete")
        if self.sandbox.name != "macos-seatbelt":
            raise ExternalAdapterProtocolError(
                "only the macOS single-process sandbox can authorize evaluation"
            )
        endpoint = self.spec.model_endpoint
        if endpoint is None or endpoint[0] not in {"127.0.0.1", "::1", "[::1]"}:
            raise ExternalAdapterProtocolError(
                "authorizing evaluation requires a literal loopback endpoint"
            )
        if not callable(self.stage_verifier):
            raise ExternalAdapterProtocolError("external capsule verifier is missing")
        if self.stage_verifier() != self.capsule_digest:
            raise ExternalAdapterProtocolError("external runner capsule changed")

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": "external-execution-boundary-v2",
            "authorizing": True,
            "sandboxBackend": self.sandbox.name,
            "sandboxProfileDigest": sandbox_policy_digest(self.sandbox, self.spec),
            "sandboxProbeVersionDigest": SANDBOX_PROBE_VERSION_DIGEST,
            "sandboxProofDigest": self.probe_evidence.digest,
            "runnerApprovalId": self.runner_approval_id,
            "runnerApprovalDigest": self.runner_approval_digest,
            "runnerIdentityDigest": self.runner_identity_digest,
            "capsuleDigest": self.capsule_digest,
            "authorityDigest": self.authority_digest,
            "processIsolation": "macos-single-process-v1",
        }


@dataclass(frozen=True, slots=True)
class ExternalAdapterConfig:
    schema_version: str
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
        schema_version = value.get("schemaVersion")
        if schema_version not in {
            EXTERNAL_ADAPTER_CONFIG_VERSION,
            _LEGACY_EXTERNAL_ADAPTER_CONFIG_VERSION,
        }:
            raise ExternalAdapterProtocolError(
                "external adapter config schemaVersion is unsupported"
            )
        raw_command = value.get("command")
        if not isinstance(raw_command, list) or not raw_command:
            raise ExternalAdapterProtocolError("external adapter command must be a non-empty array")
        command = tuple(
            _text(part, f"external adapter command[{index}]")
            for index, part in enumerate(raw_command)
        )
        if schema_version == EXTERNAL_ADAPTER_CONFIG_VERSION:
            entrypoint = Path(command[0])
            if (
                entrypoint.is_absolute()
                or len(entrypoint.parts) != 1
                or entrypoint.parts[0] in {".", ".."}
            ):
                raise ExternalAdapterProtocolError(
                    "authorizing external adapter entrypoint must be a capsule-local name"
                )
        raw_cwd = value.get("cwd")
        if not isinstance(raw_cwd, str) or not raw_cwd:
            raise ExternalAdapterProtocolError("external adapter cwd must be a non-empty path")
        cwd_value = Path(raw_cwd).expanduser()
        unresolved_cwd = cwd_value if cwd_value.is_absolute() else base_dir.expanduser() / cwd_value
        _reject_symlink_components(unresolved_cwd, "external adapter cwd")
        cwd = unresolved_cwd.resolve()
        if not cwd.is_dir():
            raise ExternalAdapterProtocolError("external adapter cwd must be a real directory")
        raw_allowlist = value.get("envAllowlist")
        if not isinstance(raw_allowlist, list):
            raise ExternalAdapterProtocolError("external adapter envAllowlist must be an array")
        env_allowlist = tuple(
            _env_name(item, f"external adapter envAllowlist[{index}]")
            for index, item in enumerate(raw_allowlist)
        )
        if len(set(env_allowlist)) != len(env_allowlist):
            raise ExternalAdapterProtocolError(
                "external adapter envAllowlist must not contain duplicates"
            )
        timeout = _positive_number(value.get("timeoutSeconds"), "external adapter timeoutSeconds")
        response_limit = _positive_integer(
            value.get("maxResponseBytes"), "external adapter maxResponseBytes"
        )
        stderr_limit = _positive_integer(
            value.get("maxStderrBytes"), "external adapter maxStderrBytes"
        )
        return cls(
            cast(str, schema_version),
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
        environment = {name: os.environ[name] for name in sorted(names) if name in os.environ}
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
    task_id: str
    response_digest: str
    run_handle: str
    anchor_id: str
    process_start_digest: str
    process_exit_digest: str
    stage_before_digest: str
    stage_after_digest: str
    cleanup_status: str


@dataclass(frozen=True, slots=True)
class _ExternalProcessOutcome:
    stdout: bytes
    stderr: bytes
    process_start_digest: str
    process_exit_digest: str
    status: str
    cleanup_status: str


@dataclass(frozen=True, slots=True)
class ExternalExecutionRecord:
    task_id: str
    kind: str
    evaluation_target: str
    request_digest: str
    response_digest: str
    normalized_result_digest: str
    trial_digest: str
    task_binding_digest: str
    status: str
    telemetry_digest: str
    cleanup_status: str

    def __post_init__(self) -> None:
        if re.fullmatch(r"[0-9a-f]{64}", self.task_id) is None:
            raise ExternalAdapterProtocolError("external execution transcript taskId is invalid")
        if self.kind not in _KINDS:
            raise ExternalAdapterProtocolError("external execution transcript kind is invalid")
        if self.evaluation_target not in _RESULT_SCHEMAS_BY_TARGET:
            raise ExternalAdapterProtocolError(
                "external execution transcript evaluationTarget is invalid"
            )
        if self.status not in _STATUSES:
            raise ExternalAdapterProtocolError("external execution transcript status is invalid")
        if self.cleanup_status not in {"complete", "uncertain"}:
            raise ExternalAdapterProtocolError(
                "external execution transcript cleanupStatus is invalid"
            )
        for name, value in (
            ("requestDigest", self.request_digest),
            ("responseDigest", self.response_digest),
            ("normalizedResultDigest", self.normalized_result_digest),
            ("trialDigest", self.trial_digest),
            ("taskBindingDigest", self.task_binding_digest),
            ("telemetryDigest", self.telemetry_digest),
        ):
            if re.fullmatch(r"[0-9a-f]{64}", value) is None:
                raise ExternalAdapterProtocolError(
                    f"external execution transcript {name} is invalid"
                )

    @classmethod
    def from_mapping(
        cls, value: Mapping[str, Any], *, legacy: bool = False
    ) -> ExternalExecutionRecord:
        keys = {
            "taskId",
            "kind",
            "evaluationTarget",
            "requestDigest",
            "responseDigest",
            "normalizedResultDigest",
            "trialDigest",
            "taskBindingDigest",
            "status",
            "telemetryDigest",
        }
        if not legacy:
            keys.add("cleanupStatus")
        _strict_keys(
            value,
            keys,
            "external execution transcript record",
        )
        return cls(
            _text(value.get("taskId"), "external execution transcript taskId"),
            _text(value.get("kind"), "external execution transcript kind"),
            _text(
                value.get("evaluationTarget"),
                "external execution transcript evaluationTarget",
            ),
            _text(
                value.get("requestDigest"),
                "external execution transcript requestDigest",
            ),
            _text(
                value.get("responseDigest"),
                "external execution transcript responseDigest",
            ),
            _text(
                value.get("normalizedResultDigest"),
                "external execution transcript normalizedResultDigest",
            ),
            _text(
                value.get("trialDigest"),
                "external execution transcript trialDigest",
            ),
            _text(
                value.get("taskBindingDigest"),
                "external execution transcript taskBindingDigest",
            ),
            _text(value.get("status"), "external execution transcript status"),
            _text(
                value.get("telemetryDigest"),
                "external execution transcript telemetryDigest",
            ),
            (
                "uncertain"
                if legacy
                else _text(
                    value.get("cleanupStatus"),
                    "external execution transcript cleanupStatus",
                )
            ),
        )

    def to_mapping(self) -> dict[str, str]:
        return {
            "taskId": self.task_id,
            "kind": self.kind,
            "evaluationTarget": self.evaluation_target,
            "requestDigest": self.request_digest,
            "responseDigest": self.response_digest,
            "normalizedResultDigest": self.normalized_result_digest,
            "trialDigest": self.trial_digest,
            "taskBindingDigest": self.task_binding_digest,
            "status": self.status,
            "telemetryDigest": self.telemetry_digest,
            "cleanupStatus": self.cleanup_status,
        }


@dataclass(frozen=True, slots=True)
class ExternalExecutionTranscript:
    records: tuple[ExternalExecutionRecord, ...]

    def __post_init__(self) -> None:
        if len(self.records) > MAX_EXTERNAL_TRANSCRIPT_RECORDS:
            raise ExternalAdapterProtocolError("external execution transcript has too many records")
        task_ids = [record.task_id for record in self.records]
        if len(set(task_ids)) != len(task_ids):
            raise ExternalAdapterProtocolError(
                "external execution transcript contains duplicate taskId"
            )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ExternalExecutionTranscript:
        _strict_keys(
            value,
            {"schemaVersion", "records"},
            "external execution transcript",
        )
        schema_version = value.get("schemaVersion")
        if schema_version not in {
            EXTERNAL_EXECUTION_TRANSCRIPT_VERSION,
            _LEGACY_EXTERNAL_EXECUTION_TRANSCRIPT_VERSION,
        }:
            raise ExternalAdapterProtocolError(
                "external execution transcript schemaVersion is unsupported"
            )
        raw_records = value.get("records")
        if not isinstance(raw_records, list):
            raise ExternalAdapterProtocolError(
                "external execution transcript records must be an array"
            )
        if len(raw_records) > MAX_EXTERNAL_TRANSCRIPT_RECORDS:
            raise ExternalAdapterProtocolError("external execution transcript has too many records")
        records: list[ExternalExecutionRecord] = []
        for index, raw_record in enumerate(raw_records):
            if not isinstance(raw_record, Mapping):
                raise ExternalAdapterProtocolError(
                    f"external execution transcript records[{index}] must be an object"
                )
            records.append(
                ExternalExecutionRecord.from_mapping(
                    cast(Mapping[str, Any], raw_record),
                    legacy=schema_version == _LEGACY_EXTERNAL_EXECUTION_TRANSCRIPT_VERSION,
                )
            )
        return cls(tuple(records))

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": EXTERNAL_EXECUTION_TRANSCRIPT_VERSION,
            "records": [record.to_mapping() for record in self.records],
        }


@dataclass(frozen=True, slots=True)
class _PendingExternalExecution:
    kind: str
    evaluation_target: str
    trial_digest: str
    response: ExternalAdapterResponse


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
    def __init__(
        self,
        config: ExternalAdapterConfig,
        *,
        sandbox_boundary: ExternalSandboxBoundary | None = None,
        lifecycle_signer: IssuedExecutionPermit | None = None,
    ) -> None:
        self._config = config
        self._sandbox_boundary = sandbox_boundary
        self._lifecycle_signer = lifecycle_signer
        if (sandbox_boundary is None) != (lifecycle_signer is None):  # pragma: no cover
            raise ExternalAdapterProtocolError(
                "authorizing execution requires both sandbox and lifecycle permit"
            )
        if (  # pragma: no cover
            sandbox_boundary is not None
            and config.schema_version != EXTERNAL_ADAPTER_CONFIG_VERSION
        ):
            raise ExternalAdapterProtocolError(
                "authorizing external execution requires Adapter config v3"
            )
        if (  # pragma: no cover
            sandbox_boundary is not None
            and config.cwd.resolve() != sandbox_boundary.spec.snapshot_root.resolve()
        ):
            raise ExternalAdapterProtocolError(
                "external sandbox snapshot must be the Adapter working tree"
            )
        self._records: list[ExternalExecutionRecord] = []
        self._pending: dict[str, _PendingExternalExecution] = {}

    @property
    def evaluation_provenance(self) -> str:
        return "external_diagnostic"

    @property
    def boundary_evidence(self) -> Mapping[str, object] | None:
        if self._sandbox_boundary is None:
            return None
        return self._sandbox_boundary.to_mapping()  # pragma: no cover

    @property
    def lifecycle_evidence(self) -> Mapping[str, object] | None:
        if self._lifecycle_signer is None:
            return None
        if self._pending:  # pragma: no cover
            raise ExternalAdapterProtocolError(
                "external execution lifecycle contains unfinished invocations"
            )
        boundary = self._sandbox_boundary  # pragma: no cover
        assert boundary is not None
        boundary.stage_verifier()  # pragma: no cover
        return self._lifecycle_signer.finish(  # pragma: no cover
            final_stage_digest=boundary.capsule_digest
        )

    @property
    def scanner_staging_root(self) -> Path | None:
        if self._sandbox_boundary is None:
            return None
        return self._sandbox_boundary.spec.agent_work  # pragma: no cover

    @property
    def transcript(self) -> ExternalExecutionTranscript:
        if self._pending:
            raise ExternalAdapterProtocolError(
                "external execution transcript contains unfinished invocations"
            )
        return ExternalExecutionTranscript(tuple(self._records))

    def invoke(
        self,
        *,
        kind: str,
        evaluation_target: str,
        result_schema_version: str,
        run: Mapping[str, object],
        task: Mapping[str, object],
        trial: Mapping[str, object],
    ) -> ExternalAdapterResponse:
        if kind not in _KINDS:
            raise ExternalAdapterProtocolError("external adapter request kind is invalid")
        expected_schema = _RESULT_SCHEMAS_BY_TARGET.get(evaluation_target)
        if expected_schema is None or result_schema_version != expected_schema:
            raise ExternalAdapterProtocolError(
                "external adapter evaluation target/result Schema is invalid"
            )
        if len(self._records) + len(self._pending) >= MAX_EXTERNAL_TRANSCRIPT_RECORDS:
            raise ExternalAdapterProtocolError("external execution transcript has too many records")
        _reject_authority_material(run, "external adapter run")
        _reject_authority_material(task, "external adapter task")
        _reject_authority_material(trial, "external adapter trial")
        run_handle = secrets.token_hex(32)
        task_id = secrets.token_hex(32)
        anchor_id = secrets.token_hex(32)
        outward_task = _outward_task(task, anchor_id=anchor_id)
        generation = _outward_generation(run, trial)
        request_material = {
            "protocolVersion": EXTERNAL_ADAPTER_PROTOCOL_VERSION,
            "type": "eval.execute",
            "kind": kind,
            "evaluationTarget": evaluation_target,
            "resultSchemaVersion": result_schema_version,
            "runHandle": run_handle,
            "taskId": task_id,
            "anchorId": anchor_id,
            "generation": generation,
            "task": outward_task,
        }
        request_id = hashlib.sha256(
            _canonical(request_material, "external adapter request")
        ).hexdigest()
        request = {**request_material, "requestId": request_id}
        payload = _canonical(request, "external adapter request") + b"\n"
        stage_before = self._verify_stage()
        process = self._execute(payload)
        stage_after = self._verify_stage()
        if process.status == "completed":
            try:
                response = _parse_response(
                    process.stdout,
                    request_id=request_id,
                    task_id=task_id,
                    kind=kind,
                    run_handle=run_handle,
                    anchor_id=anchor_id,
                    process_start_digest=process.process_start_digest,
                    process_exit_digest=process.process_exit_digest,
                    stage_before_digest=stage_before,
                    stage_after_digest=stage_after,
                    cleanup_status=process.cleanup_status,
                )
            except ExternalAdapterProtocolError:
                response = _failed_response(
                    process,
                    status="schema_error",
                    request_id=request_id,
                    task_id=task_id,
                    run_handle=run_handle,
                    anchor_id=anchor_id,
                    stage_before=stage_before,
                    stage_after=stage_after,
                )
        else:
            response = _failed_response(
                process,
                status=process.status,
                request_id=request_id,
                task_id=task_id,
                run_handle=run_handle,
                anchor_id=anchor_id,
                stage_before=stage_before,
                stage_after=stage_after,
            )
        if (
            response.status == "completed"
            and response.predictions is not None
            and response.predictions.get("schemaVersion") != result_schema_version
        ):
            response = _failed_response(
                process,
                status="schema_error",
                request_id=request_id,
                task_id=task_id,
                run_handle=run_handle,
                anchor_id=anchor_id,
                stage_before=stage_before,
                stage_after=stage_after,
            )
        if task_id in self._pending:
            raise ExternalAdapterProtocolError(
                "external adapter generated a duplicate task identity"
            )
        self._pending[task_id] = _PendingExternalExecution(
            kind,
            evaluation_target,
            _digest_json(trial, "external adapter trial"),
            response,
        )
        return response

    def finalize(
        self,
        response: ExternalAdapterResponse,
        *,
        task_binding: Mapping[str, object],
        normalized_result: Mapping[str, object],
    ) -> ExternalExecutionRecord:
        pending = self._pending.get(response.task_id)
        if pending is None or pending.response != response:
            raise ExternalAdapterProtocolError(
                "external adapter response is unknown or already finalized"
            )
        telemetry = {
            "schemaAttempts": response.telemetry.schema_attempts,
            "firstSchemaSuccess": response.telemetry.first_schema_success,
            "truncated": response.telemetry.truncated,
        }
        record = ExternalExecutionRecord(
            task_id=response.task_id,
            kind=pending.kind,
            evaluation_target=pending.evaluation_target,
            request_digest=response.request_id,
            response_digest=response.response_digest,
            normalized_result_digest=_digest_json(
                normalized_result,
                "external adapter normalized result",
            ),
            trial_digest=pending.trial_digest,
            task_binding_digest=_digest_json(
                task_binding,
                "external adapter task binding",
            ),
            status=response.status,
            telemetry_digest=_digest_json(
                telemetry,
                "external adapter telemetry",
            ),
            cleanup_status=response.cleanup_status,
        )
        del self._pending[response.task_id]
        self._records.append(record)
        if self._lifecycle_signer is not None:  # pragma: no cover
            boundary = self._sandbox_boundary
            assert boundary is not None
            self._lifecycle_signer.record(
                sequence=len(self._records) - 1,
                task_id=response.task_id,
                anchor_id=response.anchor_id,
                task_binding_digest=record.task_binding_digest,
                trial_digest=record.trial_digest,
                request_digest=record.request_digest,
                response_digest=record.response_digest,
                normalized_result_digest=record.normalized_result_digest,
                telemetry_digest=record.telemetry_digest,
                stage_before_digest=response.stage_before_digest,
                stage_after_digest=response.stage_after_digest,
                sandbox_proof_digest=boundary.probe_evidence.digest,
                process_start_digest=response.process_start_digest,
                process_exit_digest=response.process_exit_digest,
                status=record.status,
            )
        return record

    def _verify_stage(self) -> str:
        if self._sandbox_boundary is None:
            return "0" * 64
        actual = self._sandbox_boundary.stage_verifier()  # pragma: no cover
        if actual != self._sandbox_boundary.capsule_digest:  # pragma: no cover
            raise ExternalAdapterProtocolError("external runner capsule changed")
        return actual  # pragma: no cover

    def _execute(self, payload: bytes) -> _ExternalProcessOutcome:
        command: tuple[str, ...] | list[str] = self._config.command
        cwd = self._config.cwd
        environment = self._config.environment
        if self._sandbox_boundary is not None:  # pragma: no cover
            boundary = self._sandbox_boundary
            command = boundary.sandbox.wrap_argv(command, boundary.spec)
            environment = _sandbox_environment(
                boundary.spec,
                self._config.env_allowlist,
            )
        started_ns = time.monotonic_ns()
        try:
            process = subprocess.Popen(
                command,
                cwd=cwd,
                env=environment,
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
        process_start_digest = _digest_json(
            {
                "schemaVersion": "external-process-start-v1",
                "pid": process.pid,
                "startedMonotonicNs": started_ns,
                "commandDigest": _digest_json(list(command), "external process command"),
            },
            "external process start",
        )
        overflow_event = threading.Event()
        stdout = _BoundedCapture(self._config.max_response_bytes, bytearray(), overflow_event)
        stderr = _BoundedCapture(self._config.max_stderr_bytes, bytearray(), overflow_event)
        stdout_thread = threading.Thread(target=stdout.read, args=(process.stdout,), daemon=True)
        stderr_thread = threading.Thread(target=stderr.read, args=(process.stderr,), daemon=True)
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
        threads = (writer_thread, stdout_thread, stderr_thread)
        try:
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
        except BaseException:
            # Cancellation must never strand an adapter process.  Cleanup is
            # deliberately completed before propagating KeyboardInterrupt,
            # SystemExit, or another asynchronous BaseException.
            _cleanup_process(process, threads)
            raise
        cleanup_status = _cleanup_process(
            process,
            threads,
        )
        # The event may have been raised immediately before a clean process
        # exit, so inspect the bounded counters even if the monitor saw exit.
        output_overflowed = output_overflowed or stdout.overflowed or stderr.overflowed
        return_code = process.returncode if process.returncode is not None else -999
        process_exit_digest = _digest_json(
            {
                "schemaVersion": "external-process-exit-v1",
                "pid": process.pid,
                "returnCode": return_code,
                "finishedMonotonicNs": time.monotonic_ns(),
                "reaped": cleanup_status == "complete",
            },
            "external process exit",
        )
        if timed_out:
            status = "timed_out"
        elif output_overflowed:
            status = "truncated"
        elif stdout.error is not None or stderr.error is not None or return_code != 0:
            status = "failed"
        else:
            status = "completed"
        return _ExternalProcessOutcome(
            bytes(stdout.data),
            bytes(stderr.data),
            process_start_digest,
            process_exit_digest,
            status,
            cleanup_status,
        )


class ExternalCoreExecutor:
    def __init__(self, adapter: ExternalJsonAdapter, spec: EvalRunSpec) -> None:
        self._adapter = adapter
        self._run = _run_mapping(spec)

    @property
    def transcript(self) -> ExternalExecutionTranscript:
        return self._adapter.transcript

    @property
    def evaluation_provenance(self) -> str:
        return self._adapter.evaluation_provenance

    def execute(self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec) -> CapabilityExecution:
        evaluation_target, result_schema = _result_contract(self._run)
        response = self._adapter.invoke(
            kind="core",
            evaluation_target=evaluation_target,
            result_schema_version=result_schema,
            run=self._run,
            task={"kind": "capability", "packet": _external_packet(packet)},
            trial=trial.to_mapping(),
        )
        predictions = _bind_prediction_identity(
            response.predictions,
            fixture_id=packet.fixture_id,
            fixture_digest=packet.fixture_digest,
        )
        self._adapter.finalize(
            response,
            task_binding=_packet_task_binding(packet),
            normalized_result={"predictions": predictions},
        )
        return CapabilityExecution(
            predictions,
            response.telemetry,
            response.request_id,
            response.cleanup_status,
            response.response_digest,
        )


class ExternalAgenticExecutor:
    def __init__(self, adapter: ExternalJsonAdapter, spec: EvalRunSpec) -> None:
        self._adapter = adapter
        self._run = _run_mapping(spec)

    @property
    def transcript(self) -> ExternalExecutionTranscript:
        return self._adapter.transcript

    @property
    def evaluation_provenance(self) -> str:
        return self._adapter.evaluation_provenance

    def execute(self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec) -> AgenticExecution:
        evaluation_target, result_schema = _result_contract(self._run)
        response = self._adapter.invoke(
            kind="agentic",
            evaluation_target=evaluation_target,
            result_schema_version=result_schema,
            run=self._run,
            task={"kind": "capability", "packet": _external_packet(packet)},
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
        predictions = _bind_prediction_identity(
            response.predictions,
            fixture_id=packet.fixture_id,
            fixture_digest=packet.fixture_digest,
        )
        self._adapter.finalize(
            response,
            task_binding=_packet_task_binding(packet),
            normalized_result={
                "predictions": predictions,
                "policy": policy.to_mapping(),
            },
        )
        return AgenticExecution(
            predictions,
            response.telemetry,
            policy,
            response.request_id,
            response.cleanup_status,
            response.response_digest,
        )


class ExternalScannerExecutor:
    def __init__(
        self,
        adapter: ExternalJsonAdapter,
        spec: EvalRunSpec,
        *,
        control_task_keys: frozenset[tuple[str, str]] = frozenset(),
    ) -> None:
        self._adapter = adapter
        self._run = _run_mapping(spec)
        self._control_task_keys = control_task_keys

    @property
    def transcript(self) -> ExternalExecutionTranscript:
        return self._adapter.transcript

    @property
    def evaluation_provenance(self) -> str:
        return self._adapter.evaluation_provenance

    def execute(self, task: ScannerTask, *, trial: EvalTrialSpec) -> ScannerExecution:
        if fixture_tree_digest(task.repository) != task.fixture_digest:
            raise ExternalAdapterProtocolError(
                "scanner fixture repository tree digest does not match the task"
            )
        is_control = (task.fixture_id, task.fixture_digest) in self._control_task_keys
        evaluation_target = "control-assessment" if is_control else "vulnerability-assessment"
        result_schema = "control-prediction-v1" if is_control else "prediction-v1"
        with tempfile.TemporaryDirectory(
            prefix="cse-",
            dir=self._adapter.scanner_staging_root,
        ) as temporary:
            staged_repository = Path(temporary).resolve() / "repository"
            try:
                shutil.copytree(task.repository, staged_repository, symlinks=True)
            except OSError as exc:
                raise ExternalAdapterProtocolError(
                    "cannot create isolated scanner repository staging"
                ) from exc
            if fixture_tree_digest(staged_repository) != task.fixture_digest:
                raise ExternalAdapterProtocolError(
                    "staged scanner repository tree digest does not match the task"
                )
            _make_tree_read_only(staged_repository)
            response = self._adapter.invoke(
                kind="scanner",
                evaluation_target=evaluation_target,
                result_schema_version=result_schema,
                run=self._run,
                task={
                    "kind": "scanner",
                    "repository": str(staged_repository),
                },
                trial=trial.to_mapping(),
            )
            try:
                final_digest = fixture_tree_digest(staged_repository)
            except ValueError as exc:
                raise ExternalAdapterProtocolError(
                    "staged scanner repository changed during execution"
                ) from exc
            if final_digest != task.fixture_digest:
                raise ExternalAdapterProtocolError(
                    "staged scanner repository changed during execution"
                )
        predictions = _bind_prediction_identity(
            response.predictions,
            fixture_id=task.fixture_id,
            fixture_digest=task.fixture_digest,
        )
        candidate_set = _bind_prediction_identity(
            response.candidate_set,
            fixture_id=task.fixture_id,
            fixture_digest=task.fixture_digest,
        )
        self._adapter.finalize(
            response,
            task_binding={
                "fixtureId": task.fixture_id,
                "fixtureDigest": task.fixture_digest,
                "clusterId": task.cluster_id,
            },
            normalized_result={
                "predictions": predictions,
                "candidateSet": candidate_set,
            },
        )
        return ScannerExecution(
            predictions,
            response.telemetry,
            candidate_set,
            response.request_id,
            response.cleanup_status,
            response.response_digest,
        )


def _result_contract(run: Mapping[str, object]) -> tuple[str, str]:
    if run.get("phase") == "control_assessment":
        return "control-assessment", "control-prediction-v1"
    return "vulnerability-assessment", "prediction-v1"


def _external_packet(packet: FrozenTaskPacket) -> dict[str, object]:
    payload = dict(packet.payload)
    raw_anchor = payload.get("evidenceAnchor")
    if not isinstance(raw_anchor, Mapping) or set(raw_anchor) != {
        "sha256",
        "byteOffset",
        "byteLength",
    }:
        raise ExternalAdapterProtocolError("frozen packet evidence anchor is malformed")
    payload["evidenceAnchor"] = {
        "byteOffset": raw_anchor["byteOffset"],
        "byteLength": raw_anchor["byteLength"],
    }
    return {"payload": payload}


def _outward_task(
    task: Mapping[str, object],
    *,
    anchor_id: str,
) -> dict[str, object]:
    raw_packet = task.get("packet")
    if isinstance(raw_packet, Mapping):
        raw_payload = raw_packet.get("payload")
        if not isinstance(raw_payload, Mapping):
            raise ExternalAdapterProtocolError("external capability payload is malformed")
        payload = _json_copy(raw_payload, "external capability payload")
        raw_anchor = payload.pop("evidenceAnchor", None)
        if raw_anchor is not None:
            if not isinstance(raw_anchor, Mapping) or set(raw_anchor) != {
                "byteOffset",
                "byteLength",
            }:
                raise ExternalAdapterProtocolError(
                    "external capability evidence anchor is malformed"
                )
            payload["evidenceAnchor"] = {
                "anchorId": anchor_id,
                "byteOffset": raw_anchor["byteOffset"],
                "byteLength": raw_anchor["byteLength"],
            }
        _reject_outward_identity(payload, "external capability payload")
        return {"payload": payload}
    repository = task.get("repository")
    if isinstance(repository, str) and repository:
        if set(task) - {"kind", "repository"}:
            raise ExternalAdapterProtocolError("external scanner task has unknown fields")
        return {"repository": repository}
    copied = _json_copy(task, "external adapter task")
    _reject_outward_identity(copied, "external adapter task")
    return {"payload": copied}


def _outward_generation(
    run: Mapping[str, object],
    trial: Mapping[str, object],
) -> dict[str, object]:
    seed = trial.get("seed")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ExternalAdapterProtocolError("external adapter trial seed is invalid")
    generation: dict[str, object] = {"seed": seed}
    for source_key, outward_key in (("decoding", "decoding"), ("budgets", "budgets")):
        value = run.get(source_key)
        if value is not None:
            if not isinstance(value, Mapping):
                raise ExternalAdapterProtocolError(
                    f"external adapter {source_key} must be an object"
                )
            generation[outward_key] = _json_copy(value, f"external adapter {source_key}")
    return generation


def _reject_outward_identity(value: object, context: str) -> None:
    identity_fragments = (
        "benchmarkprotocol",
        "corpus",
        "suite",
        "fixture",
        "tree",
        "cluster",
        "packet",
        "modelprofile",
        "tokenizer",
        "chattemplate",
        "runnerapproval",
        "permit",
        "taskbinding",
    )
    if isinstance(value, Mapping):
        for key, item in value.items():
            normalized = str(key).replace("_", "").replace("-", "").lower()
            if any(fragment in normalized for fragment in identity_fragments):
                raise ExternalAdapterProtocolError(f"{context} contains stable evaluation identity")
            _reject_outward_identity(item, context)
    elif isinstance(value, list):
        for item in value:
            _reject_outward_identity(item, context)


def _packet_task_binding(packet: FrozenTaskPacket) -> dict[str, object]:
    return {
        "packetId": packet.packet_id,
        "packetDigest": packet.digest,
        "fixtureId": packet.fixture_id,
        "fixtureDigest": packet.fixture_digest,
        "clusterId": packet.cluster_id,
        "phase": packet.phase,
        "budgetTier": packet.budget_tier,
        "evidencePlacement": packet.evidence_placement,
    }


def _bind_prediction_identity(
    value: Mapping[str, Any] | None,
    *,
    fixture_id: str,
    fixture_digest: str,
) -> Mapping[str, Any] | None:
    if value is None:
        return None
    bound = dict(value)
    bound["fixtureId"] = fixture_id
    bound["fixtureDigest"] = fixture_digest
    return bound


def _make_tree_read_only(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            path.chmod(0o555)
        elif stat.S_ISREG(mode):
            path.chmod(0o444)
        else:
            raise ExternalAdapterProtocolError(
                "staged scanner repository contains an unsafe filesystem entry"
            )
    root.chmod(0o555)


def _sandbox_environment(
    spec: SandboxSpec,
    allowed_names: tuple[str, ...],
) -> dict[str, str]:
    environment = minimal_env(spec, None)
    for name in allowed_names:
        if name in os.environ:
            environment[name] = os.environ[name]
    return environment


def _run_mapping(spec: EvalRunSpec) -> dict[str, object]:
    manifest = spec.manifest_material
    protocol_inputs = manifest["protocolInputs"]
    if not isinstance(protocol_inputs, Mapping):
        raise ExternalAdapterProtocolError("evaluation run protocolInputs must be an object")
    adapter_inputs = {
        str(key): value
        for key, value in protocol_inputs.items()
        if key not in {"gold", "scorer", "controlSuite", "taskPackets"}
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


def _failed_response(
    process: _ExternalProcessOutcome,
    *,
    status: str,
    request_id: str,
    task_id: str,
    run_handle: str,
    anchor_id: str,
    stage_before: str,
    stage_after: str,
) -> ExternalAdapterResponse:
    return ExternalAdapterResponse(
        status,
        None,
        None,
        None,
        ExecutionTelemetry.failed(
            status,
            schema_attempts=1 if status == "schema_error" else 0,
        ),
        request_id,
        task_id,
        hashlib.sha256(process.stdout).hexdigest(),
        run_handle,
        anchor_id,
        process.process_start_digest,
        process.process_exit_digest,
        stage_before,
        stage_after,
        process.cleanup_status,
    )


def _parse_response(
    value: bytes,
    *,
    request_id: str,
    task_id: str,
    kind: str,
    run_handle: str,
    anchor_id: str,
    process_start_digest: str,
    process_exit_digest: str,
    stage_before_digest: str,
    stage_after_digest: str,
    cleanup_status: str,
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
        raise ExternalAdapterProtocolError("completed agentic response requires policy telemetry")
    if kind != "agentic" and policy is not None:
        raise ExternalAdapterProtocolError("non-agentic response cannot contain policy telemetry")
    return ExternalAdapterResponse(
        status,
        predictions,
        candidate_set,
        policy,
        telemetry,
        request_id,
        task_id,
        hashlib.sha256(value).hexdigest(),
        run_handle,
        anchor_id,
        process_start_digest,
        process_exit_digest,
        stage_before_digest,
        stage_after_digest,
        cleanup_status,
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
        except (PermissionError, ProcessLookupError):
            pass
    if process.poll() is None:
        with suppress(ProcessLookupError):
            process.kill()


def _cleanup_process(
    process: subprocess.Popen[bytes],
    threads: tuple[threading.Thread, ...],
) -> str:
    """Best-effort bounded diagnostic cleanup; never claims descendant containment."""

    try:
        _wait_after_termination(process)
        _terminate_process_group(process)
        _require_process_group_reaped(process)
        _join_io_threads(process, threads)
    except (ExternalAdapterProtocolError, OSError, subprocess.SubprocessError):
        _terminate_process_group(process)
        with suppress(subprocess.SubprocessError):
            process.wait(timeout=1)
        for thread in threads:
            thread.join(timeout=0.1)
        return "uncertain"
    return "complete"


def _wait_after_termination(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(process)
        raise ExternalAdapterProtocolError("external adapter process did not terminate") from exc


def _require_process_group_reaped(process: subprocess.Popen[bytes]) -> None:
    if os.name != "posix":
        return
    deadline = time.monotonic() + 1.0
    while True:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return
        except PermissionError as exc:
            raise ExternalAdapterProtocolError(
                "external adapter process group could not be verified"
            ) from exc
        if time.monotonic() >= deadline:
            raise ExternalAdapterProtocolError("external adapter process group did not terminate")
        time.sleep(0.01)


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
        raise ExternalAdapterProtocolError("external adapter output capture did not terminate")


def _parse_telemetry(value: object, status: str) -> ExecutionTelemetry:
    if not isinstance(value, Mapping):
        raise ExternalAdapterProtocolError("external adapter telemetry must be an object")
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
        raise ExternalAdapterProtocolError("external adapter telemetry fields are invalid")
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
        raise ExternalAdapterProtocolError(f"external adapter {context} must be an object or null")
    return cast(Mapping[str, Any], value)


def _reject_authority_material(value: object, context: str) -> None:
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = "".join(character for character in str(raw_key).lower() if character.isalnum())
            if key.startswith(
                (
                    "gold",
                    "expected",
                    "groundtruth",
                    "scorer",
                    "score",
                    "metric",
                    "threshold",
                )
            ):
                raise ExternalAdapterProtocolError(
                    f"{context} contains forbidden host authority material"
                )
            _reject_authority_material(item, context)
    elif isinstance(value, list):
        for item in value:
            _reject_authority_material(item, context)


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


def _digest_json(value: object, context: str) -> str:
    return hashlib.sha256(_canonical(value, context)).hexdigest()
