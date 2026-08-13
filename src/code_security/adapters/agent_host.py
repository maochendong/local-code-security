"""Host driver for JSONL Agent CLI v1 subprocesses (design spec §5.2-§5.5).

The driver owns one agent task end to end: it creates the task directory,
spawns the sandboxed agent process, performs the handshake, dispatches tool
calls, stages the single ``submit_phase_result`` submission durably, verifies
the trailing completion, and promotes the staged submission to the phase
ledger. Every failure path marks the task row and abandons the pending
submission so partial results stay diagnostic-only.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import socket
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from code_security.adapters.agent_protocol import (
    HELLO_TYPE,
    MAX_LINE_BYTES,
    PROTOCOL_VERSION,
    READ_TOOL_NAMES,
    SUBMIT_TOOL_NAME,
    AgentBackendError,
    AgentCancelled,
    AgentExited,
    AgentHandshakeTimeout,
    AgentHello,
    AgentProtocolError,
    AgentResultMissing,
    AgentStartFailed,
    AgentTaskCompleted,
    AgentTaskTimeout,
    AgentToolCall,
    AgentToolDenied,
    HostTaskCancel,
    HostTaskStart,
    HostToolResult,
    ToolSpec,
    canonical_payload_digest,
    host_message_bytes,
    parse_agent_line,
    wire_schema_name,
)
from code_security.adapters.agent_sandbox import (
    AgentSandboxError,
    AgentSandboxUnavailable,
    SandboxSpec,
    minimal_env,
    select_sandbox,
)
from code_security.adapters.model import CancellationToken, ModelUsage
from code_security.adapters.sqlite import (
    AgentSubmissionEntry,
    AgentSubmissionRecord,
    AgentTaskEntry,
    SQLiteScanRepository,
)
from code_security.adapters.submissions import (
    STAGED_RESULT_NAME,
    SubmissionConflict,
    SubmissionStore,
)
from code_security.application.agent_tools import AgentToolset
from code_security.config import AgentConfig, ModelProfile
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import ContractError, SchemaRegistry
from code_security.domain.models import sha256_bytes
from code_security.domain.states import ScanPhase

TOOL_RESULT_LIMIT_BYTES = 512 * 1024
_KILL_GRACE_SECONDS = 2.0
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1"})

_OBJECT: Mapping[str, Any] = {"type": "object"}
TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="list_review_items",
        description="List review items (chunks) in scope, optionally filtered by path prefix.",
        arguments_schema={
            "type": "object",
            "properties": {"pathPrefix": {"type": "string"}},
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="read_source_excerpt",
        description="Read a line-ranged excerpt of one in-scope source file.",
        arguments_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "startLine": {"type": "integer"},
                "endLine": {"type": "integer"},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="search_source",
        description="Literal case-sensitive substring search over in-scope source files.",
        arguments_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "scope": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="get_symbol_context",
        description="Return the full chunk content for a path plus symbol or line.",
        arguments_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "symbol": {"type": "string"},
                "line": {"type": "integer"},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="get_file_summary",
        description="Return chunk summaries and risk tags for one in-scope file.",
        arguments_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="get_threat_model",
        description="Return the scan threat model packet when the phase allows it.",
        arguments_schema=_OBJECT,
    ),
    ToolSpec(
        name="get_existing_candidates",
        description="List candidates already recorded in the scan ledger.",
        arguments_schema=_OBJECT,
    ),
    ToolSpec(
        name=SUBMIT_TOOL_NAME,
        description="Submit the final phase result payload; the only authoritative channel.",
        arguments_schema={
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
            "additionalProperties": False,
        },
    ),
)


@dataclass(frozen=True)
class AgentRunRequest:
    """Everything the host needs to run one agent task."""

    task_id: str
    scan_id: str
    phase: ScanPhase
    result_schema: str
    task_input: Mapping[str, Any]
    agent_name: str
    agent: AgentConfig
    profile: ModelProfile
    prompt_digest: str
    snapshot_root: Path
    toolset: AgentToolset
    lease_id: str
    generation: int
    parent_task_id: str | None = None


@dataclass(frozen=True)
class AgentRunOutcome:
    """The promoted result of one agent task."""

    task_id: str
    submission_id: str
    payload_digest: str
    payload: Mapping[str, Any]
    usage: ModelUsage
    denied_tool_calls: int
    schema_rejections: int


class _CancelRequested(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class AgentHostDriver:
    """Runs one JSONL agent subprocess per task under the platform sandbox."""

    def __init__(
        self,
        *,
        repository: SQLiteScanRepository,
        scan_root: Path,
        state_dir: Path,
        clock: Callable[[], float] = time.time,
        schemas: SchemaRegistry | None = None,
    ) -> None:
        self._repository = repository
        self._scan_root = scan_root
        self._state_dir = state_dir
        self._clock = clock
        self._schemas = schemas or SchemaRegistry()

    async def run(
        self,
        request: AgentRunRequest,
        cancellation: CancellationToken,
    ) -> AgentRunOutcome:
        store = SubmissionStore(scan_root=self._scan_root)
        start = HostTaskStart(
            task_id=request.task_id,
            scan_id=request.scan_id,
            phase=request.phase.value,
            context_budget=request.profile.working_context,
            result_schema=wire_schema_name(request.result_schema),
            input=request.task_input,
            tools=TOOL_SPECS,
        )
        start_bytes = host_message_bytes(start)
        store.create_task_dir(request.task_id, start_bytes)
        process: asyncio.subprocess.Process | None = None
        stderr_pump: asyncio.Task[None] | None = None
        try:
            argv, spec = self._spawn_plan(request)
            process = await self._spawn(argv, spec, request)
            stderr_pump = asyncio.create_task(
                self._pump_stderr(process, store, request.task_id)
            )
            hello = await self._handshake(process, request, cancellation, store)
            self._begin_task(request, hello, start_bytes)
            await self._send(process, start_bytes, store, request.task_id)
            return await self._event_loop(process, request, cancellation, store)
        except _CancelRequested as exc:
            await self._cancel_process(process, request, store, exc.reason)
            self._mark_failed(request, AgentCancelled.code, f"cancelled: {exc.reason}")
            raise AgentCancelled(exc.reason) from None
        except AgentBackendError as exc:
            await self._stop_process(process, _KILL_GRACE_SECONDS)
            self._mark_failed(request, exc.code, str(exc))
            raise
        finally:
            if stderr_pump is not None:
                try:
                    await asyncio.wait_for(stderr_pump, _KILL_GRACE_SECONDS)
                except (TimeoutError, OSError, asyncio.CancelledError):
                    stderr_pump.cancel()

    # ------------------------------------------------------------------ setup

    def _spawn_plan(self, request: AgentRunRequest) -> tuple[list[str], SandboxSpec]:
        command = self._resolve_command(request.agent.command)
        spec = SandboxSpec(
            snapshot_root=request.snapshot_root,
            agent_work=self._agent_work(request.task_id),
            state_dir=self._state_dir,
            model_endpoint=self._model_endpoint(request.profile.base_url),
            extra_readonly=self._extra_readonly(command),
        )
        try:
            sandbox = select_sandbox(
                spec, allow_unsandboxed=request.agent.allow_unsandboxed_agent
            )
            return sandbox.wrap_argv(command, spec), spec
        except AgentSandboxUnavailable as exc:
            raise AgentStartFailed(f"agent sandbox unavailable: {exc}") from exc
        except AgentSandboxError as exc:
            raise AgentStartFailed(f"agent sandbox refused the layout: {exc}") from exc

    @staticmethod
    def _resolve_command(command: Sequence[str]) -> list[str]:
        resolved = list(command)
        executable = resolved[0]
        if "/" not in executable:
            found = shutil.which(executable)
            if found is None:
                raise AgentStartFailed(f"agent executable not found: {executable}")
            resolved[0] = found
        path = Path(resolved[0]).expanduser()
        if not path.is_file():
            raise AgentStartFailed(f"agent executable not found: {resolved[0]}")
        resolved[0] = str(path.resolve())
        return resolved

    @staticmethod
    def _model_endpoint(base_url: str) -> tuple[str, int]:
        parsed = urlsplit(base_url)
        host = parsed.hostname
        if not host:
            raise AgentStartFailed(f"model base_url has no host: {base_url!r}")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host in _LOOPBACK_HOSTS:
            return "127.0.0.1", port
        # The sandbox denies DNS, so the endpoint must be numeric by the time the
        # agent runs; resolve it host-side (design spec §5.4 platform note).
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        except OSError as exc:
            raise AgentStartFailed(f"cannot resolve model endpoint {host!r}") from exc
        if not infos:
            raise AgentStartFailed(f"cannot resolve model endpoint {host!r}")
        return str(infos[0][4][0]), port

    def _agent_work(self, task_id: str) -> Path:
        return self._scan_root / "tasks" / task_id / "agent-work"

    @staticmethod
    def _extra_readonly(command: Sequence[str]) -> tuple[Path, ...]:
        candidates = {
            Path(command[0]).resolve().parent,
            Path(sys.prefix).resolve(),
            Path(sys.base_prefix).resolve(),
        }
        return tuple(sorted(path for path in candidates if path.is_dir()))

    async def _spawn(
        self,
        argv: Sequence[str],
        spec: SandboxSpec,
        request: AgentRunRequest,
    ) -> asyncio.subprocess.Process:
        profile = request.profile
        env = minimal_env(spec, profile.api_key_env)
        env.update(
            {
                "CODE_SECURITY_AGENT_BASE_URL": profile.base_url,
                "CODE_SECURITY_AGENT_MODEL": profile.model,
                "CODE_SECURITY_AGENT_WORKING_CONTEXT": str(profile.working_context),
                "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS": str(profile.max_output_tokens),
                "CODE_SECURITY_AGENT_CONTEXT_WINDOW": str(profile.context_window),
                # The read-only repository snapshot the agent investigates.
                "CODE_SECURITY_AGENT_SNAPSHOT_ROOT": str(spec.snapshot_root),
                # Loopback model endpoints must connect directly even on hosts
                # with a system-wide proxy configured.
                "NO_PROXY": "127.0.0.1,localhost,::1",
                "no_proxy": "127.0.0.1,localhost,::1",
            }
        )
        if profile.api_key_env is not None:
            env["CODE_SECURITY_AGENT_API_KEY_ENV"] = profile.api_key_env
        try:
            return await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(spec.agent_work),
                env=env,
                limit=MAX_LINE_BYTES + 2,
            )
        except OSError as exc:
            raise AgentStartFailed(f"cannot spawn agent process: {exc}") from exc

    # ------------------------------------------------------------------ phases

    async def _handshake(
        self,
        process: asyncio.subprocess.Process,
        request: AgentRunRequest,
        cancellation: CancellationToken,
        store: SubmissionStore,
    ) -> AgentHello:
        line = await self._read_line(
            process,
            cancellation,
            timeout=request.agent.startup_timeout_seconds,
            timeout_error=AgentHandshakeTimeout(
                f"no agent.hello within {request.agent.startup_timeout_seconds:g}s"
            ),
        )
        if line is None:
            raise AgentExited("agent exited before the handshake")
        store.append_event(request.task_id, line)
        message = parse_agent_line(line)
        if not isinstance(message, AgentHello):
            raise AgentProtocolError(f"expected {HELLO_TYPE}, got a different message")
        if message.protocol != PROTOCOL_VERSION:
            raise AgentProtocolError(f"incompatible agent protocol: {message.protocol!r}")
        return message

    def _begin_task(
        self,
        request: AgentRunRequest,
        hello: AgentHello,
        start_bytes: bytes,
    ) -> None:
        entry = AgentTaskEntry(
            task_id=request.task_id,
            phase=request.phase,
            backend="local_agent",
            protocol=PROTOCOL_VERSION,
            agent_name=hello.agent_name,
            agent_version=hello.agent_version,
            request_digest=sha256_bytes(start_bytes),
            schema_name=request.result_schema,
            schema_digest=self._schemas.digest(request.result_schema),
            prompt_digest=request.prompt_digest,
            parent_task_id=request.parent_task_id,
        )
        accepted = self._repository.begin_agent_task(
            scan_id=request.scan_id,
            lease_id=request.lease_id,
            generation=request.generation,
            task=entry,
            now=self._clock(),
        )
        if not accepted:
            raise AgentCancelled("stale_lease")
        running = self._repository.mark_agent_task_running(
            scan_id=request.scan_id,
            lease_id=request.lease_id,
            generation=request.generation,
            task_id=request.task_id,
            now=self._clock(),
        )
        if not running:
            raise AgentCancelled("stale_lease")

    async def _event_loop(
        self,
        process: asyncio.subprocess.Process,
        request: AgentRunRequest,
        cancellation: CancellationToken,
        store: SubmissionStore,
    ) -> AgentRunOutcome:
        deadline = time.monotonic() + request.agent.task_timeout_seconds
        staged: AgentSubmissionRecord | None = None
        completed: AgentTaskCompleted | None = None
        denied_tool_calls = 0
        schema_rejections = 0
        seen_call_ids: set[str] = set()

        while completed is None:
            line = await self._read_line(
                process,
                cancellation,
                timeout=deadline - time.monotonic(),
                timeout_error=AgentTaskTimeout(
                    f"agent task exceeded {request.agent.task_timeout_seconds:g}s"
                ),
            )
            if line is None:
                raise AgentExited("agent exited before completing the task")
            message = parse_agent_line(line)
            if isinstance(message, AgentHello):
                raise AgentProtocolError("duplicate agent.hello")
            store.append_event(request.task_id, line)
            if isinstance(message, AgentTaskCompleted):
                completed = message
                continue
            if not isinstance(message, AgentToolCall):
                continue  # agent.progress is already recorded in events.jsonl
            if message.call_id in seen_call_ids:
                raise AgentProtocolError(f"duplicate call id: {message.call_id!r}")
            seen_call_ids.add(message.call_id)
            if message.name == SUBMIT_TOOL_NAME:
                result, staged, schema_rejections = self._handle_submit(
                    request, store, message, staged, schema_rejections
                )
            elif message.name in READ_TOOL_NAMES:
                result, denied_tool_calls = self._handle_read_tool(
                    request, message, denied_tool_calls
                )
            else:
                denied_tool_calls += 1
                result = HostToolResult(
                    call_id=message.call_id,
                    ok=False,
                    result=None,
                    error=f"tool denied: {message.name}",
                )
            await self._send(process, host_message_bytes(result), store, request.task_id)

        usage, payload, record = await self._finish(
            process, request, cancellation, store, staged, completed
        )
        return AgentRunOutcome(
            task_id=request.task_id,
            submission_id=record.submission_id,
            payload_digest=record.payload_digest,
            payload=payload,
            usage=usage,
            denied_tool_calls=denied_tool_calls,
            schema_rejections=schema_rejections,
        )

    def _handle_read_tool(
        self,
        request: AgentRunRequest,
        call: AgentToolCall,
        denied_tool_calls: int,
    ) -> tuple[HostToolResult, int]:
        try:
            result = request.toolset.execute(call.name, call.arguments)
        except (AgentToolDenied, AgentProtocolError) as exc:
            denied_tool_calls += 1
            return (
                HostToolResult(call_id=call.call_id, ok=False, result=None, error=str(exc)),
                denied_tool_calls,
            )
        encoded = json.dumps(result, ensure_ascii=False).encode("utf-8")
        if len(encoded) > TOOL_RESULT_LIMIT_BYTES:
            return (
                HostToolResult(
                    call_id=call.call_id,
                    ok=False,
                    result=None,
                    error="tool result exceeded the size limit",
                ),
                denied_tool_calls,
            )
        return (
            HostToolResult(call_id=call.call_id, ok=True, result=result, error=None),
            denied_tool_calls,
        )

    def _handle_submit(
        self,
        request: AgentRunRequest,
        store: SubmissionStore,
        call: AgentToolCall,
        staged: AgentSubmissionRecord | None,
        schema_rejections: int,
    ) -> tuple[HostToolResult, AgentSubmissionRecord | None, int]:
        payload = call.arguments.get("payload")
        if not isinstance(payload, dict):
            schema_rejections += 1
            return (
                HostToolResult(
                    call_id=call.call_id,
                    ok=False,
                    result=None,
                    error="submit_phase_result requires an object 'payload'",
                ),
                staged,
                schema_rejections,
            )
        if staged is not None:
            if canonical_payload_digest(payload) == staged.payload_digest:
                return self._submit_ack(call, staged), staged, schema_rejections
            raise AgentProtocolError("conflicting submission payload for a staged task")
        try:
            self._schemas.validate(request.result_schema, payload)
        except ContractError as exc:
            schema_rejections += 1
            return (
                HostToolResult(
                    call_id=call.call_id,
                    ok=False,
                    result=None,
                    error=f"schema validation failed: {exc}",
                ),
                staged,
                schema_rejections,
            )
        canonical = canonical_bytes(payload)
        try:
            digest = store.stage_accepted_result(request.task_id, canonical)
        except SubmissionConflict as exc:
            raise AgentProtocolError(str(exc)) from exc
        record = self._repository.stage_agent_submission(
            scan_id=request.scan_id,
            lease_id=request.lease_id,
            generation=request.generation,
            task_id=request.task_id,
            submission=AgentSubmissionEntry(
                submission_id=f"submission_{uuid.uuid4().hex}",
                canonicalization_version="rfc8785-v1",
                payload_digest=digest,
                artifact_digest=digest,
                host_path=(f"tasks/{request.task_id}/host/{STAGED_RESULT_NAME}"),
            ),
            now=self._clock(),
        )
        if record is None:
            raise AgentCancelled("stale_lease")
        return self._submit_ack(call, record), record, schema_rejections

    @staticmethod
    def _submit_ack(call: AgentToolCall, record: AgentSubmissionRecord) -> HostToolResult:
        return HostToolResult(
            call_id=call.call_id,
            ok=True,
            result={
                "submissionId": record.submission_id,
                "artifactRef": f"host/{STAGED_RESULT_NAME}",
                "sha256": record.artifact_digest,
            },
            error=None,
        )

    async def _finish(
        self,
        process: asyncio.subprocess.Process,
        request: AgentRunRequest,
        cancellation: CancellationToken,
        store: SubmissionStore,
        staged: AgentSubmissionRecord | None,
        completed: AgentTaskCompleted,
    ) -> tuple[ModelUsage, Mapping[str, Any], AgentSubmissionRecord]:
        if staged is None:
            raise AgentResultMissing("agent completed without an accepted submission")
        if completed.task_id != request.task_id:
            raise AgentProtocolError("completion references a different task")
        if (
            completed.submission_id != staged.submission_id
            or completed.sha256 != staged.artifact_digest
        ):
            raise AgentProtocolError("completion does not match the staged submission")
        usage_input = completed.usage.input_tokens if completed.usage else None
        usage_output = completed.usage.output_tokens if completed.usage else None
        confirmed = self._repository.record_agent_completion(
            scan_id=request.scan_id,
            lease_id=request.lease_id,
            generation=request.generation,
            task_id=request.task_id,
            submission_id=staged.submission_id,
            payload_digest=staged.payload_digest,
            input_tokens=usage_input,
            output_tokens=usage_output,
            now=self._clock(),
        )
        if not confirmed:
            raise AgentCancelled("stale_lease")
        trailing = await self._read_line(
            process,
            cancellation,
            timeout=request.agent.completion_exit_grace_seconds,
            timeout_error=AgentExited("agent did not close stdout after completion"),
        )
        if trailing is not None:
            raise AgentProtocolError("output after task completion")
        exit_code = await self._await_exit(
            process, request.agent.completion_exit_grace_seconds
        )
        self._repository.mark_agent_task_exited(
            scan_id=request.scan_id,
            task_id=request.task_id,
            exit_code=exit_code,
            now=self._clock(),
        )
        promoted = self._repository.promote_agent_submission(
            scan_id=request.scan_id,
            lease_id=request.lease_id,
            generation=request.generation,
            task_id=request.task_id,
            submission_id=staged.submission_id,
            payload_digest=staged.payload_digest,
            now=self._clock(),
        )
        if not promoted:
            reason = cancellation.reason if cancellation.cancelled else "stale_lease"
            raise AgentCancelled(reason)
        content, _ = store.read_staged_result(request.task_id)
        payload = json.loads(content)
        if not isinstance(payload, dict):
            raise AgentProtocolError("staged payload is not a JSON object")
        available = usage_input is not None and usage_output is not None
        usage = ModelUsage(usage_input, usage_output, available)
        return usage, payload, staged

    # ------------------------------------------------------------------ plumbing

    async def _read_line(
        self,
        process: asyncio.subprocess.Process,
        cancellation: CancellationToken,
        *,
        timeout: float,
        timeout_error: AgentBackendError,
    ) -> bytes | None:
        if process.stdout is None:
            raise AgentExited("agent stdout is closed")
        read_task = asyncio.create_task(process.stdout.readline())
        cancel_task = asyncio.create_task(cancellation.wait())
        try:
            done, _ = await asyncio.wait(
                {read_task, cancel_task},
                timeout=max(timeout, 0.0),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                raise timeout_error
            if cancel_task in done:
                raise _CancelRequested(cancellation.reason or "cancelled")
            try:
                line = read_task.result()
            except ValueError as exc:
                # StreamReader.readline() surfaces LimitOverrunError as
                # ValueError when no separator arrives within the limit.
                raise AgentProtocolError("agent line exceeds the size limit") from exc
            return line if line else None
        finally:
            read_task.cancel()
            cancel_task.cancel()

    async def _send(
        self,
        process: asyncio.subprocess.Process,
        payload: bytes,
        store: SubmissionStore,
        task_id: str,
    ) -> None:
        if process.stdin is None:
            raise AgentExited("agent stdin is closed")
        store.append_event(task_id, payload)
        try:
            process.stdin.write(payload)
            await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise AgentExited("agent closed its stdin") from exc

    async def _await_exit(self, process: asyncio.subprocess.Process, grace: float) -> int:
        try:
            exit_code = await asyncio.wait_for(process.wait(), grace)
        except TimeoutError:
            await self._stop_process(process, _KILL_GRACE_SECONDS)
            raise AgentExited("agent did not exit within the completion grace") from None
        if exit_code != 0:
            raise AgentExited(f"agent exited with status {exit_code}")
        return exit_code

    async def _cancel_process(
        self,
        process: asyncio.subprocess.Process | None,
        request: AgentRunRequest,
        store: SubmissionStore,
        reason: str,
    ) -> None:
        if process is None or process.returncode is not None:
            return
        with contextlib.suppress(AgentBackendError):
            await self._send(
                process,
                host_message_bytes(HostTaskCancel(reason=reason[:200])),
                store,
                request.task_id,
            )
        try:
            await asyncio.wait_for(process.wait(), request.agent.cancel_grace_seconds)
            return
        except TimeoutError:
            pass
        await self._stop_process(process, _KILL_GRACE_SECONDS)

    @staticmethod
    async def _stop_process(
        process: asyncio.subprocess.Process | None, grace: float
    ) -> None:
        if process is None or process.returncode is not None:
            return
        try:
            process.terminate()
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(process.wait(), grace)
        except TimeoutError:
            process.kill()
            await process.wait()

    async def _pump_stderr(
        self,
        process: asyncio.subprocess.Process,
        store: SubmissionStore,
        task_id: str,
    ) -> None:
        if process.stderr is None:
            return
        while True:
            chunk = await process.stderr.read(4096)
            if not chunk:
                return
            store.append_stderr(task_id, chunk)

    def _mark_failed(self, request: AgentRunRequest, code: str, message: str) -> None:
        # Failure diagnostics must never mask the primary error.
        with contextlib.suppress(Exception):
            self._repository.mark_agent_task_failed(
                scan_id=request.scan_id,
                task_id=request.task_id,
                error_code=code,
                error_message=message[:500],
                now=self._clock(),
            )


__all__ = ["TOOL_SPECS", "AgentHostDriver", "AgentRunOutcome", "AgentRunRequest"]
