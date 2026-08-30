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
import os
import secrets
import shutil
import signal
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import Any

import httpx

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
from code_security.adapters.model import (
    CancellationToken,
    ModelBackendError,
    ModelCallObserver,
    ModelContextExceeded,
    ModelHTTPError,
    ModelUsage,
    TokenCounter,
    build_token_counter,
)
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
from code_security.domain.errors import BudgetExceeded
from code_security.domain.models import sha256_bytes
from code_security.domain.states import ScanPhase

TOOL_RESULT_LIMIT_BYTES = 512 * 1024
_KILL_GRACE_SECONDS = 2.0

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
    model_call_observer: ModelCallObserver | None = None
    token_counter: TokenCounter | None = None
    model_telemetry: AgentModelTelemetry | None = None


@dataclass(slots=True)
class AgentModelTelemetry:
    """Host-observed model request telemetry, optionally shared across retries."""

    request_count: int = 0
    measured_input_tokens: int = 0
    measured_output_tokens: int = 0
    usage_unavailable_count: int = 0

    def begin_request(self) -> None:
        self.request_count += 1

    def finish_request(self, usage: ModelUsage) -> None:
        if not usage.available or usage.input_tokens is None or usage.output_tokens is None:
            self.usage_unavailable_count += 1
            return
        self.measured_input_tokens += usage.input_tokens
        self.measured_output_tokens += usage.output_tokens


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
    request_count: int
    measured_input_tokens: int
    measured_output_tokens: int
    usage_unavailable_count: int


class _CancelRequested(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _AgentModelProxy:
    """Task-local, fixed-upstream HTTP proxy and authoritative call boundary."""

    _HEADER_LIMIT_BYTES = 64 * 1024
    _REASONING_CONTROL_KEYS = frozenset(
        {
            "reasoning",
            "reasoning_effort",
            "thinking",
            "enable_thinking",
            "chat_template_kwargs",
        }
    )

    def __init__(
        self,
        request: AgentRunRequest,
        *,
        max_response_bytes: int,
    ) -> None:
        self._request = request
        self._max_response_bytes = max_response_bytes
        self._counter = request.token_counter or build_token_counter(
            request.profile.tokenizer,
            max_response_bytes=max_response_bytes,
        )
        self._server: asyncio.Server | None = None
        self._client: httpx.AsyncClient | None = None
        self._handlers: set[asyncio.Task[Any]] = set()
        self._failure: asyncio.Future[BaseException] | None = None
        self._port: int | None = None
        self._proxy_token = secrets.token_urlsafe(32)
        self._telemetry = AgentModelTelemetry()

    @property
    def endpoint(self) -> tuple[str, int]:
        if self._port is None:
            raise AgentStartFailed("agent model proxy has not started")
        return ("127.0.0.1", self._port)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.endpoint[1]}/v1"

    @property
    def proxy_token(self) -> str:
        return self._proxy_token

    @property
    def forward_attempts(self) -> int:
        return self._telemetry.request_count

    @property
    def telemetry(self) -> AgentModelTelemetry:
        return self._telemetry

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._failure = loop.create_future()
        timeout = httpx.Timeout(self._request.agent.task_timeout_seconds)
        # The fixed upstream must not be redirected through ambient proxy
        # configuration; endpoint selection belongs to the model profile.
        self._client = httpx.AsyncClient(timeout=timeout, trust_env=False)
        try:
            self._server = await asyncio.start_server(
                self._handle_connection,
                host="127.0.0.1",
                port=0,
                limit=self._HEADER_LIMIT_BYTES + 1,
            )
        except OSError as exc:
            await self._client.aclose()
            self._client = None
            raise AgentStartFailed("cannot start task-local model proxy") from exc
        sockets = self._server.sockets or ()
        if not sockets:
            await self.close()
            raise AgentStartFailed("task-local model proxy did not bind a socket")
        self._port = int(sockets[0].getsockname()[1])

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        current = asyncio.current_task()
        handlers = tuple(task for task in self._handlers if task is not current)
        for task in handlers:
            task.cancel()
        if handlers:
            await asyncio.gather(*handlers, return_exceptions=True)
        self._handlers.clear()
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def wait_failure(self) -> BaseException:
        if self._failure is None:
            raise AgentStartFailed("agent model proxy has not started")
        return await asyncio.shield(self._failure)

    def failure(self) -> BaseException | None:
        if self._failure is None or not self._failure.done():
            return None
        return self._failure.result()

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._handlers.add(task)
        try:
            await self._serve_one_request(reader, writer)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_failure(exc)
            await self._write_response(writer, 502, b'{"error":"model proxy failure"}')
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
            if task is not None:
                self._handlers.discard(task)

    async def _serve_one_request(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_headers = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            await self._write_response(writer, 431, b'{"error":"invalid headers"}')
            return
        if len(raw_headers) > self._HEADER_LIMIT_BYTES:
            await self._write_response(writer, 431, b'{"error":"headers too large"}')
            return
        parsed = self._parse_headers(raw_headers)
        if parsed is None:
            await self._write_response(writer, 400, b'{"error":"invalid request"}')
            return
        target, headers, content_length = parsed
        if target != "/v1/chat/completions":
            await self._write_response(writer, 404, b'{"error":"route denied"}')
            return
        expected_authorization = f"Bearer {self._proxy_token}"
        authorization = headers.get("authorization", "")
        if not secrets.compare_digest(authorization, expected_authorization):
            await self._write_response(writer, 401, b'{"error":"unauthorized"}')
            return
        if content_length > self._max_response_bytes:
            oversize_error = ModelContextExceeded(
                "agent model request exceeded max_response_bytes"
            )
            self._record_failure(oversize_error)
            await self._write_response(writer, 413, b'{"error":"request too large"}')
            return
        try:
            body = await reader.readexactly(content_length)
        except asyncio.IncompleteReadError:
            await self._write_response(writer, 400, b'{"error":"incomplete request"}')
            return
        try:
            request_value = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            await self._write_response(writer, 400, b'{"error":"invalid JSON"}')
            return
        if not isinstance(request_value, Mapping):
            await self._write_response(writer, 400, b'{"error":"invalid JSON object"}')
            return
        try:
            normalized_request = self._normalize_request(request_value)
            canonical_request_bytes = canonical_bytes(normalized_request)
            canonical_request = canonical_request_bytes.decode("utf-8")
        except (ModelBackendError, TypeError, ValueError, UnicodeError) as exc:
            canonical_error = (
                exc
                if isinstance(exc, ModelBackendError)
                else ModelBackendError("agent model request cannot be canonicalized")
            )
            self._record_failure(canonical_error)
            await self._write_response(writer, 400, b'{"error":"request rejected"}')
            return
        try:
            estimated_input = await self._counter.count(canonical_request)
            profile = self._request.profile
            if estimated_input + profile.max_output_tokens > profile.working_context:
                raise ModelContextExceeded(
                    f"estimated input {estimated_input} + reserved completion "
                    f"{profile.max_output_tokens} exceeds working context "
                    f"{profile.working_context}"
                )
            if self.forward_attempts >= self._request.agent.max_model_calls_per_task:
                limit = self._request.agent.max_model_calls_per_task
                raise BudgetExceeded(
                    ("model_calls",),
                    budget={
                        "dimensions": ["model_calls"],
                        "scope": "agent_task",
                        "usage": {
                            "modelCalls": {"used": self.forward_attempts, "limit": limit}
                        },
                    },
                )
            observer = self._request.model_call_observer
            reservation = observer.started(estimated_input) if observer else None
            self._begin_forward()
        except BaseException as exc:
            self._record_failure(exc)
            await self._write_response(writer, 429, b'{"error":"request budget denied"}')
            return

        try:
            status, content_type, response_body = await self._forward(
                canonical_request_bytes
            )
        except BaseException as exc:
            self._finish_forward(ModelUsage(None, None, False))
            if observer is not None:
                observer.abandoned(reservation)
            if isinstance(exc, ModelBackendError):
                self._record_failure(exc)
            await self._write_response(writer, 502, b'{"error":"upstream failure"}')
            return
        try:
            usage = (
                ModelUsage(None, None, False)
                if status >= 400
                else self._usage(response_body)
            )
            self._finish_forward(usage)
            if observer is not None:
                if status >= 400:
                    observer.abandoned(reservation)
                else:
                    observer.finished(reservation, usage)
        except BaseException as exc:
            self._record_failure(exc)
            await self._write_response(writer, 500, b'{"error":"accounting failure"}')
            return
        await self._write_response(
            writer,
            status,
            response_body,
            content_type=content_type,
        )

    async def _forward(
        self,
        body: bytes,
    ) -> tuple[int, str, bytes]:
        if self._client is None:
            raise AgentStartFailed("agent model proxy is closed")
        profile = self._request.profile
        headers = {"content-type": "application/json"}
        if profile.api_key_env and (key := os.environ.get(profile.api_key_env)):
            headers["authorization"] = f"Bearer {key}"
        url = f"{profile.base_url.rstrip('/')}/chat/completions"
        try:
            async with self._client.stream(
                "POST",
                url,
                content=body,
                headers=headers,
            ) as response:
                response_body = await self._read_response(response)
                content_type = self._safe_content_type(
                    response.headers.get("content-type", "application/json")
                )
                return response.status_code, content_type, response_body
        except httpx.HTTPError as exc:
            raise ModelHTTPError(
                f"agent model proxy upstream failed: {type(exc).__name__}"
            ) from exc

    def _begin_forward(self) -> None:
        self._telemetry.begin_request()
        shared = self._request.model_telemetry
        if shared is not None:
            shared.begin_request()

    def _finish_forward(self, usage: ModelUsage) -> None:
        self._telemetry.finish_request(usage)
        shared = self._request.model_telemetry
        if shared is not None:
            shared.finish_request(usage)

    def _normalize_request(self, value: Mapping[str, Any]) -> dict[str, Any]:
        profile = self._request.profile
        normalized = dict(value)
        model = normalized.get("model")
        if model is not None and model != profile.model:
            raise ModelBackendError(
                "agent model request violates fixed execution profile: model"
            )
        normalized["model"] = profile.model

        for key in ("max_tokens", "max_completion_tokens"):
            configured = normalized.get(key)
            if configured is None:
                continue
            if (
                isinstance(configured, bool)
                or not isinstance(configured, int)
                or configured <= 0
                or configured > profile.max_output_tokens
            ):
                raise ModelBackendError(
                    "agent model request violates fixed execution profile: output limit"
                )
        normalized.pop("max_completion_tokens", None)
        normalized["max_tokens"] = profile.max_output_tokens

        stream = normalized.get("stream", False)
        if not isinstance(stream, bool) or stream:
            raise ModelBackendError(
                "agent model request violates fixed execution profile: streaming"
            )
        normalized["stream"] = False

        temperature = normalized.get("temperature", 0)
        if (
            isinstance(temperature, bool)
            or not isinstance(temperature, (int, float))
            or float(temperature) != 0.0
        ):
            raise ModelBackendError(
                "agent model request violates fixed execution profile: temperature"
            )
        normalized["temperature"] = 0

        top_p = normalized.get("top_p", 1)
        if (
            isinstance(top_p, bool)
            or not isinstance(top_p, (int, float))
            or float(top_p) != 1.0
        ):
            raise ModelBackendError(
                "agent model request violates fixed execution profile: top_p"
            )
        normalized["top_p"] = 1

        profile_reasoning = dict(profile.reasoning_request)
        for key in self._REASONING_CONTROL_KEYS | set(profile_reasoning):
            if key in normalized and (
                key not in profile_reasoning or normalized[key] != profile_reasoning[key]
            ):
                raise ModelBackendError(
                    "agent model request violates fixed execution profile: reasoning"
                )
        normalized.update(profile_reasoning)
        return normalized

    async def _read_response(self, response: httpx.Response) -> bytes:
        content_length = response.headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError:
                declared = -1
            if declared > self._max_response_bytes:
                raise ModelHTTPError("model response exceeded max_response_bytes")
        content = bytearray()
        chunk_size = min(64 * 1024, self._max_response_bytes + 1)
        async for chunk in response.aiter_bytes(chunk_size=chunk_size):
            if len(content) + len(chunk) > self._max_response_bytes:
                raise ModelHTTPError("model response exceeded max_response_bytes")
            content.extend(chunk)
        return bytes(content)

    @staticmethod
    def _safe_content_type(value: str) -> str:
        """Keep an untrusted upstream header out of our raw HTTP response head."""

        if "\r" in value or "\n" in value or not value.isascii():
            return "application/json"
        return value[:256] or "application/json"

    @staticmethod
    def _parse_headers(
        raw: bytes,
    ) -> tuple[str, dict[str, str], int] | None:
        try:
            lines = raw.decode("iso-8859-1").split("\r\n")
            method, target, version = lines[0].split(" ", 2)
        except (UnicodeDecodeError, ValueError):
            return None
        if method != "POST" or version not in {"HTTP/1.0", "HTTP/1.1"}:
            return None
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            name, separator, value = line.partition(":")
            key = name.strip().lower()
            if not separator or not key or key in headers:
                return None
            headers[key] = value.strip()
        if "transfer-encoding" in headers:
            return None
        try:
            content_length = int(headers.get("content-length", "-1"))
        except ValueError:
            return None
        if content_length < 0:
            return None
        return target, headers, content_length

    @staticmethod
    async def _write_response(
        writer: asyncio.StreamWriter,
        status: int,
        body: bytes,
        *,
        content_type: str = "application/json",
    ) -> None:
        try:
            phrase = HTTPStatus(status).phrase
        except ValueError:
            phrase = "Unknown"
        head = (
            f"HTTP/1.1 {status} {phrase}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="replace")
        # Avoid an extra allocation proportional to the maximum response size.
        writer.write(head)
        writer.write(body)
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            await writer.drain()

    @staticmethod
    def _usage(body: bytes) -> ModelUsage:
        try:
            value = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return ModelUsage(None, None, False)
        if not isinstance(value, Mapping):
            return ModelUsage(None, None, False)
        usage = value.get("usage")
        if not isinstance(usage, Mapping):
            return ModelUsage(None, None, False)
        input_tokens = usage.get("prompt_tokens", usage.get("input_tokens"))
        output_tokens = usage.get("completion_tokens", usage.get("output_tokens"))
        if (
            isinstance(input_tokens, bool)
            or not isinstance(input_tokens, int)
            or isinstance(output_tokens, bool)
            or not isinstance(output_tokens, int)
        ):
            return ModelUsage(None, None, False)
        return ModelUsage(input_tokens, output_tokens, True)

    def _record_failure(self, error: BaseException) -> None:
        if self._failure is not None and not self._failure.done():
            self._failure.set_result(error)


class AgentHostDriver:
    """Runs one JSONL agent subprocess per task under the platform sandbox."""

    def __init__(
        self,
        *,
        repository: SQLiteScanRepository,
        scan_root: Path,
        state_dir: Path,
        max_model_response_bytes: int,
        clock: Callable[[], float] = time.time,
        schemas: SchemaRegistry | None = None,
    ) -> None:
        if max_model_response_bytes <= 0:
            raise ValueError("max_model_response_bytes must be positive")
        self._repository = repository
        self._scan_root = scan_root
        self._state_dir = state_dir
        self._max_model_response_bytes = max_model_response_bytes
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
        model_proxy = _AgentModelProxy(
            request,
            max_response_bytes=self._max_model_response_bytes,
        )
        try:
            await model_proxy.start()
            argv, spec = self._spawn_plan(request, model_endpoint=model_proxy.endpoint)
            process = await self._spawn(
                argv,
                spec,
                request,
                agent_base_url=model_proxy.base_url,
                proxy_token=model_proxy.proxy_token,
            )
            stderr_pump = asyncio.create_task(
                self._pump_stderr(process, store, request.task_id)
            )
            hello = await self._handshake(
                process,
                request,
                cancellation,
                store,
                model_proxy,
            )
            self._begin_task(request, hello, start_bytes)
            await self._send(process, start_bytes, store, request.task_id)
            return await self._event_loop(
                process,
                request,
                cancellation,
                store,
                model_proxy,
            )
        except _CancelRequested as exc:
            await self._cancel_process(process, request, store, exc.reason)
            self._mark_failed(request, AgentCancelled.code, f"cancelled: {exc.reason}")
            raise AgentCancelled(exc.reason) from None
        except AgentBackendError as exc:
            await self._stop_process(process, _KILL_GRACE_SECONDS)
            self._mark_failed(request, exc.code, str(exc))
            raise
        except BaseException as exc:
            error_code = str(getattr(exc, "code", type(exc).__name__))
            self._mark_failed(request, error_code, str(exc))
            raise
        finally:
            # This synchronous signal is deliberately first: task cancellation
            # must not be able to interrupt cleanup before every descendant in
            # the agent's private process group has been targeted.
            self._force_kill_process_group(process)
            await self._reap_direct_process(process, _KILL_GRACE_SECONDS)
            if stderr_pump is not None:
                try:
                    await asyncio.wait_for(stderr_pump, _KILL_GRACE_SECONDS)
                except (TimeoutError, OSError, asyncio.CancelledError):
                    stderr_pump.cancel()
            await model_proxy.close()

    # ------------------------------------------------------------------ setup

    def _spawn_plan(
        self,
        request: AgentRunRequest,
        *,
        model_endpoint: tuple[str, int],
    ) -> tuple[list[str], SandboxSpec]:
        command = self._resolve_command(request.agent.command)
        spec = SandboxSpec(
            snapshot_root=request.snapshot_root,
            agent_work=self._agent_work(request.task_id),
            state_dir=self._state_dir,
            model_endpoint=model_endpoint,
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
        *,
        agent_base_url: str,
        proxy_token: str,
    ) -> asyncio.subprocess.Process:
        profile = request.profile
        # The child receives only an ephemeral task-local proxy credential. The
        # real provider credential remains in the host and is injected upstream
        # by the fixed-destination proxy.
        proxy_key_env = "CODE_SECURITY_AGENT_PROXY_TOKEN"
        env = minimal_env(spec, None)
        env.update(
            {
                "CODE_SECURITY_AGENT_BASE_URL": agent_base_url,
                "CODE_SECURITY_AGENT_MODEL": profile.model,
                "CODE_SECURITY_AGENT_API_KEY_ENV": proxy_key_env,
                proxy_key_env: proxy_token,
                "CODE_SECURITY_AGENT_WORKING_CONTEXT": str(profile.working_context),
                "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS": str(profile.max_output_tokens),
                "CODE_SECURITY_AGENT_CONTEXT_WINDOW": str(profile.context_window),
                "CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES": str(
                    self._max_model_response_bytes
                ),
                # The read-only repository snapshot the agent investigates.
                "CODE_SECURITY_AGENT_SNAPSHOT_ROOT": str(spec.snapshot_root),
                # Loopback model endpoints must connect directly even on hosts
                # with a system-wide proxy configured.
                "NO_PROXY": "127.0.0.1,localhost,::1",
                "no_proxy": "127.0.0.1,localhost,::1",
            }
        )
        try:
            return await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(spec.agent_work),
                env=env,
                limit=MAX_LINE_BYTES + 2,
                start_new_session=os.name == "posix",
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
        model_proxy: _AgentModelProxy,
    ) -> AgentHello:
        line = await self._read_line(
            process,
            cancellation,
            timeout=request.agent.startup_timeout_seconds,
            timeout_error=AgentHandshakeTimeout(
                f"no agent.hello within {request.agent.startup_timeout_seconds:g}s"
            ),
            model_proxy=model_proxy,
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
        model_proxy: _AgentModelProxy,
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
                model_proxy=model_proxy,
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
            process,
            request,
            cancellation,
            store,
            staged,
            completed,
            model_proxy,
        )
        return AgentRunOutcome(
            task_id=request.task_id,
            submission_id=record.submission_id,
            payload_digest=record.payload_digest,
            payload=payload,
            usage=usage,
            denied_tool_calls=denied_tool_calls,
            schema_rejections=schema_rejections,
            request_count=model_proxy.forward_attempts,
            measured_input_tokens=model_proxy.telemetry.measured_input_tokens,
            measured_output_tokens=model_proxy.telemetry.measured_output_tokens,
            usage_unavailable_count=model_proxy.telemetry.usage_unavailable_count,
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
        model_proxy: _AgentModelProxy,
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
            model_proxy=model_proxy,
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
        model_proxy: _AgentModelProxy,
    ) -> bytes | None:
        if process.stdout is None:
            raise AgentExited("agent stdout is closed")
        read_task = asyncio.create_task(process.stdout.readline())
        cancel_task = asyncio.create_task(cancellation.wait())
        # asyncio.subprocess.Process.wait() can itself wait for inherited pipe
        # transports to close. Polling returncode observes the direct child's
        # OS exit even when a descendant deliberately retains stdout/stderr.
        exit_task = asyncio.create_task(self._wait_for_direct_exit(process))
        proxy_failure_task = asyncio.create_task(model_proxy.wait_failure())
        try:
            done, _ = await asyncio.wait(
                {read_task, cancel_task, exit_task, proxy_failure_task},
                timeout=max(timeout, 0.0),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                raise timeout_error
            if cancel_task in done:
                raise _CancelRequested(cancellation.reason or "cancelled")
            if proxy_failure_task in done:
                raise proxy_failure_task.result()
            if read_task in done:
                try:
                    line = read_task.result()
                except ValueError as exc:
                    # StreamReader.readline() surfaces LimitOverrunError as
                    # ValueError when no separator arrives within the limit.
                    raise AgentProtocolError("agent line exceeds the size limit") from exc
                if not line:
                    # A failing proxy can close the agent immediately after its
                    # HTTP error response; give the failure future one scheduler
                    # turn so the authoritative host error wins over generic EOF.
                    await asyncio.sleep(0)
                    if proxy_error := model_proxy.failure():
                        raise proxy_error
                return line if line else None
            exit_code = exit_task.result()
            raise AgentExited(f"agent process exited with status {exit_code}")
        finally:
            read_task.cancel()
            cancel_task.cancel()
            exit_task.cancel()
            proxy_failure_task.cancel()

    @staticmethod
    async def _wait_for_direct_exit(process: asyncio.subprocess.Process) -> int:
        while process.returncode is None:
            await asyncio.sleep(0.01)
        return process.returncode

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
        if process is None:
            return
        if process.returncode is None:
            with contextlib.suppress(AgentBackendError):
                await self._send(
                    process,
                    host_message_bytes(HostTaskCancel(reason=reason[:200])),
                    store,
                    request.task_id,
                )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    asyncio.shield(process.wait()),
                    request.agent.cancel_grace_seconds,
                )
        await self._stop_process(process, _KILL_GRACE_SECONDS)

    @staticmethod
    async def _stop_process(
        process: asyncio.subprocess.Process | None, grace: float
    ) -> None:
        if process is None:
            return
        if os.name == "posix":
            signalled = AgentHostDriver._signal_process_group(process, signal.SIGTERM)
            if not signalled and process.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    process.terminate()
            deadline = asyncio.get_running_loop().time() + grace
            while AgentHostDriver._process_group_exists(process):
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(0.02, remaining))
            if AgentHostDriver._process_group_exists(process):
                AgentHostDriver._signal_process_group(process, signal.SIGKILL)
            await AgentHostDriver._reap_direct_process(process, grace)
            return

        if process.returncode is None:
            try:
                process.terminate()
            except ProcessLookupError:
                return
            try:
                await asyncio.wait_for(asyncio.shield(process.wait()), grace)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
        await AgentHostDriver._reap_direct_process(process, grace)

    @staticmethod
    def _signal_process_group(
        process: asyncio.subprocess.Process,
        signal_number: signal.Signals,
    ) -> bool:
        try:
            os.killpg(process.pid, signal_number)
        except ProcessLookupError:
            return False
        except PermissionError:
            # A rapidly exited direct child can leave a no-longer-signalable
            # process-group identifier on some POSIX platforms. Never let
            # cleanup replace the primary agent failure.
            return False
        return True

    @staticmethod
    def _process_group_exists(process: asyncio.subprocess.Process) -> bool:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return False
        return True

    @staticmethod
    def _force_kill_process_group(
        process: asyncio.subprocess.Process | None,
    ) -> None:
        if process is None:
            return
        if os.name == "posix":
            signalled = AgentHostDriver._signal_process_group(process, signal.SIGKILL)
            if not signalled and process.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
        elif process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()

    @staticmethod
    async def _reap_direct_process(
        process: asyncio.subprocess.Process | None,
        grace: float,
    ) -> None:
        if process is None or process.returncode is not None:
            return
        try:
            await asyncio.wait_for(asyncio.shield(process.wait()), grace)
        except TimeoutError:
            return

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


__all__ = [
    "TOOL_SPECS",
    "AgentHostDriver",
    "AgentModelTelemetry",
    "AgentRunOutcome",
    "AgentRunRequest",
]
