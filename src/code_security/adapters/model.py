from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from tokenizers import Tokenizer

from code_security.config import ModelProfile, SecurityConfig, TokenizerConfig
from code_security.contracts.canonical import canonical_bytes

DEFAULT_MAX_TRANSPORT_ATTEMPTS = 3


class ModelBackendError(RuntimeError):
    code = "MODEL_ERROR"


class ModelCancelled(ModelBackendError):
    code = "MODEL_CANCELLED"


class ModelContextExceeded(ModelBackendError):
    code = "MODEL_CONTEXT_EXCEEDED"


class ModelOutputTruncated(ModelBackendError):
    code = "MODEL_OUTPUT_TRUNCATED"


class ModelSchemaInvalid(ModelBackendError):
    code = "MODEL_SCHEMA_INVALID"


class ModelHTTPError(ModelBackendError):
    code = "MODEL_HTTP_ERROR"


class TokenCounter(Protocol):
    async def count(self, text: str) -> int: ...


class ModelCallObserver(Protocol):
    """Receives one callback per outbound HTTP attempt, without raw content."""

    def started(self, estimated_input_tokens: int) -> object: ...

    def finished(self, reservation: object, usage: ModelUsage) -> None: ...

    def abandoned(self, reservation: object) -> None: ...


class ModelExecutionObserver(Protocol):
    """Persists one redacted audit summary per logical structured task."""

    def recorded(self, audit: ModelExecutionAudit) -> None: ...


@dataclass(frozen=True)
class ConservativeTokenCounter:
    chars_per_token: float = 3.0
    safety_margin: float = 0.25

    def count_sync(self, text: str) -> int:
        effective = self.chars_per_token * (1.0 - self.safety_margin)
        return max(1, int((len(text) + effective - 1) // effective))

    async def count(self, text: str) -> int:
        return self.count_sync(text)


class FileTokenCounter:
    def __init__(self, path: Path, expected_sha256: str) -> None:
        content = path.read_bytes()
        actual = hashlib.sha256(content).hexdigest()
        if actual != expected_sha256:
            raise ModelBackendError("tokenizer file digest mismatch")
        self._tokenizer = Tokenizer.from_file(str(path))

    async def count(self, text: str) -> int:
        return len(self._tokenizer.encode(text).ids)


class EndpointTokenCounter:
    def __init__(
        self,
        config: TokenizerConfig,
        *,
        max_response_bytes: int,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        self._config = config
        self._max_response_bytes = max_response_bytes
        self._transport = transport
        self._timeout = timeout

    async def count(self, text: str) -> int:
        headers: dict[str, str] = {}
        if self._config.api_key_env and (key := os.environ.get(self._config.api_key_env)):
            headers["authorization"] = f"Bearer {key}"
        async with (
            httpx.AsyncClient(
                transport=self._transport,
                timeout=self._timeout,
                headers=headers,
                trust_env=False,
            ) as client,
            client.stream(
                "POST",
                self._config.url or "",
                json={"model": self._config.model, "text": text},
            ) as response,
        ):
            response.raise_for_status()
            content = await _read_bounded_response(
                response,
                self._max_response_bytes,
                label="tokenizer endpoint response",
            )
        try:
            value = json.loads(content)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ModelBackendError("tokenizer endpoint returned invalid JSON") from exc
        if not isinstance(value, Mapping):
            raise ModelBackendError("tokenizer endpoint response must be an object")
        if "count" in value:
            count = value["count"]
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise ModelBackendError("tokenizer endpoint count must be a non-negative integer")
            return int(count)
        if isinstance(value.get("tokens"), list):
            return len(value["tokens"])
        raise ModelBackendError("tokenizer endpoint returned neither count nor tokens")


@dataclass
class CancellationToken:
    _event: asyncio.Event = field(default_factory=asyncio.Event)
    reason: str | None = None

    def cancel(self, reason: str) -> None:
        if not self._event.is_set():
            self.reason = reason
            self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    async def wait(self) -> None:
        await self._event.wait()


@dataclass(frozen=True)
class StructuredTask:
    phase: str
    schema_name: str
    schema: Mapping[str, Any]
    system_prompt: str
    user_prompt: str
    packet: Mapping[str, Any] | None = None
    prompt_name: str | None = None
    budget_scope: str = "default"


@dataclass(frozen=True)
class ModelUsage:
    input_tokens: int | None
    output_tokens: int | None
    available: bool


@dataclass(frozen=True)
class ModelCallAttempt:
    schema_attempt: int
    transport_attempts: int
    estimated_input_tokens: int
    request_digest: str
    response_digest: str
    finish_reason: str | None
    usage: ModelUsage
    duration_ms: int


@dataclass(frozen=True)
class ModelExecutionAudit:
    phase: str
    schema_name: str
    status: str
    error_code: str | None
    schema_attempts: int
    estimated_input_tokens: int
    request_count: int
    measured_input_tokens: int
    measured_output_tokens: int
    usage_unavailable_count: int
    input_tokens: int | None
    output_tokens: int | None
    usage_available: bool
    request_digest: str
    response_digest: str | None
    duration_ms: int
    finish_reason: str | None


@dataclass(frozen=True)
class ModelResult:
    payload: Mapping[str, Any]
    usage: ModelUsage
    finish_reason: str | None
    attempts: tuple[ModelCallAttempt, ...]


@dataclass
class _ExecutionUsage:
    """Authoritative aggregate of requests that crossed the HTTP boundary."""

    request_count: int = 0
    estimated_input_tokens: int = 0
    measured_input_tokens: int = 0
    measured_output_tokens: int = 0
    usage_unavailable_count: int = 0
    request_digest: str | None = None

    def started(self, estimated_input_tokens: int, request_digest: str) -> None:
        self.request_count += 1
        self.estimated_input_tokens += estimated_input_tokens
        if self.request_digest is None:
            self.request_digest = request_digest

    def finished(self, usage: ModelUsage) -> None:
        if not usage.available or usage.input_tokens is None or usage.output_tokens is None:
            self.usage_unavailable_count += 1
            return
        self.measured_input_tokens += usage.input_tokens
        self.measured_output_tokens += usage.output_tokens

    def abandoned(self) -> None:
        self.usage_unavailable_count += 1


def build_token_counter(
    config: TokenizerConfig,
    *,
    max_response_bytes: int,
    transport: httpx.AsyncBaseTransport | None = None,
) -> TokenCounter:
    try:
        if config.kind == "file":
            return FileTokenCounter(config.path or Path(), config.sha256 or "")
        if config.kind == "endpoint":
            return EndpointTokenCounter(
                config,
                max_response_bytes=max_response_bytes,
                transport=transport,
            )
        return ConservativeTokenCounter(config.chars_per_token, config.safety_margin)
    except (OSError, ValueError, ModelBackendError):
        if config.fallback == "conservative":
            return ConservativeTokenCounter()
        raise


class StructuredModelBackend:
    def __init__(
        self,
        profile: ModelProfile,
        security: SecurityConfig,
        *,
        token_counter: TokenCounter | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 1800.0,
        max_transport_attempts: int = DEFAULT_MAX_TRANSPORT_ATTEMPTS,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        execution_observer: ModelExecutionObserver | None = None,
    ) -> None:
        self.profile = profile
        self.security = security
        self.token_counter = token_counter or build_token_counter(
            profile.tokenizer,
            max_response_bytes=security.max_response_bytes,
            transport=transport,
        )
        self.transport = transport
        self.timeout_seconds = timeout_seconds
        self.max_transport_attempts = max_transport_attempts
        self.sleep = sleep
        self.execution_observer = execution_observer

    async def execute(
        self,
        task: StructuredTask,
        cancellation: CancellationToken | None = None,
        observer: ModelCallObserver | None = None,
    ) -> ModelResult:
        attempts: list[ModelCallAttempt] = []
        execution_usage = _ExecutionUsage()
        try:
            result = await self._execute(
                task,
                cancellation,
                observer,
                attempts,
                execution_usage,
            )
        except BaseException as exc:
            self._record_execution(task, attempts, execution_usage, exc)
            raise
        self._record_execution(task, attempts, execution_usage, None)
        return result

    async def _execute(
        self,
        task: StructuredTask,
        cancellation: CancellationToken | None,
        observer: ModelCallObserver | None,
        attempts: list[ModelCallAttempt],
        execution_usage: _ExecutionUsage,
    ) -> ModelResult:
        cancellation = cancellation or CancellationToken()
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": task.system_prompt},
            {"role": "user", "content": task.user_prompt},
        ]
        validator = Draft202012Validator(task.schema)
        last_error: ValidationError | json.JSONDecodeError | None = None

        for schema_attempt in range(self.profile.max_schema_retries + 1):
            if cancellation.cancelled:
                raise ModelCancelled(cancellation.reason or "cancelled")
            request_body = self._request_body(task, messages)
            request_bytes = canonical_bytes(request_body)
            request_digest = hashlib.sha256(request_bytes).hexdigest()
            estimated_input = await self.token_counter.count(request_bytes.decode("utf-8"))
            if estimated_input + self.profile.max_output_tokens > self.profile.working_context:
                raise ModelContextExceeded(
                    f"estimated input {estimated_input} + reserved completion "
                    f"{self.profile.max_output_tokens} exceeds working context "
                    f"{self.profile.working_context}"
                )

            started = time.monotonic()
            (
                status,
                headers,
                response_bytes,
                transport_attempts,
                reservation,
            ) = await self._post_with_retries(
                request_body,
                cancellation,
                observer=observer,
                execution_usage=execution_usage,
                estimated_input_tokens=estimated_input,
                request_digest=request_digest,
            )
            duration_ms = int((time.monotonic() - started) * 1000)
            try:
                content, finish_reason, usage = _decode_openai_response(
                    status, headers, response_bytes
                )
            except BaseException:
                if observer is not None:
                    observer.abandoned(reservation)
                execution_usage.abandoned()
                raise
            if observer is not None:
                observer.finished(reservation, usage)
            execution_usage.finished(usage)
            response_digest = hashlib.sha256(response_bytes).hexdigest()
            attempt = ModelCallAttempt(
                schema_attempt=schema_attempt,
                transport_attempts=transport_attempts,
                estimated_input_tokens=estimated_input,
                request_digest=request_digest,
                response_digest=response_digest,
                finish_reason=finish_reason,
                usage=usage,
                duration_ms=duration_ms,
            )
            attempts.append(attempt)

            if finish_reason in {"length", "max_tokens"}:
                raise ModelOutputTruncated("model output was truncated")
            try:
                payload = json.loads(content) if isinstance(content, str) else content
                validator.validate(payload)
            except (json.JSONDecodeError, ValidationError) as exc:
                last_error = exc
                if schema_attempt >= self.profile.max_schema_retries:
                    break
                messages.extend(
                    [
                        {
                            "role": "assistant",
                            "content": (
                                content if isinstance(content, str) else json.dumps(content)
                            ),
                        },
                        {
                            "role": "user",
                            "content": (
                                "The previous value did not match the required JSON schema. "
                                "Return a corrected complete JSON value only."
                            ),
                        },
                    ]
                )
                continue
            if not isinstance(payload, Mapping):
                raise ModelSchemaInvalid("structured result must be a JSON object")
            return ModelResult(payload, usage, finish_reason, tuple(attempts))

        raise ModelSchemaInvalid(f"model result failed schema validation: {last_error}")

    def _record_execution(
        self,
        task: StructuredTask,
        attempts: list[ModelCallAttempt],
        execution_usage: _ExecutionUsage,
        error: BaseException | None,
    ) -> None:
        if self.execution_observer is None:
            return
        self.execution_observer.recorded(_execution_audit(task, attempts, execution_usage, error))

    def _request_body(self, task: StructuredTask, messages: list[dict[str, Any]]) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.profile.model,
            "messages": messages,
            "temperature": 0,
            "max_tokens": self.profile.max_output_tokens,
            "stream": False,
        }
        if self.profile.structured_output == "json_schema":
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": task.schema_name.replace("-", "_"),
                    "strict": True,
                    "schema": task.schema,
                },
            }
        elif self.profile.structured_output == "json_object":
            body["response_format"] = {"type": "json_object"}
        else:
            body["guided_json"] = task.schema
        if self.profile.reasoning_request:
            body.update(self.profile.reasoning_request)
        return body

    async def _post_with_retries(
        self,
        body: Mapping[str, Any],
        cancellation: CancellationToken,
        *,
        observer: ModelCallObserver | None,
        execution_usage: _ExecutionUsage,
        estimated_input_tokens: int,
        request_digest: str,
    ) -> tuple[int, Mapping[str, str], bytes, int, object | None]:
        last_error: Exception | None = None
        for attempt in range(1, self.max_transport_attempts + 1):
            if cancellation.cancelled:
                raise ModelCancelled(cancellation.reason or "cancelled")
            reservation = observer.started(estimated_input_tokens) if observer else None
            execution_usage.started(estimated_input_tokens, request_digest)
            try:
                status, headers, response = await self._post_once(body, cancellation)
            except ModelCancelled:
                if observer is not None:
                    observer.abandoned(reservation)
                execution_usage.abandoned()
                raise
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                if observer is not None:
                    observer.abandoned(reservation)
                execution_usage.abandoned()
                last_error = exc
                if attempt >= self.max_transport_attempts:
                    break
                await self.sleep(_backoff(attempt))
                continue
            except BaseException:
                if observer is not None:
                    observer.abandoned(reservation)
                execution_usage.abandoned()
                raise
            if status == 429 or status >= 500:
                if observer is not None:
                    observer.abandoned(reservation)
                execution_usage.abandoned()
                last_error = ModelHTTPError(f"transient model HTTP status {status}")
                if attempt >= self.max_transport_attempts:
                    break
                await self.sleep(_backoff(attempt))
                continue
            if status >= 400:
                if observer is not None:
                    observer.abandoned(reservation)
                execution_usage.abandoned()
                text = response[:2048].decode("utf-8", errors="replace").lower()
                if "context" in text and any(
                    word in text for word in ("length", "limit", "window")
                ):
                    raise ModelContextExceeded(f"model rejected context: HTTP {status}")
                raise ModelHTTPError(f"permanent model HTTP status {status}")
            return status, headers, response, attempt, reservation
        raise ModelHTTPError(f"model request failed after retries: {type(last_error).__name__}")

    async def _post_once(
        self, body: Mapping[str, Any], cancellation: CancellationToken
    ) -> tuple[int, Mapping[str, str], bytes]:
        headers = {"content-type": "application/json"}
        if self.profile.api_key_env and (key := os.environ.get(self.profile.api_key_env)):
            headers["authorization"] = f"Bearer {key}"
        url = f"{self.profile.base_url.rstrip('/')}/chat/completions"

        async def request() -> tuple[int, Mapping[str, str], bytes]:
            timeout = httpx.Timeout(self.timeout_seconds)
            async with (
                httpx.AsyncClient(
                    transport=self.transport,
                    timeout=timeout,
                    headers=headers,
                    trust_env=False,
                ) as client,
                client.stream("POST", url, json=body) as response,
            ):
                content = await _read_bounded_response(
                    response,
                    self.security.max_response_bytes,
                    label="model response",
                )
                return response.status_code, dict(response.headers), content

        request_task = asyncio.create_task(request())
        cancel_task = asyncio.create_task(cancellation.wait())
        done, _ = await asyncio.wait(
            {request_task, cancel_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if cancel_task in done:
            request_task.cancel()
            await asyncio.gather(request_task, return_exceptions=True)
            raise ModelCancelled(cancellation.reason or "cancelled")
        cancel_task.cancel()
        await asyncio.gather(cancel_task, return_exceptions=True)
        return await request_task


async def _read_bounded_response(
    response: httpx.Response,
    max_response_bytes: int,
    *,
    label: str,
) -> bytes:
    """Read a decoded HTTP response without ever retaining more than the limit."""

    content_length = response.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError:
            declared_length = -1
        if declared_length > max_response_bytes:
            raise ModelHTTPError(f"{label} exceeded max_response_bytes")

    content = bytearray()
    chunk_size = min(64 * 1024, max_response_bytes + 1)
    async for chunk in response.aiter_bytes(chunk_size=chunk_size):
        if len(content) + len(chunk) > max_response_bytes:
            raise ModelHTTPError(f"{label} exceeded max_response_bytes")
        content.extend(chunk)
    return bytes(content)


def _execution_audit(
    task: StructuredTask,
    attempts: list[ModelCallAttempt],
    execution_usage: _ExecutionUsage,
    error: BaseException | None,
) -> ModelExecutionAudit:
    if execution_usage.request_digest is not None:
        request_digest = execution_usage.request_digest
    else:
        task_digest = {
            "phase": task.phase,
            "schemaName": task.schema_name,
            "schemaDigest": hashlib.sha256(canonical_bytes(task.schema)).hexdigest(),
            "systemPromptDigest": hashlib.sha256(task.system_prompt.encode()).hexdigest(),
            "userPromptDigest": hashlib.sha256(task.user_prompt.encode()).hexdigest(),
        }
        request_digest = hashlib.sha256(canonical_bytes(task_digest)).hexdigest()
    response_digest = attempts[-1].response_digest if attempts else None
    usage_available = (
        execution_usage.request_count > 0 and execution_usage.usage_unavailable_count == 0
    )
    input_tokens = execution_usage.measured_input_tokens if usage_available else None
    output_tokens = execution_usage.measured_output_tokens if usage_available else None
    if error is None:
        status = "completed"
        error_code = None
    elif isinstance(error, ModelCancelled):
        status = "cancelled"
        error_code = error.code
    elif isinstance(error, ModelSchemaInvalid):
        status = "schema_invalid"
        error_code = error.code
    elif isinstance(error, ModelOutputTruncated):
        status = "truncated"
        error_code = error.code
    else:
        status = "failed"
        error_code = str(getattr(error, "code", type(error).__name__))
    return ModelExecutionAudit(
        phase=task.phase,
        schema_name=task.schema_name,
        status=status,
        error_code=error_code,
        schema_attempts=max(1, len(attempts)),
        estimated_input_tokens=execution_usage.estimated_input_tokens,
        request_count=execution_usage.request_count,
        measured_input_tokens=execution_usage.measured_input_tokens,
        measured_output_tokens=execution_usage.measured_output_tokens,
        usage_unavailable_count=execution_usage.usage_unavailable_count,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        usage_available=usage_available,
        request_digest=request_digest,
        response_digest=response_digest,
        duration_ms=sum(item.duration_ms for item in attempts),
        finish_reason=attempts[-1].finish_reason if attempts else None,
    )


def _decode_openai_response(
    status: int, headers: Mapping[str, str], body: bytes
) -> tuple[str | Mapping[str, Any], str | None, ModelUsage]:
    if status >= 400:
        raise ModelHTTPError(f"cannot decode failed HTTP response {status}")
    content_type = headers.get("content-type", "").lower()
    if "text/event-stream" in content_type:
        return _decode_sse(body)
    try:
        value = json.loads(body)
        choice = value["choices"][0]
        content = choice["message"]["content"]
        finish_reason = choice.get("finish_reason")
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        raise ModelHTTPError("invalid OpenAI-compatible response envelope") from exc
    usage_value = value.get("usage")
    usage = _usage(usage_value)
    if not isinstance(content, (str, Mapping)):
        raise ModelHTTPError("model message content must be text or an object")
    return content, finish_reason, usage


def _decode_sse(body: bytes) -> tuple[str, str | None, ModelUsage]:
    content: list[str] = []
    finish_reason: str | None = None
    usage = ModelUsage(None, None, False)
    for line in body.decode("utf-8", errors="replace").splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        try:
            value = json.loads(data)
            choice = value.get("choices", [{}])[0]
            delta = choice.get("delta", {})
            if isinstance(delta.get("content"), str):
                content.append(delta["content"])
            finish_reason = choice.get("finish_reason") or finish_reason
            if value.get("usage") is not None:
                usage = _usage(value.get("usage"))
        except (json.JSONDecodeError, IndexError, TypeError):
            continue
    if not content:
        raise ModelHTTPError("empty SSE model response")
    return "".join(content), finish_reason, usage


def _usage(value: Any) -> ModelUsage:
    if not isinstance(value, Mapping):
        return ModelUsage(None, None, False)
    input_tokens = value.get("prompt_tokens", value.get("input_tokens"))
    output_tokens = value.get("completion_tokens", value.get("output_tokens"))
    if not isinstance(input_tokens, int) or not isinstance(output_tokens, int):
        return ModelUsage(None, None, False)
    return ModelUsage(input_tokens, output_tokens, True)


def _backoff(attempt: int) -> float:
    return float(min(4.0, 0.25 * (2 ** (attempt - 1))))
