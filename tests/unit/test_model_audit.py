from __future__ import annotations

import httpx
import pytest

from code_security.adapters.model import (
    CancellationToken,
    ModelCancelled,
    ModelExecutionAudit,
    ModelHTTPError,
    ModelOutputTruncated,
    StructuredModelBackend,
    StructuredTask,
)
from code_security.config import ModelProfile, SecurityConfig, TokenizerConfig


class AuditRecorder:
    def __init__(self) -> None:
        self.values: list[ModelExecutionAudit] = []

    def recorded(self, audit: ModelExecutionAudit) -> None:
        self.values.append(audit)


def _profile() -> ModelProfile:
    return ModelProfile(
        name="audit",
        base_url="http://model.test/v1",
        model="local-audit",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


def _task() -> StructuredTask:
    return StructuredTask(
        phase="discovery",
        schema_name="audit-v1",
        schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["value"],
            "properties": {"value": {"type": "string"}},
        },
        system_prompt="private-system-prompt",
        user_prompt="private-source-evidence",
    )


def _response(content: str, *, finish: str = "stop") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": content}, "finish_reason": finish}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        },
    )


@pytest.mark.asyncio
async def test_audit_aggregates_schema_attempts_without_raw_content() -> None:
    responses = iter((_response("not-json"), _response('{"value":"fixed"}')))

    async def handler(_: httpx.Request) -> httpx.Response:
        return next(responses)

    recorder = AuditRecorder()
    backend = StructuredModelBackend(
        _profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(handler),
        execution_observer=recorder,
    )

    await backend.execute(_task())

    assert len(recorder.values) == 1
    audit = recorder.values[0]
    assert audit.status == "completed"
    assert audit.error_code is None
    assert audit.schema_attempts == 2
    assert audit.request_count == 2
    assert audit.measured_input_tokens == 20
    assert audit.measured_output_tokens == 10
    assert audit.usage_unavailable_count == 0
    assert audit.input_tokens == 20
    assert audit.output_tokens == 10
    assert audit.usage_available
    assert len(audit.request_digest) == len(audit.response_digest or "") == 64
    assert "private" not in repr(audit)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "error", "status", "error_code"),
    [
        (httpx.Response(400, json={"error": "bad"}), ModelHTTPError, "failed", "MODEL_HTTP_ERROR"),
        (
            _response('{"value":"cut"}', finish="length"),
            ModelOutputTruncated,
            "truncated",
            "MODEL_OUTPUT_TRUNCATED",
        ),
    ],
)
async def test_audit_records_stable_error_classification(
    response: httpx.Response,
    error: type[Exception],
    status: str,
    error_code: str,
) -> None:
    async def handler(_: httpx.Request) -> httpx.Response:
        return response

    recorder = AuditRecorder()
    backend = StructuredModelBackend(
        _profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(handler),
        execution_observer=recorder,
    )

    with pytest.raises(error):
        await backend.execute(_task())

    assert len(recorder.values) == 1
    assert recorder.values[0].status == status
    assert recorder.values[0].error_code == error_code


@pytest.mark.asyncio
async def test_cancelled_task_is_audited_without_sending_a_request() -> None:
    async def unexpected(_: httpx.Request) -> httpx.Response:
        raise AssertionError("cancelled task must not reach transport")

    recorder = AuditRecorder()
    cancellation = CancellationToken()
    cancellation.cancel("test")
    backend = StructuredModelBackend(
        _profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(unexpected),
        execution_observer=recorder,
    )

    with pytest.raises(ModelCancelled):
        await backend.execute(_task(), cancellation)

    assert recorder.values[0].status == "cancelled"
    assert recorder.values[0].usage_available is False
    assert recorder.values[0].request_count == 0
    assert recorder.values[0].measured_input_tokens == 0
    assert recorder.values[0].measured_output_tokens == 0
    assert recorder.values[0].usage_unavailable_count == 0
    assert recorder.values[0].response_digest is None
    assert len(recorder.values[0].request_digest) == 64


@pytest.mark.asyncio
async def test_audit_counts_transient_transport_attempt_as_unavailable_usage() -> None:
    responses = iter(
        (
            httpx.Response(503, json={"error": "temporary"}),
            _response('{"value":"fixed"}'),
        )
    )

    async def handler(_: httpx.Request) -> httpx.Response:
        return next(responses)

    async def no_sleep(_: float) -> None:
        return None

    recorder = AuditRecorder()
    backend = StructuredModelBackend(
        _profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(handler),
        execution_observer=recorder,
        sleep=no_sleep,
    )

    await backend.execute(_task())

    audit = recorder.values[0]
    assert audit.request_count == 2
    assert audit.usage_available is False
    assert audit.input_tokens is None
    assert audit.output_tokens is None
    assert audit.measured_input_tokens == 10
    assert audit.measured_output_tokens == 5
    assert audit.usage_unavailable_count == 1
