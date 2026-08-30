from __future__ import annotations

import asyncio
import json
from collections import deque
from typing import Any

import httpx
import pytest

from code_security.adapters.model import (
    CancellationToken,
    ModelCancelled,
    ModelOutputTruncated,
    StructuredModelBackend,
    StructuredTask,
)
from code_security.application.model_budget import ResourceBudgetObserver
from code_security.config import ModelProfile, SecurityConfig, TokenizerConfig
from code_security.domain import ResourceBudget, ResourceTracker
from code_security.domain.errors import BudgetExceeded

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["value"],
    "properties": {"value": {"type": "string"}},
}


def profile() -> ModelProfile:
    return ModelProfile(
        name="test",
        base_url="http://model.test/v1",
        model="test-model",
        tokenizer=TokenizerConfig(kind="conservative", chars_per_token=3.0),
        reasoning_request={"chat_template_kwargs": {"enable_thinking": False}},
    )


def task() -> StructuredTask:
    return StructuredTask("discovery", "test-v1", SCHEMA, "system", "user")


def response(content: str, *, finish: str = "stop", usage: bool = True) -> httpx.Response:
    body: dict[str, Any] = {
        "choices": [{"message": {"content": content}, "finish_reason": finish}]
    }
    if usage:
        body["usage"] = {"prompt_tokens": 10, "completion_tokens": 5}
    return httpx.Response(200, json=body)


@pytest.mark.asyncio
async def test_structured_model_success_and_reasoning_mapping() -> None:
    requests: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        return response('{"value":"ok"}')

    backend = StructuredModelBackend(
        profile(), SecurityConfig(), transport=httpx.MockTransport(handler)
    )
    result = await backend.execute(task())
    assert result.payload == {"value": "ok"}
    assert result.usage.available
    assert requests[0]["max_tokens"] == 16_384
    assert requests[0]["chat_template_kwargs"]["enable_thinking"] is False
    assert requests[0]["response_format"]["type"] == "json_schema"


@pytest.mark.asyncio
async def test_schema_retry_is_a_new_call() -> None:
    values = deque([response("not-json"), response('{"value":"fixed"}')])

    async def handler(_: httpx.Request) -> httpx.Response:
        return values.popleft()

    backend = StructuredModelBackend(
        profile(), SecurityConfig(), transport=httpx.MockTransport(handler)
    )
    result = await backend.execute(task())
    assert result.payload["value"] == "fixed"
    assert len(result.attempts) == 2


@pytest.mark.asyncio
async def test_length_is_not_schema_retried() -> None:
    calls = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return response('{"value":"cut"', finish="length")

    backend = StructuredModelBackend(
        profile(), SecurityConfig(), transport=httpx.MockTransport(handler)
    )
    with pytest.raises(ModelOutputTruncated):
        await backend.execute(task())
    assert calls == 1


@pytest.mark.asyncio
async def test_transient_status_retries_but_usage_can_be_unavailable() -> None:
    values = deque(
        [httpx.Response(500, json={"error": "temporary"}), response('{"value":"ok"}', usage=False)]
    )

    async def handler(_: httpx.Request) -> httpx.Response:
        return values.popleft()

    async def no_sleep(_: float) -> None:
        return None

    backend = StructuredModelBackend(
        profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(handler),
        sleep=no_sleep,
    )
    result = await backend.execute(task())
    assert result.attempts[0].transport_attempts == 2
    assert not result.usage.available
    assert result.usage.input_tokens is None


@pytest.mark.asyncio
async def test_cancel_closes_in_flight_request() -> None:
    entered = asyncio.Event()

    async def handler(_: httpx.Request) -> httpx.Response:
        entered.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    backend = StructuredModelBackend(
        profile(), SecurityConfig(), transport=httpx.MockTransport(handler)
    )
    cancellation = CancellationToken()
    execution = asyncio.create_task(backend.execute(task(), cancellation))
    await entered.wait()
    cancellation.cancel("user_cancelled")
    with pytest.raises(ModelCancelled, match="user_cancelled"):
        await execution


@pytest.mark.asyncio
async def test_each_schema_attempt_is_accounted_in_resource_budget() -> None:
    values = deque([response("not-json"), response('{"value":"fixed"}')])

    async def handler(_: httpx.Request) -> httpx.Response:
        return values.popleft()

    tracker = ResourceTracker(
        ResourceBudget(
            max_wall_clock_seconds=60,
            max_model_calls=2,
            max_agent_tasks=1,
            max_total_input_tokens=1_000_000,
        )
    )
    backend = StructuredModelBackend(
        profile(), SecurityConfig(), transport=httpx.MockTransport(handler)
    )

    result = await backend.execute(task(), observer=ResourceBudgetObserver(tracker))

    assert result.payload == {"value": "fixed"}
    snapshot = tracker.snapshot()
    assert snapshot.model_calls == 2
    assert snapshot.measured_input_tokens == 20
    assert snapshot.unavailable_input_usage_calls == 0


@pytest.mark.asyncio
async def test_each_transport_retry_reserves_budget_before_sending_http() -> None:
    calls = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, json={"error": "temporary"})

    async def no_sleep(_: float) -> None:
        return None

    tracker = ResourceTracker(
        ResourceBudget(
            max_wall_clock_seconds=60,
            max_model_calls=1,
            max_agent_tasks=1,
            max_total_input_tokens=1_000_000,
        )
    )
    backend = StructuredModelBackend(
        profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(handler),
        sleep=no_sleep,
    )

    with pytest.raises(BudgetExceeded):
        await backend.execute(task(), observer=ResourceBudgetObserver(tracker))

    assert calls == 1
    snapshot = tracker.snapshot()
    assert snapshot.model_calls == 1
    assert snapshot.unavailable_input_usage_calls == 1
