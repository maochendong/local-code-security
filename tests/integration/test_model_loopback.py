from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from code_security.adapters.model import (
    CancellationToken,
    ModelCancelled,
    StructuredModelBackend,
    StructuredTask,
)
from code_security.config import ModelProfile, SecurityConfig, TokenizerConfig
from tests.support.fake_openai import ScriptedResponse, chat_response, fake_openai_server

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["value"],
    "properties": {"value": {"type": "string"}},
}


def _profile(base_url: str) -> ModelProfile:
    return ModelProfile(
        name="loopback",
        base_url=base_url,
        model="fake-local",
        tokenizer=TokenizerConfig(kind="conservative"),
        reasoning_request={"chat_template_kwargs": {"enable_thinking": False}},
    )


def _task() -> StructuredTask:
    return StructuredTask("discovery", "fixture-v1", SCHEMA, "system", "untrusted data")


@contextmanager
def _loopback_or_skip(
    responses: list[ScriptedResponse],
) -> Iterator[Any]:
    try:
        with fake_openai_server(responses) as server:
            yield server
    except PermissionError:
        pytest.skip("sandbox forbids binding a loopback test socket")


@pytest.fixture(autouse=True)
def _bypass_env_proxy_for_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    # httpx picks up OS-level proxy settings via trust_env=True; loopback
    # traffic must connect directly even on hosts with a system-wide proxy.
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost,::1")


@pytest.mark.asyncio
async def test_real_loopback_http_retries_and_preserves_unavailable_usage() -> None:
    responses = [
        ScriptedResponse(429, {"error": "busy"}),
        ScriptedResponse(200, chat_response('{"value":"ok"}')),
    ]
    with _loopback_or_skip(responses) as server:

        async def no_sleep(_: float) -> None:
            return None

        backend = StructuredModelBackend(
            _profile(server.base_url), SecurityConfig(), sleep=no_sleep
        )
        result = await backend.execute(_task())

    assert result.payload == {"value": "ok"}
    assert result.attempts[0].transport_attempts == 2
    assert result.usage.available is False
    assert len(server.requests) == 2
    assert server.requests[-1]["chat_template_kwargs"]["enable_thinking"] is False


@pytest.mark.asyncio
async def test_real_loopback_stream_is_closed_on_cancellation_without_retry() -> None:
    release = threading.Event()
    responses = [
        ScriptedResponse(
            200,
            chat_response('{"value":"late"}', usage={"prompt_tokens": 1, "completion_tokens": 1}),
            wait_for=release,
        )
    ]
    with _loopback_or_skip(responses) as server:
        backend = StructuredModelBackend(_profile(server.base_url), SecurityConfig())
        cancellation = CancellationToken()
        task = asyncio.create_task(backend.execute(_task(), cancellation))
        await asyncio.to_thread(server.entered.wait, 2)
        cancellation.cancel("cross_process_user_cancel")
        with pytest.raises(ModelCancelled, match="cross_process_user_cancel"):
            await task
        release.set()

    assert len(server.requests) == 1
