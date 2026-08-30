from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace

from code_security.adapters.model import (
    CancellationToken,
    ConservativeTokenCounter,
    EndpointTokenCounter,
    FileTokenCounter,
    ModelBackendError,
    ModelContextExceeded,
    ModelHTTPError,
    ModelSchemaInvalid,
    StructuredModelBackend,
    StructuredTask,
    _decode_openai_response,
    build_token_counter,
)
from code_security.config import ModelProfile, SecurityConfig, TokenizerConfig

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["value"],
    "properties": {"value": {"type": "string"}},
}


def _profile(**changes: Any) -> ModelProfile:
    values: dict[str, Any] = {
        "name": "edge",
        "base_url": "http://model.test/v1",
        "model": "edge-model",
        "tokenizer": TokenizerConfig(kind="conservative"),
        "max_schema_retries": 2,
    }
    values.update(changes)
    return ModelProfile(**values)


def _task() -> StructuredTask:
    return StructuredTask("discovery", "edge-v1", SCHEMA, "system", "user")


def _response(content: Any, *, status: int = 200) -> httpx.Response:
    return httpx.Response(
        status,
        json={
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 2, "completion_tokens": 1},
        },
    )


@pytest.mark.asyncio
async def test_file_and_endpoint_tokenizers_cover_all_explicit_result_shapes(
    tmp_path: Path,
) -> None:
    tokenizer = Tokenizer(WordLevel({"[UNK]": 0, "hello": 1}, unk_token="[UNK]"))
    tokenizer.pre_tokenizer = Whitespace()
    path = tmp_path / "tokenizer.json"
    tokenizer.save(str(path))
    digest = __import__("hashlib").sha256(path.read_bytes()).hexdigest()
    file_counter = FileTokenCounter(path, digest)
    assert await file_counter.count("hello unknown") == 2
    with pytest.raises(ModelBackendError, match="digest mismatch"):
        FileTokenCounter(path, "0" * 64)

    replies = iter(({"count": 7}, {"tokens": [1, 2, 3]}, {"unexpected": True}))

    async def endpoint(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=next(replies))

    config = TokenizerConfig(
        kind="endpoint", url="http://tokenizer.test/tokenize", model="edge"
    )
    counter = EndpointTokenCounter(
        config,
        max_response_bytes=1024,
        transport=httpx.MockTransport(endpoint),
    )
    assert await counter.count("one") == 7
    assert await counter.count("two") == 3
    with pytest.raises(ModelBackendError, match="neither count nor tokens"):
        await counter.count("three")


@pytest.mark.asyncio
async def test_endpoint_tokenizer_rejects_oversized_response_without_buffering_it() -> None:
    secret = "tokenizer-response-must-not-leak"

    async def endpoint(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=(secret * 20).encode("utf-8"))

    counter = EndpointTokenCounter(
        TokenizerConfig(
            kind="endpoint",
            url="http://tokenizer.test/tokenize",
            model="edge",
        ),
        max_response_bytes=64,
        transport=httpx.MockTransport(endpoint),
    )
    with pytest.raises(ModelBackendError, match="tokenizer endpoint response exceeded") as exc:
        await counter.count("one")
    assert secret not in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid_count", [True, -1])
async def test_endpoint_tokenizer_rejects_unsafe_count_values(
    invalid_count: object,
) -> None:
    async def endpoint(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"count": invalid_count})

    counter = EndpointTokenCounter(
        TokenizerConfig(
            kind="endpoint",
            url="http://tokenizer.test/tokenize",
            model="edge",
        ),
        max_response_bytes=1_024,
        transport=httpx.MockTransport(endpoint),
    )

    with pytest.raises(ModelBackendError, match="non-negative integer"):
        await counter.count("untrusted source text")


@pytest.mark.asyncio
async def test_model_and_tokenizer_clients_ignore_ambient_http_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from code_security.adapters import model as model_module

    original_client = httpx.AsyncClient
    trust_env_values: list[object] = []

    def recording_client(*args: object, **kwargs: object) -> httpx.AsyncClient:
        trust_env_values.append(kwargs.get("trust_env"))
        return original_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(model_module.httpx, "AsyncClient", recording_client)

    async def tokenizer_endpoint(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"count": 1})

    counter = EndpointTokenCounter(
        TokenizerConfig(
            kind="endpoint",
            url="http://tokenizer.test/tokenize",
            model="edge",
        ),
        max_response_bytes=1_024,
        transport=httpx.MockTransport(tokenizer_endpoint),
    )
    assert await counter.count("text") == 1

    async def model_endpoint(_: httpx.Request) -> httpx.Response:
        return _response('{"value":"ok"}')

    backend = StructuredModelBackend(
        _profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(model_endpoint),
    )
    assert (await backend.execute(_task())).payload == {"value": "ok"}
    assert trust_env_values == [False, False]


@pytest.mark.asyncio
async def test_tokenizer_builder_uses_only_explicit_conservative_fallback(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(OSError):
        build_token_counter(
            TokenizerConfig(kind="file", path=missing, sha256="0" * 64),
            max_response_bytes=1024,
        )
    counter = build_token_counter(
        TokenizerConfig(
            kind="file", path=missing, sha256="0" * 64, fallback="conservative"
        ),
        max_response_bytes=1024,
    )
    assert isinstance(counter, ConservativeTokenCounter)
    assert await counter.count("abcdef") >= 1


@pytest.mark.asyncio
async def test_request_modes_and_context_guard_are_host_enforced() -> None:
    async def handler(_: httpx.Request) -> httpx.Response:
        return _response('{"value":"ok"}')

    json_backend = StructuredModelBackend(
        _profile(structured_output="json_object"),
        SecurityConfig(),
        transport=httpx.MockTransport(handler),
    )
    json_body = json_backend._request_body(_task(), [])
    assert json_body["response_format"] == {"type": "json_object"}
    grammar_backend = StructuredModelBackend(
        _profile(structured_output="grammar"),
        SecurityConfig(),
        transport=httpx.MockTransport(handler),
    )
    assert grammar_backend._request_body(_task(), [])["guided_json"] == SCHEMA

    class HugeCounter:
        async def count(self, _text: str) -> int:
            return 60_000

    guarded = StructuredModelBackend(
        _profile(),
        SecurityConfig(),
        token_counter=HugeCounter(),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(ModelContextExceeded, match="exceeds working context"):
        await guarded.execute(_task())


@pytest.mark.asyncio
async def test_schema_exhaustion_permanent_http_and_retry_exhaustion_are_distinct() -> None:
    calls = 0

    async def invalid(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return _response("not-json")

    backend = StructuredModelBackend(
        _profile(), SecurityConfig(), transport=httpx.MockTransport(invalid)
    )
    with pytest.raises(ModelSchemaInvalid, match="schema validation"):
        await backend.execute(_task())
    assert calls == 3

    async def context_error(_: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "context window length limit"})

    backend = StructuredModelBackend(
        _profile(), SecurityConfig(), transport=httpx.MockTransport(context_error)
    )
    with pytest.raises(ModelContextExceeded):
        await backend.execute(_task())

    async def permanent(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "denied"})

    backend = StructuredModelBackend(
        _profile(), SecurityConfig(), transport=httpx.MockTransport(permanent)
    )
    with pytest.raises(ModelHTTPError, match="permanent"):
        await backend.execute(_task())

    async def unavailable(_: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "busy"})

    async def no_sleep(_: float) -> None:
        return None

    backend = StructuredModelBackend(
        _profile(),
        SecurityConfig(),
        transport=httpx.MockTransport(unavailable),
        sleep=no_sleep,
        max_transport_attempts=2,
    )
    with pytest.raises(ModelHTTPError, match="after retries"):
        await backend.execute(_task())


@pytest.mark.asyncio
async def test_response_limit_and_openai_envelope_decoders_reject_unsafe_shapes() -> None:
    async def oversized(_: httpx.Request) -> httpx.Response:
        return _response('{"value":"' + ("x" * 500) + '"}')

    backend = StructuredModelBackend(
        _profile(),
        SecurityConfig(max_response_bytes=50),
        transport=httpx.MockTransport(oversized),
    )
    with pytest.raises(ModelHTTPError, match="max_response_bytes"):
        await backend.execute(_task(), CancellationToken())

    mapping, finish, usage = _decode_openai_response(
        200,
        {"content-type": "application/json"},
        json.dumps(
            {
                "choices": [{"message": {"content": {"value": "mapped"}}}],
                "usage": {"input_tokens": 3, "output_tokens": 2},
            }
        ).encode(),
    )
    assert mapping == {"value": "mapped"}
    assert finish is None
    assert usage.available
    with pytest.raises(ModelHTTPError, match="invalid OpenAI-compatible"):
        _decode_openai_response(200, {}, b"{}")
    with pytest.raises(ModelHTTPError, match="cannot decode failed"):
        _decode_openai_response(500, {}, b"{}")


def test_sse_decoder_collects_content_finish_reason_and_usage() -> None:
    first = {"choices": [{"delta": {"content": '{"value":'}}]}
    second = {
        "choices": [{"delta": {"content": '"ok"}'}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 4, "completion_tokens": 2},
    }
    events = (
        f"data: {json.dumps(first)}\ndata: {json.dumps(second)}\ndata: [DONE]\n"
    ).encode()
    content, finish, usage = _decode_openai_response(
        200, {"content-type": "text/event-stream"}, events
    )
    assert content == '{"value":"ok"}'
    assert finish == "stop"
    assert usage.input_tokens == 4

    with pytest.raises(ModelHTTPError, match="empty SSE"):
        _decode_openai_response(
            200, {"content-type": "text/event-stream"}, b"data: not-json\n"
        )
