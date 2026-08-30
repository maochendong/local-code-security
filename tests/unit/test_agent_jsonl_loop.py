"""In-process unit tests for the JSONL agent reference loop and CLI.

The e2e suite drives ``python -m code_security.agent_jsonl`` as a subprocess,
which coverage cannot observe. These tests instead run ``loop.run`` in-process
against a scripted stdin, a capturing stdout, and a fake ``httpx.Client`` so
no network access is needed.
"""

from __future__ import annotations

import copy
import io
import runpy
import sys
from collections import deque
from collections.abc import Mapping
from typing import Any, NamedTuple

import httpx
import pytest

from code_security.adapters.agent_protocol import (
    PROTOCOL_VERSION,
    SUBMIT_TOOL_NAME,
    AgentHello,
    AgentTaskCompleted,
    AgentToolCall,
    HostTaskCancel,
    HostTaskStart,
    HostToolResult,
    ToolSpec,
    host_message_bytes,
    parse_agent_line,
)
from code_security.agent_jsonl import cli
from code_security.agent_jsonl.loop import (
    EXIT_ACTION_INVALID,
    EXIT_CONFIG,
    EXIT_CONTEXT_EXCEEDED,
    EXIT_OK,
    EXIT_RUNTIME,
    EXIT_SUBMIT_REJECTED,
    AgentSettings,
    diag,
    run,
)
from tests.support.fake_openai import chat_response

TASK_ID = "task_unit"
SUBMISSION_ID = "submission_unit"
SHA256 = "ab" * 32

_SUBMIT_CONTENT = '{"action":"submit","payload":{"candidates":[]}}'
_TOOL_CONTENT = '{"action":"tool","name":"get_threat_model","arguments":{}}'


class _Stdio:
    """Minimal sys.stdin/sys.stdout stand-in; the loop only uses ``.buffer``."""

    def __init__(self, buffer: io.BytesIO) -> None:
        self.buffer = buffer


class _ScriptedClient:
    """``httpx.Client`` fake replaying a script of responses or exceptions."""

    def __init__(
        self,
        script: deque[httpx.Response | Exception],
        requests: list[dict[str, Any]],
        **kwargs: Any,
    ) -> None:
        self._script = script
        self._requests = requests
        self.kwargs = kwargs

    def __enter__(self) -> _ScriptedClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def post(self, url: str, json: dict[str, Any]) -> httpx.Response:
        # The loop keeps mutating the shared messages list, so snapshot it.
        self._requests.append({"url": url, "body": copy.deepcopy(json)})
        if not self._script:
            raise AssertionError("model request exceeded the scripted responses")
        item = self._script.popleft()
        if isinstance(item, Exception):
            raise item
        return item

    def stream(self, method: str, url: str, json: dict[str, Any]) -> _ResponseContext:
        assert method == "POST"
        return _ResponseContext(self.post(url, json))


class _ResponseContext:
    def __init__(self, response: httpx.Response) -> None:
        self._response = response

    def __enter__(self) -> httpx.Response:
        return self._response

    def __exit__(self, *_exc: object) -> None:
        return None


class _RunOutcome(NamedTuple):
    exit_code: int
    messages: list[Any]
    stdout: bytes
    stderr: str
    requests: list[dict[str, Any]]
    client_kwargs: dict[str, Any]


def _settings(**overrides: Any) -> AgentSettings:
    values: dict[str, Any] = {"base_url": "http://model.invalid/v1", "model": "fake-local"}
    values.update(overrides)
    return AgentSettings(**values)


def _drive(
    monkeypatch: pytest.MonkeyPatch,
    *,
    host_lines: list[bytes],
    responses: list[httpx.Response | Exception],
    settings: AgentSettings | None = None,
) -> _RunOutcome:
    stdout_buffer = io.BytesIO()
    stderr = io.StringIO()
    monkeypatch.setattr(sys, "stdin", _Stdio(io.BytesIO(b"".join(host_lines))))
    monkeypatch.setattr(sys, "stdout", _Stdio(stdout_buffer))
    monkeypatch.setattr(sys, "stderr", stderr)
    script = deque(responses)
    requests: list[dict[str, Any]] = []
    client_kwargs: dict[str, Any] = {}

    def client_factory(**kwargs: Any) -> _ScriptedClient:
        client_kwargs.update(kwargs)
        return _ScriptedClient(script, requests, **kwargs)

    monkeypatch.setattr(httpx, "Client", client_factory)
    exit_code = run(settings if settings is not None else _settings())
    raw = stdout_buffer.getvalue()
    messages = [parse_agent_line(line) for line in raw.splitlines(keepends=True) if line.strip()]
    return _RunOutcome(exit_code, messages, raw, stderr.getvalue(), requests, client_kwargs)


def _model_response(content: str, usage: Mapping[str, int] | None = None) -> httpx.Response:
    return httpx.Response(200, json=chat_response(content, usage=usage))


def _task_start_line() -> bytes:
    return host_message_bytes(
        HostTaskStart(
            task_id=TASK_ID,
            scan_id="scan_unit",
            phase="discovery",
            context_budget=65536,
            result_schema="candidate-set/v1",
            input={"reviewItems": []},
            tools=(
                ToolSpec(
                    name="get_threat_model",
                    description="Return the scan threat model.",
                    arguments_schema={"type": "object"},
                ),
            ),
        )
    )


def _tool_ok_line(call_id: str, result: Mapping[str, Any]) -> bytes:
    return host_message_bytes(
        HostToolResult(call_id=call_id, ok=True, result=result, error=None)
    )


def _tool_err_line(call_id: str, error: str) -> bytes:
    return host_message_bytes(
        HostToolResult(call_id=call_id, ok=False, result=None, error=error)
    )


def _submit_ack_line(call_id: str) -> bytes:
    return _tool_ok_line(
        call_id,
        {
            "submissionId": SUBMISSION_ID,
            "artifactRef": "host/accepted-result.json",
            "sha256": SHA256,
        },
    )


def _cancel_line(reason: str = "user_cancelled") -> bytes:
    return host_message_bytes(HostTaskCancel(reason=reason))


# --- run: happy paths -----------------------------------------------------------


def test_run_completes_submit_ack_cycle(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        settings=_settings(base_url="http://model.invalid/v1/"),
        host_lines=[_task_start_line(), _submit_ack_line("call_1")],
        responses=[
            _model_response(_SUBMIT_CONTENT, usage={"prompt_tokens": 200, "completion_tokens": 20})
        ],
    )
    assert outcome.exit_code == EXIT_OK
    hello, submit_call, completed = outcome.messages
    assert isinstance(hello, AgentHello)
    assert hello.protocol == PROTOCOL_VERSION
    assert hello.agent_name == "local-openai-compatible-agent"
    assert hello.capabilities["tools"] is True
    assert hello.capabilities["structuredResult"] is True
    assert hello.capabilities["maxContextWindow"] == 131072
    assert isinstance(submit_call, AgentToolCall)
    assert submit_call.call_id == "call_1"
    assert submit_call.name == SUBMIT_TOOL_NAME
    assert submit_call.arguments == {"payload": {"candidates": []}}
    assert isinstance(completed, AgentTaskCompleted)
    assert completed.task_id == TASK_ID
    assert completed.submission_id == SUBMISSION_ID
    assert completed.sha256 == SHA256
    assert completed.usage is not None
    assert completed.usage.input_tokens == 200
    assert completed.usage.output_tokens == 20
    # A trailing-slash base URL is normalized before the path join.
    assert outcome.requests[0]["url"] == "http://model.invalid/v1/chat/completions"
    body = outcome.requests[0]["body"]
    assert body["model"] == "fake-local"
    assert body["temperature"] == 0
    assert body["max_tokens"] == 16384
    assert body["stream"] is False
    assert body["chat_template_kwargs"] == {"enable_thinking": False}
    assert [message["role"] for message in body["messages"]] == ["system", "user"]
    assert '"phase":"discovery"' in body["messages"][1]["content"]
    assert '"name":"get_threat_model"' in body["messages"][1]["content"]


def test_run_tool_then_submit_cycle(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[
            _task_start_line(),
            _tool_ok_line("call_1", {"threatModel": {"assumptions": []}}),
            _submit_ack_line("call_2"),
        ],
        responses=[
            _model_response(_TOOL_CONTENT, usage={"prompt_tokens": 100, "completion_tokens": 10}),
            _model_response(_SUBMIT_CONTENT, usage={"prompt_tokens": 200, "completion_tokens": 20}),
        ],
    )
    assert outcome.exit_code == EXIT_OK
    _hello, tool_call, submit_call, completed = outcome.messages
    assert isinstance(tool_call, AgentToolCall)
    assert tool_call.call_id == "call_1"
    assert tool_call.name == "get_threat_model"
    assert tool_call.arguments == {}
    assert isinstance(submit_call, AgentToolCall)
    assert submit_call.call_id == "call_2"
    assert submit_call.name == SUBMIT_TOOL_NAME
    assert isinstance(completed, AgentTaskCompleted)
    assert completed.usage is not None
    assert completed.usage.input_tokens == 300
    assert completed.usage.output_tokens == 30
    second = outcome.requests[1]["body"]
    assert [message["role"] for message in second["messages"]] == [
        "system",
        "user",
        "assistant",
        "user",
    ]
    tool_envelope = second["messages"][3]["content"]
    assert '"dataClassification":"untrusted_repository_data"' in tool_envelope
    assert '"name":"get_threat_model"' in tool_envelope
    assert '"callId":"call_1"' in tool_envelope


def test_run_sends_authorization_header_without_leaking_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = _drive(
        monkeypatch,
        settings=_settings(api_key="secret-test-key"),
        host_lines=[_task_start_line(), _submit_ack_line("call_1")],
        responses=[_model_response(_SUBMIT_CONTENT)],
    )
    assert outcome.exit_code == EXIT_OK
    headers = outcome.client_kwargs["headers"]
    assert headers["authorization"] == "Bearer secret-test-key"
    assert headers["content-type"] == "application/json"
    assert "secret-test-key" not in outcome.stderr


# --- run: action corrections -----------------------------------------------------


@pytest.mark.parametrize(
    "bad_content",
    [
        "let me think out loud first",
        "[1, 2]",
        '{"action":"nope"}',
        '{"action":"tool"}',
        '{"action":"tool","name":7,"arguments":{}}',
        '{"action":"tool","name":"search_source","arguments":[]}',
        '{"action":"submit"}',
        '{"action":"submit","payload":[]}',
    ],
)
def test_run_corrects_invalid_action_then_completes(
    monkeypatch: pytest.MonkeyPatch, bad_content: str
) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line(), _submit_ack_line("call_1")],
        responses=[
            _model_response(bad_content, usage={"prompt_tokens": 50, "completion_tokens": 5}),
            _model_response(
                _SUBMIT_CONTENT, usage={"prompt_tokens": 150, "completion_tokens": 15}
            ),
        ],
    )
    assert outcome.exit_code == EXIT_OK
    correction = outcome.requests[1]["body"]["messages"][-1]
    assert correction["role"] == "user"
    assert "not a valid action" in correction["content"]
    completed = outcome.messages[-1]
    assert isinstance(completed, AgentTaskCompleted)
    # Usage accumulates across the correction round trip.
    assert completed.usage is not None
    assert completed.usage.input_tokens == 200
    assert completed.usage.output_tokens == 20


def test_run_exits_5_after_two_action_corrections(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line()],
        responses=[
            _model_response("nope"),
            _model_response("still nope"),
            _model_response("never valid"),
        ],
    )
    assert outcome.exit_code == EXIT_ACTION_INVALID
    assert [type(message) for message in outcome.messages] == [AgentHello]
    assert "not a valid action after corrections" in outcome.stderr
    assert len(outcome.requests) == 3


# --- run: submit rejections ------------------------------------------------------


def test_run_retries_rejected_submit_then_completes(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[
            _task_start_line(),
            _tool_err_line("call_1", "payload failed resultSchema validation"),
            _submit_ack_line("call_2"),
        ],
        responses=[
            _model_response('{"action":"submit","payload":{"candidates":"oops"}}'),
            _model_response(_SUBMIT_CONTENT),
        ],
    )
    assert outcome.exit_code == EXIT_OK
    _hello, first_call, second_call, completed = outcome.messages
    assert isinstance(first_call, AgentToolCall)
    assert first_call.name == SUBMIT_TOOL_NAME
    assert first_call.arguments == {"payload": {"candidates": "oops"}}
    assert isinstance(second_call, AgentToolCall)
    assert second_call.call_id == "call_2"
    assert isinstance(completed, AgentTaskCompleted)
    second_request = outcome.requests[1]["body"]
    envelope = second_request["messages"][-2]["content"]
    assert '"ok":false' in envelope
    assert "payload failed resultSchema validation" in envelope
    assert "rejected the payload" in second_request["messages"][-1]["content"]


def test_run_exits_4_after_two_submit_corrections(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[
            _task_start_line(),
            _tool_err_line("call_1", "bad payload 1"),
            _tool_err_line("call_2", "bad payload 2"),
            _tool_err_line("call_3", "bad payload 3"),
        ],
        responses=[_model_response(_SUBMIT_CONTENT) for _ in range(3)],
    )
    assert outcome.exit_code == EXIT_SUBMIT_REJECTED
    assert "rejected after corrections" in outcome.stderr
    assert [type(message) for message in outcome.messages] == [AgentHello] + [
        AgentToolCall
    ] * 3
    assert len(outcome.requests) == 3


# --- run: cancellation and host EOF ----------------------------------------------


def test_run_exits_0_when_cancelled_awaiting_tool_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line(), _cancel_line()],
        responses=[_model_response(_TOOL_CONTENT)],
    )
    assert outcome.exit_code == EXIT_OK
    assert [type(message) for message in outcome.messages] == [AgentHello, AgentToolCall]


def test_run_exits_0_when_cancelled_awaiting_submit_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line(), _cancel_line()],
        responses=[_model_response(_SUBMIT_CONTENT)],
    )
    assert outcome.exit_code == EXIT_OK
    assert [type(message) for message in outcome.messages] == [AgentHello, AgentToolCall]


def test_run_exits_0_when_cancelled_before_task_start(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_cancel_line("operator_stop")],
        responses=[],
    )
    assert outcome.exit_code == EXIT_OK
    assert [type(message) for message in outcome.messages] == [AgentHello]
    assert outcome.requests == []


def test_run_exits_0_on_stdin_eof_before_task_start(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(monkeypatch, host_lines=[], responses=[])
    assert outcome.exit_code == EXIT_OK
    assert [type(message) for message in outcome.messages] == [AgentHello]
    assert "stdin closed before host.task.start" in outcome.stderr
    assert outcome.requests == []


def test_run_exits_1_on_host_eof_awaiting_tool_result(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line()],
        responses=[_model_response(_TOOL_CONTENT)],
    )
    assert outcome.exit_code == EXIT_RUNTIME
    assert "host closed stdin while awaiting tool result" in outcome.stderr


def test_run_exits_1_on_host_eof_awaiting_submit_result(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line()],
        responses=[_model_response(_SUBMIT_CONTENT)],
    )
    assert outcome.exit_code == EXIT_RUNTIME
    assert "host closed stdin while awaiting submit result" in outcome.stderr


# --- run: model failures ---------------------------------------------------------


@pytest.mark.parametrize(
    ("responses", "message"),
    [
        ([httpx.ConnectError("connection refused")], "model request failed: ConnectError"),
        ([httpx.Response(500, text="server exploded")], "model HTTP status 500"),
        ([httpx.Response(200, content=b"not json at all")], "model response is not valid JSON"),
        (
            [httpx.Response(200, json=["not", "an", "object"])],
            "model response envelope must be a JSON object",
        ),
        (
            [httpx.Response(200, json={"choices": []})],
            "model response lacks choices[0].message.content",
        ),
        (
            [httpx.Response(200, json={"choices": [{"message": {}}]})],
            "model response lacks choices[0].message.content",
        ),
    ],
)
def test_run_exits_1_on_model_failure(
    monkeypatch: pytest.MonkeyPatch,
    responses: list[httpx.Response | Exception],
    message: str,
) -> None:
    outcome = _drive(monkeypatch, host_lines=[_task_start_line()], responses=responses)
    assert outcome.exit_code == EXIT_RUNTIME
    assert [type(msg) for msg in outcome.messages] == [AgentHello]
    assert message in outcome.stderr


def test_run_rejects_oversized_model_response_without_leaking_content(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "do-not-log-this-model-output"
    response = httpx.Response(200, content=(secret * 20).encode("utf-8"))
    outcome = _drive(
        monkeypatch,
        settings=_settings(max_response_bytes=64),
        host_lines=[_task_start_line()],
        responses=[response],
    )

    assert outcome.exit_code == EXIT_RUNTIME
    assert "model response exceeded max_response_bytes" in outcome.stderr
    assert secret not in outcome.stderr
    assert [type(message) for message in outcome.messages] == [AgentHello]


def test_run_accepts_non_string_message_content(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": {"action": "submit", "payload": {"candidates": []}},
                }
            }
        ]
    }
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line(), _submit_ack_line("call_1")],
        responses=[httpx.Response(200, json=body)],
    )
    assert outcome.exit_code == EXIT_OK
    submit_call = outcome.messages[1]
    assert isinstance(submit_call, AgentToolCall)
    assert submit_call.name == SUBMIT_TOOL_NAME
    assert isinstance(outcome.messages[-1], AgentTaskCompleted)


# --- run: usage reporting --------------------------------------------------------


@pytest.mark.parametrize(
    "usage_value",
    [
        {"prompt_tokens": True, "completion_tokens": 5},
        {"prompt_tokens": 5.5, "completion_tokens": 3},
        {"prompt_tokens": 5},
        "unavailable",
    ],
)
def test_run_omits_usage_when_model_usage_unusable(
    monkeypatch: pytest.MonkeyPatch, usage_value: Any
) -> None:
    body = chat_response(_SUBMIT_CONTENT)
    body["usage"] = usage_value
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line(), _submit_ack_line("call_1")],
        responses=[httpx.Response(200, json=body)],
    )
    assert outcome.exit_code == EXIT_OK
    completed = outcome.messages[-1]
    assert isinstance(completed, AgentTaskCompleted)
    assert completed.usage is None
    # The completed line omits the usage key entirely (the hello line carries a
    # "usage" capability flag, so only the last line is checked).
    assert b'"usage"' not in outcome.stdout.splitlines()[-1]


def test_run_omits_usage_when_any_response_lacks_it(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[
            _task_start_line(),
            _tool_ok_line("call_1", {"threatModel": {}}),
            _submit_ack_line("call_2"),
        ],
        responses=[
            _model_response(_TOOL_CONTENT, usage={"prompt_tokens": 100, "completion_tokens": 10}),
            _model_response(_SUBMIT_CONTENT),
        ],
    )
    assert outcome.exit_code == EXIT_OK
    completed = outcome.messages[-1]
    assert isinstance(completed, AgentTaskCompleted)
    assert completed.usage is None
    assert b'"usage"' not in outcome.stdout.splitlines()[-1]


# --- run: context budget ---------------------------------------------------------


def test_run_rejects_initial_policy_and_task_envelope_before_model_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = _drive(
        monkeypatch,
        settings=_settings(working_context=65, max_output_tokens=64),
        host_lines=[_task_start_line(), _submit_ack_line("call_1")],
        responses=[_model_response(_SUBMIT_CONTENT)],
    )

    assert outcome.exit_code == EXIT_CONTEXT_EXCEEDED
    assert outcome.requests == []
    assert "context budget exceeded before model request" in outcome.stderr


def test_run_checks_context_before_correction_model_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oversized_invalid_action = "x" * 10_000
    outcome = _drive(
        monkeypatch,
        settings=_settings(working_context=4_000, max_output_tokens=64),
        host_lines=[_task_start_line(), _submit_ack_line("call_1")],
        responses=[
            _model_response(oversized_invalid_action),
            _model_response(_SUBMIT_CONTENT),
        ],
    )

    assert outcome.exit_code == EXIT_CONTEXT_EXCEEDED
    assert len(outcome.requests) == 1
    assert "context budget exceeded before model request" in outcome.stderr


def test_run_checks_full_tool_result_envelope_before_next_model_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = _drive(
        monkeypatch,
        settings=_settings(working_context=2_000, max_output_tokens=64),
        host_lines=[
            _task_start_line(),
            _tool_ok_line("call_1", {"chunk": "a" * 3_000}),
        ],
        responses=[
            _model_response('{"action":"tool","name":"search_source","arguments":{"query":"a"}}'),
        ],
    )
    assert outcome.exit_code == EXIT_CONTEXT_EXCEEDED
    assert "context budget exceeded before model request" in outcome.stderr
    assert len(outcome.requests) == 1
    assert [type(message) for message in outcome.messages] == [
        AgentHello,
        AgentToolCall,
    ]


# --- run: submit acknowledgement validation --------------------------------------


@pytest.mark.parametrize(
    "ack_result",
    [
        {"sha256": SHA256},
        {"submissionId": SUBMISSION_ID},
        {"submissionId": 42, "sha256": SHA256},
        {"submissionId": SUBMISSION_ID, "sha256": 42},
    ],
)
def test_run_exits_1_when_submit_ack_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, ack_result: Mapping[str, Any]
) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[_task_start_line(), _tool_ok_line("call_1", ack_result)],
        responses=[_model_response(_SUBMIT_CONTENT)],
    )
    assert outcome.exit_code == EXIT_RUNTIME
    assert "submit acknowledged without submissionId/sha256" in outcome.stderr
    assert [type(message) for message in outcome.messages] == [AgentHello, AgentToolCall]


# --- run: malformed and unexpected host lines -------------------------------------


def test_run_ignores_malformed_and_unexpected_host_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome = _drive(
        monkeypatch,
        host_lines=[
            b"this is not json\n",
            _tool_ok_line("call_stray", {"early": True}),  # before host.task.start
            _task_start_line(),
            _tool_ok_line("call_other", {"wrong": "call id"}),
            _task_start_line(),  # unexpected while awaiting host.tool.result
            _tool_ok_line("call_1", {"threatModel": {}}),
            _submit_ack_line("call_2"),
        ],
        responses=[
            _model_response(_TOOL_CONTENT),
            _model_response(_SUBMIT_CONTENT),
        ],
    )
    assert outcome.exit_code == EXIT_OK
    assert "ignoring malformed host message" in outcome.stderr
    assert "received before host.task.start" in outcome.stderr
    assert "unexpected callId 'call_other'" in outcome.stderr
    assert "unexpected host.task.start" in outcome.stderr
    assert isinstance(outcome.messages[-1], AgentTaskCompleted)


# --- diag -------------------------------------------------------------------------


def test_diag_flattens_and_truncates(monkeypatch: pytest.MonkeyPatch) -> None:
    stderr = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stderr)
    diag("multi\nline   " + "x" * 600)
    output = stderr.getvalue()
    assert output.startswith("code-security-agent-jsonl: multi line ")
    assert output.endswith("...\n")
    assert "\n" not in output[:-1]
    assert len(output) == len("code-security-agent-jsonl: ") + 500 + len("...\n")


# --- cli --------------------------------------------------------------------------


def test_settings_from_env_reads_all_values() -> None:
    settings = cli.settings_from_env(
        {
            "CODE_SECURITY_AGENT_BASE_URL": "  http://model.local/v1  ",
            "CODE_SECURITY_AGENT_MODEL": " qwen3 ",
            "CODE_SECURITY_AGENT_API_KEY_ENV": "MY_MODEL_KEY",
            "MY_MODEL_KEY": "s3cret",
            "CODE_SECURITY_AGENT_WORKING_CONTEXT": "1000",
            "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS": "64",
            "CODE_SECURITY_AGENT_CONTEXT_WINDOW": "4096",
            "CODE_SECURITY_AGENT_REQUEST_TIMEOUT": "12.5",
            "CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES": "2048",
        }
    )
    assert settings.base_url == "http://model.local/v1"
    assert settings.model == "qwen3"
    assert settings.api_key == "s3cret"
    assert settings.working_context == 1000
    assert settings.max_output_tokens == 64
    assert settings.context_window == 4096
    assert settings.request_timeout == 12.5
    assert settings.max_response_bytes == 2048


def test_settings_from_env_applies_defaults() -> None:
    settings = cli.settings_from_env(
        {
            "CODE_SECURITY_AGENT_BASE_URL": "http://model.local/v1",
            "CODE_SECURITY_AGENT_MODEL": "m",
        }
    )
    assert settings.api_key is None
    assert settings.working_context == 65536
    assert settings.max_output_tokens == 16384
    assert settings.context_window == 131072
    assert settings.request_timeout == 300.0
    assert settings.max_response_bytes == 16 * 1024 * 1024


@pytest.mark.parametrize("key_value", [None, ""])
def test_settings_from_env_unset_key_yields_none(key_value: str | None) -> None:
    env = {
        "CODE_SECURITY_AGENT_BASE_URL": "http://model.local/v1",
        "CODE_SECURITY_AGENT_MODEL": "m",
        "CODE_SECURITY_AGENT_API_KEY_ENV": "MY_MODEL_KEY",
    }
    if key_value is not None:
        env["MY_MODEL_KEY"] = key_value
    settings = cli.settings_from_env(env)
    assert settings.api_key is None


_BASE_ENV = {
    "CODE_SECURITY_AGENT_BASE_URL": "http://model.local/v1",
    "CODE_SECURITY_AGENT_MODEL": "m",
}


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({}, "CODE_SECURITY_AGENT_BASE_URL is required"),
        (
            {"CODE_SECURITY_AGENT_BASE_URL": "   ", "CODE_SECURITY_AGENT_MODEL": "m"},
            "CODE_SECURITY_AGENT_BASE_URL is required",
        ),
        (
            {"CODE_SECURITY_AGENT_BASE_URL": "http://model.local/v1"},
            "CODE_SECURITY_AGENT_MODEL is required",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_WORKING_CONTEXT": "lots"},
            "CODE_SECURITY_AGENT_WORKING_CONTEXT must be an integer",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_WORKING_CONTEXT": "0"},
            "CODE_SECURITY_AGENT_WORKING_CONTEXT must be positive",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS": "-1"},
            "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS must be positive",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS": "1.5"},
            "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS must be an integer",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_CONTEXT_WINDOW": "wide"},
            "CODE_SECURITY_AGENT_CONTEXT_WINDOW must be an integer",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_REQUEST_TIMEOUT": "soon"},
            "CODE_SECURITY_AGENT_REQUEST_TIMEOUT must be a number",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_REQUEST_TIMEOUT": "0"},
            "CODE_SECURITY_AGENT_REQUEST_TIMEOUT must be positive",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES": "unbounded"},
            "CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES must be an integer",
        ),
        (
            {**_BASE_ENV, "CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES": "0"},
            "CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES must be positive",
        ),
    ],
)
def test_settings_from_env_rejects_invalid(env: dict[str, str], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        cli.settings_from_env(env)


def test_main_returns_2_on_configuration_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODE_SECURITY_AGENT_BASE_URL", raising=False)
    monkeypatch.delenv("CODE_SECURITY_AGENT_MODEL", raising=False)
    stderr = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stderr)
    assert cli.main() == EXIT_CONFIG
    assert "configuration error" in stderr.getvalue()
    assert "CODE_SECURITY_AGENT_BASE_URL" in stderr.getvalue()


def test_main_passes_settings_to_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODE_SECURITY_AGENT_BASE_URL", "http://model.local/v1")
    monkeypatch.setenv("CODE_SECURITY_AGENT_MODEL", "m")
    captured: list[AgentSettings] = []

    def fake_run(settings: AgentSettings) -> int:
        captured.append(settings)
        return 7

    monkeypatch.setattr(cli, "run", fake_run)
    assert cli.main() == 7
    assert captured[0].base_url == "http://model.local/v1"
    assert captured[0].model == "m"


# --- __main__ ---------------------------------------------------------------------


def test_dunder_main_raises_system_exit_with_cli_returncode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "main", lambda: 5)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("code_security.agent_jsonl.__main__", run_name="__main__")
    assert excinfo.value.code == 5
