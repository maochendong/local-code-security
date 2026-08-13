from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from code_security.adapters.agent_protocol import (
    MAX_LINE_BYTES,
    PROTOCOL_VERSION,
    READ_TOOL_NAMES,
    SUBMIT_TOOL_NAME,
    TOOL_NAMES,
    AgentBackendError,
    AgentCancelled,
    AgentContextExceeded,
    AgentExited,
    AgentHandshakeTimeout,
    AgentHello,
    AgentProgress,
    AgentProtocolError,
    AgentResultMissing,
    AgentResultSchemaInvalid,
    AgentStartFailed,
    AgentTaskCompleted,
    AgentTaskTimeout,
    AgentToolCall,
    AgentToolDenied,
    AgentUsage,
    HostTaskCancel,
    HostTaskStart,
    HostToolResult,
    ToolSpec,
    canonical_payload_digest,
    host_message_bytes,
    parse_agent_line,
    registry_schema_name,
    wire_schema_name,
)
from code_security.contracts.canonical import canonical_bytes


def _line(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")


# --- constants ---------------------------------------------------------------


def test_protocol_constants() -> None:
    assert PROTOCOL_VERSION == "code-security-agent-jsonl/v1"
    assert MAX_LINE_BYTES == 1024 * 1024
    assert SUBMIT_TOOL_NAME == "submit_phase_result"
    assert READ_TOOL_NAMES == (
        "list_review_items",
        "read_source_excerpt",
        "search_source",
        "get_symbol_context",
        "get_file_summary",
        "get_threat_model",
        "get_existing_candidates",
    )
    assert TOOL_NAMES == (
        "list_review_items",
        "read_source_excerpt",
        "search_source",
        "get_symbol_context",
        "get_file_summary",
        "get_threat_model",
        "get_existing_candidates",
        "submit_phase_result",
    )


# --- error codes -------------------------------------------------------------


@pytest.mark.parametrize(
    ("error_type", "code"),
    [
        (AgentStartFailed, "AGENT_START_FAILED"),
        (AgentHandshakeTimeout, "AGENT_HANDSHAKE_TIMEOUT"),
        (AgentProtocolError, "AGENT_PROTOCOL_ERROR"),
        (AgentToolDenied, "AGENT_TOOL_DENIED"),
        (AgentTaskTimeout, "AGENT_TASK_TIMEOUT"),
        (AgentContextExceeded, "AGENT_CONTEXT_EXCEEDED"),
        (AgentResultMissing, "AGENT_RESULT_MISSING"),
        (AgentResultSchemaInvalid, "AGENT_RESULT_SCHEMA_INVALID"),
        (AgentExited, "AGENT_EXITED"),
        (AgentCancelled, "AGENT_CANCELLED"),
    ],
)
def test_error_codes(error_type: type[AgentBackendError], code: str) -> None:
    assert error_type.code == code
    assert issubclass(error_type, RuntimeError)
    error = error_type("boom")
    assert isinstance(error, AgentBackendError)
    assert error.code == code


# --- schema name mapping -----------------------------------------------------


@pytest.mark.parametrize(
    ("registry_name", "wire_name"),
    [
        ("threat-model-v1", "threat-model/v1"),
        ("candidate-set-v1", "candidate-set/v1"),
        ("validation-set-v1", "validation-set/v1"),
        ("attack-path-set-v1", "attack-path-set/v1"),
    ],
)
def test_schema_name_mapping_round_trip(registry_name: str, wire_name: str) -> None:
    assert wire_schema_name(registry_name) == wire_name
    assert registry_schema_name(wire_name) == registry_name


@pytest.mark.parametrize("name", ["candidate-set-v2", "findings-v1", "", "candidate-set/v1"])
def test_wire_schema_name_rejects_unknown(name: str) -> None:
    with pytest.raises(AgentProtocolError):
        wire_schema_name(name)


@pytest.mark.parametrize("name", ["candidate-set-v1", "candidate-set/v2", "", "nope/v1"])
def test_registry_schema_name_rejects_unknown(name: str) -> None:
    with pytest.raises(AgentProtocolError):
        registry_schema_name(name)


# --- agent message parsing ---------------------------------------------------


def test_parse_hello() -> None:
    payload = {
        "type": "agent.hello",
        "protocol": "code-security-agent-jsonl/v1",
        "agent": {"name": "local-openai-compatible-agent", "version": "0.1.0"},
        "capabilities": {"tools": True, "maxContextWindow": 131072},
    }
    message = parse_agent_line(_line(payload))
    assert message == AgentHello(
        protocol="code-security-agent-jsonl/v1",
        agent_name="local-openai-compatible-agent",
        agent_version="0.1.0",
        capabilities={"tools": True, "maxContextWindow": 131072},
    )


def test_parse_hello_accepts_trailing_newline_and_whitespace() -> None:
    message = parse_agent_line(
        b'{"type":"agent.progress","message":"done"}\n'.rstrip(b"\n") + b" \r\n"
    )
    assert message == AgentProgress(message="done")


def test_parse_tool_call() -> None:
    payload = {
        "type": "agent.tool.call",
        "callId": "call_1",
        "name": "search_source",
        "arguments": {"query": "child_process", "scope": ["src/"]},
    }
    message = parse_agent_line(_line(payload))
    assert message == AgentToolCall(
        call_id="call_1",
        name="search_source",
        arguments={"query": "child_process", "scope": ["src/"]},
    )


def test_parse_progress() -> None:
    message = parse_agent_line(_line({"type": "agent.progress", "message": "扫描中"}))
    assert message == AgentProgress(message="扫描中")


def test_parse_task_completed_with_usage() -> None:
    payload = {
        "type": "agent.task.completed",
        "taskId": "task_123",
        "submissionId": "submission_123",
        "sha256": "a" * 64,
        "usage": {"inputTokens": 42000, "outputTokens": 3100},
    }
    message = parse_agent_line(_line(payload))
    assert message == AgentTaskCompleted(
        task_id="task_123",
        submission_id="submission_123",
        sha256="a" * 64,
        usage=AgentUsage(input_tokens=42000, output_tokens=3100),
    )


def test_parse_task_completed_without_usage() -> None:
    payload = {
        "type": "agent.task.completed",
        "taskId": "task_123",
        "submissionId": "submission_123",
        "sha256": "b" * 64,
    }
    message = parse_agent_line(_line(payload))
    assert message == AgentTaskCompleted(
        task_id="task_123",
        submission_id="submission_123",
        sha256="b" * 64,
        usage=None,
    )


def test_parse_task_completed_with_null_usage_tokens() -> None:
    payload = {
        "type": "agent.task.completed",
        "taskId": "task_123",
        "submissionId": "submission_123",
        "sha256": "c" * 64,
        "usage": {"inputTokens": None, "outputTokens": None},
    }
    message = parse_agent_line(_line(payload))
    assert message == AgentTaskCompleted(
        task_id="task_123",
        submission_id="submission_123",
        sha256="c" * 64,
        usage=AgentUsage(input_tokens=None, output_tokens=None),
    )


# --- malformed line matrix ---------------------------------------------------

_HELLO = {
    "type": "agent.hello",
    "protocol": "code-security-agent-jsonl/v1",
    "agent": {"name": "a", "version": "1"},
    "capabilities": {},
}


@pytest.mark.parametrize(
    "line",
    [
        b"not json",
        b"",
        b"[1, 2, 3]",
        b"123",
        b'"agent.hello"',
        b"null",
        json.dumps({"type": "agent.nope"}).encode(),
        json.dumps({"type": 42}).encode(),
        json.dumps({}).encode(),
        # hello: missing / wrong-typed / extra fields
        json.dumps(
            {"type": "agent.hello", "protocol": "p", "agent": {"name": "a", "version": "1"}}
        ).encode(),
        json.dumps({**_HELLO, "protocol": 3}).encode(),
        json.dumps({**_HELLO, "extra": 1}).encode(),
        json.dumps({**_HELLO, "agent": {"name": "a"}}).encode(),
        json.dumps({**_HELLO, "agent": {"name": "a", "version": "1", "type": "x"}}).encode(),
        json.dumps({**_HELLO, "agent": "a"}).encode(),
        json.dumps({**_HELLO, "capabilities": []}).encode(),
        # tool.call
        json.dumps({"type": "agent.tool.call", "callId": "c", "name": "n"}).encode(),
        json.dumps(
            {"type": "agent.tool.call", "callId": "c", "name": "n", "arguments": []}
        ).encode(),
        json.dumps(
            {"type": "agent.tool.call", "callId": 1, "name": "n", "arguments": {}}
        ).encode(),
        # progress
        json.dumps({"type": "agent.progress"}).encode(),
        json.dumps({"type": "agent.progress", "message": 1}).encode(),
        json.dumps({"type": "agent.progress", "message": "m", "extra": 1}).encode(),
        # task.completed
        json.dumps(
            {"type": "agent.task.completed", "taskId": "t", "submissionId": "s"}
        ).encode(),
        json.dumps(
            {
                "type": "agent.task.completed",
                "taskId": "t",
                "submissionId": "s",
                "sha256": "h",
                "usage": {"inputTokens": "5", "outputTokens": 3},
            }
        ).encode(),
        json.dumps(
            {
                "type": "agent.task.completed",
                "taskId": "t",
                "submissionId": "s",
                "sha256": "h",
                "usage": {"inputTokens": True, "outputTokens": 3},
            }
        ).encode(),
        json.dumps(
            {
                "type": "agent.task.completed",
                "taskId": "t",
                "submissionId": "s",
                "sha256": "h",
                "usage": {"inputTokens": 1, "outputTokens": 2, "extra": 3},
            }
        ).encode(),
        json.dumps(
            {
                "type": "agent.task.completed",
                "taskId": "t",
                "submissionId": "s",
                "sha256": "h",
                "usage": [],
            }
        ).encode(),
        # not UTF-8
        b'{"type":"agent.progress","message":"\xff\xfe"}',
    ],
)
def test_parse_rejects_malformed_lines(line: bytes) -> None:
    with pytest.raises(AgentProtocolError):
        parse_agent_line(line)


def test_parse_rejects_line_over_max_bytes() -> None:
    line = b'{"type":"agent.progress","message":"' + b"x" * MAX_LINE_BYTES + b'"}'
    assert len(line) > MAX_LINE_BYTES
    with pytest.raises(AgentProtocolError, match="exceeds"):
        parse_agent_line(line)


def test_parse_accepts_line_at_max_bytes() -> None:
    prefix = b'{"type":"agent.progress","message":"'
    suffix = b'"}'
    padding = MAX_LINE_BYTES - len(prefix) - len(suffix)
    line = prefix + b"x" * padding + suffix
    assert len(line) == MAX_LINE_BYTES
    message = parse_agent_line(line)
    assert message == AgentProgress(message="x" * padding)


def test_protocol_error_carries_code_and_reason() -> None:
    with pytest.raises(AgentProtocolError, match="valid JSON") as excinfo:
        parse_agent_line(b"nope")
    assert excinfo.value.code == "AGENT_PROTOCOL_ERROR"


# --- host message serialization ----------------------------------------------


def test_host_task_start_bytes() -> None:
    message = HostTaskStart(
        task_id="task_123",
        scan_id="scan_123",
        phase="discovery",
        context_budget=65536,
        result_schema="candidate-set/v1",
        input={"repoDigest": "d" * 64},
        tools=(
            ToolSpec(
                name="search_source",
                description="Search source files",
                arguments_schema={"type": "object"},
            ),
        ),
    )
    data = host_message_bytes(message)
    assert data.endswith(b"\n")
    assert b'", "' not in data and b'": "' not in data  # compact separators
    payload = json.loads(data)
    assert payload == {
        "type": "host.task.start",
        "taskId": "task_123",
        "scanId": "scan_123",
        "phase": "discovery",
        "contextBudget": 65536,
        "resultSchema": "candidate-set/v1",
        "input": {"repoDigest": "d" * 64},
        "tools": [
            {
                "name": "search_source",
                "description": "Search source files",
                "argumentsSchema": {"type": "object"},
            }
        ],
    }


def test_host_tool_result_bytes_success_and_error() -> None:
    ok_bytes = host_message_bytes(
        HostToolResult(
            call_id="call_submit",
            ok=True,
            result={"submissionId": "submission_123", "sha256": "a" * 64},
            error=None,
        )
    )
    assert json.loads(ok_bytes) == {
        "type": "host.tool.result",
        "callId": "call_submit",
        "ok": True,
        "result": {"submissionId": "submission_123", "sha256": "a" * 64},
        "error": None,
    }
    error_bytes = host_message_bytes(
        HostToolResult(call_id="call_1", ok=False, result=None, error="denied")
    )
    assert json.loads(error_bytes) == {
        "type": "host.tool.result",
        "callId": "call_1",
        "ok": False,
        "result": None,
        "error": "denied",
    }


def test_host_task_cancel_bytes_are_sorted_compact_and_utf8() -> None:
    data = host_message_bytes(HostTaskCancel(reason="用户取消"))
    assert data == '{"reason":"用户取消","type":"host.task.cancel"}\n'.encode()


def test_host_message_bytes_rejects_unknown_message() -> None:
    with pytest.raises(TypeError):
        host_message_bytes(AgentProgress(message="wrong direction"))  # type: ignore[arg-type]


# --- canonical payload digest -------------------------------------------------


def test_canonical_payload_digest_is_key_order_independent() -> None:
    payload_a = {"b": 1, "a": [1, 2, {"z": None, "y": True}], "中文": "值"}
    payload_b = {"中文": "值", "a": [1, 2, {"y": True, "z": None}], "b": 1}
    assert canonical_payload_digest(payload_a) == canonical_payload_digest(payload_b)
    assert canonical_payload_digest(payload_a) == hashlib.sha256(
        canonical_bytes(payload_a)
    ).hexdigest()


def test_canonical_payload_digest_changes_with_payload() -> None:
    assert canonical_payload_digest({"a": 1}) != canonical_payload_digest({"a": 2})
