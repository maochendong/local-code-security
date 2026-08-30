"""JSONL Agent CLI v1 wire protocol: messages, strict parsing, and error codes.

Design spec §5: agents are spawned per task and speak newline-delimited JSON on
stdin/stdout. Agent-originated lines are parsed strictly (size, UTF-8, JSON,
object shape, exact field sets); host-originated messages are serialized as
compact JSON with stable key ordering. The symmetric ``parse_host_line`` /
``agent_message_bytes`` pair serves agent-side implementations of the protocol.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from code_security.contracts.canonical import canonical_bytes

PROTOCOL_VERSION = "code-security-agent-jsonl/v1"
MAX_LINE_BYTES = 1024 * 1024

READ_TOOL_NAMES = (
    "list_review_items",
    "read_source_excerpt",
    "search_source",
    "get_symbol_context",
    "get_file_summary",
    "get_threat_model",
    "get_existing_candidates",
)
SUBMIT_TOOL_NAME = "submit_phase_result"
TOOL_NAMES = (*READ_TOOL_NAMES, SUBMIT_TOOL_NAME)

HELLO_TYPE = "agent.hello"
TASK_START_TYPE = "host.task.start"
TOOL_CALL_TYPE = "agent.tool.call"
TOOL_RESULT_TYPE = "host.tool.result"
PROGRESS_TYPE = "agent.progress"
TASK_CANCEL_TYPE = "host.task.cancel"
TASK_COMPLETED_TYPE = "agent.task.completed"


class AgentBackendError(RuntimeError):
    code = "AGENT_ERROR"


class AgentStartFailed(AgentBackendError):
    code = "AGENT_START_FAILED"


class AgentHandshakeTimeout(AgentBackendError):
    code = "AGENT_HANDSHAKE_TIMEOUT"


class AgentProtocolError(AgentBackendError):
    code = "AGENT_PROTOCOL_ERROR"


class AgentToolDenied(AgentBackendError):
    code = "AGENT_TOOL_DENIED"


class AgentTaskTimeout(AgentBackendError):
    code = "AGENT_TASK_TIMEOUT"


class AgentContextExceeded(AgentBackendError):
    code = "AGENT_CONTEXT_EXCEEDED"


class AgentResultMissing(AgentBackendError):
    code = "AGENT_RESULT_MISSING"


class AgentResultSchemaInvalid(AgentBackendError):
    code = "AGENT_RESULT_SCHEMA_INVALID"


class AgentExited(AgentBackendError):
    code = "AGENT_EXITED"


class AgentCancelled(AgentBackendError):
    code = "AGENT_CANCELLED"


_REGISTRY_TO_WIRE = {
    "threat-model-v1": "threat-model/v1",
    "candidate-set-v1": "candidate-set/v1",
    "control-observation-set-v1": "control-observation-set/v1",
    "validation-set-v1": "validation-set/v1",
    "attack-path-set-v1": "attack-path-set/v1",
}
_WIRE_TO_REGISTRY = {wire: registry for registry, wire in _REGISTRY_TO_WIRE.items()}


def wire_schema_name(registry_name: str) -> str:
    """Map a frozen registry schema name (``candidate-set-v1``) to its wire form."""
    try:
        return _REGISTRY_TO_WIRE[registry_name]
    except KeyError:
        raise AgentProtocolError(f"unknown phase result schema: {registry_name!r}") from None


def registry_schema_name(wire_name: str) -> str:
    """Map a wire schema name (``candidate-set/v1``) back to the registry form."""
    try:
        return _WIRE_TO_REGISTRY[wire_name]
    except KeyError:
        raise AgentProtocolError(f"unknown phase result schema: {wire_name!r}") from None


def canonical_payload_digest(payload: Mapping[str, Any]) -> str:
    """sha256 hex of the RFC 8785 canonical bytes; the submit idempotency key."""
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class AgentHello:
    protocol: str
    agent_name: str
    agent_version: str
    capabilities: Mapping[str, Any]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    arguments_schema: Mapping[str, Any]


@dataclass(frozen=True)
class HostTaskStart:
    task_id: str
    scan_id: str
    phase: str
    context_budget: int
    result_schema: str
    input: Mapping[str, Any]
    tools: tuple[ToolSpec, ...]


@dataclass(frozen=True)
class AgentToolCall:
    call_id: str
    name: str
    arguments: Mapping[str, Any]


@dataclass(frozen=True)
class HostToolResult:
    call_id: str
    ok: bool
    result: Mapping[str, Any] | None
    error: str | None


@dataclass(frozen=True)
class AgentProgress:
    message: str


@dataclass(frozen=True)
class HostTaskCancel:
    reason: str


@dataclass(frozen=True)
class AgentUsage:
    input_tokens: int | None
    output_tokens: int | None


@dataclass(frozen=True)
class AgentTaskCompleted:
    task_id: str
    submission_id: str
    sha256: str
    usage: AgentUsage | None


def parse_agent_line(
    line: bytes,
) -> AgentHello | AgentToolCall | AgentProgress | AgentTaskCompleted:
    """Parse one agent-originated JSONL line, rejecting anything malformed.

    The hello ``protocol`` field is parsed but not compared against
    PROTOCOL_VERSION here; the host driver performs that check so it can
    report a version-mismatch error explicitly.
    """
    if len(line) > MAX_LINE_BYTES:
        raise AgentProtocolError(
            f"line length {len(line)} exceeds {MAX_LINE_BYTES} bytes"
        )
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AgentProtocolError(f"line is not valid UTF-8: {exc}") from exc
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AgentProtocolError(f"line is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise AgentProtocolError("message must be a JSON object")
    message_type = value.get("type")
    if not isinstance(message_type, str):
        raise AgentProtocolError("message field 'type' must be a string")
    if message_type == HELLO_TYPE:
        return _parse_hello(value)
    if message_type == TOOL_CALL_TYPE:
        return _parse_tool_call(value)
    if message_type == PROGRESS_TYPE:
        return _parse_progress(value)
    if message_type == TASK_COMPLETED_TYPE:
        return _parse_completed(value)
    raise AgentProtocolError(f"unknown message type: {message_type!r}")


def host_message_bytes(msg: HostTaskStart | HostToolResult | HostTaskCancel) -> bytes:
    """Serialize a host-originated message as one compact JSONL line."""
    if isinstance(msg, HostTaskStart):
        payload: dict[str, Any] = {
            "type": TASK_START_TYPE,
            "taskId": msg.task_id,
            "scanId": msg.scan_id,
            "phase": msg.phase,
            "contextBudget": msg.context_budget,
            "resultSchema": msg.result_schema,
            "input": msg.input,
            "tools": [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "argumentsSchema": tool.arguments_schema,
                }
                for tool in msg.tools
            ],
        }
    elif isinstance(msg, HostToolResult):
        payload = {
            "type": TOOL_RESULT_TYPE,
            "callId": msg.call_id,
            "ok": msg.ok,
            "result": msg.result,
            "error": msg.error,
        }
    elif isinstance(msg, HostTaskCancel):
        payload = {"type": TASK_CANCEL_TYPE, "reason": msg.reason}
    else:
        raise TypeError(f"unsupported host message: {type(msg).__name__}")
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return (text + "\n").encode("utf-8")


def parse_host_line(line: bytes) -> HostTaskStart | HostToolResult | HostTaskCancel:
    """Parse one host-originated JSONL line, rejecting anything malformed.

    Symmetric to :func:`parse_agent_line`; used by agent-side implementations
    reading host messages from stdin.
    """
    if len(line) > MAX_LINE_BYTES:
        raise AgentProtocolError(
            f"line length {len(line)} exceeds {MAX_LINE_BYTES} bytes"
        )
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AgentProtocolError(f"line is not valid UTF-8: {exc}") from exc
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AgentProtocolError(f"line is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise AgentProtocolError("message must be a JSON object")
    message_type = value.get("type")
    if not isinstance(message_type, str):
        raise AgentProtocolError("message field 'type' must be a string")
    if message_type == TASK_START_TYPE:
        return _parse_task_start(value)
    if message_type == TOOL_RESULT_TYPE:
        return _parse_tool_result(value)
    if message_type == TASK_CANCEL_TYPE:
        return _parse_task_cancel(value)
    raise AgentProtocolError(f"unknown message type: {message_type!r}")


def agent_message_bytes(
    msg: AgentHello | AgentToolCall | AgentProgress | AgentTaskCompleted,
) -> bytes:
    """Serialize an agent-originated message as one compact JSONL line.

    Symmetric to :func:`host_message_bytes`; used by agent-side
    implementations writing protocol messages to stdout. A completed message
    without usage omits the ``usage`` field entirely.
    """
    if isinstance(msg, AgentHello):
        payload: dict[str, Any] = {
            "type": HELLO_TYPE,
            "protocol": msg.protocol,
            "agent": {"name": msg.agent_name, "version": msg.agent_version},
            "capabilities": dict(msg.capabilities),
        }
    elif isinstance(msg, AgentToolCall):
        payload = {
            "type": TOOL_CALL_TYPE,
            "callId": msg.call_id,
            "name": msg.name,
            "arguments": msg.arguments,
        }
    elif isinstance(msg, AgentProgress):
        payload = {"type": PROGRESS_TYPE, "message": msg.message}
    elif isinstance(msg, AgentTaskCompleted):
        payload = {
            "type": TASK_COMPLETED_TYPE,
            "taskId": msg.task_id,
            "submissionId": msg.submission_id,
            "sha256": msg.sha256,
        }
        if msg.usage is not None:
            payload["usage"] = {
                "inputTokens": msg.usage.input_tokens,
                "outputTokens": msg.usage.output_tokens,
            }
    else:
        raise TypeError(f"unsupported agent message: {type(msg).__name__}")
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return (text + "\n").encode("utf-8")


def _parse_hello(value: dict[str, Any]) -> AgentHello:
    _check_keys(
        value,
        required={"protocol", "agent", "capabilities"},
        allowed={"type", "protocol", "agent", "capabilities"},
        label=HELLO_TYPE,
    )
    protocol = _require_str(value, "protocol", HELLO_TYPE)
    agent = value["agent"]
    if not isinstance(agent, dict):
        raise AgentProtocolError(f"{HELLO_TYPE}: field 'agent' must be an object")
    _check_keys(agent, required={"name", "version"}, label=f"{HELLO_TYPE} agent")
    capabilities = value["capabilities"]
    if not isinstance(capabilities, dict):
        raise AgentProtocolError(f"{HELLO_TYPE}: field 'capabilities' must be an object")
    return AgentHello(
        protocol=protocol,
        agent_name=_require_str(agent, "name", f"{HELLO_TYPE} agent"),
        agent_version=_require_str(agent, "version", f"{HELLO_TYPE} agent"),
        capabilities=capabilities,
    )


def _parse_tool_call(value: dict[str, Any]) -> AgentToolCall:
    _check_keys(
        value,
        required={"callId", "name", "arguments"},
        allowed={"type", "callId", "name", "arguments"},
        label=TOOL_CALL_TYPE,
    )
    arguments = value["arguments"]
    if not isinstance(arguments, dict):
        raise AgentProtocolError(f"{TOOL_CALL_TYPE}: field 'arguments' must be an object")
    return AgentToolCall(
        call_id=_require_str(value, "callId", TOOL_CALL_TYPE),
        name=_require_str(value, "name", TOOL_CALL_TYPE),
        arguments=arguments,
    )


def _parse_progress(value: dict[str, Any]) -> AgentProgress:
    _check_keys(
        value,
        required={"message"},
        allowed={"type", "message"},
        label=PROGRESS_TYPE,
    )
    return AgentProgress(message=_require_str(value, "message", PROGRESS_TYPE))


def _parse_completed(value: dict[str, Any]) -> AgentTaskCompleted:
    _check_keys(
        value,
        required={"taskId", "submissionId", "sha256"},
        allowed={"type", "taskId", "submissionId", "sha256", "usage"},
        label=TASK_COMPLETED_TYPE,
    )
    usage_value = value.get("usage")
    usage: AgentUsage | None = None
    if usage_value is not None:
        if not isinstance(usage_value, dict):
            raise AgentProtocolError(f"{TASK_COMPLETED_TYPE}: field 'usage' must be an object")
        _check_keys(
            usage_value,
            required={"inputTokens", "outputTokens"},
            label=f"{TASK_COMPLETED_TYPE} usage",
        )
        usage = AgentUsage(
            input_tokens=_optional_int(usage_value, "inputTokens", TASK_COMPLETED_TYPE),
            output_tokens=_optional_int(usage_value, "outputTokens", TASK_COMPLETED_TYPE),
        )
    return AgentTaskCompleted(
        task_id=_require_str(value, "taskId", TASK_COMPLETED_TYPE),
        submission_id=_require_str(value, "submissionId", TASK_COMPLETED_TYPE),
        sha256=_require_str(value, "sha256", TASK_COMPLETED_TYPE),
        usage=usage,
    )


def _parse_task_start(value: dict[str, Any]) -> HostTaskStart:
    _check_keys(
        value,
        required={"taskId", "scanId", "phase", "contextBudget", "resultSchema"},
        allowed={
            "type",
            "taskId",
            "scanId",
            "phase",
            "contextBudget",
            "resultSchema",
            "input",
            "tools",
        },
        label=TASK_START_TYPE,
    )
    context_budget = value["contextBudget"]
    if not isinstance(context_budget, int) or isinstance(context_budget, bool):
        raise AgentProtocolError(
            f"{TASK_START_TYPE}: field 'contextBudget' must be an integer"
        )
    input_value = value.get("input", {})
    if not isinstance(input_value, dict):
        raise AgentProtocolError(f"{TASK_START_TYPE}: field 'input' must be an object")
    tools_value = value.get("tools", [])
    if not isinstance(tools_value, list):
        raise AgentProtocolError(f"{TASK_START_TYPE}: field 'tools' must be an array")
    tools: list[ToolSpec] = []
    for item in tools_value:
        if not isinstance(item, dict):
            raise AgentProtocolError(f"{TASK_START_TYPE} tools: entries must be objects")
        _check_keys(
            item,
            required={"name", "description", "argumentsSchema"},
            label=f"{TASK_START_TYPE} tool",
        )
        arguments_schema = item["argumentsSchema"]
        if not isinstance(arguments_schema, dict):
            raise AgentProtocolError(
                f"{TASK_START_TYPE} tool: field 'argumentsSchema' must be an object"
            )
        tools.append(
            ToolSpec(
                name=_require_str(item, "name", f"{TASK_START_TYPE} tool"),
                description=_require_str(item, "description", f"{TASK_START_TYPE} tool"),
                arguments_schema=arguments_schema,
            )
        )
    return HostTaskStart(
        task_id=_require_str(value, "taskId", TASK_START_TYPE),
        scan_id=_require_str(value, "scanId", TASK_START_TYPE),
        phase=_require_str(value, "phase", TASK_START_TYPE),
        context_budget=context_budget,
        result_schema=_require_str(value, "resultSchema", TASK_START_TYPE),
        input=input_value,
        tools=tuple(tools),
    )


def _parse_tool_result(value: dict[str, Any]) -> HostToolResult:
    _check_keys(
        value,
        required={"callId", "ok"},
        allowed={"type", "callId", "ok", "result", "error"},
        label=TOOL_RESULT_TYPE,
    )
    ok = value["ok"]
    if not isinstance(ok, bool):
        raise AgentProtocolError(f"{TOOL_RESULT_TYPE}: field 'ok' must be a boolean")
    result = value.get("result")
    if result is not None and not isinstance(result, dict):
        raise AgentProtocolError(
            f"{TOOL_RESULT_TYPE}: field 'result' must be an object or null"
        )
    error = value.get("error")
    if error is not None and not isinstance(error, str):
        raise AgentProtocolError(
            f"{TOOL_RESULT_TYPE}: field 'error' must be a string or null"
        )
    return HostToolResult(
        call_id=_require_str(value, "callId", TOOL_RESULT_TYPE),
        ok=ok,
        result=result,
        error=error,
    )


def _parse_task_cancel(value: dict[str, Any]) -> HostTaskCancel:
    _check_keys(
        value,
        required={"reason"},
        allowed={"type", "reason"},
        label=TASK_CANCEL_TYPE,
    )
    return HostTaskCancel(reason=_require_str(value, "reason", TASK_CANCEL_TYPE))


def _check_keys(
    value: dict[str, Any],
    *,
    required: set[str],
    allowed: set[str] | None = None,
    label: str,
) -> None:
    allowed = allowed if allowed is not None else required
    missing = sorted(key for key in required if key not in value)
    if missing:
        raise AgentProtocolError(f"{label}: missing field(s): {', '.join(missing)}")
    extra = sorted(key for key in value if key not in allowed)
    if extra:
        raise AgentProtocolError(f"{label}: unexpected field(s): {', '.join(extra)}")


def _require_str(value: Mapping[str, Any], key: str, label: str) -> str:
    item = value[key]
    if not isinstance(item, str):
        raise AgentProtocolError(f"{label}: field {key!r} must be a string")
    return item


def _optional_int(value: Mapping[str, Any], key: str, label: str) -> int | None:
    item = value[key]
    if item is None:
        return None
    if not isinstance(item, int) or isinstance(item, bool):
        raise AgentProtocolError(f"{label}: field {key!r} must be an integer or null")
    return item
