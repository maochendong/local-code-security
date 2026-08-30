"""Single-task JSON-grammar action loop for the reference agent (design spec §5.6).

The process speaks JSONL Agent CLI v1: ``agent.hello`` on startup, one
``host.task.start``, ``agent.tool.call`` / ``host.tool.result`` exchanges,
exactly one logical ``submit_phase_result`` submission, and
``agent.task.completed`` as the final stdout event. stdout carries protocol
JSONL only; all diagnostics go to stderr, truncated and single-line.

The loop is synchronous and single-threaded: a ``host.task.cancel`` line
arriving while the agent waits on stdin exits the process with code 0.
Cancellation during a blocking model HTTP request cannot be observed on stdin,
so it relies on the host sending SIGTERM after the cancel grace window (a
documented v1 limitation).

Exit codes:

- 0: completed successfully, or cancelled, or stdin closed before a task;
- 1: runtime failure (model HTTP/transport error, host EOF mid-task, host
  protocol violations such as a submit acknowledgement missing fields);
- 2: configuration error (reported by the CLI before the loop starts);
- 3: a model request would exceed the configured context budget;
- 4: ``submit_phase_result`` rejected after two corrections;
- 5: model output was not a valid action after two corrections.
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, BinaryIO

import httpx

from code_security.adapters.agent_protocol import (
    PROTOCOL_VERSION,
    SUBMIT_TOOL_NAME,
    AgentHello,
    AgentProgress,
    AgentProtocolError,
    AgentTaskCompleted,
    AgentToolCall,
    AgentUsage,
    HostTaskCancel,
    HostTaskStart,
    HostToolResult,
    agent_message_bytes,
    parse_host_line,
)
from code_security.adapters.model import ConservativeTokenCounter
from code_security.contracts.resources import ResourceRegistry

AGENT_NAME = "local-openai-compatible-agent"
AGENT_VERSION = "0.1.0"
AGENT_POLICY_NAME = "agent_system"
DATA_CLASSIFICATION = "untrusted_repository_data"
MAX_CORRECTIONS = 2

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_CONFIG = 2
EXIT_CONTEXT_EXCEEDED = 3
EXIT_SUBMIT_REJECTED = 4
EXIT_ACTION_INVALID = 5

_ACTION_CORRECTION = (
    "The previous response was not a valid action. Respond with exactly one JSON "
    'object and nothing else: {"action":"tool","name":"<tool>","arguments":{...}} '
    'or {"action":"submit","payload":{...}}.'
)
_SUBMIT_CORRECTION = (
    "submit_phase_result rejected the payload. Correct it against the task "
    "resultSchema and submit again."
)
@dataclass(frozen=True)
class AgentSettings:
    base_url: str
    model: str
    api_key: str | None = None
    working_context: int = 65536
    max_output_tokens: int = 16384
    context_window: int = 131072
    request_timeout: float = 300.0
    max_response_bytes: int = 16 * 1024 * 1024


@dataclass(frozen=True)
class _ToolAction:
    name: str
    arguments: Mapping[str, Any]


@dataclass(frozen=True)
class _SubmitAction:
    payload: Mapping[str, Any]


class _TaskCancelled(Exception):
    """A host.task.cancel arrived while the agent was waiting on stdin."""


class _HostEOF(Exception):
    """The host closed stdin in the middle of the task."""


class _ModelFailure(Exception):
    """The model endpoint failed or returned an undecodable envelope."""


def diag(message: str) -> None:
    """Write one truncated single-line diagnostic to stderr (never the API key)."""
    text = " ".join(message.split())
    if len(text) > 500:
        text = text[:500] + "..."
    sys.stderr.write(f"code-security-agent-jsonl: {text}\n")
    sys.stderr.flush()


def run(settings: AgentSettings) -> int:
    """Speak one JSONL Agent CLI v1 task on stdin/stdout; return the exit code."""
    stdout = sys.stdout.buffer
    stdin = sys.stdin.buffer
    _send(
        stdout,
        AgentHello(
            protocol=PROTOCOL_VERSION,
            agent_name=AGENT_NAME,
            agent_version=AGENT_VERSION,
            capabilities={
                "tools": True,
                "structuredResult": True,
                "usage": True,
                "cancellation": True,
                "maxContextWindow": settings.context_window,
            },
        ),
    )
    try:
        task = _await_task_start(stdin)
    except _TaskCancelled:
        return EXIT_OK
    except _HostEOF:
        diag("stdin closed before host.task.start")
        return EXIT_OK
    return _run_task(settings, task, stdin, stdout)


def _run_task(
    settings: AgentSettings,
    task: HostTaskStart,
    stdin: BinaryIO,
    stdout: BinaryIO,
) -> int:
    # The host's per-task budget and the operator-configured working context
    # both cap the conversation; the tighter one wins.
    budget = min(task.context_budget, settings.working_context)
    policy = ResourceRegistry().policy(AGENT_POLICY_NAME).text
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": policy},
        {"role": "user", "content": _compact_json(_task_envelope(task))},
    ]
    headers = {"content-type": "application/json"}
    if settings.api_key:
        headers["authorization"] = f"Bearer {settings.api_key}"
    counter = ConservativeTokenCounter()
    call_sequence = 0
    action_failures = 0
    submit_failures = 0
    usage_available = True
    input_tokens = 0
    output_tokens = 0

    with httpx.Client(timeout=settings.request_timeout, headers=headers) as client:
        while True:
            estimated = _estimate_input_tokens(counter, messages)
            if estimated + settings.max_output_tokens > budget:
                diag(
                    "context budget exceeded before model request: "
                    f"{estimated} + {settings.max_output_tokens} > {budget}"
                )
                return EXIT_CONTEXT_EXCEEDED
            try:
                content, usage = _chat_completion(client, settings, messages)
            except _ModelFailure as exc:
                diag(str(exc))
                return EXIT_RUNTIME
            if usage is None:
                usage_available = False
            else:
                input_tokens += usage[0]
                output_tokens += usage[1]
            messages.append({"role": "assistant", "content": content})
            action = _parse_action(content)
            if action is None:
                action_failures += 1
                if action_failures > MAX_CORRECTIONS:
                    diag("model output was not a valid action after corrections")
                    return EXIT_ACTION_INVALID
                messages.append({"role": "user", "content": _ACTION_CORRECTION})
                continue
            call_sequence += 1
            call_id = f"call_{call_sequence}"
            if isinstance(action, _SubmitAction):
                _send(
                    stdout,
                    AgentToolCall(
                        call_id=call_id,
                        name=SUBMIT_TOOL_NAME,
                        arguments={"payload": action.payload},
                    ),
                )
                try:
                    submit_result = _await_tool_result(stdin, call_id)
                except _TaskCancelled:
                    return EXIT_OK
                except _HostEOF:
                    diag("host closed stdin while awaiting submit result")
                    return EXIT_RUNTIME
                if submit_result.ok:
                    return _complete(
                        stdout,
                        task,
                        submit_result,
                        usage_available=usage_available,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                    )
                submit_failures += 1
                if submit_failures > MAX_CORRECTIONS:
                    diag("submit_phase_result rejected after corrections")
                    return EXIT_SUBMIT_REJECTED
                messages.append(
                    {
                        "role": "user",
                        "content": _compact_json(
                            _tool_result_envelope(SUBMIT_TOOL_NAME, submit_result)
                        ),
                    }
                )
                messages.append({"role": "user", "content": _SUBMIT_CORRECTION})
                continue
            _send(
                stdout,
                AgentToolCall(
                    call_id=call_id, name=action.name, arguments=action.arguments
                ),
            )
            try:
                result = _await_tool_result(stdin, call_id)
            except _TaskCancelled:
                return EXIT_OK
            except _HostEOF:
                diag("host closed stdin while awaiting tool result")
                return EXIT_RUNTIME
            messages.append(
                {
                    "role": "user",
                    "content": _compact_json(_tool_result_envelope(action.name, result)),
                }
            )


def _complete(
    stdout: BinaryIO,
    task: HostTaskStart,
    submit_result: HostToolResult,
    *,
    usage_available: bool,
    input_tokens: int,
    output_tokens: int,
) -> int:
    reference = submit_result.result or {}
    submission_id = reference.get("submissionId")
    sha256 = reference.get("sha256")
    if not isinstance(submission_id, str) or not isinstance(sha256, str):
        diag("submit acknowledged without submissionId/sha256")
        return EXIT_RUNTIME
    usage = (
        AgentUsage(input_tokens=input_tokens, output_tokens=output_tokens)
        if usage_available
        else None
    )
    _send(
        stdout,
        AgentTaskCompleted(
            task_id=task.task_id,
            submission_id=submission_id,
            sha256=sha256,
            usage=usage,
        ),
    )
    return EXIT_OK


def _await_task_start(stdin: BinaryIO) -> HostTaskStart:
    while True:
        message = _read_host_message(stdin)
        if isinstance(message, HostTaskCancel):
            raise _TaskCancelled(message.reason)
        if isinstance(message, HostTaskStart):
            return message
        diag("ignoring host.tool.result received before host.task.start")


def _await_tool_result(stdin: BinaryIO, call_id: str) -> HostToolResult:
    while True:
        message = _read_host_message(stdin)
        if isinstance(message, HostTaskCancel):
            raise _TaskCancelled(message.reason)
        if isinstance(message, HostToolResult):
            if message.call_id == call_id:
                return message
            diag(f"ignoring host.tool.result for unexpected callId {message.call_id!r}")
        else:
            diag("ignoring unexpected host.task.start while awaiting host.tool.result")


def _read_host_message(
    stdin: BinaryIO,
) -> HostTaskStart | HostToolResult | HostTaskCancel:
    while True:
        line = stdin.readline()
        if not line:
            raise _HostEOF
        try:
            return parse_host_line(line)
        except AgentProtocolError as exc:
            diag(f"ignoring malformed host message: {exc}")


def _send(
    stdout: BinaryIO,
    message: AgentHello | AgentToolCall | AgentProgress | AgentTaskCompleted,
) -> None:
    stdout.write(agent_message_bytes(message))
    stdout.flush()


def _chat_completion(
    client: httpx.Client,
    settings: AgentSettings,
    messages: list[dict[str, Any]],
) -> tuple[str, tuple[int, int] | None]:
    body: dict[str, Any] = {
        "model": settings.model,
        "messages": messages,
        "temperature": 0,
        "max_tokens": settings.max_output_tokens,
        "stream": False,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    url = f"{settings.base_url.rstrip('/')}/chat/completions"
    try:
        response_context = client.stream("POST", url, json=body)
    except httpx.HTTPError as exc:
        raise _ModelFailure(f"model request failed: {type(exc).__name__}") from exc
    try:
        with response_context as response:
            if response.status_code >= 400:
                raise _ModelFailure(f"model HTTP status {response.status_code}")
            raw = _read_bounded_response(response, settings.max_response_bytes)
    except _ModelFailure:
        raise
    except httpx.HTTPError as exc:
        raise _ModelFailure(f"model request failed: {type(exc).__name__}") from exc
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise _ModelFailure("model response is not valid JSON") from exc
    if not isinstance(value, dict):
        raise _ModelFailure("model response envelope must be a JSON object")
    try:
        content = value["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise _ModelFailure("model response lacks choices[0].message.content") from exc
    text = content if isinstance(content, str) else _compact_json(content)
    return text, _usage_pair(value)


def _read_bounded_response(response: httpx.Response, max_response_bytes: int) -> bytes:
    content_length = response.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError:
            declared_length = -1
        if declared_length > max_response_bytes:
            raise _ModelFailure("model response exceeded max_response_bytes")

    content = bytearray()
    chunk_size = min(64 * 1024, max_response_bytes + 1)
    for chunk in response.iter_bytes(chunk_size=chunk_size):
        if len(content) + len(chunk) > max_response_bytes:
            raise _ModelFailure("model response exceeded max_response_bytes")
        content.extend(chunk)
    return bytes(content)


def _usage_pair(value: Mapping[str, Any]) -> tuple[int, int] | None:
    usage = value.get("usage")
    if not isinstance(usage, dict):
        return None
    prompt_tokens = usage.get("prompt_tokens")
    completion_tokens = usage.get("completion_tokens")
    if (
        not isinstance(prompt_tokens, int)
        or isinstance(prompt_tokens, bool)
        or not isinstance(completion_tokens, int)
        or isinstance(completion_tokens, bool)
    ):
        return None
    return prompt_tokens, completion_tokens


def _parse_action(text: str) -> _ToolAction | _SubmitAction | None:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(value, dict):
        return None
    action = value.get("action")
    if action == "tool":
        name = value.get("name")
        arguments = value.get("arguments", {})
        if isinstance(name, str) and isinstance(arguments, dict):
            return _ToolAction(name=name, arguments=arguments)
        return None
    if action == "submit":
        payload = value.get("payload")
        if isinstance(payload, dict):
            return _SubmitAction(payload=payload)
        return None
    return None


def _task_envelope(task: HostTaskStart) -> dict[str, Any]:
    return {
        "dataClassification": DATA_CLASSIFICATION,
        "phase": task.phase,
        "resultSchema": task.result_schema,
        "input": task.input,
        "tools": [
            {
                "name": tool.name,
                "description": tool.description,
                "argumentsSchema": tool.arguments_schema,
            }
            for tool in task.tools
        ],
    }


def _tool_result_envelope(name: str, result: HostToolResult) -> dict[str, Any]:
    return {
        "dataClassification": DATA_CLASSIFICATION,
        "toolResult": {
            "callId": result.call_id,
            "name": name,
            "ok": result.ok,
            "result": result.result,
            "error": result.error,
        },
    }


def _estimate_input_tokens(
    counter: ConservativeTokenCounter, messages: list[dict[str, Any]]
) -> int:
    return asyncio.run(counter.count(_compact_json(messages)))


def _compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
