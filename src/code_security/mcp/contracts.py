from __future__ import annotations

import json
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final

from jsonschema import Draft202012Validator


class PublicToolContractError(ValueError):
    """A tool name, argument object, or host-produced result violates its contract."""


class PublicErrorCode(StrEnum):
    INVALID_ARGUMENT = "INVALID_ARGUMENT"
    SCAN_NOT_FOUND = "SCAN_NOT_FOUND"
    SCAN_NOT_TERMINAL = "SCAN_NOT_TERMINAL"
    SCAN_RESULT_UNAVAILABLE = "SCAN_RESULT_UNAVAILABLE"
    FINDING_NOT_FOUND = "FINDING_NOT_FOUND"
    TARGET_NOT_ALLOWED = "TARGET_NOT_ALLOWED"
    MCP_WAIT_LIMIT_EXCEEDED = "MCP_WAIT_LIMIT_EXCEEDED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class PublicToolError(RuntimeError):
    def __init__(
        self,
        code: PublicErrorCode | str,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = str(code)
        self.message = message
        self.details = MappingProxyType(dict(details or {}))


@dataclass(frozen=True, slots=True)
class PublicToolResult:
    structured_content: Mapping[str, Any]
    is_error: bool = False

    @property
    def text(self) -> str:
        return json.dumps(
            self.structured_content,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )


@dataclass(frozen=True, slots=True)
class PublicToolContract:
    name: str
    description: str
    input_schema: Mapping[str, Any]
    output_schema: Mapping[str, Any]


_STATUS_VALUES: Final = (
    "queued",
    "running",
    "completed",
    "completed_partial",
    "failed",
    "cancelled",
    "interrupted",
)
_SEVERITY_VALUES: Final = ("low", "medium", "high", "critical")
_PHASE_VALUES: Final = (
    "queued",
    "preflight",
    "inventory",
    "semantic_chunks",
    "semgrep",
    "threat_model",
    "discovery",
    "canonicalization",
    "validation",
    "attack_path",
    "coverage",
    "contracts",
    "reports",
    "finalization",
)
_CANCEL_OUTCOMES: Final = (
    "cancelled_queued",
    "accepted_running",
    "already_requested",
    "already_terminal",
)


def _object_schema(
    properties: Mapping[str, Any],
    *,
    required: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": list(required),
        "properties": deepcopy(dict(properties)),
    }


_NONEMPTY_TEXT: Final = {"type": "string", "minLength": 1}
_NULLABLE_TEXT: Final = {"type": ["string", "null"]}
_SCAN_INPUT: Final = _object_schema(
    {"scanId": _NONEMPTY_TEXT},
    required=("scanId",),
)
_PROGRESS_SCHEMA: Final = _object_schema(
    {
        "filesTotal": {"type": "integer", "minimum": 0},
        "filesReviewed": {"type": "integer", "minimum": 0},
        "chunksTotal": {"type": "integer", "minimum": 0},
        "candidatesTotal": {"type": "integer", "minimum": 0},
        "validationsTotal": {"type": "integer", "minimum": 0},
        "findingsTotal": {"type": "integer", "minimum": 0},
        "controlsTotal": {"type": "integer", "minimum": 0},
        "controlsAssessed": {"type": "integer", "minimum": 0},
        "controlsViolated": {"type": "integer", "minimum": 0},
        "controlsFollowUp": {"type": "integer", "minimum": 0},
        "currentPass": {"type": "integer", "minimum": 0},
        "currentFocus": _NULLABLE_TEXT,
        "noNewStreak": {"type": "integer", "minimum": 0},
        "consecutiveErrors": {"type": "integer", "minimum": 0},
        "deepStopReason": _NULLABLE_TEXT,
        "modelCalls": {"type": "integer", "minimum": 0},
        "agentTasks": {"type": "integer", "minimum": 0},
        "measuredInputTokens": {"type": "integer", "minimum": 0},
        "inputUsageUnavailableCalls": {"type": "integer", "minimum": 0},
        "wallClockSeconds": {"type": "number", "minimum": 0},
    },
    required=(
        "filesTotal",
        "filesReviewed",
        "chunksTotal",
        "candidatesTotal",
        "validationsTotal",
        "findingsTotal",
        "controlsTotal",
        "controlsAssessed",
        "controlsViolated",
        "controlsFollowUp",
        "currentPass",
        "noNewStreak",
        "modelCalls",
        "agentTasks",
        "measuredInputTokens",
        "inputUsageUnavailableCalls",
        "wallClockSeconds",
    ),
)
_STATUS_OUTPUT: Final = _object_schema(
    {
        "scanId": _NONEMPTY_TEXT,
        "targetId": _NONEMPTY_TEXT,
        "status": {"enum": list(_STATUS_VALUES)},
        "phase": {"enum": list(_PHASE_VALUES)},
        "terminal": {"type": "boolean"},
        "terminalReason": _NULLABLE_TEXT,
        "leaseGeneration": {"type": "integer", "minimum": 0},
        "progress": _PROGRESS_SCHEMA,
    },
    required=(
        "scanId",
        "targetId",
        "status",
        "phase",
        "terminal",
        "terminalReason",
        "leaseGeneration",
        "progress",
    ),
)
_EVENT_SCHEMA: Final = _object_schema(
    {
        "seq": {"type": "integer", "minimum": 1},
        "type": _NONEMPTY_TEXT,
        "phase": {"enum": list(_PHASE_VALUES)},
        "payload": {"type": "object"},
        "createdAt": {"type": "number"},
        "terminal": {"type": "boolean"},
    },
    required=("seq", "type", "phase", "payload", "createdAt", "terminal"),
)
_ARTIFACT_SCHEMA: Final = _object_schema(
    {
        "kind": _NONEMPTY_TEXT,
        "path": _NONEMPTY_TEXT,
        "mediaType": _NONEMPTY_TEXT,
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
    required=("kind", "path", "mediaType", "sha256"),
)
_FINDING_SCHEMA: Final = {
    "type": "object",
    "additionalProperties": True,
    "required": [
        "findingId",
        "occurrenceId",
        "fingerprint",
        "title",
        "familyId",
        "severity",
        "confidence",
        "summary",
        "locations",
        "attackPath",
    ],
    "properties": {
        "findingId": _NONEMPTY_TEXT,
        "occurrenceId": _NONEMPTY_TEXT,
        "fingerprint": _NONEMPTY_TEXT,
        "title": _NONEMPTY_TEXT,
        "familyId": _NONEMPTY_TEXT,
        "severity": {"enum": list(_SEVERITY_VALUES)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "summary": _NONEMPTY_TEXT,
        "locations": {"type": "array", "minItems": 1, "items": {"type": "object"}},
        "attackPath": {"type": "object"},
    },
}


_CONTRACTS: Final = (
    PublicToolContract(
        "security_scan_start",
        "Start an authorized local code-security scan and return its scan ID immediately.",
        _object_schema(
            {
                "repository": _NONEMPTY_TEXT,
                "mode": {"enum": ["standard", "deep"]},
                "failOnSeverity": {"enum": list(_SEVERITY_VALUES)},
            },
            required=("repository",),
        ),
        _object_schema(
            {"scanId": _NONEMPTY_TEXT, "status": {"const": "queued"}},
            required=("scanId", "status"),
        ),
    ),
    PublicToolContract(
        "security_scan_status",
        "Return the current terminal state, phase, and durable scan progress.",
        _SCAN_INPUT,
        _STATUS_OUTPUT,
    ),
    PublicToolContract(
        "security_scan_wait",
        "Return one bounded durable event page after a cursor, waiting up to 30 seconds; "
        "terminal is true only after the final page is consumed.",
        _object_schema(
            {
                "scanId": _NONEMPTY_TEXT,
                "afterSeq": {"type": "integer", "minimum": 0},
                "timeoutMs": {"type": "integer", "minimum": 0},
            },
            required=("scanId",),
        ),
        _object_schema(
            {
                "scanId": _NONEMPTY_TEXT,
                "status": {"enum": list(_STATUS_VALUES)},
                "terminal": {"type": "boolean"},
                "latestSeq": {"type": "integer", "minimum": 0},
                "hasMore": {"type": "boolean"},
                "events": {"type": "array", "items": _EVENT_SCHEMA},
                "progress": _PROGRESS_SCHEMA,
                "timedOut": {"type": "boolean"},
            },
            required=(
                "scanId",
                "status",
                "terminal",
                "latestSeq",
                "hasMore",
                "events",
                "progress",
                "timedOut",
            ),
        ),
    ),
    PublicToolContract(
        "security_scan_cancel",
        "Persist an idempotent cancellation request for a queued or running scan.",
        _object_schema(
            {
                "scanId": _NONEMPTY_TEXT,
                "idempotencyKey": _NONEMPTY_TEXT,
                "reason": {"type": "string", "minLength": 1, "maxLength": 256},
            },
            required=("scanId", "idempotencyKey"),
        ),
        _object_schema(
            {
                "scanId": _NONEMPTY_TEXT,
                "cancelOutcome": {"enum": list(_CANCEL_OUTCOMES)},
            },
            required=("scanId", "cancelOutcome"),
        ),
    ),
    PublicToolContract(
        "security_scan_result",
        "Return immutable canonical artifact references for a completed scan.",
        _SCAN_INPUT,
        _object_schema(
            {
                "scanId": _NONEMPTY_TEXT,
                "status": {"enum": ["completed", "completed_partial"]},
                "partial": {"type": "boolean"},
                "terminalReason": _NULLABLE_TEXT,
                "artifacts": {
                    "type": "array",
                    "minItems": 5,
                    "maxItems": 6,
                    "items": _ARTIFACT_SCHEMA,
                },
            },
            required=("scanId", "status", "partial", "terminalReason", "artifacts"),
        ),
    ),
    PublicToolContract(
        "security_finding_get",
        "Read one finding after its schema-valid sealed artifact and authoritative "
        "non-provisional ledger occurrence agree.",
        _object_schema(
            {"scanId": _NONEMPTY_TEXT, "findingId": _NONEMPTY_TEXT},
            required=("scanId", "findingId"),
        ),
        _object_schema(
            {
                "scanId": _NONEMPTY_TEXT,
                "dataClassification": {"const": "untrusted_scan_output"},
                "finding": _FINDING_SCHEMA,
            },
            required=("scanId", "dataClassification", "finding"),
        ),
    ),
)

_CONTRACT_BY_NAME: Final = {item.name: item for item in _CONTRACTS}


def public_tool_definitions() -> tuple[PublicToolContract, ...]:
    return tuple(
        PublicToolContract(
            item.name,
            item.description,
            deepcopy(dict(item.input_schema)),
            deepcopy(dict(item.output_schema)),
        )
        for item in _CONTRACTS
    )


def validate_tool_input(name: str, value: object) -> dict[str, Any]:
    return _validate(name, value, direction="input")


def validate_tool_output(name: str, value: object) -> dict[str, Any]:
    return _validate(name, value, direction="output")


def _validate(name: str, value: object, *, direction: str) -> dict[str, Any]:
    try:
        contract = _CONTRACT_BY_NAME[name]
    except KeyError as exc:
        raise PublicToolContractError(f"unknown public MCP tool: {name}") from exc
    if not isinstance(value, Mapping):
        raise PublicToolContractError(f"{name} {direction} must be an object")
    schema = contract.input_schema if direction == "input" else contract.output_schema
    errors = sorted(
        Draft202012Validator(schema).iter_errors(value),
        key=lambda item: tuple(str(part) for part in item.absolute_path),
    )
    if errors:
        error = errors[0]
        path = "/".join(str(part) for part in error.absolute_path)
        location = f" at {path}" if path else ""
        raise PublicToolContractError(f"{name} {direction}{location}: {error.message.lower()}")
    return deepcopy(dict(value))
