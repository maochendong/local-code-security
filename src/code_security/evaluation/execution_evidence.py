from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from typing import Any, Final, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .bundles import VerifiedEvalBundle
from .control_evidence import ControlEvidenceError, ControlEvidenceRow, ControlEvidenceSet
from .phase_scorer import ExecutionTelemetry, PhaseScorerError
from .scorer import EvalDataError, PredictionSet, ScannerCandidateSet

EXECUTION_EVIDENCE_SCHEMA_VERSION: Final = "diagnostic-execution-evidence-v1"
_PROVENANCES: Final = frozenset({"external_execution", "conformance", "fake"})


class DiagnosticExecutionEvidenceError(ValueError):
    """A diagnostic bundle's per-invocation evidence is incomplete or inconsistent."""


def verify_diagnostic_execution_evidence(bundle: VerifiedEvalBundle) -> None:
    """Recompute execution denominators and control outcomes from sealed rows."""

    evidence = _mapping(
        bundle.documents.get("execution-evidence.json"),
        "diagnostic execution evidence",
    )
    _exact_keys(
        evidence,
        {
            "schemaVersion",
            "target",
            "phase",
            "budgetTier",
            "provenance",
            "trials",
        },
        "diagnostic execution evidence",
    )
    if evidence.get("schemaVersion") != EXECUTION_EVIDENCE_SCHEMA_VERSION:
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution evidence schemaVersion is unsupported"
        )
    target = evidence.get("target")
    if target not in {"scanner", "capability"}:
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution evidence target is invalid"
        )
    expected_target = "scanner" if bundle.manifest.get("track") == "scanner-e2e" else "capability"
    if target != expected_target:
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution evidence target does not match its manifest"
        )
    if (
        evidence.get("phase") != bundle.manifest.get("phase")
        or evidence.get("budgetTier") != bundle.manifest.get("budgetTier")
    ):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution evidence phase or tier does not match its manifest"
        )
    provenance = evidence.get("provenance")
    if provenance not in _PROVENANCES:
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution evidence provenance is invalid"
        )

    run_results = _mapping(bundle.documents.get("run-results.json"), "evaluation run results")
    manifest_trials = _trial_map(bundle.manifest.get("trials"), "manifest")
    result_trials = _trial_map(run_results.get("trials"), "run results")
    evidence_trials = _trial_map(evidence.get("trials"), "execution evidence")
    if set(manifest_trials) != set(result_trials) or set(manifest_trials) != set(evidence_trials):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution trial identities do not match"
        )
    for trial_id, seed in manifest_trials.items():
        if result_trials[trial_id] != seed or evidence_trials[trial_id] != seed:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic execution trial seeds do not match"
            )

    control_evidence = _control_evidence(bundle)
    effective_telemetry: list[ExecutionTelemetry] = []
    cleanup_statuses: list[str] = []
    for trial_id, _seed in manifest_trials.items():
        result_trial = _trial_by_id(run_results["trials"], trial_id, "run results")
        evidence_trial = _trial_by_id(evidence["trials"], trial_id, "execution evidence")
        result_rows = _result_rows(result_trial, target=cast(str, target))
        control_rows = (
            {}
            if control_evidence is None
            else {
                row.key: row
                for row in next(
                    trial for trial in control_evidence.trials if trial.trial_id == trial_id
                ).rows
            }
        )
        if target == "scanner":
            for control_key, control_row in control_rows.items():
                if control_key in result_rows:
                    raise DiagnosticExecutionEvidenceError(
                        "scanner result and control evidence contain duplicate tasks"
                    )
                result_rows[control_key] = {
                    "fixtureId": control_row.task_id,
                    "clusterId": control_row.cluster_id,
                    "execution": _telemetry_mapping(control_row.execution),
                    "cleanupStatus": control_row.cleanup_status,
                }
        raw_rows = _array(evidence_trial.get("rows"), "diagnostic execution rows")
        if not raw_rows:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic execution rows must not be empty"
            )
        parsed_keys: set[tuple[str, ...]] = set()
        for raw_row in raw_rows:
            row = _mapping(raw_row, "diagnostic execution row")
            key, telemetry, cleanup_status = _verify_execution_row(
                row,
                target=cast(str, target),
                mode=_text(bundle.manifest.get("mode"), "evaluation mode"),
                provenance=cast(str, provenance),
                control_rows=control_rows,
            )
            if key in parsed_keys:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic execution evidence contains duplicate tasks"
                )
            parsed_keys.add(key)
            result_row = result_rows.get(key)
            if result_row is None:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic execution evidence contains an unknown task"
                )
            _require_result_row_parity(result_row, row, telemetry, cleanup_status)
            effective_telemetry.append(telemetry)
            cleanup_statuses.append(cleanup_status)
        if parsed_keys != set(result_rows):
            raise DiagnosticExecutionEvidenceError(
                "diagnostic execution evidence is missing tasks"
            )

    expected_telemetry = _aggregate_telemetry(effective_telemetry)
    if _canonical(run_results.get("telemetry"), "declared execution telemetry") != _canonical(
        expected_telemetry,
        "recomputed execution telemetry",
    ):
        raise DiagnosticExecutionEvidenceError(
            "run-results telemetry does not match diagnostic execution evidence"
        )
    expected_cleanup = (
        "complete"
        if cleanup_statuses and all(value == "complete" for value in cleanup_statuses)
        else "uncertain"
    )
    if run_results.get("cleanupStatus") != expected_cleanup:
        raise DiagnosticExecutionEvidenceError(
            "run-results cleanupStatus does not match diagnostic execution evidence"
        )


def _verify_execution_row(
    row: Mapping[str, Any],
    *,
    target: str,
    mode: str,
    provenance: str,
    control_rows: Mapping[tuple[str, ...], ControlEvidenceRow],
) -> tuple[tuple[str, ...], ExecutionTelemetry, str]:
    base_keys = {
        "taskId",
        "fixtureDigest",
        "clusterId",
        "execution",
        "cleanupStatus",
        "requestDigest",
        "responseDigest",
        "normalizedResult",
        "normalizedResultDigest",
    }
    packet_keys = {"packetId", "packetDigest", "evidencePlacement"}
    _exact_keys(row, base_keys | (packet_keys if target == "capability" else set()), "row")
    task_id = _text(row.get("taskId"), "diagnostic taskId")
    _digest(row.get("fixtureDigest"), "diagnostic fixtureDigest")
    _text(row.get("clusterId"), "diagnostic clusterId")
    placement: str | None = None
    if target == "capability":
        packet_id = _text(row.get("packetId"), "diagnostic packetId")
        _digest(row.get("packetDigest"), "diagnostic packetDigest")
        placement = _text(row.get("evidencePlacement"), "diagnostic evidencePlacement")
        key = (packet_id,)
    else:
        key = (task_id,)
    telemetry = _telemetry(row.get("execution"))
    cleanup_status = row.get("cleanupStatus")
    if cleanup_status not in {"complete", "uncertain"}:
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution cleanupStatus is invalid"
        )
    request_digest = _optional_digest(row.get("requestDigest"), "requestDigest")
    response_digest = _optional_digest(row.get("responseDigest"), "responseDigest")
    if provenance == "external_execution" and (
        request_digest is None or response_digest is None
    ):
        raise DiagnosticExecutionEvidenceError(
            "external diagnostic execution requires request and response digests"
        )
    normalized = _mapping(row.get("normalizedResult"), "diagnostic normalized result")
    expected_result_keys = (
        {"predictions", "candidateSet"}
        if target == "scanner"
        else {"predictions"}
    )
    if target == "capability" and mode == "agentic":
        expected_result_keys.add("policy")
    _exact_keys(normalized, expected_result_keys, "diagnostic normalized result")
    predictions = normalized.get("predictions")
    if not isinstance(predictions, Mapping):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution requires host-normalized predictions"
        )
    if target == "capability" and mode == "agentic":
        _policy(normalized.get("policy"))
    declared_result_digest = _digest(
        row.get("normalizedResultDigest"),
        "diagnostic normalizedResultDigest",
    )
    actual_result_digest = hashlib.sha256(
        _canonical(normalized, "diagnostic normalized result")
    ).hexdigest()
    if not hmac.compare_digest(declared_result_digest, actual_result_digest):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic normalized result digest does not match its content"
        )

    control_key = (task_id, placement) if placement is not None else (task_id,)
    control_row = control_rows.get(control_key)
    if control_row is not None:
        if (
            predictions != control_row.prediction.to_mapping()
            or telemetry != control_row.execution
            or cleanup_status != control_row.cleanup_status
            or request_digest != control_row.request_digest
            or row.get("fixtureDigest") != control_row.tree_digest
            or row.get("clusterId") != control_row.cluster_id
        ):
            raise DiagnosticExecutionEvidenceError(
                "control result evidence does not match host-normalized evidence"
            )
        if target == "capability" and (
            row.get("packetId") != control_row.packet_id
            or row.get("packetDigest") != control_row.packet_digest
        ):
            raise DiagnosticExecutionEvidenceError(
                "control packet evidence does not match host-normalized evidence"
            )
        if target == "scanner" and normalized.get("candidateSet") is not None:
            raise DiagnosticExecutionEvidenceError(
                "scanner control execution cannot contain candidate evidence"
            )
    else:
        _verify_vulnerability_result(
            predictions,
            normalized.get("candidateSet") if target == "scanner" else None,
            task_id=task_id,
            fixture_digest=cast(str, row["fixtureDigest"]),
            telemetry=telemetry,
            scanner=target == "scanner",
        )
    return key, telemetry, cast(str, cleanup_status)


def _verify_vulnerability_result(
    predictions: Mapping[str, Any],
    candidate_set: object,
    *,
    task_id: str,
    fixture_digest: str,
    telemetry: ExecutionTelemetry,
    scanner: bool,
) -> None:
    try:
        parsed = PredictionSet.from_mapping(predictions)
    except EvalDataError as exc:
        raise DiagnosticExecutionEvidenceError(
            f"host-normalized predictions are invalid: {exc}"
        ) from exc
    if parsed.fixture_id != task_id or parsed.fixture_digest != fixture_digest:
        raise DiagnosticExecutionEvidenceError(
            "host-normalized prediction identity does not match execution evidence"
        )
    if (parsed.scan_status == "completed") != telemetry.completed_ok:
        raise DiagnosticExecutionEvidenceError(
            "host-normalized prediction status does not match execution telemetry"
        )
    if not scanner:
        return
    if not isinstance(candidate_set, Mapping):
        raise DiagnosticExecutionEvidenceError(
            "scanner vulnerability execution requires host-normalized candidate evidence"
        )
    try:
        candidates = ScannerCandidateSet.from_mapping(candidate_set)
    except EvalDataError as exc:
        raise DiagnosticExecutionEvidenceError(
            f"host-normalized candidate evidence is invalid: {exc}"
        ) from exc
    if candidates.fixture_id != task_id or candidates.fixture_digest != fixture_digest:
        raise DiagnosticExecutionEvidenceError(
            "host-normalized candidate identity does not match execution evidence"
        )


def _require_result_row_parity(
    result_row: Mapping[str, Any],
    evidence_row: Mapping[str, Any],
    telemetry: ExecutionTelemetry,
    cleanup_status: str,
) -> None:
    for key in ("fixtureId", "clusterId", "packetId"):
        if key in result_row:
            evidence_key = "taskId" if key == "fixtureId" else key
            if result_row.get(key) != evidence_row.get(evidence_key):
                raise DiagnosticExecutionEvidenceError(
                    "run-results task identity does not match execution evidence"
                )
    expected_execution = _telemetry_mapping(telemetry)
    if _canonical(result_row.get("execution"), "run-results task execution") != _canonical(
        expected_execution,
        "recomputed task execution",
    ):
        raise DiagnosticExecutionEvidenceError(
            "run-results task execution does not match execution evidence"
        )
    if result_row.get("cleanupStatus") != cleanup_status:
        raise DiagnosticExecutionEvidenceError(
            "run-results task cleanupStatus does not match execution evidence"
        )


def _result_rows(
    trial: Mapping[str, Any], *, target: str
) -> dict[tuple[str, ...], Mapping[str, Any]]:
    name = "fixtures" if target == "scanner" else "tasks"
    rows: dict[tuple[str, ...], Mapping[str, Any]] = {}
    for raw in _array(trial.get(name), f"run-results {name}"):
        row = _mapping(raw, f"run-results {name} row")
        task_id = _text(row.get("fixtureId"), "run-results fixtureId")
        key = (
            (_text(row.get("packetId"), "run-results packetId"),)
            if target == "capability"
            else (task_id,)
        )
        if key in rows:
            raise DiagnosticExecutionEvidenceError("run-results contains duplicate tasks")
        rows[key] = row
    return rows


def _control_evidence(bundle: VerifiedEvalBundle) -> ControlEvidenceSet | None:
    raw = bundle.documents.get("control-evidence.json")
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise DiagnosticExecutionEvidenceError("control evidence is malformed")
    try:
        return ControlEvidenceSet.from_mapping(cast(Mapping[str, Any], raw))
    except ControlEvidenceError as exc:
        raise DiagnosticExecutionEvidenceError(f"control evidence is invalid: {exc}") from exc


def _trial_map(value: object, context: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for raw in _array(value, f"{context} trials"):
        row = _mapping(raw, f"{context} trial")
        trial_id = _text(row.get("trialId"), f"{context} trialId")
        seed = row.get("seed")
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise DiagnosticExecutionEvidenceError(f"{context} trial seed is invalid")
        if trial_id in result:
            raise DiagnosticExecutionEvidenceError(f"{context} contains duplicate trials")
        result[trial_id] = seed
    if len(result) != 3:
        raise DiagnosticExecutionEvidenceError(f"{context} requires exactly three trials")
    return result


def _trial_by_id(value: object, trial_id: str, context: str) -> Mapping[str, Any]:
    matches = [
        row
        for raw in _array(value, f"{context} trials")
        if (row := _mapping(raw, f"{context} trial")).get("trialId") == trial_id
    ]
    if len(matches) != 1:
        raise DiagnosticExecutionEvidenceError(f"{context} trial identity is ambiguous")
    return matches[0]


def _telemetry(value: object) -> ExecutionTelemetry:
    row = _mapping(value, "diagnostic execution telemetry")
    _exact_keys(
        row,
        {"status", "schemaAttempts", "firstSchemaSuccess", "truncated"},
        "diagnostic execution telemetry",
    )
    try:
        return ExecutionTelemetry(
            _text(row.get("status"), "diagnostic execution status"),
            _integer(row.get("schemaAttempts"), "diagnostic schemaAttempts"),
            _boolean(row.get("firstSchemaSuccess"), "diagnostic firstSchemaSuccess"),
            _boolean(row.get("truncated"), "diagnostic truncated"),
        )
    except PhaseScorerError as exc:
        raise DiagnosticExecutionEvidenceError(
            f"diagnostic execution telemetry is invalid: {exc}"
        ) from exc


def _telemetry_mapping(value: ExecutionTelemetry) -> dict[str, object]:
    return {
        "status": value.status,
        "schemaAttempts": value.schema_attempts,
        "firstSchemaSuccess": value.first_schema_success,
        "truncated": value.truncated,
    }


def _aggregate_telemetry(values: Sequence[ExecutionTelemetry]) -> dict[str, int | float]:
    if not values:
        raise DiagnosticExecutionEvidenceError("diagnostic execution denominator is empty")
    count = len(values)
    return {
        "taskCount": count,
        "completedTaskCount": sum(value.completed_ok for value in values),
        "firstSchemaSuccessRate": sum(value.first_schema_success for value in values) / count,
        "truncationRate": sum(value.truncated for value in values) / count,
        "retryRate": sum(value.schema_attempts > 1 for value in values) / count,
    }


def _policy(value: object) -> None:
    row = _mapping(value, "diagnostic agentic policy")
    _exact_keys(
        row,
        {"policyViolations", "unauthorizedToolCalls", "scopeWideningAttempts"},
        "diagnostic agentic policy",
    )
    for key in row:
        _integer(row[key], f"diagnostic agentic policy {key}")


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DiagnosticExecutionEvidenceError(f"{context} must be an object")
    return cast(Mapping[str, Any], value)


def _array(value: object, context: str) -> Sequence[object]:
    if not isinstance(value, list):
        raise DiagnosticExecutionEvidenceError(f"{context} must be an array")
    return value


def _exact_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise DiagnosticExecutionEvidenceError(f"{context} fields are invalid")


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DiagnosticExecutionEvidenceError(f"{context} must be non-empty text")
    return value


def _digest(value: object, context: str) -> str:
    text = _text(value, context)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise DiagnosticExecutionEvidenceError(f"{context} must be a lowercase sha256")
    return text


def _optional_digest(value: object, context: str) -> str | None:
    return None if value is None else _digest(value, context)


def _integer(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DiagnosticExecutionEvidenceError(f"{context} must be a non-negative integer")
    return value


def _boolean(value: object, context: str) -> bool:
    if not isinstance(value, bool):
        raise DiagnosticExecutionEvidenceError(f"{context} must be boolean")
    return value


def _canonical(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise DiagnosticExecutionEvidenceError(f"{context} is not canonical JSON") from exc
