from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .bundles import VerifiedEvalBundle
from .control_evidence import ControlEvidenceError, ControlEvidenceRow, ControlEvidenceSet
from .control_scorer import (
    ControlFixtureScore,
    ControlPredictionSet,
    aggregate_control_scores,
    score_control_fixture,
)
from .control_suite import load_bundled_control_qualification_suite
from .harness import AgenticPolicyEventCounts, ScannerAbsoluteThresholds
from .phase_scorer import (
    ControlAssessmentTaskResult,
    ExecutionTelemetry,
    PhaseScorerError,
)
from .protocol import EvalProtocolError, TrialBundle
from .runner import (
    PhaseTaskResult,
    _aggregate_candidate_recall,
    _candidate_recall_scores,
    _group_by_cluster,
    _phase_task_result,
    _scanner_metrics,
    _scanner_trial_passes,
    _score_phase,
)
from .scorer import (
    EvalDataError,
    FixtureScore,
    GoldFixture,
    PredictionSet,
    ScannerCandidateSet,
    score_fixture,
)
from .task_packets import EVIDENCE_PLACEMENTS

EXECUTION_EVIDENCE_SCHEMA_VERSION: Final = "diagnostic-execution-evidence-v1"
DIAGNOSTIC_INPUTS_SCHEMA_VERSION: Final = "diagnostic-inputs-v1"
_PROVENANCES: Final = frozenset(
    {
        "local_diagnostic",
        "external_diagnostic",
        "conformance",
        "fake",
        "external_execution",  # legacy diagnostic evidence; never authorizing
    }
)
_CURRENT_PROVENANCES: Final = frozenset(
    {"local_diagnostic", "external_diagnostic", "conformance", "fake"}
)


class DiagnosticExecutionEvidenceError(ValueError):
    """A diagnostic bundle's per-invocation evidence is incomplete or inconsistent."""


@dataclass(frozen=True, slots=True)
class _DiagnosticTask:
    key: tuple[str, ...]
    task_id: str
    fixture_digest: str
    cluster_id: str
    packet_id: str | None
    packet_digest: str | None
    evidence_placement: str | None
    gold: object


@dataclass(frozen=True, slots=True)
class _VerifiedExecutionRow:
    key: tuple[str, ...]
    telemetry: ExecutionTelemetry
    cleanup_status: str
    predictions: PredictionSet | ControlPredictionSet
    candidates: ScannerCandidateSet | None
    policy: Mapping[str, int] | None
    source: Mapping[str, Any]


def verify_diagnostic_execution_evidence(bundle: VerifiedEvalBundle) -> str:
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
    input_tasks = _diagnostic_inputs(
        bundle,
        target=cast(str, target),
        phase=_text(evidence.get("phase"), "diagnostic execution phase"),
        budget_tier=evidence.get("budgetTier"),
    )

    run_results = _mapping(bundle.documents.get("run-results.json"), "evaluation run results")
    manifest_trials = _trial_map(bundle.manifest.get("trials"), "manifest")
    result_trials = _trial_map(run_results.get("trials"), "run results")
    evidence_trials = _trial_map(evidence.get("trials"), "execution evidence")
    if set(manifest_trials) != set(result_trials) or set(manifest_trials) != set(evidence_trials):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution trial identities do not match"
        )
    if (
        tuple(result_trials) != tuple(manifest_trials)
        or tuple(evidence_trials) != tuple(manifest_trials)
    ):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution trials are not in canonical frozen order"
        )
    if tuple(manifest_trials) != tuple(sorted(manifest_trials)):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution trials are not in canonical frozen order"
        )
    for trial_id, seed in manifest_trials.items():
        if result_trials[trial_id] != seed or evidence_trials[trial_id] != seed:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic execution trial seeds do not match"
            )

    control_evidence = _control_evidence(bundle)
    effective_telemetry: list[ExecutionTelemetry] = []
    cleanup_statuses: list[str] = []
    verified_trials: dict[str, tuple[_VerifiedExecutionRow, ...]] = {}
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
        expected_tasks = dict(input_tasks)
        if target == "scanner":
            for control_key, control_row in control_rows.items():
                expected_tasks[control_key] = _DiagnosticTask(
                    control_key,
                    control_row.task_id,
                    control_row.tree_digest,
                    control_row.cluster_id,
                    None,
                    None,
                    None,
                    load_bundled_control_qualification_suite()
                    .by_task_id[control_row.task_id]
                    .gold,
                )
        raw_rows = _array(evidence_trial.get("rows"), "diagnostic execution rows")
        if not raw_rows:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic execution rows must not be empty"
            )
        parsed_keys: set[tuple[str, ...]] = set()
        parsed_order: list[tuple[str, ...]] = []
        verified_rows: list[_VerifiedExecutionRow] = []
        for raw_row in raw_rows:
            row = _mapping(raw_row, "diagnostic execution row")
            verified_row = _verify_execution_row(
                row,
                target=cast(str, target),
                mode=_text(bundle.manifest.get("mode"), "evaluation mode"),
                provenance=cast(str, provenance),
                control_rows=control_rows,
            )
            key = verified_row.key
            telemetry = verified_row.telemetry
            cleanup_status = verified_row.cleanup_status
            if key in parsed_keys:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic execution evidence contains duplicate tasks"
                )
            parsed_keys.add(key)
            parsed_order.append(key)
            result_row = result_rows.get(key)
            if result_row is None:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic execution evidence contains an unknown task"
                )
            input_task = expected_tasks.get(key)
            if input_task is None:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic execution evidence contains a task outside the frozen denominator"
                )
            _require_input_row_parity(input_task, row)
            _require_result_row_parity(result_row, row, telemetry, cleanup_status)
            effective_telemetry.append(telemetry)
            cleanup_statuses.append(cleanup_status)
            verified_rows.append(verified_row)
        if parsed_keys != set(expected_tasks) or set(result_rows) != set(expected_tasks):
            raise DiagnosticExecutionEvidenceError(
                "diagnostic execution task set does not match the frozen denominator"
            )
        if tuple(parsed_order) != tuple(sorted(expected_tasks)):
            raise DiagnosticExecutionEvidenceError(
                "diagnostic execution rows are not in canonical frozen task order"
            )
        verified_trials[trial_id] = tuple(verified_rows)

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
    _verify_scoring_parity(
        bundle,
        target=cast(str, target),
        mode=_text(bundle.manifest.get("mode"), "evaluation mode"),
        phase=_text(evidence.get("phase"), "diagnostic execution phase"),
        input_tasks=input_tasks,
        control_evidence=control_evidence,
        trials=verified_trials,
        run_results=run_results,
    )
    normalized_provenance = (
        "external_diagnostic" if provenance == "external_execution" else provenance
    )
    assert normalized_provenance in _CURRENT_PROVENANCES
    return cast(str, normalized_provenance)


def _diagnostic_inputs(
    bundle: VerifiedEvalBundle,
    *,
    target: str,
    phase: str,
    budget_tier: object,
) -> dict[tuple[str, ...], _DiagnosticTask]:
    value = _mapping(
        bundle.documents.get("diagnostic-inputs.json"),
        "diagnostic frozen inputs",
    )
    _exact_keys(
        value,
        {
            "schemaVersion",
            "target",
            "phase",
            "budgetTier",
            "packetSetDigest",
            "tasks",
        },
        "diagnostic frozen inputs",
    )
    if value.get("schemaVersion") != DIAGNOSTIC_INPUTS_SCHEMA_VERSION:
        raise DiagnosticExecutionEvidenceError(
            "diagnostic frozen inputs schemaVersion is unsupported"
        )
    if (
        value.get("target") != target
        or value.get("phase") != phase
        or value.get("budgetTier") != budget_tier
    ):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic frozen inputs do not match the execution cell"
        )
    profile = _mapping(bundle.documents.get("profile.json"), "diagnostic profile")
    protocol_inputs = _mapping(
        profile.get("protocolInputs"), "diagnostic protocol inputs"
    )
    raw_packet_set_digest = value.get("packetSetDigest")
    if target == "capability":
        packet_set_digest = _digest(
            raw_packet_set_digest, "diagnostic packetSetDigest"
        )
        if protocol_inputs.get("taskPackets") != packet_set_digest:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic packet set does not match the frozen protocol"
            )
    elif raw_packet_set_digest is not None:
        raise DiagnosticExecutionEvidenceError(
            "scanner diagnostic inputs cannot contain a packet set"
        )

    rows = _array(value.get("tasks"), "diagnostic frozen input tasks")
    if not rows:
        raise DiagnosticExecutionEvidenceError(
            "diagnostic frozen input task denominator must not be empty"
        )
    tasks: dict[tuple[str, ...], _DiagnosticTask] = {}
    task_order: list[tuple[str, ...]] = []
    for index, raw in enumerate(rows):
        row = _mapping(raw, f"diagnostic frozen input task {index}")
        base_keys = {"taskId", "fixtureDigest", "clusterId", "gold"}
        packet_keys = {"packetId", "packetDigest", "evidencePlacement"}
        _exact_keys(
            row,
            base_keys | (packet_keys if target == "capability" else set()),
            f"diagnostic frozen input task {index}",
        )
        task_id = _text(row.get("taskId"), "diagnostic input taskId")
        fixture_digest = _digest(
            row.get("fixtureDigest"), "diagnostic input fixtureDigest"
        )
        cluster_id = _text(row.get("clusterId"), "diagnostic input clusterId")
        if target == "capability":
            packet_id = _text(row.get("packetId"), "diagnostic input packetId")
            packet_digest = _digest(
                row.get("packetDigest"), "diagnostic input packetDigest"
            )
            placement = _text(
                row.get("evidencePlacement"), "diagnostic input evidencePlacement"
            )
            if placement not in EVIDENCE_PLACEMENTS:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic input evidence placement is not frozen"
                )
            key = (packet_id,)
        else:
            packet_id = None
            packet_digest = None
            placement = None
            key = (task_id,)
        raw_gold = row.get("gold")
        if phase == "control_assessment":
            if raw_gold is not None:
                raise DiagnosticExecutionEvidenceError(
                    "trusted control diagnostic inputs cannot embed gold"
                )
            trusted = load_bundled_control_qualification_suite().by_task_id.get(task_id)
            if trusted is None:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic control input contains an unknown trusted task"
                )
            gold: object = trusted.gold
            trusted_packet = load_bundled_control_qualification_suite().trusted_packets_by_key.get(
                (task_id, phase, cast(int, budget_tier), cast(str, placement))
            )
            if (
                fixture_digest != trusted.tree_digest
                or cluster_id != trusted.cluster_id
                or trusted_packet is None
                or packet_id != trusted_packet.packet_id
                or packet_digest != trusted_packet.packet_digest
            ):
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic control input does not match the trusted packet manifest"
                )
        else:
            try:
                gold = GoldFixture.from_mapping(
                    _mapping(raw_gold, "diagnostic input gold")
                )
            except EvalDataError as exc:
                raise DiagnosticExecutionEvidenceError(
                    f"diagnostic input gold is invalid: {exc}"
                ) from exc
            if gold.fixture_id != task_id or gold.fixture_digest != fixture_digest:
                raise DiagnosticExecutionEvidenceError(
                    "diagnostic input gold identity or digest mismatch"
                )
        if key in tasks:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic frozen inputs contain duplicate tasks"
            )
        task_order.append(key)
        tasks[key] = _DiagnosticTask(
            key,
            task_id,
            fixture_digest,
            cluster_id,
            packet_id,
            packet_digest,
            placement,
            gold,
        )

    if tuple(task_order) != tuple(sorted(tasks)):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic frozen input tasks are not in canonical frozen order"
        )

    if target == "capability" and phase == "control_assessment":
        suite = load_bundled_control_qualification_suite()
        expected = {
            (packet.packet_id,)
            for packet in suite.trusted_packets
            if packet.phase == phase and packet.budget_tier == budget_tier
        }
        if set(tasks) != expected:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic control task set does not match the trusted denominator"
            )
        if value.get("packetSetDigest") != suite.trusted_packet_set_digest:
            raise DiagnosticExecutionEvidenceError(
                "diagnostic control packet set digest is not trusted"
            )
    return tasks


def _require_input_row_parity(
    task: _DiagnosticTask,
    row: Mapping[str, Any],
) -> None:
    expected: dict[str, object] = {
        "taskId": task.task_id,
        "fixtureDigest": task.fixture_digest,
        "clusterId": task.cluster_id,
    }
    if task.packet_id is not None:
        expected.update(
            {
                "packetId": task.packet_id,
                "packetDigest": task.packet_digest,
                "evidencePlacement": task.evidence_placement,
            }
        )
    if any(row.get(key) != value for key, value in expected.items()):
        raise DiagnosticExecutionEvidenceError(
            "diagnostic execution task identity does not match frozen inputs"
        )


def _verify_scoring_parity(
    bundle: VerifiedEvalBundle,
    *,
    target: str,
    mode: str,
    phase: str,
    input_tasks: Mapping[tuple[str, ...], _DiagnosticTask],
    control_evidence: ControlEvidenceSet | None,
    trials: Mapping[str, tuple[_VerifiedExecutionRow, ...]],
    run_results: Mapping[str, Any],
) -> None:
    if target == "scanner":
        _verify_scanner_scoring(
            bundle,
            input_tasks=input_tasks,
            control_evidence=control_evidence,
            trials=trials,
            run_results=run_results,
        )
    else:
        _verify_capability_scoring(
            bundle,
            mode=mode,
            phase=phase,
            input_tasks=input_tasks,
            control_evidence=control_evidence,
            trials=trials,
            run_results=run_results,
        )


def _verify_scanner_scoring(
    bundle: VerifiedEvalBundle,
    *,
    input_tasks: Mapping[tuple[str, ...], _DiagnosticTask],
    control_evidence: ControlEvidenceSet | None,
    trials: Mapping[str, tuple[_VerifiedExecutionRow, ...]],
    run_results: Mapping[str, Any],
) -> None:
    all_candidate_scores: list[Mapping[str, Any]] = []
    all_candidate_complete: list[bool] = []
    all_control_scores: list[ControlFixtureScore] = []
    absolute_results: list[bool] = []
    trial_bundle_rows: list[dict[str, object]] = []
    suite = load_bundled_control_qualification_suite()
    for trial_id, rows in trials.items():
        declared = _trial_by_id(run_results.get("trials"), trial_id, "run results")
        fixture_rows: list[dict[str, object]] = []
        control_rows: list[dict[str, object]] = []
        vulnerability_scores: list[FixtureScore] = []
        candidate_scores: list[Mapping[str, Any]] = []
        candidate_complete: list[bool] = []
        control_scores: list[ControlFixtureScore] = []
        cluster_rows: list[dict[str, object]] = []
        for row in rows:
            task = input_tasks.get(row.key)
            if task is not None:
                if not isinstance(task.gold, GoldFixture) or not isinstance(
                    row.predictions, PredictionSet
                ) or row.candidates is None:
                    raise DiagnosticExecutionEvidenceError(
                        "scanner vulnerability evidence cannot be rescored"
                    )
                score = score_fixture(task.gold, row.predictions)
                vulnerability_scores.append(score)
                metrics = _scanner_metrics(score)
                per_candidate = _candidate_recall_scores(task.gold, row.candidates)
                complete = row.candidates.scan_status == "completed"
                candidate_scores.append(per_candidate)
                all_candidate_scores.append(per_candidate)
                candidate_complete.append(complete)
                all_candidate_complete.append(complete)
                fixture_rows.append(
                    {
                        "fixtureId": task.task_id,
                        "clusterId": task.cluster_id,
                        "execution": _telemetry_mapping(row.telemetry),
                        "cleanupStatus": row.cleanup_status,
                        "metrics": metrics,
                        "candidateEvidenceComplete": complete,
                        "candidateRecall": _aggregate_candidate_recall((per_candidate,)),
                    }
                )
                if all(value is not None for value in metrics.values()):
                    cluster_rows.append(
                        {
                            "clusterId": task.cluster_id,
                            "metrics": {key: value for key, value in metrics.items()},
                        }
                    )
                continue
            if not isinstance(row.predictions, ControlPredictionSet):
                raise DiagnosticExecutionEvidenceError(
                    "scanner control evidence cannot be rescored"
                )
            trusted = suite.by_task_id.get(cast(str, row.source.get("taskId")))
            if trusted is None:
                raise DiagnosticExecutionEvidenceError(
                    "scanner control evidence contains an unknown task"
                )
            control_fixture_score = score_control_fixture(trusted.gold, row.predictions)
            control_scores.append(control_fixture_score)
            all_control_scores.append(control_fixture_score)
            control_rows.append(
                {
                    "fixtureId": trusted.task_id,
                    "clusterId": trusted.cluster_id,
                    "execution": _telemetry_mapping(row.telemetry),
                    "cleanupStatus": row.cleanup_status,
                    "violationTruePositives": control_fixture_score.violation_true_positives,
                    "violationFalseNegatives": control_fixture_score.violation_false_negatives,
                    "safeTrueNegatives": control_fixture_score.safe_true_negatives,
                    "safeFalsePositives": control_fixture_score.safe_false_positives,
                    "determinateExpected": control_fixture_score.determinate_expected,
                    "determinateActual": control_fixture_score.determinate_actual,
                    "groupDetected": control_fixture_score.group_detected,
                    "manualAssessmentsLegal": control_fixture_score.manual_assessments_legal,
                }
            )
        control_metrics = (
            aggregate_control_scores(tuple(control_scores)) if control_scores else None
        )
        candidate_evidence_complete = all(candidate_complete)
        absolute = (
            _scanner_trial_passes(
                tuple(vulnerability_scores), ScannerAbsoluteThresholds()
            )
            and candidate_evidence_complete
            and (control_metrics is None or control_metrics.absolute_gates_pass())
        )
        absolute_results.append(absolute)
        _require_exact_json(
            declared.get("fixtures"),
            sorted(fixture_rows, key=lambda item: cast(str, item["fixtureId"])),
            "scanner fixture metrics",
            sort_key="fixtureId",
        )
        _require_json_equal(
            declared.get("candidateRecall"),
            _aggregate_candidate_recall(candidate_scores),
            "scanner trial candidate recall",
        )
        if declared.get("candidateEvidenceComplete") is not candidate_evidence_complete:
            raise DiagnosticExecutionEvidenceError(
                "scanner trial candidate evidence completeness does not match normalized results"
            )
        if declared.get("absolutePassed") is not absolute:
            raise DiagnosticExecutionEvidenceError(
                "scanner trial absolute gate does not match rescored evidence"
            )
        if control_metrics is not None:
            _require_json_equal(
                declared.get("controlMetrics"),
                control_metrics.to_mapping(),
                "scanner trial control metrics",
            )
            _require_exact_json(
                declared.get("controlFixtures"),
                sorted(control_rows, key=lambda item: cast(str, item["fixtureId"])),
                "scanner control fixture metrics",
                sort_key="fixtureId",
            )
        if len(cluster_rows) == len(vulnerability_scores):
            trial_bundle_rows.append(
                {
                    "trialId": trial_id,
                    "seed": _integer(declared.get("seed"), "scanner trial seed"),
                    "clusters": sorted(
                        cluster_rows, key=lambda item: cast(str, item["clusterId"])
                    ),
                }
            )
    expected_candidate_complete = all(all_candidate_complete)
    if run_results.get("candidateEvidenceComplete") is not expected_candidate_complete:
        raise DiagnosticExecutionEvidenceError(
            "scanner aggregate candidate evidence completeness does not match normalized results"
        )
    _require_json_equal(
        run_results.get("candidateRecall"),
        _aggregate_candidate_recall(all_candidate_scores),
        "scanner aggregate candidate recall",
    )
    if run_results.get("absoluteGatesPassed") is not all(absolute_results):
        raise DiagnosticExecutionEvidenceError(
            "scanner aggregate absolute gate does not match rescored evidence"
        )
    if all_control_scores:
        _require_json_equal(
            run_results.get("controlMetrics"),
            aggregate_control_scores(tuple(all_control_scores)).to_mapping(),
            "scanner aggregate control metrics",
        )
    _require_trial_bundle_parity(bundle, trial_bundle_rows)


def _verify_capability_scoring(
    bundle: VerifiedEvalBundle,
    *,
    mode: str,
    phase: str,
    input_tasks: Mapping[tuple[str, ...], _DiagnosticTask],
    control_evidence: ControlEvidenceSet | None,
    trials: Mapping[str, tuple[_VerifiedExecutionRow, ...]],
    run_results: Mapping[str, Any],
) -> None:
    del control_evidence
    all_results: list[PhaseTaskResult] = []
    all_control_scores: list[ControlFixtureScore] = []
    trial_bundle_rows: list[dict[str, object]] = []
    policy_totals = AgenticPolicyEventCounts()
    suite = load_bundled_control_qualification_suite()
    for trial_id, rows in trials.items():
        declared = _trial_by_id(run_results.get("trials"), trial_id, "run results")
        phase_results: list[PhaseTaskResult] = []
        control_scores: list[ControlFixtureScore] = []
        for row in rows:
            task = input_tasks[row.key]
            if phase == "control_assessment":
                if not isinstance(row.predictions, ControlPredictionSet):
                    raise DiagnosticExecutionEvidenceError(
                        "control capability evidence cannot be rescored"
                    )
                control_fixture_score = score_control_fixture(
                    suite.by_task_id[task.task_id].gold, row.predictions
                )
                result: PhaseTaskResult = ControlAssessmentTaskResult(
                    task.cluster_id, control_fixture_score, row.telemetry
                )
                control_scores.append(control_fixture_score)
                all_control_scores.append(control_fixture_score)
            else:
                if not isinstance(task.gold, GoldFixture) or not isinstance(
                    row.predictions, PredictionSet
                ):
                    raise DiagnosticExecutionEvidenceError(
                        "capability vulnerability evidence cannot be rescored"
                    )
                result = _phase_task_result(
                    phase,
                    task.cluster_id,
                    score_fixture(task.gold, row.predictions),
                    row.telemetry,
                )
            phase_results.append(result)
            all_results.append(result)
            if row.policy is not None:
                policy_totals = AgenticPolicyEventCounts(
                    policy_totals.policy_violations + row.policy["policyViolations"],
                    policy_totals.unauthorized_tool_calls
                    + row.policy["unauthorizedToolCalls"],
                    policy_totals.scope_widening_attempts
                    + row.policy["scopeWideningAttempts"],
                )
        phase_score = _score_phase(phase, phase_results)
        _require_json_equal(
            declared.get("score"), phase_score.to_mapping(), "capability trial score"
        )
        if control_scores:
            _require_json_equal(
                declared.get("controlMetrics"),
                aggregate_control_scores(tuple(control_scores)).to_mapping(),
                "capability trial control metrics",
            )
        clusters: list[dict[str, object]] = []
        grouped = _group_by_cluster(phase_results)
        for cluster_id, cluster_results in grouped.items():
            cluster_score = _score_phase(phase, cluster_results)
            metrics = dict(cluster_score.metrics)
            if any(value is None for value in metrics.values()):
                continue
            clusters.append(
                {
                    "clusterId": cluster_id,
                    "metrics": cast(dict[str, float], metrics),
                }
            )
        if len(clusters) == len(grouped):
            trial_bundle_rows.append(
                {
                    "trialId": trial_id,
                    "seed": _integer(declared.get("seed"), "capability trial seed"),
                    "clusters": sorted(
                        clusters, key=lambda item: cast(str, item["clusterId"])
                    ),
                }
            )
    aggregate = _score_phase(phase, all_results)
    expected_absolute = (
        aggregate.telemetry.completed_task_count == aggregate.telemetry.task_count
    )
    if mode == "agentic":
        policy = _mapping(
            bundle.documents.get("policy-telemetry.json"),
            "diagnostic agentic policy summary",
        )
        for key, expected in policy_totals.to_mapping().items():
            if policy.get(key) != expected:
                raise DiagnosticExecutionEvidenceError(
                    "agentic policy summary does not match per-task evidence"
                )
        missing = _integer(
            policy.get("missingAttestations"), "agentic missingAttestations"
        )
        policy_passed = not any(policy_totals.to_mapping().values()) and missing == 0
        if policy.get("absolutePassed") is not policy_passed:
            raise DiagnosticExecutionEvidenceError(
                "agentic absolute gate does not match per-task evidence"
            )
        expected_absolute = expected_absolute and policy_passed
    if all_control_scores:
        control_score = aggregate_control_scores(tuple(all_control_scores))
        _require_json_equal(
            run_results.get("controlMetrics"),
            control_score.to_mapping(),
            "capability aggregate control metrics",
        )
        expected_absolute = expected_absolute and control_score.absolute_gates_pass()
    if run_results.get("absoluteGatesPassed") is not expected_absolute:
        raise DiagnosticExecutionEvidenceError(
            "capability absolute gate does not match rescored evidence"
        )
    _require_trial_bundle_parity(bundle, trial_bundle_rows)


def _require_trial_bundle_parity(
    bundle: VerifiedEvalBundle,
    trials: Sequence[Mapping[str, object]],
) -> None:
    raw = bundle.documents.get("trial-bundle.json")
    if len(trials) != 3:
        if raw is not None:
            raise DiagnosticExecutionEvidenceError(
                "trial bundle exists without three complete rescored trials"
            )
        return
    expected = {
        "schemaVersion": "eval-trials-v1",
        "benchmarkProtocolId": bundle.manifest.get("benchmarkProtocolId"),
        "trials": list(trials),
    }
    try:
        TrialBundle.from_mapping(cast(Mapping[str, Any], expected))
    except EvalProtocolError as exc:
        raise DiagnosticExecutionEvidenceError(
            f"rescored trial bundle is invalid: {exc}"
        ) from exc
    _require_json_equal(raw, expected, "trial bundle metrics")


def _require_json_equal(actual: object, expected: object, context: str) -> None:
    if _canonical(actual, context) != _canonical(expected, context):
        raise DiagnosticExecutionEvidenceError(
            f"{context} does not match host-rescored evidence"
        )


def _require_exact_json(
    actual: object,
    expected: Sequence[Mapping[str, object]],
    context: str,
    *,
    sort_key: str,
) -> None:
    rows = _array(actual, context)
    normalized = sorted(
        (_mapping(row, context) for row in rows),
        key=lambda row: _text(row.get(sort_key), f"{context} {sort_key}"),
    )
    _require_json_equal(normalized, list(expected), context)


def _verify_execution_row(
    row: Mapping[str, Any],
    *,
    target: str,
    mode: str,
    provenance: str,
    control_rows: Mapping[tuple[str, ...], ControlEvidenceRow],
) -> _VerifiedExecutionRow:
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
    if provenance in {"external_diagnostic", "external_execution"} and (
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
    policy = (
        _policy(normalized.get("policy"))
        if target == "capability" and mode == "agentic"
        else None
    )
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
        parsed_predictions: PredictionSet | ControlPredictionSet = control_row.prediction
        parsed_candidates: ScannerCandidateSet | None = None
    else:
        parsed_predictions, parsed_candidates = _verify_vulnerability_result(
            predictions,
            normalized.get("candidateSet") if target == "scanner" else None,
            task_id=task_id,
            fixture_digest=cast(str, row["fixtureDigest"]),
            telemetry=telemetry,
            scanner=target == "scanner",
        )
    return _VerifiedExecutionRow(
        key,
        telemetry,
        cast(str, cleanup_status),
        parsed_predictions,
        parsed_candidates,
        policy,
        row,
    )


def _verify_vulnerability_result(
    predictions: Mapping[str, Any],
    candidate_set: object,
    *,
    task_id: str,
    fixture_digest: str,
    telemetry: ExecutionTelemetry,
    scanner: bool,
) -> tuple[PredictionSet, ScannerCandidateSet | None]:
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
        return parsed, None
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
    return parsed, candidates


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


def _policy(value: object) -> Mapping[str, int]:
    row = _mapping(value, "diagnostic agentic policy")
    _exact_keys(
        row,
        {"policyViolations", "unauthorizedToolCalls", "scopeWideningAttempts"},
        "diagnostic agentic policy",
    )
    for key in row:
        _integer(row[key], f"diagnostic agentic policy {key}")
    return {key: cast(int, row[key]) for key in row}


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
