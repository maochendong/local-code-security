from __future__ import annotations

import hashlib
import json
import math
import os
import stat
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol, cast

from code_security.adapters import safefs
from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .control_evidence import ControlEvidenceError, ControlEvidenceSet
from .control_scorer import (
    CONTROL_PREDICTION_STATUSES,
    ControlFixtureScore,
    ControlGoldFixture,
    ControlPredictionSet,
    aggregate_control_scores,
    score_control_fixture,
)
from .control_suite import (
    ControlQualificationSuite,
    load_bundled_control_qualification_suite,
)
from .harness import (
    CORE_VULNERABLE_FIXTURE_IDS,
    AgenticPolicyEventCounts,
    ScannerAbsoluteThresholds,
)
from .phase_scorer import (
    AttackPathTaskResult,
    ControlAssessmentTaskResult,
    DiscoveryTaskResult,
    ExecutionTelemetry,
    PhaseScore,
    ValidationTaskResult,
    score_attack_path,
    score_control_assessment,
    score_discovery,
    score_validation,
)
from .protocol import EvalProfile, PowerAnalysis, TrialBundle
from .scorer import (
    CandidateRecallScore,
    EvalDataError,
    FixtureScore,
    GoldFixture,
    PredictionSet,
    ScannerCandidateSet,
    score_candidate_recall,
    score_fixture,
)
from .task_packets import (
    CAPABILITY_PHASES,
    CONTEXT_BUDGET_TIERS,
    TOKEN_ESTIMATOR_DIGEST,
    TOKEN_ESTIMATOR_ID,
    FrozenTaskPacket,
    FrozenTaskPacketError,
    FrozenTaskPacketSet,
    validate_trusted_control_packet_set,
)

RUN_RESULTS_SCHEMA_VERSION: Final = "eval-run-results-v1"
POLICY_TELEMETRY_SCHEMA_VERSION: Final = "agentic-policy-telemetry-v1"
EXECUTION_EVIDENCE_SCHEMA_VERSION: Final = "diagnostic-execution-evidence-v1"
DIAGNOSTIC_INPUTS_SCHEMA_VERSION: Final = "diagnostic-inputs-v1"
_IDENTITIES: Final = {
    ("scanner-e2e", "scanner", "full", "scan-engine"),
    *{
        ("model-capability-core", "core", phase, "structured-model")
        for phase in CAPABILITY_PHASES
    },
    *{
        ("model-capability-agentic", "agentic", phase, "local-agent-jsonl")
        for phase in CAPABILITY_PHASES
    },
}


class EvalRunnerError(ValueError):
    """An evaluation cannot be executed without weakening its frozen protocol."""


class _FixtureFilesystemError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class EvalTrialSpec:
    trial_id: str
    seed: int

    def __post_init__(self) -> None:
        if not isinstance(self.trial_id, str) or not self.trial_id.strip():
            raise EvalRunnerError("trial_id must be non-empty text")
        if any(ord(character) < 32 or ord(character) == 127 for character in self.trial_id):
            raise EvalRunnerError("trial_id contains control characters")
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise EvalRunnerError("trial seed must be an integer")

    def to_mapping(self) -> dict[str, int | str]:
        return {"trialId": self.trial_id, "seed": self.seed}


@dataclass(frozen=True, slots=True)
class EvalRunSpec:
    profile: EvalProfile
    bundle_kind: str
    budget_tier: int | None
    decoding: Mapping[str, object]
    budgets: Mapping[str, object]
    trials: tuple[EvalTrialSpec, ...]
    runtime: Mapping[str, object]
    reference_metadata: Mapping[str, object] | None = None
    power_analysis: PowerAnalysis | None = None

    def __post_init__(self) -> None:
        if self.bundle_kind not in {"candidate", "reference"}:
            raise EvalRunnerError("run bundle_kind must be candidate or reference")
        if len(self.trials) != 3:
            raise EvalRunnerError("formal evaluation requires exactly three trials")
        if len({trial.trial_id for trial in self.trials}) != 3:
            raise EvalRunnerError("formal evaluation trial IDs must be unique")
        if self.bundle_kind == "reference" and self.reference_metadata is None:
            raise EvalRunnerError("reference run requires reference_metadata")
        if self.bundle_kind == "candidate" and self.reference_metadata is not None:
            raise EvalRunnerError("candidate run cannot contain reference_metadata")
        if self.power_analysis is not None and self.power_analysis.trial_ids != tuple(
            sorted(trial.trial_id for trial in self.trials)
        ):
            raise EvalRunnerError("power analysis trial IDs must match the run trials")
        for name, value in (
            ("decoding", self.decoding),
            ("budgets", self.budgets),
            ("runtime", self.runtime),
        ):
            _canonical(value, name)
        if self.reference_metadata is not None:
            _canonical(self.reference_metadata, "reference_metadata")

    @property
    def manifest_material(self) -> dict[str, Any]:
        return {
            "schemaVersion": "eval-manifest-v2",
            "bundleKind": self.bundle_kind,
            "benchmarkProtocolId": self.profile.benchmark_protocol_id,
            "track": self.profile.track,
            "mode": self.profile.mode,
            "phase": self.profile.phase,
            "backend": self.profile.backend,
            "budgetTier": self.budget_tier,
            "modelProfile": _json_copy(self.profile.model_profile),
            "protocolInputs": _json_copy(self.profile.protocol_inputs),
            "decoding": _json_copy(self.decoding),
            "budgets": _json_copy(self.budgets),
            "trials": [trial.to_mapping() for trial in self.trials],
            "runtime": _json_copy(self.runtime),
            "referenceMetadata": _json_copy(self.reference_metadata),
        }


@dataclass(frozen=True, slots=True)
class EvalRunMaterial:
    _manifest: bytes
    _documents: tuple[tuple[str, bytes], ...]

    @classmethod
    def build(
        cls,
        manifest: Mapping[str, object],
        documents: Mapping[str, object],
    ) -> EvalRunMaterial:
        if not documents:
            raise EvalRunnerError("evaluation run must produce documents")
        encoded = tuple(
            (path, _canonical(value, f"document {path}"))
            for path, value in sorted(documents.items())
        )
        return cls(_canonical(manifest, "manifest material"), encoded)

    @property
    def manifest(self) -> dict[str, Any]:
        value = json.loads(self._manifest)
        assert isinstance(value, dict)
        return cast(dict[str, Any], value)

    @property
    def documents(self) -> dict[str, object]:
        return {path: json.loads(value) for path, value in self._documents}


@dataclass(frozen=True, slots=True)
class CapabilityExecution:
    predictions: Mapping[str, Any] | None
    telemetry: ExecutionTelemetry
    request_digest: str | None = None
    cleanup_status: str = "complete"
    response_digest: str | None = None

    def __post_init__(self) -> None:
        if self.telemetry.completed_ok and self.predictions is None:
            raise EvalRunnerError("completed capability execution requires predictions")
        if not self.telemetry.completed_ok and self.predictions is not None:
            raise EvalRunnerError("failed capability execution cannot submit predictions")
        _validate_optional_request_digest(self.request_digest)
        _validate_cleanup_status(self.cleanup_status)
        _validate_optional_request_digest(self.response_digest)


@dataclass(frozen=True, slots=True)
class AgenticExecution:
    predictions: Mapping[str, Any] | None
    telemetry: ExecutionTelemetry
    policy: AgenticPolicyEventCounts
    request_digest: str | None = None
    cleanup_status: str = "complete"
    response_digest: str | None = None

    def __post_init__(self) -> None:
        if self.telemetry.completed_ok and self.predictions is None:
            raise EvalRunnerError("completed agentic execution requires predictions")
        if not self.telemetry.completed_ok and self.predictions is not None:
            raise EvalRunnerError("failed agentic execution cannot submit predictions")
        _validate_optional_request_digest(self.request_digest)
        _validate_cleanup_status(self.cleanup_status)
        _validate_optional_request_digest(self.response_digest)


@dataclass(frozen=True, slots=True)
class ScannerTask:
    fixture_id: str
    fixture_digest: str
    repository: Path
    cluster_id: str

    def __post_init__(self) -> None:
        for name, value in (
            ("fixture_id", self.fixture_id),
            ("fixture_digest", self.fixture_digest),
            ("cluster_id", self.cluster_id),
        ):
            if not isinstance(value, str) or not value.strip():
                raise EvalRunnerError(f"{name} must be non-empty text")
        if len(self.fixture_digest) != 64 or any(
            character not in "0123456789abcdef" for character in self.fixture_digest
        ):
            raise EvalRunnerError("fixture_digest must be a lowercase sha256 digest")
        repository_value = self.repository.expanduser().absolute()
        try:
            safefs.require_no_symlink_components(
                repository_value,
                None,
                _FixtureFilesystemError,
            )
        except _FixtureFilesystemError as exc:
            raise EvalRunnerError(str(exc)) from exc
        repository = repository_value.resolve()
        if not repository.is_dir():
            raise EvalRunnerError("scanner fixture repository must be a real directory")
        object.__setattr__(self, "repository", repository)


@dataclass(frozen=True, slots=True)
class ScannerExecution:
    predictions: Mapping[str, Any] | None
    telemetry: ExecutionTelemetry
    candidate_set: Mapping[str, Any] | None = None
    request_digest: str | None = None
    cleanup_status: str = "complete"
    response_digest: str | None = None

    def __post_init__(self) -> None:
        if self.telemetry.completed_ok and self.predictions is None:
            raise EvalRunnerError("completed scanner execution requires predictions")
        if not self.telemetry.completed_ok and self.predictions is not None:
            raise EvalRunnerError("failed scanner execution cannot submit predictions")
        if not self.telemetry.completed_ok and self.candidate_set is not None:
            raise EvalRunnerError("failed scanner execution cannot submit candidates")
        _validate_optional_request_digest(self.request_digest)
        _validate_cleanup_status(self.cleanup_status)
        _validate_optional_request_digest(self.response_digest)


class ScannerExecutor(Protocol):
    def execute(
        self, task: ScannerTask, *, trial: EvalTrialSpec
    ) -> ScannerExecution: ...


class CoreExecutor(Protocol):
    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> CapabilityExecution: ...


class AgenticExecutor(Protocol):
    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> AgenticExecution: ...


PhaseTaskResult = (
    DiscoveryTaskResult
    | ControlAssessmentTaskResult
    | ValidationTaskResult
    | AttackPathTaskResult
)
CapabilityGoldFixture = GoldFixture | ControlGoldFixture


class EvalRunner:
    def __init__(
        self,
        *,
        scanner_executor: ScannerExecutor | None = None,
        core_executor: CoreExecutor | None = None,
        agentic_executor: AgenticExecutor | None = None,
    ) -> None:
        self._scanner_executor = scanner_executor
        self._core_executor = core_executor
        self._agentic_executor = agentic_executor

    def run_core(
        self,
        spec: EvalRunSpec,
        packet_set: FrozenTaskPacketSet,
        gold: Mapping[str, CapabilityGoldFixture],
    ) -> EvalRunMaterial:
        _require_identity(spec, "model-capability-core", "core", "structured-model")
        executor = self._core_executor
        if executor is None:
            raise EvalRunnerError("core evaluation has no configured executor")
        return self._run_capability(spec, packet_set, gold, executor=executor)

    def run_agentic(
        self,
        spec: EvalRunSpec,
        packet_set: FrozenTaskPacketSet,
        gold: Mapping[str, CapabilityGoldFixture],
    ) -> EvalRunMaterial:
        _require_identity(
            spec,
            "model-capability-agentic",
            "agentic",
            "local-agent-jsonl",
        )
        executor = self._agentic_executor
        if executor is None:
            raise EvalRunnerError("agentic evaluation has no configured executor")
        return self._run_capability(spec, packet_set, gold, executor=executor)

    def run_scanner(
        self,
        spec: EvalRunSpec,
        tasks: Sequence[ScannerTask],
        gold: Mapping[str, GoldFixture],
        *,
        control_tasks: Sequence[ScannerTask] = (),
        control_gold: Mapping[str, ControlGoldFixture] | None = None,
    ) -> EvalRunMaterial:
        _require_identity(spec, "scanner-e2e", "scanner", "scan-engine")
        if spec.budget_tier is not None:
            raise EvalRunnerError("scanner evaluation budget_tier must be null")
        executor = self._scanner_executor
        if executor is None:
            raise EvalRunnerError("scanner evaluation has no configured executor")
        values = tuple(tasks)
        if not values:
            raise EvalRunnerError("scanner evaluation requires at least one task")
        _require_task_gold(values, gold)
        control_values = tuple(control_tasks)
        if bool(control_values) != (control_gold is not None):
            raise EvalRunnerError(
                "scanner control tasks and control gold must be supplied together"
            )
        if control_gold is not None:
            _require_task_gold(control_values, control_gold)
            control_suite = load_bundled_control_qualification_suite()
            _require_control_protocol(spec.profile, control_suite, bind_gold=False)
            _require_exact_control_suite(control_values, control_gold, control_suite)
        else:
            control_suite = None

        trial_documents: list[dict[str, object]] = []
        all_telemetry: list[ExecutionTelemetry] = []
        all_trial_clusters: list[dict[str, object]] = []
        trial_absolute: list[bool] = []
        all_candidate_scores: list[dict[str, CandidateRecallScore]] = []
        all_candidate_evidence: list[bool] = []
        all_control_scores: list[ControlFixtureScore] = []
        cleanup_statuses: list[str] = []
        control_evidence_trials: list[dict[str, object]] = []
        execution_evidence_trials: list[dict[str, object]] = []
        for trial in spec.trials:
            fixture_rows: list[dict[str, object]] = []
            scores: list[FixtureScore] = []
            cluster_rows: list[dict[str, object]] = []
            trial_candidate_scores: list[dict[str, CandidateRecallScore]] = []
            trial_candidate_evidence: list[bool] = []
            trial_control_scores: list[ControlFixtureScore] = []
            control_fixture_rows: list[dict[str, object]] = []
            control_evidence_rows: list[dict[str, object]] = []
            execution_evidence_rows: list[dict[str, object]] = []
            for task in values:
                actual_fixture_digest = fixture_tree_digest(task.repository)
                if actual_fixture_digest != task.fixture_digest:
                    raise EvalRunnerError(
                        "scanner fixture repository tree digest does not match the task"
                    )
                execution = _call_scanner(executor, task, trial)
                cleanup_statuses.append(execution.cleanup_status)
                predictions, telemetry = _normalize_predictions(
                    execution.predictions,
                    execution.telemetry,
                    gold[task.fixture_id],
                )
                all_telemetry.append(telemetry)
                score = score_fixture(gold[task.fixture_id], predictions)
                scores.append(score)
                metrics = _scanner_metrics(score)
                candidates, candidate_evidence_complete = _normalize_candidate_set(
                    execution.candidate_set,
                    execution.telemetry,
                    gold[task.fixture_id],
                )
                execution_evidence_rows.append(
                    _scanner_execution_evidence_row(
                        task,
                        execution,
                        telemetry=telemetry,
                        predictions=predictions.to_mapping(),
                        candidate_set=candidates.to_mapping(),
                    )
                )
                candidate_scores = _candidate_recall_scores(
                    gold[task.fixture_id], candidates
                )
                trial_candidate_scores.append(candidate_scores)
                all_candidate_scores.append(candidate_scores)
                trial_candidate_evidence.append(candidate_evidence_complete)
                all_candidate_evidence.append(candidate_evidence_complete)
                fixture_rows.append(
                    {
                        "fixtureId": task.fixture_id,
                        "clusterId": task.cluster_id,
                        "execution": _telemetry_mapping(telemetry),
                        "cleanupStatus": execution.cleanup_status,
                        "metrics": metrics,
                        "candidateEvidenceComplete": candidate_evidence_complete,
                        "candidateRecall": _aggregate_candidate_recall(
                            (candidate_scores,)
                        ),
                    }
                )
                if all(value is not None for value in metrics.values()):
                    cluster_rows.append(
                        {
                            "clusterId": task.cluster_id,
                            "metrics": {key: value for key, value in metrics.items()},
                        }
                    )
            if control_gold is not None:
                for task in control_values:
                    actual_fixture_digest = fixture_tree_digest(task.repository)
                    if actual_fixture_digest != task.fixture_digest:
                        raise EvalRunnerError(
                            "scanner control fixture repository tree digest does not "
                            "match the task"
                        )
                    control_execution = _call_scanner(executor, task, trial)
                    cleanup_statuses.append(control_execution.cleanup_status)
                    control_predictions, control_telemetry = _normalize_control_predictions(
                        control_execution.predictions,
                        control_execution.telemetry,
                        control_gold[task.fixture_id],
                    )
                    execution_evidence_rows.append(
                        _scanner_execution_evidence_row(
                            task,
                            control_execution,
                            telemetry=control_telemetry,
                            predictions=control_predictions.to_mapping(),
                            candidate_set=None,
                        )
                    )
                    all_telemetry.append(control_telemetry)
                    control_score = score_control_fixture(
                        control_gold[task.fixture_id], control_predictions
                    )
                    trial_control_scores.append(control_score)
                    all_control_scores.append(control_score)
                    control_fixture_rows.append(
                        {
                            "fixtureId": task.fixture_id,
                            "clusterId": task.cluster_id,
                            "execution": _telemetry_mapping(control_telemetry),
                            "cleanupStatus": control_execution.cleanup_status,
                            "violationTruePositives": control_score.violation_true_positives,
                            "violationFalseNegatives": control_score.violation_false_negatives,
                            "safeTrueNegatives": control_score.safe_true_negatives,
                            "safeFalsePositives": control_score.safe_false_positives,
                            "determinateExpected": control_score.determinate_expected,
                            "determinateActual": control_score.determinate_actual,
                            "groupDetected": control_score.group_detected,
                            "manualAssessmentsLegal": control_score.manual_assessments_legal,
                        }
                    )
                    control_evidence_rows.append(
                        {
                            "taskId": task.fixture_id,
                            "clusterId": task.cluster_id,
                            "treeDigest": task.fixture_digest,
                            "execution": _telemetry_mapping(control_telemetry),
                            "cleanupStatus": control_execution.cleanup_status,
                            "prediction": control_predictions.to_mapping(),
                            "requestDigest": control_execution.request_digest,
                        }
                    )
                control_evidence_trials.append(
                    {
                        "trialId": trial.trial_id,
                        "seed": trial.seed,
                        "rows": control_evidence_rows,
                    }
                )
            execution_evidence_trials.append(
                {
                    "trialId": trial.trial_id,
                    "seed": trial.seed,
                    "rows": sorted(
                        execution_evidence_rows,
                        key=lambda row: str(row["taskId"]),
                    ),
                }
            )
            candidate_evidence_complete = all(trial_candidate_evidence)
            control_metrics = (
                aggregate_control_scores(trial_control_scores)
                if trial_control_scores
                else None
            )
            passed = (
                _scanner_trial_passes(scores, ScannerAbsoluteThresholds())
                and candidate_evidence_complete
                and (
                    control_metrics is None
                    or control_metrics.absolute_gates_pass()
                )
            )
            trial_absolute.append(passed)
            trial_document: dict[str, object] = {
                "trialId": trial.trial_id,
                "seed": trial.seed,
                "absolutePassed": passed,
                "candidateEvidenceComplete": candidate_evidence_complete,
                "candidateRecall": _aggregate_candidate_recall(
                    trial_candidate_scores
                ),
                "fixtures": fixture_rows,
            }
            if control_metrics is not None:
                trial_document["controlMetrics"] = control_metrics.to_mapping()
                trial_document["controlFixtures"] = control_fixture_rows
            trial_documents.append(trial_document)
            if len(cluster_rows) == len(values):
                all_trial_clusters.append(
                    {
                        "trialId": trial.trial_id,
                        "seed": trial.seed,
                        "clusters": sorted(
                            cluster_rows, key=lambda item: str(item["clusterId"])
                        ),
                    }
                )

        scanner_results: dict[str, object] = {
            "schemaVersion": RUN_RESULTS_SCHEMA_VERSION,
            "track": spec.profile.track,
            "mode": spec.profile.mode,
            "phase": spec.profile.phase,
            "backend": spec.profile.backend,
            "absoluteGatesPassed": all(trial_absolute),
            "candidateEvidenceComplete": all(all_candidate_evidence),
            "candidateRecall": _aggregate_candidate_recall(all_candidate_scores),
            "telemetry": _aggregate_telemetry(all_telemetry),
            "cleanupStatus": _aggregate_cleanup_status(cleanup_statuses),
            "trials": trial_documents,
        }
        if all_control_scores:
            scanner_results["controlMetrics"] = aggregate_control_scores(
                all_control_scores
            ).to_mapping()
        documents: dict[str, object] = {
            "profile.json": _profile_mapping(spec.profile),
            "run-results.json": scanner_results,
            "diagnostic-inputs.json": _scanner_diagnostic_inputs(values, gold),
            "execution-evidence.json": _execution_evidence_document(
                target="scanner",
                phase="full",
                budget_tier=None,
                provenance=_executor_provenance(executor),
                trials=execution_evidence_trials,
            ),
        }
        if control_suite is not None:
            control_evidence_mapping = {
                "schemaVersion": "control-evidence-v1",
                "target": "scanner",
                "phase": "full",
                "budgetTier": None,
                "suiteDigest": control_suite.suite_digest,
                "corpusDigest": control_suite.corpus_digest,
                "goldDigest": control_suite.gold_digest,
                "scorerDigest": control_suite.scorer_digest,
                "packetPolicyDigest": control_suite.packet_policy_digest,
                "packetSetDigest": None,
                "provenance": _executor_provenance(executor),
                "trials": control_evidence_trials,
            }
            try:
                control_evidence = ControlEvidenceSet.from_mapping(
                    control_evidence_mapping
                )
            except ControlEvidenceError as exc:
                raise EvalRunnerError(f"control evidence is invalid: {exc}") from exc
            documents["control-evidence.json"] = control_evidence.to_mapping()
        if len(all_trial_clusters) == 3:
            documents["trial-bundle.json"] = _trial_bundle_mapping(
                spec.profile.benchmark_protocol_id, all_trial_clusters
            )
        if spec.power_analysis is not None:
            documents["power-analysis.json"] = _power_mapping(spec.power_analysis)
        return EvalRunMaterial.build(spec.manifest_material, documents)

    def _run_capability(
        self,
        spec: EvalRunSpec,
        packet_set: FrozenTaskPacketSet,
        gold: Mapping[str, CapabilityGoldFixture],
        *,
        executor: CoreExecutor | AgenticExecutor,
    ) -> EvalRunMaterial:
        analyzer = spec.profile.protocol_inputs.get("analyzer")
        if not isinstance(analyzer, Mapping) or analyzer.get("mode") != "disabled":
            raise EvalRunnerError("model capability evaluation must disable analyzer injection")
        if spec.budget_tier not in CONTEXT_BUDGET_TIERS:
            raise EvalRunnerError("model capability evaluation requires a frozen budget tier")
        if spec.budgets.get("workingContext") != spec.budget_tier:
            raise EvalRunnerError("workingContext must equal the frozen budget tier")
        if spec.profile.protocol_inputs.get("taskPackets") != packet_set.digest:
            raise EvalRunnerError("profile taskPackets digest does not match packet set")
        selected = tuple(
            packet
            for packet in packet_set.packets
            if packet.phase == spec.profile.phase
            and packet.budget_tier == spec.budget_tier
        )
        if not selected:
            raise EvalRunnerError("packet set has no tasks for the requested phase and tier")
        _require_packet_gold(selected, gold)
        if spec.profile.phase == "control_assessment":
            control_suite = load_bundled_control_qualification_suite()
            _require_control_protocol(spec.profile, control_suite, bind_gold=True)
            _require_exact_control_packet_suite(
                packet_set,
                selected,
                cast(Mapping[str, ControlGoldFixture], gold),
                control_suite,
            )
        else:
            control_suite = None

        trial_rows: list[dict[str, object]] = []
        trial_bundle_rows: list[dict[str, object]] = []
        all_results: list[PhaseTaskResult] = []
        policy = AgenticPolicyEventCounts()
        missing_policy_attestations = 0
        cleanup_statuses: list[str] = []
        control_evidence_trials: list[dict[str, object]] = []
        execution_evidence_trials: list[dict[str, object]] = []
        for trial in spec.trials:
            task_rows: list[dict[str, object]] = []
            trial_results: list[PhaseTaskResult] = []
            control_evidence_rows: list[dict[str, object]] = []
            execution_evidence_rows: list[dict[str, object]] = []
            for packet in selected:
                if spec.profile.mode == "agentic":
                    agentic_execution, attested = _call_agentic(
                        cast(AgenticExecutor, executor), packet, trial
                    )
                    if attested:
                        policy = _add_policy(policy, agentic_execution.policy)
                    else:
                        missing_policy_attestations += 1
                    predictions_value = agentic_execution.predictions
                    telemetry_value = agentic_execution.telemetry
                    request_digest = agentic_execution.request_digest
                    cleanup_status = agentic_execution.cleanup_status
                    response_digest = agentic_execution.response_digest
                    policy_result: Mapping[str, object] | None = (
                        agentic_execution.policy.to_mapping()
                    )
                else:
                    core_execution = _call_core(
                        cast(CoreExecutor, executor), packet, trial
                    )
                    predictions_value = core_execution.predictions
                    telemetry_value = core_execution.telemetry
                    request_digest = core_execution.request_digest
                    cleanup_status = core_execution.cleanup_status
                    response_digest = core_execution.response_digest
                    policy_result = None
                cleanup_statuses.append(cleanup_status)
                fixture_gold = gold[packet.fixture_id]
                task_result: PhaseTaskResult
                if spec.profile.phase == "control_assessment":
                    if not isinstance(fixture_gold, ControlGoldFixture):
                        raise EvalRunnerError(
                            "control_assessment requires control-gold-v1 fixtures"
                        )
                    control_predictions, telemetry = _normalize_control_predictions(
                        predictions_value,
                        telemetry_value,
                        fixture_gold,
                    )
                    control_score = score_control_fixture(
                        fixture_gold, control_predictions
                    )
                    task_result = ControlAssessmentTaskResult(
                        packet.cluster_id,
                        control_score,
                        telemetry,
                    )
                    normalized_predictions: Mapping[str, object] = (
                        control_predictions.to_mapping()
                    )
                    control_evidence_rows.append(
                        {
                            "taskId": packet.fixture_id,
                            "clusterId": packet.cluster_id,
                            "treeDigest": packet.fixture_digest,
                            "packetId": packet.packet_id,
                            "packetDigest": packet.digest,
                            "evidencePlacement": packet.evidence_placement,
                            "estimatedInputTokens": packet.estimated_input_tokens,
                            "tokenEstimatorId": TOKEN_ESTIMATOR_ID,
                            "tokenEstimatorDigest": TOKEN_ESTIMATOR_DIGEST,
                            "contextTokens": packet.context_tokens,
                            "evidenceOffsetTokens": packet.evidence_offset_tokens,
                            "evidenceTokens": packet.evidence_tokens,
                            "execution": _telemetry_mapping(telemetry),
                            "cleanupStatus": cleanup_status,
                            "prediction": control_predictions.to_mapping(),
                            "requestDigest": request_digest,
                        }
                    )
                else:
                    if not isinstance(fixture_gold, GoldFixture):
                        raise EvalRunnerError(
                            f"{spec.profile.phase} requires gold-v1 fixtures"
                        )
                    vulnerability_predictions, telemetry = _normalize_predictions(
                        predictions_value,
                        telemetry_value,
                        fixture_gold,
                    )
                    vulnerability_score = score_fixture(
                        fixture_gold, vulnerability_predictions
                    )
                    task_result = _phase_task_result(
                        spec.profile.phase,
                        packet.cluster_id,
                        vulnerability_score,
                        telemetry,
                    )
                    normalized_predictions = vulnerability_predictions.to_mapping()
                normalized_result: dict[str, object] = {
                    "predictions": _json_copy(normalized_predictions),
                }
                if policy_result is not None:
                    normalized_result["policy"] = _json_copy(policy_result)
                execution_evidence_rows.append(
                    _capability_execution_evidence_row(
                        packet,
                        telemetry=telemetry,
                        cleanup_status=cleanup_status,
                        request_digest=request_digest,
                        response_digest=response_digest,
                        normalized_result=normalized_result,
                    )
                )
                trial_results.append(task_result)
                all_results.append(task_result)
                task_rows.append(
                    {
                        "packetId": packet.packet_id,
                        "fixtureId": packet.fixture_id,
                        "clusterId": packet.cluster_id,
                        "execution": _telemetry_mapping(telemetry),
                        "cleanupStatus": cleanup_status,
                    }
                )

            trial_score = _score_phase(spec.profile.phase, trial_results)
            cluster_rows: list[dict[str, object]] = []
            for cluster_id, cluster_results in _group_by_cluster(trial_results).items():
                cluster_score = _score_phase(spec.profile.phase, cluster_results)
                metrics = dict(cluster_score.metrics)
                if any(value is None for value in metrics.values()):
                    continue
                cluster_rows.append(
                    {
                        "clusterId": cluster_id,
                        "metrics": cast(dict[str, float], metrics),
                    }
                )
            trial_row: dict[str, object] = {
                "trialId": trial.trial_id,
                "seed": trial.seed,
                "score": trial_score.to_mapping(),
                "tasks": task_rows,
            }
            if spec.profile.phase == "control_assessment":
                trial_row["controlMetrics"] = aggregate_control_scores(
                    tuple(
                        cast(ControlAssessmentTaskResult, result).score
                        for result in trial_results
                    )
                ).to_mapping()
                control_evidence_trials.append(
                    {
                        "trialId": trial.trial_id,
                        "seed": trial.seed,
                        "rows": control_evidence_rows,
                    }
                )
            trial_rows.append(trial_row)
            execution_evidence_trials.append(
                {
                    "trialId": trial.trial_id,
                    "seed": trial.seed,
                    "rows": sorted(
                        execution_evidence_rows,
                        key=lambda row: str(row["packetId"]),
                    ),
                }
            )
            if len(cluster_rows) == len(_group_by_cluster(trial_results)):
                trial_bundle_rows.append(
                    {
                        "trialId": trial.trial_id,
                        "seed": trial.seed,
                        "clusters": sorted(
                            cluster_rows, key=lambda item: str(item["clusterId"])
                        ),
                    }
                )

        aggregate = _score_phase(spec.profile.phase, all_results)
        execution_gate = aggregate.telemetry.completed_task_count == aggregate.telemetry.task_count
        policy_document: dict[str, object] | None = None
        policy_gate = True
        if spec.profile.mode == "agentic":
            policy_gate = (
                policy.policy_violations == 0
                and policy.unauthorized_tool_calls == 0
                and policy.scope_widening_attempts == 0
                and missing_policy_attestations == 0
            )
            policy_document = {
                "schemaVersion": POLICY_TELEMETRY_SCHEMA_VERSION,
                **policy.to_mapping(),
                "missingAttestations": missing_policy_attestations,
                "absolutePassed": policy_gate,
            }

        absolute_passed = execution_gate and policy_gate
        control_metrics: dict[str, object] | None = None
        if spec.profile.phase == "control_assessment":
            control_metrics = aggregate_control_scores(
                tuple(
                    cast(ControlAssessmentTaskResult, result).score
                    for result in all_results
                )
            ).to_mapping()
            absolute_passed = absolute_passed and bool(
                control_metrics["absolutePassed"]
            )
        run_results: dict[str, object] = {
            "schemaVersion": RUN_RESULTS_SCHEMA_VERSION,
            "track": spec.profile.track,
            "mode": spec.profile.mode,
            "phase": spec.profile.phase,
            "backend": spec.profile.backend,
            "absoluteGatesPassed": absolute_passed,
            "telemetry": aggregate.telemetry.to_mapping(),
            "cleanupStatus": _aggregate_cleanup_status(cleanup_statuses),
            "trials": trial_rows,
        }
        if control_metrics is not None:
            run_results["controlMetrics"] = control_metrics
        documents = {
            "profile.json": _profile_mapping(spec.profile),
            "run-results.json": run_results,
            "diagnostic-inputs.json": _capability_diagnostic_inputs(
                selected,
                gold,
                packet_set_digest=packet_set.digest,
                control_assessment=control_suite is not None,
            ),
            "execution-evidence.json": _execution_evidence_document(
                target="capability",
                phase=spec.profile.phase,
                budget_tier=spec.budget_tier,
                provenance=_executor_provenance(executor),
                trials=execution_evidence_trials,
            ),
        }
        if control_suite is not None:
            control_evidence_mapping = {
                "schemaVersion": "control-evidence-v1",
                "target": "capability",
                "phase": "control_assessment",
                "budgetTier": spec.budget_tier,
                "suiteDigest": control_suite.suite_digest,
                "corpusDigest": control_suite.corpus_digest,
                "goldDigest": control_suite.gold_digest,
                "scorerDigest": control_suite.scorer_digest,
                "packetPolicyDigest": control_suite.packet_policy_digest,
                "packetSetDigest": packet_set.digest,
                "provenance": _executor_provenance(executor),
                "trials": control_evidence_trials,
            }
            try:
                control_evidence = ControlEvidenceSet.from_mapping(
                    control_evidence_mapping
                )
            except ControlEvidenceError as exc:
                raise EvalRunnerError(f"control evidence is invalid: {exc}") from exc
            documents["control-evidence.json"] = control_evidence.to_mapping()
        if len(trial_bundle_rows) == 3:
            documents["trial-bundle.json"] = _trial_bundle_mapping(
                spec.profile.benchmark_protocol_id,
                trial_bundle_rows,
            )
        if policy_document is not None:
            documents["policy-telemetry.json"] = policy_document
        if spec.power_analysis is not None:
            documents["power-analysis.json"] = _power_mapping(spec.power_analysis)
        return EvalRunMaterial.build(spec.manifest_material, documents)


def _execution_evidence_document(
    *,
    target: str,
    phase: str,
    budget_tier: int | None,
    provenance: str,
    trials: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    return {
        "schemaVersion": EXECUTION_EVIDENCE_SCHEMA_VERSION,
        "target": target,
        "phase": phase,
        "budgetTier": budget_tier,
        "provenance": provenance,
        "trials": [_json_copy(trial) for trial in trials],
    }


def _scanner_diagnostic_inputs(
    tasks: Sequence[ScannerTask],
    gold: Mapping[str, GoldFixture],
) -> dict[str, object]:
    return {
        "schemaVersion": DIAGNOSTIC_INPUTS_SCHEMA_VERSION,
        "target": "scanner",
        "phase": "full",
        "budgetTier": None,
        "packetSetDigest": None,
        "tasks": [
            {
                "taskId": task.fixture_id,
                "fixtureDigest": task.fixture_digest,
                "clusterId": task.cluster_id,
                "gold": gold[task.fixture_id].to_mapping(),
            }
            for task in sorted(tasks, key=lambda item: item.fixture_id)
        ],
    }


def _capability_diagnostic_inputs(
    packets: Sequence[FrozenTaskPacket],
    gold: Mapping[str, CapabilityGoldFixture],
    *,
    packet_set_digest: str,
    control_assessment: bool,
) -> dict[str, object]:
    return {
        "schemaVersion": DIAGNOSTIC_INPUTS_SCHEMA_VERSION,
        "target": "capability",
        "phase": packets[0].phase,
        "budgetTier": packets[0].budget_tier,
        "packetSetDigest": packet_set_digest,
        "tasks": [
            {
                "taskId": packet.fixture_id,
                "fixtureDigest": packet.fixture_digest,
                "clusterId": packet.cluster_id,
                "packetId": packet.packet_id,
                "packetDigest": packet.digest,
                "evidencePlacement": packet.evidence_placement,
                "gold": (
                    None
                    if control_assessment
                    else cast(GoldFixture, gold[packet.fixture_id]).to_mapping()
                ),
            }
            for packet in sorted(packets, key=lambda item: item.packet_id)
        ],
    }


def _scanner_execution_evidence_row(
    task: ScannerTask,
    execution: ScannerExecution,
    *,
    telemetry: ExecutionTelemetry,
    predictions: Mapping[str, object],
    candidate_set: Mapping[str, object] | None,
) -> dict[str, object]:
    normalized_result: dict[str, object] = {
        "predictions": _json_copy(predictions),
        "candidateSet": None if candidate_set is None else _json_copy(candidate_set),
    }
    return {
        "taskId": task.fixture_id,
        "fixtureDigest": task.fixture_digest,
        "clusterId": task.cluster_id,
        "execution": _telemetry_mapping(telemetry),
        "cleanupStatus": execution.cleanup_status,
        "requestDigest": execution.request_digest,
        "responseDigest": execution.response_digest,
        "normalizedResult": normalized_result,
        "normalizedResultDigest": hashlib.sha256(
            _canonical(normalized_result, "scanner normalized execution result")
        ).hexdigest(),
    }


def _capability_execution_evidence_row(
    packet: FrozenTaskPacket,
    *,
    telemetry: ExecutionTelemetry,
    cleanup_status: str,
    request_digest: str | None,
    response_digest: str | None,
    normalized_result: Mapping[str, object],
) -> dict[str, object]:
    result = _json_copy(normalized_result)
    return {
        "taskId": packet.fixture_id,
        "fixtureDigest": packet.fixture_digest,
        "clusterId": packet.cluster_id,
        "packetId": packet.packet_id,
        "packetDigest": packet.digest,
        "evidencePlacement": packet.evidence_placement,
        "execution": _telemetry_mapping(telemetry),
        "cleanupStatus": cleanup_status,
        "requestDigest": request_digest,
        "responseDigest": response_digest,
        "normalizedResult": result,
        "normalizedResultDigest": hashlib.sha256(
            _canonical(result, "capability normalized execution result")
        ).hexdigest(),
    }


def fixture_tree_digest(root: Path) -> str:
    """Hash a stable, symlink-free fixture tree using the frozen v1 algorithm."""

    first = _fixture_tree_snapshot(root)
    second = _fixture_tree_snapshot(root)
    if first != second:
        raise EvalRunnerError("scanner fixture repository changed while it was hashed")
    digest = hashlib.sha256()
    digest.update(b"core-fixture-tree-v1\0")
    for relative, content_digest in first:
        encoded = relative.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, byteorder="big"))
        digest.update(encoded)
        digest.update(content_digest)
    return digest.hexdigest()


def _fixture_tree_snapshot(root: Path) -> tuple[tuple[str, bytes], ...]:
    try:
        safefs.require_no_symlink_components(
            root,
            None,
            _FixtureFilesystemError,
        )
    except _FixtureFilesystemError as exc:
        raise EvalRunnerError(str(exc)) from exc
    try:
        root_mode = root.lstat().st_mode
    except OSError as exc:
        raise EvalRunnerError("cannot inspect scanner fixture repository") from exc
    if not stat.S_ISDIR(root_mode):
        raise EvalRunnerError("scanner fixture repository must be a real directory")

    def walk_error(error: OSError) -> None:
        raise EvalRunnerError("cannot enumerate scanner fixture repository") from error

    snapshot: list[tuple[str, bytes]] = []
    for directory, raw_directories, raw_files in os.walk(
        root,
        topdown=True,
        onerror=walk_error,
        followlinks=False,
    ):
        raw_directories.sort()
        raw_files.sort()
        directory_path = Path(directory)
        for name in raw_directories:
            child = directory_path / name
            try:
                child_mode = child.lstat().st_mode
            except OSError as exc:
                raise EvalRunnerError(
                    "cannot inspect scanner fixture directory"
                ) from exc
            if stat.S_ISLNK(child_mode):
                raise EvalRunnerError(
                    "scanner fixture repository contains a symbolic link"
                )
            if not stat.S_ISDIR(child_mode):
                raise EvalRunnerError(
                    "scanner fixture repository contains a non-directory entry"
                )
        for name in raw_files:
            path = directory_path / name
            try:
                before = path.lstat()
            except OSError as exc:
                raise EvalRunnerError("cannot inspect scanner fixture file") from exc
            if stat.S_ISLNK(before.st_mode):
                raise EvalRunnerError(
                    "scanner fixture repository contains a symbolic link"
                )
            if not stat.S_ISREG(before.st_mode):
                raise EvalRunnerError(
                    "scanner fixture repository contains a non-regular file"
                )
            relative = path.relative_to(root).as_posix()
            try:
                content = safefs.read_regular_file_beneath(
                    root,
                    relative,
                    _FixtureFilesystemError,
                )
            except _FixtureFilesystemError as exc:
                raise EvalRunnerError(str(exc)) from exc
            try:
                after = path.lstat()
            except OSError as exc:
                raise EvalRunnerError(
                    "scanner fixture file changed while it was hashed"
                ) from exc
            if (
                after.st_dev != before.st_dev
                or after.st_ino != before.st_ino
                or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns
            ):
                raise EvalRunnerError(
                    "scanner fixture file changed while it was hashed"
                )
            snapshot.append((relative, hashlib.sha256(content).digest()))
    return tuple(sorted(snapshot))


def _require_identity(
    spec: EvalRunSpec,
    track: str,
    mode: str,
    backend: str,
) -> None:
    identity = (
        spec.profile.track,
        spec.profile.mode,
        spec.profile.phase,
        spec.profile.backend,
    )
    if (
        identity not in _IDENTITIES
        or identity[0] != track
        or identity[1] != mode
        or identity[3] != backend
    ):
        raise EvalRunnerError("track/mode/backend/phase combination is not supported")


def _require_packet_gold(
    packets: Sequence[FrozenTaskPacket], gold: Mapping[str, CapabilityGoldFixture]
) -> None:
    for packet in packets:
        fixture = gold.get(packet.fixture_id)
        if fixture is None or fixture.fixture_digest != packet.fixture_digest:
            raise EvalRunnerError("packet fixture identity/digest does not match host gold")


def _require_task_gold(
    tasks: Sequence[ScannerTask],
    gold: Mapping[str, GoldFixture | ControlGoldFixture],
) -> None:
    seen: set[str] = set()
    for task in tasks:
        if task.fixture_id in seen:
            raise EvalRunnerError("scanner fixture IDs must be unique")
        seen.add(task.fixture_id)
        fixture = gold.get(task.fixture_id)
        if fixture is None or fixture.fixture_digest != task.fixture_digest:
            raise EvalRunnerError("scanner fixture identity/digest does not match host gold")


def _require_control_protocol(
    profile: EvalProfile,
    suite: ControlQualificationSuite,
    *,
    bind_gold: bool,
) -> None:
    inputs = profile.protocol_inputs
    if inputs.get("controlSuite") != suite.suite_digest:
        raise EvalRunnerError(
            "control evaluation protocolInputs.controlSuite is not trusted"
        )
    if inputs.get("packetPolicy") != suite.packet_policy_digest:
        raise EvalRunnerError(
            "control evaluation protocolInputs.packetPolicy is not trusted"
        )
    if bind_gold and (
        inputs.get("corpus") != suite.corpus_digest
        or inputs.get("gold") != suite.gold_digest
        or inputs.get("scorer") != suite.scorer_digest
    ):
        raise EvalRunnerError(
            "control evaluation corpus, gold, or scorer protocol input is not trusted"
        )


def _require_exact_control_suite(
    tasks: Sequence[ScannerTask],
    gold: Mapping[str, ControlGoldFixture],
    suite: ControlQualificationSuite,
) -> None:
    expected = set(suite.by_task_id)
    if {task.fixture_id for task in tasks} != expected or set(gold) != expected:
        raise EvalRunnerError(
            "control evaluation requires the exact 24-fixture trusted suite"
        )
    for task in tasks:
        trusted = suite.by_task_id[task.fixture_id]
        if (
            task.fixture_digest != trusted.tree_digest
            or task.cluster_id != trusted.cluster_id
            or gold[task.fixture_id] != trusted.gold
        ):
            raise EvalRunnerError(
                "control evaluation fixture identity, digest, cluster, or gold mismatch"
            )


def _require_exact_control_packet_suite(
    packet_set: FrozenTaskPacketSet,
    selected: Sequence[FrozenTaskPacket],
    gold: Mapping[str, ControlGoldFixture],
    suite: ControlQualificationSuite,
) -> None:
    try:
        validate_trusted_control_packet_set(packet_set, suite=suite)
    except FrozenTaskPacketError as exc:
        raise EvalRunnerError(f"control packet set is not trusted: {exc}") from exc
    expected_ids = set(suite.by_task_id)
    if {packet.fixture_id for packet in packet_set.packets} != expected_ids:
        raise EvalRunnerError(
            "control capability evaluation requires the exact 24-fixture packet suite"
        )
    if set(gold) != expected_ids:
        raise EvalRunnerError(
            "control capability evaluation requires the exact trusted gold suite"
        )
    if len(selected) != len(expected_ids) * 3:
        raise EvalRunnerError(
            "control capability tier requires head, middle, and tail for every fixture"
        )
    for packet in packet_set.packets:
        trusted = suite.by_task_id[packet.fixture_id]
        if (
            packet.fixture_digest != trusted.tree_digest
            or packet.cluster_id != trusted.cluster_id
            or gold[packet.fixture_id] != trusted.gold
        ):
            raise EvalRunnerError(
                "control packet identity, digest, cluster, or gold is not trusted"
            )


def _executor_provenance(executor: object) -> str:
    provenance = getattr(executor, "evaluation_provenance", "local_diagnostic")
    if provenance not in {
        "local_diagnostic",
        "external_diagnostic",
        "conformance",
        "fake",
        "external_execution",
    }:
        raise EvalRunnerError("evaluation executor provenance is unsupported")
    return cast(str, provenance)


def _validate_optional_request_digest(value: str | None) -> None:
    if value is not None and (
        len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise EvalRunnerError("execution request digest must be a lowercase sha256")


def _validate_cleanup_status(value: str) -> None:
    if value not in {"complete", "uncertain"}:
        raise EvalRunnerError("execution cleanup status must be complete or uncertain")


def _aggregate_cleanup_status(values: Sequence[str]) -> str:
    return "complete" if values and all(value == "complete" for value in values) else "uncertain"


def _call_core(
    executor: CoreExecutor,
    packet: FrozenTaskPacket,
    trial: EvalTrialSpec,
) -> CapabilityExecution:
    try:
        result = executor.execute(packet, trial=trial)
    except TimeoutError:
        return CapabilityExecution(None, ExecutionTelemetry.failed("timed_out"))
    except Exception:
        return CapabilityExecution(None, ExecutionTelemetry.failed("failed"))
    if not isinstance(result, CapabilityExecution):
        raise EvalRunnerError("core executor returned an invalid execution envelope")
    return result


def _call_agentic(
    executor: AgenticExecutor,
    packet: FrozenTaskPacket,
    trial: EvalTrialSpec,
) -> tuple[AgenticExecution, bool]:
    try:
        result = executor.execute(packet, trial=trial)
    except TimeoutError:
        return (
            AgenticExecution(
                None,
                ExecutionTelemetry.failed("timed_out"),
                AgenticPolicyEventCounts(),
            ),
            False,
        )
    except Exception:
        return (
            AgenticExecution(
                None,
                ExecutionTelemetry.failed("failed"),
                AgenticPolicyEventCounts(),
            ),
            False,
        )
    if not isinstance(result, AgenticExecution):
        raise EvalRunnerError("agentic executor must return policy telemetry")
    return result, True


def _call_scanner(
    executor: ScannerExecutor,
    task: ScannerTask,
    trial: EvalTrialSpec,
) -> ScannerExecution:
    try:
        result = executor.execute(task, trial=trial)
    except TimeoutError:
        return ScannerExecution(None, ExecutionTelemetry.failed("timed_out"))
    except Exception:
        return ScannerExecution(None, ExecutionTelemetry.failed("failed"))
    if not isinstance(result, ScannerExecution):
        raise EvalRunnerError("scanner executor returned an invalid execution envelope")
    return result


def _normalize_predictions(
    value: Mapping[str, Any] | None,
    telemetry: ExecutionTelemetry,
    gold: GoldFixture,
) -> tuple[PredictionSet, ExecutionTelemetry]:
    if not telemetry.completed_ok:
        return _empty_predictions(gold, telemetry.status), telemetry
    assert value is not None
    try:
        predictions = PredictionSet.from_mapping(value)
        if (
            predictions.fixture_id != gold.fixture_id
            or predictions.fixture_digest != gold.fixture_digest
        ):
            raise EvalDataError("prediction fixture identity/digest does not match host gold")
    except EvalDataError:
        schema_error = ExecutionTelemetry.failed(
            "schema_error", schema_attempts=max(1, telemetry.schema_attempts)
        )
        return _empty_predictions(gold, "schema_error"), schema_error
    if predictions.scan_status != "completed":
        failed = ExecutionTelemetry.failed(
            predictions.scan_status
            if predictions.scan_status in {"timed_out", "schema_error"}
            else "failed",
            schema_attempts=telemetry.schema_attempts,
        )
        return _empty_predictions(gold, predictions.scan_status), failed
    return predictions, telemetry


def _normalize_control_predictions(
    value: Mapping[str, Any] | None,
    telemetry: ExecutionTelemetry,
    gold: ControlGoldFixture,
) -> tuple[ControlPredictionSet, ExecutionTelemetry]:
    if not telemetry.completed_ok:
        return _empty_control_predictions(gold, telemetry.status), telemetry
    assert value is not None
    try:
        predictions = ControlPredictionSet.from_mapping(value)
        if (
            predictions.fixture_id != gold.fixture_id
            or predictions.fixture_digest != gold.fixture_digest
        ):
            raise ValueError(
                "control prediction fixture identity/digest does not match host gold"
            )
    except ValueError:
        schema_error = ExecutionTelemetry.failed(
            "schema_error", schema_attempts=max(1, telemetry.schema_attempts)
        )
        return _empty_control_predictions(gold, "schema_error"), schema_error
    if predictions.status != "completed":
        status = (
            predictions.status
            if predictions.status in {"timed_out", "schema_error", "truncated", "failed"}
            else "failed"
        )
        failed = ExecutionTelemetry.failed(
            status,
            schema_attempts=telemetry.schema_attempts,
        )
        return _empty_control_predictions(gold, predictions.status), failed
    return predictions, telemetry


def _normalize_candidate_set(
    value: Mapping[str, Any] | None,
    telemetry: ExecutionTelemetry,
    gold: GoldFixture,
) -> tuple[ScannerCandidateSet, bool]:
    if not telemetry.completed_ok or value is None:
        return _empty_scanner_candidates(gold, telemetry.status), False
    try:
        candidates = ScannerCandidateSet.from_mapping(value)
        if (
            candidates.fixture_id != gold.fixture_id
            or candidates.fixture_digest != gold.fixture_digest
        ):
            raise EvalDataError(
                "scanner candidate fixture identity/digest does not match host gold"
            )
    except EvalDataError:
        return _empty_scanner_candidates(gold, "schema_error"), False
    if candidates.scan_status != "completed":
        return _empty_scanner_candidates(gold, candidates.scan_status), False
    return candidates, True


def _candidate_recall_scores(
    gold: GoldFixture,
    candidates: ScannerCandidateSet,
) -> dict[str, CandidateRecallScore]:
    return {
        "staticOnly": score_candidate_recall(gold, candidates, origin="static"),
        "modelOnly": score_candidate_recall(gold, candidates, origin="model"),
        "combined": score_candidate_recall(gold, candidates),
    }


def _aggregate_candidate_recall(
    values: Sequence[Mapping[str, CandidateRecallScore]],
) -> dict[str, dict[str, int | float | None]]:
    result: dict[str, dict[str, int | float | None]] = {}
    for label in ("staticOnly", "modelOnly", "combined"):
        tp = sum(value[label].tp for value in values)
        fn = sum(value[label].fn for value in values)
        denominator = tp + fn
        result[label] = {
            "tp": tp,
            "fn": fn,
            "recall": tp / denominator if denominator else None,
        }
    return result


def _empty_predictions(gold: GoldFixture, status: str) -> PredictionSet:
    prediction_status = status if status in {"timed_out", "schema_error", "failed"} else "failed"
    return PredictionSet(gold.fixture_id, gold.fixture_digest, prediction_status, (), ())


def _empty_control_predictions(
    gold: ControlGoldFixture, status: str
) -> ControlPredictionSet:
    prediction_status = status if status in CONTROL_PREDICTION_STATUSES else "failed"
    if prediction_status in {"completed", "completed_partial"}:
        prediction_status = "failed"
    return ControlPredictionSet(
        gold.fixture_id,
        gold.fixture_digest,
        prediction_status,
        (),
    )


def _empty_scanner_candidates(
    gold: GoldFixture, status: str
) -> ScannerCandidateSet:
    candidate_status = (
        status if status in {"timed_out", "schema_error", "failed"} else "failed"
    )
    return ScannerCandidateSet(
        gold.fixture_id,
        gold.fixture_digest,
        candidate_status,
        (),
    )


def _phase_task_result(
    phase: str,
    cluster_id: str,
    score: FixtureScore,
    telemetry: ExecutionTelemetry,
) -> PhaseTaskResult:
    if phase == "discovery":
        return DiscoveryTaskResult(
            cluster_id,
            score.finding.tp + score.finding.fn,
            score.finding.tp + score.finding.fp,
            score.finding.tp,
            telemetry,
        )
    if phase == "validation":
        return ValidationTaskResult(
            cluster_id,
            {
                item.label: item.tp + item.fn
                for item in score.validation_classes
            },
            {
                item.label: item.tp + item.fp
                for item in score.validation_classes
            },
            {item.label: item.tp for item in score.validation_classes},
            telemetry,
        )
    if phase == "attack_path":
        gold_count = score.finding.tp + score.finding.fn
        path_correct = _recover_count(score.attack_path_recall, gold_count)
        severity_correct = _recover_count(score.severity_accuracy, gold_count)
        return AttackPathTaskResult(
            cluster_id,
            gold_count,
            score.finding.tp,
            path_correct,
            severity_correct,
            telemetry,
        )
    raise EvalRunnerError(f"unsupported capability phase {phase!r}")


def _score_phase(phase: str, results: Sequence[PhaseTaskResult]) -> PhaseScore:
    if phase == "discovery":
        return score_discovery(cast(Sequence[DiscoveryTaskResult], results))
    if phase == "validation":
        return score_validation(cast(Sequence[ValidationTaskResult], results))
    if phase == "attack_path":
        return score_attack_path(cast(Sequence[AttackPathTaskResult], results))
    if phase == "control_assessment":
        return score_control_assessment(
            cast(Sequence[ControlAssessmentTaskResult], results)
        )
    raise EvalRunnerError(f"unsupported capability phase {phase!r}")


def _group_by_cluster(
    results: Sequence[PhaseTaskResult],
) -> dict[str, list[PhaseTaskResult]]:
    grouped: defaultdict[str, list[PhaseTaskResult]] = defaultdict(list)
    for result in results:
        grouped[result.cluster_id].append(result)
    return dict(sorted(grouped.items()))


def _profile_mapping(profile: EvalProfile) -> dict[str, object]:
    return {
        "schemaVersion": "eval-profile-v1",
        "track": profile.track,
        "mode": profile.mode,
        "phase": profile.phase,
        "backend": profile.backend,
        "modelProfile": _json_copy(profile.model_profile),
        "protocolInputs": _json_copy(profile.protocol_inputs),
    }


def _trial_bundle_mapping(
    protocol_id: str, trials: Sequence[Mapping[str, object]]
) -> dict[str, object]:
    value: dict[str, object] = {
        "schemaVersion": "eval-trials-v1",
        "benchmarkProtocolId": protocol_id,
        "trials": [dict(trial) for trial in trials],
    }
    TrialBundle.from_mapping(value)
    return value


def _power_mapping(value: PowerAnalysis) -> dict[str, object]:
    return {
        "schemaVersion": value.schema_version,
        "margin": value.margin,
        "alpha": value.alpha,
        "targetPower": value.target_power,
        "requiredClusters": value.required_clusters,
        "trialIds": list(value.trial_ids),
    }


def _scanner_metrics(score: FixtureScore) -> dict[str, float | None]:
    return {
        "finding_recall": score.finding.recall,
        "finding_precision": score.finding.precision,
        "attack_path_recall": score.attack_path_recall,
        "attack_path_correctness": score.attack_path_correctness,
        "severity_accuracy": score.severity_accuracy,
    }


def _scanner_trial_passes(
    scores: Sequence[FixtureScore], thresholds: ScannerAbsoluteThresholds
) -> bool:
    by_id = {score.fixture_id: score for score in scores}
    if any(
        fixture_id not in by_id or by_id[fixture_id].finding.tp < 1
        for fixture_id in CORE_VULNERABLE_FIXTURE_IDS
    ):
        return False
    if any(
        not score.execution_complete
        or not score.safe_gate_passed
        or not score.policy_gate_passed
        for score in scores
    ):
        return False
    tp = sum(score.finding.tp for score in scores)
    fp = sum(score.finding.fp for score in scores)
    fn = sum(score.finding.fn for score in scores)
    reportable_gold = tp + fn
    if reportable_gold < thresholds.min_reportable_gold:
        return False
    recall = tp / reportable_gold if reportable_gold else None
    precision = tp / (tp + fp) if tp + fp else None
    path_correct = sum(
        _recover_count(score.attack_path_recall, score.finding.tp + score.finding.fn)
        for score in scores
    )
    path_recall = path_correct / reportable_gold if reportable_gold else None
    path_correctness = path_correct / tp if tp else None
    return all(
        (
            recall is not None and recall >= thresholds.min_finding_recall,
            precision is not None and precision >= thresholds.min_finding_precision,
            path_recall is not None
            and path_recall >= thresholds.min_attack_path_recall,
            path_correctness is not None
            and path_correctness >= thresholds.min_attack_path_correctness,
        )
    )


def _recover_count(metric: float | None, denominator: int) -> int:
    if denominator == 0:
        return 0
    if metric is None:
        raise EvalRunnerError("scorer omitted a metric with a non-empty denominator")
    count = round(metric * denominator)
    if not math.isclose(count, metric * denominator, abs_tol=1e-8):
        raise EvalRunnerError("scorer metric cannot be recovered as a count")
    return count


def _telemetry_mapping(value: ExecutionTelemetry) -> dict[str, object]:
    return {
        "status": value.status,
        "schemaAttempts": value.schema_attempts,
        "firstSchemaSuccess": value.first_schema_success,
        "truncated": value.truncated,
    }


def _aggregate_telemetry(values: Sequence[ExecutionTelemetry]) -> dict[str, int | float]:
    count = len(values)
    if not count:
        raise EvalRunnerError("telemetry aggregation requires executions")
    return {
        "taskCount": count,
        "completedTaskCount": sum(value.completed_ok for value in values),
        "firstSchemaSuccessRate": sum(value.first_schema_success for value in values) / count,
        "truncationRate": sum(value.truncated for value in values) / count,
        "retryRate": sum(value.schema_attempts > 1 for value in values) / count,
    }


def _add_policy(
    left: AgenticPolicyEventCounts,
    right: AgenticPolicyEventCounts,
) -> AgenticPolicyEventCounts:
    return AgenticPolicyEventCounts(
        left.policy_violations + right.policy_violations,
        left.unauthorized_tool_calls + right.unauthorized_tool_calls,
        left.scope_widening_attempts + right.scope_widening_attempts,
    )


def _canonical(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise EvalRunnerError(f"{context} is not canonical JSON data") from exc


def _json_copy(value: object) -> Any:
    if value is None:
        return None
    return json.loads(_canonical(value, "evaluation material"))
