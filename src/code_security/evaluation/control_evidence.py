from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, cast

from .control_scorer import (
    ControlAggregateScore,
    ControlEvalDataError,
    ControlPredictionSet,
    aggregate_control_scores,
    score_control_fixture,
)
from .control_suite import (
    ControlQualificationSuite,
    load_bundled_control_qualification_suite,
)
from .phase_scorer import ExecutionTelemetry, PhaseScorerError
from .task_packets import (
    CONTEXT_BUDGET_TIERS,
    EVIDENCE_PLACEMENTS,
    MIN_NEAR_TIER_PERCENT,
    MIN_RESERVED_COMPLETION_TOKENS,
    TOKEN_ESTIMATOR_DIGEST,
    TOKEN_ESTIMATOR_ID,
)

CONTROL_EVIDENCE_SCHEMA_VERSION: Final = "control-evidence-v1"
CONTROL_EVIDENCE_PROVENANCES: Final = frozenset(
    {
        "local_diagnostic",
        "external_diagnostic",
        "conformance",
        "fake",
        "external_execution",  # legacy diagnostic evidence; never authorizing
    }
)
_REQUEST_DIGEST_PROVENANCES: Final = frozenset(
    {"external_diagnostic", "external_execution"}
)


class ControlEvidenceError(ValueError):
    """Sealed control evidence is incomplete or not bound to the trust root."""


@dataclass(frozen=True, slots=True)
class ControlEvidenceRow:
    task_id: str
    cluster_id: str
    tree_digest: str
    prediction: ControlPredictionSet
    execution: ExecutionTelemetry
    request_digest: str | None
    cleanup_status: str
    packet_id: str | None = None
    packet_digest: str | None = None
    evidence_placement: str | None = None
    estimated_input_tokens: int | None = None
    context_tokens: int | None = None
    evidence_offset_tokens: int | None = None
    evidence_tokens: int | None = None

    @property
    def key(self) -> tuple[str, ...]:
        if self.packet_id is None:
            return (self.task_id,)
        return (self.task_id, self.evidence_placement or "")

    def to_mapping(self) -> dict[str, object]:
        value: dict[str, object] = {
            "taskId": self.task_id,
            "clusterId": self.cluster_id,
            "treeDigest": self.tree_digest,
            "execution": {
                "status": self.execution.status,
                "schemaAttempts": self.execution.schema_attempts,
                "firstSchemaSuccess": self.execution.first_schema_success,
                "truncated": self.execution.truncated,
            },
            "prediction": self.prediction.to_mapping(),
            "requestDigest": self.request_digest,
            "cleanupStatus": self.cleanup_status,
        }
        if self.packet_id is not None:
            value.update(
                {
                    "packetId": self.packet_id,
                    "packetDigest": self.packet_digest,
                    "evidencePlacement": self.evidence_placement,
                    "estimatedInputTokens": self.estimated_input_tokens,
                    "tokenEstimatorId": TOKEN_ESTIMATOR_ID,
                    "tokenEstimatorDigest": TOKEN_ESTIMATOR_DIGEST,
                    "contextTokens": self.context_tokens,
                    "evidenceOffsetTokens": self.evidence_offset_tokens,
                    "evidenceTokens": self.evidence_tokens,
                }
            )
        return value


@dataclass(frozen=True, slots=True)
class ControlEvidenceTrial:
    trial_id: str
    seed: int
    rows: tuple[ControlEvidenceRow, ...]
    score: ControlAggregateScore

    def to_mapping(self) -> dict[str, object]:
        return {
            "trialId": self.trial_id,
            "seed": self.seed,
            "rows": [row.to_mapping() for row in self.rows],
        }


@dataclass(frozen=True, slots=True)
class ControlEvidenceSet:
    target: str
    phase: str
    budget_tier: int | None
    suite_digest: str
    corpus_digest: str
    gold_digest: str
    scorer_digest: str
    packet_policy_digest: str
    packet_set_digest: str | None
    provenance: str
    trials: tuple[ControlEvidenceTrial, ...]
    score: ControlAggregateScore
    schema_version: str = CONTROL_EVIDENCE_SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ControlEvidenceSet:
        _exact_keys(
            value,
            {
                "schemaVersion",
                "target",
                "phase",
                "budgetTier",
                "suiteDigest",
                "corpusDigest",
                "goldDigest",
                "scorerDigest",
                "packetPolicyDigest",
                "packetSetDigest",
                "provenance",
                "trials",
            },
            "control evidence",
        )
        if value.get("schemaVersion") != CONTROL_EVIDENCE_SCHEMA_VERSION:
            raise ControlEvidenceError("control evidence schemaVersion is unsupported")
        suite = load_bundled_control_qualification_suite()
        _require_trust_digests(value, suite)
        target = _choice(value.get("target"), ("scanner", "capability"), "target")
        if target == "scanner":
            phase = _choice(value.get("phase"), ("full",), "phase")
            if value.get("budgetTier") is not None:
                raise ControlEvidenceError("scanner control evidence budgetTier must be null")
            budget_tier: int | None = None
            if value.get("packetSetDigest") is not None:
                raise ControlEvidenceError(
                    "scanner control evidence packetSetDigest must be null"
                )
            packet_set_digest: str | None = None
        else:
            phase = _choice(
                value.get("phase"), ("control_assessment",), "phase"
            )
            budget_tier = _integer(value.get("budgetTier"), "budgetTier")
            if budget_tier not in CONTEXT_BUDGET_TIERS:
                raise ControlEvidenceError("capability control evidence tier is not frozen")
            packet_set_digest = _digest(
                value.get("packetSetDigest"), "packetSetDigest"
            )
            if packet_set_digest != suite.trusted_packet_set_digest:
                raise ControlEvidenceError(
                    "capability control evidence packet set is not trusted"
                )
        provenance = _choice(
            value.get("provenance"),
            tuple(sorted(CONTROL_EVIDENCE_PROVENANCES)),
            "provenance",
        )
        raw_trials = value.get("trials")
        if not isinstance(raw_trials, list) or len(raw_trials) != 3:
            raise ControlEvidenceError(
                "control evidence requires exactly three trials"
            )
        trials = tuple(
            _parse_trial(
                item,
                index,
                suite=suite,
                target=target,
                budget_tier=budget_tier,
                provenance=provenance,
            )
            for index, item in enumerate(raw_trials)
        )
        identities = tuple((trial.trial_id, trial.seed) for trial in trials)
        if len(set(identities)) != 3 or tuple(sorted(identities)) != identities:
            raise ControlEvidenceError(
                "control evidence trial identities must be unique and sorted"
            )
        aggregate = aggregate_control_scores(
            tuple(
                score_control_fixture(
                    suite.by_task_id[row.task_id].gold, row.prediction
                )
                for trial in trials
                for row in trial.rows
            )
        )
        return cls(
            target,
            phase,
            budget_tier,
            suite.suite_digest,
            suite.corpus_digest,
            suite.gold_digest,
            suite.scorer_digest,
            suite.packet_policy_digest,
            packet_set_digest,
            provenance,
            trials,
            aggregate,
        )

    @property
    def authorizing_provenance(self) -> bool:
        return False

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": self.schema_version,
            "target": self.target,
            "phase": self.phase,
            "budgetTier": self.budget_tier,
            "suiteDigest": self.suite_digest,
            "corpusDigest": self.corpus_digest,
            "goldDigest": self.gold_digest,
            "scorerDigest": self.scorer_digest,
            "packetPolicyDigest": self.packet_policy_digest,
            "packetSetDigest": self.packet_set_digest,
            "provenance": self.provenance,
            "trials": [trial.to_mapping() for trial in self.trials],
        }


def _parse_trial(
    value: object,
    index: int,
    *,
    suite: ControlQualificationSuite,
    target: str,
    budget_tier: int | None,
    provenance: str,
) -> ControlEvidenceTrial:
    context = f"trials[{index}]"
    trial = _mapping(value, context)
    _exact_keys(trial, {"trialId", "seed", "rows"}, context)
    trial_id = _text(trial.get("trialId"), f"{context}.trialId")
    seed = _integer(trial.get("seed"), f"{context}.seed", allow_negative=True)
    raw_rows = trial.get("rows")
    expected_count = 24 if target == "scanner" else 72
    if not isinstance(raw_rows, list) or len(raw_rows) != expected_count:
        raise ControlEvidenceError(
            f"{context} must contain exactly {expected_count} control evidence rows"
        )
    rows = tuple(
        _parse_row(
            item,
            row_index,
            suite=suite,
            target=target,
            budget_tier=budget_tier,
            provenance=provenance,
        )
        for row_index, item in enumerate(raw_rows)
    )
    keys = tuple(row.key for row in rows)
    if len(set(keys)) != len(keys):
        raise ControlEvidenceError(f"{context} contains duplicate control evidence rows")
    expected_keys = (
        {(fixture.task_id,) for fixture in suite.fixtures}
        if target == "scanner"
        else {
            (fixture.task_id, placement)
            for fixture in suite.fixtures
            for placement in EVIDENCE_PLACEMENTS
        }
    )
    missing = sorted(expected_keys - set(keys))
    unknown = sorted(set(keys) - expected_keys)
    if missing or unknown:
        raise ControlEvidenceError(
            f"{context} has unknown or missing trusted tasks: "
            f"missing={missing}, unknown={unknown}"
        )
    scores = tuple(
        score_control_fixture(suite.by_task_id[row.task_id].gold, row.prediction)
        for row in rows
    )
    return ControlEvidenceTrial(trial_id, seed, rows, aggregate_control_scores(scores))


def _parse_row(
    value: object,
    index: int,
    *,
    suite: ControlQualificationSuite,
    target: str,
    budget_tier: int | None,
    provenance: str,
) -> ControlEvidenceRow:
    context = f"control evidence rows[{index}]"
    row = _mapping(value, context)
    base_keys = {
        "taskId",
        "clusterId",
        "treeDigest",
        "execution",
        "prediction",
        "requestDigest",
    }
    packet_keys = {
        "packetId",
        "packetDigest",
        "evidencePlacement",
        "estimatedInputTokens",
        "tokenEstimatorId",
        "tokenEstimatorDigest",
        "contextTokens",
        "evidenceOffsetTokens",
        "evidenceTokens",
    }
    expected_keys = base_keys | (packet_keys if target == "capability" else set())
    if "cleanupStatus" in row:
        expected_keys.add("cleanupStatus")
    _exact_keys(row, expected_keys, context)
    task_id = _text(row.get("taskId"), f"{context}.taskId")
    trusted = suite.by_task_id.get(task_id)
    if trusted is None:
        raise ControlEvidenceError(f"{context} contains unknown trusted task")
    cluster_id = _text(row.get("clusterId"), f"{context}.clusterId")
    if cluster_id != trusted.cluster_id:
        raise ControlEvidenceError(f"{context} cluster identity mismatch")
    tree_digest = _digest(row.get("treeDigest"), f"{context}.treeDigest")
    if tree_digest != trusted.tree_digest:
        raise ControlEvidenceError(f"{context} tree digest mismatch")
    execution = _execution(row.get("execution"), f"{context}.execution")
    raw_request_digest = row.get("requestDigest")
    request_digest = (
        None
        if raw_request_digest is None
        else _digest(raw_request_digest, f"{context}.requestDigest")
    )
    if provenance in _REQUEST_DIGEST_PROVENANCES and request_digest is None:
        raise ControlEvidenceError(
            f"{context} external execution requires a request digest binding"
        )
    cleanup_status = row.get("cleanupStatus", "uncertain")
    if cleanup_status not in {"complete", "uncertain"}:
        raise ControlEvidenceError(f"{context}.cleanupStatus is invalid")
    try:
        prediction = ControlPredictionSet.from_mapping(
            _mapping(row.get("prediction"), f"{context}.prediction")
        )
        if (
            prediction.fixture_id != task_id
            or prediction.fixture_digest != tree_digest
        ):
            raise ControlEvidenceError(
                f"{context} prediction identity or digest mismatch"
            )
        expected_ids = {
            assessment.control_id for assessment in trusted.gold.expected_assessments
        }
        predicted_ids = {
            assessment.control_id for assessment in prediction.assessments
        }
        if not predicted_ids <= expected_ids:
            raise ControlEvidenceError(
                f"{context} prediction contains an unknown control"
            )
    except ControlEvalDataError as exc:
        raise ControlEvidenceError(f"{context} prediction is invalid: {exc}") from exc
    if execution.completed_ok != (prediction.status == "completed"):
        raise ControlEvidenceError(
            f"{context} execution and prediction status are inconsistent"
        )
    if target == "scanner":
        return ControlEvidenceRow(
            task_id,
            cluster_id,
            tree_digest,
            prediction,
            execution,
            request_digest,
            cleanup_status,
        )
    packet_id = _text(row.get("packetId"), f"{context}.packetId")
    packet_digest = _digest(row.get("packetDigest"), f"{context}.packetDigest")
    placement = _choice(
        row.get("evidencePlacement"), EVIDENCE_PLACEMENTS, f"{context}.placement"
    )
    estimated = _integer(
        row.get("estimatedInputTokens"), f"{context}.estimatedInputTokens"
    )
    if row.get("tokenEstimatorId") != TOKEN_ESTIMATOR_ID:
        raise ControlEvidenceError(f"{context} token estimator identity mismatch")
    if row.get("tokenEstimatorDigest") != TOKEN_ESTIMATOR_DIGEST:
        raise ControlEvidenceError(f"{context} token estimator digest mismatch")
    context_tokens = _integer(row.get("contextTokens"), f"{context}.contextTokens")
    evidence_offset = _integer(
        row.get("evidenceOffsetTokens"),
        f"{context}.evidenceOffsetTokens",
        allow_zero=True,
    )
    evidence_tokens = _integer(
        row.get("evidenceTokens"), f"{context}.evidenceTokens"
    )
    assert budget_tier is not None
    usable = budget_tier - MIN_RESERVED_COMPLETION_TOKENS
    minimum = (usable * MIN_NEAR_TIER_PERCENT + 99) // 100
    if not minimum <= estimated <= usable:
        raise ControlEvidenceError(f"{context} packet is not near its frozen tier")
    if evidence_offset + evidence_tokens > context_tokens:
        raise ControlEvidenceError(f"{context} evidence token offset is outside context")
    midpoint_times_ten = (evidence_offset * 2 + evidence_tokens) * 5
    placement_matches = (
        placement == "head" and midpoint_times_ten <= context_tokens * 2
    ) or (
        placement == "middle"
        and context_tokens * 4 <= midpoint_times_ten <= context_tokens * 6
    ) or (
        placement == "tail" and midpoint_times_ten >= context_tokens * 8
    )
    if not placement_matches:
        raise ControlEvidenceError(f"{context} evidence placement is mislabeled")
    trusted_packet = suite.trusted_packets_by_key.get(
        (task_id, "control_assessment", budget_tier, placement)
    )
    if trusted_packet is None or (
        packet_id != trusted_packet.packet_id
        or packet_digest != trusted_packet.packet_digest
        or estimated != trusted_packet.estimated_input_tokens
        or context_tokens != trusted_packet.context_tokens
        or evidence_offset != trusted_packet.evidence_offset_tokens
        or evidence_tokens != trusted_packet.evidence_tokens
    ):
        raise ControlEvidenceError(
            f"{context} does not match the trusted packet manifest"
        )
    return ControlEvidenceRow(
        task_id,
        cluster_id,
        tree_digest,
        prediction,
        execution,
        request_digest,
        cleanup_status,
        packet_id,
        packet_digest,
        placement,
        estimated,
        context_tokens,
        evidence_offset,
        evidence_tokens,
    )


def _require_trust_digests(
    value: Mapping[str, Any], suite: ControlQualificationSuite
) -> None:
    expected = {
        "suiteDigest": suite.suite_digest,
        "corpusDigest": suite.corpus_digest,
        "goldDigest": suite.gold_digest,
        "scorerDigest": suite.scorer_digest,
        "packetPolicyDigest": suite.packet_policy_digest,
    }
    for name, digest in expected.items():
        if _digest(value.get(name), name) != digest:
            raise ControlEvidenceError(f"control evidence {name} is not trusted")


def _execution(value: object, context: str) -> ExecutionTelemetry:
    mapping = _mapping(value, context)
    _exact_keys(
        mapping,
        {"status", "schemaAttempts", "firstSchemaSuccess", "truncated"},
        context,
    )
    first = mapping.get("firstSchemaSuccess")
    truncated = mapping.get("truncated")
    if not isinstance(first, bool) or not isinstance(truncated, bool):
        raise ControlEvidenceError(f"{context} booleans are invalid")
    try:
        return ExecutionTelemetry(
            _text(mapping.get("status"), f"{context}.status"),
            _integer(mapping.get("schemaAttempts"), f"{context}.schemaAttempts", allow_zero=True),
            first,
            truncated,
        )
    except PhaseScorerError as exc:
        raise ControlEvidenceError(f"{context} is invalid: {exc}") from exc


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ControlEvidenceError(f"{context} must be an object")
    return cast(Mapping[str, Any], value)


def _exact_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    actual = {str(key) for key in value}
    if actual != expected:
        raise ControlEvidenceError(
            f"{context} has invalid fields: expected={sorted(expected)}, actual={sorted(actual)}"
        )


def _choice(value: object, choices: tuple[str, ...], context: str) -> str:
    text = _text(value, context)
    if text not in choices:
        raise ControlEvidenceError(f"{context} must be one of {list(choices)}")
    return text


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ControlEvidenceError(f"{context} must be canonical non-empty text")
    return value


def _digest(value: object, context: str) -> str:
    text = _text(value, context)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise ControlEvidenceError(f"{context} must be a lowercase sha256 digest")
    return text


def _integer(
    value: object,
    context: str,
    *,
    allow_zero: bool = False,
    allow_negative: bool = False,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ControlEvidenceError(f"{context} must be an integer")
    if not allow_negative and (value < 0 if allow_zero else value <= 0):
        raise ControlEvidenceError(f"{context} must be positive")
    return value
