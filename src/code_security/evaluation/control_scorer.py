from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, cast

from code_security.domain.models import require_sha256

CONTROL_GOLD_SCHEMA_VERSION: Final = "control-gold-v1"
CONTROL_PREDICTION_SCHEMA_VERSION: Final = "control-prediction-v1"
CONTROL_ABSOLUTE_THRESHOLDS_SCHEMA_VERSION: Final = (
    "control-absolute-thresholds-v1"
)
CONTROL_REQUIRED_GROUPS: Final = (
    "authorization",
    "session-jwt",
    "csrf",
    "file-transfer",
    "sensitive-data",
    "tls",
)
CONTROL_ASSESSMENT_MODES: Final = frozenset(
    {"static", "model", "hybrid", "manual_evidence"}
)
CONTROL_DISPOSITIONS: Final = frozenset(
    {"met", "violated", "not_applicable", "needs_follow_up", "not_assessed"}
)
CONTROL_PREDICTION_STATUSES: Final = frozenset(
    {
        "completed",
        "completed_partial",
        "failed",
        "timed_out",
        "schema_error",
        "truncated",
        "policy_failure",
        "empty_output",
    }
)
_COMPLETED_STATUSES: Final = frozenset({"completed"})
_DETERMINATE_DISPOSITIONS: Final = frozenset(
    {"met", "violated", "not_applicable"}
)
_CONTROL_ID = re.compile(r"(?:AC|SE|API|TX|DP|FS|TR|MB)-[0-9]{3}\Z")


class ControlEvalDataError(ValueError):
    """A versioned control-evaluation input is malformed or inconsistent."""


@dataclass(frozen=True, slots=True)
class ExpectedControlAssessment:
    control_id: str
    assessment_mode: str
    disposition: str


@dataclass(frozen=True, slots=True)
class PredictedControlAssessment:
    control_id: str
    disposition: str


@dataclass(frozen=True, slots=True)
class ControlGoldFixture:
    fixture_id: str
    fixture_digest: str
    safe: bool
    group: str
    expected_violated_controls: tuple[str, ...]
    expected_assessments: tuple[ExpectedControlAssessment, ...]
    schema_version: str = CONTROL_GOLD_SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ControlGoldFixture:
        _strict_keys(
            value,
            {
                "schemaVersion",
                "fixtureId",
                "fixtureDigest",
                "safe",
                "group",
                "expectedViolatedControls",
                "expectedAssessments",
            },
            "control gold fixture",
        )
        if value.get("schemaVersion") != CONTROL_GOLD_SCHEMA_VERSION:
            raise ControlEvalDataError(
                "control gold fixture schemaVersion must be "
                f"{CONTROL_GOLD_SCHEMA_VERSION!r}"
            )
        fixture_id = _text(value.get("fixtureId"), "control gold fixture.fixtureId")
        fixture_digest = _digest(
            value.get("fixtureDigest"), "control gold fixture.fixtureDigest"
        )
        safe = value.get("safe")
        if not isinstance(safe, bool):
            raise ControlEvalDataError("control gold fixture.safe must be a boolean")
        group = _choice(
            value.get("group"), CONTROL_REQUIRED_GROUPS, "control gold fixture.group"
        )
        raw_expected = _array(
            value.get("expectedAssessments"),
            "control gold fixture.expectedAssessments",
        )
        if not raw_expected:
            raise ControlEvalDataError(
                "control gold fixture.expectedAssessments must not be empty"
            )
        expected = tuple(
            _expected_assessment(item, index) for index, item in enumerate(raw_expected)
        )
        _require_sorted_unique(
            tuple(item.control_id for item in expected),
            "control gold fixture expectedAssessments",
        )
        raw_violated = _array(
            value.get("expectedViolatedControls"),
            "control gold fixture.expectedViolatedControls",
        )
        violated = tuple(
            _control_id(item, f"expectedViolatedControls[{index}]")
            for index, item in enumerate(raw_violated)
        )
        _require_sorted_unique(
            violated,
            "control gold fixture expectedViolatedControls",
        )
        projected_violated = tuple(
            item.control_id for item in expected if item.disposition == "violated"
        )
        if violated != projected_violated:
            raise ControlEvalDataError(
                "control gold expectedViolatedControls must exactly match violated "
                "expectedAssessments"
            )
        if safe and violated:
            raise ControlEvalDataError(
                "safe control gold fixture cannot expect violated controls"
            )
        return cls(
            fixture_id,
            fixture_digest,
            safe,
            group,
            violated,
            expected,
        )

    @property
    def automatic_assessments(self) -> tuple[ExpectedControlAssessment, ...]:
        return tuple(
            assessment
            for assessment in self.expected_assessments
            if assessment.assessment_mode != "manual_evidence"
        )

    @property
    def manual_assessments(self) -> tuple[ExpectedControlAssessment, ...]:
        return tuple(
            assessment
            for assessment in self.expected_assessments
            if assessment.assessment_mode == "manual_evidence"
        )

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": self.schema_version,
            "fixtureId": self.fixture_id,
            "fixtureDigest": self.fixture_digest,
            "safe": self.safe,
            "group": self.group,
            "expectedViolatedControls": list(self.expected_violated_controls),
            "expectedAssessments": [
                {
                    "controlId": assessment.control_id,
                    "assessmentMode": assessment.assessment_mode,
                    "disposition": assessment.disposition,
                }
                for assessment in self.expected_assessments
            ],
        }


@dataclass(frozen=True, slots=True)
class ControlPredictionSet:
    fixture_id: str
    fixture_digest: str
    status: str
    assessments: tuple[PredictedControlAssessment, ...]
    schema_version: str = CONTROL_PREDICTION_SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ControlPredictionSet:
        _strict_keys(
            value,
            {"schemaVersion", "fixtureId", "fixtureDigest", "status", "assessments"},
            "control prediction set",
        )
        if value.get("schemaVersion") != CONTROL_PREDICTION_SCHEMA_VERSION:
            raise ControlEvalDataError(
                "control prediction set schemaVersion must be "
                f"{CONTROL_PREDICTION_SCHEMA_VERSION!r}"
            )
        fixture_id = _text(
            value.get("fixtureId"), "control prediction set.fixtureId"
        )
        fixture_digest = _digest(
            value.get("fixtureDigest"), "control prediction set.fixtureDigest"
        )
        status = _choice(
            value.get("status"),
            tuple(sorted(CONTROL_PREDICTION_STATUSES)),
            "control prediction set.status",
        )
        raw_assessments = _array(
            value.get("assessments"), "control prediction set.assessments"
        )
        assessments = tuple(
            _predicted_assessment(item, index)
            for index, item in enumerate(raw_assessments)
        )
        _require_sorted_unique(
            tuple(item.control_id for item in assessments),
            "control prediction set assessments",
        )
        if status not in _COMPLETED_STATUSES and assessments:
            raise ControlEvalDataError(
                "failed control prediction set cannot contain assessments"
            )
        return cls(fixture_id, fixture_digest, status, assessments)

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": self.schema_version,
            "fixtureId": self.fixture_id,
            "fixtureDigest": self.fixture_digest,
            "status": self.status,
            "assessments": [
                {
                    "controlId": assessment.control_id,
                    "disposition": assessment.disposition,
                }
                for assessment in self.assessments
            ],
        }


@dataclass(frozen=True, slots=True)
class ControlFixtureScore:
    fixture_id: str
    group: str
    violation_true_positives: int
    violation_false_negatives: int
    safe_true_negatives: int
    safe_false_positives: int
    determinate_expected: int
    determinate_actual: int
    group_detected: bool
    manual_assessments_legal: bool
    execution_complete: bool


@dataclass(frozen=True, slots=True)
class ControlAbsoluteThresholds:
    min_violation_recall: float = 0.85
    min_safe_specificity: float = 0.90
    min_automated_determinacy: float = 0.90
    required_groups: tuple[str, ...] = CONTROL_REQUIRED_GROUPS
    schema_version: str = field(
        default=CONTROL_ABSOLUTE_THRESHOLDS_SCHEMA_VERSION,
        init=False,
    )

    def __post_init__(self) -> None:
        for name, value in (
            ("min_violation_recall", self.min_violation_recall),
            ("min_safe_specificity", self.min_safe_specificity),
            ("min_automated_determinacy", self.min_automated_determinacy),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not 0 <= value <= 1
            ):
                raise ValueError(f"{name} must be a finite probability")
        if self.required_groups != CONTROL_REQUIRED_GROUPS:
            raise ValueError("required_groups must equal the frozen control groups")

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": self.schema_version,
            "minimumViolationRecall": self.min_violation_recall,
            "minimumSafeSpecificity": self.min_safe_specificity,
            "minimumAutomatedDeterminacy": self.min_automated_determinacy,
            "requiredGroups": list(self.required_groups),
        }


@dataclass(frozen=True, slots=True)
class ControlAggregateScore:
    violation_true_positives: int
    violation_false_negatives: int
    safe_true_negatives: int
    safe_false_positives: int
    determinate_expected: int
    determinate_actual: int
    detected_groups: tuple[str, ...]
    manual_assessments_legal: bool

    @property
    def violation_recall(self) -> float | None:
        denominator = self.violation_true_positives + self.violation_false_negatives
        return self.violation_true_positives / denominator if denominator else None

    @property
    def safe_specificity(self) -> float | None:
        denominator = self.safe_true_negatives + self.safe_false_positives
        return self.safe_true_negatives / denominator if denominator else None

    @property
    def automated_determinacy(self) -> float | None:
        return (
            self.determinate_actual / self.determinate_expected
            if self.determinate_expected
            else None
        )

    def absolute_gates_pass(
        self, thresholds: ControlAbsoluteThresholds | None = None
    ) -> bool:
        gates = ControlAbsoluteThresholds() if thresholds is None else thresholds
        return (
            self.violation_recall is not None
            and self.violation_recall >= gates.min_violation_recall
            and self.safe_specificity is not None
            and self.safe_specificity >= gates.min_safe_specificity
            and self.automated_determinacy is not None
            and self.automated_determinacy >= gates.min_automated_determinacy
            and self.manual_assessments_legal
            and tuple(self.detected_groups) == gates.required_groups
        )

    def to_mapping(self) -> dict[str, object]:
        return {
            "violationTruePositives": self.violation_true_positives,
            "violationFalseNegatives": self.violation_false_negatives,
            "violationRecall": self.violation_recall,
            "safeTrueNegatives": self.safe_true_negatives,
            "safeFalsePositives": self.safe_false_positives,
            "safeSpecificity": self.safe_specificity,
            "determinateExpected": self.determinate_expected,
            "determinateActual": self.determinate_actual,
            "automatedDeterminacy": self.automated_determinacy,
            "detectedGroups": list(self.detected_groups),
            "manualAssessmentsLegal": self.manual_assessments_legal,
            "absolutePassed": self.absolute_gates_pass(),
        }


def score_control_fixture(
    gold: ControlGoldFixture,
    predictions: ControlPredictionSet,
) -> ControlFixtureScore:
    if (
        gold.fixture_id != predictions.fixture_id
        or gold.fixture_digest != predictions.fixture_digest
    ):
        raise ControlEvalDataError(
            "control gold and prediction fixture identity/digest differ"
        )
    execution_complete = predictions.status in _COMPLETED_STATUSES
    predicted = {item.control_id: item.disposition for item in predictions.assessments}
    expected_ids = {item.control_id for item in gold.expected_assessments}
    expected_violated = set(gold.expected_violated_controls)
    predicted_violated = {
        control_id
        for control_id, disposition in predicted.items()
        if disposition == "violated"
    }
    violation_tp = len(expected_violated & predicted_violated) if execution_complete else 0
    violation_fn = len(expected_violated) - violation_tp
    safe_passed = gold.safe and execution_complete and not predicted_violated
    determinate_actual = (
        sum(
            predicted.get(item.control_id) in _DETERMINATE_DISPOSITIONS
            for item in gold.automatic_assessments
        )
        if execution_complete
        else 0
    )
    manual_legal = not (set(predicted) - expected_ids)
    if manual_legal:
        manual_legal = all(
            predicted.get(item.control_id) == "not_assessed"
            for item in gold.manual_assessments
        ) and all(
            predicted.get(item.control_id) != "not_assessed"
            for item in gold.automatic_assessments
            if item.control_id in predicted
        )
    return ControlFixtureScore(
        fixture_id=gold.fixture_id,
        group=gold.group,
        violation_true_positives=violation_tp,
        violation_false_negatives=violation_fn,
        safe_true_negatives=int(safe_passed),
        safe_false_positives=int(gold.safe and not safe_passed),
        determinate_expected=len(gold.automatic_assessments),
        determinate_actual=determinate_actual,
        group_detected=bool(expected_violated) and violation_fn == 0,
        manual_assessments_legal=manual_legal,
        execution_complete=execution_complete,
    )


def aggregate_control_scores(
    scores: Sequence[ControlFixtureScore],
) -> ControlAggregateScore:
    detected = {
        score.group
        for score in scores
        if score.group_detected and score.group in CONTROL_REQUIRED_GROUPS
    }
    return ControlAggregateScore(
        sum(score.violation_true_positives for score in scores),
        sum(score.violation_false_negatives for score in scores),
        sum(score.safe_true_negatives for score in scores),
        sum(score.safe_false_positives for score in scores),
        sum(score.determinate_expected for score in scores),
        sum(score.determinate_actual for score in scores),
        tuple(group for group in CONTROL_REQUIRED_GROUPS if group in detected),
        all(score.manual_assessments_legal for score in scores),
    )


def _expected_assessment(value: object, index: int) -> ExpectedControlAssessment:
    context = f"expectedAssessments[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(
        mapping,
        {"controlId", "assessmentMode", "disposition"},
        context,
    )
    control_id = _control_id(mapping.get("controlId"), f"{context}.controlId")
    mode = _choice(
        mapping.get("assessmentMode"),
        tuple(sorted(CONTROL_ASSESSMENT_MODES)),
        f"{context}.assessmentMode",
    )
    disposition = _choice(
        mapping.get("disposition"),
        tuple(sorted(CONTROL_DISPOSITIONS)),
        f"{context}.disposition",
    )
    if mode == "manual_evidence" and disposition != "not_assessed":
        raise ControlEvalDataError(
            f"{context} manual_evidence disposition must be not_assessed"
        )
    if mode != "manual_evidence" and disposition == "not_assessed":
        raise ControlEvalDataError(
            f"{context} automatic disposition cannot be not_assessed"
        )
    return ExpectedControlAssessment(control_id, mode, disposition)


def _predicted_assessment(value: object, index: int) -> PredictedControlAssessment:
    context = f"assessments[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(mapping, {"controlId", "disposition"}, context)
    return PredictedControlAssessment(
        _control_id(mapping.get("controlId"), f"{context}.controlId"),
        _choice(
            mapping.get("disposition"),
            tuple(sorted(CONTROL_DISPOSITIONS)),
            f"{context}.disposition",
        ),
    )


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ControlEvalDataError(f"{context} must be an object")
    return cast(Mapping[str, Any], value)


def _array(value: object, context: str) -> list[object]:
    if not isinstance(value, list):
        raise ControlEvalDataError(f"{context} must be an array")
    return cast(list[object], value)


def _strict_keys(value: Mapping[str, Any], required: set[str], context: str) -> None:
    keys = {str(key) for key in value}
    missing = required - keys
    unknown = keys - required
    if missing or unknown:
        raise ControlEvalDataError(
            f"{context} has invalid fields: missing={sorted(missing)}, "
            f"unknown={sorted(unknown)}"
        )


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ControlEvalDataError(f"{context} must be non-empty text")
    text = value.strip()
    if text != value or any(ord(character) < 32 or ord(character) == 127 for character in text):
        raise ControlEvalDataError(f"{context} must be canonical text")
    return text


def _choice(value: object, allowed: Sequence[str], context: str) -> str:
    text = _text(value, context)
    if text not in allowed:
        raise ControlEvalDataError(f"{context} is invalid")
    return text


def _digest(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise ControlEvalDataError(f"{context} must be a sha256 digest")
    try:
        return require_sha256(value)
    except (TypeError, ValueError) as exc:
        raise ControlEvalDataError(f"{context} must be a sha256 digest") from exc


def _control_id(value: object, context: str) -> str:
    text = _text(value, context)
    if _CONTROL_ID.fullmatch(text) is None:
        raise ControlEvalDataError(f"{context} must be a canonical Control ID")
    return text


def _require_sorted_unique(values: tuple[str, ...], context: str) -> None:
    if values != tuple(sorted(set(values))):
        raise ControlEvalDataError(f"{context} must be sorted and unique")
