from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from statistics import fmean
from types import MappingProxyType
from typing import Final, TypeVar

from .control_scorer import ControlFixtureScore, aggregate_control_scores
from .scorer import VALIDATION_LABELS, BinaryMetrics

EXECUTION_STATUSES: Final = frozenset(
    {"completed", "timed_out", "schema_error", "truncated", "failed"}
)


class PhaseScorerError(ValueError):
    """A phase result cannot be scored without corrupting its denominator."""


@dataclass(frozen=True, slots=True)
class ExecutionTelemetry:
    status: str
    schema_attempts: int
    first_schema_success: bool
    truncated: bool

    def __post_init__(self) -> None:
        if self.status not in EXECUTION_STATUSES:
            raise PhaseScorerError(f"invalid execution status {self.status!r}")
        _non_negative("schema_attempts", self.schema_attempts)
        if self.status == "completed" and self.schema_attempts < 1:
            raise PhaseScorerError("completed execution requires a schema attempt")
        if self.first_schema_success and self.schema_attempts != 1:
            raise PhaseScorerError(
                "first_schema_success requires exactly one schema attempt"
            )
        if self.status == "truncated" and not self.truncated:
            raise PhaseScorerError("truncated status must set truncated=true")

    @property
    def completed_ok(self) -> bool:
        return self.status == "completed"

    @classmethod
    def completed(
        cls,
        *,
        schema_attempts: int = 1,
        first_schema_success: bool | None = None,
    ) -> ExecutionTelemetry:
        return cls(
            "completed",
            schema_attempts,
            schema_attempts == 1 if first_schema_success is None else first_schema_success,
            False,
        )

    @classmethod
    def failed(
        cls,
        status: str,
        *,
        schema_attempts: int = 0,
        truncated: bool | None = None,
    ) -> ExecutionTelemetry:
        if status == "completed":
            raise PhaseScorerError("failed execution cannot use completed status")
        return cls(
            status,
            schema_attempts,
            False,
            status == "truncated" if truncated is None else truncated,
        )


@dataclass(frozen=True, slots=True)
class PhaseTelemetrySummary:
    task_count: int
    completed_task_count: int
    first_schema_success_rate: float
    truncation_rate: float
    retry_rate: float

    def to_mapping(self) -> dict[str, int | float]:
        return {
            "taskCount": self.task_count,
            "completedTaskCount": self.completed_task_count,
            "firstSchemaSuccessRate": self.first_schema_success_rate,
            "truncationRate": self.truncation_rate,
            "retryRate": self.retry_rate,
        }


@dataclass(frozen=True, slots=True)
class PhaseScore:
    phase: str
    metrics: tuple[tuple[str, float | None], ...]
    telemetry: PhaseTelemetrySummary

    def metric(self, name: str) -> float | None:
        for metric_name, value in self.metrics:
            if metric_name == name:
                return value
        raise PhaseScorerError(f"phase score does not contain metric {name!r}")

    def to_mapping(self) -> dict[str, object]:
        return {
            "phase": self.phase,
            "metrics": dict(self.metrics),
            "telemetry": self.telemetry.to_mapping(),
        }


@dataclass(frozen=True, slots=True)
class DiscoveryTaskResult:
    cluster_id: str
    gold_count: int
    prediction_count: int = 0
    matched_count: int = 0
    execution: ExecutionTelemetry = field(
        default_factory=lambda: ExecutionTelemetry("failed", 0, False, False)
    )

    def __post_init__(self) -> None:
        _text("cluster_id", self.cluster_id)
        for name in ("gold_count", "prediction_count", "matched_count"):
            _non_negative(name, getattr(self, name))
        if self.matched_count > min(self.gold_count, self.prediction_count):
            raise PhaseScorerError("matched_count exceeds gold or prediction count")
        if not self.execution.completed_ok and (
            self.prediction_count or self.matched_count
        ):
            raise PhaseScorerError(
                "failed discovery execution cannot contribute accepted predictions"
            )


@dataclass(frozen=True, slots=True)
class ValidationTaskResult:
    cluster_id: str
    gold_counts: Mapping[str, int]
    prediction_counts: Mapping[str, int] = field(default_factory=dict)
    matched_counts: Mapping[str, int] = field(default_factory=dict)
    execution: ExecutionTelemetry = field(
        default_factory=lambda: ExecutionTelemetry("failed", 0, False, False)
    )

    def __post_init__(self) -> None:
        _text("cluster_id", self.cluster_id)
        gold = _label_counts("gold_counts", self.gold_counts)
        predicted = _label_counts("prediction_counts", self.prediction_counts)
        matched = _label_counts("matched_counts", self.matched_counts)
        for label in VALIDATION_LABELS:
            if matched[label] > min(gold[label], predicted[label]):
                raise PhaseScorerError(
                    f"matched_counts.{label} exceeds gold or prediction count"
                )
        if not self.execution.completed_ok and any(
            (*predicted.values(), *matched.values())
        ):
            raise PhaseScorerError(
                "failed validation execution cannot contribute accepted predictions"
            )
        object.__setattr__(self, "gold_counts", MappingProxyType(gold))
        object.__setattr__(self, "prediction_counts", MappingProxyType(predicted))
        object.__setattr__(self, "matched_counts", MappingProxyType(matched))


@dataclass(frozen=True, slots=True)
class AttackPathTaskResult:
    cluster_id: str
    gold_count: int
    eligible_prediction_count: int = 0
    path_correct_count: int = 0
    severity_correct_count: int = 0
    execution: ExecutionTelemetry = field(
        default_factory=lambda: ExecutionTelemetry("failed", 0, False, False)
    )

    def __post_init__(self) -> None:
        _text("cluster_id", self.cluster_id)
        for name in (
            "gold_count",
            "eligible_prediction_count",
            "path_correct_count",
            "severity_correct_count",
        ):
            _non_negative(name, getattr(self, name))
        upper_bound = min(self.gold_count, self.eligible_prediction_count)
        if self.path_correct_count > upper_bound:
            raise PhaseScorerError(
                "path_correct_count exceeds gold or eligible prediction count"
            )
        if self.severity_correct_count > upper_bound:
            raise PhaseScorerError(
                "severity_correct_count exceeds gold or eligible prediction count"
            )
        if not self.execution.completed_ok and any(
            (
                self.eligible_prediction_count,
                self.path_correct_count,
                self.severity_correct_count,
            )
        ):
            raise PhaseScorerError(
                "failed attack-path execution cannot contribute accepted predictions"
            )


@dataclass(frozen=True, slots=True)
class ControlAssessmentTaskResult:
    cluster_id: str
    score: ControlFixtureScore
    execution: ExecutionTelemetry

    def __post_init__(self) -> None:
        _text("cluster_id", self.cluster_id)


def score_discovery(results: Sequence[DiscoveryTaskResult]) -> PhaseScore:
    values = _non_empty(results)
    gold = sum(item.gold_count for item in values)
    predictions = sum(item.prediction_count for item in values)
    matched = sum(item.matched_count for item in values)
    finding = BinaryMetrics.from_counts(
        matched,
        predictions - matched,
        gold - matched,
    )
    return PhaseScore(
        "discovery",
        (
            ("discovery_recall", finding.recall),
            ("discovery_precision", finding.precision),
            ("discovery_f1", finding.f1),
        ),
        _telemetry(tuple(item.execution for item in values)),
    )


def score_validation(results: Sequence[ValidationTaskResult]) -> PhaseScore:
    values = _non_empty(results)
    f1_values: list[float] = []
    for label in VALIDATION_LABELS:
        gold = sum(item.gold_counts[label] for item in values)
        predictions = sum(item.prediction_counts[label] for item in values)
        matched = sum(item.matched_counts[label] for item in values)
        binary = BinaryMetrics.from_counts(
            matched,
            predictions - matched,
            gold - matched,
        )
        if binary.f1 is not None:
            f1_values.append(binary.f1)
    return PhaseScore(
        "validation",
        (("validation_macro_f1", fmean(f1_values) if f1_values else None),),
        _telemetry(tuple(item.execution for item in values)),
    )


def score_attack_path(results: Sequence[AttackPathTaskResult]) -> PhaseScore:
    values = _non_empty(results)
    gold = sum(item.gold_count for item in values)
    eligible = sum(item.eligible_prediction_count for item in values)
    path_correct = sum(item.path_correct_count for item in values)
    severity_correct = sum(item.severity_correct_count for item in values)
    return PhaseScore(
        "attack_path",
        (
            ("attack_path_recall", path_correct / gold if gold else None),
            (
                "attack_path_correctness",
                path_correct / eligible if eligible else None,
            ),
            ("severity_accuracy", severity_correct / gold if gold else None),
        ),
        _telemetry(tuple(item.execution for item in values)),
    )


def score_control_assessment(
    results: Sequence[ControlAssessmentTaskResult],
) -> PhaseScore:
    values = _non_empty(results)
    aggregate = aggregate_control_scores(tuple(item.score for item in values))
    return PhaseScore(
        "control_assessment",
        (
            ("control_violation_recall", aggregate.violation_recall),
            ("control_safe_specificity", aggregate.safe_specificity),
            ("control_automated_determinacy", aggregate.automated_determinacy),
        ),
        _telemetry(tuple(item.execution for item in values)),
    )


def _telemetry(values: Sequence[ExecutionTelemetry]) -> PhaseTelemetrySummary:
    count = len(values)
    return PhaseTelemetrySummary(
        task_count=count,
        completed_task_count=sum(item.completed_ok for item in values),
        first_schema_success_rate=fmean(item.first_schema_success for item in values),
        truncation_rate=fmean(item.truncated for item in values),
        retry_rate=fmean(item.schema_attempts > 1 for item in values),
    )


TaskResult = TypeVar(
    "TaskResult",
    DiscoveryTaskResult,
    ControlAssessmentTaskResult,
    ValidationTaskResult,
    AttackPathTaskResult,
)


def _non_empty(values: Sequence[TaskResult]) -> Sequence[TaskResult]:
    if not values:
        raise PhaseScorerError("phase score requires at least one task result")
    return values


def _label_counts(name: str, value: Mapping[str, int]) -> dict[str, int]:
    keys = set(value)
    expected = set(VALIDATION_LABELS)
    if not keys:
        return dict.fromkeys(VALIDATION_LABELS, 0)
    if keys != expected:
        raise PhaseScorerError(
            f"{name} must contain exactly the validation labels {sorted(expected)}"
        )
    result: dict[str, int] = {}
    for label in VALIDATION_LABELS:
        count = value[label]
        _non_negative(f"{name}.{label}", count)
        result[label] = count
    return result


def _non_negative(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PhaseScorerError(f"{name} must be a non-negative integer")


def _text(name: str, value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise PhaseScorerError(f"{name} must be non-empty text")
