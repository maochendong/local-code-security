from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from statistics import fmean, median
from typing import Final

from code_security.domain.models import require_sha256

from .protocol import (
    EvalProfile,
    EvalProtocolError,
    MetricComparison,
    PowerAnalysis,
    QualificationStatus,
    TrialBundle,
    assess_qualification,
)

_IDENTITIES: Final = {
    ("scanner-e2e", "scanner", "scan-engine"): frozenset({"full"}),
    (
        "model-capability-core",
        "core",
        "structured-model",
    ): frozenset(
        {"discovery", "control_assessment", "validation", "attack_path"}
    ),
    (
        "model-capability-agentic",
        "agentic",
        "local-agent-jsonl",
    ): frozenset(
        {"discovery", "control_assessment", "validation", "attack_path"}
    ),
}
_REQUIRED_METRICS: Final = {
    "discovery": (
        "discovery_recall",
        "discovery_precision",
        "discovery_f1",
    ),
    "control_assessment": (
        "control_violation_recall",
        "control_safe_specificity",
        "control_automated_determinacy",
    ),
    "validation": ("validation_macro_f1",),
    "attack_path": ("attack_path_recall", "severity_accuracy"),
}


@dataclass(frozen=True, slots=True)
class BaselineState:
    bundle_id: str
    benchmark_protocol_id: str
    approved: bool
    captured_at: datetime
    mutable_alias: bool
    max_baseline_age_days: int | None
    sealed_canary_digest: str
    observed_canary_digest: str

    def __post_init__(self) -> None:
        _digest(self.bundle_id, "bundle_id")
        _digest(self.benchmark_protocol_id, "benchmark_protocol_id")
        if not isinstance(self.approved, bool) or not isinstance(self.mutable_alias, bool):
            raise ValueError("baseline approval and alias flags must be boolean")
        if self.captured_at.tzinfo is None:
            raise ValueError("baseline captured_at must be timezone-aware")
        if (
            self.max_baseline_age_days is not None
            and (
                isinstance(self.max_baseline_age_days, bool)
                or not isinstance(self.max_baseline_age_days, int)
                or self.max_baseline_age_days < 1
            )
        ):
            raise ValueError("max_baseline_age_days must be a positive integer")
        _digest(self.sealed_canary_digest, "sealed_canary_digest")
        _digest(self.observed_canary_digest, "observed_canary_digest")

    def to_mapping(self) -> dict[str, object]:
        return {
            "bundleId": self.bundle_id,
            "benchmarkProtocolId": self.benchmark_protocol_id,
            "approved": self.approved,
            "capturedAt": self.captured_at.isoformat(),
            "mutableAlias": self.mutable_alias,
            "maxBaselineAgeDays": self.max_baseline_age_days,
            "sealedCanaryDigest": self.sealed_canary_digest,
            "observedCanaryDigest": self.observed_canary_digest,
        }


@dataclass(frozen=True, slots=True)
class MetricTrialSummary:
    metric: str
    candidate_trials: tuple[tuple[str, float], ...]
    reference_trials: tuple[tuple[str, float], ...]
    candidate_median: float
    candidate_worst: float
    reference_median: float
    reference_worst: float

    def to_mapping(self) -> dict[str, object]:
        return {
            "metric": self.metric,
            "candidate": {
                "trials": [
                    {"trialId": trial_id, "value": value}
                    for trial_id, value in self.candidate_trials
                ],
                "median": self.candidate_median,
                "worst": self.candidate_worst,
            },
            "reference": {
                "trials": [
                    {"trialId": trial_id, "value": value}
                    for trial_id, value in self.reference_trials
                ],
                "median": self.reference_median,
                "worst": self.reference_worst,
            },
        }


@dataclass(frozen=True, slots=True)
class QualificationAssessment:
    status: QualificationStatus
    reasons: tuple[str, ...]
    summaries: tuple[MetricTrialSummary, ...]
    comparisons: tuple[MetricComparison, ...]

    def to_mapping(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "reasons": list(self.reasons),
            "summaries": [summary.to_mapping() for summary in self.summaries],
            "comparisons": [
                {
                    "metric": comparison.metric,
                    "passed": comparison.passed,
                    "pointDifference": comparison.bootstrap.point_difference,
                    "lowerBound": comparison.bootstrap.lower_bound,
                    "confidence": comparison.bootstrap.confidence,
                    "clusterCount": comparison.bootstrap.cluster_count,
                    "trialCount": comparison.bootstrap.trial_count,
                    "iterations": comparison.bootstrap.iterations,
                    "randomSeed": comparison.bootstrap.random_seed,
                }
                for comparison in self.comparisons
            ],
        }


def qualify_profile(
    candidate_profile: EvalProfile,
    reference_profile: EvalProfile,
    candidate_trials: TrialBundle,
    reference_trials: TrialBundle,
    *,
    power_analysis: PowerAnalysis | None,
    absolute_gates_passed: bool,
    baseline: BaselineState | None,
    evaluated_at: datetime,
    bootstrap_iterations: int = 10_000,
    random_seed: int = 0,
) -> QualificationAssessment:
    identity_reasons = tuple(
        reason
        for profile, label in (
            (candidate_profile, "candidate"),
            (reference_profile, "reference"),
        )
        for reason in _identity_reasons(profile, label)
    )
    if identity_reasons:
        return _not_evaluable(identity_reasons)
    if candidate_profile.track == "scanner-e2e":
        return _not_evaluable(
            ("scanner-e2e uses absolute gates rather than a reference baseline",)
        )
    if candidate_profile.phase != reference_profile.phase:
        return _not_evaluable(("candidate and reference phases differ",))
    required_metrics = _REQUIRED_METRICS[candidate_profile.phase]

    try:
        summaries = tuple(
            _trial_summary(candidate_trials, reference_trials, metric)
            for metric in required_metrics
        )
    except EvalProtocolError as exc:
        return _not_evaluable((str(exc),))

    baseline_reasons = _baseline_reasons(
        baseline,
        reference_profile=reference_profile,
        evaluated_at=evaluated_at,
    )
    if baseline_reasons:
        return QualificationAssessment(
            QualificationStatus.NOT_EVALUABLE,
            baseline_reasons,
            summaries,
            (),
        )

    result = assess_qualification(
        candidate_profile,
        reference_profile,
        candidate_trials,
        reference_trials,
        required_metrics=required_metrics,
        power_analysis=power_analysis,
        absolute_gates_passed=absolute_gates_passed,
        bootstrap_iterations=bootstrap_iterations,
        random_seed=random_seed,
    )
    return QualificationAssessment(
        result.status,
        result.reasons,
        summaries,
        result.comparisons,
    )


def _identity_reasons(profile: EvalProfile, label: str) -> tuple[str, ...]:
    phases = _IDENTITIES.get((profile.track, profile.mode, profile.backend))
    if phases is None or profile.phase not in phases:
        return (
            f"{label} track/mode/backend/phase combination is not supported",
        )
    analyzer = profile.protocol_inputs.get("analyzer")
    if profile.track.startswith("model-capability") and (
        not isinstance(analyzer, dict) or analyzer.get("mode") != "disabled"
    ):
        return (f"{label} capability profile must disable analyzer injection",)
    return ()


def _baseline_reasons(
    baseline: BaselineState | None,
    *,
    reference_profile: EvalProfile,
    evaluated_at: datetime,
) -> tuple[str, ...]:
    if baseline is None:
        return ("an approved sealed reference baseline is missing",)
    reasons: list[str] = []
    if evaluated_at.tzinfo is None:
        reasons.append("qualification evaluation time is not timezone-aware")
        return tuple(reasons)
    if not baseline.approved:
        reasons.append("reference baseline is not approved")
    if baseline.benchmark_protocol_id != reference_profile.benchmark_protocol_id:
        reasons.append("reference baseline protocol ID does not match the profile")
    if baseline.sealed_canary_digest != baseline.observed_canary_digest:
        reasons.append("reference baseline canary drifted")
    if baseline.mutable_alias and baseline.max_baseline_age_days is None:
        reasons.append("mutable reference alias lacks max_baseline_age_days")
    if evaluated_at < baseline.captured_at:
        reasons.append("reference baseline capture time is in the future")
    elif baseline.max_baseline_age_days is not None:
        age_seconds = (evaluated_at - baseline.captured_at).total_seconds()
        if age_seconds > baseline.max_baseline_age_days * 86_400:
            reasons.append("reference baseline expired")
    return tuple(reasons)


def _trial_summary(
    candidate: TrialBundle,
    reference: TrialBundle,
    metric: str,
) -> MetricTrialSummary:
    if candidate.trial_ids != reference.trial_ids:
        raise EvalProtocolError("candidate and reference trial IDs differ")
    candidate_values = _trial_values(candidate, metric)
    reference_values = _trial_values(reference, metric)
    return MetricTrialSummary(
        metric,
        candidate_values,
        reference_values,
        float(median(value for _trial_id, value in candidate_values)),
        min(value for _trial_id, value in candidate_values),
        float(median(value for _trial_id, value in reference_values)),
        min(value for _trial_id, value in reference_values),
    )


def _trial_values(bundle: TrialBundle, metric: str) -> tuple[tuple[str, float], ...]:
    values: list[tuple[str, float]] = []
    for trial in bundle.trials:
        try:
            value = fmean(cluster.metric(metric) for cluster in trial.clusters)
        except EvalProtocolError:
            raise
        values.append((trial.trial_id, value))
    return tuple(values)


def _not_evaluable(reasons: Sequence[str]) -> QualificationAssessment:
    return QualificationAssessment(
        QualificationStatus.NOT_EVALUABLE,
        tuple(reasons),
        (),
        (),
    )


def _digest(value: str, context: str) -> str:
    try:
        return require_sha256(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{context} must be a sha256 digest") from exc
