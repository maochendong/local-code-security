from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from code_security.evaluation.protocol import (
    EvalProfile,
    PowerAnalysis,
    QualificationStatus,
    TrialBundle,
)
from code_security.evaluation.qualification import (
    BaselineState,
    qualify_profile,
)

METRICS = ("discovery_recall", "discovery_precision", "discovery_f1")


def _profile(
    model: str,
    *,
    track: str = "model-capability-core",
    mode: str = "core",
    backend: str = "structured-model",
    phase: str = "discovery",
) -> EvalProfile:
    return EvalProfile.from_mapping(
        {
            "schemaVersion": "eval-profile-v1",
            "track": track,
            "mode": mode,
            "phase": phase,
            "backend": backend,
            "modelProfile": {"model": model, "artifactDigest": model[0] * 64},
            "protocolInputs": {
                "corpus": "corpus-v1",
                "gold": "gold-v1",
                "scorer": "scorer-v1",
                "taskPackets": "packets-v1",
                "prompt": "prompt-v1",
                "schema": "candidate-set-v1",
                "taxonomy": "taxonomy-v1",
                "analyzer": {"mode": "disabled"},
                "adapter": "structured-v1",
                "agent": None,
                "toolset": None,
                "budget": {"workingContext": 32_768, "maxOutput": 16_384},
                "decoding": {"temperature": 0, "topP": 1},
            },
        }
    )


def _trials(
    protocol_id: str,
    trial_values: tuple[float, float, float],
    *,
    clusters: int = 4,
    metrics: tuple[str, ...] = METRICS,
) -> TrialBundle:
    trials: list[dict[str, Any]] = []
    for trial_index, value in enumerate(trial_values, 1):
        trials.append(
            {
                "trialId": f"trial-{trial_index}",
                "seed": trial_index * 101,
                "clusters": [
                    {
                        "clusterId": f"repo-{cluster_index}",
                        "metrics": {metric: value for metric in metrics},
                    }
                    for cluster_index in range(clusters)
                ],
            }
        )
    return TrialBundle.from_mapping(
        {
            "schemaVersion": "eval-trials-v1",
            "benchmarkProtocolId": protocol_id,
            "trials": trials,
        }
    )


def _power(required_clusters: int = 4) -> PowerAnalysis:
    return PowerAnalysis.from_mapping(
        {
            "schemaVersion": "power-analysis-v1",
            "margin": 0.05,
            "alpha": 0.05,
            "targetPower": 0.8,
            "requiredClusters": required_clusters,
            "trialIds": ["trial-1", "trial-2", "trial-3"],
        }
    )


def _baseline(profile: EvalProfile, *, captured_at: datetime) -> BaselineState:
    return BaselineState(
        bundle_id="f" * 64,
        benchmark_protocol_id=profile.benchmark_protocol_id,
        approved=True,
        captured_at=captured_at,
        mutable_alias=True,
        max_baseline_age_days=30,
        sealed_canary_digest="e" * 64,
        observed_canary_digest="e" * 64,
    )


def test_qualification_reports_each_trial_median_worst_and_bootstrap() -> None:
    now = datetime(2026, 8, 29, tzinfo=UTC)
    candidate_profile = _profile("candidate")
    reference_profile = _profile("reference")
    candidate = _trials(
        candidate_profile.benchmark_protocol_id, (0.88, 0.86, 0.87)
    )
    reference = _trials(
        reference_profile.benchmark_protocol_id, (0.90, 0.90, 0.90)
    )

    result = qualify_profile(
        candidate_profile,
        reference_profile,
        candidate,
        reference,
        power_analysis=_power(),
        absolute_gates_passed=True,
        baseline=_baseline(reference_profile, captured_at=now - timedelta(days=1)),
        evaluated_at=now,
        bootstrap_iterations=200,
    )

    assert result.status is QualificationStatus.BENCHMARK_QUALIFIED
    f1 = next(summary for summary in result.summaries if summary.metric == "discovery_f1")
    assert f1.candidate_trials == (
        ("trial-1", 0.88),
        ("trial-2", 0.86),
        ("trial-3", 0.87),
    )
    assert f1.candidate_median == 0.87
    assert f1.candidate_worst == 0.86
    assert f1.reference_median == 0.90
    assert len(result.comparisons) == 3
    assert all(comparison.bootstrap.cluster_count == 4 for comparison in result.comparisons)


def test_control_assessment_keeps_three_trials_bootstrap_and_power_gates() -> None:
    now = datetime(2026, 8, 29, tzinfo=UTC)
    metrics = (
        "control_violation_recall",
        "control_safe_specificity",
        "control_automated_determinacy",
    )
    candidate_profile = _profile("candidate", phase="control_assessment")
    reference_profile = _profile("reference", phase="control_assessment")

    result = qualify_profile(
        candidate_profile,
        reference_profile,
        _trials(
            candidate_profile.benchmark_protocol_id,
            (0.89, 0.90, 0.91),
            metrics=metrics,
        ),
        _trials(
            reference_profile.benchmark_protocol_id,
            (0.90, 0.90, 0.90),
            metrics=metrics,
        ),
        power_analysis=_power(),
        absolute_gates_passed=True,
        baseline=_baseline(reference_profile, captured_at=now),
        evaluated_at=now,
        bootstrap_iterations=50,
    )

    assert result.status is QualificationStatus.BENCHMARK_QUALIFIED
    assert {summary.metric for summary in result.summaries} == set(metrics)
    assert len(result.comparisons) == 3
    assert all(comparison.bootstrap.trial_count == 3 for comparison in result.comparisons)


def test_missing_unapproved_expired_or_drifted_baseline_is_not_evaluable() -> None:
    now = datetime(2026, 8, 29, tzinfo=UTC)
    candidate_profile = _profile("candidate")
    reference_profile = _profile("reference")
    candidate = _trials(candidate_profile.benchmark_protocol_id, (0.9, 0.9, 0.9))
    reference = _trials(reference_profile.benchmark_protocol_id, (0.9, 0.9, 0.9))
    common = dict(
        candidate_profile=candidate_profile,
        reference_profile=reference_profile,
        candidate_trials=candidate,
        reference_trials=reference,
        power_analysis=_power(),
        absolute_gates_passed=True,
        evaluated_at=now,
        bootstrap_iterations=50,
    )

    missing = qualify_profile(**common, baseline=None)
    unapproved_state = replace(
        _baseline(reference_profile, captured_at=now), approved=False
    )
    unapproved = qualify_profile(**common, baseline=unapproved_state)
    expired = qualify_profile(
        **common,
        baseline=_baseline(reference_profile, captured_at=now - timedelta(days=31)),
    )
    drifted_state = _baseline(reference_profile, captured_at=now)
    drifted_state = BaselineState(
        bundle_id=drifted_state.bundle_id,
        benchmark_protocol_id=drifted_state.benchmark_protocol_id,
        approved=True,
        captured_at=now,
        mutable_alias=True,
        max_baseline_age_days=30,
        sealed_canary_digest="e" * 64,
        observed_canary_digest="d" * 64,
    )
    drifted = qualify_profile(**common, baseline=drifted_state)

    for result in (missing, unapproved, expired, drifted):
        assert result.status is QualificationStatus.NOT_EVALUABLE
        assert result.reasons


def test_insufficient_power_remains_provisional() -> None:
    now = datetime(2026, 8, 29, tzinfo=UTC)
    candidate_profile = _profile("candidate")
    reference_profile = _profile("reference")

    result = qualify_profile(
        candidate_profile,
        reference_profile,
        _trials(candidate_profile.benchmark_protocol_id, (0.9, 0.9, 0.9)),
        _trials(reference_profile.benchmark_protocol_id, (0.9, 0.9, 0.9)),
        power_analysis=_power(required_clusters=5),
        absolute_gates_passed=True,
        baseline=_baseline(reference_profile, captured_at=now),
        evaluated_at=now,
        bootstrap_iterations=50,
    )

    assert result.status is QualificationStatus.PROVISIONAL
    assert any("cluster" in reason for reason in result.reasons)


def test_illegal_track_mode_backend_cannot_be_qualified() -> None:
    now = datetime(2026, 8, 29, tzinfo=UTC)
    candidate_profile = _profile(
        "candidate", backend="local-agent-jsonl"
    )
    reference_profile = _profile(
        "reference", backend="local-agent-jsonl"
    )

    result = qualify_profile(
        candidate_profile,
        reference_profile,
        _trials(candidate_profile.benchmark_protocol_id, (0.9, 0.9, 0.9)),
        _trials(reference_profile.benchmark_protocol_id, (0.9, 0.9, 0.9)),
        power_analysis=_power(),
        absolute_gates_passed=True,
        baseline=_baseline(reference_profile, captured_at=now),
        evaluated_at=now,
        bootstrap_iterations=50,
    )

    assert result.status is QualificationStatus.NOT_EVALUABLE
    assert any("track/mode/backend" in reason for reason in result.reasons)
