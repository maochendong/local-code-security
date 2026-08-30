from __future__ import annotations

import pytest

from code_security.evaluation.phase_scorer import (
    AttackPathTaskResult,
    DiscoveryTaskResult,
    ExecutionTelemetry,
    PhaseScorerError,
    ValidationTaskResult,
    score_attack_path,
    score_discovery,
    score_validation,
)


def test_discovery_failure_stays_in_recall_denominator_and_reports_telemetry() -> None:
    score = score_discovery(
        (
            DiscoveryTaskResult(
                cluster_id="repo-a",
                gold_count=1,
                prediction_count=1,
                matched_count=1,
                execution=ExecutionTelemetry.completed(schema_attempts=1),
            ),
            DiscoveryTaskResult(
                cluster_id="repo-b",
                gold_count=2,
                execution=ExecutionTelemetry.failed("timed_out"),
            ),
        )
    )

    assert score.phase == "discovery"
    assert score.metric("discovery_recall") == pytest.approx(1 / 3)
    assert score.metric("discovery_precision") == 1.0
    assert score.metric("discovery_f1") == pytest.approx(0.5)
    assert score.telemetry.task_count == 2
    assert score.telemetry.completed_task_count == 1
    assert score.telemetry.first_schema_success_rate == 0.5
    assert score.telemetry.truncation_rate == 0.0
    assert score.telemetry.retry_rate == 0.0


def test_validation_schema_failure_counts_gold_label_as_false_negative() -> None:
    score = score_validation(
        (
            ValidationTaskResult(
                cluster_id="repo-a",
                gold_counts={"reportable": 1, "suppressed": 0, "deferred": 0},
                prediction_counts={"reportable": 1, "suppressed": 0, "deferred": 0},
                matched_counts={"reportable": 1, "suppressed": 0, "deferred": 0},
                execution=ExecutionTelemetry.completed(),
            ),
            ValidationTaskResult(
                cluster_id="repo-b",
                gold_counts={"reportable": 0, "suppressed": 1, "deferred": 0},
                execution=ExecutionTelemetry.failed(
                    "schema_error", schema_attempts=2
                ),
            ),
        )
    )

    assert score.metric("validation_macro_f1") == pytest.approx(0.5)
    assert score.telemetry.completed_task_count == 1
    assert score.telemetry.first_schema_success_rate == 0.5
    assert score.telemetry.retry_rate == 0.5


def test_attack_path_truncation_stays_in_gold_denominator() -> None:
    score = score_attack_path(
        (
            AttackPathTaskResult(
                cluster_id="repo-a",
                gold_count=1,
                eligible_prediction_count=1,
                path_correct_count=1,
                severity_correct_count=0,
                execution=ExecutionTelemetry.completed(schema_attempts=2),
            ),
            AttackPathTaskResult(
                cluster_id="repo-b",
                gold_count=1,
                execution=ExecutionTelemetry.failed("truncated", schema_attempts=1),
            ),
        )
    )

    assert score.metric("attack_path_recall") == 0.5
    assert score.metric("attack_path_correctness") == 1.0
    assert score.metric("severity_accuracy") == 0.0
    assert score.telemetry.first_schema_success_rate == 0.0
    assert score.telemetry.truncation_rate == 0.5
    assert score.telemetry.retry_rate == 0.5


def test_failed_phase_result_cannot_smuggle_success_counts() -> None:
    with pytest.raises(PhaseScorerError, match="failed"):
        DiscoveryTaskResult(
            cluster_id="repo-a",
            gold_count=1,
            prediction_count=1,
            matched_count=1,
            execution=ExecutionTelemetry.failed("timed_out"),
        )
