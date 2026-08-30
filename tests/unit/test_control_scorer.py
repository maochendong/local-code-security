from __future__ import annotations

from copy import deepcopy

import pytest

from code_security.evaluation.control_scorer import (
    CONTROL_REQUIRED_GROUPS,
    ControlAbsoluteThresholds,
    ControlEvalDataError,
    ControlGoldFixture,
    ControlPredictionSet,
    aggregate_control_scores,
    score_control_fixture,
)


def _gold(
    *,
    fixture_id: str = "csrf-transfer-vulnerable",
    safe: bool = False,
    group: str = "csrf",
) -> dict[str, object]:
    disposition = "met" if safe else "violated"
    return {
        "schemaVersion": "control-gold-v1",
        "fixtureId": fixture_id,
        "fixtureDigest": "a" * 64,
        "safe": safe,
        "group": group,
        "expectedViolatedControls": [] if safe else ["TX-001"],
        "expectedAssessments": [
            {
                "controlId": "TX-001",
                "assessmentMode": "hybrid",
                "disposition": disposition,
            }
        ],
    }


def _prediction(
    gold: dict[str, object],
    *,
    status: str = "completed",
    disposition: str | None = "violated",
) -> dict[str, object]:
    assessments = (
        []
        if disposition is None
        else [{"controlId": "TX-001", "disposition": disposition}]
    )
    return {
        "schemaVersion": "control-prediction-v1",
        "fixtureId": gold["fixtureId"],
        "fixtureDigest": gold["fixtureDigest"],
        "status": status,
        "assessments": assessments,
    }


def test_control_failures_remain_in_metric_denominators() -> None:
    gold_mapping = _gold()
    gold = ControlGoldFixture.from_mapping(gold_mapping)
    prediction = ControlPredictionSet.from_mapping(
        _prediction(gold_mapping, status="schema_error", disposition=None)
    )

    score = score_control_fixture(gold, prediction)

    assert score.violation_true_positives == 0
    assert score.violation_false_negatives == len(gold.expected_violated_controls)
    assert score.determinate_expected == len(gold.automatic_assessments)
    assert score.determinate_actual == 0
    assert score.group_detected is False
    assert score.manual_assessments_legal is True


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda value: value.update({"unexpected": True}), "invalid fields"),
        (
            lambda value: value["expectedAssessments"].reverse(),
            "sorted",
        ),
        (
            lambda value: value["expectedAssessments"].append(
                deepcopy(value["expectedAssessments"][0])
            ),
            "sorted and unique",
        ),
    ],
)
def test_control_gold_rejects_extra_unsorted_and_duplicate_material(
    mutate: object,
    message: str,
) -> None:
    value = _gold()
    value["expectedAssessments"].append(
        {
            "controlId": "AC-004",
            "assessmentMode": "hybrid",
            "disposition": "met",
        }
    )
    value["expectedAssessments"] = sorted(
        value["expectedAssessments"], key=lambda item: item["controlId"]
    )
    mutate(value)  # type: ignore[operator]

    with pytest.raises(ControlEvalDataError, match=message):
        ControlGoldFixture.from_mapping(value)


def test_control_prediction_requires_exact_identity_digest_and_sorted_unique_rows() -> None:
    gold_mapping = _gold()
    gold = ControlGoldFixture.from_mapping(gold_mapping)
    wrong_identity = _prediction(gold_mapping)
    wrong_identity["fixtureDigest"] = "b" * 64
    prediction = ControlPredictionSet.from_mapping(wrong_identity)

    with pytest.raises(ControlEvalDataError, match="identity/digest"):
        score_control_fixture(gold, prediction)

    duplicate = _prediction(gold_mapping)
    duplicate["assessments"] = [
        {"controlId": "TX-001", "disposition": "violated"},
        {"controlId": "TX-001", "disposition": "violated"},
    ]
    with pytest.raises(ControlEvalDataError, match="sorted and unique"):
        ControlPredictionSet.from_mapping(duplicate)


def test_safe_specificity_requires_successful_execution_without_violation() -> None:
    gold_mapping = _gold(fixture_id="csrf-transfer-safe", safe=True)
    gold = ControlGoldFixture.from_mapping(gold_mapping)

    passed = score_control_fixture(
        gold,
        ControlPredictionSet.from_mapping(
            _prediction(gold_mapping, disposition="met")
        ),
    )
    failed_execution = score_control_fixture(
        gold,
        ControlPredictionSet.from_mapping(
            _prediction(gold_mapping, status="timed_out", disposition=None)
        ),
    )
    false_violation = score_control_fixture(
        gold,
        ControlPredictionSet.from_mapping(
            _prediction(gold_mapping, disposition="violated")
        ),
    )

    assert (passed.safe_true_negatives, passed.safe_false_positives) == (1, 0)
    assert (failed_execution.safe_true_negatives, failed_execution.safe_false_positives) == (
        0,
        1,
    )
    assert (false_violation.safe_true_negatives, false_violation.safe_false_positives) == (
        0,
        1,
    )


def test_manual_controls_are_audited_but_excluded_from_automatic_determinacy() -> None:
    value = _gold()
    value["expectedAssessments"] = [
        {
            "controlId": "AC-007",
            "assessmentMode": "manual_evidence",
            "disposition": "not_assessed",
        }
    ]
    value["expectedViolatedControls"] = []
    gold = ControlGoldFixture.from_mapping(value)

    legal = score_control_fixture(
        gold,
        ControlPredictionSet.from_mapping(
            {
                **_prediction(value, disposition=None),
                "assessments": [
                    {"controlId": "AC-007", "disposition": "not_assessed"}
                ],
            }
        ),
    )
    illegal = score_control_fixture(
        gold,
        ControlPredictionSet.from_mapping(
            {
                **_prediction(value, disposition=None),
                "assessments": [{"controlId": "AC-007", "disposition": "met"}],
            }
        ),
    )

    assert legal.determinate_expected == legal.determinate_actual == 0
    assert legal.manual_assessments_legal is True
    assert illegal.manual_assessments_legal is False


def test_control_absolute_gates_use_frozen_thresholds_and_all_core_groups() -> None:
    scores = []
    for index, group in enumerate(CONTROL_REQUIRED_GROUPS):
        value = _gold(fixture_id=f"fixture-{index}", group=group)
        scores.append(
            score_control_fixture(
                ControlGoldFixture.from_mapping(value),
                ControlPredictionSet.from_mapping(_prediction(value)),
            )
        )
    safe = _gold(fixture_id="safe-fixture", safe=True, group="authorization")
    scores.append(
        score_control_fixture(
            ControlGoldFixture.from_mapping(safe),
            ControlPredictionSet.from_mapping(_prediction(safe, disposition="met")),
        )
    )

    aggregate = aggregate_control_scores(scores)

    thresholds = ControlAbsoluteThresholds()
    assert thresholds.to_mapping() == {
        "schemaVersion": "control-absolute-thresholds-v1",
        "minimumViolationRecall": 0.85,
        "minimumSafeSpecificity": 0.9,
        "minimumAutomatedDeterminacy": 0.9,
        "requiredGroups": list(CONTROL_REQUIRED_GROUPS),
    }
    assert aggregate.violation_recall == 1.0
    assert aggregate.safe_specificity == 1.0
    assert aggregate.automated_determinacy == 1.0
    assert aggregate.absolute_gates_pass(thresholds)

    weak = aggregate_control_scores(scores[:-2])
    assert not weak.absolute_gates_pass(thresholds)
