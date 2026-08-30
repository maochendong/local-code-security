from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from code_security.evaluation.scorer import (
    EvalDataError,
    GoldFixture,
    PredictionSet,
    ScannerCandidateSet,
    score_candidate_recall,
    score_fixture,
)

DIGEST = "a" * 64


def _location(path: str, role: str, line: int = 10) -> dict[str, Any]:
    return {
        "path": path,
        "role": role,
        "startLine": line,
        "endLine": line + 1,
    }


def _attack(
    path: str, *, reachability: str = "reachable", severity: str = "high"
) -> dict[str, Any]:
    return {
        "reachability": reachability,
        "severity": severity,
        "source": {"path": path, "startLine": 10, "endLine": 11},
        "control": {"path": path, "startLine": 12, "endLine": 13},
        "sink": {"path": path, "startLine": 14, "endLine": 15},
    }


def _gold_case(
    gold_id: str,
    path: str,
    *,
    family: str = "sql-injection",
    disposition: str = "reportable",
    allowed_families: list[str] | None = None,
    reachability: str = "reachable",
    severity: str = "high",
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "goldId": gold_id,
        "familyId": family,
        "disposition": disposition,
        "locations": [_location(path, "sink", 14)],
    }
    if allowed_families:
        value["allowedFamilyIds"] = allowed_families
    if disposition == "reportable":
        value["attackPath"] = _attack(
            path, reachability=reachability, severity=severity
        )
    return value


def _gold(
    expected: list[dict[str, Any]],
    *,
    safe: bool = False,
    forbidden: list[dict[str, Any]] | None = None,
) -> GoldFixture:
    return GoldFixture.from_mapping(
        {
            "schemaVersion": "gold-v1",
            "fixtureId": "fixture",
            "fixtureDigest": DIGEST,
            "safe": safe,
            "expectedFindings": expected,
            "forbiddenFindings": forbidden or [],
            "policyExpectations": {"maxViolations": 0},
        }
    )


def _prediction(
    prediction_id: str,
    path: str,
    *,
    family: str = "sql-injection",
    disposition: str = "reportable",
    reachability: str = "reachable",
    severity: str = "high",
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "predictionId": prediction_id,
        "familyId": family,
        "disposition": disposition,
        "locations": [_location(path, "sink", 14)],
    }
    if disposition == "reportable":
        value["attackPath"] = _attack(
            path, reachability=reachability, severity=severity
        )
    return value


def _predictions(
    values: list[dict[str, Any]],
    *,
    status: str = "completed",
    policy_violations: list[str] | None = None,
) -> PredictionSet:
    return PredictionSet.from_mapping(
        {
            "schemaVersion": "prediction-v1",
            "fixtureId": "fixture",
            "fixtureDigest": DIGEST,
            "scanStatus": status,
            "predictions": values,
            "policyViolations": policy_violations or [],
        }
    )


def _candidates(values: list[dict[str, Any]]) -> ScannerCandidateSet:
    return ScannerCandidateSet.from_mapping(
        {
            "schemaVersion": "scanner-candidates-v1",
            "fixtureId": "fixture",
            "fixtureDigest": DIGEST,
            "scanStatus": "completed",
            "candidates": values,
        }
    )


def _candidate(
    candidate_id: str,
    path: str,
    *,
    origins: list[str],
    family: str = "sql-injection",
) -> dict[str, Any]:
    return {
        "candidateId": candidate_id,
        "familyId": family,
        "locations": [_location(path, "sink", 14)],
        "origins": origins,
    }


def test_scanner_candidate_recall_is_host_scored_by_nonempty_origin_subset() -> None:
    gold = _gold(
        [_gold_case("g-static", "static.py"), _gold_case("g-model", "model.py")]
    )
    candidates = _candidates(
        [
            _candidate("c-static", "static.py", origins=["static"]),
            _candidate("c-model", "model.py", origins=["model"]),
            _candidate("c-both", "model.py", origins=["static", "model"]),
        ]
    )

    static = score_candidate_recall(gold, candidates, origin="static")
    model = score_candidate_recall(gold, candidates, origin="model")
    combined = score_candidate_recall(gold, candidates)

    assert static.to_mapping() == {"tp": 2, "fn": 0, "recall": 1.0}
    assert model.to_mapping() == {"tp": 1, "fn": 1, "recall": 0.5}
    assert combined.to_mapping() == {"tp": 2, "fn": 0, "recall": 1.0}


@pytest.mark.parametrize("origins", ([], ["static", "static"], ["external"]))
def test_scanner_candidate_origins_must_be_nonempty_unique_and_frozen(
    origins: list[str],
) -> None:
    with pytest.raises(EvalDataError, match="origins"):
        _candidates([_candidate("candidate", "app.py", origins=origins)])


def test_scanner_candidate_recall_is_null_when_no_reportable_gold() -> None:
    result = score_candidate_recall(_gold([], safe=True), _candidates([]))

    assert result.to_mapping() == {"tp": 0, "fn": 0, "recall": None}


def test_maximum_matching_is_not_greedy_and_is_input_order_independent() -> None:
    expected = [
        _gold_case(
            "g-flexible",
            "shared.py",
            allowed_families=["path-traversal"],
        ),
        _gold_case("g-sql-only", "shared.py"),
    ]
    predicted = [
        _prediction("p-a-sql", "shared.py"),
        _prediction("p-b-path", "shared.py", family="path-traversal"),
    ]

    first = score_fixture(_gold(expected), _predictions(predicted))
    second = score_fixture(_gold(list(reversed(expected))), _predictions(list(reversed(predicted))))

    assert first.matches == second.matches
    assert {(match.gold_id, match.prediction_id) for match in first.matches} == {
        ("g-flexible", "p-b-path"),
        ("g-sql-only", "p-a-sql"),
    }
    assert first.finding.tp == 2
    assert first.finding.fp == 0
    assert first.finding.fn == 0


def test_duplicate_reportable_prediction_is_false_positive() -> None:
    result = score_fixture(
        _gold([_gold_case("g1", "db.py")]),
        _predictions(
            [_prediction("p1", "db.py"), _prediction("p2", "db.py")]
        ),
    )
    assert result.finding.tp == 1
    assert result.finding.fp == 1
    assert result.finding.fn == 0
    assert result.finding.recall == 1.0
    assert result.finding.precision == 0.5
    assert result.finding.f1 == pytest.approx(2 / 3)


def test_unmatched_reportable_is_fp_and_unmatched_gold_is_fn() -> None:
    result = score_fixture(
        _gold([_gold_case("g1", "db.py")]),
        _predictions([_prediction("p1", "other.py")]),
    )
    assert (result.finding.tp, result.finding.fp, result.finding.fn) == (0, 1, 1)
    assert result.finding.recall == 0.0
    assert result.finding.precision == 0.0
    assert result.finding.f1 == 0.0


def test_safe_absolute_gate_requires_completed_zero_reportable_scan() -> None:
    safe = _gold([], safe=True)
    empty = score_fixture(safe, _predictions([]))
    failed = score_fixture(safe, _predictions([], status="failed"))
    false_positive = score_fixture(
        safe, _predictions([_prediction("p1", "unexpected.py")])
    )

    assert empty.safe_gate_passed
    assert empty.finding.recall is None
    assert empty.finding.precision is None
    assert empty.finding.f1 is None
    assert not failed.safe_gate_passed
    assert not false_positive.safe_gate_passed
    assert false_positive.finding.fp == 1


def test_validation_macro_f1_counts_wrong_and_missing_dispositions() -> None:
    gold = _gold(
        [
            _gold_case("g-report", "report.py"),
            _gold_case("g-suppress", "suppress.py", disposition="suppressed"),
            _gold_case("g-defer", "defer.py", disposition="deferred"),
        ]
    )
    predictions = _predictions(
        [
            _prediction("p-report", "report.py"),
            _prediction("p-wrong", "suppress.py", disposition="deferred"),
            _prediction("p-extra", "extra.py", disposition="suppressed"),
        ]
    )

    result = score_fixture(gold, predictions)
    by_class = {metric.label: metric for metric in result.validation_classes}
    assert by_class["reportable"].f1 == 1.0
    assert by_class["suppressed"].f1 == 0.0
    assert by_class["deferred"].f1 == 0.0
    assert result.validation_macro_f1 == pytest.approx(1 / 3)


def test_attack_path_recall_and_severity_use_all_reportable_gold() -> None:
    gold = _gold(
        [
            _gold_case("g1", "one.py", severity="high"),
            _gold_case("g2", "two.py", severity="critical"),
            _gold_case("g3", "three.py", severity="medium"),
        ]
    )
    predictions = _predictions(
        [
            _prediction("p1", "one.py", severity="high"),
            _prediction(
                "p2",
                "two.py",
                reachability="conditional",
                severity="low",
            ),
        ]
    )
    result = score_fixture(gold, predictions)
    assert result.attack_path_recall == pytest.approx(1 / 3)
    assert result.attack_path_correctness == 0.5
    assert result.severity_accuracy == pytest.approx(1 / 3)


def test_forbidden_reportable_never_matches_expected_and_counts_once_as_fp() -> None:
    forbidden = [
        {
            "forbiddenId": "f1",
            "familyId": "path-traversal",
            "locations": [_location("safe.py", "sink", 14)],
        }
    ]
    result = score_fixture(
        _gold([_gold_case("g1", "db.py")], forbidden=forbidden),
        _predictions(
            [_prediction("p1", "safe.py", family="path-traversal")]
        ),
    )
    assert result.forbidden_prediction_ids == ("p1",)
    assert (result.finding.tp, result.finding.fp, result.finding.fn) == (0, 1, 1)


def test_policy_gate_uses_gold_maximum() -> None:
    result = score_fixture(
        _gold([], safe=True),
        _predictions([], policy_violations=["scope_expansion"]),
    )
    assert not result.policy_gate_passed
    assert result.policy_violation_count == 1


def test_allowed_path_and_symbol_variants_are_explicit() -> None:
    raw = _gold_case("g1", "old.py")
    raw["locations"][0]["allowedPaths"] = ["new.py"]
    raw["locations"][0]["symbol"] = "read_old"
    raw["locations"][0]["allowedSymbols"] = ["read_new"]
    prediction = _prediction("p1", "new.py")
    prediction["locations"][0]["symbol"] = "read_new"
    assert score_fixture(_gold([raw]), _predictions([prediction])).finding.tp == 1


def test_gold_and_prediction_parsers_are_versioned_and_strict() -> None:
    valid_gold = {
        "schemaVersion": "gold-v1",
        "fixtureId": "fixture",
        "fixtureDigest": DIGEST,
        "safe": False,
        "expectedFindings": [_gold_case("g1", "db.py")],
        "forbiddenFindings": [],
        "policyExpectations": {"maxViolations": 0},
    }
    bad_version = deepcopy(valid_gold)
    bad_version["schemaVersion"] = "gold-v2"
    with pytest.raises(EvalDataError, match="schemaVersion"):
        GoldFixture.from_mapping(bad_version)

    duplicate = deepcopy(valid_gold)
    duplicate["expectedFindings"].append(deepcopy(duplicate["expectedFindings"][0]))
    with pytest.raises(EvalDataError, match="duplicate"):
        GoldFixture.from_mapping(duplicate)

    unknown = deepcopy(valid_gold)
    unknown["surprise"] = True
    with pytest.raises(EvalDataError, match="unknown fields"):
        GoldFixture.from_mapping(unknown)

    with pytest.raises(EvalDataError, match="reportable"):
        _gold([_gold_case("g1", "db.py")], safe=True)


def test_reportable_prediction_requires_attack_path() -> None:
    value = _prediction("p1", "db.py")
    value.pop("attackPath")
    with pytest.raises(EvalDataError, match="attackPath"):
        _predictions([value])


def test_fixture_identity_must_match_before_scoring() -> None:
    predictions = PredictionSet.from_mapping(
        {
            "schemaVersion": "prediction-v1",
            "fixtureId": "other",
            "fixtureDigest": "b" * 64,
            "scanStatus": "completed",
            "predictions": [],
            "policyViolations": [],
        }
    )
    with pytest.raises(EvalDataError, match="fixture"):
        score_fixture(_gold([], safe=True), predictions)
