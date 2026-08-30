from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation import (
    CORE_VULNERABLE_FIXTURE_IDS,
    EvalHarnessError,
    ScannerAbsoluteThresholds,
    evaluate_control_suite,
    evaluate_suite,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
PASSING_FIXTURE_IDS = (
    *CORE_VULNERABLE_FIXTURE_IDS,
    *(f"extended-vulnerable-{index:02d}" for index in range(13)),
)


def _location(path: str, role: str, line: int = 10) -> dict[str, Any]:
    return {
        "path": path,
        "role": role,
        "startLine": line,
        "endLine": line + 1,
    }


def _attack(path: str, *, severity: str = "high") -> dict[str, Any]:
    return {
        "reachability": "reachable",
        "severity": severity,
        "source": {"path": path, "startLine": 10, "endLine": 11},
        "control": {"path": path, "startLine": 12, "endLine": 13},
        "sink": {"path": path, "startLine": 14, "endLine": 15},
    }


def _gold_finding(
    gold_id: str,
    path: str,
    *,
    disposition: str = "reportable",
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "goldId": gold_id,
        "familyId": "sql-injection",
        "disposition": disposition,
        "locations": [_location(path, "sink", 14)],
    }
    if disposition == "reportable":
        value["attackPath"] = _attack(path)
    return value


def _prediction(
    prediction_id: str,
    path: str,
    *,
    disposition: str = "reportable",
    severity: str = "high",
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "predictionId": prediction_id,
        "familyId": "sql-injection",
        "disposition": disposition,
        "locations": [_location(path, "sink", 14)],
    }
    if disposition == "reportable":
        value["attackPath"] = _attack(path, severity=severity)
    return value


def _gold(
    fixture_id: str,
    *,
    digest: str = DIGEST_A,
    expected: list[dict[str, Any]] | None = None,
    safe: bool = False,
) -> dict[str, Any]:
    return {
        "schemaVersion": "gold-v1",
        "fixtureId": fixture_id,
        "fixtureDigest": digest,
        "safe": safe,
        "expectedFindings": expected or [],
        "forbiddenFindings": [],
        "policyExpectations": {"maxViolations": 0},
    }


def _predictions(
    fixture_id: str,
    *,
    digest: str = DIGEST_A,
    predictions: list[dict[str, Any]] | None = None,
    status: str = "completed",
    violations: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "schemaVersion": "prediction-v1",
        "fixtureId": fixture_id,
        "fixtureDigest": digest,
        "scanStatus": status,
        "predictions": predictions or [],
        "policyViolations": violations or [],
    }


def _write(root: Path, relative: str, value: object) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def _write_effect_suite(
    gold_root: Path,
    prediction_root: Path,
    fixture_ids: tuple[str, ...],
    *,
    include_findings: bool,
) -> None:
    for index, fixture_id in enumerate(fixture_ids):
        path = f"case-{index:02d}.py"
        _write(
            gold_root,
            f"{fixture_id}/gold.json",
            _gold(
                fixture_id,
                expected=[_gold_finding(f"gold-{index:02d}", path)],
            ),
        )
        predicted = (
            [_prediction(f"prediction-{index:02d}", path)]
            if include_findings
            else []
        )
        _write(
            prediction_root,
            f"{fixture_id}/prediction.json",
            _predictions(fixture_id, predictions=predicted),
        )


def test_suite_aggregates_metrics_and_is_canonical_and_repeatable(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write(gold, "nested/safe.json", _gold("z-safe", safe=True))
    _write(
        gold,
        "vulnerable.json",
        _gold(
            "a-vulnerable",
            expected=[
                _gold_finding("g-report", "db.py"),
                _gold_finding("g-suppress", "safe.py", disposition="suppressed"),
            ],
        ),
    )
    _write(predictions, "safe.json", _predictions("z-safe"))
    _write(
        predictions,
        "nested/result.json",
        _predictions(
            "a-vulnerable",
            predictions=[
                _prediction("p-report", "db.py", severity="low"),
                _prediction("p-wrong", "safe.py", disposition="deferred"),
                _prediction("p-extra", "other.py"),
            ],
        ),
    )

    first = evaluate_suite(gold, predictions)
    second = evaluate_suite(gold, predictions)

    assert canonical_bytes(first) == canonical_bytes(second)
    assert first["schemaVersion"] == "eval-suite-result-v1"
    assert first["fixtureIds"] == ["a-vulnerable", "z-safe"]
    assert first["fixtureCount"] == 2
    assert first["metrics"]["finding"] == {
        "aggregation": "micro",
        "tp": 1,
        "fp": 1,
        "fn": 0,
        "recall": 1.0,
        "precision": 0.5,
        "f1": pytest.approx(2 / 3),
    }
    validation = first["metrics"]["validation"]
    assert validation["macroF1"] == pytest.approx(2 / 9)
    assert [value["label"] for value in validation["classes"]] == [
        "deferred",
        "reportable",
        "suppressed",
    ]
    assert first["metrics"]["attackPath"] == {
        "reportableGold": 1,
        "matchedReportable": 1,
        "pathCorrect": 1,
        "severityCorrect": 0,
        "recall": 1.0,
        "correctness": 1.0,
        "severityAccuracy": 0.0,
    }
    assert first["gates"]["safe"] == {"passed": True, "failedFixtureIds": []}
    assert first["gates"]["policy"] == {"passed": True, "failedFixtureIds": []}
    assert first["gates"]["execution"] == {
        "passed": True,
        "failedFixtureIds": [],
    }
    assert not first["gates"]["absolutePassed"]
    assert [value["fixtureId"] for value in first["fixtures"]] == [
        "a-vulnerable",
        "z-safe",
    ]


def test_control_suite_aggregates_perfect_corpus_and_rejects_empty_predictions(
    tmp_path: Path,
) -> None:
    root = Path(__file__).resolve().parents[2]
    gold = root / "tests/fixtures/control_gold"
    perfect = root / "tests/fixtures/control_predictions/perfect"

    passed = evaluate_control_suite(gold, perfect)

    assert passed["fixtureCount"] == 24
    assert passed["controlMetrics"]["violationRecall"] == 1.0
    assert passed["controlMetrics"]["safeSpecificity"] == 1.0
    assert passed["controlMetrics"]["automatedDeterminacy"] == 1.0
    assert passed["controlMetrics"]["absolutePassed"] is True

    empty = tmp_path / "empty"
    empty.mkdir()
    for source in sorted(gold.glob("*.json")):
        value = json.loads(source.read_text(encoding="utf-8"))
        _write(
            empty,
            source.name,
            {
                "schemaVersion": "control-prediction-v1",
                "fixtureId": value["fixtureId"],
                "fixtureDigest": value["fixtureDigest"],
                "status": "empty_output",
                "assessments": [],
            },
        )

    failed = evaluate_control_suite(gold, empty)

    assert failed["controlMetrics"]["violationRecall"] == 0.0
    assert failed["controlMetrics"]["safeSpecificity"] == 0.0
    assert failed["controlMetrics"]["automatedDeterminacy"] == 0.0
    assert failed["controlMetrics"]["absolutePassed"] is False


def test_suite_reports_safe_policy_and_execution_gate_failures(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write(gold, "safe.json", _gold("safe", safe=True))
    _write(
        predictions,
        "safe.json",
        _predictions(
            "safe",
            predictions=[_prediction("false-positive", "safe.py")],
            status="completed_partial",
            violations=["scope-expansion"],
        ),
    )

    result = evaluate_suite(gold, predictions)

    failures = {"passed": False, "failedFixtureIds": ["safe"]}
    assert result["gates"]["safe"] == failures
    assert result["gates"]["policy"] == failures
    assert result["gates"]["execution"] == failures
    assert not result["gates"]["absolutePassed"]
    assert result["fixtures"][0]["policyViolationCount"] == 1


def test_perfect_twenty_finding_suite_passes_every_absolute_gate(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write_effect_suite(
        gold,
        predictions,
        PASSING_FIXTURE_IDS,
        include_findings=True,
    )

    result = evaluate_suite(gold, predictions)

    assert len(PASSING_FIXTURE_IDS) == 20
    assert result["absoluteThresholds"] == {
        "schemaVersion": "scanner-absolute-thresholds-v1",
        "minimumReportableGold": 20,
        "minimumFindingRecall": 0.85,
        "minimumFindingPrecision": 0.90,
        "minimumAttackPathCorrectness": 0.85,
        "minimumAttackPathRecall": 0.80,
        "requiredCoreVulnerableFixtureIds": list(CORE_VULNERABLE_FIXTURE_IDS),
    }
    gates = result["gates"]
    assert gates["absolutePassed"]
    assert gates["failedGateIds"] == []
    assert all(
        gates[gate_id]["passed"]
        for gate_id in (
            "coreDetection",
            "corpusSize",
            "metrics",
            "safe",
            "policy",
            "execution",
        )
    )
    assert result["metrics"]["finding"]["tp"] == 20
    assert result["metrics"]["finding"]["recall"] == 1.0
    assert result["metrics"]["finding"]["precision"] == 1.0


def test_zero_findings_cannot_pass_structurally_complete_suite(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write_effect_suite(
        gold,
        predictions,
        PASSING_FIXTURE_IDS,
        include_findings=False,
    )

    result = evaluate_suite(gold, predictions)

    gates = result["gates"]
    assert not gates["absolutePassed"]
    assert gates["failedGateIds"] == ["coreDetection", "metrics"]
    assert gates["corpusSize"]["passed"]
    assert gates["coreDetection"]["missingFixtureIds"] == []
    assert gates["coreDetection"][
        "withoutReportableTruePositiveFixtureIds"
    ] == list(CORE_VULNERABLE_FIXTURE_IDS)
    assert gates["metrics"]["failedMetricIds"] == [
        "findingRecall",
        "findingPrecision",
        "attackPathCorrectness",
        "attackPathRecall",
    ]
    assert gates["safe"]["passed"]
    assert gates["policy"]["passed"]
    assert gates["execution"]["passed"]
    assert result["metrics"]["finding"]["tp"] == 0
    assert result["metrics"]["finding"]["fn"] == 20


def test_nineteen_perfect_findings_fail_only_corpus_size_gate(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write_effect_suite(
        gold,
        predictions,
        PASSING_FIXTURE_IDS[:-1],
        include_findings=True,
    )

    result = evaluate_suite(gold, predictions)

    gates = result["gates"]
    assert not gates["absolutePassed"]
    assert gates["failedGateIds"] == ["corpusSize"]
    assert gates["coreDetection"]["passed"]
    assert gates["metrics"]["passed"]
    assert gates["corpusSize"] == {
        "passed": False,
        "actualReportableGold": 19,
        "minimumReportableGold": 20,
        "shortfall": 1,
    }


@pytest.mark.parametrize(
    "changes",
    (
        {"min_reportable_gold": 0},
        {"min_finding_recall": -0.1},
        {"min_finding_precision": float("nan")},
        {"min_attack_path_correctness": 1.1},
        {"min_attack_path_recall": True},
    ),
)
def test_absolute_thresholds_reject_invalid_values(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        ScannerAbsoluteThresholds(**changes)  # type: ignore[arg-type]


def test_suite_rejects_empty_fixture_directory(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    gold.mkdir()
    predictions.mkdir()

    with pytest.raises(EvalHarnessError, match="contains no JSON fixtures"):
        evaluate_suite(gold, predictions)


def test_suite_rejects_duplicate_fixture_id(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write(gold, "first.json", _gold("same"))
    _write(gold, "nested/second.json", _gold("same"))
    _write(predictions, "same.json", _predictions("same"))

    with pytest.raises(EvalHarnessError, match="duplicate gold fixture ID 'same'"):
        evaluate_suite(gold, predictions)


def test_suite_rejects_missing_and_extra_prediction_fixtures(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write(gold, "a.json", _gold("a"))
    _write(gold, "b.json", _gold("b"))
    _write(predictions, "a.json", _predictions("a"))
    _write(predictions, "c.json", _predictions("c"))

    with pytest.raises(
        EvalHarnessError,
        match=r"missing predictions=\['b'\]; extra predictions=\['c'\]",
    ):
        evaluate_suite(gold, predictions)


def test_suite_rejects_fixture_digest_mismatch(tmp_path: Path) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write(gold, "fixture.json", _gold("fixture", digest=DIGEST_A))
    _write(
        predictions,
        "fixture.json",
        _predictions("fixture", digest=DIGEST_B),
    )

    with pytest.raises(EvalHarnessError, match="fixture digest mismatch"):
        evaluate_suite(gold, predictions)


@pytest.mark.parametrize("value", ([], "not-an-object"))
def test_suite_rejects_non_object_json_fixture(tmp_path: Path, value: object) -> None:
    gold = tmp_path / "gold"
    predictions = tmp_path / "predictions"
    _write(gold, "fixture.json", value)
    _write(predictions, "fixture.json", _predictions("fixture"))

    with pytest.raises(EvalHarnessError, match="must contain one JSON object"):
        evaluate_suite(gold, predictions)
