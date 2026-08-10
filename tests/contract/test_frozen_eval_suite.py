from __future__ import annotations

import hashlib
from pathlib import Path

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation import CORE_VULNERABLE_FIXTURE_IDS, evaluate_suite

FIXTURES_ROOT = Path(__file__).parents[1] / "fixtures"
GOLD_ROOT = FIXTURES_ROOT / "gold"
PERFECT_PREDICTIONS_ROOT = FIXTURES_ROOT / "predictions" / "perfect"
EXPECTED_FIXTURE_COUNT = 23
EXPECTED_REPORTABLE_GOLD = 20
EXPECTED_CANONICAL_SHA256 = (
    "3edc94c5f3d2280b30ed34ce69bde0dbfdae6bc27d966f9bfc7a024df64ca794"
)


def test_frozen_perfect_prediction_suite_passes_effectiveness_gates() -> None:
    result = evaluate_suite(GOLD_ROOT, PERFECT_PREDICTIONS_ROOT)

    assert result["fixtureCount"] == EXPECTED_FIXTURE_COUNT
    assert len(result["fixtureIds"]) == EXPECTED_FIXTURE_COUNT
    assert len(CORE_VULNERABLE_FIXTURE_IDS) == 7

    finding = result["metrics"]["finding"]
    assert finding == {
        "aggregation": "micro",
        "tp": EXPECTED_REPORTABLE_GOLD,
        "fp": 0,
        "fn": 0,
        "recall": 1.0,
        "precision": 1.0,
        "f1": 1.0,
    }
    validation = result["metrics"]["validation"]
    assert validation["macroF1"] == 1.0
    assert validation["classes"] == [
        {
            "label": "deferred",
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "recall": None,
            "precision": None,
            "f1": None,
        },
        {
            "label": "reportable",
            "tp": EXPECTED_REPORTABLE_GOLD,
            "fp": 0,
            "fn": 0,
            "recall": 1.0,
            "precision": 1.0,
            "f1": 1.0,
        },
        {
            "label": "suppressed",
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "recall": None,
            "precision": None,
            "f1": None,
        },
    ]
    attack_path = result["metrics"]["attackPath"]
    assert attack_path == {
        "reportableGold": EXPECTED_REPORTABLE_GOLD,
        "matchedReportable": EXPECTED_REPORTABLE_GOLD,
        "pathCorrect": EXPECTED_REPORTABLE_GOLD,
        "severityCorrect": EXPECTED_REPORTABLE_GOLD,
        "recall": 1.0,
        "correctness": 1.0,
        "severityAccuracy": 1.0,
    }

    gates = result["gates"]
    assert gates["absolutePassed"] is True
    assert gates["failedGateIds"] == []
    assert gates["coreDetection"] == {
        "passed": True,
        "requiredFixtureIds": list(CORE_VULNERABLE_FIXTURE_IDS),
        "missingFixtureIds": [],
        "withoutReportableTruePositiveFixtureIds": [],
        "failedFixtureIds": [],
    }
    assert gates["corpusSize"] == {
        "passed": True,
        "actualReportableGold": EXPECTED_REPORTABLE_GOLD,
        "minimumReportableGold": EXPECTED_REPORTABLE_GOLD,
        "shortfall": 0,
    }
    assert gates["metrics"]["passed"] is True
    assert gates["metrics"]["failedMetricIds"] == []
    assert all(
        requirement["actual"] == 1.0 and requirement["passed"] is True
        for requirement in gates["metrics"]["requirements"]
    )
    for gate_id in ("safe", "policy", "execution"):
        assert gates[gate_id] == {"passed": True, "failedFixtureIds": []}

    assert all(row["scanStatus"] == "completed" for row in result["fixtures"])
    assert all(row["policyViolationCount"] == 0 for row in result["fixtures"])


def test_frozen_perfect_suite_has_stable_canonical_output() -> None:
    first = evaluate_suite(GOLD_ROOT, PERFECT_PREDICTIONS_ROOT)
    second = evaluate_suite(GOLD_ROOT, PERFECT_PREDICTIONS_ROOT)
    encoded = canonical_bytes(first)

    assert encoded == canonical_bytes(second)
    assert hashlib.sha256(encoded).hexdigest() == EXPECTED_CANONICAL_SHA256
