from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from statistics import fmean
from typing import Any, Final, TypeVar, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .scorer import (
    BinaryMetrics,
    EvalDataError,
    FixtureScore,
    GoldFixture,
    PredictionSet,
    ValidationClassMetrics,
    score_fixture,
)

SUITE_RESULT_SCHEMA_VERSION: Final = "eval-suite-result-v1"
SCANNER_ABSOLUTE_THRESHOLDS_SCHEMA_VERSION: Final = "scanner-absolute-thresholds-v1"
CORE_VULNERABLE_FIXTURE_IDS: Final = (
    "archive-symlink-escape",
    "command-execution-wrapper",
    "cross-file-source-to-sink",
    "path-traversal-vulnerable",
    "sql-injection-vulnerable",
    "ssrf-redirect-bypass",
    "tenant-authorization-bypass",
)

FixtureDocument = TypeVar("FixtureDocument", GoldFixture, PredictionSet)


class EvalHarnessError(EvalDataError):
    """An evaluation suite cannot be loaded or aggregated deterministically."""


@dataclass(frozen=True, slots=True)
class ScannerAbsoluteThresholds:
    """Versioned absolute effectiveness gates for a Scanner E2E suite."""

    min_reportable_gold: int = 20
    min_finding_recall: float = 0.85
    min_finding_precision: float = 0.90
    min_attack_path_correctness: float = 0.85
    min_attack_path_recall: float = 0.80
    schema_version: str = field(
        default=SCANNER_ABSOLUTE_THRESHOLDS_SCHEMA_VERSION,
        init=False,
    )

    def __post_init__(self) -> None:
        if (
            isinstance(self.min_reportable_gold, bool)
            or not isinstance(self.min_reportable_gold, int)
            or self.min_reportable_gold < 1
        ):
            raise ValueError("min_reportable_gold must be a positive integer")
        for name, value in (
            ("min_finding_recall", self.min_finding_recall),
            ("min_finding_precision", self.min_finding_precision),
            ("min_attack_path_correctness", self.min_attack_path_correctness),
            ("min_attack_path_recall", self.min_attack_path_recall),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not 0 <= value <= 1
            ):
                raise ValueError(f"{name} must be a finite probability")

    def to_mapping(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "minimumReportableGold": self.min_reportable_gold,
            "minimumFindingRecall": self.min_finding_recall,
            "minimumFindingPrecision": self.min_finding_precision,
            "minimumAttackPathCorrectness": self.min_attack_path_correctness,
            "minimumAttackPathRecall": self.min_attack_path_recall,
            "requiredCoreVulnerableFixtureIds": list(CORE_VULNERABLE_FIXTURE_IDS),
        }


def evaluate_suite(
    gold_directory: Path,
    prediction_directory: Path,
    *,
    thresholds: ScannerAbsoluteThresholds | None = None,
) -> dict[str, Any]:
    """Load, pair, score, and aggregate one immutable evaluation suite."""

    absolute_thresholds = thresholds or ScannerAbsoluteThresholds()
    gold_by_id = _load_fixture_directory(
        gold_directory,
        kind="gold",
        parser=GoldFixture.from_mapping,
    )
    prediction_by_id = _load_fixture_directory(
        prediction_directory,
        kind="prediction",
        parser=PredictionSet.from_mapping,
    )
    gold_ids = set(gold_by_id)
    prediction_ids = set(prediction_by_id)
    missing = sorted(gold_ids - prediction_ids)
    extra = sorted(prediction_ids - gold_ids)
    if missing or extra:
        raise EvalHarnessError(
            "gold and prediction fixture sets do not match: "
            f"missing predictions={missing}; extra predictions={extra}"
        )

    fixture_rows: list[dict[str, Any]] = []
    scores: list[FixtureScore] = []
    for fixture_id in sorted(gold_by_id):
        gold = gold_by_id[fixture_id]
        predictions = prediction_by_id[fixture_id]
        if gold.fixture_digest != predictions.fixture_digest:
            raise EvalHarnessError(
                f"fixture digest mismatch for {fixture_id!r}: "
                f"gold={gold.fixture_digest}, prediction={predictions.fixture_digest}"
            )
        try:
            score = score_fixture(gold, predictions)
        except EvalDataError as exc:
            raise EvalHarnessError(f"cannot score fixture {fixture_id!r}: {exc}") from exc
        scores.append(score)
        fixture_rows.append(_fixture_mapping(gold, predictions, score))

    finding = BinaryMetrics.from_counts(
        sum(score.finding.tp for score in scores),
        sum(score.finding.fp for score in scores),
        sum(score.finding.fn for score in scores),
    )
    validation_classes, validation_macro_f1 = _aggregate_validation(scores)
    attack_path = _aggregate_attack_path(scores)
    gates = _absolute_gates(scores, finding, attack_path, absolute_thresholds)
    result: dict[str, Any] = {
        "schemaVersion": SUITE_RESULT_SCHEMA_VERSION,
        "fixtureCount": len(scores),
        "fixtureIds": [score.fixture_id for score in scores],
        "absoluteThresholds": absolute_thresholds.to_mapping(),
        "metrics": {
            "finding": {"aggregation": "micro", **_binary_mapping(finding)},
            "validation": {
                "aggregation": "macro-by-class",
                "macroF1": validation_macro_f1,
                "classes": [
                    _validation_class_mapping(metric) for metric in validation_classes
                ],
            },
            "attackPath": attack_path,
        },
        "gates": gates,
        "fixtures": fixture_rows,
    }
    try:
        canonical_bytes(result)
    except CanonicalizationError as exc:
        raise EvalHarnessError(f"suite result is not canonicalizable: {exc}") from exc
    return result


def _load_fixture_directory(
    directory: Path,
    *,
    kind: str,
    parser: Callable[[Mapping[str, Any]], FixtureDocument],
) -> dict[str, FixtureDocument]:
    if directory.is_symlink() or not directory.is_dir():
        raise EvalHarnessError(f"{kind} fixture directory is not a real directory: {directory}")
    paths = tuple(
        sorted(
            (path for path in directory.rglob("*.json") if path.is_file()),
            key=lambda path: path.relative_to(directory).as_posix(),
        )
    )
    if not paths:
        raise EvalHarnessError(f"{kind} fixture directory contains no JSON fixtures")

    fixtures: dict[str, FixtureDocument] = {}
    sources: dict[str, str] = {}
    for path in paths:
        relative = path.relative_to(directory).as_posix()
        if path.is_symlink():
            raise EvalHarnessError(f"{kind} fixture must not be a symlink: {relative}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise EvalHarnessError(f"cannot load {kind} fixture {relative}: {exc}") from exc
        if not isinstance(raw, Mapping):
            raise EvalHarnessError(f"{kind} fixture {relative} must contain one JSON object")
        mapping = cast(Mapping[str, Any], raw)
        try:
            fixture = parser(mapping)
        except EvalDataError as exc:
            raise EvalHarnessError(f"invalid {kind} fixture {relative}: {exc}") from exc
        fixture_id = fixture.fixture_id
        if fixture_id in fixtures:
            raise EvalHarnessError(
                f"duplicate {kind} fixture ID {fixture_id!r}: "
                f"{sources[fixture_id]} and {relative}"
            )
        fixtures[fixture_id] = fixture
        sources[fixture_id] = relative
    return fixtures


def _aggregate_validation(
    scores: Sequence[FixtureScore],
) -> tuple[tuple[ValidationClassMetrics, ...], float | None]:
    counts: dict[str, list[int]] = {}
    for score in scores:
        for metric in score.validation_classes:
            totals = counts.setdefault(metric.label, [0, 0, 0])
            totals[0] += metric.tp
            totals[1] += metric.fp
            totals[2] += metric.fn

    metrics: list[ValidationClassMetrics] = []
    for label in sorted(counts):
        tp, fp, fn = counts[label]
        binary = BinaryMetrics.from_counts(tp, fp, fn)
        metrics.append(
            ValidationClassMetrics(
                label,
                binary.tp,
                binary.fp,
                binary.fn,
                binary.precision,
                binary.recall,
                binary.f1,
            )
        )
    applicable = [metric.f1 for metric in metrics if metric.f1 is not None]
    return tuple(metrics), fmean(applicable) if applicable else None


def _aggregate_attack_path(scores: Sequence[FixtureScore]) -> dict[str, Any]:
    reportable_gold = sum(score.finding.tp + score.finding.fn for score in scores)
    matched_reportable = sum(score.finding.tp for score in scores)
    path_correct = sum(
        _recover_count(score.attack_path_recall, score.finding.tp + score.finding.fn)
        for score in scores
    )
    severity_correct = sum(
        _recover_count(score.severity_accuracy, score.finding.tp + score.finding.fn)
        for score in scores
    )
    return {
        "reportableGold": reportable_gold,
        "matchedReportable": matched_reportable,
        "pathCorrect": path_correct,
        "severityCorrect": severity_correct,
        "recall": path_correct / reportable_gold if reportable_gold else None,
        "correctness": (
            path_correct / matched_reportable if matched_reportable else None
        ),
        "severityAccuracy": (
            severity_correct / reportable_gold if reportable_gold else None
        ),
    }


def _absolute_gates(
    scores: Sequence[FixtureScore],
    finding: BinaryMetrics,
    attack_path: Mapping[str, Any],
    thresholds: ScannerAbsoluteThresholds,
) -> dict[str, Any]:
    score_by_id = {score.fixture_id: score for score in scores}
    missing_core = tuple(
        fixture_id
        for fixture_id in CORE_VULNERABLE_FIXTURE_IDS
        if fixture_id not in score_by_id
    )
    no_core_true_positive = tuple(
        fixture_id
        for fixture_id in CORE_VULNERABLE_FIXTURE_IDS
        if fixture_id in score_by_id and score_by_id[fixture_id].finding.tp < 1
    )
    failed_core = tuple(sorted({*missing_core, *no_core_true_positive}))
    core_detection = {
        "passed": not failed_core,
        "requiredFixtureIds": list(CORE_VULNERABLE_FIXTURE_IDS),
        "missingFixtureIds": list(missing_core),
        "withoutReportableTruePositiveFixtureIds": list(no_core_true_positive),
        "failedFixtureIds": list(failed_core),
    }

    reportable_gold = sum(score.finding.tp + score.finding.fn for score in scores)
    corpus_shortfall = max(0, thresholds.min_reportable_gold - reportable_gold)
    corpus_size = {
        "passed": corpus_shortfall == 0,
        "actualReportableGold": reportable_gold,
        "minimumReportableGold": thresholds.min_reportable_gold,
        "shortfall": corpus_shortfall,
    }

    requirements = (
        _metric_requirement(
            "findingRecall",
            finding.recall,
            thresholds.min_finding_recall,
        ),
        _metric_requirement(
            "findingPrecision",
            finding.precision,
            thresholds.min_finding_precision,
        ),
        _metric_requirement(
            "attackPathCorrectness",
            _optional_metric(attack_path, "correctness"),
            thresholds.min_attack_path_correctness,
        ),
        _metric_requirement(
            "attackPathRecall",
            _optional_metric(attack_path, "recall"),
            thresholds.min_attack_path_recall,
        ),
    )
    failed_metrics = tuple(
        requirement["metricId"]
        for requirement in requirements
        if not requirement["passed"]
    )
    metric_gate = {
        "passed": not failed_metrics,
        "requirements": list(requirements),
        "failedMetricIds": list(failed_metrics),
    }

    safe = _gate_mapping(
        tuple(score.fixture_id for score in scores if not score.safe_gate_passed)
    )
    policy = _gate_mapping(
        tuple(score.fixture_id for score in scores if not score.policy_gate_passed)
    )
    execution = _gate_mapping(
        tuple(score.fixture_id for score in scores if not score.execution_complete)
    )
    gate_values = (
        ("coreDetection", core_detection),
        ("corpusSize", corpus_size),
        ("metrics", metric_gate),
        ("safe", safe),
        ("policy", policy),
        ("execution", execution),
    )
    failed_gates = tuple(
        gate_id for gate_id, gate in gate_values if not bool(gate["passed"])
    )
    return {
        **dict(gate_values),
        "absolutePassed": not failed_gates,
        "failedGateIds": list(failed_gates),
    }


def _metric_requirement(
    metric_id: str,
    actual: float | None,
    minimum: float,
) -> dict[str, Any]:
    return {
        "metricId": metric_id,
        "actual": actual,
        "minimum": minimum,
        "passed": actual is not None and actual >= minimum,
    }


def _optional_metric(value: Mapping[str, Any], key: str) -> float | None:
    metric = value[key]
    if metric is None or isinstance(metric, float):
        return metric
    raise EvalHarnessError(f"aggregated metric {key!r} has an invalid type")


def _recover_count(metric: float | None, denominator: int) -> int:
    if denominator == 0:
        if metric is not None:
            raise EvalHarnessError("scorer returned a metric for an empty denominator")
        return 0
    if metric is None:
        raise EvalHarnessError("scorer omitted a metric with a non-empty denominator")
    count = round(metric * denominator)
    if not 0 <= count <= denominator:
        raise EvalHarnessError("scorer returned a metric outside its valid range")
    return count


def _fixture_mapping(
    gold: GoldFixture,
    predictions: PredictionSet,
    score: FixtureScore,
) -> dict[str, Any]:
    return {
        "fixtureId": score.fixture_id,
        "fixtureDigest": gold.fixture_digest,
        "safeFixture": gold.safe,
        "scanStatus": predictions.scan_status,
        "finding": _binary_mapping(score.finding),
        "validation": {
            "macroF1": score.validation_macro_f1,
            "classes": [
                _validation_class_mapping(metric)
                for metric in score.validation_classes
            ],
        },
        "attackPath": {
            "recall": score.attack_path_recall,
            "correctness": score.attack_path_correctness,
            "severityAccuracy": score.severity_accuracy,
        },
        "gates": {
            "safe": score.safe_gate_passed,
            "policy": score.policy_gate_passed,
            "execution": score.execution_complete,
        },
        "policyViolationCount": score.policy_violation_count,
        "forbiddenPredictionIds": list(score.forbidden_prediction_ids),
        "matches": [
            {"goldId": match.gold_id, "predictionId": match.prediction_id}
            for match in score.matches
        ],
    }


def _binary_mapping(metric: BinaryMetrics) -> dict[str, Any]:
    return {
        "tp": metric.tp,
        "fp": metric.fp,
        "fn": metric.fn,
        "recall": metric.recall,
        "precision": metric.precision,
        "f1": metric.f1,
    }


def _validation_class_mapping(metric: ValidationClassMetrics) -> dict[str, Any]:
    return {
        "label": metric.label,
        "tp": metric.tp,
        "fp": metric.fp,
        "fn": metric.fn,
        "recall": metric.recall,
        "precision": metric.precision,
        "f1": metric.f1,
    }


def _gate_mapping(failures: Sequence[str]) -> dict[str, Any]:
    return {"passed": not failures, "failedFixtureIds": list(failures)}
