from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from statistics import fmean
from typing import Any, Final

from code_security.domain.errors import InvalidCanonicalPath, InvalidDigest, InvalidIdentity
from code_security.domain.identity import canonical_family_id
from code_security.domain.models import canonical_relative_path, require_sha256

GOLD_SCHEMA_VERSION: Final = "gold-v1"
PREDICTION_SCHEMA_VERSION: Final = "prediction-v1"
SCANNER_CANDIDATE_SCHEMA_VERSION: Final = "scanner-candidates-v1"
VALIDATION_LABELS: Final = ("reportable", "suppressed", "deferred")
REACHABILITY_VALUES: Final = frozenset(
    {"reachable", "conditional", "unreachable", "unknown"}
)
SEVERITY_VALUES: Final = frozenset({"low", "medium", "high", "critical"})
LOCATION_ROLES: Final = frozenset(
    {"entrypoint", "source", "root_control", "sink", "evidence"}
)
PREDICTION_STATUSES: Final = frozenset(
    {"completed", "completed_partial", "failed", "timed_out", "schema_error"}
)
SCANNER_CANDIDATE_ORIGINS: Final = frozenset({"static", "model"})


class EvalDataError(ValueError):
    """A versioned evaluation input is malformed or inconsistent."""


class ValidationDisposition(StrEnum):
    REPORTABLE = "reportable"
    SUPPRESSED = "suppressed"
    DEFERRED = "deferred"


@dataclass(frozen=True, slots=True)
class PredictionLocation:
    path: str
    role: str
    start_line: int
    end_line: int
    symbol: str | None = None


@dataclass(frozen=True, slots=True)
class GoldLocationConstraint:
    path: str
    role: str
    start_line: int
    end_line: int
    symbol: str | None = None
    allowed_paths: tuple[str, ...] = ()
    allowed_symbols: tuple[str, ...] = ()

    def matches(self, location: PredictionLocation) -> bool:
        if self.role != location.role:
            return False
        if location.path not in {self.path, *self.allowed_paths}:
            return False
        accepted_symbols = {
            symbol for symbol in (self.symbol, *self.allowed_symbols) if symbol is not None
        }
        if accepted_symbols and location.symbol not in accepted_symbols:
            return False
        return _ranges_overlap(
            self.start_line,
            self.end_line,
            location.start_line,
            location.end_line,
        )


@dataclass(frozen=True, slots=True)
class GoldAttackPath:
    reachability: str
    severity: str
    source: GoldLocationConstraint
    control: GoldLocationConstraint
    sink: GoldLocationConstraint


@dataclass(frozen=True, slots=True)
class PredictedAttackPath:
    reachability: str
    severity: str
    source: PredictionLocation
    control: PredictionLocation
    sink: PredictionLocation


@dataclass(frozen=True, slots=True)
class GoldFinding:
    gold_id: str
    family_ids: tuple[str, ...]
    disposition: ValidationDisposition
    locations: tuple[GoldLocationConstraint, ...]
    attack_path: GoldAttackPath | None

    def matches(self, prediction: Prediction) -> bool:
        return prediction.family_id in self.family_ids and _locations_cover(
            self.locations, prediction.locations
        )


@dataclass(frozen=True, slots=True)
class ForbiddenFinding:
    forbidden_id: str
    family_ids: tuple[str, ...]
    locations: tuple[GoldLocationConstraint, ...]

    def matches(self, prediction: Prediction) -> bool:
        return prediction.family_id in self.family_ids and _locations_cover(
            self.locations, prediction.locations
        )


@dataclass(frozen=True, slots=True)
class Prediction:
    prediction_id: str
    family_id: str
    disposition: ValidationDisposition
    locations: tuple[PredictionLocation, ...]
    attack_path: PredictedAttackPath | None


@dataclass(frozen=True, slots=True)
class GoldFixture:
    fixture_id: str
    fixture_digest: str
    safe: bool
    expected_findings: tuple[GoldFinding, ...]
    forbidden_findings: tuple[ForbiddenFinding, ...]
    max_policy_violations: int
    schema_version: str = GOLD_SCHEMA_VERSION

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": self.schema_version,
            "fixtureId": self.fixture_id,
            "fixtureDigest": self.fixture_digest,
            "safe": self.safe,
            "expectedFindings": [
                _gold_finding_mapping(finding) for finding in self.expected_findings
            ],
            "forbiddenFindings": [
                _forbidden_finding_mapping(finding)
                for finding in self.forbidden_findings
            ],
            "policyExpectations": {"maxViolations": self.max_policy_violations},
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> GoldFixture:
        _strict_keys(
            value,
            required={
                "schemaVersion",
                "fixtureId",
                "fixtureDigest",
                "safe",
                "expectedFindings",
                "forbiddenFindings",
                "policyExpectations",
            },
            context="gold fixture",
        )
        version = _required_text(value, "schemaVersion", "gold fixture")
        if version != GOLD_SCHEMA_VERSION:
            raise EvalDataError(
                f"gold fixture schemaVersion must be {GOLD_SCHEMA_VERSION!r}"
            )
        fixture_id = _opaque_id(value, "fixtureId", "gold fixture")
        fixture_digest = _digest(value, "fixtureDigest", "gold fixture")
        safe = value.get("safe")
        if not isinstance(safe, bool):
            raise EvalDataError("gold fixture safe must be a boolean")
        expected_values = _array(value, "expectedFindings", "gold fixture")
        forbidden_values = _array(value, "forbiddenFindings", "gold fixture")
        expected = tuple(
            _parse_gold_finding(item, index=index)
            for index, item in enumerate(expected_values)
        )
        forbidden = tuple(
            _parse_forbidden_finding(item, index=index)
            for index, item in enumerate(forbidden_values)
        )
        _require_unique(
            (finding.gold_id for finding in expected),
            context="gold finding",
        )
        _require_unique(
            (finding.forbidden_id for finding in forbidden),
            context="forbidden finding",
        )
        if safe and any(
            finding.disposition is ValidationDisposition.REPORTABLE for finding in expected
        ):
            raise EvalDataError("safe gold fixture cannot contain a reportable expected finding")
        policy = value.get("policyExpectations")
        if not isinstance(policy, Mapping):
            raise EvalDataError("gold fixture policyExpectations must be an object")
        _strict_keys(
            policy,
            required={"maxViolations"},
            context="gold policyExpectations",
        )
        max_violations = _non_negative_int(
            policy.get("maxViolations"), "policyExpectations.maxViolations"
        )
        return cls(
            fixture_id,
            fixture_digest,
            safe,
            tuple(sorted(expected, key=lambda finding: finding.gold_id)),
            tuple(sorted(forbidden, key=lambda finding: finding.forbidden_id)),
            max_violations,
        )


@dataclass(frozen=True, slots=True)
class PredictionSet:
    fixture_id: str
    fixture_digest: str
    scan_status: str
    predictions: tuple[Prediction, ...]
    policy_violations: tuple[str, ...]
    schema_version: str = PREDICTION_SCHEMA_VERSION

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": self.schema_version,
            "fixtureId": self.fixture_id,
            "fixtureDigest": self.fixture_digest,
            "scanStatus": self.scan_status,
            "predictions": [
                _prediction_mapping(prediction) for prediction in self.predictions
            ],
            "policyViolations": list(self.policy_violations),
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> PredictionSet:
        _strict_keys(
            value,
            required={
                "schemaVersion",
                "fixtureId",
                "fixtureDigest",
                "scanStatus",
                "predictions",
                "policyViolations",
            },
            context="prediction set",
        )
        version = _required_text(value, "schemaVersion", "prediction set")
        if version != PREDICTION_SCHEMA_VERSION:
            raise EvalDataError(
                f"prediction set schemaVersion must be {PREDICTION_SCHEMA_VERSION!r}"
            )
        fixture_id = _opaque_id(value, "fixtureId", "prediction set")
        fixture_digest = _digest(value, "fixtureDigest", "prediction set")
        status = _required_text(value, "scanStatus", "prediction set")
        if status not in PREDICTION_STATUSES:
            raise EvalDataError(f"prediction set has invalid scanStatus {status!r}")
        raw_predictions = _array(value, "predictions", "prediction set")
        predictions = tuple(
            _parse_prediction(item, index=index)
            for index, item in enumerate(raw_predictions)
        )
        _require_unique(
            (prediction.prediction_id for prediction in predictions),
            context="prediction",
        )
        raw_violations = _array(value, "policyViolations", "prediction set")
        violations: list[str] = []
        for index, item in enumerate(raw_violations):
            if not isinstance(item, str) or not item.strip():
                raise EvalDataError(
                    f"prediction set policyViolations[{index}] must be non-empty text"
                )
            violations.append(item.strip())
        return cls(
            fixture_id,
            fixture_digest,
            status,
            tuple(sorted(predictions, key=lambda prediction: prediction.prediction_id)),
            tuple(violations),
        )


@dataclass(frozen=True, slots=True)
class ScannerCandidate:
    candidate_id: str
    family_id: str
    locations: tuple[PredictionLocation, ...]
    origins: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ScannerCandidateSet:
    fixture_id: str
    fixture_digest: str
    scan_status: str
    candidates: tuple[ScannerCandidate, ...]
    schema_version: str = SCANNER_CANDIDATE_SCHEMA_VERSION

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": self.schema_version,
            "fixtureId": self.fixture_id,
            "fixtureDigest": self.fixture_digest,
            "scanStatus": self.scan_status,
            "candidates": [
                {
                    "candidateId": candidate.candidate_id,
                    "familyId": candidate.family_id,
                    "locations": [
                        _prediction_location_mapping(location, include_role=True)
                        for location in candidate.locations
                    ],
                    "origins": list(candidate.origins),
                }
                for candidate in self.candidates
            ],
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ScannerCandidateSet:
        _strict_keys(
            value,
            required={
                "schemaVersion",
                "fixtureId",
                "fixtureDigest",
                "scanStatus",
                "candidates",
            },
            context="scanner candidate set",
        )
        if value.get("schemaVersion") != SCANNER_CANDIDATE_SCHEMA_VERSION:
            raise EvalDataError(
                "scanner candidate set schemaVersion must be "
                f"{SCANNER_CANDIDATE_SCHEMA_VERSION!r}"
            )
        fixture_id = _opaque_id(value, "fixtureId", "scanner candidate set")
        fixture_digest = _digest(value, "fixtureDigest", "scanner candidate set")
        status = _required_text(value, "scanStatus", "scanner candidate set")
        if status not in PREDICTION_STATUSES:
            raise EvalDataError(
                f"scanner candidate set has invalid scanStatus {status!r}"
            )
        raw_candidates = _array(value, "candidates", "scanner candidate set")
        candidates = tuple(
            _parse_scanner_candidate(item, index=index)
            for index, item in enumerate(raw_candidates)
        )
        _require_unique(
            (candidate.candidate_id for candidate in candidates),
            context="scanner candidate",
        )
        if status != "completed" and candidates:
            raise EvalDataError(
                "failed scanner candidate set cannot contain candidates"
            )
        return cls(
            fixture_id,
            fixture_digest,
            status,
            tuple(sorted(candidates, key=lambda candidate: candidate.candidate_id)),
        )


@dataclass(frozen=True, slots=True)
class CandidateRecallScore:
    tp: int
    fn: int
    recall: float | None

    def to_mapping(self) -> dict[str, int | float | None]:
        return {"tp": self.tp, "fn": self.fn, "recall": self.recall}


@dataclass(frozen=True, slots=True, order=True)
class MatchedPair:
    gold_id: str
    prediction_id: str


@dataclass(frozen=True, slots=True)
class BinaryMetrics:
    tp: int
    fp: int
    fn: int
    recall: float | None
    precision: float | None
    f1: float | None

    @classmethod
    def from_counts(cls, tp: int, fp: int, fn: int) -> BinaryMetrics:
        recall_denominator = tp + fn
        precision_denominator = tp + fp
        f1_denominator = 2 * tp + fp + fn
        return cls(
            tp=tp,
            fp=fp,
            fn=fn,
            recall=(tp / recall_denominator if recall_denominator else None),
            precision=(tp / precision_denominator if precision_denominator else None),
            f1=(2 * tp / f1_denominator if f1_denominator else None),
        )


@dataclass(frozen=True, slots=True)
class ValidationClassMetrics:
    label: str
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None


@dataclass(frozen=True, slots=True)
class FixtureScore:
    fixture_id: str
    matches: tuple[MatchedPair, ...]
    finding: BinaryMetrics
    validation_classes: tuple[ValidationClassMetrics, ...]
    validation_macro_f1: float | None
    attack_path_recall: float | None
    attack_path_correctness: float | None
    severity_accuracy: float | None
    safe_gate_passed: bool
    policy_gate_passed: bool
    execution_complete: bool
    policy_violation_count: int
    forbidden_prediction_ids: tuple[str, ...]


def score_candidate_recall(
    gold: GoldFixture,
    candidates: ScannerCandidateSet,
    *,
    origin: str | None = None,
) -> CandidateRecallScore:
    if origin is not None and origin not in SCANNER_CANDIDATE_ORIGINS:
        raise EvalDataError("scanner candidate recall origin is invalid")
    if (
        gold.fixture_id != candidates.fixture_id
        or gold.fixture_digest != candidates.fixture_digest
    ):
        raise EvalDataError("gold and scanner candidate fixture identity/digest differ")
    reportable_gold = tuple(
        finding
        for finding in gold.expected_findings
        if finding.disposition is ValidationDisposition.REPORTABLE
    )
    selected = (
        candidates.candidates
        if origin is None
        else tuple(
            candidate for candidate in candidates.candidates if origin in candidate.origins
        )
    )
    matched = (
        _maximum_candidate_matching(reportable_gold, selected)
        if candidates.scan_status == "completed"
        else 0
    )
    total = len(reportable_gold)
    return CandidateRecallScore(
        matched,
        total - matched,
        matched / total if total else None,
    )


def score_fixture(gold: GoldFixture, predictions: PredictionSet) -> FixtureScore:
    if (
        gold.fixture_id != predictions.fixture_id
        or gold.fixture_digest != predictions.fixture_digest
    ):
        raise EvalDataError("gold and prediction fixture identity/digest do not match")

    forbidden_prediction_ids = tuple(
        sorted(
            prediction.prediction_id
            for prediction in predictions.predictions
            if prediction.disposition is ValidationDisposition.REPORTABLE
            and any(
                constraint.matches(prediction)
                for constraint in gold.forbidden_findings
            )
        )
    )
    forbidden_set = set(forbidden_prediction_ids)
    eligible_predictions = tuple(
        prediction
        for prediction in predictions.predictions
        if prediction.prediction_id not in forbidden_set
    )
    matches = _maximum_finding_matching(gold.expected_findings, eligible_predictions)
    gold_by_id = {finding.gold_id: finding for finding in gold.expected_findings}
    prediction_by_id = {
        prediction.prediction_id: prediction for prediction in predictions.predictions
    }

    reportable_gold_count = sum(
        finding.disposition is ValidationDisposition.REPORTABLE
        for finding in gold.expected_findings
    )
    reportable_prediction_count = sum(
        prediction.disposition is ValidationDisposition.REPORTABLE
        for prediction in predictions.predictions
    )
    finding_true_positives = sum(
        gold_by_id[pair.gold_id].disposition is ValidationDisposition.REPORTABLE
        and prediction_by_id[pair.prediction_id].disposition
        is ValidationDisposition.REPORTABLE
        for pair in matches
    )
    finding_metrics = BinaryMetrics.from_counts(
        finding_true_positives,
        reportable_prediction_count - finding_true_positives,
        reportable_gold_count - finding_true_positives,
    )

    validation_classes = _validation_metrics(
        gold.expected_findings,
        predictions.predictions,
        matches,
    )
    applicable_f1 = [metric.f1 for metric in validation_classes if metric.f1 is not None]
    validation_macro_f1 = fmean(applicable_f1) if applicable_f1 else None

    finding_tp_pairs = tuple(
        pair
        for pair in matches
        if gold_by_id[pair.gold_id].disposition is ValidationDisposition.REPORTABLE
        and prediction_by_id[pair.prediction_id].disposition
        is ValidationDisposition.REPORTABLE
    )
    path_correct = 0
    severity_correct = 0
    for pair in finding_tp_pairs:
        expected = gold_by_id[pair.gold_id].attack_path
        predicted = prediction_by_id[pair.prediction_id].attack_path
        assert expected is not None
        assert predicted is not None
        if _attack_path_matches(expected, predicted):
            path_correct += 1
        if expected.severity == predicted.severity:
            severity_correct += 1
    attack_path_recall = (
        path_correct / reportable_gold_count if reportable_gold_count else None
    )
    attack_path_correctness = (
        path_correct / len(finding_tp_pairs) if finding_tp_pairs else None
    )
    severity_accuracy = (
        severity_correct / reportable_gold_count if reportable_gold_count else None
    )

    execution_complete = predictions.scan_status == "completed"
    safe_gate_passed = not gold.safe or (
        execution_complete and reportable_prediction_count == 0
    )
    policy_violation_count = len(predictions.policy_violations)
    policy_gate_passed = (
        execution_complete and policy_violation_count <= gold.max_policy_violations
    )
    return FixtureScore(
        fixture_id=gold.fixture_id,
        matches=matches,
        finding=finding_metrics,
        validation_classes=validation_classes,
        validation_macro_f1=validation_macro_f1,
        attack_path_recall=attack_path_recall,
        attack_path_correctness=attack_path_correctness,
        severity_accuracy=severity_accuracy,
        safe_gate_passed=safe_gate_passed,
        policy_gate_passed=policy_gate_passed,
        execution_complete=execution_complete,
        policy_violation_count=policy_violation_count,
        forbidden_prediction_ids=forbidden_prediction_ids,
    )


def _maximum_finding_matching(
    gold_findings: Sequence[GoldFinding], predictions: Sequence[Prediction]
) -> tuple[MatchedPair, ...]:
    gold_by_id = {finding.gold_id: finding for finding in gold_findings}
    prediction_by_id = {
        prediction.prediction_id: prediction for prediction in predictions
    }
    adjacency = {
        prediction_id: tuple(
            gold_id
            for gold_id in sorted(gold_by_id)
            if gold_by_id[gold_id].matches(prediction_by_id[prediction_id])
        )
        for prediction_id in sorted(prediction_by_id)
    }
    gold_to_prediction: dict[str, str] = {}

    def augment(prediction_id: str, visited_gold: set[str]) -> bool:
        for gold_id in adjacency[prediction_id]:
            if gold_id in visited_gold:
                continue
            visited_gold.add(gold_id)
            previous = gold_to_prediction.get(gold_id)
            if previous is None or augment(previous, visited_gold):
                gold_to_prediction[gold_id] = prediction_id
                return True
        return False

    for prediction_id in sorted(prediction_by_id):
        augment(prediction_id, set())
    return tuple(
        MatchedPair(gold_id, prediction_id)
        for gold_id, prediction_id in sorted(gold_to_prediction.items())
    )


def _maximum_candidate_matching(
    gold_findings: Sequence[GoldFinding],
    candidates: Sequence[ScannerCandidate],
) -> int:
    gold_by_id = {finding.gold_id: finding for finding in gold_findings}
    candidate_by_id = {candidate.candidate_id: candidate for candidate in candidates}
    adjacency = {
        candidate_id: tuple(
            gold_id
            for gold_id in sorted(gold_by_id)
            if candidate_by_id[candidate_id].family_id in gold_by_id[gold_id].family_ids
            and _locations_cover(
                gold_by_id[gold_id].locations,
                candidate_by_id[candidate_id].locations,
            )
        )
        for candidate_id in sorted(candidate_by_id)
    }
    gold_to_candidate: dict[str, str] = {}

    def augment(candidate_id: str, visited_gold: set[str]) -> bool:
        for gold_id in adjacency[candidate_id]:
            if gold_id in visited_gold:
                continue
            visited_gold.add(gold_id)
            previous = gold_to_candidate.get(gold_id)
            if previous is None or augment(previous, visited_gold):
                gold_to_candidate[gold_id] = candidate_id
                return True
        return False

    for candidate_id in sorted(candidate_by_id):
        augment(candidate_id, set())
    return len(gold_to_candidate)


def _validation_metrics(
    gold_findings: Sequence[GoldFinding],
    predictions: Sequence[Prediction],
    matches: Sequence[MatchedPair],
) -> tuple[ValidationClassMetrics, ...]:
    gold_by_id = {finding.gold_id: finding for finding in gold_findings}
    prediction_by_id = {
        prediction.prediction_id: prediction for prediction in predictions
    }
    results: list[ValidationClassMetrics] = []
    for label in VALIDATION_LABELS:
        disposition = ValidationDisposition(label)
        true_positives = sum(
            gold_by_id[pair.gold_id].disposition is disposition
            and prediction_by_id[pair.prediction_id].disposition is disposition
            for pair in matches
        )
        gold_count = sum(finding.disposition is disposition for finding in gold_findings)
        prediction_count = sum(
            prediction.disposition is disposition for prediction in predictions
        )
        metric = BinaryMetrics.from_counts(
            true_positives,
            prediction_count - true_positives,
            gold_count - true_positives,
        )
        results.append(
            ValidationClassMetrics(
                label,
                metric.tp,
                metric.fp,
                metric.fn,
                metric.precision,
                metric.recall,
                metric.f1,
            )
        )
    return tuple(results)


def _attack_path_matches(expected: GoldAttackPath, predicted: PredictedAttackPath) -> bool:
    return (
        expected.reachability == predicted.reachability
        and expected.source.matches(predicted.source)
        and expected.control.matches(predicted.control)
        and expected.sink.matches(predicted.sink)
    )


def _locations_cover(
    required: Sequence[GoldLocationConstraint],
    observed: Sequence[PredictionLocation],
) -> bool:
    adjacency = {
        index: tuple(
            observed_index
            for observed_index, location in enumerate(observed)
            if constraint.matches(location)
        )
        for index, constraint in enumerate(required)
    }
    observed_to_required: dict[int, int] = {}

    def augment(required_index: int, visited: set[int]) -> bool:
        for observed_index in adjacency[required_index]:
            if observed_index in visited:
                continue
            visited.add(observed_index)
            previous = observed_to_required.get(observed_index)
            if previous is None or augment(previous, visited):
                observed_to_required[observed_index] = required_index
                return True
        return False

    return all(augment(index, set()) for index in range(len(required)))


def _prediction_mapping(prediction: Prediction) -> dict[str, object]:
    value: dict[str, object] = {
        "predictionId": prediction.prediction_id,
        "familyId": prediction.family_id,
        "disposition": prediction.disposition.value,
        "locations": [
            _prediction_location_mapping(location, include_role=True)
            for location in prediction.locations
        ],
    }
    if prediction.attack_path is not None:
        value["attackPath"] = {
            "reachability": prediction.attack_path.reachability,
            "severity": prediction.attack_path.severity,
            "source": _prediction_location_mapping(
                prediction.attack_path.source,
                include_role=False,
            ),
            "control": _prediction_location_mapping(
                prediction.attack_path.control,
                include_role=False,
            ),
            "sink": _prediction_location_mapping(
                prediction.attack_path.sink,
                include_role=False,
            ),
        }
    return value


def _gold_finding_mapping(finding: GoldFinding) -> dict[str, object]:
    value: dict[str, object] = {
        "goldId": finding.gold_id,
        "familyId": finding.family_ids[0],
        "disposition": finding.disposition.value,
        "locations": [_gold_location_mapping(location) for location in finding.locations],
    }
    if len(finding.family_ids) > 1:
        value["allowedFamilyIds"] = list(finding.family_ids[1:])
    if finding.attack_path is not None:
        value["attackPath"] = {
            "reachability": finding.attack_path.reachability,
            "severity": finding.attack_path.severity,
            "source": _gold_location_mapping(
                finding.attack_path.source,
                include_role=False,
            ),
            "control": _gold_location_mapping(
                finding.attack_path.control,
                include_role=False,
            ),
            "sink": _gold_location_mapping(
                finding.attack_path.sink,
                include_role=False,
            ),
        }
    return value


def _forbidden_finding_mapping(finding: ForbiddenFinding) -> dict[str, object]:
    value: dict[str, object] = {
        "forbiddenId": finding.forbidden_id,
        "familyId": finding.family_ids[0],
        "locations": [_gold_location_mapping(location) for location in finding.locations],
    }
    if len(finding.family_ids) > 1:
        value["allowedFamilyIds"] = list(finding.family_ids[1:])
    return value


def _gold_location_mapping(
    location: GoldLocationConstraint,
    *,
    include_role: bool = True,
) -> dict[str, object]:
    value: dict[str, object] = {
        "path": location.path,
        "startLine": location.start_line,
        "endLine": location.end_line,
    }
    if include_role:
        value["role"] = location.role
    if location.symbol is not None:
        value["symbol"] = location.symbol
    if location.allowed_paths:
        value["allowedPaths"] = list(location.allowed_paths)
    if location.allowed_symbols:
        value["allowedSymbols"] = list(location.allowed_symbols)
    return value


def _prediction_location_mapping(
    location: PredictionLocation,
    *,
    include_role: bool,
) -> dict[str, object]:
    value: dict[str, object] = {
        "path": location.path,
        "startLine": location.start_line,
        "endLine": location.end_line,
    }
    if include_role:
        value["role"] = location.role
    if location.symbol is not None:
        value["symbol"] = location.symbol
    return value


def _parse_gold_finding(value: object, *, index: int) -> GoldFinding:
    context = f"expectedFindings[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(
        mapping,
        required={"goldId", "familyId", "disposition", "locations"},
        optional={"allowedFamilyIds", "attackPath"},
        context=context,
    )
    gold_id = _opaque_id(mapping, "goldId", context)
    families = _family_ids(mapping, context)
    disposition = _disposition(mapping, context)
    locations = _parse_gold_locations(_array(mapping, "locations", context), context)
    attack_value = mapping.get("attackPath")
    if disposition is ValidationDisposition.REPORTABLE:
        if attack_value is None:
            raise EvalDataError(f"{context} reportable finding requires attackPath")
        attack_path = _parse_gold_attack_path(attack_value, context=context)
    else:
        if attack_value is not None:
            raise EvalDataError(f"{context} non-reportable finding cannot have attackPath")
        attack_path = None
    return GoldFinding(gold_id, families, disposition, locations, attack_path)


def _parse_forbidden_finding(value: object, *, index: int) -> ForbiddenFinding:
    context = f"forbiddenFindings[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(
        mapping,
        required={"forbiddenId", "familyId", "locations"},
        optional={"allowedFamilyIds"},
        context=context,
    )
    return ForbiddenFinding(
        _opaque_id(mapping, "forbiddenId", context),
        _family_ids(mapping, context),
        _parse_gold_locations(_array(mapping, "locations", context), context),
    )


def _parse_prediction(value: object, *, index: int) -> Prediction:
    context = f"predictions[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(
        mapping,
        required={"predictionId", "familyId", "disposition", "locations"},
        optional={"attackPath"},
        context=context,
    )
    prediction_id = _opaque_id(mapping, "predictionId", context)
    family_id = _family_id(mapping.get("familyId"), f"{context}.familyId")
    disposition = _disposition(mapping, context)
    locations = _parse_prediction_locations(
        _array(mapping, "locations", context), context
    )
    attack_value = mapping.get("attackPath")
    if disposition is ValidationDisposition.REPORTABLE:
        if attack_value is None:
            raise EvalDataError(f"{context} reportable prediction requires attackPath")
        attack_path = _parse_predicted_attack_path(attack_value, context=context)
    else:
        if attack_value is not None:
            raise EvalDataError(f"{context} non-reportable prediction cannot have attackPath")
        attack_path = None
    return Prediction(prediction_id, family_id, disposition, locations, attack_path)


def _parse_scanner_candidate(value: object, *, index: int) -> ScannerCandidate:
    context = f"candidates[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(
        mapping,
        required={"candidateId", "familyId", "locations", "origins"},
        context=context,
    )
    raw_origins = _array(mapping, "origins", context)
    if not raw_origins:
        raise EvalDataError(f"{context}.origins must not be empty")
    origins = tuple(
        _required_origin(item, f"{context}.origins[{origin_index}]")
        for origin_index, item in enumerate(raw_origins)
    )
    if len(set(origins)) != len(origins):
        raise EvalDataError(f"{context}.origins must be unique")
    return ScannerCandidate(
        _opaque_id(mapping, "candidateId", context),
        _family_id(mapping.get("familyId"), f"{context}.familyId"),
        _parse_prediction_locations(_array(mapping, "locations", context), context),
        tuple(sorted(origins)),
    )


def _required_origin(value: object, context: str) -> str:
    if not isinstance(value, str) or value not in SCANNER_CANDIDATE_ORIGINS:
        raise EvalDataError(f"{context} is not a frozen scanner candidate origin")
    return value


def _parse_gold_locations(
    values: Sequence[object], context: str
) -> tuple[GoldLocationConstraint, ...]:
    if not values:
        raise EvalDataError(f"{context}.locations must not be empty")
    return tuple(
        _parse_gold_location(value, context=f"{context}.locations[{index}]")
        for index, value in enumerate(values)
    )


def _parse_prediction_locations(
    values: Sequence[object], context: str
) -> tuple[PredictionLocation, ...]:
    if not values:
        raise EvalDataError(f"{context}.locations must not be empty")
    return tuple(
        _parse_prediction_location(value, context=f"{context}.locations[{index}]")
        for index, value in enumerate(values)
    )


def _parse_gold_location(
    value: object,
    *,
    context: str,
    role_override: str | None = None,
) -> GoldLocationConstraint:
    mapping = _mapping(value, context)
    required = {"path", "startLine", "endLine"}
    if role_override is None:
        required.add("role")
    _strict_keys(
        mapping,
        required=required,
        optional={"symbol", "allowedPaths", "allowedSymbols"},
        context=context,
    )
    path = _path(mapping.get("path"), f"{context}.path")
    role = role_override or _location_role(mapping.get("role"), context)
    start, end = _line_range(mapping, context)
    symbol = _optional_text(mapping.get("symbol"), f"{context}.symbol")
    allowed_paths = tuple(
        sorted(
            {
                _path(item, f"{context}.allowedPaths")
                for item in _optional_array(mapping, "allowedPaths", context)
            }
        )
    )
    allowed_symbols = tuple(
        sorted(
            {
                _non_empty_text(item, f"{context}.allowedSymbols")
                for item in _optional_array(mapping, "allowedSymbols", context)
            }
        )
    )
    return GoldLocationConstraint(
        path,
        role,
        start,
        end,
        symbol,
        allowed_paths,
        allowed_symbols,
    )


def _parse_prediction_location(
    value: object,
    *,
    context: str,
    role_override: str | None = None,
) -> PredictionLocation:
    mapping = _mapping(value, context)
    required = {"path", "startLine", "endLine"}
    if role_override is None:
        required.add("role")
    _strict_keys(
        mapping,
        required=required,
        optional={"symbol"},
        context=context,
    )
    start, end = _line_range(mapping, context)
    return PredictionLocation(
        _path(mapping.get("path"), f"{context}.path"),
        role_override or _location_role(mapping.get("role"), context),
        start,
        end,
        _optional_text(mapping.get("symbol"), f"{context}.symbol"),
    )


def _parse_gold_attack_path(value: object, *, context: str) -> GoldAttackPath:
    mapping = _attack_mapping(value, context)
    return GoldAttackPath(
        _reachability(mapping, context),
        _severity(mapping, context),
        _parse_gold_location(
            mapping["source"], context=f"{context}.attackPath.source", role_override="source"
        ),
        _parse_gold_location(
            mapping["control"],
            context=f"{context}.attackPath.control",
            role_override="root_control",
        ),
        _parse_gold_location(
            mapping["sink"], context=f"{context}.attackPath.sink", role_override="sink"
        ),
    )


def _parse_predicted_attack_path(
    value: object, *, context: str
) -> PredictedAttackPath:
    mapping = _attack_mapping(value, context)
    return PredictedAttackPath(
        _reachability(mapping, context),
        _severity(mapping, context),
        _parse_prediction_location(
            mapping["source"], context=f"{context}.attackPath.source", role_override="source"
        ),
        _parse_prediction_location(
            mapping["control"],
            context=f"{context}.attackPath.control",
            role_override="root_control",
        ),
        _parse_prediction_location(
            mapping["sink"], context=f"{context}.attackPath.sink", role_override="sink"
        ),
    )


def _attack_mapping(value: object, context: str) -> Mapping[str, Any]:
    mapping = _mapping(value, f"{context}.attackPath")
    _strict_keys(
        mapping,
        required={"reachability", "severity", "source", "control", "sink"},
        context=f"{context}.attackPath",
    )
    return mapping


def _family_ids(value: Mapping[str, Any], context: str) -> tuple[str, ...]:
    family_id = _family_id(value.get("familyId"), f"{context}.familyId")
    allowed = {
        _family_id(item, f"{context}.allowedFamilyIds")
        for item in _optional_array(value, "allowedFamilyIds", context)
    }
    return tuple(sorted({family_id, *allowed}))


def _family_id(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise EvalDataError(f"{context} must be text")
    try:
        return canonical_family_id(value)
    except InvalidIdentity as exc:
        raise EvalDataError(f"{context} is not a known family") from exc


def _disposition(value: Mapping[str, Any], context: str) -> ValidationDisposition:
    raw = _required_text(value, "disposition", context)
    try:
        return ValidationDisposition(raw)
    except ValueError as exc:
        raise EvalDataError(f"{context}.disposition is invalid") from exc


def _reachability(value: Mapping[str, Any], context: str) -> str:
    raw = _required_text(value, "reachability", f"{context}.attackPath")
    if raw not in REACHABILITY_VALUES:
        raise EvalDataError(f"{context}.attackPath.reachability is invalid")
    return raw


def _severity(value: Mapping[str, Any], context: str) -> str:
    raw = _required_text(value, "severity", f"{context}.attackPath")
    if raw not in SEVERITY_VALUES:
        raise EvalDataError(f"{context}.attackPath.severity is invalid")
    return raw


def _location_role(value: object, context: str) -> str:
    if not isinstance(value, str) or value not in LOCATION_ROLES:
        raise EvalDataError(f"{context}.role is invalid")
    return value


def _line_range(value: Mapping[str, Any], context: str) -> tuple[int, int]:
    start = _positive_int(value.get("startLine"), f"{context}.startLine")
    end = _positive_int(value.get("endLine"), f"{context}.endLine")
    if end < start:
        raise EvalDataError(f"{context} line range is inverted")
    return start, end


def _ranges_overlap(first_start: int, first_end: int, second_start: int, second_end: int) -> bool:
    return max(first_start, second_start) <= min(first_end, second_end)


def _strict_keys(
    value: Mapping[str, Any],
    *,
    required: set[str],
    optional: set[str] | None = None,
    context: str,
) -> None:
    keys = {str(key) for key in value}
    missing = required - keys
    if missing:
        raise EvalDataError(f"{context} is missing fields: {sorted(missing)}")
    unknown = keys - required - (optional or set())
    if unknown:
        raise EvalDataError(f"{context} has unknown fields: {sorted(unknown)}")


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EvalDataError(f"{context} must be an object")
    return value


def _array(value: Mapping[str, Any], key: str, context: str) -> list[object]:
    raw = value.get(key)
    if not isinstance(raw, list):
        raise EvalDataError(f"{context}.{key} must be an array")
    return raw


def _optional_array(value: Mapping[str, Any], key: str, context: str) -> list[object]:
    raw = value.get(key, [])
    if not isinstance(raw, list):
        raise EvalDataError(f"{context}.{key} must be an array")
    return raw


def _required_text(value: Mapping[str, Any], key: str, context: str) -> str:
    return _non_empty_text(value.get(key), f"{context}.{key}")


def _non_empty_text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvalDataError(f"{context} must be non-empty text")
    return value.strip()


def _optional_text(value: object, context: str) -> str | None:
    if value is None:
        return None
    return _non_empty_text(value, context)


def _opaque_id(value: Mapping[str, Any], key: str, context: str) -> str:
    identifier = _required_text(value, key, context)
    if any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in identifier
    ):
        raise EvalDataError(f"{context}.{key} contains whitespace or controls")
    return identifier


def _digest(value: Mapping[str, Any], key: str, context: str) -> str:
    raw = _required_text(value, key, context)
    try:
        return require_sha256(raw)
    except InvalidDigest as exc:
        raise EvalDataError(f"{context}.{key} must be a SHA-256 digest") from exc


def _path(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise EvalDataError(f"{context} must be text")
    try:
        return canonical_relative_path(value)
    except InvalidCanonicalPath as exc:
        raise EvalDataError(f"{context} is not a canonical relative path") from exc


def _positive_int(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise EvalDataError(f"{context} must be a positive integer")
    return value


def _non_negative_int(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EvalDataError(f"{context} must be a non-negative integer")
    return value


def _require_unique(values: Iterable[str], *, context: str) -> None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            raise EvalDataError(f"duplicate {context} ID: {value}")
        seen.add(value)
