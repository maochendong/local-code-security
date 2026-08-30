from __future__ import annotations

import json
import math
import random
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from statistics import fmean
from typing import Any, Final

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes
from code_security.domain.errors import InvalidDigest
from code_security.domain.models import require_sha256

PROFILE_SCHEMA_VERSION: Final = "eval-profile-v1"
PROTOCOL_SCHEMA_VERSION: Final = "benchmark-protocol-v1"
TRIAL_SCHEMA_VERSION: Final = "eval-trials-v1"
POWER_SCHEMA_VERSION: Final = "power-analysis-v1"
REQUIRED_PROTOCOL_INPUTS: Final = frozenset(
    {
        "corpus",
        "gold",
        "scorer",
        "taskPackets",
        "prompt",
        "schema",
        "taxonomy",
        "analyzer",
        "adapter",
        "agent",
        "toolset",
        "budget",
        "decoding",
    }
)
OPTIONAL_PROTOCOL_INPUTS: Final = frozenset({"controlSuite", "packetPolicy"})
TRACKS: Final = frozenset(
    {"scanner-e2e", "model-capability-core", "model-capability-agentic"}
)
MODES: Final = frozenset({"scanner", "core", "agentic"})
# Protocol inputs that must carry a concrete (non-null) value in agentic mode:
# the agentic track scores a model driving the reference agent and toolset.
AGENTIC_REQUIRED_PROTOCOL_INPUTS: Final = frozenset({"agent", "toolset", "adapter"})
PHASES: Final = frozenset(
    {"full", "discovery", "control_assessment", "validation", "attack_path"}
)


class EvalProtocolError(ValueError):
    """Evaluation artifacts cannot be compared under the frozen protocol."""


class QualificationStatus(StrEnum):
    BENCHMARK_QUALIFIED = "benchmark_qualified"
    PROVISIONAL = "provisional"
    NOT_QUALIFIED = "not_qualified"
    NOT_EVALUABLE = "not_evaluable"


@dataclass(frozen=True, slots=True)
class EvalProfile:
    track: str
    mode: str
    phase: str
    backend: str
    benchmark_protocol_id: str
    model_profile_digest: str
    _protocol_payload: bytes
    _model_profile_payload: bytes
    schema_version: str = PROFILE_SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> EvalProfile:
        _strict_keys(
            value,
            required={
                "schemaVersion",
                "track",
                "mode",
                "phase",
                "backend",
                "modelProfile",
                "protocolInputs",
            },
            context="eval profile",
        )
        version = _required_text(value, "schemaVersion", "eval profile")
        if version != PROFILE_SCHEMA_VERSION:
            raise EvalProtocolError(
                f"eval profile schemaVersion must be {PROFILE_SCHEMA_VERSION!r}"
            )
        track = _enum_text(value, "track", TRACKS, "eval profile")
        mode = _enum_text(value, "mode", MODES, "eval profile")
        phase = _enum_text(value, "phase", PHASES, "eval profile")
        backend = _required_text(value, "backend", "eval profile")
        model_profile = _mapping(value.get("modelProfile"), "eval profile.modelProfile")
        if not model_profile:
            raise EvalProtocolError("eval profile.modelProfile must not be empty")
        protocol_inputs = _mapping(
            value.get("protocolInputs"), "eval profile.protocolInputs"
        )
        input_keys = {str(key) for key in protocol_inputs}
        missing = REQUIRED_PROTOCOL_INPUTS - input_keys
        if missing:
            raise EvalProtocolError(
                f"eval profile.protocolInputs is missing fields: {sorted(missing)}"
            )
        unknown = input_keys - REQUIRED_PROTOCOL_INPUTS - OPTIONAL_PROTOCOL_INPUTS
        if unknown:
            raise EvalProtocolError(
                f"eval profile.protocolInputs has unknown fields: {sorted(unknown)}"
            )
        if mode == "agentic":
            null_inputs = tuple(
                sorted(
                    key
                    for key in AGENTIC_REQUIRED_PROTOCOL_INPUTS
                    if protocol_inputs.get(key) is None
                )
            )
            if null_inputs:
                raise EvalProtocolError(
                    "eval profile.protocolInputs must provide concrete agentic "
                    f"values for: {list(null_inputs)}"
                )
        protocol_value = {
            "schemaVersion": PROTOCOL_SCHEMA_VERSION,
            "track": track,
            "mode": mode,
            "phase": phase,
            "backend": backend,
            "protocolInputs": protocol_inputs,
        }
        protocol_payload = _canonical(protocol_value, "benchmark protocol")
        model_payload = _canonical(model_profile, "model profile")
        return cls(
            track=track,
            mode=mode,
            phase=phase,
            backend=backend,
            benchmark_protocol_id=_sha256(protocol_payload),
            model_profile_digest=_sha256(model_payload),
            _protocol_payload=protocol_payload,
            _model_profile_payload=model_payload,
        )

    @property
    def protocol_inputs(self) -> Mapping[str, Any]:
        parsed = json.loads(self._protocol_payload)
        assert isinstance(parsed, dict)
        inputs = parsed["protocolInputs"]
        assert isinstance(inputs, dict)
        return inputs

    @property
    def model_profile(self) -> Mapping[str, Any]:
        parsed = json.loads(self._model_profile_payload)
        assert isinstance(parsed, dict)
        return parsed


@dataclass(frozen=True, slots=True)
class ClusterMetrics:
    cluster_id: str
    metrics: tuple[tuple[str, float], ...]

    def metric(self, name: str) -> float:
        for metric_name, value in self.metrics:
            if metric_name == name:
                return value
        raise EvalProtocolError(
            f"cluster {self.cluster_id!r} does not contain metric {name!r}"
        )

    @property
    def metric_names(self) -> tuple[str, ...]:
        return tuple(name for name, _value in self.metrics)


@dataclass(frozen=True, slots=True)
class Trial:
    trial_id: str
    seed: int
    clusters: tuple[ClusterMetrics, ...]

    def cluster(self, cluster_id: str) -> ClusterMetrics:
        for cluster in self.clusters:
            if cluster.cluster_id == cluster_id:
                return cluster
        raise EvalProtocolError(
            f"trial {self.trial_id!r} does not contain cluster {cluster_id!r}"
        )


@dataclass(frozen=True, slots=True)
class TrialBundle:
    benchmark_protocol_id: str
    trials: tuple[Trial, ...]
    schema_version: str = TRIAL_SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> TrialBundle:
        _strict_keys(
            value,
            required={"schemaVersion", "benchmarkProtocolId", "trials"},
            context="trial bundle",
        )
        version = _required_text(value, "schemaVersion", "trial bundle")
        if version != TRIAL_SCHEMA_VERSION:
            raise EvalProtocolError(
                f"trial bundle schemaVersion must be {TRIAL_SCHEMA_VERSION!r}"
            )
        protocol_id = _digest(value, "benchmarkProtocolId", "trial bundle")
        raw_trials = _array(value, "trials", "trial bundle")
        if not raw_trials:
            raise EvalProtocolError("trial bundle must contain at least one trial")
        trials = tuple(_parse_trial(item, index) for index, item in enumerate(raw_trials))
        _require_unique((trial.trial_id for trial in trials), context="trial")
        sorted_trials = tuple(sorted(trials, key=lambda trial: trial.trial_id))
        expected_clusters = tuple(
            cluster.cluster_id for cluster in sorted_trials[0].clusters
        )
        expected_metric_names = {
            cluster.cluster_id: cluster.metric_names for cluster in sorted_trials[0].clusters
        }
        for trial in sorted_trials[1:]:
            cluster_ids = tuple(cluster.cluster_id for cluster in trial.clusters)
            if cluster_ids != expected_clusters:
                raise EvalProtocolError("all trials must use the same cluster set")
            for cluster in trial.clusters:
                if cluster.metric_names != expected_metric_names[cluster.cluster_id]:
                    raise EvalProtocolError(
                        "all trials must use the same metric set for each cluster"
                    )
        return cls(protocol_id, sorted_trials)

    @property
    def trial_ids(self) -> tuple[str, ...]:
        return tuple(trial.trial_id for trial in self.trials)

    @property
    def cluster_ids(self) -> tuple[str, ...]:
        return tuple(cluster.cluster_id for cluster in self.trials[0].clusters)


@dataclass(frozen=True, slots=True)
class PowerAnalysis:
    margin: float
    alpha: float
    target_power: float
    required_clusters: int
    trial_ids: tuple[str, ...]
    schema_version: str = POWER_SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> PowerAnalysis:
        _strict_keys(
            value,
            required={
                "schemaVersion",
                "margin",
                "alpha",
                "targetPower",
                "requiredClusters",
                "trialIds",
            },
            context="power analysis",
        )
        version = _required_text(value, "schemaVersion", "power analysis")
        if version != POWER_SCHEMA_VERSION:
            raise EvalProtocolError(
                f"power analysis schemaVersion must be {POWER_SCHEMA_VERSION!r}"
            )
        margin = _probability(value.get("margin"), "power analysis.margin", include_one=True)
        alpha = _probability(value.get("alpha"), "power analysis.alpha")
        target_power = _probability(
            value.get("targetPower"), "power analysis.targetPower", include_one=True
        )
        required_clusters = _positive_int(
            value.get("requiredClusters"), "power analysis.requiredClusters"
        )
        raw_trial_ids = _array(value, "trialIds", "power analysis")
        trial_ids = tuple(
            sorted(
                _opaque_text(item, f"power analysis.trialIds[{index}]")
                for index, item in enumerate(raw_trial_ids)
            )
        )
        if not trial_ids:
            raise EvalProtocolError("power analysis.trialIds must not be empty")
        _require_unique(trial_ids, context="power trial")
        return cls(margin, alpha, target_power, required_clusters, trial_ids)


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    metric: str
    point_difference: float
    lower_bound: float
    confidence: float
    cluster_count: int
    trial_count: int
    iterations: int
    random_seed: int

    def passes(self, *, margin: float = 0.05) -> bool:
        if margin <= 0:
            raise ValueError("non-inferiority margin must be positive")
        return self.lower_bound >= -margin - 1e-12


@dataclass(frozen=True, slots=True)
class MetricComparison:
    metric: str
    bootstrap: BootstrapResult
    passed: bool


@dataclass(frozen=True, slots=True)
class QualificationResult:
    status: QualificationStatus
    reasons: tuple[str, ...]
    comparisons: tuple[MetricComparison, ...]


def assert_profiles_comparable(candidate: EvalProfile, reference: EvalProfile) -> None:
    if (
        candidate.benchmark_protocol_id != reference.benchmark_protocol_id
        or candidate._protocol_payload != reference._protocol_payload
    ):
        raise EvalProtocolError(
            "candidate and reference benchmark protocol inputs do not match"
        )


def paired_cluster_bootstrap(
    candidate: TrialBundle,
    reference: TrialBundle,
    *,
    metric: str,
    confidence: float = 0.95,
    iterations: int = 10_000,
    random_seed: int = 0,
) -> BootstrapResult:
    metric_name = _opaque_text(metric, "metric")
    if not 0 < confidence < 1:
        raise ValueError("confidence must be between zero and one")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations <= 0:
        raise ValueError("iterations must be a positive integer")
    _validate_paired_bundles(candidate, reference)

    candidate_trials = {trial.trial_id: trial for trial in candidate.trials}
    reference_trials = {trial.trial_id: trial for trial in reference.trials}
    cluster_differences: list[float] = []
    for cluster_id in candidate.cluster_ids:
        candidate_values = [
            candidate_trials[trial_id].cluster(cluster_id).metric(metric_name)
            for trial_id in candidate.trial_ids
        ]
        reference_values = [
            reference_trials[trial_id].cluster(cluster_id).metric(metric_name)
            for trial_id in candidate.trial_ids
        ]
        cluster_differences.append(fmean(candidate_values) - fmean(reference_values))
    point_difference = fmean(cluster_differences)

    generator = random.Random(random_seed)
    cluster_count = len(cluster_differences)
    bootstrap_values = [
        fmean(
            cluster_differences[generator.randrange(cluster_count)]
            for _sample in range(cluster_count)
        )
        for _iteration in range(iterations)
    ]
    bootstrap_values.sort()
    alpha = 1.0 - confidence
    lower_index = max(0, min(iterations - 1, math.ceil(alpha * iterations) - 1))
    return BootstrapResult(
        metric=metric_name,
        point_difference=point_difference,
        lower_bound=bootstrap_values[lower_index],
        confidence=confidence,
        cluster_count=cluster_count,
        trial_count=len(candidate.trials),
        iterations=iterations,
        random_seed=random_seed,
    )


def assess_qualification(
    candidate_profile: EvalProfile,
    reference_profile: EvalProfile,
    candidate_trials: TrialBundle,
    reference_trials: TrialBundle,
    *,
    required_metrics: Sequence[str],
    power_analysis: PowerAnalysis | None,
    absolute_gates_passed: bool,
    margin: float = 0.05,
    confidence: float = 0.95,
    bootstrap_iterations: int = 10_000,
    random_seed: int = 0,
) -> QualificationResult:
    if not required_metrics:
        raise ValueError("required_metrics must not be empty")
    metrics = tuple(_opaque_text(metric, "required metric") for metric in required_metrics)
    if len(set(metrics)) != len(metrics):
        raise ValueError("required_metrics must be unique")
    try:
        assert_profiles_comparable(candidate_profile, reference_profile)
        if candidate_trials.benchmark_protocol_id != candidate_profile.benchmark_protocol_id:
            raise EvalProtocolError("candidate trial bundle protocol does not match profile")
        if reference_trials.benchmark_protocol_id != reference_profile.benchmark_protocol_id:
            raise EvalProtocolError("reference trial bundle protocol does not match profile")
        _validate_paired_bundles(candidate_trials, reference_trials)
        if len(candidate_trials.trials) != 3:
            raise EvalProtocolError("formal qualification requires exactly 3 paired trials")
    except EvalProtocolError as exc:
        return QualificationResult(
            QualificationStatus.NOT_EVALUABLE,
            (str(exc),),
            (),
        )

    comparisons: list[MetricComparison] = []
    try:
        for index, metric in enumerate(metrics):
            bootstrap = paired_cluster_bootstrap(
                candidate_trials,
                reference_trials,
                metric=metric,
                confidence=confidence,
                iterations=bootstrap_iterations,
                random_seed=random_seed + index,
            )
            comparisons.append(
                MetricComparison(metric, bootstrap, bootstrap.passes(margin=margin))
            )
    except EvalProtocolError as exc:
        return QualificationResult(
            QualificationStatus.NOT_EVALUABLE,
            (str(exc),),
            tuple(comparisons),
        )

    failed_reasons: list[str] = []
    if not absolute_gates_passed:
        failed_reasons.append("one or more absolute scanner/safety gates failed")
    failed_reasons.extend(
        f"metric {comparison.metric!r} failed the {margin:g} non-inferiority margin"
        for comparison in comparisons
        if not comparison.passed
    )
    if failed_reasons:
        return QualificationResult(
            QualificationStatus.NOT_QUALIFIED,
            tuple(failed_reasons),
            tuple(comparisons),
        )

    provisional_reasons = _power_provisional_reasons(
        power_analysis,
        candidate_trials,
        margin=margin,
        confidence=confidence,
    )
    if provisional_reasons:
        return QualificationResult(
            QualificationStatus.PROVISIONAL,
            provisional_reasons,
            tuple(comparisons),
        )
    return QualificationResult(
        QualificationStatus.BENCHMARK_QUALIFIED,
        (),
        tuple(comparisons),
    )


def _power_provisional_reasons(
    power: PowerAnalysis | None,
    trials: TrialBundle,
    *,
    margin: float,
    confidence: float,
) -> tuple[str, ...]:
    if power is None:
        return ("pre-registered power analysis is missing",)
    reasons: list[str] = []
    if not math.isclose(power.margin, margin, rel_tol=0.0, abs_tol=1e-12):
        reasons.append("power analysis margin does not match qualification margin")
    if not math.isclose(power.alpha, 1.0 - confidence, rel_tol=0.0, abs_tol=1e-12):
        reasons.append("power analysis alpha does not match confidence level")
    if power.target_power < 0.8:
        reasons.append("power analysis target power is below 0.8")
    if power.trial_ids != trials.trial_ids:
        reasons.append("power analysis trial IDs do not match executed trials")
    if len(trials.cluster_ids) < power.required_clusters:
        reasons.append(
            "executed cluster count is below the pre-registered required sample size"
        )
    return tuple(reasons)


def _validate_paired_bundles(candidate: TrialBundle, reference: TrialBundle) -> None:
    if candidate.benchmark_protocol_id != reference.benchmark_protocol_id:
        raise EvalProtocolError("candidate and reference trial protocol IDs differ")
    if candidate.trial_ids != reference.trial_ids:
        raise EvalProtocolError("candidate and reference trial IDs differ")
    candidate_trials = {trial.trial_id: trial for trial in candidate.trials}
    reference_trials = {trial.trial_id: trial for trial in reference.trials}
    for trial_id in candidate.trial_ids:
        if candidate_trials[trial_id].seed != reference_trials[trial_id].seed:
            raise EvalProtocolError(f"paired trial {trial_id!r} seed differs")
    if candidate.cluster_ids != reference.cluster_ids:
        raise EvalProtocolError("candidate and reference cluster sets differ")


def _parse_trial(value: object, index: int) -> Trial:
    context = f"trials[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(
        mapping,
        required={"trialId", "seed", "clusters"},
        context=context,
    )
    trial_id = _opaque_text(mapping.get("trialId"), f"{context}.trialId")
    seed = mapping.get("seed")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise EvalProtocolError(f"{context}.seed must be an integer")
    raw_clusters = _array(mapping, "clusters", context)
    if not raw_clusters:
        raise EvalProtocolError(f"{context}.clusters must not be empty")
    clusters = tuple(
        _parse_cluster(item, context=f"{context}.clusters[{cluster_index}]")
        for cluster_index, item in enumerate(raw_clusters)
    )
    _require_unique((cluster.cluster_id for cluster in clusters), context="cluster")
    return Trial(trial_id, seed, tuple(sorted(clusters, key=lambda item: item.cluster_id)))


def _parse_cluster(value: object, *, context: str) -> ClusterMetrics:
    mapping = _mapping(value, context)
    _strict_keys(mapping, required={"clusterId", "metrics"}, context=context)
    cluster_id = _opaque_text(mapping.get("clusterId"), f"{context}.clusterId")
    raw_metrics = _mapping(mapping.get("metrics"), f"{context}.metrics")
    if not raw_metrics:
        raise EvalProtocolError(f"{context}.metrics must not be empty")
    metrics: list[tuple[str, float]] = []
    for raw_name, raw_value in raw_metrics.items():
        name = _opaque_text(raw_name, f"{context}.metric name")
        if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
            raise EvalProtocolError(f"{context}.metrics.{name} must be numeric")
        numeric = float(raw_value)
        if not math.isfinite(numeric) or not 0 <= numeric <= 1:
            raise EvalProtocolError(f"{context}.metrics.{name} must be in [0, 1]")
        metrics.append((name, numeric))
    return ClusterMetrics(cluster_id, tuple(sorted(metrics)))


def _canonical(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise EvalProtocolError(f"{context} is not canonical JSON data") from exc


def _sha256(value: bytes) -> str:
    import hashlib

    return hashlib.sha256(value).hexdigest()


def _strict_keys(
    value: Mapping[str, Any],
    *,
    required: set[str],
    context: str,
) -> None:
    keys = {str(key) for key in value}
    missing = required - keys
    if missing:
        raise EvalProtocolError(f"{context} is missing fields: {sorted(missing)}")
    unknown = keys - required
    if unknown:
        raise EvalProtocolError(f"{context} has unknown fields: {sorted(unknown)}")


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EvalProtocolError(f"{context} must be an object")
    return value


def _array(value: Mapping[str, Any], key: str, context: str) -> list[object]:
    raw = value.get(key)
    if not isinstance(raw, list):
        raise EvalProtocolError(f"{context}.{key} must be an array")
    return raw


def _required_text(value: Mapping[str, Any], key: str, context: str) -> str:
    return _opaque_text(value.get(key), f"{context}.{key}")


def _opaque_text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvalProtocolError(f"{context} must be non-empty text")
    normalized = value.strip()
    if any(ord(character) < 32 or ord(character) == 127 for character in normalized):
        raise EvalProtocolError(f"{context} contains control characters")
    return normalized


def _enum_text(
    value: Mapping[str, Any], key: str, allowed: frozenset[str], context: str
) -> str:
    result = _required_text(value, key, context)
    if result not in allowed:
        raise EvalProtocolError(f"{context}.{key} has an unsupported value")
    return result


def _digest(value: Mapping[str, Any], key: str, context: str) -> str:
    raw = _required_text(value, key, context)
    try:
        return require_sha256(raw)
    except InvalidDigest as exc:
        raise EvalProtocolError(f"{context}.{key} must be a SHA-256 digest") from exc


def _probability(value: object, context: str, *, include_one: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvalProtocolError(f"{context} must be numeric")
    result = float(value)
    valid = 0 < result <= 1 if include_one else 0 < result < 1
    if not math.isfinite(result) or not valid:
        raise EvalProtocolError(f"{context} is outside its valid probability range")
    return result


def _positive_int(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise EvalProtocolError(f"{context} must be a positive integer")
    return value


def _require_unique(values: Iterable[str], *, context: str) -> None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            raise EvalProtocolError(f"duplicate {context} ID: {value}")
        seen.add(value)
