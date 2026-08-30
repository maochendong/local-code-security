from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from code_security.evaluation.protocol import (
    EvalProfile,
    EvalProtocolError,
    PowerAnalysis,
    QualificationStatus,
    TrialBundle,
    assert_profiles_comparable,
    assess_qualification,
    paired_cluster_bootstrap,
)


def _profile(
    *, model: str, prompt: str = "prompt-a", backend: str = "structured-model"
) -> dict[str, Any]:
    return {
        "schemaVersion": "eval-profile-v1",
        "track": "model-capability-core",
        "mode": "core",
        "phase": "discovery",
        "backend": backend,
        "modelProfile": {
            "model": model,
            "artifactDigest": ("a" if model == "candidate" else "b") * 64,
        },
        "protocolInputs": {
            "corpus": "corpus-v1",
            "gold": "gold-v1",
            "scorer": "scorer-v1",
            "taskPackets": "packets-v1",
            "prompt": prompt,
            "schema": "candidate-set-v1",
            "taxonomy": "taxonomy-v1",
            "analyzer": {"mode": "disabled"},
            "adapter": "structured-v1",
            "agent": None,
            "toolset": None,
            "budget": {"workingContext": 65_536, "maxOutput": 16_384},
            "decoding": {"temperature": 0, "topP": 1},
        },
    }


def _trials(
    protocol_id: str,
    values: dict[str, float],
    *,
    count: int = 3,
    metric: str = "discovery_f1",
) -> TrialBundle:
    trials = []
    for index in range(count):
        trials.append(
            {
                "trialId": f"trial-{index + 1}",
                "seed": index + 100,
                "clusters": [
                    {"clusterId": cluster, "metrics": {metric: score}}
                    for cluster, score in reversed(list(values.items()))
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


def test_protocol_digest_is_canonical_and_excludes_only_model_profile() -> None:
    candidate_raw = _profile(model="candidate")
    reference_raw = _profile(model="reference")
    reordered = deepcopy(candidate_raw)
    reordered["protocolInputs"] = dict(
        reversed(list(reordered["protocolInputs"].items()))
    )

    candidate = EvalProfile.from_mapping(candidate_raw)
    reference = EvalProfile.from_mapping(reference_raw)
    same_candidate = EvalProfile.from_mapping(reordered)

    assert candidate.benchmark_protocol_id == reference.benchmark_protocol_id
    assert candidate.benchmark_protocol_id == same_candidate.benchmark_protocol_id
    assert candidate.model_profile_digest != reference.model_profile_digest
    assert_profiles_comparable(candidate, reference)


def test_any_non_model_protocol_change_breaks_comparability() -> None:
    candidate = EvalProfile.from_mapping(_profile(model="candidate"))
    changed = EvalProfile.from_mapping(
        _profile(model="reference", prompt="prompt-b")
    )
    assert candidate.benchmark_protocol_id != changed.benchmark_protocol_id
    with pytest.raises(EvalProtocolError, match="protocol"):
        assert_profiles_comparable(candidate, changed)


def test_profile_parser_requires_all_frozen_protocol_inputs() -> None:
    raw = _profile(model="candidate")
    del raw["protocolInputs"]["scorer"]
    with pytest.raises(EvalProtocolError, match="scorer"):
        EvalProfile.from_mapping(raw)


def test_profile_parser_accepts_control_assessment_for_core_and_agentic_tracks() -> None:
    core = _profile(model="candidate")
    core["phase"] = "control_assessment"
    agentic = _profile(model="candidate", backend="local-agent-jsonl")
    agentic.update(
        {
            "track": "model-capability-agentic",
            "mode": "agentic",
            "phase": "control_assessment",
        }
    )
    agentic["protocolInputs"]["agent"] = "agent-v1"
    agentic["protocolInputs"]["toolset"] = "toolset-v1"

    assert EvalProfile.from_mapping(core).phase == "control_assessment"
    assert EvalProfile.from_mapping(agentic).phase == "control_assessment"


def test_trial_bundle_requires_stable_clusters_and_unique_trials() -> None:
    profile = EvalProfile.from_mapping(_profile(model="candidate"))
    raw = {
        "schemaVersion": "eval-trials-v1",
        "benchmarkProtocolId": profile.benchmark_protocol_id,
        "trials": [
            {
                "trialId": "trial-1",
                "seed": 1,
                "clusters": [{"clusterId": "a", "metrics": {"f1": 0.9}}],
            },
            {
                "trialId": "trial-2",
                "seed": 2,
                "clusters": [{"clusterId": "b", "metrics": {"f1": 0.9}}],
            },
        ],
    }
    with pytest.raises(EvalProtocolError, match="cluster set"):
        TrialBundle.from_mapping(raw)
    raw["trials"][1]["trialId"] = "trial-1"
    raw["trials"][1]["clusters"] = raw["trials"][0]["clusters"]
    with pytest.raises(EvalProtocolError, match="duplicate trial"):
        TrialBundle.from_mapping(raw)


def test_paired_bootstrap_is_deterministic_and_uses_one_sided_lower_bound() -> None:
    profile = EvalProfile.from_mapping(_profile(model="candidate"))
    reference = _trials(
        profile.benchmark_protocol_id,
        {"a": 0.90, "b": 0.85, "c": 0.80, "d": 0.75},
    )
    candidate = _trials(
        profile.benchmark_protocol_id,
        {"a": 0.86, "b": 0.81, "c": 0.76, "d": 0.71},
    )
    first = paired_cluster_bootstrap(
        candidate,
        reference,
        metric="discovery_f1",
        iterations=1000,
        random_seed=7,
    )
    second = paired_cluster_bootstrap(
        candidate,
        reference,
        metric="discovery_f1",
        iterations=1000,
        random_seed=7,
    )
    assert first == second
    assert first.point_difference == pytest.approx(-0.04)
    assert first.lower_bound == pytest.approx(-0.04)
    assert first.passes(margin=0.05)


def test_exact_negative_five_point_boundary_passes_but_worse_fails() -> None:
    profile = EvalProfile.from_mapping(_profile(model="candidate"))
    reference = _trials(profile.benchmark_protocol_id, {"a": 0.9, "b": 0.8})
    boundary = _trials(profile.benchmark_protocol_id, {"a": 0.85, "b": 0.75})
    worse = _trials(profile.benchmark_protocol_id, {"a": 0.84, "b": 0.74})
    assert paired_cluster_bootstrap(
        boundary, reference, metric="discovery_f1", iterations=200
    ).passes(margin=0.05)
    assert not paired_cluster_bootstrap(
        worse, reference, metric="discovery_f1", iterations=200
    ).passes(margin=0.05)


def test_missing_or_insufficient_power_is_provisional() -> None:
    candidate_profile = EvalProfile.from_mapping(_profile(model="candidate"))
    reference_profile = EvalProfile.from_mapping(_profile(model="reference"))
    reference = _trials(
        candidate_profile.benchmark_protocol_id,
        {"a": 0.90, "b": 0.90, "c": 0.90, "d": 0.90},
    )
    candidate = _trials(
        candidate_profile.benchmark_protocol_id,
        {"a": 0.88, "b": 0.88, "c": 0.88, "d": 0.88},
    )

    missing = assess_qualification(
        candidate_profile,
        reference_profile,
        candidate,
        reference,
        required_metrics=("discovery_f1",),
        power_analysis=None,
        absolute_gates_passed=True,
        bootstrap_iterations=200,
    )
    insufficient = assess_qualification(
        candidate_profile,
        reference_profile,
        candidate,
        reference,
        required_metrics=("discovery_f1",),
        power_analysis=_power(required_clusters=5),
        absolute_gates_passed=True,
        bootstrap_iterations=200,
    )
    assert missing.status is QualificationStatus.PROVISIONAL
    assert insufficient.status is QualificationStatus.PROVISIONAL


def test_adequate_power_and_noninferiority_qualifies() -> None:
    candidate_profile = EvalProfile.from_mapping(_profile(model="candidate"))
    reference_profile = EvalProfile.from_mapping(_profile(model="reference"))
    reference = _trials(
        candidate_profile.benchmark_protocol_id,
        {"a": 0.90, "b": 0.90, "c": 0.90, "d": 0.90},
    )
    candidate = _trials(
        candidate_profile.benchmark_protocol_id,
        {"a": 0.88, "b": 0.88, "c": 0.88, "d": 0.88},
    )
    result = assess_qualification(
        candidate_profile,
        reference_profile,
        candidate,
        reference,
        required_metrics=("discovery_f1",),
        power_analysis=_power(),
        absolute_gates_passed=True,
        bootstrap_iterations=200,
    )
    assert result.status is QualificationStatus.BENCHMARK_QUALIFIED
    assert result.comparisons[0].passed


def test_failed_noninferiority_or_absolute_gate_is_not_qualified() -> None:
    candidate_profile = EvalProfile.from_mapping(_profile(model="candidate"))
    reference_profile = EvalProfile.from_mapping(_profile(model="reference"))
    reference = _trials(
        candidate_profile.benchmark_protocol_id,
        {"a": 0.90, "b": 0.90, "c": 0.90, "d": 0.90},
    )
    worse = _trials(
        candidate_profile.benchmark_protocol_id,
        {"a": 0.80, "b": 0.80, "c": 0.80, "d": 0.80},
    )
    failed_metric = assess_qualification(
        candidate_profile,
        reference_profile,
        worse,
        reference,
        required_metrics=("discovery_f1",),
        power_analysis=_power(),
        absolute_gates_passed=True,
        bootstrap_iterations=200,
    )
    failed_absolute = assess_qualification(
        candidate_profile,
        reference_profile,
        reference,
        reference,
        required_metrics=("discovery_f1",),
        power_analysis=_power(),
        absolute_gates_passed=False,
        bootstrap_iterations=200,
    )
    assert failed_metric.status is QualificationStatus.NOT_QUALIFIED
    assert failed_absolute.status is QualificationStatus.NOT_QUALIFIED


def test_mismatched_protocol_or_less_than_three_trials_is_not_evaluable() -> None:
    candidate_profile = EvalProfile.from_mapping(_profile(model="candidate"))
    reference_profile = EvalProfile.from_mapping(
        _profile(model="reference", prompt="different")
    )
    candidate = _trials(
        candidate_profile.benchmark_protocol_id, {"a": 0.9}, count=2
    )
    reference = _trials(
        candidate_profile.benchmark_protocol_id, {"a": 0.9}, count=2
    )
    result = assess_qualification(
        candidate_profile,
        reference_profile,
        candidate,
        reference,
        required_metrics=("discovery_f1",),
        power_analysis=None,
        absolute_gates_passed=True,
        bootstrap_iterations=100,
    )
    assert result.status is QualificationStatus.NOT_EVALUABLE
    assert result.reasons


def test_trial_seeds_and_cluster_sets_must_pair_exactly() -> None:
    profile = EvalProfile.from_mapping(_profile(model="candidate"))
    candidate = _trials(profile.benchmark_protocol_id, {"a": 0.9, "b": 0.8})
    raw = {
        "schemaVersion": "eval-trials-v1",
        "benchmarkProtocolId": profile.benchmark_protocol_id,
        "trials": [
            {
                "trialId": f"trial-{index + 1}",
                "seed": 999 if index == 1 else index + 100,
                "clusters": [
                    {"clusterId": "a", "metrics": {"discovery_f1": 0.9}},
                    {"clusterId": "b", "metrics": {"discovery_f1": 0.8}},
                ],
            }
            for index in range(3)
        ],
    }
    reference = TrialBundle.from_mapping(raw)
    with pytest.raises(EvalProtocolError, match="seed"):
        paired_cluster_bootstrap(candidate, reference, metric="discovery_f1")


def test_power_analysis_is_versioned_and_validated() -> None:
    raw = {
        "schemaVersion": "power-analysis-v2",
        "margin": 0.05,
        "alpha": 0.05,
        "targetPower": 0.8,
        "requiredClusters": 4,
        "trialIds": ["trial-1", "trial-2", "trial-3"],
    }
    with pytest.raises(EvalProtocolError, match="schemaVersion"):
        PowerAnalysis.from_mapping(raw)
