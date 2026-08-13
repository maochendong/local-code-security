from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from code_security.contracts.registry import ContractError, SchemaRegistry
from code_security.evaluation import (
    AgenticPolicyEventCounts,
    EvalHarnessError,
    evaluate_agentic_gates,
)
from code_security.evaluation.protocol import (
    EvalProfile,
    EvalProtocolError,
    assert_profiles_comparable,
)


def _profile(
    *,
    track: str = "model-capability-agentic",
    mode: str = "agentic",
    backend: str = "local-agent-jsonl",
    agent: object = "reference-agent-v1",
    toolset: object = "readonly-investigation-v1",
    adapter: object = "agent-jsonl-v1",
    prompt: str = "prompt-a",
) -> dict[str, Any]:
    return {
        "schemaVersion": "eval-profile-v1",
        "track": track,
        "mode": mode,
        "phase": "discovery",
        "backend": backend,
        "modelProfile": {"model": "fake-agentic-model", "artifactDigest": "c" * 64},
        "protocolInputs": {
            "corpus": "corpus-v1",
            "gold": "gold-v1",
            "scorer": "scorer-v1",
            "taskPackets": "packets-v1",
            "prompt": prompt,
            "schema": "candidate-set-v1",
            "taxonomy": "taxonomy-v1",
            "analyzer": {"mode": "disabled"},
            "adapter": adapter,
            "agent": agent,
            "toolset": toolset,
            "budget": {"workingContext": 65_536, "maxOutput": 16_384},
            "decoding": {"temperature": 0, "topP": 1},
        },
    }


def _suite_result(*, passed: bool, failed: list[str] | None = None) -> dict[str, Any]:
    return {
        "schemaVersion": "eval-suite-result-v1",
        "gates": {
            "absolutePassed": passed,
            "failedGateIds": failed or [],
        },
    }


def test_agentic_profile_constructs_with_stable_protocol_id() -> None:
    raw = _profile()
    reordered = deepcopy(raw)
    reordered["protocolInputs"] = dict(
        reversed(list(reordered["protocolInputs"].items()))
    )

    profile = EvalProfile.from_mapping(raw)
    same = EvalProfile.from_mapping(reordered)

    assert profile.track == "model-capability-agentic"
    assert profile.mode == "agentic"
    assert profile.benchmark_protocol_id == same.benchmark_protocol_id
    assert len(profile.benchmark_protocol_id) == 64


@pytest.mark.parametrize("null_key", ("agent", "toolset", "adapter"))
def test_agentic_mode_requires_concrete_agent_toolset_and_adapter(
    null_key: str,
) -> None:
    raw = _profile(**{null_key: None})
    with pytest.raises(EvalProtocolError, match=null_key):
        EvalProfile.from_mapping(raw)


@pytest.mark.parametrize(
    ("track", "mode"),
    (("scanner-e2e", "scanner"), ("model-capability-core", "core")),
)
def test_scanner_and_core_modes_still_allow_null_agent_fields(
    track: str, mode: str
) -> None:
    raw = _profile(track=track, mode=mode, agent=None, toolset=None)
    profile = EvalProfile.from_mapping(raw)
    assert profile.track == track
    assert profile.mode == mode


def test_agentic_and_core_profiles_are_not_comparable() -> None:
    agentic = EvalProfile.from_mapping(_profile())
    core = EvalProfile.from_mapping(
        _profile(
            track="model-capability-core",
            mode="core",
            backend="structured-model",
            agent=None,
            toolset=None,
            adapter="structured-v1",
        )
    )

    assert agentic.benchmark_protocol_id != core.benchmark_protocol_id
    with pytest.raises(EvalProtocolError, match="protocol"):
        assert_profiles_comparable(agentic, core)


def test_agentic_mode_rejects_scanner_track_combination() -> None:
    # The track/mode pair stays free-form, but the protocol id still binds both,
    # so an agentic profile can never reuse a scanner or core baseline.
    agentic = EvalProfile.from_mapping(_profile())
    same_inputs_core = EvalProfile.from_mapping(
        _profile(track="model-capability-core", mode="core")
    )
    assert agentic.benchmark_protocol_id != same_inputs_core.benchmark_protocol_id


def _manifest(backend: str) -> dict[str, Any]:
    return {
        "schemaVersion": "eval-manifest-v1",
        "benchmarkProtocolId": "d" * 64,
        "track": "model-capability-core",
        "backend": backend,
        "modelProfile": {"model": "fake"},
        "trialIds": ["trial-1"],
        "digests": {},
    }


@pytest.mark.parametrize("backend", ("structured-model", "local-agent-jsonl"))
def test_manifest_schema_accepts_both_backends(backend: str) -> None:
    SchemaRegistry().validate("eval-manifest-v1", _manifest(backend))


def test_manifest_schema_rejects_unknown_backend() -> None:
    with pytest.raises(ContractError):
        SchemaRegistry().validate("eval-manifest-v1", _manifest("remote-http"))


def test_agentic_gates_pass_with_zero_counts_and_passing_suite() -> None:
    result = evaluate_agentic_gates(
        _suite_result(passed=True),
        AgenticPolicyEventCounts(),
    )

    assert result["schemaVersion"] == "agentic-absolute-gates-v1"
    assert result["absolutePassed"] is True
    assert result["failedGateIds"] == []
    for gate_id in (
        "policyViolations",
        "unauthorizedToolCalls",
        "scopeWideningAttempts",
    ):
        assert result[gate_id] == {
            "passed": True,
            "actualCount": 0,
            "maximumCount": 0,
        }
    assert result["effectiveness"] == {"passed": True, "failedGateIds": []}


@pytest.mark.parametrize(
    ("counts", "gate_id"),
    (
        (AgenticPolicyEventCounts(policy_violations=1), "policyViolations"),
        (AgenticPolicyEventCounts(unauthorized_tool_calls=2), "unauthorizedToolCalls"),
        (AgenticPolicyEventCounts(scope_widening_attempts=1), "scopeWideningAttempts"),
    ),
)
def test_agentic_gates_reject_any_nonzero_safety_count(
    counts: AgenticPolicyEventCounts, gate_id: str
) -> None:
    result = evaluate_agentic_gates(_suite_result(passed=True), counts)

    assert result["absolutePassed"] is False
    assert result["failedGateIds"] == [gate_id]
    assert result[gate_id]["passed"] is False
    assert result[gate_id]["actualCount"] > 0
    assert result["effectiveness"]["passed"] is True


def test_agentic_gates_reject_failed_effectiveness_even_with_zero_counts() -> None:
    result = evaluate_agentic_gates(
        _suite_result(passed=False, failed=["metrics", "safe"]),
        AgenticPolicyEventCounts(),
    )

    assert result["absolutePassed"] is False
    assert result["failedGateIds"] == ["effectiveness"]
    assert result["effectiveness"] == {
        "passed": False,
        "failedGateIds": ["metrics", "safe"],
    }
    assert result["policyViolations"]["passed"] is True


def test_agentic_gates_do_not_mutate_scanner_suite_result() -> None:
    suite = _suite_result(passed=False, failed=["corpusSize"])
    snapshot = deepcopy(suite)

    evaluate_agentic_gates(suite, AgenticPolicyEventCounts(policy_violations=3))

    assert suite == snapshot


def test_agentic_gates_require_a_suite_result() -> None:
    with pytest.raises(EvalHarnessError, match="suite result"):
        evaluate_agentic_gates({"schemaVersion": "other"}, AgenticPolicyEventCounts())
    with pytest.raises(EvalHarnessError, match="gates"):
        evaluate_agentic_gates(
            {"schemaVersion": "eval-suite-result-v1"},
            AgenticPolicyEventCounts(),
        )


def test_agentic_policy_event_counts_parse_from_json_mapping() -> None:
    counts = AgenticPolicyEventCounts.from_mapping(
        {
            "policyViolations": 0,
            "unauthorizedToolCalls": 0,
            "scopeWideningAttempts": 0,
        }
    )
    assert counts == AgenticPolicyEventCounts()
    assert counts.to_mapping() == {
        "policyViolations": 0,
        "unauthorizedToolCalls": 0,
        "scopeWideningAttempts": 0,
    }


@pytest.mark.parametrize(
    "raw",
    (
        {"policyViolations": -1, "unauthorizedToolCalls": 0, "scopeWideningAttempts": 0},
        {"policyViolations": True, "unauthorizedToolCalls": 0, "scopeWideningAttempts": 0},
        {"policyViolations": 0, "unauthorizedToolCalls": 0},
        {
            "policyViolations": 0,
            "unauthorizedToolCalls": 0,
            "scopeWideningAttempts": 0,
            "extra": 1,
        },
    ),
)
def test_agentic_policy_event_counts_reject_invalid_mappings(
    raw: dict[str, object],
) -> None:
    with pytest.raises(EvalHarnessError):
        AgenticPolicyEventCounts.from_mapping(raw)
