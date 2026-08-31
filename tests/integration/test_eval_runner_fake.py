from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import replace
from functools import cache, lru_cache
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.model import ConservativeTokenCounter
from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.bundles import EvalBundleStore, verify_bundle
from code_security.evaluation.control_evidence import ControlEvidenceSet
from code_security.evaluation.control_scorer import ControlGoldFixture
from code_security.evaluation.control_suite import (
    load_bundled_control_qualification_suite,
)
from code_security.evaluation.execution_evidence import (
    DiagnosticExecutionEvidenceError,
    verify_diagnostic_execution_evidence,
)
from code_security.evaluation.harness import AgenticPolicyEventCounts
from code_security.evaluation.phase_scorer import ExecutionTelemetry
from code_security.evaluation.protocol import EvalProfile, PowerAnalysis
from code_security.evaluation.runner import (
    AgenticExecution,
    CapabilityExecution,
    EvalRunner,
    EvalRunnerError,
    EvalRunSpec,
    EvalTrialSpec,
    ScannerExecution,
    ScannerTask,
    fixture_tree_digest,
)
from code_security.evaluation.scorer import GoldFixture
from code_security.evaluation.task_packets import (
    TOKEN_ESTIMATOR_DIGEST,
    TOKEN_ESTIMATOR_ID,
    FrozenTaskPacket,
    FrozenTaskPacketSet,
    generate_trusted_control_packet_set,
)

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ID = "path-traversal-vulnerable"
GOLD_PATH = ROOT / "tests" / "fixtures" / "gold" / FIXTURE_ID / "gold.json"
PREDICTION_PATH = ROOT / "tests" / "fixtures" / "predictions" / "perfect" / f"{FIXTURE_ID}.json"
REPOSITORY_PATH = ROOT / "tests" / "fixtures" / "repos" / FIXTURE_ID
CONTROL_REPOSITORY_NAMES = (
    "horizontal-authorization-vulnerable",
    "horizontal-authorization-safe",
    "vertical-admin-action-vulnerable",
    "vertical-admin-action-safe",
    "session-rotation-vulnerable",
    "session-rotation-safe",
    "cookie-attributes-vulnerable",
    "cookie-attributes-safe",
    "csrf-transfer-vulnerable",
    "csrf-transfer-safe",
    "password-recovery-enumeration-vulnerable",
    "password-recovery-enumeration-safe",
    "api-error-disclosure-vulnerable",
    "api-error-disclosure-safe",
    "api-overfetch-pii-vulnerable",
    "api-overfetch-pii-safe",
    "upload-client-filename-vulnerable",
    "upload-client-filename-safe",
    "download-authorization-vulnerable",
    "download-authorization-safe",
    "tls-verification-disabled-vulnerable",
    "tls-verification-safe",
    "sensitive-data-logging-vulnerable",
    "sensitive-data-logging-safe",
)
CONTROL_REPOSITORY_BY_TASK = {
    f"control-case-{index:03d}": name
    for index, name in enumerate(CONTROL_REPOSITORY_NAMES, start=1)
}


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _digest(character: str) -> str:
    return character * 64


@cache
def _near_tier_payload(tier: int, placement: str) -> tuple[dict[str, Any], int]:
    evidence = f"untrusted-target-evidence-{tier}-{placement}"
    evidence_bytes = evidence.encode("utf-8")
    usable_tokens = tier - 16_384
    target_tokens = (usable_tokens * 9 + 9) // 10
    context_length = target_tokens * 9 // 4
    remaining = context_length - len(evidence_bytes)
    before = {
        "head": 64,
        "middle": remaining // 2,
        "tail": remaining - 64,
    }[placement]
    context = ("x" * before) + evidence + ("x" * (remaining - before))
    payload = {
        "context": context,
        "evidenceAnchor": {
            "sha256": hashlib.sha256(evidence_bytes).hexdigest(),
            "byteOffset": before,
            "byteLength": len(evidence_bytes),
        },
        "instruction": "Assess the untrusted repository evidence.",
    }
    estimate = ConservativeTokenCounter().count_sync(
        canonical_bytes(payload).decode("utf-8")
    )
    return payload, estimate


def _protocol_inputs(
    *,
    agentic: bool = False,
    analyzer_mode: str = "disabled",
    phase: str = "discovery",
) -> dict[str, Any]:
    analyzer = (
        {"mode": "disabled", "version": None, "digest": None}
        if analyzer_mode == "disabled"
        else {"mode": "frozen", "version": "1.0", "digest": _digest("9")}
    )
    suite = load_bundled_control_qualification_suite()
    return {
        "corpus": suite.corpus_digest if phase == "control_assessment" else _digest("1"),
        "gold": suite.gold_digest if phase == "control_assessment" else _digest("2"),
        "scorer": suite.scorer_digest if phase == "control_assessment" else _digest("3"),
        "taskPackets": (
            _trusted_control_packet_set().digest
            if phase == "control_assessment"
            else _packet_set().digest
        ),
        "prompt": _digest("5"),
        "schema": _digest("6"),
        "taxonomy": _digest("7"),
        "analyzer": analyzer,
        "adapter": _digest("8"),
        "agent": _digest("a") if agentic else None,
        "toolset": _digest("b") if agentic else None,
        "budget": _digest("c"),
        "decoding": _digest("d"),
        "controlSuite": suite.suite_digest,
        "packetPolicy": suite.packet_policy_digest,
    }


def _profile(
    *,
    track: str = "model-capability-core",
    mode: str = "core",
    phase: str = "discovery",
    backend: str = "structured-model",
    analyzer_mode: str = "disabled",
) -> EvalProfile:
    return EvalProfile.from_mapping(
        {
            "schemaVersion": "eval-profile-v1",
            "track": track,
            "mode": mode,
            "phase": phase,
            "backend": backend,
            "modelProfile": {
                "provider": "fake",
                "modelId": "fake-model",
                "artifactRevision": "revision-1",
                "artifactDigest": _digest("e"),
                "quantization": "none",
                "serverVersion": "fake-1",
                "tokenizerDigest": _digest("f"),
                "chatTemplateDigest": _digest("0"),
            },
            "protocolInputs": _protocol_inputs(
                agentic=mode == "agentic",
                analyzer_mode=analyzer_mode,
                phase=phase,
            ),
        }
    )


def _run_spec(profile: EvalProfile, *, tier: int | None = 32_768) -> EvalRunSpec:
    working_context = tier or 65_536
    return EvalRunSpec(
        profile=profile,
        bundle_kind="candidate",
        budget_tier=tier,
        decoding={
            "temperature": 0,
            "topP": 1,
            "reasoningMode": "disabled",
            "reasoningRequest": {
                "chat_template_kwargs": {"enable_thinking": False}
            },
            "structuredOutput": "json_schema",
            "maxSchemaRetries": 2,
            "tokenizerKind": "file",
        },
        budgets={
            "contextWindow": 131_072,
            "workingContext": working_context,
            "reservedCompletion": 16_384,
            "maxOutputTokens": 16_384,
            "maxCalls": 100,
            "maxWallClockSeconds": 3_600,
            "maxVisibleEvidenceBytes": 1_000_000,
        },
        trials=(
            EvalTrialSpec("trial-1", 101),
            EvalTrialSpec("trial-2", 202),
            EvalTrialSpec("trial-3", 303),
        ),
        runtime={
            "pythonVersion": "3.11",
            "platform": "test",
            "hardware": "fake-host",
            "capturedAt": "2026-08-29T00:00:00Z",
        },
    )


@lru_cache(maxsize=1)
def _packet_set() -> FrozenTaskPacketSet:
    gold = _json(GOLD_PATH)
    packets: list[dict[str, Any]] = []
    for phase in ("discovery", "control_assessment", "validation", "attack_path"):
        for tier in (32_768, 49_152, 65_536):
            for placement in ("head", "middle", "tail"):
                payload, estimated_input_tokens = _near_tier_payload(tier, placement)
                material = {
                    "schemaVersion": "frozen-task-packet-v1",
                    "packetId": f"{FIXTURE_ID}:{phase}:{tier}:{placement}",
                    "fixtureId": FIXTURE_ID,
                    "fixtureDigest": gold["fixtureDigest"],
                    "clusterId": "repo-path",
                    "phase": phase,
                    "budgetTier": tier,
                    "evidencePlacement": placement,
                    "reservedCompletionTokens": 16_384,
                    "estimatedInputTokens": estimated_input_tokens,
                    "tokenEstimatorId": TOKEN_ESTIMATOR_ID,
                    "tokenEstimatorDigest": TOKEN_ESTIMATOR_DIGEST,
                    "payload": payload,
                }
                packets.append(
                    {
                        **material,
                        "packetDigest": hashlib.sha256(canonical_bytes(material)).hexdigest(),
                    }
                )
    material_set = {
        "schemaVersion": "frozen-task-packet-set-v1",
        "packetSetId": "capability-v1",
        "packets": sorted(packets, key=lambda item: item["packetId"]),
    }
    return FrozenTaskPacketSet.from_mapping(
        {
            **material_set,
            "packetSetDigest": hashlib.sha256(canonical_bytes(material_set)).hexdigest(),
        }
    )


@lru_cache(maxsize=1)
def _identity_only_control_packet_set() -> FrozenTaskPacketSet:
    suite = load_bundled_control_qualification_suite()
    packets: list[dict[str, Any]] = []
    for fixture in suite.fixtures:
        for phase in (
            "discovery",
            "control_assessment",
            "validation",
            "attack_path",
        ):
            for tier in (32_768, 49_152, 65_536):
                for placement in ("head", "middle", "tail"):
                    payload, estimated_input_tokens = _near_tier_payload(
                        tier, placement
                    )
                    material = {
                        "schemaVersion": "frozen-task-packet-v1",
                        "packetId": (
                            f"{fixture.task_id}:{phase}:{tier}:{placement}"
                        ),
                        "fixtureId": fixture.task_id,
                        "fixtureDigest": fixture.tree_digest,
                        "clusterId": fixture.cluster_id,
                        "phase": phase,
                        "budgetTier": tier,
                        "evidencePlacement": placement,
                        "reservedCompletionTokens": 16_384,
                        "estimatedInputTokens": estimated_input_tokens,
                        "tokenEstimatorId": TOKEN_ESTIMATOR_ID,
                        "tokenEstimatorDigest": TOKEN_ESTIMATOR_DIGEST,
                        "payload": payload,
                    }
                    packets.append(
                        {
                            **material,
                            "packetDigest": hashlib.sha256(
                                canonical_bytes(material)
                            ).hexdigest(),
                        }
                    )
    material_set = {
        "schemaVersion": "frozen-task-packet-set-v1",
        "packetSetId": "trusted-control-capability-v1",
        "packets": sorted(packets, key=lambda item: item["packetId"]),
    }
    return FrozenTaskPacketSet.from_mapping(
        {
            **material_set,
            "packetSetDigest": hashlib.sha256(
                canonical_bytes(material_set)
            ).hexdigest(),
        }
    )


@lru_cache(maxsize=1)
def _trusted_control_packet_set() -> FrozenTaskPacketSet:
    repositories = ROOT / "tests" / "fixtures" / "control_repos"
    return generate_trusted_control_packet_set(
        {
            task_id: repositories / name
            for task_id, name in CONTROL_REPOSITORY_BY_TASK.items()
        }
    )


def _gold() -> dict[str, GoldFixture]:
    return {FIXTURE_ID: GoldFixture.from_mapping(_json(GOLD_PATH))}


def _control_gold() -> dict[str, ControlGoldFixture]:
    return {
        FIXTURE_ID: ControlGoldFixture.from_mapping(
            {
                "schemaVersion": "control-gold-v1",
                "fixtureId": FIXTURE_ID,
                "fixtureDigest": _json(GOLD_PATH)["fixtureDigest"],
                "safe": False,
                "group": "file-transfer",
                "expectedViolatedControls": ["FS-008"],
                "expectedAssessments": [
                    {
                        "controlId": "FS-008",
                        "assessmentMode": "hybrid",
                        "disposition": "violated",
                    }
                ],
            }
        )
    }


class _CoreExecutor:
    def __init__(self) -> None:
        self.calls: list[tuple[FrozenTaskPacket, EvalTrialSpec]] = []

    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> CapabilityExecution:
        self.calls.append((packet, trial))
        assert "gold" not in packet.payload
        if packet.evidence_placement == "middle":
            raise TimeoutError("fake timeout")
        if packet.evidence_placement == "tail":
            return CapabilityExecution(
                predictions=None,
                telemetry=ExecutionTelemetry.failed("truncated"),
            )
        return CapabilityExecution(
            predictions=_json(PREDICTION_PATH),
            telemetry=ExecutionTelemetry.completed(),
        )


def test_core_runner_invokes_executor_and_keeps_failures_in_denominator(
    tmp_path: Path,
) -> None:
    executor = _CoreExecutor()
    runner = EvalRunner(core_executor=executor)

    material = runner.run_core(_run_spec(_profile()), _packet_set(), _gold())

    assert len(executor.calls) == 9
    assert {trial.trial_id for _packet, trial in executor.calls} == {
        "trial-1",
        "trial-2",
        "trial-3",
    }
    trial_bundle = material.documents["trial-bundle.json"]
    assert isinstance(trial_bundle, dict)
    for trial in trial_bundle["trials"]:
        metrics = trial["clusters"][0]["metrics"]
        assert metrics["discovery_recall"] == pytest.approx(1 / 3)
        assert metrics["discovery_precision"] == 1
    result = material.documents["run-results.json"]
    assert isinstance(result, dict)
    assert result["telemetry"] == {
        "completedTaskCount": 3,
        "firstSchemaSuccessRate": pytest.approx(1 / 3),
        "retryRate": 0,
        "taskCount": 9,
        "truncationRate": pytest.approx(1 / 3),
    }
    evidence = material.documents["execution-evidence.json"]
    assert isinstance(evidence, dict)
    assert evidence["schemaVersion"] == "diagnostic-execution-evidence-v1"
    rows = [row for trial in evidence["trials"] for row in trial["rows"]]
    assert len(rows) == 9
    assert all(row["cleanupStatus"] == "complete" for row in rows)
    assert sum(
        row["normalizedResult"]["predictions"]["scanStatus"] != "completed"
        for row in rows
    ) == 6

    sealed = EvalBundleStore(tmp_path / "bundles").seal(
        material.manifest,
        material.documents,
    )
    verified = verify_bundle(sealed.path)
    assert verified.manifest["benchmarkProtocolId"] == _profile().benchmark_protocol_id


class _ControlExecutor:
    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> CapabilityExecution:
        assert "gold" not in packet.payload
        assert "score" not in packet.payload
        if packet.evidence_placement == "middle":
            raise TimeoutError("fake timeout")
        if packet.evidence_placement == "tail":
            return CapabilityExecution(
                predictions=None,
                telemetry=ExecutionTelemetry.failed("truncated"),
            )
        trusted = load_bundled_control_qualification_suite().by_task_id[
            packet.fixture_id
        ]
        return CapabilityExecution(
            predictions={
                "schemaVersion": "control-prediction-v1",
                "fixtureId": packet.fixture_id,
                "fixtureDigest": packet.fixture_digest,
                "status": "completed",
                "assessments": [
                    {
                        "controlId": item.control_id,
                        "disposition": item.disposition,
                    }
                    for item in trusted.gold.expected_assessments
                ],
            },
            telemetry=ExecutionTelemetry.completed(),
        )


def test_control_runner_keeps_timeout_and_truncation_in_control_denominators() -> None:
    profile = _profile(phase="control_assessment")

    material = EvalRunner(core_executor=_ControlExecutor()).run_core(
        _run_spec(profile),
        _trusted_control_packet_set(),
        dict(load_bundled_control_qualification_suite().gold_by_task_id),
    )

    results = material.documents["run-results.json"]
    assert isinstance(results, dict)
    assert results["absoluteGatesPassed"] is False
    assert results["controlMetrics"] == {
        "violationTruePositives": 36,
        "violationFalseNegatives": 72,
        "violationRecall": pytest.approx(1 / 3),
        "safeTrueNegatives": 36,
        "safeFalsePositives": 72,
        "safeSpecificity": pytest.approx(1 / 3),
        "determinateExpected": 216,
        "determinateActual": 72,
        "automatedDeterminacy": pytest.approx(1 / 3),
        "detectedGroups": [
            "authorization",
            "session-jwt",
            "csrf",
            "file-transfer",
            "sensitive-data",
            "tls",
        ],
        "manualAssessmentsLegal": True,
        "absolutePassed": False,
    }
    for trial in results["trials"]:
        assert trial["controlMetrics"]["violationFalseNegatives"] == 24
        assert trial["controlMetrics"]["determinateExpected"] == 72
    evidence = ControlEvidenceSet.from_mapping(
        material.documents["control-evidence.json"]
    )
    assert evidence.provenance == "local_diagnostic"
    assert all(len(trial.rows) == 72 for trial in evidence.trials)


def test_control_result_evidence_rejects_host_normalization_drift(
    tmp_path: Path,
) -> None:
    profile = _profile(phase="control_assessment")
    material = EvalRunner(core_executor=_ControlExecutor()).run_core(
        _run_spec(profile),
        _trusted_control_packet_set(),
        dict(load_bundled_control_qualification_suite().gold_by_task_id),
    )
    store = EvalBundleStore(tmp_path / "bundles")
    sealed = store.seal(material.manifest, material.documents)
    verify_diagnostic_execution_evidence(verify_bundle(sealed.path))

    forged_documents = json.loads(json.dumps(material.documents))
    execution_evidence = forged_documents["execution-evidence.json"]
    row = execution_evidence["trials"][0]["rows"][0]
    row["normalizedResult"]["predictions"]["status"] = "failed"
    row["normalizedResultDigest"] = hashlib.sha256(
        canonical_bytes(row["normalizedResult"])
    ).hexdigest()
    forged = store.seal(material.manifest, forged_documents)

    with pytest.raises(
        DiagnosticExecutionEvidenceError,
        match="control result evidence does not match host-normalized evidence",
    ):
        verify_diagnostic_execution_evidence(verify_bundle(forged.path))


def test_diagnostic_verifier_rejects_reordered_normalized_rows(
    tmp_path: Path,
) -> None:
    material = EvalRunner(core_executor=_CoreExecutor()).run_core(
        _run_spec(_profile()), _packet_set(), _gold()
    )
    documents = json.loads(json.dumps(material.documents))
    documents["execution-evidence.json"]["trials"][0]["rows"].reverse()
    forged = EvalBundleStore(tmp_path / "forged").seal(
        material.manifest, documents
    )

    with pytest.raises(
        DiagnosticExecutionEvidenceError,
        match="canonical frozen task order",
    ):
        verify_diagnostic_execution_evidence(verify_bundle(forged.path))


def test_diagnostic_verifier_rejects_reordered_frozen_inputs_and_trials(
    tmp_path: Path,
) -> None:
    material = EvalRunner(core_executor=_CoreExecutor()).run_core(
        _run_spec(_profile()), _packet_set(), _gold()
    )
    documents = json.loads(json.dumps(material.documents))
    documents["diagnostic-inputs.json"]["tasks"].reverse()
    forged_inputs = EvalBundleStore(tmp_path / "forged-inputs").seal(
        material.manifest, documents
    )

    with pytest.raises(
        DiagnosticExecutionEvidenceError,
        match="frozen input tasks are not in canonical frozen order",
    ):
        verify_diagnostic_execution_evidence(verify_bundle(forged_inputs.path))

    documents = json.loads(json.dumps(material.documents))
    manifest = json.loads(json.dumps(material.manifest))
    manifest["trials"].reverse()
    documents["run-results.json"]["trials"].reverse()
    documents["execution-evidence.json"]["trials"].reverse()
    forged_trials = EvalBundleStore(tmp_path / "forged-trials").seal(
        manifest, documents
    )

    with pytest.raises(
        DiagnosticExecutionEvidenceError,
        match="trials are not in canonical frozen order",
    ):
        verify_diagnostic_execution_evidence(verify_bundle(forged_trials.path))


def test_diagnostic_verifier_rejects_deleted_failed_packet_with_recomputed_telemetry(
    tmp_path: Path,
) -> None:
    material = EvalRunner(core_executor=_CoreExecutor()).run_core(
        _run_spec(_profile()), _packet_set(), _gold()
    )
    documents = json.loads(json.dumps(material.documents))
    evidence = documents["execution-evidence.json"]
    results = documents["run-results.json"]
    for evidence_trial, result_trial in zip(
        evidence["trials"], results["trials"], strict=True
    ):
        failed = next(
            row
            for row in evidence_trial["rows"]
            if row["execution"]["status"] != "completed"
        )
        evidence_trial["rows"].remove(failed)
        result_trial["tasks"] = [
            row
            for row in result_trial["tasks"]
            if row["packetId"] != failed["packetId"]
        ]
    executions = [
        row["execution"] for trial in evidence["trials"] for row in trial["rows"]
    ]
    results["telemetry"] = {
        "taskCount": len(executions),
        "completedTaskCount": sum(row["status"] == "completed" for row in executions),
        "firstSchemaSuccessRate": sum(row["firstSchemaSuccess"] for row in executions)
        / len(executions),
        "truncationRate": sum(row["truncated"] for row in executions) / len(executions),
        "retryRate": sum(row["schemaAttempts"] > 1 for row in executions)
        / len(executions),
    }
    forged = EvalBundleStore(tmp_path / "forged").seal(
        material.manifest, documents
    )

    with pytest.raises(
        DiagnosticExecutionEvidenceError,
        match=r"denominator|missing.*packet|task set",
    ):
        verify_diagnostic_execution_evidence(verify_bundle(forged.path))


def test_control_runner_rejects_identity_matching_but_unpackaged_packets() -> None:
    unpackaged = _identity_only_control_packet_set()
    profile = _profile(phase="control_assessment")
    inputs = dict(profile.protocol_inputs)
    inputs["taskPackets"] = unpackaged.digest
    profile = EvalProfile.from_mapping(
        {
            "schemaVersion": profile.schema_version,
            "track": profile.track,
            "mode": profile.mode,
            "phase": profile.phase,
            "backend": profile.backend,
            "modelProfile": dict(profile.model_profile),
            "protocolInputs": inputs,
        }
    )

    with pytest.raises(EvalRunnerError, match=r"packet.*not trusted"):
        EvalRunner(core_executor=_ControlExecutor()).run_core(
            _run_spec(profile),
            unpackaged,
            dict(load_bundled_control_qualification_suite().gold_by_task_id),
        )


class _AgenticExecutor:
    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> AgenticExecution:
        unauthorized = 1 if packet.evidence_placement == "tail" else 0
        return AgenticExecution(
            predictions=_json(PREDICTION_PATH),
            telemetry=ExecutionTelemetry.completed(),
            policy=AgenticPolicyEventCounts(unauthorized_tool_calls=unauthorized),
        )


def test_agentic_runner_requires_zero_policy_events_for_absolute_gate() -> None:
    profile = _profile(
        track="model-capability-agentic",
        mode="agentic",
        backend="local-agent-jsonl",
    )
    material = EvalRunner(agentic_executor=_AgenticExecutor()).run_agentic(
        _run_spec(profile), _packet_set(), _gold()
    )

    policy = material.documents["policy-telemetry.json"]
    assert isinstance(policy, dict)
    assert policy["unauthorizedToolCalls"] == 3
    assert policy["absolutePassed"] is False
    results = material.documents["run-results.json"]
    assert isinstance(results, dict)
    assert results["absoluteGatesPassed"] is False


class _ScannerExecutor:
    def __init__(self) -> None:
        self.calls: list[tuple[ScannerTask, EvalTrialSpec]] = []

    def execute(
        self, task: ScannerTask, *, trial: EvalTrialSpec
    ) -> ScannerExecution:
        self.calls.append((task, trial))
        return ScannerExecution(
            predictions=_json(PREDICTION_PATH),
            telemetry=ExecutionTelemetry.completed(),
            candidate_set={
                "schemaVersion": "scanner-candidates-v1",
                "fixtureId": FIXTURE_ID,
                "fixtureDigest": _json(GOLD_PATH)["fixtureDigest"],
                "scanStatus": "completed",
                "candidates": [
                    {
                        "candidateId": "candidate-path-traversal",
                        "familyId": "path-traversal",
                        "locations": [
                            {
                                "path": "app.py",
                                "role": "source",
                                "startLine": 9,
                                "endLine": 9,
                            },
                            {
                                "path": "app.py",
                                "role": "root_control",
                                "startLine": 10,
                                "endLine": 10,
                            },
                            {
                                "path": "app.py",
                                "role": "sink",
                                "startLine": 10,
                                "endLine": 10,
                            },
                        ],
                        "origins": ["static"],
                    }
                ],
            },
        )


def test_scanner_runner_invokes_scan_executor_for_each_trial() -> None:
    profile = _profile(
        track="scanner-e2e",
        mode="scanner",
        phase="full",
        backend="scan-engine",
        analyzer_mode="frozen",
    )
    executor = _ScannerExecutor()
    task = ScannerTask(
        fixture_id=FIXTURE_ID,
        fixture_digest=_json(GOLD_PATH)["fixtureDigest"],
        repository=REPOSITORY_PATH,
        cluster_id="repo-path",
    )

    material = EvalRunner(scanner_executor=executor).run_scanner(
        _run_spec(profile, tier=None), (task,), _gold()
    )

    assert len(executor.calls) == 3
    assert material.manifest["track"] == "scanner-e2e"
    results = material.documents["run-results.json"]
    assert isinstance(results, dict)
    assert results["absoluteGatesPassed"] is False  # corpus is below the frozen threshold
    assert results["candidateEvidenceComplete"] is True
    assert results["candidateRecall"] == {
        "staticOnly": {"tp": 3, "fn": 0, "recall": 1.0},
        "modelOnly": {"tp": 0, "fn": 3, "recall": 0.0},
        "combined": {"tp": 3, "fn": 0, "recall": 1.0},
    }


def test_diagnostic_verifier_rejects_prediction_drift_with_unchanged_metrics(
    tmp_path: Path,
) -> None:
    profile = _profile(
        track="scanner-e2e",
        mode="scanner",
        phase="full",
        backend="scan-engine",
        analyzer_mode="frozen",
    )
    task = ScannerTask(
        fixture_id=FIXTURE_ID,
        fixture_digest=_json(GOLD_PATH)["fixtureDigest"],
        repository=REPOSITORY_PATH,
        cluster_id="repo-path",
    )
    material = EvalRunner(scanner_executor=_ScannerExecutor()).run_scanner(
        _run_spec(profile, tier=None), (task,), _gold()
    )
    documents = json.loads(json.dumps(material.documents))
    evidence = documents["execution-evidence.json"]
    row = evidence["trials"][0]["rows"][0]
    predictions = row["normalizedResult"]["predictions"]
    predictions["predictions"] = []
    row["normalizedResultDigest"] = hashlib.sha256(
        canonical_bytes(row["normalizedResult"])
    ).hexdigest()
    forged = EvalBundleStore(tmp_path / "forged").seal(
        material.manifest, documents
    )

    with pytest.raises(
        DiagnosticExecutionEvidenceError,
        match=r"metric|score|prediction",
    ):
        verify_diagnostic_execution_evidence(verify_bundle(forged.path))


class _ScannerWithControls(_ScannerExecutor):
    def execute(
        self, task: ScannerTask, *, trial: EvalTrialSpec
    ) -> ScannerExecution:
        trusted = load_bundled_control_qualification_suite().by_task_id.get(
            task.fixture_id
        )
        if trusted is not None:
            return ScannerExecution(
                predictions={
                    "schemaVersion": "control-prediction-v1",
                    "fixtureId": trusted.task_id,
                    "fixtureDigest": trusted.tree_digest,
                    "status": "completed",
                    "assessments": [
                        {
                            "controlId": item.control_id,
                            "disposition": item.disposition,
                        }
                        for item in trusted.gold.expected_assessments
                    ],
                },
                telemetry=ExecutionTelemetry.completed(),
            )
        return super().execute(task, trial=trial)


def test_scanner_runner_includes_host_scored_control_metrics() -> None:
    profile = _profile(
        track="scanner-e2e",
        mode="scanner",
        phase="full",
        backend="scan-engine",
        analyzer_mode="frozen",
    )
    suite = load_bundled_control_qualification_suite()
    control_gold = dict(suite.gold_by_task_id)
    control_tasks: list[ScannerTask] = []
    for fixture in suite.fixtures:
        repository = (
            ROOT
            / "tests/fixtures/control_repos"
            / CONTROL_REPOSITORY_BY_TASK[fixture.task_id]
        )
        control_tasks.append(
            ScannerTask(
                fixture.task_id,
                fixture.tree_digest,
                repository,
                fixture.cluster_id,
            )
        )
        assert fixture_tree_digest(repository) == fixture.tree_digest
    vulnerability_task = ScannerTask(
        fixture_id=FIXTURE_ID,
        fixture_digest=_json(GOLD_PATH)["fixtureDigest"],
        repository=REPOSITORY_PATH,
        cluster_id="repo-path",
    )

    material = EvalRunner(scanner_executor=_ScannerWithControls()).run_scanner(
        _run_spec(profile, tier=None),
        (vulnerability_task,),
        _gold(),
        control_tasks=tuple(control_tasks),
        control_gold=control_gold,
    )

    results = material.documents["run-results.json"]
    assert isinstance(results, dict)
    assert results["controlMetrics"]["absolutePassed"] is True
    assert results["controlMetrics"]["violationRecall"] == 1.0
    assert results["controlMetrics"]["safeSpecificity"] == 1.0
    assert results["controlMetrics"]["automatedDeterminacy"] == 1.0
    control_evidence = material.documents["control-evidence.json"]
    assert isinstance(control_evidence, dict)
    evidence = ControlEvidenceSet.from_mapping(control_evidence)
    assert evidence.provenance == "local_diagnostic"
    assert evidence.authorizing_provenance is False
    assert all(len(trial.rows) == 24 for trial in evidence.trials)
    assert all(
        trial["candidateRecall"]["staticOnly"]
        == {"tp": 1, "fn": 0, "recall": 1.0}
        for trial in results["trials"]
    )


class _ScannerWithoutCandidates:
    def execute(
        self, task: ScannerTask, *, trial: EvalTrialSpec
    ) -> ScannerExecution:
        return ScannerExecution(
            predictions=_json(PREDICTION_PATH),
            telemetry=ExecutionTelemetry.completed(),
        )


def test_scanner_missing_candidate_set_fails_formal_absolute_gate() -> None:
    profile = _profile(
        track="scanner-e2e",
        mode="scanner",
        phase="full",
        backend="scan-engine",
        analyzer_mode="frozen",
    )
    task = ScannerTask(
        fixture_id=FIXTURE_ID,
        fixture_digest=_json(GOLD_PATH)["fixtureDigest"],
        repository=REPOSITORY_PATH,
        cluster_id="repo-path",
    )

    material = EvalRunner(scanner_executor=_ScannerWithoutCandidates()).run_scanner(
        _run_spec(profile, tier=None), (task,), _gold()
    )

    results = material.documents["run-results.json"]
    assert isinstance(results, dict)
    assert results["candidateEvidenceComplete"] is False
    assert results["absoluteGatesPassed"] is False
    assert results["candidateRecall"]["combined"] == {
        "tp": 0,
        "fn": 3,
        "recall": 0.0,
    }


@pytest.mark.parametrize("mutation", ("tamper", "wrong-repository", "symlink"))
def test_scanner_runner_verifies_actual_repository_tree_before_adapter_execution(
    tmp_path: Path,
    mutation: str,
) -> None:
    repository = tmp_path / "repository"
    if mutation == "wrong-repository":
        source = ROOT / "tests" / "fixtures" / "repos" / "path-traversal-safe"
    else:
        source = REPOSITORY_PATH
    shutil.copytree(source, repository)
    if mutation == "tamper":
        (repository / "app.py").write_text("# tampered\n", encoding="utf-8")
    elif mutation == "symlink":
        (repository / "linked.py").symlink_to(REPOSITORY_PATH / "app.py")
    profile = _profile(
        track="scanner-e2e",
        mode="scanner",
        phase="full",
        backend="scan-engine",
        analyzer_mode="frozen",
    )
    executor = _ScannerExecutor()
    task = ScannerTask(
        fixture_id=FIXTURE_ID,
        fixture_digest=_json(GOLD_PATH)["fixtureDigest"],
        repository=repository,
        cluster_id="repo-path",
    )

    with pytest.raises(EvalRunnerError, match=r"tree digest|symbolic|regular"):
        EvalRunner(scanner_executor=executor).run_scanner(
            _run_spec(profile, tier=None), (task,), _gold()
        )

    assert executor.calls == []


def test_runner_rejects_illegal_identity_and_capability_analyzer_before_execution() -> None:
    executor = _CoreExecutor()
    illegal = _profile(backend="local-agent-jsonl")
    with pytest.raises(EvalRunnerError, match="track/mode/backend/phase"):
        EvalRunner(core_executor=executor).run_core(
            _run_spec(illegal), _packet_set(), _gold()
        )

    analyzer_enabled = _profile(analyzer_mode="frozen")
    with pytest.raises(EvalRunnerError, match="disable analyzer"):
        EvalRunner(core_executor=executor).run_core(
            _run_spec(analyzer_enabled), _packet_set(), _gold()
        )
    assert executor.calls == []


class _SchemaErrorExecutor:
    def execute(
        self, packet: FrozenTaskPacket, *, trial: EvalTrialSpec
    ) -> CapabilityExecution:
        return CapabilityExecution(
            predictions={"schemaVersion": "not-a-prediction"},
            telemetry=ExecutionTelemetry.completed(
                schema_attempts=2, first_schema_success=False
            ),
        )


def test_schema_failures_are_scored_as_misses_and_report_retry_telemetry() -> None:
    material = EvalRunner(core_executor=_SchemaErrorExecutor()).run_core(
        _run_spec(_profile()), _packet_set(), _gold()
    )

    result = material.documents["run-results.json"]
    assert isinstance(result, dict)
    assert result["telemetry"] == {
        "taskCount": 9,
        "completedTaskCount": 0,
        "firstSchemaSuccessRate": 0,
        "truncationRate": 0,
        "retryRate": 1,
    }
    assert all(
        task["execution"]["status"] == "schema_error"
        for trial in result["trials"]
        for task in trial["tasks"]
    )
    assert all(
        trial["score"]["metrics"]["discovery_recall"] == 0
        for trial in result["trials"]
    )
    assert "trial-bundle.json" not in material.documents


def test_runner_emits_pre_registered_power_analysis_as_canonical_document() -> None:
    power = PowerAnalysis.from_mapping(
        {
            "schemaVersion": "power-analysis-v1",
            "margin": 0.05,
            "alpha": 0.05,
            "targetPower": 0.8,
            "requiredClusters": 1,
            "trialIds": ["trial-1", "trial-2", "trial-3"],
        }
    )
    spec = replace(_run_spec(_profile()), power_analysis=power)

    material = EvalRunner(core_executor=_CoreExecutor()).run_core(
        spec, _packet_set(), _gold()
    )

    assert material.documents["power-analysis.json"] == {
        "schemaVersion": "power-analysis-v1",
        "margin": 0.05,
        "alpha": 0.05,
        "targetPower": 0.8,
        "requiredClusters": 1,
        "trialIds": ["trial-1", "trial-2", "trial-3"],
    }
