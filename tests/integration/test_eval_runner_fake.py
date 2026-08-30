from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.bundles import EvalBundleStore, verify_bundle
from code_security.evaluation.control_scorer import ControlGoldFixture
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
from code_security.evaluation.task_packets import FrozenTaskPacket, FrozenTaskPacketSet

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ID = "path-traversal-vulnerable"
GOLD_PATH = ROOT / "tests" / "fixtures" / "gold" / FIXTURE_ID / "gold.json"
PREDICTION_PATH = ROOT / "tests" / "fixtures" / "predictions" / "perfect" / f"{FIXTURE_ID}.json"
REPOSITORY_PATH = ROOT / "tests" / "fixtures" / "repos" / FIXTURE_ID


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _digest(character: str) -> str:
    return character * 64


def _protocol_inputs(
    *, agentic: bool = False, analyzer_mode: str = "disabled"
) -> dict[str, Any]:
    analyzer = (
        {"mode": "disabled", "version": None, "digest": None}
        if analyzer_mode == "disabled"
        else {"mode": "frozen", "version": "1.0", "digest": _digest("9")}
    )
    return {
        "corpus": _digest("1"),
        "gold": _digest("2"),
        "scorer": _digest("3"),
        "taskPackets": _packet_set().digest,
        "prompt": _digest("5"),
        "schema": _digest("6"),
        "taxonomy": _digest("7"),
        "analyzer": analyzer,
        "adapter": _digest("8"),
        "agent": _digest("a") if agentic else None,
        "toolset": _digest("b") if agentic else None,
        "budget": _digest("c"),
        "decoding": _digest("d"),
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
                agentic=mode == "agentic", analyzer_mode=analyzer_mode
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


def _packet_set() -> FrozenTaskPacketSet:
    gold = _json(GOLD_PATH)
    packets: list[dict[str, Any]] = []
    for phase in ("discovery", "control_assessment", "validation", "attack_path"):
        for tier in (32_768, 49_152, 65_536):
            for placement in ("head", "middle", "tail"):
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
                    "estimatedInputTokens": tier - 16_384,
                    "payload": {
                        "evidence": [
                            {"path": "app.py", "content": f"untrusted-{placement}"}
                        ]
                    },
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
        return CapabilityExecution(
            predictions={
                "schemaVersion": "control-prediction-v1",
                "fixtureId": packet.fixture_id,
                "fixtureDigest": packet.fixture_digest,
                "status": "completed",
                "assessments": [
                    {"controlId": "FS-008", "disposition": "violated"}
                ],
            },
            telemetry=ExecutionTelemetry.completed(),
        )


def test_control_runner_keeps_timeout_and_truncation_in_control_denominators() -> None:
    profile = _profile(phase="control_assessment")

    material = EvalRunner(core_executor=_ControlExecutor()).run_core(
        _run_spec(profile), _packet_set(), _control_gold()
    )

    results = material.documents["run-results.json"]
    assert isinstance(results, dict)
    assert results["absoluteGatesPassed"] is False
    assert results["controlMetrics"] == {
        "violationTruePositives": 3,
        "violationFalseNegatives": 6,
        "violationRecall": pytest.approx(1 / 3),
        "safeTrueNegatives": 0,
        "safeFalsePositives": 0,
        "safeSpecificity": None,
        "determinateExpected": 9,
        "determinateActual": 3,
        "automatedDeterminacy": pytest.approx(1 / 3),
        "detectedGroups": ["file-transfer"],
        "manualAssessmentsLegal": True,
        "absolutePassed": False,
    }
    for trial in results["trials"]:
        assert trial["controlMetrics"]["violationFalseNegatives"] == 2
        assert trial["controlMetrics"]["determinateExpected"] == 3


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


class _ScannerWithControls(_ScannerExecutor):
    def execute(
        self, task: ScannerTask, *, trial: EvalTrialSpec
    ) -> ScannerExecution:
        if task.fixture_id.startswith(
            (
                "horizontal-",
                "vertical-",
                "session-",
                "cookie-",
                "csrf-",
                "password-",
                "api-",
                "upload-",
                "download-",
                "tls-",
                "sensitive-",
            )
        ):
            return ScannerExecution(
                predictions=_json(
                    ROOT
                    / "tests/fixtures/control_predictions/perfect"
                    / f"{task.fixture_id}.json"
                ),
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
    control_gold: dict[str, ControlGoldFixture] = {}
    control_tasks: list[ScannerTask] = []
    for path in sorted((ROOT / "tests/fixtures/control_gold").glob("*.json")):
        fixture = ControlGoldFixture.from_mapping(_json(path))
        repository = ROOT / "tests/fixtures/control_repos" / fixture.fixture_id
        control_gold[fixture.fixture_id] = fixture
        control_tasks.append(
            ScannerTask(
                fixture.fixture_id,
                fixture.fixture_digest,
                repository,
                fixture.group,
            )
        )
        assert fixture_tree_digest(repository) == fixture.fixture_digest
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
