from __future__ import annotations

import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.model import (
    ModelCallAttempt,
    ModelCancelled,
    ModelResult,
    ModelSchemaInvalid,
    ModelUsage,
    StructuredTask,
)
from code_security.adapters.semgrep import (
    SemgrepMatch,
    SemgrepRunResult,
    SemgrepSecurityMetadata,
    SourcePosition,
)
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.bootstrap import build_in_process_executor
from code_security.application.control_catalog import load_bundled_control_catalog
from code_security.application.discovery import SerialDeepDiscoveryStrategy
from code_security.application.model_budget import BudgetScopeRegistry
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.service import ScanSubmissionService
from code_security.application.standard import ScanEngine, ScanRequest
from code_security.config import ControlConfig, ModelProfile, TokenizerConfig, load_config
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import (
    ResourceBudget,
    ResourceTracker,
    ScanStatus,
)
from code_security.domain.budget import ResourceCapacityRequest
from tests.support.deep_harness import (
    deep_model_server,
    write_config,
    write_fake_semgrep,
    write_target,
)


class EmptySemgrep:
    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        assert target_root.is_dir()
        return SemgrepRunResult("1.170.0", "a" * 64, ("semgrep", "scan"), ())


class ControlSemgrep:
    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        source = (target_root / "app.py").read_bytes()
        digest = __import__("hashlib").sha256(source).hexdigest()
        match = SemgrepMatch(
            analyzer_id="semgrep",
            analyzer_version="1.170.0",
            rules_digest="a" * 64,
            rule_id="python.path-traversal",
            path="app.py",
            start=SourcePosition(1, 1),
            end=SourcePosition(2, 55),
            message="Untrusted path reaches a file read",
            severity="ERROR",
            security=SemgrepSecurityMetadata(
                family_id="path-traversal",
                cwe=("CWE-22",),
                source_boundary_kind="http-query",
                control_kind="canonicalization",
                sink_kind="file-read",
                instance_discriminator="download",
                control_ids=("FS-008",),
            ),
            metavariables=(),
            matched_code_digest=digest,
            syntax_anchor_digest="b" * 64,
            result_digest="c" * 64,
        )
        return SemgrepRunResult(
            "1.170.0",
            "a" * 64,
            ("semgrep", "scan"),
            (match,),
        )


class ControlBackend:
    def __init__(
        self,
        *,
        fail_controls: bool = False,
        cancel_controls: bool = False,
    ) -> None:
        self.fail_controls = fail_controls
        self.cancel_controls = cancel_controls
        self.tasks: list[StructuredTask] = []

    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        del cancellation, observer
        self.tasks.append(task)
        packet = task.packet or {}
        payload: Mapping[str, Any]
        if task.phase == "threat_model":
            payload = {
                "summary": "web API",
                "entrypoints": ["route"],
                "assets": ["database"],
                "trustBoundaries": ["HTTP"],
                "applicableSurfaces": ["authorization"],
            }
        elif task.phase == "discovery" and task.prompt_name == "control_assessment":
            if self.cancel_controls:
                raise ModelCancelled("control assessment cancelled")
            if self.fail_controls:
                raise ModelSchemaInvalid("invalid control observation result")
            controls = packet["controls"]
            chunk = packet["chunks"][0]
            payload = {
                "observations": [
                    {
                        "controlId": item["controlId"],
                        "kind": "positive",
                        "rationale": "The implementation contains concrete positive evidence.",
                        "evidence": [
                            {
                                "path": chunk["path"],
                                "startLine": chunk["startLine"],
                                "endLine": chunk["endLine"],
                                "role": "root_control",
                                "digest": chunk["digest"],
                                "symbolId": chunk["symbolId"],
                            }
                        ],
                    }
                    for item in controls
                ]
            }
        elif task.phase == "discovery":
            payload = {"candidates": [_candidate()]}
        elif task.phase == "validation":
            payload = {
                "validations": [
                    {
                        "candidateId": item["candidateId"],
                        "disposition": "reportable",
                        "confidence": 0.9,
                        "rationale": "reachable",
                        "counterevidence": [],
                        "missingEvidence": [],
                    }
                    for item in packet["candidates"]
                ]
            }
        elif task.phase == "attack_path":
            payload = {
                "attackPaths": [
                    {
                        "candidateId": item["candidateId"],
                        "decision": "reportable",
                        "reachability": "reachable",
                        "dataflow": ["HTTP", "SQL"],
                        "severity": "high",
                        "rationale": "direct flow",
                        "changeConditions": [],
                    }
                    for item in packet["candidates"]
                ]
            }
        else:
            raise AssertionError(f"unexpected task: {task.phase}")
        usage = ModelUsage(10, 5, True)
        attempt = ModelCallAttempt(0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


def _candidate() -> dict[str, Any]:
    return {
        "title": "SQL injection",
        "familyId": "sql-injection",
        "cwe": ["CWE-89"],
        "sourceBoundaryKind": "http-query",
        "controlKind": "parameterization",
        "sinkKind": "sql-execute",
        "instanceDiscriminator": "execute",
        "attackerInput": "query parameter",
        "brokenControl": "not parameterized",
        "impact": "database compromise",
        "evidence": [
            {
                "path": "app.py",
                "startLine": 1,
                "endLine": 2,
                "role": "sink",
                "symbol": "route",
                "description": "SQL execution",
            }
        ],
    }


def _profile() -> ModelProfile:
    return ModelProfile(
        name="local",
        base_url="http://127.0.0.1:8000/v1",
        model="local",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


def _engine(
    backend: ControlBackend,
    *,
    deep: bool = False,
    enabled_profiles: tuple[str, ...] = ("web-api",),
) -> tuple[ScanEngine, ResourceRegistry]:
    resources = ResourceRegistry()
    tracker = ResourceTracker(ResourceBudget(1_000, 128, 64, 4_000_000))
    scopes = BudgetScopeRegistry(tracker)
    profile = _profile()
    return (
        ScanEngine(
            phases=StructuredPhaseRunner(backend, profile, resources=resources),
            semgrep=EmptySemgrep(),
            resources=resources,
            now=lambda: datetime(2026, 8, 30, tzinfo=UTC),
            discovery_strategy=(SerialDeepDiscoveryStrategy() if deep else None),
            control_catalog=load_bundled_control_catalog(resources),
            control_config=ControlConfig(enabled_profiles=enabled_profiles),
            budget_scopes=scopes,
            phase_profiles={
                "discovery": profile,
                "validation": profile,
                "attack_path": profile,
            },
        ),
        resources,
    )


def _request(tmp_path: Path, resources: ResourceRegistry, *, deep: bool = False) -> ScanRequest:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def route(value):\n    return db.execute('SELECT ' + value)\n",
        encoding="utf-8",
    )
    return ScanRequest(
        "scan-1",
        repo,
        tmp_path / "state" / "scan-1",
        {"resources": {"controlCatalog": resources.control_catalog_digest()}},
        mode="deep" if deep else "standard",
    )


@pytest.mark.asyncio
async def test_standard_runs_one_control_pass_before_central_finality(tmp_path: Path) -> None:
    backend = ControlBackend()
    engine, resources = _engine(backend)

    outcome = await engine.run(_request(tmp_path, resources))

    assert outcome.status is ScanStatus.COMPLETED
    assert outcome.control_coverage is not None
    assert outcome.control_coverage.automatic_complete
    assert [task.prompt_name or task.phase for task in backend.tasks] == [
        "threat_model",
        "discovery",
        "control_assessment",
        "validation",
        "attack_path",
    ]
    assert [task.budget_scope for task in backend.tasks] == [
        "default",
        "default",
        "controls-and-finality",
        "controls-and-finality",
        "controls-and-finality",
    ]
    assert {item.logical_name for item in outcome.artifacts.artifacts} == {
        "scan-manifest.json",
        "findings.json",
        "coverage.json",
        "control-coverage.json",
        "report.md",
        "exports/results.sarif",
    }


@pytest.mark.asyncio
async def test_deep_repeats_only_generic_discovery(tmp_path: Path) -> None:
    backend = ControlBackend()
    engine, resources = _engine(backend, deep=True)

    outcome = await engine.run(_request(tmp_path, resources, deep=True))

    assert outcome.status is ScanStatus.COMPLETED
    assert sum(task.prompt_name == "control_assessment" for task in backend.tasks) == 1
    assert sum(task.phase == "discovery" and task.prompt_name is None for task in backend.tasks) > 1
    assert sum(task.phase == "validation" for task in backend.tasks) == 1
    assert sum(task.phase == "attack_path" for task in backend.tasks) == 1


@pytest.mark.asyncio
async def test_control_failure_seals_partial_instead_of_clean(tmp_path: Path) -> None:
    backend = ControlBackend(fail_controls=True)
    engine, resources = _engine(backend)

    outcome = await engine.run(_request(tmp_path, resources))

    assert outcome.status is ScanStatus.COMPLETED_PARTIAL
    assert outcome.terminal_reason == "control_assessment_incomplete"
    assert outcome.control_coverage is not None
    assert not outcome.control_coverage.automatic_complete
    assert outcome.contracts.control_coverage is not None
    assert len(outcome.artifacts.artifacts) == 6


@pytest.mark.asyncio
async def test_control_cancellation_propagates_and_releases_capacity_hold(
    tmp_path: Path,
) -> None:
    backend = ControlBackend(cancel_controls=True)
    engine, resources = _engine(backend)

    with pytest.raises(ModelCancelled, match="control assessment cancelled"):
        await engine.run(_request(tmp_path, resources))

    assert engine.budget_scopes is not None
    engine.budget_scopes.reserve(
        "controls-and-finality",
        ResourceCapacityRequest(
            model_calls=1,
            agent_tasks=0,
            estimated_input_tokens=0,
        ),
    )
    engine.budget_scopes.release("controls-and-finality")


@pytest.mark.asyncio
async def test_manual_not_assessed_controls_do_not_make_scan_partial(
    tmp_path: Path,
) -> None:
    backend = ControlBackend()
    engine, resources = _engine(backend, enabled_profiles=("access-control",))

    outcome = await engine.run(_request(tmp_path, resources))

    assert outcome.status is ScanStatus.COMPLETED
    assert outcome.control_coverage is not None
    assert outcome.control_coverage.automatic_complete
    assert outcome.control_coverage.summary.not_assessed > 0


@pytest.mark.asyncio
async def test_trusted_static_control_match_widens_applicability_and_is_validated(
    tmp_path: Path,
) -> None:
    backend = ControlBackend()
    engine, resources = _engine(backend)
    engine.semgrep = ControlSemgrep()

    outcome = await engine.run(_request(tmp_path, resources))

    assert outcome.control_coverage is not None
    decision = outcome.control_coverage.applicability.by_profile["file-exchange"]
    assert decision.applicable is True
    assert decision.source == "deterministic_signal"
    assessment = outcome.control_coverage.by_control["FS-008"]
    assert assessment.disposition.value == "violated"
    assert len(assessment.finding_ids) == 1
    assert outcome.control_coverage.automatic_complete
    assert outcome.status is ScanStatus.COMPLETED


@pytest.mark.asyncio
async def test_bootstrap_persists_control_ledger_before_sealing_six_artifacts(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=True) as server:
        original_payload = server._payload

        def payload(schema_name: str, request: Mapping[str, Any]) -> Mapping[str, Any]:
            if schema_name != "control_observation_set_v1":
                return original_payload(schema_name, request)
            packet = __import__("json").loads(
                request["messages"][1]["content"].split("INPUT_ENVELOPE_JSON:\n", 1)[1]
            )
            chunk = packet["chunks"][0]
            return {
                "observations": [
                    {
                        "controlId": item["controlId"],
                        "kind": "positive",
                        "rationale": "Concrete positive implementation evidence is present.",
                        "evidence": [
                            {
                                "path": chunk["path"],
                                "startLine": chunk["startLine"],
                                "endLine": chunk["endLine"],
                                "role": "root_control",
                                "digest": chunk["digest"],
                                "symbolId": chunk["symbolId"],
                            }
                        ],
                    }
                    for item in packet["controls"]
                ]
            }

        server._payload = payload  # type: ignore[method-assign]
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            standard_model_calls=32,
            standard_input_tokens=2_000_000,
        )
        with config_path.open("a", encoding="utf-8") as stream:
            stream.write('\n[controls]\nenabled_profiles = ["web-api"]\n')
        config = load_config(config_path)
        repository = SQLiteScanRepository(config.state_dir / "ledger.sqlite3")
        repository.initialize(now=time.time())
        executor = build_in_process_executor(config, repository)
        handle = ScanSubmissionService(config, repository, executor).submit(target)

        record = await handle.wait()

    assert record.status is ScanStatus.COMPLETED
    assert server.schema_names == [
        "threat_model_v1",
        "candidate_set_v1",
        "control_observation_set_v1",
        "validation_set_v1",
        "attack_path_set_v1",
    ]
    assert len(repository.control_profiles(handle.scan_id)) == 8
    assert len(repository.control_assessments(handle.scan_id)) == 110
    assert repository.scan_progress(handle.scan_id)["controls_total"] == 110
    assert {item.kind for item in repository.artifacts(handle.scan_id)} == {
        "manifest",
        "findings",
        "coverage",
        "control_coverage",
        "report",
        "sarif",
    }
