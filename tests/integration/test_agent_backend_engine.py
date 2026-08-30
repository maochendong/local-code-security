"""Engine-level wiring tests for agent backends (M2 Task 8)."""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.agent_host import AgentHostDriver
from code_security.adapters.agent_protocol import PROTOCOL_VERSION
from code_security.adapters.model import (
    ModelCallAttempt,
    ModelResult,
    ModelUsage,
)
from code_security.adapters.semgrep import SemgrepRunResult
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.agent_backend import (
    LocalAgentBackend,
    RepositoryModelAuditObserver,
)
from code_security.application.agent_tools import AgentPhaseContext
from code_security.application.model_phases import (
    PhaseRoutingBackend,
    StructuredPhaseRunner,
)
from code_security.application.standard import (
    StandardScanEngine,
    StandardScanRequest,
)
from code_security.config import AgentConfig, ModelProfile, TokenizerConfig
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import ResourceBudget, ResourceTracker
from code_security.domain.coverage import PartialContractNotSealable
from code_security.domain.states import ScanPhase, ScanStatus


class FakeBackend:
    def __init__(self, payloads: list[Mapping[str, Any]]) -> None:
        self.payloads = list(payloads)

    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        payload = self.payloads.pop(0)
        usage = ModelUsage(10, 5, True)
        attempt = ModelCallAttempt(0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


class EmptySemgrep:
    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        return SemgrepRunResult("1.170.0", "a" * 64, ("semgrep", "scan"), ())


def _profile() -> ModelProfile:
    return ModelProfile(
        name="local",
        base_url="http://127.0.0.1:8000/v1",
        model="local",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n", encoding="utf-8"
    )
    return repo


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
                "symbol": "query",
                "description": "SQL execution",
            }
        ],
    }


async def test_engine_populates_agent_phase_context(tmp_path: Path) -> None:
    backend = FakeBackend(
        [
            {
                "summary": "web API",
                "entrypoints": [],
                "assets": ["database"],
                "trustBoundaries": ["HTTP"],
                "applicableSurfaces": ["injection"],
            },
            {"candidates": [_candidate()]},
            {"validations": []},
        ]
    )
    original_execute = backend.execute

    async def execute(task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        if task.phase == "validation":
            assert task.packet is not None
            candidate_id = task.packet["candidates"][0]["candidateId"]
            backend.payloads[0] = {
                "validations": [
                    {
                        "candidateId": candidate_id,
                        "disposition": "reportable",
                        "confidence": 0.9,
                        "rationale": "reachable",
                        "counterevidence": [],
                        "missingEvidence": [],
                    }
                ]
            }
            backend.payloads.append(
                {
                    "attackPaths": [
                        {
                            "candidateId": candidate_id,
                            "decision": "reportable",
                            "reachability": "reachable",
                            "dataflow": ["HTTP", "SQL"],
                            "severity": "high",
                            "rationale": "direct",
                            "changeConditions": [],
                        }
                    ]
                }
            )
        return await original_execute(task, cancellation, observer)

    backend.execute = execute  # type: ignore[method-assign]
    context = AgentPhaseContext()
    engine = StandardScanEngine(
        phases=StructuredPhaseRunner(backend, _profile()),
        semgrep=EmptySemgrep(),
        now=lambda: datetime(2026, 8, 7, tzinfo=UTC),
        agent_context=context,
    )

    outcome = await engine.run(
        StandardScanRequest("scan-1", _repo(tmp_path), tmp_path / "state" / "scan-1", {})
    )

    assert outcome.status is ScanStatus.COMPLETED
    assert context.ledger is outcome.ledger
    assert context.chunk_index is outcome.chunks
    assert context.threat_model is not None and context.threat_model.get("summary") == "web API"
    # The snapshot is temporary scan state and is removed at the end of the run.
    assert context.snapshot_root is not None
    assert not context.snapshot_root.exists()


async def test_unabandoned_staged_submission_blocks_partial_seal(tmp_path: Path) -> None:
    context = AgentPhaseContext()
    engine = StandardScanEngine(
        phases=StructuredPhaseRunner(FakeBackend([]), _profile()),
        semgrep=None,
        now=lambda: datetime(2026, 8, 7, tzinfo=UTC),
        agent_context=context,
        staged_submission_count=lambda: 1,
    )

    with pytest.raises(PartialContractNotSealable) as captured:
        await engine.run(
            StandardScanRequest(
                "scan-1",
                _repo(tmp_path),
                tmp_path / "state" / "scan-1",
                {},
                semgrep_required=True,
            )
        )
    assert any(
        violation.value == "unabandoned_staged_submission"
        for violation in captured.value.violations
    )


class _PhasePromoter:
    """Mimics the coordinator: promotes the repository phase as observed."""

    def __init__(self, repository: SQLiteScanRepository, scan_id: str, lease: object) -> None:
        self._repository = repository
        self._scan_id = scan_id
        self._lease = lease
        self._expected = ScanPhase.PREFLIGHT
        self._now = time.time()

    def __call__(self, phase: ScanPhase) -> None:
        if phase is self._expected:
            return
        self._now += 1.0
        lease = self._lease
        assert self._repository.promote_phase(
            scan_id=self._scan_id,
            lease_id=lease.lease_id,  # type: ignore[attr-defined]
            generation=lease.generation,  # type: ignore[attr-defined]
            expected_phase=self._expected,
            requested_phase=phase,
            now=self._now,
        )
        self._expected = phase


def _fake_agent_discovery_steps(candidate: dict[str, Any]) -> list[dict[str, object]]:
    return [
        {
            "send": {
                "type": "agent.hello",
                "protocol": PROTOCOL_VERSION,
                "agent": {"name": "fake-agent", "version": "0.0.1"},
                "capabilities": {"tools": True},
            }
        },
        {"expect": "host.task.start", "capture": ["taskId"]},
        {
            "send": {
                "type": "agent.tool.call",
                "callId": "call_1",
                "name": "get_threat_model",
                "arguments": {},
            }
        },
        {"expect": "host.tool.result"},
        {
            "send": {
                "type": "agent.tool.call",
                "callId": "call_submit",
                "name": "submit_phase_result",
                "arguments": {"payload": {"candidates": [candidate]}},
            }
        },
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {
            "send": {
                "type": "agent.task.completed",
                "taskId": "{taskId}",
                "submissionId": "{result.submissionId}",
                "sha256": "{result.sha256}",
                "usage": {"inputTokens": 500, "outputTokens": 40},
            }
        },
        {"exit": 0},
    ]


async def test_discovery_phase_routed_to_real_agent_end_to_end(tmp_path: Path) -> None:
    """Engine → routing → LocalAgentBackend → driver → sandboxed fake agent."""
    import shutil
    import sys

    repo = _repo(tmp_path)
    # The sandboxed agent may only read the snapshot: the fake agent and its
    # scenario travel inside the scanned repository.
    shutil.copy(
        Path(__file__).resolve().parent.parent / "support" / "fake_agent.py",
        repo / "fake_agent.py",
    )
    (repo / "scenario.json").write_text(
        json.dumps({"steps": _fake_agent_discovery_steps(_candidate())}),
        encoding="utf-8",
    )

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    repository = SQLiteScanRepository(state_dir / "ledger.sqlite3")
    base = time.time()
    repository.initialize(now=base)
    scan_root = state_dir / "scan-1"
    repository.submit(
        scan_id="scan-1",
        executor_affinity_digest="f" * 64,
        target_id="target-1",
        target_path=str(repo),
        output_dir=str(scan_root),
        now=base + 1.0,
    )
    lease = repository.claim_next(
        executor_id="executor-1",
        executor_affinity_digest="f" * 64,
        lease_id="lease-1",
        now=base + 2.0,
        lease_ttl_seconds=1_000.0,
    )
    assert lease is not None

    profile = _profile()
    context = AgentPhaseContext()
    tracker = ResourceTracker(
        ResourceBudget(
            max_wall_clock_seconds=600.0,
            max_model_calls=100,
            max_agent_tasks=10,
            max_total_input_tokens=10_000_000,
        )
    )
    driver = AgentHostDriver(
        repository=repository,
        scan_root=scan_root,
        state_dir=state_dir,
        max_model_response_bytes=16 * 1024 * 1024,
    )
    audit = RepositoryModelAuditObserver(
        repository,
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        profile=profile,
        backend="local_agent",
    )
    agent_backend = LocalAgentBackend(
        agent_name="local",
        agent=AgentConfig(
            command=(
                sys.executable,
                "-c",
                (
                    "import os, runpy, sys; "
                    "root = os.environ['CODE_SECURITY_AGENT_SNAPSHOT_ROOT']; "
                    "sys.argv = ['fake_agent.py', os.path.join(root, 'scenario.json'), "
                    "os.path.join(os.environ['HOME'], 'record.jsonl')]; "
                    "runpy.run_path(os.path.join(root, 'fake_agent.py'), run_name='__main__')"
                ),
            ),
            protocol=PROTOCOL_VERSION,
            model_profile="local",
            allow_unsandboxed_agent=True,
        ),
        profile=profile,
        driver=driver,
        context=context,
        resources=ResourceRegistry(),
        tracker=tracker,
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        max_response_bytes=16 * 1024 * 1024,
        audit=audit,
    )
    # The child locates its script and scenario inside the read-only snapshot
    # via CODE_SECURITY_AGENT_SNAPSHOT_ROOT, and writes its record into
    # agent-work (HOME in the child environment).
    validation_filler = FakeBackend(
        [
            {
                "summary": "web API",
                "entrypoints": [],
                "assets": ["database"],
                "trustBoundaries": ["HTTP"],
                "applicableSurfaces": ["injection"],
            },
            {"validations": []},
        ]
    )
    original_execute = validation_filler.execute

    async def execute(task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        if task.phase == "validation":
            assert task.packet is not None
            candidate_id = task.packet["candidates"][0]["candidateId"]
            validation_filler.payloads[0] = {
                "validations": [
                    {
                        "candidateId": candidate_id,
                        "disposition": "reportable",
                        "confidence": 0.9,
                        "rationale": "reachable",
                        "counterevidence": [],
                        "missingEvidence": [],
                    }
                ]
            }
            validation_filler.payloads.append(
                {
                    "attackPaths": [
                        {
                            "candidateId": candidate_id,
                            "decision": "reportable",
                            "reachability": "reachable",
                            "dataflow": ["HTTP", "SQL"],
                            "severity": "high",
                            "rationale": "direct",
                            "changeConditions": [],
                        }
                    ]
                }
            )
        return await original_execute(task, cancellation, observer)

    validation_filler.execute = execute  # type: ignore[method-assign]

    phases = StructuredPhaseRunner(
        PhaseRoutingBackend(
            {
                "threat_model": validation_filler,
                "discovery": agent_backend,
                "validation": validation_filler,
                "attack_path": validation_filler,
            }
        ),
        profile,
        origin_labels={"discovery": "agent"},
    )
    engine = StandardScanEngine(
        phases=phases,
        semgrep=EmptySemgrep(),
        now=lambda: datetime(2026, 8, 7, tzinfo=UTC),
        phase_observer=_PhasePromoter(repository, "scan-1", lease),
        agent_context=context,
        staged_submission_count=lambda: (
            repository.count_unabandoned_staged_submissions("scan-1")
        ),
    )

    outcome = await engine.run(
        StandardScanRequest("scan-1", repo, scan_root, {}),
    )

    assert outcome.status is ScanStatus.COMPLETED
    assert len(outcome.contracts.findings.payload["findings"]) == 1
    assert tracker.snapshot().agent_tasks == 1
    assert {
        observation.origin_kind.value
        for candidate in outcome.ledger.candidates
        for observation in candidate.observations
    } == {"local_agent"}

    connection = sqlite3.connect(state_dir / "ledger.sqlite3")
    connection.row_factory = sqlite3.Row
    try:
        task_rows = connection.execute(
            "SELECT status, agent_name FROM agent_tasks"
        ).fetchall()
        submission_rows = connection.execute(
            "SELECT status FROM agent_submissions"
        ).fetchall()
        call_rows = connection.execute(
            "SELECT phase, provider, status, input_tokens FROM model_calls"
        ).fetchall()
    finally:
        connection.close()
    assert [row["status"] for row in task_rows] == ["promoted"]
    assert task_rows[0]["agent_name"] == "fake-agent"
    assert [row["status"] for row in submission_rows] == ["promoted"]
    assert call_rows == [] or all(row["phase"] == "discovery" for row in call_rows)
    assert any(
        row["provider"] == "local_agent" and row["status"] == "completed"
        for row in call_rows
    )
