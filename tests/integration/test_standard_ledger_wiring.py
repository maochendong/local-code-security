from __future__ import annotations

import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.model import ModelCallAttempt, ModelResult, ModelUsage
from code_security.adapters.semgrep import SemgrepRunResult
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.scan_ledger import RepositoryScanLedgerSink
from code_security.application.standard import StandardScanEngine, StandardScanRequest
from code_security.config import ModelProfile, TokenizerConfig
from code_security.domain import ScanPhase, ScanStatus

pytestmark = pytest.mark.integration


class _Backend:
    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        if task.phase == "threat_model":
            payload: Mapping[str, Any] = {
                "summary": "web API",
                "entrypoints": [],
                "assets": ["database"],
                "trustBoundaries": ["HTTP"],
                "applicableSurfaces": ["injection"],
            }
        elif task.phase == "discovery":
            payload = {"candidates": [_candidate()]}
        elif task.phase == "validation":
            candidate_id = task.packet["candidates"][0]["candidateId"]
            payload = {
                "validations": [
                    {
                        "candidateId": candidate_id,
                        "disposition": "reportable",
                        "confidence": 0.91,
                        "rationale": "attacker input reaches SQL execution",
                        "counterevidence": [],
                        "missingEvidence": [],
                    }
                ]
            }
        else:
            candidate_id = task.packet["candidates"][0]["candidateId"]
            payload = {
                "attackPaths": [
                    {
                        "candidateId": candidate_id,
                        "decision": "reportable",
                        "reachability": "reachable",
                        "dataflow": ["HTTP query", "SQL execute"],
                        "severity": "high",
                        "rationale": "direct unauthenticated flow",
                        "changeConditions": [],
                    }
                ]
            }
        usage = ModelUsage(10, 5, True)
        attempt = ModelCallAttempt(0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


class _Semgrep:
    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        return SemgrepRunResult("1.170.0", "a" * 64, ("semgrep", "scan"), ())


class _Promoter:
    def __init__(self, repository: SQLiteScanRepository, scan_id: str, lease) -> None:  # type: ignore[no-untyped-def]
        self.repository = repository
        self.scan_id = scan_id
        self.lease = lease
        self.phase = ScanPhase.PREFLIGHT
        self.now = time.time()

    def __call__(self, requested: ScanPhase) -> None:
        if requested is self.phase:
            return
        self.now += 0.01
        assert self.repository.promote_phase(
            scan_id=self.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            expected_phase=self.phase,
            requested_phase=requested,
            now=self.now,
        )
        self.phase = requested


def _profile() -> ModelProfile:
    return ModelProfile(
        name="test",
        base_url="http://127.0.0.1:8000/v1",
        model="test",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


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
        "brokenControl": "query is concatenated",
        "impact": "database compromise",
        "evidence": [
            {
                "path": "app.py",
                "startLine": 1,
                "endLine": 2,
                "role": "sink",
                "symbol": "query",
                "description": "untrusted value is concatenated into SQL",
            }
        ],
    }


@pytest.mark.asyncio
async def test_standard_engine_persists_the_authoritative_domain_ledger(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n",
        encoding="utf-8",
    )
    state = tmp_path / "state"
    repository = SQLiteScanRepository(state / "ledger.sqlite3")
    now = time.time()
    repository.initialize(now=now)
    repository.submit(
        scan_id="scan-ledger",
        executor_affinity_digest="f" * 64,
        target_id="target-ledger",
        target_path=str(target),
        output_dir=str(state / "scans" / "scan-ledger"),
        now=now + 0.01,
    )
    lease = repository.claim_next(
        executor_id="executor-ledger",
        executor_affinity_digest="f" * 64,
        lease_id="lease-ledger",
        now=now + 0.02,
        lease_ttl_seconds=300,
    )
    assert lease is not None
    promoter = _Promoter(repository, lease.scan_id, lease)
    sink = RepositoryScanLedgerSink(repository, lease, wall_clock=lambda: promoter.now)
    engine = StandardScanEngine(
        phases=StructuredPhaseRunner(_Backend(), _profile()),
        semgrep=_Semgrep(),
        now=lambda: datetime(2026, 8, 29, tzinfo=UTC),
        phase_observer=promoter,
        ledger_sink=sink,
    )

    outcome = await engine.run(
        StandardScanRequest(
            lease.scan_id,
            target,
            state / "scans" / lease.scan_id,
            {},
        )
    )

    assert outcome.status is ScanStatus.COMPLETED
    assert repository.get_scan_context(lease.scan_id).scan_id == lease.scan_id
    files = repository.inventory_files(lease.scan_id)
    assert [(item.path, item.disposition) for item in files] == [("app.py", "reviewed")]
    assert len(repository.file_chunks(lease.scan_id)) == 1
    candidates = repository.candidate_snapshots(lease.scan_id)
    assert len(candidates) == 1
    assert candidates[0].candidate.stable_key == outcome.ledger.candidates[0].identity_key
    assert candidates[0].validation is not None
    assert candidates[0].validation.disposition == "reportable"
    assert candidates[0].attack_path is not None
    assert candidates[0].attack_path.decision == "reportable"
    progress = repository.scan_progress(lease.scan_id)
    assert progress["files_total"] == 1
    assert progress["files_reviewed"] == 1
    assert progress["chunks_total"] == 1
    assert progress["candidates_total"] == 1
    assert progress["validations_total"] == 1
    assert progress["findings_total"] == 1
    assert progress["findings_projected"] == 1
    artifact_findings = outcome.contracts.findings.payload["findings"]
    occurrences = repository.finding_occurrences(lease.scan_id)
    assert [item["findingId"] for item in artifact_findings] == [
        item.finding_id for item in occurrences
    ]
    assert [item["occurrenceId"] for item in artifact_findings] == [
        item.occurrence_id for item in occurrences
    ]
    assert {item.provisional for item in occurrences} == {True}


@pytest.mark.asyncio
async def test_partial_before_validation_persists_host_deferred_candidate(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("def query(value):\n    return value\n", encoding="utf-8")
    state = tmp_path / "state"
    repository = SQLiteScanRepository(state / "ledger.sqlite3")
    now = time.time()
    repository.initialize(now=now)
    repository.submit(
        scan_id="scan-partial",
        executor_affinity_digest="f" * 64,
        target_id="target-partial",
        target_path=str(target),
        output_dir=str(state / "scans" / "scan-partial"),
        now=now + 0.01,
    )
    lease = repository.claim_next(
        executor_id="executor-partial",
        executor_affinity_digest="f" * 64,
        lease_id="lease-partial",
        now=now + 0.02,
        lease_ttl_seconds=300,
    )
    assert lease is not None
    promoter = _Promoter(repository, lease.scan_id, lease)

    class _FailsAfterCandidate(_Backend):
        async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
            if task.phase == "validation":
                raise RuntimeError("validation phase should not run after discovery failure")
            if task.phase == "discovery":
                result = await super().execute(task, cancellation, observer)
                return result
            return await super().execute(task, cancellation, observer)

    # A model backend error is a sealable partial failure; inject it only after
    # the candidate was accepted by using a runner wrapper.
    phases = StructuredPhaseRunner(_FailsAfterCandidate(), _profile())
    original_discover = phases.discover

    async def discover_then_fail(**kwargs):  # type: ignore[no-untyped-def]
        await original_discover(**kwargs)
        from code_security.adapters.model import ModelBackendError

        raise ModelBackendError("MODEL_TRANSPORT_ERROR", "forced after acceptance")

    phases.discover = discover_then_fail  # type: ignore[method-assign]
    engine = StandardScanEngine(
        phases=phases,
        semgrep=_Semgrep(),
        now=lambda: datetime(2026, 8, 29, tzinfo=UTC),
        phase_observer=promoter,
        ledger_sink=RepositoryScanLedgerSink(
            repository, lease, wall_clock=lambda: promoter.now
        ),
    )

    outcome = await engine.run(
        StandardScanRequest(
            lease.scan_id,
            target,
            state / "scans" / lease.scan_id,
            {},
        )
    )

    assert outcome.status is ScanStatus.COMPLETED_PARTIAL
    stored = repository.candidate_snapshots(lease.scan_id)
    assert len(stored) == 1
    assert stored[0].validation is not None
    assert stored[0].validation.disposition == "deferred"
    assert stored[0].attack_path is None
    assert repository.finding_occurrences(lease.scan_id) == ()
    assert repository.scan_progress(lease.scan_id)["findings_projected"] == 1
