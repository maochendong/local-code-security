from __future__ import annotations

import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.chunks import pack_review_batches
from code_security.adapters.model import (
    ModelCallAttempt,
    ModelResult,
    ModelUsage,
    StructuredTask,
)
from code_security.adapters.semgrep import SemgrepRunResult
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.discovery import SerialDeepDiscoveryStrategy
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.scan_ledger import RepositoryScanLedgerSink
from code_security.application.standard import ScanEngine, ScanRequest
from code_security.config import ModelProfile, TokenizerConfig
from code_security.domain import DeepScanPolicy, DeepStopReason, ScanPhase, ScanStatus


class _Backend:
    def __init__(self) -> None:
        self.tasks: list[StructuredTask] = []

    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        self.tasks.append(task)
        payload: Mapping[str, Any]
        if task.phase == "threat_model":
            payload = {
                "summary": "local service",
                "entrypoints": [],
                "assets": [],
                "trustBoundaries": [],
                "applicableSurfaces": [],
            }
        elif task.phase == "discovery":
            payload = {"candidates": []}
        else:
            raise AssertionError(f"unexpected task phase: {task.phase}")
        usage = ModelUsage(10, 5, True)
        attempt = ModelCallAttempt(0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


class _Semgrep:
    def __init__(self) -> None:
        self.calls = 0

    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        self.calls += 1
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


class _FindingBackend(_Backend):
    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        if task.phase in {"threat_model", "discovery"}:
            if task.phase == "discovery":
                self.tasks.append(task)
                payload: Mapping[str, Any] = {"candidates": [_candidate()]}
                usage = ModelUsage(10, 5, True)
                attempt = ModelCallAttempt(
                    0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1
                )
                return ModelResult(payload, usage, "stop", (attempt,))
            return await super().execute(task, cancellation, observer)

        self.tasks.append(task)
        candidates = task.packet["candidates"]
        candidate_id = candidates[0]["candidateId"]
        if task.phase == "validation":
            payload = {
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
        elif task.phase == "attack_path":
            payload = {
                "attackPaths": [
                    {
                        "candidateId": candidate_id,
                        "decision": "reportable",
                        "reachability": "reachable",
                        "dataflow": ["query", "execute"],
                        "severity": "high",
                        "rationale": "direct flow",
                        "changeConditions": [],
                    }
                ]
            }
        else:
            raise AssertionError(f"unexpected task phase: {task.phase}")
        usage = ModelUsage(10, 5, True)
        attempt = ModelCallAttempt(0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


def _profile() -> ModelProfile:
    return ModelProfile(
        name="local",
        base_url="http://127.0.0.1:8000/v1",
        model="local",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


@pytest.mark.asyncio
async def test_deep_engine_reuses_setup_and_runs_seven_serial_discovery_passes(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    backend = _Backend()
    semgrep = _Semgrep()
    engine = ScanEngine(
        phases=StructuredPhaseRunner(backend, _profile()),
        semgrep=semgrep,
        discovery_strategy=SerialDeepDiscoveryStrategy(DeepScanPolicy()),
        now=lambda: datetime(2026, 8, 29, tzinfo=UTC),
    )

    outcome = await engine.run(
        ScanRequest(
            "scan-deep",
            repo,
            tmp_path / "state" / "scan-deep",
            {},
            mode="deep",
        )
    )

    assert outcome.status is ScanStatus.COMPLETED
    assert outcome.discovery is not None
    assert outcome.discovery.stop_reason is DeepStopReason.SATURATED
    assert len(outcome.discovery.passes) == 7
    assert [task.phase for task in backend.tasks] == [
        "threat_model",
        *("discovery" for _ in range(7)),
    ]
    assert semgrep.calls == 1
    assert outcome.contracts.manifest.payload["mode"] == "deep"
    assert outcome.contracts.manifest.payload["recipe"]["discovery"]["stopReason"] == (
        "saturated"
    )


@pytest.mark.asyncio
async def test_deep_engine_deduplicates_across_passes_then_validates_once(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n",
        encoding="utf-8",
    )
    backend = _FindingBackend()
    engine = ScanEngine(
        phases=StructuredPhaseRunner(backend, _profile()),
        semgrep=_Semgrep(),
        discovery_strategy=SerialDeepDiscoveryStrategy(),
        now=lambda: datetime(2026, 8, 29, tzinfo=UTC),
    )

    outcome = await engine.run(
        ScanRequest(
            "scan-deep-finding",
            repo,
            tmp_path / "state" / "scan-deep-finding",
            {},
            mode="deep",
        )
    )

    assert outcome.discovery is not None
    assert outcome.discovery.new_candidates == 1
    assert outcome.discovery.duplicate_candidates == 6
    assert [task.phase for task in backend.tasks].count("validation") == 1
    assert [task.phase for task in backend.tasks].count("attack_path") == 1
    assert len(outcome.contracts.findings.payload["findings"]) == 1
    observations = outcome.ledger.candidates[0].observations
    assert {item.origin_source_id for item in observations} == {
        observations[0].origin_source_id
    }
    assert {item.pass_id for item in observations} == {
        f"scan-deep-finding:deep-pass-{index:04d}" for index in range(1, 8)
    }


@pytest.mark.asyncio
async def test_deep_engine_persists_passes_progress_events_and_contract_summary(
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
        scan_id="scan-deep-ledger",
        executor_affinity_digest="f" * 64,
        target_id="target-deep-ledger",
        target_path=str(target),
        output_dir=str(state / "scans" / "scan-deep-ledger"),
        mode="deep",
        now=now + 0.01,
    )
    lease = repository.claim_next(
        executor_id="executor-deep-ledger",
        executor_affinity_digest="f" * 64,
        lease_id="lease-deep-ledger",
        now=now + 0.02,
        lease_ttl_seconds=300,
    )
    assert lease is not None
    promoter = _Promoter(repository, lease.scan_id, lease)
    phases = StructuredPhaseRunner(_FindingBackend(), _profile())
    engine = ScanEngine(
        phases=phases,
        semgrep=_Semgrep(),
        discovery_strategy=SerialDeepDiscoveryStrategy(),
        now=lambda: datetime(2026, 8, 29, tzinfo=UTC),
        phase_observer=promoter,
        ledger_sink=RepositoryScanLedgerSink(
            repository, lease, wall_clock=lambda: promoter.now
        ),
    )

    outcome = await engine.run(
        ScanRequest(
            lease.scan_id,
            target,
            state / "scans" / lease.scan_id,
            {},
            mode="deep",
        )
    )

    assert outcome.status is ScanStatus.COMPLETED
    assert outcome.discovery is not None
    persisted = repository.scan_passes(lease.scan_id)
    assert [item.status for item in persisted] == ["completed"] * 7
    assert [item.new_candidates for item in persisted] == [1, 0, 0, 0, 0, 0, 0]
    assert [item.pass_index for item in persisted] == [
        item.pass_index for item in outcome.discovery.passes
    ]
    assert [item.focus for item in persisted] == [
        item.focus.focus_id for item in outcome.discovery.passes if item.focus
    ]
    expected_input_size = sum(
        batch.estimated_tokens for batch in pack_review_batches(outcome.chunks.chunks)
    )
    assert {item.input_size for item in persisted} == {expected_input_size}
    assert {item.prompt_digest for item in persisted} == {
        phases.resources.prompt("discovery").sha256
    }

    progress = repository.scan_progress(lease.scan_id)
    assert progress["current_pass"] == 7
    assert progress["current_focus"] == persisted[-1].focus
    assert progress["no_new_streak"] == 6
    assert progress["consecutive_errors"] == 0
    assert progress["deep_stop_reason"] == "saturated"

    events = repository.events_since(lease.scan_id)
    started = [item for item in events if item.event_type == "scan.pass_started"]
    completed = [item for item in events if item.event_type == "scan.pass_completed"]
    assert [item.payload["passIndex"] for item in started] == list(range(1, 8))
    assert [item.payload["newCandidates"] for item in completed] == [
        item.new_candidates for item in persisted
    ]
    assert completed[-1].payload["stopReason"] == "saturated"
    assert outcome.contracts.manifest.payload["recipe"]["discovery"] == (
        outcome.discovery.public_dict()
    )
    artifact_findings = outcome.contracts.findings.payload["findings"]
    occurrences = repository.finding_occurrences(lease.scan_id)
    assert [item["findingId"] for item in artifact_findings] == [
        item.finding_id for item in occurrences
    ]
    assert [item["occurrenceId"] for item in artifact_findings] == [
        item.occurrence_id for item in occurrences
    ]
    assert {item.provisional for item in occurrences} == {True}
    assert repository.scan_progress(lease.scan_id)["findings_total"] == 1

    # Pass IDs are globally keyed in SQLite, so a second concurrent lease must
    # be able to persist its own pass 1 without colliding with the first scan.
    second_scan_id = "scan-deep-ledger-2"
    repository.submit(
        scan_id=second_scan_id,
        executor_affinity_digest="f" * 64,
        target_id="target-deep-ledger",
        target_path=str(target),
        output_dir=str(state / "scans" / second_scan_id),
        mode="deep",
        now=now + 1,
    )
    second_lease = repository.claim_next(
        executor_id="executor-deep-ledger-2",
        executor_affinity_digest="f" * 64,
        lease_id="lease-deep-ledger-2",
        now=now + 1.01,
        lease_ttl_seconds=300,
        global_limit=2,
        per_target_limit=2,
    )
    assert second_lease is not None
    second_promoter = _Promoter(repository, second_lease.scan_id, second_lease)
    second_engine = ScanEngine(
        phases=StructuredPhaseRunner(_Backend(), _profile()),
        semgrep=_Semgrep(),
        discovery_strategy=SerialDeepDiscoveryStrategy(),
        now=lambda: datetime(2026, 8, 29, tzinfo=UTC),
        phase_observer=second_promoter,
        ledger_sink=RepositoryScanLedgerSink(
            repository, second_lease, wall_clock=lambda: second_promoter.now
        ),
    )

    second_outcome = await second_engine.run(
        ScanRequest(
            second_scan_id,
            target,
            state / "scans" / second_scan_id,
            {},
            mode="deep",
        )
    )

    assert second_outcome.status is ScanStatus.COMPLETED
    second_passes = repository.scan_passes(second_scan_id)
    assert len(second_passes) == 7
    assert {item.pass_id for item in persisted}.isdisjoint(
        item.pass_id for item in second_passes
    )
    assert second_passes[0].pass_id == "scan-deep-ledger-2:deep-pass-0001"


@pytest.mark.asyncio
async def test_deep_pass_cap_seals_truthful_partial_coverage(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    engine = ScanEngine(
        phases=StructuredPhaseRunner(_Backend(), _profile()),
        semgrep=_Semgrep(),
        discovery_strategy=SerialDeepDiscoveryStrategy(
            DeepScanPolicy(stop_after_no_new=99, max_discovery_passes=7)
        ),
        now=lambda: datetime(2026, 8, 29, tzinfo=UTC),
    )

    outcome = await engine.run(
        ScanRequest(
            "scan-deep-capped",
            repo,
            tmp_path / "state" / "scan-deep-capped",
            {},
            mode="deep",
        )
    )

    assert outcome.status is ScanStatus.COMPLETED_PARTIAL
    assert outcome.terminal_reason == "deep_discovery_capped"
    assert outcome.contracts.coverage.payload["files"][0]["disposition"] == "reviewed"
    assert {
        item["disposition"]
        for item in outcome.contracts.coverage.payload["surfaces"]
    } == {"needs_follow_up"}
