from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import pairwise
from multiprocessing import get_context
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.sqlite import (
    REQUIRED_ARTIFACT_KINDS,
    ArtifactToSeal,
    AttackPathEntry,
    CancelOutcome,
    CandidateEntry,
    CandidateLocationEntry,
    CandidateObservationEntry,
    ChunkEntry,
    FileDispositionEntry,
    InventoryFileEntry,
    Lease,
    ModelCallEntry,
    RepositoryError,
    SQLiteScanRepository,
    ValidationEntry,
)
from code_security.application.queries import ScanQueryService
from code_security.domain.coverage import BASELINE_RISK_SURFACES
from code_security.domain.errors import InvalidCanonicalPath
from code_security.domain.models import sha256_text
from code_security.domain.states import STANDARD_PHASE_ORDER, ScanPhase, ScanStatus

pytestmark = pytest.mark.integration


def _multiprocess_claim_worker(
    database_path: str,
    suffix: str,
    barrier: Any,
    results: Any,
) -> None:
    repository = SQLiteScanRepository(database_path)
    barrier.wait()
    lease = repository.claim_next(
        executor_id=f"executor-{suffix}",
        executor_affinity_digest="f" * 64,
        lease_id=f"lease-{suffix}",
        now=12.0,
        lease_ttl_seconds=100.0,
    )
    results.put(None if lease is None else lease.scan_id)


def _multiprocess_event_worker(
    database_path: str,
    scan_id: str,
    lease_id: str,
    generation: int,
    event_type: str,
    barrier: Any,
    results: Any,
) -> None:
    repository = SQLiteScanRepository(database_path)
    barrier.wait()
    accepted = repository.append_fenced_event(
        scan_id=scan_id,
        lease_id=lease_id,
        generation=generation,
        event_type=event_type,
        payload={"worker": event_type},
        now=12.0,
    )
    results.put((event_type, accepted))


def _multiprocess_cancel_worker(
    database_path: str,
    scan_id: str,
    barrier: Any,
    results: Any,
) -> None:
    repository = SQLiteScanRepository(database_path)
    barrier.wait()
    outcome = repository.request_cancel(
        scan_id=scan_id,
        idempotency_key="race-cancel",
        reason="user",
        now=50.0,
    )
    results.put(("cancel", outcome.value))


def _multiprocess_seal_worker(
    database_path: str,
    lease: Lease,
    artifact_set: tuple[ArtifactToSeal, ...],
    barrier: Any,
    results: Any,
) -> None:
    repository = SQLiteScanRepository(database_path)
    barrier.wait()
    accepted = repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=artifact_set,
        coverage_complete=True,
        now=50.0,
    )
    results.put(("seal", accepted))


@pytest.fixture
def repository(tmp_path: Path) -> SQLiteScanRepository:
    result = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    result.initialize(now=1.0)
    return result


def submit(
    repository: SQLiteScanRepository,
    scan_id: str,
    *,
    target_id: str = "target-a",
    now: float = 10.0,
) -> None:
    repository.submit(
        scan_id=scan_id,
        executor_affinity_digest="f" * 64,
        target_id=target_id,
        target_path=f"/repositories/{target_id}",
        output_dir=f"/scan-output/{scan_id}",
        now=now,
    )


def artifacts() -> tuple[ArtifactToSeal, ...]:
    paths = {
        "manifest": ("scan-manifest.json", "application/json"),
        "findings": ("findings.json", "application/json"),
        "coverage": ("coverage.json", "application/json"),
        "report": ("report.md", "text/markdown"),
        "sarif": ("exports/results.sarif", "application/sarif+json"),
    }
    return tuple(
        ArtifactToSeal(kind, path, media_type, sha256_text(kind))
        for kind, (path, media_type) in paths.items()
    )


def advance_to_finalization(repository: SQLiteScanRepository, lease: Lease) -> None:
    current = repository.get_scan(lease.scan_id).phase
    if current is ScanPhase.PREFLIGHT:
        assert repository.promote_phase(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=ScanPhase.PREFLIGHT,
            requested_phase=ScanPhase.INVENTORY,
            now=19.0,
        )
        assert repository.record_inventory(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            snapshot_digest=sha256_text(f"empty:{lease.scan_id}"),
            revision=None,
            files=(),
            now=19.1,
        )
        assert repository.promote_phase(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=ScanPhase.INVENTORY,
            requested_phase=ScanPhase.SEMANTIC_CHUNKS,
            now=19.2,
        )
        assert repository.record_chunks(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            chunks=(),
            now=19.3,
        )
        current = ScanPhase.SEMANTIC_CHUNKS
    start = STANDARD_PHASE_ORDER.index(current)
    for index, (expected, requested) in enumerate(
        pairwise(STANDARD_PHASE_ORDER[start:]), start=1
    ):
        assert repository.promote_phase(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=20.0 + index,
        )


def close_coverage(repository: SQLiteScanRepository, lease: Lease) -> None:
    for surface in BASELINE_RISK_SURFACES:
        assert repository.set_coverage_surface(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            taxonomy_id=surface.value,
            disposition="reviewed",
            now=40.0,
        )
    assert repository.project_findings(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(),
        now=40.1,
    )


def advance_to_phase(
    repository: SQLiteScanRepository,
    lease: Lease,
    requested_phase: ScanPhase,
    *,
    now: float = 20.0,
) -> None:
    current = repository.get_scan(lease.scan_id).phase
    start = STANDARD_PHASE_ORDER.index(current)
    end = STANDARD_PHASE_ORDER.index(requested_phase)
    assert end >= start
    for offset, (expected, requested) in enumerate(pairwise(STANDARD_PHASE_ORDER[start : end + 1])):
        assert repository.promote_phase(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=now + offset,
        )


def inventory_entries() -> tuple[InventoryFileEntry, ...]:
    return (
        InventoryFileEntry(
            "README.md",
            None,
            "markdown",
            20,
            0,
            disposition="excluded",
            machine_reason="documentation",
        ),
        InventoryFileEntry(
            "src/app.py",
            sha256_text("source-file"),
            "python",
            42,
            12,
        ),
    )


def chunk_entry() -> ChunkEntry:
    content_digest = sha256_text("source chunk")
    versions = (
        "chunker-v1",
        "summary-v1",
        "deterministic",
        "none",
        "none",
        "conservative-v1",
        "none",
    )
    return ChunkEntry(
        chunk_id="chunk-app",
        path="src/app.py",
        symbol_id=f"symbol-v1:{sha256_text('app.main')}",
        symbol_name="main",
        symbol_kind="function",
        start_line=1,
        end_line=10,
        content_digest=content_digest,
        token_count=12,
        summary="function main; risks=filesystem",
        risk_tags=("filesystem",),
        cache_key_digest=sha256_text("\0".join((content_digest, *versions))),
        chunker_version=versions[0],
        summary_schema_version=versions[1],
        summary_prompt_digest=versions[2],
        model_artifact_digest=versions[3],
        model_profile_digest=versions[4],
        tokenizer_digest=versions[5],
        chat_template_digest=versions[6],
    )


def candidate_entry(
    *, candidate_id: str = "candidate-app", title: str = "Unsafe file read"
) -> CandidateEntry:
    return CandidateEntry(
        candidate_id=candidate_id,
        stable_key=f"identity-v1:{sha256_text('stable-app-candidate')}",
        identity_strength="strong",
        family_id="path-traversal",
        title=title,
        cwe=("CWE-22",),
        source_boundary_kind="path-param",
        control_kind="canonicalization",
        sink_kind="file-read",
        instance_discriminator="read",
        attacker_input="HTTP path parameter",
        broken_control="path is not constrained below the storage root",
        impact="attacker can read files outside the storage root",
        evidence_summary="untrusted path reaches the file-read sink",
        first_pass=0,
    )


def candidate_location() -> CandidateLocationEntry:
    return CandidateLocationEntry(
        path="src/app.py",
        start_line=2,
        end_line=4,
        evidence_role="sink",
        description="untrusted path is opened",
        content_digest=sha256_text("location evidence"),
        symbol_id=chunk_entry().symbol_id,
        symbol_name="main",
    )


def observation(source: str = "structured:model:discovery-v1") -> CandidateObservationEntry:
    return CandidateObservationEntry(
        origin_kind="structured_model",
        origin_source_id=source,
        evidence_anchor_digest=sha256_text(source),
        task_id="discovery-0001",
        pass_id="standard-pass-1",
    )


def prepare_semgrep_scan(
    repository: SQLiteScanRepository,
    scan_id: str,
    *,
    target_id: str = "target-a",
    claim_now: float = 11.0,
) -> Lease:
    submit(repository, scan_id, target_id=target_id, now=claim_now - 1)
    lease = repository.claim_next(
        executor_id=f"executor-{scan_id}",
        executor_affinity_digest="f" * 64,
        lease_id=f"lease-{scan_id}",
        now=claim_now,
        lease_ttl_seconds=1_000.0,
    )
    assert lease is not None
    advance_to_phase(repository, lease, ScanPhase.INVENTORY, now=claim_now + 1)
    assert repository.record_inventory(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        snapshot_digest=sha256_text(f"snapshot:{scan_id}"),
        revision="revision-1",
        files=inventory_entries(),
        now=claim_now + 2,
    )
    advance_to_phase(repository, lease, ScanPhase.SEMANTIC_CHUNKS, now=claim_now + 3)
    assert repository.record_chunks(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        chunks=(chunk_entry(),),
        now=claim_now + 4,
    )
    advance_to_phase(repository, lease, ScanPhase.SEMGREP, now=claim_now + 5)
    return lease


def test_migration_is_idempotent_and_creates_all_m1_active_tables(
    repository: SQLiteScanRepository,
) -> None:
    repository.initialize(now=2.0)
    assert repository.schema_version() == 7
    expected = {
        "schema_migrations",
        "security_targets",
        "scans",
        "scan_progress",
        "scan_events",
        "scan_control_requests",
        "scan_files",
        "file_chunks",
        "scan_passes",
        "candidates",
        "candidate_observations",
        "candidate_locations",
        "candidate_validations",
        "candidate_attack_paths",
        "findings",
        "finding_occurrences",
        "coverage_surfaces",
        "scan_artifacts",
        "model_calls",
        "agent_tasks",
        "agent_submissions",
        "scan_control_profiles",
        "control_observations",
        "scan_control_assessments",
    }
    connection = sqlite3.connect(repository.database_path)
    try:
        actual = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    finally:
        connection.close()
    assert expected <= actual


def test_connection_pragmas_distinguish_normal_and_durable_operations(
    repository: SQLiteScanRepository,
) -> None:
    normal = repository.connection_pragmas()
    durable = repository.connection_pragmas(durable=True)
    assert normal == {
        "foreign_keys": 1,
        "journal_mode": "wal",
        "synchronous": 1,
        "busy_timeout": 5_000,
    }
    assert durable["synchronous"] == 2


def test_repository_and_artifact_inputs_reject_unsafe_values(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        SQLiteScanRepository(tmp_path / "db", busy_timeout_ms=0)
    with pytest.raises(ValueError):
        ArtifactToSeal("unknown", "file.json", "application/json", sha256_text("x"))
    with pytest.raises(ValueError):
        ArtifactToSeal("manifest", "file.json", "", sha256_text("x"))
    with pytest.raises(InvalidCanonicalPath):
        ArtifactToSeal("manifest", "../file.json", "application/json", sha256_text("x"))


def test_migration_checksum_mismatch_is_explicit_and_rolls_back(tmp_path: Path) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    connection = sqlite3.connect(repository.database_path)
    try:
        connection.execute("UPDATE schema_migrations SET checksum='corrupt'")
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(RepositoryError, match="checksum"):
        repository.initialize(now=2.0)


def test_submit_instantiates_queue_event_progress_and_all_baseline_surfaces(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    scan = repository.get_scan("scan-1")
    assert scan.status is ScanStatus.QUEUED
    assert [event.seq for event in repository.events_since("scan-1")] == [1]
    connection = sqlite3.connect(repository.database_path)
    try:
        count = connection.execute(
            "SELECT COUNT(*) FROM coverage_surfaces WHERE scan_id='scan-1'"
        ).fetchone()[0]
        progress = connection.execute(
            "SELECT COUNT(*) FROM scan_progress WHERE scan_id='scan-1'"
        ).fetchone()[0]
    finally:
        connection.close()
    assert count == 13
    assert progress == 1
    context = repository.get_scan_context("scan-1")
    assert context.target_path == "/repositories/target-a"
    assert context.output_dir == "/scan-output/scan-1"
    assert context.recipe == {}


def test_submit_and_read_apis_reject_invalid_or_unknown_scans(
    repository: SQLiteScanRepository,
) -> None:
    with pytest.raises(ValueError):
        repository.submit(
            scan_id="scan",
            executor_affinity_digest="f" * 64,
            target_id="target",
            target_path="/repo",
            output_dir="/output",
            now=1.0,
            mode="unsupported",
        )
    with pytest.raises(ValueError):
        repository.submit(
            scan_id="bad scan",
            executor_affinity_digest="f" * 64,
            target_id="target",
            target_path="/repo",
            output_dir="/output",
            now=1.0,
        )
    with pytest.raises(KeyError):
        repository.get_scan("missing")
    with pytest.raises(KeyError):
        repository.get_scan_context("missing")
    submit(repository, "first", target_id="stable-target", now=2.0)
    with pytest.raises(RepositoryError, match="rebound"):
        repository.submit(
            scan_id="second",
            executor_affinity_digest="f" * 64,
            target_id="stable-target",
            target_path="/different/repository",
            output_dir="/output/second",
            now=3.0,
        )


def test_two_repository_connections_cannot_exceed_global_quota_one(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1", target_id="target-a", now=10.0)
    submit(repository, "scan-2", target_id="target-b", now=11.0)
    second = SQLiteScanRepository(repository.database_path)

    def claim(repo: SQLiteScanRepository, suffix: str) -> object:
        return repo.claim_next(
            executor_id=f"executor-{suffix}",
            executor_affinity_digest="f" * 64,
            lease_id=f"lease-{suffix}",
            now=12.0,
            lease_ttl_seconds=30.0,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = tuple(pool.map(lambda item: claim(*item), ((repository, "a"), (second, "b"))))
    assert sum(result is not None for result in results) == 1
    assert sorted(repository.get_scan(scan_id).status for scan_id in ("scan-1", "scan-2")) == [
        ScanStatus.QUEUED,
        ScanStatus.RUNNING,
    ]


def test_multiprocess_claim_and_fencing_are_serialized_by_sqlite(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1", target_id="target-a", now=10.0)
    submit(repository, "scan-2", target_id="target-b", now=11.0)
    context = get_context("spawn")
    claim_barrier = context.Barrier(3)
    claim_results = context.Queue()
    claimers = [
        context.Process(
            target=_multiprocess_claim_worker,
            args=(str(repository.database_path), suffix, claim_barrier, claim_results),
        )
        for suffix in ("a", "b")
    ]
    for process in claimers:
        process.start()
    claim_barrier.wait()
    claimed = [claim_results.get(timeout=10) for _ in claimers]
    for process in claimers:
        process.join(timeout=10)
        assert process.exitcode == 0
    assert sum(scan_id is not None for scan_id in claimed) == 1

    scan_id = next(item for item in claimed if item is not None)
    lease_scan = repository.get_scan(scan_id)
    assert lease_scan.lease_id is not None
    event_barrier = context.Barrier(3)
    event_results = context.Queue()
    event_workers = [
        context.Process(
            target=_multiprocess_event_worker,
            args=(
                str(repository.database_path),
                scan_id,
                lease_scan.lease_id,
                generation,
                event_type,
                event_barrier,
                event_results,
            ),
        )
        for generation, event_type in (
            (lease_scan.lease_generation, "worker.valid"),
            (lease_scan.lease_generation + 1, "worker.stale"),
        )
    ]
    for process in event_workers:
        process.start()
    event_barrier.wait()
    accepted = dict(event_results.get(timeout=10) for _ in event_workers)
    for process in event_workers:
        process.join(timeout=10)
        assert process.exitcode == 0
    assert accepted == {"worker.valid": True, "worker.stale": False}
    event_types = [event.event_type for event in repository.events_since(scan_id)]
    assert "worker.valid" in event_types
    assert "worker.stale" not in event_types


def test_per_target_quota_skips_blocked_fifo_item_for_next_eligible_target(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-a1", target_id="target-a", now=10.0)
    submit(repository, "scan-a2", target_id="target-a", now=11.0)
    submit(repository, "scan-b1", target_id="target-b", now=12.0)
    first = repository.claim_next(
        executor_id="executor-1",
        executor_affinity_digest="f" * 64,
        lease_id="lease-1",
        now=13.0,
        lease_ttl_seconds=30.0,
        global_limit=2,
    )
    second = repository.claim_next(
        executor_id="executor-2",
        executor_affinity_digest="f" * 64,
        lease_id="lease-2",
        now=14.0,
        lease_ttl_seconds=30.0,
        global_limit=2,
    )
    assert first is not None and first.scan_id == "scan-a1"
    assert first.generation == 1
    assert second is not None and second.scan_id == "scan-b1"


def test_claim_validates_limits_and_returns_none_for_an_empty_queue(
    repository: SQLiteScanRepository,
) -> None:
    assert (
        repository.claim_next(
            executor_id="executor",
            executor_affinity_digest="f" * 64,
            lease_id="lease",
            now=1.0,
            lease_ttl_seconds=1.0,
        )
        is None
    )
    for arguments in (
        {"lease_ttl_seconds": 0.0},
        {"global_limit": 0},
        {"per_target_limit": 0},
    ):
        values = {
            "executor_id": "executor",
            "executor_affinity_digest": "f" * 64,
            "lease_id": "lease",
            "now": 1.0,
            "lease_ttl_seconds": 1.0,
            **arguments,
        }
        with pytest.raises(ValueError):
            repository.claim_next(**values)  # type: ignore[arg-type]


def test_stale_generation_cannot_heartbeat_promote_or_append_event(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=30.0,
    )
    assert lease is not None
    assert not repository.heartbeat(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        now=12.0,
        lease_ttl_seconds=30.0,
    )
    assert not repository.promote_phase(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        expected_phase=STANDARD_PHASE_ORDER[1],
        requested_phase=STANDARD_PHASE_ORDER[2],
        now=12.0,
    )
    assert not repository.append_fenced_event(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        event_type="test.stale",
        payload={},
        now=12.0,
    )
    assert len(repository.events_since("scan-1")) == 2
    with pytest.raises(ValueError):
        repository.append_fenced_event(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            event_type=" ",
            payload={},
            now=12.0,
        )


def test_expired_holder_cannot_write_and_claim_transaction_reaps_it(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "expired", target_id="target-a", now=10.0)
    submit(repository, "next", target_id="target-b", now=11.0)
    lease = repository.claim_next(
        executor_id="executor-1",
        executor_affinity_digest="f" * 64,
        lease_id="lease-1",
        now=12.0,
        lease_ttl_seconds=5.0,
    )
    assert lease is not None and lease.scan_id == "expired"
    assert not repository.heartbeat(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        now=17.0,
        lease_ttl_seconds=5.0,
    )
    assert not repository.append_fenced_event(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        event_type="expired.write",
        payload={},
        now=17.0,
    )
    claimed = repository.claim_next(
        executor_id="executor-2",
        executor_affinity_digest="f" * 64,
        lease_id="lease-2",
        now=17.0,
        lease_ttl_seconds=5.0,
    )
    assert claimed is not None and claimed.scan_id == "next"
    assert repository.get_scan("expired").status is ScanStatus.INTERRUPTED


def test_queued_and_running_cancel_are_idempotent_and_holder_fenced(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "queued")
    assert (
        repository.request_cancel(
            scan_id="queued", idempotency_key="cancel-1", reason="user", now=11.0
        )
        is CancelOutcome.CANCELLED_QUEUED
    )
    assert (
        repository.request_cancel(
            scan_id="queued", idempotency_key="cancel-1", reason="user", now=12.0
        )
        is CancelOutcome.ALREADY_REQUESTED
    )
    assert repository.get_scan("queued").status is ScanStatus.CANCELLED

    submit(repository, "running", now=20.0)
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=21.0,
        lease_ttl_seconds=30.0,
    )
    assert lease is not None
    assert (
        repository.request_cancel(
            scan_id="running", idempotency_key="cancel-2", reason="user", now=22.0
        )
        is CancelOutcome.ACCEPTED_RUNNING
    )
    assert repository.pending_cancel("running")
    assert not repository.acknowledge_cancel(
        scan_id="running", lease_id="stale", generation=lease.generation, now=23.0
    )
    assert repository.acknowledge_cancel(
        scan_id="running",
        lease_id=lease.lease_id,
        generation=lease.generation,
        now=24.0,
    )
    assert repository.get_scan("running").status is ScanStatus.CANCELLED
    assert not repository.pending_cancel("running")


def test_cancel_validation_and_different_idempotency_key_do_not_duplicate_intent(
    repository: SQLiteScanRepository,
) -> None:
    with pytest.raises(KeyError):
        repository.request_cancel(
            scan_id="missing", idempotency_key="cancel", reason="user", now=1.0
        )
    submit(repository, "running")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=30.0,
    )
    assert lease is not None
    with pytest.raises(ValueError):
        repository.request_cancel(scan_id="running", idempotency_key="cancel", reason=" ", now=12.0)
    assert (
        repository.request_cancel(scan_id="running", idempotency_key="one", reason="user", now=12.0)
        is CancelOutcome.ACCEPTED_RUNNING
    )
    assert (
        repository.request_cancel(scan_id="running", idempotency_key="two", reason="user", now=13.0)
        is CancelOutcome.ALREADY_REQUESTED
    )


def test_expired_lease_is_interrupted_or_cancelled_when_cancel_precedes_reaper(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "interrupted", now=10.0)
    first = repository.claim_next(
        executor_id="executor-1",
        executor_affinity_digest="f" * 64,
        lease_id="lease-1",
        now=11.0,
        lease_ttl_seconds=5.0,
    )
    assert first is not None
    assert repository.reap_expired(now=16.0)[0].status is ScanStatus.INTERRUPTED

    submit(repository, "cancelled", now=20.0)
    second = repository.claim_next(
        executor_id="executor-2",
        executor_affinity_digest="f" * 64,
        lease_id="lease-2",
        now=21.0,
        lease_ttl_seconds=5.0,
    )
    assert second is not None
    repository.request_cancel(
        scan_id="cancelled", idempotency_key="cancel", reason="user", now=22.0
    )
    assert repository.reap_expired(now=26.0)[0].status is ScanStatus.CANCELLED


def test_seal_is_atomic_complete_and_beats_only_later_cancel(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    advance_to_finalization(repository, lease)
    close_coverage(repository, lease)
    assert {artifact.kind for artifact in artifacts()} == REQUIRED_ARTIFACT_KINDS
    assert repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=artifacts(),
        coverage_complete=True,
        now=50.0,
    )
    assert repository.get_scan("scan-1").status is ScanStatus.COMPLETED
    assert len(repository.artifacts("scan-1")) == 5
    assert (
        repository.request_cancel(
            scan_id="scan-1", idempotency_key="late", reason="too late", now=51.0
        )
        is CancelOutcome.ALREADY_TERMINAL
    )
    events = repository.events_since("scan-1")
    assert [event.seq for event in events] == list(range(1, len(events) + 1))
    assert sum(event.is_terminal for event in events) == 1

    connection = sqlite3.connect(repository.database_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute(
                """
                UPDATE scan_artifacts SET relative_path='changed.json'
                WHERE scan_id='scan-1' AND artifact_kind='manifest'
                """
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute(
                "DELETE FROM scan_artifacts WHERE scan_id='scan-1' AND artifact_kind='manifest'"
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute("UPDATE scans SET status='failed' WHERE scan_id='scan-1'")
    finally:
        connection.rollback()
        connection.close()


def test_formal_contract_rejects_an_unrecorded_inventory_snapshot(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "missing-inventory")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease-missing-inventory",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    for index, (expected, requested) in enumerate(
        pairwise(STANDARD_PHASE_ORDER[1:]), start=1
    ):
        assert repository.promote_phase(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=20.0 + index,
        )
    close_coverage(repository, lease)

    with pytest.raises(sqlite3.IntegrityError, match="recorded inventory"):
        repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=artifacts(),
            coverage_complete=True,
            now=50.0,
        )
    assert repository.artifacts(lease.scan_id) == ()
    assert repository.get_scan(lease.scan_id).status is ScanStatus.RUNNING


def test_cancel_committed_before_seal_prevents_artifact_contract(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    advance_to_finalization(repository, lease)
    close_coverage(repository, lease)
    assert (
        repository.request_cancel(
            scan_id="scan-1", idempotency_key="cancel", reason="user", now=49.0
        )
        is CancelOutcome.ACCEPTED_RUNNING
    )
    assert not repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=artifacts(),
        coverage_complete=True,
        now=50.0,
    )
    assert repository.artifacts("scan-1") == ()
    assert repository.get_scan("scan-1").status is ScanStatus.RUNNING


def test_multiprocess_cancel_vs_seal_has_exactly_one_committed_winner(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    advance_to_finalization(repository, lease)
    close_coverage(repository, lease)
    context = get_context("spawn")
    barrier = context.Barrier(3)
    results = context.Queue()
    racers = (
        context.Process(
            target=_multiprocess_cancel_worker,
            args=(str(repository.database_path), lease.scan_id, barrier, results),
        ),
        context.Process(
            target=_multiprocess_seal_worker,
            args=(str(repository.database_path), lease, artifacts(), barrier, results),
        ),
    )
    for process in racers:
        process.start()
    barrier.wait()
    outcomes = dict(results.get(timeout=10) for _ in racers)
    for process in racers:
        process.join(timeout=10)
        assert process.exitcode == 0

    if outcomes["seal"] is True:
        assert outcomes["cancel"] == CancelOutcome.ALREADY_TERMINAL.value
        assert repository.get_scan("scan-1").status is ScanStatus.COMPLETED
        assert len(repository.artifacts("scan-1")) == 5
    else:
        assert outcomes == {
            "cancel": CancelOutcome.ACCEPTED_RUNNING.value,
            "seal": False,
        }
        assert repository.artifacts("scan-1") == ()
        assert repository.acknowledge_cancel(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            now=51.0,
        )
        assert repository.get_scan("scan-1").status is ScanStatus.CANCELLED
    terminal_events = [event for event in repository.events_since("scan-1") if event.is_terminal]
    assert len(terminal_events) == 1


def test_seal_rejects_invalid_sets_stale_fences_and_open_coverage(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    advance_to_finalization(repository, lease)
    with pytest.raises(ValueError):
        repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.FAILED,
            artifacts=artifacts(),
            coverage_complete=True,
            now=40.0,
        )
    with pytest.raises(ValueError):
        repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=artifacts()[:-1],
            coverage_complete=True,
            now=40.0,
        )
    assert not repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=artifacts(),
        coverage_complete=True,
        now=40.0,
    )
    close_coverage(repository, lease)
    assert not repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        status=ScanStatus.COMPLETED,
        artifacts=artifacts(),
        coverage_complete=True,
        now=41.0,
    )
    assert repository.artifacts("scan-1") == ()


def test_partial_seal_requires_reason_and_allows_needs_follow_up_surface(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    advance_to_finalization(repository, lease)
    close_coverage(repository, lease)
    assert repository.set_coverage_surface(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        taxonomy_id=BASELINE_RISK_SURFACES[0].value,
        disposition="needs_follow_up",
        reason="budget_exhausted",
        now=40.0,
    )
    with pytest.raises(ValueError):
        repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED_PARTIAL,
            artifacts=artifacts(),
            coverage_complete=False,
            now=41.0,
        )
    assert repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED_PARTIAL,
        artifacts=artifacts(),
        coverage_complete=False,
        terminal_reason="budget_exhausted",
        now=41.0,
    )
    assert repository.get_scan("scan-1").status is ScanStatus.COMPLETED_PARTIAL


def test_valid_holder_can_finish_without_contract_but_stale_or_cancelled_holder_cannot(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "failed")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    assert not repository.finish_without_contract(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        status=ScanStatus.FAILED,
        terminal_reason="engine_failed",
        error_code="ENGINE_FAILED",
        now=12.0,
    )
    assert repository.finish_without_contract(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.FAILED,
        terminal_reason="engine_failed",
        error_code="ENGINE_FAILED",
        now=13.0,
    )
    assert repository.get_scan("failed").status is ScanStatus.FAILED
    assert repository.artifacts("failed") == ()

    submit(repository, "cancel-first", now=20.0)
    cancelled_lease = repository.claim_next(
        executor_id="executor-2",
        executor_affinity_digest="f" * 64,
        lease_id="lease-2",
        now=21.0,
        lease_ttl_seconds=100.0,
    )
    assert cancelled_lease is not None
    repository.request_cancel(
        scan_id="cancel-first", idempotency_key="cancel", reason="user", now=22.0
    )
    assert not repository.finish_without_contract(
        scan_id=cancelled_lease.scan_id,
        lease_id=cancelled_lease.lease_id,
        generation=cancelled_lease.generation,
        status=ScanStatus.INTERRUPTED,
        terminal_reason="shutdown",
        now=23.0,
    )


def test_finish_without_contract_validates_status_and_reason(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "scan-1")
    lease = repository.claim_next(
        executor_id="executor",
        executor_affinity_digest="f" * 64,
        lease_id="lease",
        now=11.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    with pytest.raises(ValueError):
        repository.finish_without_contract(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            terminal_reason="done",
            now=12.0,
        )
    with pytest.raises(ValueError):
        repository.finish_without_contract(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.FAILED,
            terminal_reason=" ",
            now=12.0,
        )
    with pytest.raises(ValueError):
        repository.set_coverage_surface(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            taxonomy_id="model-created-surface",
            disposition="reviewed",
            now=12.0,
        )
    with pytest.raises(ValueError):
        repository.set_coverage_surface(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            taxonomy_id=BASELINE_RISK_SURFACES[0].value,
            disposition="pending",
            now=12.0,
        )
    with pytest.raises(ValueError, match="candidate"):
        repository.set_coverage_surface(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            taxonomy_id=BASELINE_RISK_SURFACES[0].value,
            disposition="reported",
            now=12.0,
        )
    with pytest.raises(ValueError, match="host-verified"):
        repository.set_coverage_surface(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            taxonomy_id=BASELINE_RISK_SURFACES[0].value,
            disposition="not_applicable",
            evidence=({"kind": "model_claim", "hostVerified": False},),
            now=12.0,
        )
    assert repository.set_coverage_surface(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        taxonomy_id=BASELINE_RISK_SURFACES[0].value,
        disposition="not_applicable",
        evidence=(
            {
                "kind": "deterministic_detector",
                "hostVerified": True,
                "reference": "imports-v1",
            },
        ),
        now=12.0,
    )


def test_inventory_and_chunks_are_fenced_idempotent_and_auditable(
    repository: SQLiteScanRepository,
) -> None:
    submit(repository, "ledger-scan")
    lease = repository.claim_next(
        executor_id="executor-ledger",
        executor_affinity_digest="f" * 64,
        lease_id="lease-ledger",
        now=11.0,
        lease_ttl_seconds=1_000.0,
    )
    assert lease is not None
    advance_to_phase(repository, lease, ScanPhase.INVENTORY, now=12.0)
    kwargs = {
        "scan_id": lease.scan_id,
        "lease_id": lease.lease_id,
        "generation": lease.generation,
        "snapshot_digest": sha256_text("inventory-snapshot"),
        "revision": "revision-1",
        "files": inventory_entries(),
        "now": 13.0,
    }
    assert not repository.record_inventory(**{**kwargs, "generation": lease.generation + 1})
    assert repository.record_inventory(**kwargs)
    assert repository.record_inventory(**kwargs)
    assert repository.inventory_files(lease.scan_id) == inventory_entries()
    assert repository.get_scan(lease.scan_id).phase is ScanPhase.INVENTORY
    with pytest.raises(RepositoryError, match="conflicts"):
        repository.record_inventory(
            **{**kwargs, "snapshot_digest": sha256_text("different-snapshot")}
        )

    advance_to_phase(repository, lease, ScanPhase.SEMANTIC_CHUNKS, now=14.0)
    chunks = (chunk_entry(),)
    with pytest.raises(RepositoryError, match="no semantic chunk"):
        repository.record_chunks(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            chunks=(),
            now=15.0,
        )
    assert repository.record_chunks(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        chunks=chunks,
        now=15.0,
    )
    assert repository.record_chunks(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        chunks=chunks,
        now=15.0,
    )
    assert repository.file_chunks(lease.scan_id) == chunks
    with pytest.raises(RepositoryError, match="conflict"):
        repository.record_chunks(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            chunks=(replace(chunk_entry(), summary="changed after acceptance"),),
            now=16.0,
        )
    progress = repository.scan_progress(lease.scan_id)
    assert progress["files_total"] == 2
    assert progress["chunks_total"] == 1
    advance_to_phase(repository, lease, ScanPhase.COVERAGE, now=17.0)
    dispositions = (
        FileDispositionEntry("README.md", "excluded", "documentation"),
        FileDispositionEntry("src/app.py", "reviewed", review_batch="batch-1"),
    )
    assert repository.record_file_dispositions(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        files=dispositions,
        now=25.0,
    )
    assert repository.record_file_dispositions(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        files=dispositions,
        now=25.0,
    )
    with pytest.raises(RepositoryError, match="conflict"):
        repository.record_file_dispositions(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            files=(
                dispositions[0],
                FileDispositionEntry("src/app.py", "excluded", "changed-scope"),
            ),
            now=26.0,
        )
    assert [item.disposition for item in repository.inventory_files(lease.scan_id)] == [
        "excluded",
        "reviewed",
    ]
    assert repository.scan_progress(lease.scan_id)["files_reviewed"] == 1
    event_types = [event.event_type for event in repository.events_since(lease.scan_id)]
    assert event_types.count("inventory.recorded") == 1
    assert event_types.count("chunks.recorded") == 1
    assert event_types.count("inventory.closed") == 1

    advance_to_phase(repository, lease, ScanPhase.FINALIZATION, now=27.0)
    close_coverage(repository, lease)
    assert repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=artifacts(),
        coverage_complete=True,
        now=50.0,
    )
    assert not repository.record_file_dispositions(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        files=dispositions,
        now=51.0,
    )


def test_candidate_ledger_deduplicates_observations_and_enforces_phase_order(
    repository: SQLiteScanRepository,
) -> None:
    lease = prepare_semgrep_scan(repository, "candidate-scan")
    first = repository.record_candidate(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate=candidate_entry(),
        observation=observation(),
        locations=(candidate_location(),),
        now=20.0,
    )
    assert first is not None
    assert first.candidate_id == "candidate-app"
    assert first.is_new_candidate and first.is_new_observation

    second_observation = observation("structured:model:independent-discovery-v1")
    merged = repository.record_candidate(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate=candidate_entry(candidate_id="candidate-duplicate", title="Changed wording"),
        observation=second_observation,
        locations=(candidate_location(),),
        now=21.0,
    )
    assert merged is not None
    assert merged.candidate_id == "candidate-app"
    assert not merged.is_new_candidate and merged.is_new_observation
    replayed = repository.record_candidate(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate=candidate_entry(candidate_id="candidate-duplicate", title="Changed wording"),
        observation=second_observation,
        locations=(candidate_location(),),
        now=22.0,
    )
    assert replayed is not None
    assert not replayed.is_new_candidate and not replayed.is_new_observation
    snapshots = repository.candidate_snapshots(lease.scan_id)
    assert len(snapshots) == 1
    assert snapshots[0].candidate.title == "Unsafe file read"
    assert len(snapshots[0].observations) == 2
    assert snapshots[0].locations == (candidate_location(),)

    advance_to_phase(repository, lease, ScanPhase.VALIDATION, now=23.0)
    validation = ValidationEntry(
        "reportable",
        0.9,
        "the repository evidence confirms attacker-controlled traversal",
        counterevidence=("no root containment check",),
    )
    with pytest.raises(RepositoryError, match="unknown scan model call"):
        repository.record_validation(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            candidate_id="candidate-app",
            validation=replace(validation, model_call_id="missing-call"),
            now=27.0,
        )
    assert repository.record_validation(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-app",
        validation=validation,
        now=27.0,
    )
    assert repository.record_validation(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-app",
        validation=validation,
        now=27.0,
    )
    with pytest.raises(RepositoryError, match="conflicting validation"):
        repository.record_validation(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            candidate_id="candidate-app",
            validation=replace(validation, confidence=0.1),
            now=28.0,
        )

    advance_to_phase(repository, lease, ScanPhase.ATTACK_PATH, now=29.0)
    attack_path = AttackPathEntry(
        "reportable",
        "reachable",
        ("path parameter", "filesystem join", "open"),
        "high",
        "the route is unauthenticated and reaches an arbitrary file read",
        change_conditions=("add canonical root containment",),
    )
    assert repository.record_attack_path(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-app",
        attack_path=attack_path,
        now=30.0,
    )
    assert repository.record_attack_path(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-app",
        attack_path=attack_path,
        now=30.0,
    )
    with pytest.raises(RepositoryError, match="conflicting attack path"):
        repository.record_attack_path(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            candidate_id="candidate-app",
            attack_path=replace(attack_path, severity="low"),
            now=31.0,
        )
    stored = repository.candidate_snapshots(lease.scan_id)[0]
    assert stored.validation == validation
    assert stored.attack_path == attack_path
    assert stored.candidate.status == "reportable"


def test_model_call_ledger_preserves_usage_unknown_and_never_stores_raw_content(
    repository: SQLiteScanRepository,
) -> None:
    lease = prepare_semgrep_scan(repository, "model-call-scan")
    assert repository.record_candidate(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate=candidate_entry(),
        observation=observation(),
        locations=(candidate_location(),),
        now=20.0,
    )
    advance_to_phase(repository, lease, ScanPhase.VALIDATION, now=21.0)
    measured = ModelCallEntry(
        call_id="call-measured",
        phase=ScanPhase.VALIDATION,
        schema_name="validation-set-v1",
        provider="local-openai-compatible",
        model="deepseek-v4-flash",
        context_window=128 * 1024,
        working_context=64 * 1024,
        estimated_input_tokens=4_500,
        usage_available=True,
        input_tokens=4_096,
        output_tokens=512,
        request_digest=sha256_text("redacted request envelope"),
        response_digest=sha256_text("redacted response envelope"),
        status="completed",
        candidate_id="candidate-app",
        duration_seconds=2.5,
        finish_reason="stop",
        schema_attempts=1,
        request_count=2,
        measured_input_tokens=4_096,
        measured_output_tokens=512,
        usage_unavailable_count=0,
    )
    unknown = ModelCallEntry(
        call_id="call-usage-unknown",
        phase=ScanPhase.VALIDATION,
        schema_name="validation-set-v1",
        provider="local-openai-compatible",
        model="deepseek-v4-flash",
        context_window=128 * 1024,
        working_context=64 * 1024,
        estimated_input_tokens=5_000,
        usage_available=False,
        input_tokens=None,
        output_tokens=None,
        request_digest=sha256_text("second request envelope"),
        response_digest=sha256_text("second response envelope"),
        status="completed",
        request_count=1,
        measured_input_tokens=0,
        measured_output_tokens=0,
        usage_unavailable_count=1,
    )
    failed = ModelCallEntry(
        call_id="call-context-failed",
        phase=ScanPhase.VALIDATION,
        schema_name="validation-set-v1",
        provider="local-openai-compatible",
        model="deepseek-v4-flash",
        context_window=128 * 1024,
        working_context=64 * 1024,
        estimated_input_tokens=70_000,
        usage_available=False,
        input_tokens=None,
        output_tokens=None,
        request_digest=sha256_text("oversized request envelope"),
        response_digest=None,
        status="failed",
        error_code="MODEL_CONTEXT_EXCEEDED",
        request_count=0,
        measured_input_tokens=0,
        measured_output_tokens=0,
        usage_unavailable_count=0,
    )
    assert repository.record_model_call(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entry=measured,
        now=25.0,
    )
    assert repository.record_model_call(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entry=unknown,
        now=26.0,
    )
    assert repository.record_model_call(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entry=failed,
        now=26.5,
    )
    assert repository.record_model_call(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entry=measured,
        now=27.0,
    )
    assert not repository.record_model_call(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entry=replace(measured, call_id="wrong-phase", phase=ScanPhase.ATTACK_PATH),
        now=27.0,
    )
    with pytest.raises(RepositoryError, match="conflicting payload"):
        repository.record_model_call(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entry=replace(measured, model="different-model"),
            now=27.0,
        )
    linked_validation = ValidationEntry(
        "reportable",
        0.8,
        "validation completed before attack-path analysis was interrupted",
        model_call_id=measured.call_id,
    )
    assert repository.record_validation(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-app",
        validation=linked_validation,
        now=28.0,
    )
    advance_to_phase(repository, lease, ScanPhase.ATTACK_PATH, now=29.0)
    deferral_reason = "attack_path_budget_exhausted"
    assert repository.defer_incomplete_candidate(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-app",
        reason=deferral_reason,
        now=30.0,
    )
    assert repository.defer_incomplete_candidate(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-app",
        reason=deferral_reason,
        now=31.0,
    )
    with pytest.raises(RepositoryError, match="another decision"):
        repository.defer_incomplete_candidate(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            candidate_id="candidate-app",
            reason="different_reason",
            now=32.0,
        )
    deferred = repository.candidate_snapshots(lease.scan_id)[0]
    assert deferred.validation is not None
    assert deferred.validation.disposition == "deferred"
    assert deferred.validation.model_call_id == measured.call_id
    assert deferral_reason in deferred.validation.missing_evidence
    assert deferred.attack_path is None
    assert deferred.candidate.status == "deferred"
    assert repository.model_calls(lease.scan_id) == (measured, unknown, failed)
    progress = repository.scan_progress(lease.scan_id)
    assert progress["model_calls"] == 3
    assert progress["measured_input_tokens"] == 4_096
    assert progress["input_usage_unavailable_calls"] == 1
    assert ScanQueryService(repository).status(lease.scan_id)["progress"]["modelCalls"] == 3

    connection = sqlite3.connect(repository.database_path)
    try:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(model_calls)")}
    finally:
        connection.close()
    assert "prompt" not in columns
    assert "response" not in columns
    assert {
        "request_digest",
        "response_digest",
        "request_count",
        "measured_input_tokens",
        "measured_output_tokens",
        "usage_unavailable_count",
    } <= columns


def test_ledger_is_scan_owned_cancel_fenced_and_terminally_immutable(
    repository: SQLiteScanRepository,
) -> None:
    first = prepare_semgrep_scan(repository, "first-scan", target_id="shared-target")
    assert repository.record_candidate(
        scan_id=first.scan_id,
        lease_id=first.lease_id,
        generation=first.generation,
        candidate=candidate_entry(),
        observation=observation(),
        locations=(candidate_location(),),
        now=20.0,
    )
    assert repository.finish_without_contract(
        scan_id=first.scan_id,
        lease_id=first.lease_id,
        generation=first.generation,
        status=ScanStatus.FAILED,
        terminal_reason="intentional-test-stop",
        now=21.0,
    )
    assert (
        repository.record_candidate(
            scan_id=first.scan_id,
            lease_id=first.lease_id,
            generation=first.generation,
            candidate=candidate_entry(),
            observation=observation("structured:model:late"),
            locations=(candidate_location(),),
            now=22.0,
        )
        is None
    )
    connection = sqlite3.connect(repository.database_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute(
                "UPDATE scan_files SET language='changed' WHERE scan_id='first-scan'"
            )
    finally:
        connection.rollback()
        connection.close()

    second = prepare_semgrep_scan(
        repository,
        "second-scan",
        target_id="shared-target",
        claim_now=30.0,
    )
    second_write = repository.record_candidate(
        scan_id=second.scan_id,
        lease_id=second.lease_id,
        generation=second.generation,
        candidate=candidate_entry(),
        observation=observation(),
        locations=(candidate_location(),),
        now=40.0,
    )
    assert second_write is not None and second_write.is_new_candidate
    assert len(repository.file_chunks("first-scan")) == 1
    assert len(repository.file_chunks("second-scan")) == 1
    assert len(repository.candidate_snapshots("first-scan")) == 1
    assert len(repository.candidate_snapshots("second-scan")) == 1

    assert (
        repository.request_cancel(
            scan_id=second.scan_id,
            idempotency_key="cancel-before-write",
            reason="user requested cancellation",
            now=41.0,
        )
        is CancelOutcome.ACCEPTED_RUNNING
    )
    assert (
        repository.record_candidate(
            scan_id=second.scan_id,
            lease_id=second.lease_id,
            generation=second.generation,
            candidate=replace(
                candidate_entry(candidate_id="candidate-late"),
                stable_key=f"identity-v1:{sha256_text('late-stable-key')}",
            ),
            observation=observation("structured:model:cancelled"),
            locations=(candidate_location(),),
            now=42.0,
        )
        is None
    )
