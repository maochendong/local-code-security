from __future__ import annotations

import time
from itertools import pairwise
from pathlib import Path

import pytest

from code_security.adapters.sqlite import (
    CandidateEntry,
    CandidateLocationEntry,
    CandidateObservationEntry,
    ChunkEntry,
    InventoryFileEntry,
    RepositoryError,
    SQLiteScanRepository,
)
from code_security.domain import STANDARD_PHASE_ORDER, ScanPhase, ScanStatus
from code_security.domain.models import sha256_text

pytestmark = pytest.mark.integration


def _prepare(repository: SQLiteScanRepository, *, scan_id: str = "deep-scan"):
    now = time.time()
    repository.submit(
        scan_id=scan_id,
        executor_affinity_digest="f" * 64,
        target_id=f"target-{scan_id}",
        target_path=f"/repositories/{scan_id}",
        output_dir=f"/output/{scan_id}",
        mode="deep",
        now=now,
    )
    lease = repository.claim_next(
        executor_id=f"executor-{scan_id}",
        executor_affinity_digest="f" * 64,
        lease_id=f"lease-{scan_id}",
        now=now + 0.01,
        lease_ttl_seconds=300,
    )
    assert lease is not None
    assert repository.promote_phase(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.PREFLIGHT,
        requested_phase=ScanPhase.INVENTORY,
        now=now + 0.02,
    )
    source_digest = sha256_text("def query(value): return value")
    assert repository.record_inventory(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        snapshot_digest=sha256_text(f"snapshot:{scan_id}"),
        revision=None,
        files=(InventoryFileEntry("app.py", source_digest, "python", 30, 10),),
        now=now + 0.03,
    )
    assert repository.promote_phase(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.INVENTORY,
        requested_phase=ScanPhase.SEMANTIC_CHUNKS,
        now=now + 0.04,
    )
    chunk_digest = sha256_text("def query(value): return value")
    versions = (
        "chunker-v1",
        "summary-v1",
        "deterministic",
        "none",
        "none",
        "conservative-v1",
        "none",
    )
    assert repository.record_chunks(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        chunks=(
            ChunkEntry(
                chunk_id="chunk-query",
                path="app.py",
                symbol_id=f"symbol-v1:{sha256_text('query')}",
                symbol_name="query",
                symbol_kind="function",
                start_line=1,
                end_line=1,
                content_digest=chunk_digest,
                token_count=10,
                summary="function query",
                risk_tags=("sql",),
                cache_key_digest=sha256_text("\0".join((chunk_digest, *versions))),
                chunker_version=versions[0],
                summary_schema_version=versions[1],
                summary_prompt_digest=versions[2],
                model_artifact_digest=versions[3],
                model_profile_digest=versions[4],
                tokenizer_digest=versions[5],
                chat_template_digest=versions[6],
            ),
        ),
        now=now + 0.05,
    )
    current = ScanPhase.SEMANTIC_CHUNKS
    target = ScanPhase.DISCOVERY
    start = STANDARD_PHASE_ORDER.index(current)
    end = STANDARD_PHASE_ORDER.index(target)
    for offset, (expected, requested) in enumerate(
        pairwise(STANDARD_PHASE_ORDER[start : end + 1]), start=6
    ):
        assert repository.promote_phase(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=now + offset / 100,
        )
    return lease, now


def _candidate(first_pass: int) -> CandidateEntry:
    return CandidateEntry(
        candidate_id="candidate-query",
        stable_key=f"identity-v1:{sha256_text('query-stable')}",
        identity_strength="strong",
        family_id="sql-injection",
        title="SQL injection",
        cwe=("CWE-89",),
        source_boundary_kind="http-query",
        control_kind="parameterization",
        sink_kind="sql-execute",
        instance_discriminator="execute",
        attacker_input="query parameter",
        broken_control="not parameterized",
        impact="database compromise",
        evidence_summary="query reaches SQL execution",
        first_pass=first_pass,
    )


def test_deep_passes_derive_new_candidates_and_update_progress_atomically(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease, now = _prepare(repository)

    first = repository.begin_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id="deep-pass-0001",
        pass_index=1,
        focus="deep-broad-review",
        input_size=1,
        prompt_digest=sha256_text("discovery-prompt"),
        now=now + 1,
    )
    assert first is not None
    assert first.candidates_before == 0
    written = repository.record_candidate(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate=_candidate(1),
        observation=CandidateObservationEntry(
            "structured_model",
            "structured:test:discovery-v1",
            sha256_text("anchor"),
            task_id="task-1",
            pass_id="deep-pass-0001",
        ),
        locations=(
            CandidateLocationEntry(
                "app.py",
                1,
                1,
                "sink",
                "query executes SQL",
                sha256_text("location"),
                f"symbol-v1:{sha256_text('query')}",
                "query",
            ),
        ),
        now=now + 1.1,
    )
    assert written is not None and written.is_new_candidate
    completed = repository.complete_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id="deep-pass-0001",
        now=now + 1.2,
    )
    assert completed is not None
    assert completed.new_candidates == 1
    assert completed.candidates_after == 1
    assert completed.status == "completed"
    assert (
        repository.complete_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            pass_id="deep-pass-0001",
            now=now + 1.3,
        )
        == completed
    )

    second = repository.begin_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id="deep-pass-0002",
        pass_index=2,
        focus="deep-auth-boundaries",
        input_size=1,
        prompt_digest=sha256_text("discovery-prompt"),
        now=now + 2,
    )
    assert second is not None and second.candidates_before == 1
    empty = repository.complete_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id="deep-pass-0002",
        now=now + 2.1,
    )
    assert empty is not None and empty.new_candidates == 0
    progress = repository.scan_progress(lease.scan_id)
    assert progress["current_pass"] == 2
    assert progress["current_focus"] == "deep-auth-boundaries"
    assert progress["no_new_streak"] == 1
    assert progress["consecutive_errors"] == 0

    events = repository.events_since(lease.scan_id)
    completed_events = [item for item in events if item.event_type == "scan.pass_completed"]
    assert [item.payload["newCandidates"] for item in completed_events] == [1, 0]


def test_failed_and_budget_stopped_passes_do_not_advance_no_new_streak(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease, now = _prepare(repository)

    first = repository.begin_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id="deep-pass-0001",
        pass_index=1,
        focus="deep-broad-review",
        input_size=1,
        prompt_digest=None,
        now=now + 1,
    )
    assert first is not None
    failed = repository.fail_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id=first.pass_id,
        error_code="MODEL_TIMEOUT",
        now=now + 1.1,
    )
    assert failed is not None and failed.status == "failed"
    assert repository.scan_progress(lease.scan_id)["consecutive_errors"] == 1
    assert repository.scan_progress(lease.scan_id)["no_new_streak"] == 0

    second = repository.begin_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id="deep-pass-0002",
        pass_index=2,
        focus="deep-auth-boundaries",
        input_size=1,
        prompt_digest=None,
        now=now + 2,
    )
    assert second is not None
    stopped = repository.stop_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id=second.pass_id,
        reason="budget_exhausted",
        now=now + 2.1,
    )
    assert stopped is not None and stopped.status == "budget_stopped"
    progress = repository.scan_progress(lease.scan_id)
    assert progress["no_new_streak"] == 0
    assert progress["consecutive_errors"] == 1
    assert progress["deep_stop_reason"] == "budget_exhausted"


def test_deep_pass_writes_are_fenced_sequential_and_conflict_checked(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease, now = _prepare(repository)

    assert (
        repository.begin_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation + 1,
            pass_id="stale-pass",
            pass_index=1,
            focus="deep-broad-review",
            input_size=1,
            prompt_digest=None,
            now=now + 1,
        )
        is None
    )
    with pytest.raises(RepositoryError, match="contiguous"):
        repository.begin_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            pass_id="deep-pass-0002",
            pass_index=2,
            focus="deep-auth-boundaries",
            input_size=1,
            prompt_digest=None,
            now=now + 1,
        )
    first = repository.begin_scan_pass(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        pass_id="deep-pass-0001",
        pass_index=1,
        focus="deep-broad-review",
        input_size=1,
        prompt_digest=None,
        now=now + 1,
    )
    assert first is not None
    assert (
        repository.begin_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            pass_id="deep-pass-0001",
            pass_index=1,
            focus="deep-broad-review",
            input_size=1,
            prompt_digest=None,
            now=now + 1.1,
        )
        == first
    )
    with pytest.raises(RepositoryError, match="conflict"):
        repository.begin_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            pass_id="deep-pass-0001",
            pass_index=1,
            focus="changed-focus",
            input_size=1,
            prompt_digest=None,
            now=now + 1.2,
        )


def test_cancel_acknowledgement_atomically_closes_the_running_deep_pass(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease, now = _prepare(repository)
    assert (
        repository.begin_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            pass_id="deep-pass-0001",
            pass_index=1,
            focus="deep-broad-review",
            input_size=1,
            prompt_digest=None,
            now=now + 1,
        )
        is not None
    )
    repository.request_cancel(
        scan_id=lease.scan_id,
        idempotency_key="cancel-running-pass",
        reason="user requested cancellation",
        now=now + 2,
    )

    assert repository.acknowledge_cancel(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        now=now + 3,
    )

    assert repository.get_scan(lease.scan_id).status is ScanStatus.CANCELLED
    scan_pass = repository.scan_passes(lease.scan_id)[0]
    assert scan_pass.status == "failed"
    assert scan_pass.error_code == "MODEL_CANCELLED"
    events = repository.events_since(lease.scan_id)
    assert [item.event_type for item in events[-2:]] == [
        "scan.pass_failed",
        "scan.cancelled",
    ]


@pytest.mark.parametrize("status", (ScanStatus.FAILED, ScanStatus.INTERRUPTED))
def test_contract_free_terminal_finish_closes_the_running_deep_pass(
    tmp_path: Path,
    status: ScanStatus,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease, now = _prepare(repository)
    assert (
        repository.begin_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            pass_id="deep-pass-0001",
            pass_index=1,
            focus="deep-broad-review",
            input_size=1,
            prompt_digest=None,
            now=now + 1,
        )
        is not None
    )

    assert repository.finish_without_contract(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=status,
        terminal_reason="coordinator_shutdown",
        error_code="EXECUTOR_STOPPED",
        now=now + 2,
    )

    assert repository.get_scan(lease.scan_id).status is status
    scan_pass = repository.scan_passes(lease.scan_id)[0]
    assert scan_pass.status == "failed"
    assert scan_pass.error_code == "EXECUTOR_STOPPED"


@pytest.mark.parametrize("cancelled", (False, True))
def test_lease_reaper_closes_the_running_deep_pass(
    tmp_path: Path,
    cancelled: bool,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease, now = _prepare(repository)
    assert (
        repository.begin_scan_pass(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            pass_id="deep-pass-0001",
            pass_index=1,
            focus="deep-broad-review",
            input_size=1,
            prompt_digest=None,
            now=now + 1,
        )
        is not None
    )
    if cancelled:
        repository.request_cancel(
            scan_id=lease.scan_id,
            idempotency_key="cancel-before-reap",
            reason="user requested cancellation",
            now=now + 2,
        )

    reaped = repository.reap_expired(now=now + 301)

    expected = ScanStatus.CANCELLED if cancelled else ScanStatus.INTERRUPTED
    assert reaped[0].status is expected
    scan_pass = repository.scan_passes(lease.scan_id)[0]
    assert scan_pass.status == "failed"
    assert scan_pass.error_code == ("MODEL_CANCELLED" if cancelled else "LEASE_EXPIRED")
    assert not any(item.status == "running" for item in repository.scan_passes(lease.scan_id))
