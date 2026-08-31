from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import pairwise
from pathlib import Path
from threading import Barrier

import pytest

from code_security.adapters.sqlite import (
    ArtifactToSeal,
    AttackPathEntry,
    CancelOutcome,
    CandidateEntry,
    CandidateLocationEntry,
    CandidateObservationEntry,
    ChunkEntry,
    FileDispositionEntry,
    FindingProjectionEntry,
    InventoryFileEntry,
    Lease,
    RepositoryError,
    SQLiteScanRepository,
    ValidationEntry,
)
from code_security.domain import (
    BASELINE_RISK_SURFACES,
    STANDARD_PHASE_ORDER,
    ScanPhase,
    ScanStatus,
    StrongCandidateIdentity,
    digest_components,
    finding_fingerprint,
    sha256_text,
)

pytestmark = pytest.mark.integration

AFFINITY = "f" * 64
FILE_DIGEST = sha256_text("finding source")
SYMBOL_ID = f"symbol-v1:{sha256_text('finding symbol')}"
IDENTITY = StrongCandidateIdentity(
    "path-traversal",
    SYMBOL_ID,
    "path-param",
    "canonicalization",
    "file-read",
    "read",
)
IDENTITY_ANCHOR = IDENTITY.stable_key
FINGERPRINT = finding_fingerprint(IDENTITY)
CANDIDATE_ID = "candidate-authoritative"


@pytest.fixture
def repository(tmp_path: Path) -> SQLiteScanRepository:
    result = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    result.initialize(now=0.0)
    return result


def _chunk() -> ChunkEntry:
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
        chunk_id="chunk-finding",
        path="src/app.py",
        symbol_id=SYMBOL_ID,
        symbol_name="read_file",
        symbol_kind="function",
        start_line=1,
        end_line=4,
        content_digest=FILE_DIGEST,
        token_count=16,
        summary="Reads a caller-controlled path.",
        risk_tags=("file-path",),
        cache_key_digest=sha256_text("\0".join((FILE_DIGEST, *versions))),
    )


def _candidate(
    *, title: str = "Unsafe file read", impact: str = "Arbitrary file read"
) -> CandidateEntry:
    return CandidateEntry(
        candidate_id=CANDIDATE_ID,
        stable_key=IDENTITY_ANCHOR,
        identity_strength="strong",
        family_id="path-traversal",
        title=title,
        cwe=("CWE-22",),
        source_boundary_kind="path-param",
        control_kind="canonicalization",
        sink_kind="file-read",
        instance_discriminator="read",
        attacker_input="HTTP path parameter",
        broken_control="path is not constrained below the repository root",
        impact=impact,
        evidence_summary="untrusted path reaches open",
    )


def _projection(
    scan_id: str,
    *,
    title: str = "Unsafe file read",
    summary: str = "Arbitrary file read",
) -> FindingProjectionEntry:
    return FindingProjectionEntry(
        finding_id=f"finding_{FINGERPRINT.rsplit(':', 1)[-1][:24]}",
        fingerprint=FINGERPRINT,
        rule_id="path-traversal",
        identity_anchor=IDENTITY_ANCHOR,
        instance_discriminator="read",
        occurrence_id=(
            f"occurrence_{digest_components('occurrence-v1', scan_id, CANDIDATE_ID)[:24]}"
        ),
        candidate_id=CANDIDATE_ID,
        title=title,
        summary=summary,
        severity="high",
        confidence=0.9,
    )


def _prepare_reportable(
    repository: SQLiteScanRepository,
    scan_id: str,
    *,
    title: str = "Unsafe file read",
    impact: str = "Arbitrary file read",
) -> Lease:
    repository.submit(
        scan_id=scan_id,
        target_id="target-findings",
        target_path="/repositories/findings",
        output_dir=f"/scan-output/{scan_id}",
        executor_affinity_digest=AFFINITY,
        now=1.0,
    )
    lease = repository.claim_next(
        executor_id=f"executor-{scan_id}",
        executor_affinity_digest=AFFINITY,
        lease_id=f"lease-{scan_id}",
        now=2.0,
        lease_ttl_seconds=1_000.0,
    )
    assert lease is not None
    assert repository.promote_phase(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.PREFLIGHT,
        requested_phase=ScanPhase.INVENTORY,
        now=3.0,
    )
    assert repository.record_inventory(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        snapshot_digest=sha256_text(f"snapshot:{scan_id}"),
        revision=None,
        files=(InventoryFileEntry("src/app.py", FILE_DIGEST, "python", 64, 16),),
        now=4.0,
    )
    assert repository.promote_phase(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.INVENTORY,
        requested_phase=ScanPhase.SEMANTIC_CHUNKS,
        now=5.0,
    )
    assert repository.record_chunks(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        chunks=(_chunk(),),
        now=6.0,
    )
    assert repository.promote_phase(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.SEMANTIC_CHUNKS,
        requested_phase=ScanPhase.SEMGREP,
        now=7.0,
    )
    assert repository.record_candidate(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate=_candidate(title=title, impact=impact),
        observation=CandidateObservationEntry(
            "semgrep",
            "semgrep:python-security:path-traversal",
            sha256_text("finding evidence"),
        ),
        locations=(
            CandidateLocationEntry(
                "src/app.py",
                1,
                4,
                "sink",
                "untrusted path reaches open",
                FILE_DIGEST,
                SYMBOL_ID,
                "read_file",
            ),
        ),
        now=8.0,
    )
    for offset, (expected, requested) in enumerate(
        pairwise(
            STANDARD_PHASE_ORDER[
                STANDARD_PHASE_ORDER.index(ScanPhase.SEMGREP) : STANDARD_PHASE_ORDER.index(
                    ScanPhase.VALIDATION
                )
                + 1
            ]
        ),
        start=9,
    ):
        assert repository.promote_phase(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=float(offset),
        )
    assert repository.record_validation(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id=CANDIDATE_ID,
        validation=ValidationEntry(
            "reportable",
            0.9,
            "repository evidence confirms traversal",
        ),
        now=20.0,
    )
    assert repository.promote_phase(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.VALIDATION,
        requested_phase=ScanPhase.ATTACK_PATH,
        now=21.0,
    )
    assert repository.record_attack_path(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id=CANDIDATE_ID,
        attack_path=AttackPathEntry(
            "reportable",
            "reachable",
            ("path parameter", "open"),
            "high",
            "the request reaches an arbitrary file read",
        ),
        now=22.0,
    )
    current = ScanPhase.ATTACK_PATH
    for offset, requested in enumerate(
        STANDARD_PHASE_ORDER[STANDARD_PHASE_ORDER.index(current) + 1 :],
        start=23,
    ):
        assert repository.promote_phase(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=current,
            requested_phase=requested,
            now=float(offset),
        )
        current = requested
        if current is ScanPhase.COVERAGE:
            assert repository.record_file_dispositions(
                scan_id=scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                files=(FileDispositionEntry("src/app.py", "reviewed"),),
                now=float(offset) + 0.1,
            )
    return lease


def _prepare_empty(repository: SQLiteScanRepository, scan_id: str) -> Lease:
    repository.submit(
        scan_id=scan_id,
        target_id="target-empty-findings",
        target_path="/repositories/empty-findings",
        output_dir=f"/scan-output/{scan_id}",
        executor_affinity_digest=AFFINITY,
        now=1.0,
    )
    lease = repository.claim_next(
        executor_id=f"executor-{scan_id}",
        executor_affinity_digest=AFFINITY,
        lease_id=f"lease-{scan_id}",
        now=2.0,
        lease_ttl_seconds=1_000.0,
        global_limit=2,
        per_target_limit=2,
    )
    assert lease is not None
    current = ScanPhase.PREFLIGHT
    for offset, requested in enumerate(STANDARD_PHASE_ORDER[2:], start=3):
        assert repository.promote_phase(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=current,
            requested_phase=requested,
            now=float(offset),
        )
        current = requested
        if current is ScanPhase.INVENTORY:
            assert repository.record_inventory(
                scan_id=scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                snapshot_digest=sha256_text(f"empty:{scan_id}"),
                revision=None,
                files=(),
                now=float(offset) + 0.1,
            )
        elif current is ScanPhase.SEMANTIC_CHUNKS:
            assert repository.record_chunks(
                scan_id=scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                chunks=(),
                now=float(offset) + 0.1,
            )
        elif current is ScanPhase.COVERAGE:
            assert repository.record_file_dispositions(
                scan_id=scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                files=(),
                now=float(offset) + 0.1,
            )
    return lease


def _close_surfaces(
    repository: SQLiteScanRepository,
    lease: Lease,
    *,
    reportable_candidate_id: str | None = None,
) -> None:
    for index, surface in enumerate(BASELINE_RISK_SURFACES):
        is_reported = index == 0 and reportable_candidate_id is not None
        assert repository.set_coverage_surface(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            taxonomy_id=surface.value,
            disposition="reported" if is_reported else "reviewed",
            candidate_refs=(reportable_candidate_id,) if is_reported else (),
            now=40.0,
        )


def _artifacts() -> tuple[ArtifactToSeal, ...]:
    return tuple(
        ArtifactToSeal(kind, path, media_type, sha256_text(kind))
        for kind, path, media_type in (
            ("manifest", "scan-manifest.json", "application/json"),
            ("findings", "findings.json", "application/json"),
            ("coverage", "coverage.json", "application/json"),
            ("report", "report.md", "text/markdown"),
            ("sarif", "exports/results.sarif", "application/sarif+json"),
        )
    )


def test_fenced_projection_persists_canonical_global_finding_and_occurrence(
    repository: SQLiteScanRepository,
) -> None:
    scan_id = "scan-finding"
    lease = _prepare_reportable(repository, scan_id)
    projection = _projection(scan_id)

    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(projection,),
        now=50.0,
    )

    finding = repository.finding_record(projection.finding_id)
    assert finding.finding_id == projection.finding_id
    assert finding.fingerprint == projection.fingerprint
    assert finding.rule_id == projection.rule_id
    assert finding.identity_anchor == projection.identity_anchor
    assert finding.instance_discriminator == projection.instance_discriminator
    assert finding.first_seen_at == 50.0
    assert finding.last_seen_at == 50.0
    occurrences = repository.finding_occurrences(scan_id)
    assert len(occurrences) == 1
    occurrence = occurrences[0]
    assert occurrence.occurrence_id == projection.occurrence_id
    assert occurrence.finding_id == projection.finding_id
    assert occurrence.scan_id == scan_id
    assert occurrence.candidate_id == projection.candidate_id
    assert occurrence.provisional is True
    assert occurrence.title == projection.title
    assert occurrence.summary == projection.summary
    assert occurrence.severity == projection.severity
    assert occurrence.confidence == projection.confidence
    assert repository.scan_progress(scan_id)["findings_total"] == 1


def test_projection_retry_is_exact_and_conflicting_retry_is_rejected(
    repository: SQLiteScanRepository,
) -> None:
    scan_id = "scan-finding-retry"
    lease = _prepare_reportable(repository, scan_id)
    projection = _projection(scan_id)
    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(projection,),
        now=50.0,
    )
    event_count = len(repository.events_since(scan_id))

    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(projection,),
        now=60.0,
    )
    assert len(repository.events_since(scan_id)) == event_count
    assert repository.finding_record(projection.finding_id).last_seen_at == 50.0

    with pytest.raises(RepositoryError, match="conflicting finding projection"):
        repository.project_findings(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            findings=(replace(projection, title="Changed after projection"),),
            now=61.0,
        )


def test_projection_rejects_stale_fence_and_noncanonical_payload(
    repository: SQLiteScanRepository,
) -> None:
    scan_id = "scan-finding-fence"
    lease = _prepare_reportable(repository, scan_id)
    projection = _projection(scan_id)
    assert not repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        findings=(projection,),
        now=50.0,
    )
    assert repository.finding_occurrences(scan_id) == ()
    assert repository.scan_progress(scan_id)["findings_total"] == 0

    with pytest.raises(RepositoryError, match="canonical reportable candidate set"):
        repository.project_findings(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            findings=(replace(projection, severity="medium"),),
            now=51.0,
        )


def test_same_fingerprint_reuses_global_finding_and_updates_last_seen(
    repository: SQLiteScanRepository,
) -> None:
    first_scan = "scan-finding-first"
    first_lease = _prepare_reportable(repository, first_scan)
    first = _projection(first_scan)
    assert repository.project_findings(
        scan_id=first_scan,
        lease_id=first_lease.lease_id,
        generation=first_lease.generation,
        findings=(first,),
        now=50.0,
    )
    assert (
        repository.request_cancel(
            scan_id=first_scan,
            idempotency_key="finish-first",
            reason="test turnover",
            now=51.0,
        )
        is CancelOutcome.ACCEPTED_RUNNING
    )
    assert repository.acknowledge_cancel(
        scan_id=first_scan,
        lease_id=first_lease.lease_id,
        generation=first_lease.generation,
        now=52.0,
    )

    second_scan = "scan-finding-second"
    second_title = "Unsafe file read remains reachable"
    second_summary = "Arbitrary file read remains possible"
    second_lease = _prepare_reportable(
        repository,
        second_scan,
        title=second_title,
        impact=second_summary,
    )
    second = _projection(
        second_scan,
        title=second_title,
        summary=second_summary,
    )
    assert repository.project_findings(
        scan_id=second_scan,
        lease_id=second_lease.lease_id,
        generation=second_lease.generation,
        findings=(second,),
        now=70.0,
    )

    finding = repository.finding_record(first.finding_id)
    assert second.finding_id == first.finding_id
    assert finding.first_seen_at == 50.0
    assert finding.last_seen_at == 70.0
    assert repository.finding_occurrences(first_scan)[0].title == first.title
    assert repository.finding_occurrences(second_scan)[0].title == second.title
    connection = sqlite3.connect(repository.database_path)
    try:
        assert connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    finally:
        connection.close()


def test_zero_finding_projection_is_explicit_and_required_for_seal(
    repository: SQLiteScanRepository,
) -> None:
    scan_id = "scan-zero-findings"
    lease = _prepare_empty(repository, scan_id)
    _close_surfaces(repository, lease)

    with pytest.raises(sqlite3.IntegrityError, match="finding projection"):
        repository.seal(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=_artifacts(),
            coverage_complete=True,
            now=50.0,
        )
    assert repository.artifacts(scan_id) == ()

    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(),
        now=51.0,
    )
    assert repository.scan_progress(scan_id)["findings_projected"] == 1
    assert repository.scan_progress(scan_id)["findings_total"] == 0
    assert repository.seal(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=_artifacts(),
        coverage_complete=True,
        now=52.0,
    )


def test_seal_atomically_promotes_occurrences_and_terminal_ledger_is_immutable(
    repository: SQLiteScanRepository,
) -> None:
    scan_id = "scan-finding-sealed"
    lease = _prepare_reportable(repository, scan_id)
    projection = _projection(scan_id)
    _close_surfaces(repository, lease, reportable_candidate_id=CANDIDATE_ID)
    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(projection,),
        now=50.0,
    )
    assert repository.finding_occurrences(scan_id)[0].provisional is True

    assert repository.seal(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=_artifacts(),
        coverage_complete=True,
        now=51.0,
    )
    assert repository.finding_occurrences(scan_id)[0].provisional is False
    assert repository.get_scan(scan_id).status is ScanStatus.COMPLETED
    assert not repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(projection,),
        now=52.0,
    )
    connection = sqlite3.connect(repository.database_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute(
                "UPDATE finding_occurrences SET title='changed' WHERE scan_id=?",
                (scan_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="canonical finding identity"):
            connection.execute(
                "UPDATE findings SET rule_id='changed' WHERE finding_id=?",
                (projection.finding_id,),
            )
    finally:
        connection.rollback()
        connection.close()


def test_cancel_winner_leaves_only_provisional_audit_occurrence(
    repository: SQLiteScanRepository,
) -> None:
    scan_id = "scan-finding-cancelled"
    lease = _prepare_reportable(repository, scan_id)
    projection = _projection(scan_id)
    _close_surfaces(repository, lease, reportable_candidate_id=CANDIDATE_ID)
    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(projection,),
        now=50.0,
    )
    assert (
        repository.request_cancel(
            scan_id=scan_id,
            idempotency_key="cancel-before-seal",
            reason="user",
            now=51.0,
        )
        is CancelOutcome.ACCEPTED_RUNNING
    )
    assert not repository.seal(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=_artifacts(),
        coverage_complete=True,
        now=52.0,
    )
    assert repository.acknowledge_cancel(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        now=53.0,
    )
    assert repository.get_scan(scan_id).status is ScanStatus.CANCELLED
    assert repository.finding_occurrences(scan_id)[0].provisional is True
    assert repository.artifacts(scan_id) == ()


def test_cancel_vs_seal_has_one_atomic_winner_for_projected_finding(
    repository: SQLiteScanRepository,
) -> None:
    scan_id = "scan-finding-race"
    lease = _prepare_reportable(repository, scan_id)
    projection = _projection(scan_id)
    _close_surfaces(repository, lease, reportable_candidate_id=CANDIDATE_ID)
    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(projection,),
        now=50.0,
    )
    barrier = Barrier(3)

    def seal_worker() -> bool:
        competing = SQLiteScanRepository(repository.database_path)
        barrier.wait()
        return competing.seal(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=_artifacts(),
            coverage_complete=True,
            now=51.0,
        )

    def cancel_worker() -> CancelOutcome:
        competing = SQLiteScanRepository(repository.database_path)
        barrier.wait()
        return competing.request_cancel(
            scan_id=scan_id,
            idempotency_key="cancel-seal-race",
            reason="user",
            now=51.0,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        seal_future = pool.submit(seal_worker)
        cancel_future = pool.submit(cancel_worker)
        barrier.wait()
        seal_won = seal_future.result(timeout=10)
        cancel_outcome = cancel_future.result(timeout=10)

    if seal_won:
        assert cancel_outcome is CancelOutcome.ALREADY_TERMINAL
        assert repository.get_scan(scan_id).status is ScanStatus.COMPLETED
        assert repository.finding_occurrences(scan_id)[0].provisional is False
    else:
        assert cancel_outcome is CancelOutcome.ACCEPTED_RUNNING
        assert repository.acknowledge_cancel(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            now=52.0,
        )
        assert repository.get_scan(scan_id).status is ScanStatus.CANCELLED
        assert repository.finding_occurrences(scan_id)[0].provisional is True


def test_seal_guard_rejects_missing_or_extra_occurrence_sets(
    repository: SQLiteScanRepository,
) -> None:
    missing_scan = "scan-finding-missing"
    missing_lease = _prepare_reportable(repository, missing_scan)
    missing = _projection(missing_scan)
    _close_surfaces(repository, missing_lease, reportable_candidate_id=CANDIDATE_ID)
    assert repository.project_findings(
        scan_id=missing_scan,
        lease_id=missing_lease.lease_id,
        generation=missing_lease.generation,
        findings=(missing,),
        now=50.0,
    )
    connection = sqlite3.connect(repository.database_path)
    try:
        connection.execute("DELETE FROM finding_occurrences WHERE scan_id=?", (missing_scan,))
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(sqlite3.IntegrityError, match="finding projection"):
        repository.seal(
            scan_id=missing_scan,
            lease_id=missing_lease.lease_id,
            generation=missing_lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=_artifacts(),
            coverage_complete=True,
            now=51.0,
        )

    extra_scan = "scan-finding-extra"
    extra_lease = _prepare_empty(repository, extra_scan)
    _close_surfaces(repository, extra_lease)
    assert repository.set_coverage_surface(
        scan_id=extra_scan,
        lease_id=extra_lease.lease_id,
        generation=extra_lease.generation,
        taxonomy_id=BASELINE_RISK_SURFACES[0].value,
        disposition="needs_follow_up",
        reason="partial test scope",
        now=59.0,
    )
    assert repository.project_findings(
        scan_id=extra_scan,
        lease_id=extra_lease.lease_id,
        generation=extra_lease.generation,
        findings=(),
        now=60.0,
    )
    connection = sqlite3.connect(repository.database_path)
    try:
        connection.execute(
            """
            INSERT INTO candidates(
              candidate_id,scan_id,stable_key,identity_strength,family_id,title,
              cwe_json,source_boundary_kind,control_kind,sink_kind,
              instance_discriminator,attacker_input,broken_control,impact,
              evidence_summary,status
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                "candidate-extra",
                extra_scan,
                IDENTITY_ANCHOR,
                "strong",
                "path-traversal",
                "Injected occurrence",
                '["CWE-22"]',
                "path-param",
                "canonicalization",
                "file-read",
                "read",
                "input",
                "none",
                "impact",
                "evidence",
                "suppressed",
            ),
        )
        connection.execute(
            """
            INSERT INTO candidate_validations(
              validation_id,scan_id,candidate_id,disposition,confidence,rationale,
              counterevidence_json,missing_evidence_json,created_at
            ) VALUES(?,?,?,?,?,?,?,?,?)
            """,
            (
                "validation-extra",
                extra_scan,
                "candidate-extra",
                "suppressed",
                0.2,
                "not reportable",
                "[]",
                "[]",
                60.0,
            ),
        )
        connection.execute(
            """
            INSERT INTO finding_occurrences(
              occurrence_id,finding_id,scan_id,candidate_id,provisional,title,
              summary,severity,confidence
            ) VALUES(?,?,?,?,1,?,?,?,?)
            """,
            (
                "occurrence_extra",
                missing.finding_id,
                extra_scan,
                "candidate-extra",
                "Injected occurrence",
                "impact",
                "low",
                0.2,
            ),
        )
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(sqlite3.IntegrityError, match="finding projection"):
        repository.seal(
            scan_id=extra_scan,
            lease_id=extra_lease.lease_id,
            generation=extra_lease.generation,
            status=ScanStatus.COMPLETED_PARTIAL,
            artifacts=_artifacts(),
            coverage_complete=False,
            now=61.0,
            terminal_reason="partial test scope",
        )
