from __future__ import annotations

import sqlite3
from dataclasses import replace
from itertools import pairwise
from pathlib import Path

import pytest

import code_security.adapters.sqlite as sqlite_adapter
from code_security.adapters.sqlite import (
    REQUIRED_ARTIFACT_KINDS,
    ArtifactToSeal,
    AttackPathEntry,
    CandidateEntry,
    CandidateLocationEntry,
    CandidateObservationEntry,
    ChunkEntry,
    ControlAssessmentEntry,
    ControlObservationEntry,
    ControlObservationLocationEntry,
    ControlProfileEntry,
    FileDispositionEntry,
    FindingProjectionEntry,
    InventoryFileEntry,
    Lease,
    RepositoryError,
    SQLiteScanRepository,
    ValidationEntry,
)
from code_security.application.control_assessment import (
    ControlObservation,
    ControlObservationKind,
    ControlObservationRejection,
)
from code_security.application.control_catalog import load_bundled_control_catalog
from code_security.application.scan_ledger import (
    NullScanLedgerSink,
    RepositoryScanLedgerSink,
)
from code_security.contracts.canonical import canonical_sha256
from code_security.contracts.resources import ResourceRegistry
from code_security.domain.controls import (
    CONTROL_PROFILES,
    ControlApplicabilitySnapshot,
    ControlAssessment,
    ControlCoverageSnapshot,
    ControlCoverageSummary,
    ControlDisposition,
    ControlProfileDecision,
)
from code_security.domain.coverage import BASELINE_RISK_SURFACES
from code_security.domain.identity import StrongCandidateIdentity, finding_fingerprint
from code_security.domain.models import digest_components, sha256_text
from code_security.domain.states import STANDARD_PHASE_ORDER, ScanPhase, ScanStatus

pytestmark = pytest.mark.integration
_SYMBOL_ID = f"symbol-v1:{sha256_text('control test symbol')}"


def _claim_at_phase(
    repository: SQLiteScanRepository,
    scan_id: str,
    phase: ScanPhase,
    *,
    recipe: dict[str, object] | None = None,
) -> Lease:
    repository.submit(
        scan_id=scan_id,
        target_id=f"target-{scan_id}",
        target_path=f"/repositories/{scan_id}",
        output_dir=f"/scan-output/{scan_id}",
        executor_affinity_digest="f" * 64,
        recipe=recipe,
        now=10.0,
    )
    lease = repository.claim_next(
        executor_id="executor-1",
        executor_affinity_digest="f" * 64,
        lease_id=f"lease-{scan_id}",
        now=11.0,
        lease_ttl_seconds=1_000.0,
    )
    assert lease is not None
    start = STANDARD_PHASE_ORDER.index(ScanPhase.PREFLIGHT)
    end = STANDARD_PHASE_ORDER.index(phase)
    for offset, (current, requested) in enumerate(
        pairwise(STANDARD_PHASE_ORDER[start : end + 1])
    ):
        assert repository.promote_phase(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=current,
            requested_phase=requested,
            now=12.0 + offset,
        )
        if requested is ScanPhase.INVENTORY:
            assert repository.record_inventory(
                scan_id=scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                snapshot_digest=sha256_text(f"snapshot:{scan_id}"),
                revision=None,
                files=(
                    InventoryFileEntry(
                        path="src/app.py",
                        digest=sha256_text(f"source:{scan_id}"),
                        language="python",
                        size_bytes=20,
                        token_estimate=5,
                    ),
                ),
                now=12.01 + offset,
            )
        if requested is ScanPhase.SEMANTIC_CHUNKS:
            content_digest = sha256_text(f"source:{scan_id}")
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
                        chunk_id="chunk-1",
                        path="src/app.py",
                        symbol_id=_SYMBOL_ID,
                        symbol_name="handler",
                        symbol_kind="function",
                        start_line=1,
                        end_line=2,
                        content_digest=content_digest,
                        token_count=5,
                        summary="test handler",
                        risk_tags=(),
                        cache_key_digest=sha256_text(
                            "\0".join((content_digest, *versions))
                        ),
                    ),
                ),
                now=12.01 + offset,
            )
    return lease


def _advance_existing_lease(
    repository: SQLiteScanRepository,
    lease: Lease,
    requested_phase: ScanPhase,
    *,
    now: float,
) -> None:
    current = repository.get_scan(lease.scan_id).phase
    start = STANDARD_PHASE_ORDER.index(current)
    end = STANDARD_PHASE_ORDER.index(requested_phase)
    for offset, (expected, requested) in enumerate(
        pairwise(STANDARD_PHASE_ORDER[start : end + 1])
    ):
        assert repository.promote_phase(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=now + offset,
        )


def _profile_entries() -> tuple[ControlProfileEntry, ...]:
    return tuple(
        ControlProfileEntry(
            profile_id=profile_id,
            applicable=profile_id == "web-api",
            source_kind=(
                "deterministic_signal" if profile_id == "web-api" else "not_detected"
            ),
            evidence_reference=f"inventory:{profile_id}",
            evidence_digest=sha256_text(profile_id),
        )
        for profile_id in CONTROL_PROFILES
    )


def _artifact_set() -> tuple[ArtifactToSeal, ...]:
    paths = {
        "manifest": ("scan-manifest.json", "application/json"),
        "findings": ("findings.json", "application/json"),
        "coverage": ("coverage.json", "application/json"),
        "report": ("report.md", "text/markdown"),
        "sarif": ("exports/results.sarif", "application/sarif+json"),
    }
    assert set(paths) == REQUIRED_ARTIFACT_KINDS
    return tuple(
        ArtifactToSeal(kind, path, media_type, sha256_text(kind))
        for kind, (path, media_type) in paths.items()
    )


def test_control_coverage_is_a_persistable_artifact_kind() -> None:
    artifact = ArtifactToSeal(
        "control_coverage",
        "control-coverage.json",
        "application/json",
        sha256_text("control_coverage"),
    )

    assert artifact.kind == "control_coverage"


def _control_artifact_set() -> tuple[ArtifactToSeal, ...]:
    return (
        *_artifact_set(),
        ArtifactToSeal(
            "control_coverage",
            "control-coverage.json",
            "application/json",
            sha256_text("control_coverage"),
        ),
    )


def _close_for_seal(repository: SQLiteScanRepository, lease: Lease) -> None:
    assert repository.record_file_dispositions(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        files=(FileDispositionEntry("src/app.py", "reviewed"),),
        now=200.0,
    )
    for surface in BASELINE_RISK_SURFACES:
        assert repository.set_coverage_surface(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            taxonomy_id=surface.value,
            disposition="reviewed",
            now=201.0,
        )
    _advance_existing_lease(repository, lease, ScanPhase.FINALIZATION, now=210.0)
    assert repository.project_findings(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(),
        now=220.0,
    )


def test_migration_v7_adds_authoritative_control_tables_and_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "ledger.sqlite3"
    repository = SQLiteScanRepository(database_path)
    migrations = sqlite_adapter._MIGRATIONS
    monkeypatch.setattr(sqlite_adapter, "_MIGRATIONS", migrations[:6])
    repository.initialize(now=1.0)
    assert repository.schema_version() == 6
    repository.submit(
        scan_id="scan-v6",
        target_id="target-v6",
        target_path="/repositories/v6",
        output_dir="/scan-output/v6",
        executor_affinity_digest="f" * 64,
        now=1.5,
    )

    monkeypatch.setattr(sqlite_adapter, "_MIGRATIONS", migrations)
    repository.initialize(now=2.0)

    assert repository.schema_version() == 8
    connection = sqlite3.connect(database_path)
    try:
        tables = {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {
            "scan_control_profiles",
            "control_observations",
            "scan_control_assessments",
        } <= tables
        progress_columns = {
            str(row[1])
            for row in connection.execute("PRAGMA table_info(scan_progress)").fetchall()
        }
        assert {
            "controls_total",
            "controls_assessed",
            "controls_violated",
            "controls_follow_up",
            "control_projection_recorded",
        } <= progress_columns
    finally:
        connection.close()
    progress = repository.scan_progress("scan-v6")
    assert progress["controls_total"] == 0
    assert progress["controls_assessed"] == 0
    assert progress["controls_violated"] == 0
    assert progress["controls_follow_up"] == 0
    assert progress["control_projection_recorded"] == 0


def test_migration_v8_preserves_v7_checksum_and_replaces_terminal_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database_path = tmp_path / "ledger.sqlite3"
    repository = SQLiteScanRepository(database_path)
    migrations = sqlite_adapter._MIGRATIONS
    monkeypatch.setattr(sqlite_adapter, "_MIGRATIONS", migrations[:7])
    repository.initialize(now=1.0)
    assert repository.schema_version() == 7
    connection = repository._connect()
    try:
        before = connection.execute(
            "SELECT checksum FROM schema_migrations WHERE version=7"
        ).fetchone()["checksum"]
    finally:
        connection.close()
    assert before == sha256_text("\n".join(sqlite_adapter._MIGRATION_7))

    monkeypatch.setattr(sqlite_adapter, "_MIGRATIONS", migrations)
    repository.initialize(now=2.0)

    assert repository.schema_version() == 8
    connection = repository._connect()
    try:
        after = connection.execute(
            "SELECT checksum FROM schema_migrations WHERE version=7"
        ).fetchone()["checksum"]
        trigger_sql = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' "
            "AND name='scan_contract_terminal_guard'"
        ).fetchone()["sql"]
    finally:
        connection.close()
    assert after == before
    assert "$.resources.controlCatalog" in trigger_sql
    assert "THEN 6 ELSE 5" in trigger_sql


def test_control_profiles_are_fenced_exact_and_queryable(tmp_path: Path) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(
        repository,
        "scan-profiles",
        ScanPhase.THREAT_MODEL,
        recipe={"resources": {"controlCatalog": "a" * 64}},
    )
    profiles = tuple(
        ControlProfileEntry(
            profile_id=profile_id,
            applicable=profile_id == "web-api",
            source_kind=(
                "deterministic_signal" if profile_id == "web-api" else "not_detected"
            ),
            evidence_reference=f"inventory:{profile_id}",
            evidence_digest=sha256_text(profile_id),
        )
        for profile_id in CONTROL_PROFILES
    )

    assert not repository.record_control_profiles(
        scan_id=lease.scan_id,
        lease_id="stale",
        generation=0,
        entries=profiles,
        now=20.0,
    )
    assert repository.control_profiles(lease.scan_id) == ()
    assert repository.record_control_profiles(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=profiles,
        now=20.0,
    )
    assert repository.record_control_profiles(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=profiles,
        now=21.0,
    )
    assert repository.control_profiles(lease.scan_id) == profiles

    with pytest.raises(RepositoryError, match="conflicting retry"):
        repository.record_control_profiles(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(replace(profiles[0], applicable=not profiles[0].applicable), *profiles[1:]),
            now=22.0,
        )

    with pytest.raises(ValueError, match="every frozen profile"):
        repository.record_control_profiles(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=profiles[:-1],
            now=23.0,
        )


def test_control_observations_audit_accepted_and_redacted_rejected_rows(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-observations", ScanPhase.DISCOVERY)
    location = ControlObservationLocationEntry(
        path="src/app.py",
        start_line=1,
        end_line=2,
        role="evidence",
        digest=sha256_text("source:scan-observations"),
        symbol_id=_SYMBOL_ID,
    )
    location_payload = [
        {
            "path": location.path,
            "startLine": location.start_line,
            "endLine": location.end_line,
            "role": location.role,
            "digest": location.digest,
            "symbolId": location.symbol_id,
        }
    ]
    accepted = ControlObservationEntry(
        observation_id="control-observation:" + sha256_text("accepted"),
        control_id="AC-003",
        kind="positive",
        accepted=True,
        rejection_reason=None,
        rationale="The route performs an owner check before returning data.",
        locations=(location,),
        evidence_digest=canonical_sha256(location_payload),
        task_id="control-pack-1",
        candidate_id=None,
    )
    rejected = ControlObservationEntry(
        observation_id="control-rejection:" + sha256_text("audit-1"),
        control_id=None,
        kind="insufficient",
        accepted=False,
        rejection_reason="unknown_control_id",
        rationale="rejected_model_observation",
        locations=(),
        evidence_digest="d" * 64,
        task_id="control-pack-1",
        candidate_id=None,
    )

    assert repository.record_control_observations(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=(rejected, accepted),
        now=20.0,
    )
    assert repository.record_control_observations(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=(accepted, rejected),
        now=21.0,
    )
    assert repository.control_observations(lease.scan_id) == (accepted, rejected)

    with pytest.raises(RepositoryError, match="conflicting retry"):
        repository.record_control_observations(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(replace(accepted, rationale="changed"), rejected),
            now=22.0,
        )


@pytest.mark.parametrize(
    "observation_id",
    (
        "control-observation:",
        "control-observation:" + "a" * 63,
        "control-observation:" + "A" * 64,
        "control-observation:" + "g" * 64,
        "control-observation:" + "a" * 65,
        "control-rejection:" + "a" * 63,
        "control-rejection:" + "A" * 64,
    ),
)
def test_control_observation_and_audit_ids_require_exact_sha256_suffix(
    tmp_path: Path, observation_id: str
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-observation-id", ScanPhase.DISCOVERY)
    rejected = observation_id.startswith("control-rejection:")
    entry = ControlObservationEntry(
        observation_id=observation_id,
        control_id=None if rejected else "AC-003",
        kind="insufficient",
        accepted=not rejected,
        rejection_reason="unknown_control_id" if rejected else None,
        rationale=(
            "rejected_model_observation" if rejected else "Evidence is insufficient."
        ),
        locations=(),
        evidence_digest=canonical_sha256([]) if not rejected else "d" * 64,
        task_id="control-pack-1",
        candidate_id=None,
    )

    with pytest.raises(ValueError, match=r"observation ID|audit ID"):
        repository.record_control_observations(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(entry,),
            now=20.0,
        )


def test_rejected_control_observation_cannot_persist_a_forged_control_id(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-redaction", ScanPhase.DISCOVERY)
    forged = ControlObservationEntry(
        observation_id="control-rejection:" + sha256_text("audit-1"),
        control_id="MODEL-999",
        kind="insufficient",
        accepted=False,
        rejection_reason="unknown_control_id",
        rationale="rejected_model_observation",
        locations=(),
        evidence_digest="d" * 64,
        task_id="control-pack-1",
        candidate_id=None,
    )

    with pytest.raises(ValueError, match=r"rejected.*Control ID"):
        repository.record_control_observations(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(forged,),
            now=20.0,
        )
    assert repository.control_observations(lease.scan_id) == ()


def test_accepted_observation_rejects_unknown_catalog_control_and_candidate(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-observation-refs", ScanPhase.DISCOVERY)
    location = ControlObservationLocationEntry(
        path="src/app.py",
        start_line=1,
        end_line=2,
        role="evidence",
        digest=sha256_text("source:scan-observation-refs"),
        symbol_id=_SYMBOL_ID,
    )
    evidence_digest = canonical_sha256(
        [
            {
                "path": location.path,
                "startLine": location.start_line,
                "endLine": location.end_line,
                "role": location.role,
                "digest": location.digest,
                "symbolId": location.symbol_id,
            }
        ]
    )
    base = ControlObservationEntry(
        observation_id="control-observation:" + sha256_text("accepted"),
        control_id="AC-003",
        kind="positive",
        accepted=True,
        rejection_reason=None,
        rationale="Canonical evidence.",
        locations=(location,),
        evidence_digest=evidence_digest,
        task_id="control-pack-1",
        candidate_id=None,
    )

    with pytest.raises(ValueError, match="unknown Control ID"):
        repository.record_control_observations(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(replace(base, control_id="AC-999"),),
            now=20.0,
        )
    with pytest.raises(RepositoryError, match="unknown Candidate"):
        repository.record_control_observations(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(replace(base, candidate_id="candidate-missing"),),
            now=21.0,
        )
    assert repository.control_observations(lease.scan_id) == ()


def test_control_assessments_are_fenced_exact_and_update_progress(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-assessments", ScanPhase.COVERAGE)
    entries = (
        ControlAssessmentEntry(
            control_id="AC-003",
            disposition="not_applicable",
            observation_ids=(),
            candidate_ids=(),
            finding_ids=(),
            reason="No HTTP authorization boundary was detected.",
        ),
        ControlAssessmentEntry(
            control_id="AC-004",
            disposition="needs_follow_up",
            observation_ids=(),
            candidate_ids=(),
            finding_ids=(),
            reason="The control task did not return sufficient evidence.",
        ),
    )

    assert not repository.record_control_assessments(
        scan_id=lease.scan_id,
        lease_id="stale",
        generation=0,
        entries=entries,
        automatic_complete=False,
        now=20.0,
    )
    _advance_existing_lease(repository, lease, ScanPhase.FINALIZATION, now=30.0)
    assert repository.project_findings(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(),
        now=40.0,
    )
    assert repository.record_control_assessments(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=entries,
        automatic_complete=False,
        now=41.0,
    )
    assert repository.record_control_assessments(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=tuple(reversed(entries)),
        automatic_complete=False,
        now=42.0,
    )
    assert repository.control_assessments(lease.scan_id) == entries
    progress = repository.scan_progress(lease.scan_id)
    assert progress["controls_total"] == 2
    assert progress["controls_assessed"] == 2
    assert progress["controls_violated"] == 0
    assert progress["controls_follow_up"] == 1
    assert progress["control_projection_recorded"] == 1

    with pytest.raises(RepositoryError, match="conflicting retry"):
        repository.record_control_assessments(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(replace(entries[0], reason="changed"), entries[1]),
            automatic_complete=False,
            now=43.0,
        )


def test_control_assessments_require_an_explicit_canonical_finding_projection(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-assessment-projection", ScanPhase.COVERAGE)

    with pytest.raises(RepositoryError, match="canonical projection"):
        repository.record_control_assessments(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(
                ControlAssessmentEntry(
                    control_id="AC-003",
                    disposition="not_applicable",
                    observation_ids=(),
                    candidate_ids=(),
                    finding_ids=(),
                    reason="The control is outside the detected profile.",
                ),
            ),
            automatic_complete=True,
            now=20.0,
        )


def test_preseal_assessment_rejects_unrelated_projected_finding_candidate(
    tmp_path: Path,
) -> None:
    """Canonical findings are provisional here; seal promotes them after this guard."""

    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    scan_id = "scan-cross-references"
    lease = _claim_at_phase(repository, scan_id, ScanPhase.DISCOVERY)
    identities = {
        candidate_id: StrongCandidateIdentity(
            "path-traversal",
            _SYMBOL_ID,
            "path-param",
            "canonicalization",
            "file-read",
            instance,
        )
        for candidate_id, instance in (
            ("candidate-a", "read-a"),
            ("candidate-b", "read-b"),
        )
    }
    for candidate_id, identity in identities.items():
        result = repository.record_candidate(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            candidate=CandidateEntry(
                candidate_id=candidate_id,
                stable_key=identity.stable_key,
                identity_strength="strong",
                family_id="path-traversal",
                title=f"Unsafe file read {candidate_id}",
                cwe=("CWE-22",),
                source_boundary_kind="path-param",
                control_kind="canonicalization",
                sink_kind="file-read",
                instance_discriminator=identity.instance_discriminator,
                attacker_input="HTTP path parameter",
                broken_control="path is not constrained",
                impact=f"Arbitrary file read {candidate_id}",
                evidence_summary="untrusted path reaches open",
            ),
            observation=CandidateObservationEntry(
                origin_kind="semgrep",
                origin_source_id=f"semgrep:test:{candidate_id}",
                evidence_anchor_digest=sha256_text(f"evidence:{candidate_id}"),
            ),
            locations=(
                CandidateLocationEntry(
                    path="src/app.py",
                    start_line=1,
                    end_line=2,
                    evidence_role="sink",
                    description="untrusted path reaches open",
                    content_digest=sha256_text(f"source:{scan_id}"),
                    symbol_id=_SYMBOL_ID,
                    symbol_name="handler",
                ),
            ),
            now=100.0,
        )
        assert result is not None
    observation_ids = {
        candidate_id: "control-observation:" + sha256_text(candidate_id)
        for candidate_id in identities
    }
    location = ControlObservationLocationEntry(
        path="src/app.py",
        start_line=1,
        end_line=2,
        role="evidence",
        digest=sha256_text(f"source:{scan_id}"),
        symbol_id=_SYMBOL_ID,
    )
    evidence_digest = canonical_sha256(
        [
            {
                "path": location.path,
                "startLine": location.start_line,
                "endLine": location.end_line,
                "role": location.role,
                "digest": location.digest,
                "symbolId": location.symbol_id,
            }
        ]
    )
    assert repository.record_control_observations(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=tuple(
            ControlObservationEntry(
                observation_id=observation_ids[candidate_id],
                control_id="AC-003",
                kind="violation",
                accepted=True,
                rejection_reason=None,
                rationale=f"Candidate {candidate_id} violates the control.",
                locations=(location,),
                evidence_digest=evidence_digest,
                task_id="control-pack-1",
                candidate_id=candidate_id,
            )
            for candidate_id in sorted(identities)
        ),
        now=101.0,
    )
    _advance_existing_lease(repository, lease, ScanPhase.VALIDATION, now=110.0)
    assert repository.record_validation(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-a",
        validation=ValidationEntry(
            disposition="reportable",
            confidence=0.9,
            rationale="The path is attacker-controlled.",
        ),
        now=120.0,
    )
    assert repository.record_validation(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-b",
        validation=ValidationEntry(
            disposition="suppressed",
            confidence=0.9,
            rationale="The second path is constrained.",
        ),
        now=121.0,
    )
    _advance_existing_lease(repository, lease, ScanPhase.ATTACK_PATH, now=130.0)
    assert repository.record_attack_path(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        candidate_id="candidate-a",
        attack_path=AttackPathEntry(
            decision="reportable",
            reachability="reachable",
            dataflow=("path parameter", "open"),
            severity="high",
            rationale="The request reaches an arbitrary file read.",
        ),
        now=140.0,
    )
    _advance_existing_lease(repository, lease, ScanPhase.FINALIZATION, now=150.0)
    fingerprint = finding_fingerprint(identities["candidate-a"])
    finding_id = f"finding_{fingerprint.rsplit(':', 1)[-1][:24]}"
    assert repository.project_findings(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(
            FindingProjectionEntry(
                finding_id=finding_id,
                fingerprint=fingerprint,
                rule_id="path-traversal",
                identity_anchor=identities["candidate-a"].stable_key,
                instance_discriminator="read-a",
                occurrence_id="occurrence_"
                + digest_components("occurrence-v1", scan_id, "candidate-a")[:24],
                candidate_id="candidate-a",
                title="Unsafe file read candidate-a",
                summary="Arbitrary file read candidate-a",
                severity="high",
                confidence=0.9,
            ),
        ),
        now=160.0,
    )

    with pytest.raises(RepositoryError, match="observation-linked Candidate"):
        repository.record_control_assessments(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(
                ControlAssessmentEntry(
                    control_id="AC-003",
                    disposition="needs_follow_up",
                    observation_ids=(observation_ids["candidate-a"],),
                    candidate_ids=(),
                    finding_ids=(),
                    reason="The Candidate reference was omitted.",
                ),
            ),
            automatic_complete=False,
            now=169.0,
        )
    with pytest.raises(RepositoryError, match="observation-linked Candidate"):
        repository.record_control_assessments(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(
                ControlAssessmentEntry(
                    control_id="AC-003",
                    disposition="violated",
                    observation_ids=(observation_ids["candidate-a"],),
                    candidate_ids=("candidate-a", "candidate-b"),
                    finding_ids=(finding_id,),
                    reason="An unrelated Candidate reference was added.",
                ),
            ),
            automatic_complete=True,
            now=169.05,
        )
    with pytest.raises(RepositoryError, match="exact projected Finding set"):
        repository.record_control_assessments(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(
                ControlAssessmentEntry(
                    control_id="AC-003",
                    disposition="needs_follow_up",
                    observation_ids=(observation_ids["candidate-a"],),
                    candidate_ids=("candidate-a",),
                    finding_ids=(),
                    reason="The Finding reference was omitted.",
                ),
            ),
            automatic_complete=False,
            now=169.1,
        )
    with pytest.raises(RepositoryError, match="exact projected Finding set"):
        repository.record_control_assessments(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(
                ControlAssessmentEntry(
                    control_id="AC-003",
                    disposition="violated",
                    observation_ids=(observation_ids["candidate-b"],),
                    candidate_ids=("candidate-b",),
                    finding_ids=(finding_id,),
                    reason="A projected Finding violates the control.",
                ),
            ),
            automatic_complete=True,
            now=170.0,
        )
    with pytest.raises(ValueError, match="violated disposition"):
        repository.record_control_assessments(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(
                ControlAssessmentEntry(
                    control_id="AC-003",
                    disposition="met",
                    observation_ids=(observation_ids["candidate-a"],),
                    candidate_ids=("candidate-a",),
                    finding_ids=(finding_id,),
                    reason="A non-violated result cannot retain a Finding.",
                ),
            ),
            automatic_complete=True,
            now=171.0,
        )
    with pytest.raises(ValueError, match="violated disposition"):
        repository.record_control_assessments(
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=(
                ControlAssessmentEntry(
                    control_id="AC-003",
                    disposition="violated",
                    observation_ids=(),
                    candidate_ids=(),
                    finding_ids=(),
                    reason="A violated result cannot omit every Finding.",
                ),
            ),
            automatic_complete=True,
            now=171.1,
        )
    assert repository.record_control_assessments(
        scan_id=scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=(
            ControlAssessmentEntry(
                control_id="AC-003",
                disposition="violated",
                observation_ids=(observation_ids["candidate-a"],),
                candidate_ids=("candidate-a",),
                finding_ids=(finding_id,),
                reason="The exact projected Finding violates the control.",
            ),
        ),
        automatic_complete=True,
        now=172.0,
    )


def test_scan_ledger_sink_persists_control_snapshots_and_redacted_rejections(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-ledger-controls", ScanPhase.THREAT_MODEL)
    sink = RepositoryScanLedgerSink(repository, lease, wall_clock=lambda: 100.0)
    catalog = load_bundled_control_catalog(ResourceRegistry())
    decisions = tuple(
        ControlProfileDecision(
            profile_id=profile_id,
            applicable=profile_id == "web-api",
            source=(
                "deterministic_signal" if profile_id == "web-api" else "not_detected"
            ),
            evidence_reference=f"inventory:{profile_id}",
            evidence_digest=sha256_text(profile_id),
            may_prove_not_applicable=profile_id != "web-api",
        )
        for profile_id in CONTROL_PROFILES
    )
    applicability = ControlApplicabilitySnapshot(catalog.digest, decisions)
    sink.record_control_profiles(applicability)
    assert len(repository.control_profiles(lease.scan_id)) == len(CONTROL_PROFILES)

    _advance_existing_lease(
        repository, lease, ScanPhase.DISCOVERY, now=110.0
    )
    accepted = ControlObservation(
        observation_id="control-observation:" + sha256_text("insufficient"),
        control_id="AC-003",
        kind=ControlObservationKind.INSUFFICIENT,
        rationale="The selected chunks do not establish authorization behavior.",
        locations=(),
        task_id="control-pack-1",
        candidate_id=None,
        accepted=True,
    )
    rejection_digest = "d" * 64
    rejection_reason = "unknown_control_id"
    rejection_task_id = "control-pack-1"
    rejection = ControlObservationRejection(
        index=1,
        reason=rejection_reason,
        task_id=rejection_task_id,
        payload_digest=rejection_digest,
    )
    sink.record_control_observations((accepted,), rejected=(rejection,))
    stored_observations = repository.control_observations(lease.scan_id)
    assert [item.accepted for item in stored_observations] == [True, False]
    assert stored_observations[1].control_id is None
    assert stored_observations[1].rationale == "rejected_model_observation"

    _advance_existing_lease(repository, lease, ScanPhase.FINALIZATION, now=120.0)
    assert repository.project_findings(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        findings=(),
        now=130.0,
    )
    assessment = ControlAssessment(
        control_id="AC-003",
        disposition=ControlDisposition.NEEDS_FOLLOW_UP,
        reason="The control task returned insufficient evidence.",
        observation_ids=(accepted.observation_id,),
    )
    coverage = ControlCoverageSnapshot(
        catalog=catalog,
        applicability=applicability,
        assessments=(assessment,),
        summary=ControlCoverageSummary.from_assessments((assessment,)),
    )
    sink.record_control_assessments(coverage)
    assert repository.control_assessments(lease.scan_id)[0].control_id == "AC-003"

    null = NullScanLedgerSink()
    null.record_control_profiles(applicability)
    null.record_control_observations((accepted,), rejected=(rejection,))
    null.record_control_assessments(coverage)


def test_control_catalog_scan_terminal_guard_requires_exact_projection(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    catalog = load_bundled_control_catalog(ResourceRegistry())
    lease = _claim_at_phase(
        repository,
        "scan-missing-projection",
        ScanPhase.THREAT_MODEL,
        recipe={"resources": {"controlCatalog": catalog.digest}},
    )
    assert repository.record_control_profiles(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=_profile_entries(),
        now=100.0,
    )
    _advance_existing_lease(repository, lease, ScanPhase.COVERAGE, now=110.0)
    _close_for_seal(repository, lease)

    with pytest.raises(sqlite3.IntegrityError, match="control projection"):
        repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=_control_artifact_set(),
            coverage_complete=True,
            now=230.0,
        )


def test_completed_rejects_follow_up_and_partial_seal_is_terminal_immutable(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    catalog = load_bundled_control_catalog(ResourceRegistry())
    lease = _claim_at_phase(
        repository,
        "scan-control-partial",
        ScanPhase.THREAT_MODEL,
        recipe={"resources": {"controlCatalog": catalog.digest}},
    )
    assert repository.record_control_profiles(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=_profile_entries(),
        now=100.0,
    )
    _advance_existing_lease(repository, lease, ScanPhase.COVERAGE, now=110.0)
    assessments = tuple(
        ControlAssessmentEntry(
            control_id=control_id,
            disposition=(
                "needs_follow_up" if control_id == "AC-003" else "not_applicable"
            ),
            observation_ids=(),
            candidate_ids=(),
            finding_ids=(),
            reason=(
                "The automated task returned insufficient evidence."
                if control_id == "AC-003"
                else "The profile is not applicable."
            ),
        )
        for control_id in sorted(catalog.by_id)
    )
    _close_for_seal(repository, lease)
    assert repository.record_control_assessments(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=assessments,
        automatic_complete=False,
        now=221.0,
    )

    with pytest.raises(sqlite3.IntegrityError, match="control projection"):
        repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=_control_artifact_set(),
            coverage_complete=True,
            now=230.0,
        )
    assert repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED_PARTIAL,
        artifacts=_control_artifact_set(),
        coverage_complete=False,
        terminal_reason="control_follow_up_required",
        now=231.0,
    )
    with pytest.raises(RepositoryError, match="terminal"):
        repository.record_control_profiles(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=_profile_entries(),
            now=232.0,
        )


def test_manual_follow_up_does_not_make_automatic_coverage_partial(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    catalog = load_bundled_control_catalog(ResourceRegistry())
    lease = _claim_at_phase(
        repository,
        "scan-control-manual",
        ScanPhase.THREAT_MODEL,
        recipe={"resources": {"controlCatalog": catalog.digest}},
    )
    assert repository.record_control_profiles(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=_profile_entries(),
        now=100.0,
    )
    _advance_existing_lease(repository, lease, ScanPhase.COVERAGE, now=110.0)
    assessments = tuple(
        ControlAssessmentEntry(
            control_id=control_id,
            disposition=(
                "needs_follow_up" if control_id == "AC-007" else "not_applicable"
            ),
            observation_ids=(),
            candidate_ids=(),
            finding_ids=(),
            reason=(
                "External approval evidence remains a manual follow-up."
                if control_id == "AC-007"
                else "The profile is not applicable."
            ),
        )
        for control_id in sorted(catalog.by_id)
    )
    _close_for_seal(repository, lease)
    assert repository.record_control_assessments(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        entries=assessments,
        automatic_complete=True,
        now=221.0,
    )
    assert repository.scan_progress(lease.scan_id)["controls_follow_up"] == 1

    with pytest.raises(ValueError, match="complete canonical artifact set"):
        repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=ScanStatus.COMPLETED,
            artifacts=_artifact_set(),
            coverage_complete=True,
            now=229.0,
        )
    assert repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=_control_artifact_set(),
        coverage_complete=True,
        now=230.0,
    )


def test_legacy_scan_keeps_v6_terminal_semantics_without_control_projection(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    lease = _claim_at_phase(repository, "scan-legacy-v6", ScanPhase.COVERAGE)
    _close_for_seal(repository, lease)

    assert repository.seal(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.COMPLETED,
        artifacts=_artifact_set(),
        coverage_complete=True,
        now=230.0,
    )
