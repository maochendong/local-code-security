from __future__ import annotations

from pathlib import Path

from code_security.adapters.chunks import build_chunk_index
from code_security.adapters.inventory import build_inventory
from code_security.adapters.semgrep import (
    SemgrepMatch,
    SemgrepRunResult,
    SemgrepSecurityMetadata,
    SourcePosition,
)
from code_security.application.candidates import CandidateLedger
from code_security.application.control_assessment import ControlObservationKind
from code_security.application.static_analysis import ingest_semgrep_result
from code_security.domain import IdentityStrength


def _match(
    *, complete_metadata: bool = True, control_ids: tuple[str, ...] = ()
) -> SemgrepMatch:
    digest = "a" * 64
    metadata = SemgrepSecurityMetadata(
        family_id="sql-injection",
        cwe=("CWE-89",),
        source_boundary_kind="http-query" if complete_metadata else None,
        control_kind="parameterization" if complete_metadata else None,
        sink_kind="sql-execute" if complete_metadata else None,
        instance_discriminator="execute",
        control_ids=control_ids,
    )
    return SemgrepMatch(
        analyzer_id="semgrep",
        analyzer_version="1.99.0",
        rules_digest="b" * 64,
        rule_id="local.sql-injection",
        path="app.py",
        start=SourcePosition(2, 5),
        end=SourcePosition(2, 30),
        message="Potential SQL injection",
        severity="error",
        security=metadata,
        metavariables=(),
        matched_code_digest=digest,
        syntax_anchor_digest="c" * 64,
        result_digest="d" * 64,
    )


def _chunks(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n", encoding="utf-8"
    )
    inventory = build_inventory(repo)
    return build_chunk_index(repo, inventory)


def test_complete_semgrep_metadata_and_symbol_produce_strong_candidate(tmp_path: Path) -> None:
    chunks = _chunks(tmp_path)
    ledger = CandidateLedger("scan-1")
    run = SemgrepRunResult("1.99.0", "b" * 64, ("semgrep", "scan"), (_match(),))

    result = ingest_semgrep_result(run, scan_id="scan-1", chunks=chunks, ledger=ledger)

    assert result.new_candidates == 1
    assert ledger.candidates[0].identity_strength is IdentityStrength.STRONG
    assert ledger.candidates[0].validation is None
    assert not ledger.candidates[0].is_reportable


def test_incomplete_metadata_stays_weak_and_replay_does_not_count_new(tmp_path: Path) -> None:
    chunks = _chunks(tmp_path)
    ledger = CandidateLedger("scan-1")
    run = SemgrepRunResult(
        "1.99.0", "b" * 64, ("semgrep", "scan"), (_match(complete_metadata=False),)
    )

    first = ingest_semgrep_result(run, scan_id="scan-1", chunks=chunks, ledger=ledger)
    second = ingest_semgrep_result(run, scan_id="scan-1", chunks=chunks, ledger=ledger)

    assert first.new_candidates == 1
    assert second.new_candidates == 0
    assert ledger.candidates[0].identity_strength is IdentityStrength.WEAK
    assert len(ledger.candidates[0].observations) == 1


def test_semgrep_control_ids_create_violation_observations_not_final_dispositions(
    tmp_path: Path,
) -> None:
    chunks = _chunks(tmp_path)
    ledger = CandidateLedger("scan-1")
    run = SemgrepRunResult(
        "1.99.0",
        "b" * 64,
        ("semgrep", "scan"),
        (_match(control_ids=("AC-003", "AC-004")),),
    )

    result = ingest_semgrep_result(run, scan_id="scan-1", chunks=chunks, ledger=ledger)

    assert tuple(item.control_id for item in result.control_observations) == (
        "AC-003",
        "AC-004",
    )
    assert all(
        item.kind is ControlObservationKind.VIOLATION
        for item in result.control_observations
    )
    assert all(
        item.candidate_id == ledger.candidates[0].candidate_id
        for item in result.control_observations
    )
    assert all(item.accepted for item in result.control_observations)
