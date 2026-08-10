from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from code_security.adapters.chunks import build_chunk_index
from code_security.adapters.inventory import build_inventory
from code_security.application.candidates import (
    AttackDecision,
    CandidateAttackPath,
    CandidateLedger,
    CandidateValidation,
    ValidationDisposition,
    canonicalize_model_candidates,
)
from code_security.application.contracts import build_contract_bundle, verify_contract_bundle
from code_security.contracts.registry import ContractError
from code_security.domain import (
    BASELINE_RISK_SURFACES,
    CoverageDisposition,
    CoverageEvidence,
    CoverageEvidenceKind,
    CoverageSnapshot,
    FileCoverage,
    FileCoverageSnapshot,
    FileDisposition,
    ScanStatus,
    SurfaceCoverage,
)


def _setup(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n", encoding="utf-8"
    )
    inventory = build_inventory(repo)
    chunks = build_chunk_index(repo, inventory)
    ledger = CandidateLedger("scan-1")
    raw = {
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
    canonicalize_model_candidates(
        {"candidates": [raw]},
        scan_id="scan-1",
        origin_source_id="structured:profile:prompt",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
    )
    candidate = ledger.candidates[0]
    ledger.apply_validation(
        candidate.candidate_id,
        CandidateValidation(ValidationDisposition.REPORTABLE, 0.95, "confirmed"),
    )
    ledger.apply_attack_path(
        candidate.candidate_id,
        CandidateAttackPath(
            AttackDecision.REPORTABLE,
            "reachable",
            ("query", "execute"),
            "high",
            "direct data flow",
        ),
    )
    files = FileCoverageSnapshot(
        tuple(FileCoverage(item.path, FileDisposition.REVIEWED) for item in inventory.files)
    )
    evidence = CoverageEvidence(CoverageEvidenceKind.REVIEW, "standard-scan")
    surfaces = CoverageSnapshot(
        tuple(
            SurfaceCoverage(
                surface,
                CoverageDisposition.REVIEWED,
                evidence=(evidence,),
                reason="standard scan reviewed the predefined surface",
            )
            for surface in BASELINE_RISK_SURFACES
        )
    )
    return inventory, ledger, files, surfaces


def test_builds_and_verifies_canonical_authoritative_documents(tmp_path: Path) -> None:
    inventory, ledger, files, surfaces = _setup(tmp_path)
    now = datetime(2026, 8, 7, tzinfo=UTC)

    bundle = build_contract_bundle(
        scan_id="scan-1",
        inventory=inventory,
        status=ScanStatus.COMPLETED,
        terminal_reason=None,
        recipe={"profile": "local"},
        started_at=now,
        completed_at=now,
        ledger=ledger,
        file_coverage=files,
        surface_coverage=surfaces,
    )

    verify_contract_bundle(bundle)
    assert bundle.manifest.payload["coverageComplete"] is True
    assert bundle.findings.payload["findings"][0]["severity"] == "high"
    assert len(bundle.coverage.payload["surfaces"]) == 13


def test_partial_contract_is_self_describing(tmp_path: Path) -> None:
    inventory, ledger, _, surfaces = _setup(tmp_path)
    now = datetime(2026, 8, 7, tzinfo=UTC)
    files = FileCoverageSnapshot(
        (
            FileCoverage(
                "app.py",
                FileDisposition.NOT_REVIEWED,
                machine_reason="budget_exhausted",
                last_attempt_phase="discovery",
            ),
        )
    )

    bundle = build_contract_bundle(
        scan_id="scan-1",
        inventory=inventory,
        status=ScanStatus.COMPLETED_PARTIAL,
        terminal_reason="budget_exhausted",
        recipe={},
        started_at=now,
        completed_at=now,
        ledger=ledger,
        file_coverage=files,
        surface_coverage=surfaces,
    )

    assert bundle.coverage.payload["complete"] is False
    assert bundle.manifest.payload["unreviewedSummary"][0]["path"] == "app.py"


def test_complete_contract_rejects_unreviewed_files(tmp_path: Path) -> None:
    inventory, ledger, _, surfaces = _setup(tmp_path)
    now = datetime(2026, 8, 7, tzinfo=UTC)
    files = FileCoverageSnapshot(
        (
            FileCoverage(
                "app.py",
                FileDisposition.NOT_REVIEWED,
                machine_reason="phase_failed",
                last_attempt_phase="discovery",
            ),
        )
    )

    with pytest.raises(ContractError, match="failed or unreviewed"):
        build_contract_bundle(
            scan_id="scan-1",
            inventory=inventory,
            status=ScanStatus.COMPLETED,
            terminal_reason=None,
            recipe={},
            started_at=now,
            completed_at=now,
            ledger=ledger,
            file_coverage=files,
            surface_coverage=surfaces,
        )
