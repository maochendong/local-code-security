from __future__ import annotations

import hashlib
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.chunks import build_chunk_index
from code_security.adapters.inventory import build_inventory
from code_security.application.candidates import (
    CandidateLedger,
    CandidateValidation,
    ValidationDisposition,
    canonicalize_model_candidates,
)
from code_security.application.contracts import (
    ContractBundle,
    ContractDocument,
    _surface_payload,
    _verify_cross_references,
    build_contract_bundle,
    verify_contract_bundle,
)
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import ContractError
from code_security.domain import (
    BASELINE_RISK_SURFACES,
    CoverageDisposition,
    CoverageSnapshot,
    FileCoverage,
    FileCoverageSnapshot,
    FileDisposition,
    ScanStatus,
    SurfaceCoverage,
)


def _inputs(tmp_path: Path) -> dict[str, Any]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n",
        encoding="utf-8",
    )
    inventory = build_inventory(repo)
    files = FileCoverageSnapshot((FileCoverage("app.py", FileDisposition.REVIEWED),))
    surfaces = CoverageSnapshot(
        tuple(
            SurfaceCoverage(
                surface,
                CoverageDisposition.REVIEWED,
                reason="predefined surface reviewed",
            )
            for surface in BASELINE_RISK_SURFACES
        )
    )
    now = datetime(2026, 8, 7, tzinfo=UTC)
    return {
        "scan_id": "scan-edge",
        "inventory": inventory,
        "status": ScanStatus.COMPLETED,
        "terminal_reason": None,
        "recipe": {},
        "started_at": now,
        "completed_at": now,
        "ledger": CandidateLedger("scan-edge"),
        "file_coverage": files,
        "surface_coverage": surfaces,
    }


def _bundle(tmp_path: Path) -> tuple[dict[str, Any], ContractBundle]:
    values = _inputs(tmp_path)
    return values, build_contract_bundle(**values)


def _rebuild(document: ContractDocument, **changes: Any) -> ContractDocument:
    payload = {**document.payload, **changes}
    content = canonical_bytes(payload)
    return ContractDocument(
        document.name,
        payload,
        content,
        hashlib.sha256(content).hexdigest(),
    )


@pytest.mark.parametrize(
    ("status", "terminal_reason", "message"),
    (
        (ScanStatus.RUNNING, None, "require a completed scan status"),
        (ScanStatus.COMPLETED, "failed", "cannot have a terminal reason"),
        (ScanStatus.COMPLETED_PARTIAL, None, "requires a terminal reason"),
        (ScanStatus.COMPLETED_PARTIAL, "   ", "requires a terminal reason"),
    ),
)
def test_builder_rejects_incoherent_terminal_state(
    tmp_path: Path,
    status: ScanStatus,
    terminal_reason: str | None,
    message: str,
) -> None:
    values = _inputs(tmp_path)
    values.update(status=status, terminal_reason=terminal_reason)

    with pytest.raises(ContractError, match=message):
        build_contract_bundle(**values)


def test_builder_rejects_naive_or_reversed_timestamps(tmp_path: Path) -> None:
    values = _inputs(tmp_path)
    values["started_at"] = datetime(2026, 8, 7)
    with pytest.raises(ContractError, match="timezone-aware"):
        build_contract_bundle(**values)

    values = _inputs(tmp_path / "second")
    values["completed_at"] = values["started_at"] - timedelta(seconds=1)
    with pytest.raises(ContractError, match="cannot precede"):
        build_contract_bundle(**values)


def test_builder_rejects_inventory_mismatch_and_pending_files(tmp_path: Path) -> None:
    values = _inputs(tmp_path)
    values["file_coverage"] = FileCoverageSnapshot(())
    with pytest.raises(ContractError, match="exactly match"):
        build_contract_bundle(**values)

    values = _inputs(tmp_path / "second")
    values["file_coverage"] = FileCoverageSnapshot((FileCoverage("app.py"),))
    with pytest.raises(ContractError, match="cannot contain pending"):
        build_contract_bundle(**values)


def _add_candidate(values: dict[str, Any], *, weak: bool = False) -> None:
    inventory = values["inventory"]
    chunks = build_chunk_index(inventory.root, inventory)
    taxonomy = "unknown" if weak else "http-query"
    result = canonicalize_model_candidates(
        {
            "candidates": [
                {
                    "title": "SQL injection",
                    "familyId": "sql-injection",
                    "cwe": ["CWE-89"],
                    "sourceBoundaryKind": taxonomy,
                    "controlKind": "unknown" if weak else "parameterization",
                    "sinkKind": "unknown" if weak else "sql-execute",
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
            ]
        },
        scan_id="scan-edge",
        origin_source_id="structured:edge",
        inventory=inventory,
        chunks=chunks,
        ledger=values["ledger"],
    )
    assert not result.rejected


def test_builder_requires_final_validation_for_every_candidate(tmp_path: Path) -> None:
    values = _inputs(tmp_path)
    _add_candidate(values)

    with pytest.raises(ContractError, match="lacks a final validation"):
        build_contract_bundle(**values)


def test_builder_rejects_weak_or_incomplete_reportable_candidates(tmp_path: Path) -> None:
    values = _inputs(tmp_path)
    _add_candidate(values, weak=True)
    weak_candidate = values["ledger"].candidates[0]
    values["ledger"].apply_validation(
        weak_candidate.candidate_id,
        CandidateValidation(ValidationDisposition.REPORTABLE, 0.9, "plausible"),
    )
    with pytest.raises(ContractError, match="lacks a strong identity"):
        build_contract_bundle(**values)

    values = _inputs(tmp_path / "second")
    _add_candidate(values)
    strong_candidate = values["ledger"].candidates[0]
    values["ledger"].apply_validation(
        strong_candidate.candidate_id,
        CandidateValidation(ValidationDisposition.REPORTABLE, 0.9, "confirmed"),
    )
    with pytest.raises(ContractError, match="validated attack path"):
        build_contract_bundle(**values)


def test_bundle_verifier_detects_content_digest_and_identity_tampering(
    tmp_path: Path,
) -> None:
    _, bundle = _bundle(tmp_path)

    noncanonical = replace(
        bundle,
        manifest=replace(bundle.manifest, content=b"{}"),
    )
    with pytest.raises(ContractError, match="not canonical JSON"):
        verify_contract_bundle(noncanonical)

    bad_digest = replace(
        bundle,
        manifest=replace(bundle.manifest, sha256="0" * 64),
    )
    with pytest.raises(ContractError, match="digest mismatch"):
        verify_contract_bundle(bad_digest)

    disagreement = replace(
        bundle,
        manifest=_rebuild(bundle.manifest, scanId="different-scan"),
    )
    with pytest.raises(ContractError, match="documents disagree"):
        verify_contract_bundle(disagreement)


def test_cross_reference_verifier_rejects_all_host_integrity_violations(
    tmp_path: Path,
) -> None:
    values, bundle = _bundle(tmp_path)
    inventory = values["inventory"]
    ledger = values["ledger"]

    findings = deepcopy(bundle.findings.payload)
    finding = {"fingerprint": "finding:v1:same", "locations": []}
    findings["findings"] = [finding, finding]
    with pytest.raises(ContractError, match="duplicate fingerprint"):
        _verify_cross_references(
            inventory, ledger, findings, bundle.coverage.payload, ScanStatus.COMPLETED
        )

    findings = deepcopy(bundle.findings.payload)
    findings["findings"] = [
        {"fingerprint": "finding:v1:outside", "locations": [{"path": "other.py"}]}
    ]
    with pytest.raises(ContractError, match="outside inventory"):
        _verify_cross_references(
            inventory, ledger, findings, bundle.coverage.payload, ScanStatus.COMPLETED
        )

    coverage = deepcopy(bundle.coverage.payload)
    coverage["surfaces"] = coverage["surfaces"][:-1]
    with pytest.raises(ContractError, match="each baseline surface"):
        _verify_cross_references(
            inventory, ledger, bundle.findings.payload, coverage, ScanStatus.COMPLETED
        )

    coverage = deepcopy(bundle.coverage.payload)
    coverage["surfaces"][0]["candidateIds"] = ["candidate_unknown"]
    with pytest.raises(ContractError, match="unknown candidate"):
        _verify_cross_references(
            inventory, ledger, bundle.findings.payload, coverage, ScanStatus.COMPLETED
        )

    coverage = deepcopy(bundle.coverage.payload)
    coverage["complete"] = False
    with pytest.raises(ContractError, match="completeness disagrees"):
        _verify_cross_references(
            inventory, ledger, bundle.findings.payload, coverage, ScanStatus.COMPLETED
        )


def test_surface_payload_rejects_open_baseline_surface() -> None:
    with pytest.raises(ContractError, match="surface remains open"):
        _surface_payload(SurfaceCoverage(BASELINE_RISK_SURFACES[0]))
