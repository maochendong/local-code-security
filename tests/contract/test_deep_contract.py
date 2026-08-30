from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from code_security.adapters.inventory import build_inventory
from code_security.application.candidates import CandidateLedger
from code_security.application.contracts import build_contract_bundle, verify_contract_bundle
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


def test_deep_partial_contract_preserves_follow_up_surfaces_and_mode(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    inventory = build_inventory(repo)
    file_coverage = FileCoverageSnapshot(
        (FileCoverage("app.py", FileDisposition.REVIEWED),)
    )
    surface_coverage = CoverageSnapshot(
        tuple(
            SurfaceCoverage(
                surface,
                CoverageDisposition.NEEDS_FOLLOW_UP,
                reason="deep_discovery_capped",
            )
            for surface in BASELINE_RISK_SURFACES
        )
    )
    now = datetime(2026, 8, 29, tzinfo=UTC)

    bundle = build_contract_bundle(
        scan_id="scan-deep",
        inventory=inventory,
        status=ScanStatus.COMPLETED_PARTIAL,
        terminal_reason="deep_discovery_capped",
        recipe={},
        started_at=now,
        completed_at=now,
        ledger=CandidateLedger("scan-deep"),
        file_coverage=file_coverage,
        surface_coverage=surface_coverage,
        mode="deep",
    )

    verify_contract_bundle(bundle)
    assert bundle.manifest.payload["mode"] == "deep"
    assert bundle.manifest.payload["coverageComplete"] is False
    assert {
        item["disposition"] for item in bundle.coverage.payload["surfaces"]
    } == {"needs_follow_up"}
