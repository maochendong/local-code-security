from __future__ import annotations

import hashlib
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.inventory import build_inventory
from code_security.application.candidates import CandidateLedger
from code_security.application.contracts import (
    ContractDocument,
    build_contract_bundle,
    verify_contract_bundle,
)
from code_security.application.control_assessment import (
    ControlEvidenceLocation,
    ControlObservation,
    ControlObservationKind,
)
from code_security.application.control_projection import project_control_coverage
from code_security.contracts.canonical import canonical_bytes, canonical_sha256
from code_security.contracts.registry import ContractError
from code_security.domain import (
    BASELINE_RISK_SURFACES,
    CONTROL_PROFILES,
    ControlApplicabilitySnapshot,
    ControlAssessment,
    ControlCoverageSnapshot,
    ControlCoverageSummary,
    ControlDisposition,
    ControlProfileDecision,
    CoverageDisposition,
    CoverageSnapshot,
    FileCoverage,
    FileCoverageSnapshot,
    FileDisposition,
    ScanStatus,
    SurfaceCoverage,
)
from code_security.domain.controls import ControlCatalog


def _catalog() -> ControlCatalog:
    return ControlCatalog.from_mapping(
        {
            "version": "security-controls-v1",
            "controls": [
                {
                    "controlId": "AC-004",
                    "title": "Server-side authorization",
                    "objective": "Protected actions enforce authorization on the server.",
                    "domain": "access-control",
                    "profileIds": ["access-control"],
                    "assessmentMode": "model",
                    "evidenceRequirements": {
                        "positive": ["A server-side authorization decision."],
                        "violation": ["A protected action without authorization."],
                    },
                    "familyIds": ["broken-access-control"],
                    "cwe": ["CWE-862"],
                    "detectorRuleIds": [],
                    "sourceReferences": ["IMG_0676.PNG:18-47"],
                }
            ],
        }
    )


def _applicability(catalog: ControlCatalog) -> ControlApplicabilitySnapshot:
    return ControlApplicabilitySnapshot(
        catalog.digest,
        tuple(
            ControlProfileDecision(
                profile_id=profile_id,
                applicable=profile_id == "access-control",
                source=(
                    "operator_enabled"
                    if profile_id == "access-control"
                    else "not_detected"
                ),
                evidence_reference=f"test:{profile_id}",
                evidence_digest="a" * 64,
                may_prove_not_applicable=True,
            )
            for profile_id in CONTROL_PROFILES
        ),
    )


def _contract_arguments(tmp_path: Path) -> dict[str, Any]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    inventory = build_inventory(repo)
    now = datetime(2026, 8, 30, tzinfo=UTC)
    return {
        "scan_id": "scan-1",
        "inventory": inventory,
        "status": ScanStatus.COMPLETED,
        "terminal_reason": None,
        "recipe": {"resources": {"controlCatalog": _catalog().digest}},
        "started_at": now,
        "completed_at": now,
        "ledger": CandidateLedger("scan-1"),
        "file_coverage": FileCoverageSnapshot(
            tuple(
                FileCoverage(item.path, FileDisposition.REVIEWED)
                for item in inventory.files
            )
        ),
        "surface_coverage": CoverageSnapshot(
            tuple(
                SurfaceCoverage(
                    surface,
                    CoverageDisposition.REVIEWED,
                    reason="predefined surface reviewed",
                )
                for surface in BASELINE_RISK_SURFACES
            )
        ),
    }


def _control_snapshot(*, complete: bool = False) -> ControlCoverageSnapshot:
    catalog = _catalog()
    observations = (
        (
            ControlObservation(
                observation_id="control-observation:" + "b" * 64,
                control_id="AC-004",
                kind=ControlObservationKind.POSITIVE,
                rationale="Server-side authorization guard verified.",
                locations=(
                    ControlEvidenceLocation(
                        path="app.py",
                        start_line=1,
                        end_line=1,
                        role="root_control",
                        digest="c" * 64,
                    ),
                ),
                task_id="control-pack:test",
                candidate_id=None,
                accepted=True,
            ),
        )
        if complete
        else ()
    )
    return project_control_coverage(
        catalog,
        _applicability(catalog),
        observations,
        CandidateLedger("scan-1"),
        scan_id="scan-1",
    )


def test_legacy_three_document_bundle_still_verifies(tmp_path: Path) -> None:
    values = _contract_arguments(tmp_path)
    values["recipe"] = {"profile": "legacy"}
    bundle = build_contract_bundle(**values, control_coverage=None)

    verify_contract_bundle(bundle)

    assert bundle.control_coverage is None
    assert tuple(document.name for document in bundle.documents) == (
        "manifest.json",
        "findings.json",
        "coverage.json",
    )


def test_control_catalog_marker_and_contract_must_be_present_together(
    tmp_path: Path,
) -> None:
    with pytest.raises(ContractError, match="requires a control-coverage"):
        build_contract_bundle(
            **_contract_arguments(tmp_path),
            control_coverage=None,
        )

    values = _contract_arguments(tmp_path / "missing-marker")
    values["recipe"] = {}
    with pytest.raises(ContractError, match="requires a control-catalog recipe marker"):
        build_contract_bundle(
            **values,
            control_coverage=_control_snapshot(complete=True),
        )

    values = _contract_arguments(tmp_path / "wrong-digest")
    values["recipe"] = {"resources": {"controlCatalog": "f" * 64}}
    with pytest.raises(ContractError, match="digest disagrees"):
        build_contract_bundle(
            **values,
            control_coverage=_control_snapshot(complete=True),
        )


def test_control_contract_rejects_unknown_finding_reference(tmp_path: Path) -> None:
    snapshot = _control_snapshot()
    assessment = ControlAssessment(
        control_id="AC-004",
        disposition=ControlDisposition.VIOLATED,
        reason="reportable_finding_cross_references_control",
        finding_ids=("finding_missing",),
    )
    invalid = ControlCoverageSnapshot(
        snapshot.catalog,
        snapshot.applicability,
        (assessment,),
        ControlCoverageSummary.from_assessments((assessment,)),
    )

    with pytest.raises(ContractError, match="unknown finding"):
        build_contract_bundle(
            **_contract_arguments(tmp_path),
            control_coverage=invalid,
        )


def test_new_bundle_contains_strict_control_identity_and_exact_counts(
    tmp_path: Path,
) -> None:
    values = _contract_arguments(tmp_path)
    values.update(
        status=ScanStatus.COMPLETED_PARTIAL,
        terminal_reason="vulnerability_coverage_partial",
    )

    bundle = build_contract_bundle(
        **values,
        control_coverage=_control_snapshot(complete=True),
    )
    verify_contract_bundle(bundle)

    assert bundle.control_coverage is not None
    payload = bundle.control_coverage.payload
    assert payload["schemaVersion"] == "control-coverage-v1"
    assert payload["scanStatus"] == "completed_partial"
    assert payload["terminalReason"] == "vulnerability_coverage_partial"
    assert payload["catalogDigest"] == _catalog().digest
    assert len(payload["applicabilityDigest"]) == 64
    assert payload["controlCoverageComplete"] is True
    assert [item["profileId"] for item in payload["profiles"]] == list(
        CONTROL_PROFILES
    )
    assert payload["assessments"][0]["controlId"] == "AC-004"
    assert payload["counts"] == {
        "total": 1,
        "byDisposition": {
            "met": 1,
            "violated": 0,
            "notApplicable": 0,
            "needsFollowUp": 0,
            "notAssessed": 0,
        },
        "byDomain": [{"domain": "access-control", "total": 1}],
        "byMode": [{"assessmentMode": "model", "total": 1}],
    }
    assert tuple(document.name for document in bundle.documents)[-1] == (
        "control-coverage.json"
    )


def test_complete_scan_rejects_incomplete_automatic_control_coverage(
    tmp_path: Path,
) -> None:
    with pytest.raises(ContractError, match="automatic control coverage"):
        build_contract_bundle(
            **_contract_arguments(tmp_path),
            control_coverage=_control_snapshot(),
        )


def test_control_contract_requires_every_catalog_control(tmp_path: Path) -> None:
    snapshot = _control_snapshot()
    missing = replace(
        snapshot,
        assessments=(),
        summary=ControlCoverageSummary.from_assessments(()),
    )

    with pytest.raises(ContractError, match="every catalog control"):
        build_contract_bundle(
            **_contract_arguments(tmp_path),
            control_coverage=missing,
        )


@pytest.mark.parametrize(
    ("assessment", "message"),
    [
        (
            ControlAssessment(
                control_id="AC-004",
                disposition=ControlDisposition.NEEDS_FOLLOW_UP,
                reason="insufficient_or_conflicting_evidence",
                observation_ids=("observation_missing",),
            ),
            "unknown observation",
        ),
        (
            ControlAssessment(
                control_id="AC-004",
                disposition=ControlDisposition.NEEDS_FOLLOW_UP,
                reason="insufficient_or_conflicting_evidence",
                candidate_ids=("candidate_missing",),
            ),
            "unknown candidate",
        ),
    ],
)
def test_control_contract_rejects_unknown_observation_and_candidate_references(
    tmp_path: Path,
    assessment: ControlAssessment,
    message: str,
) -> None:
    original = _control_snapshot()
    invalid = ControlCoverageSnapshot(
        original.catalog,
        original.applicability,
        (assessment,),
        ControlCoverageSummary.from_assessments((assessment,)),
    )
    values = _contract_arguments(tmp_path)
    values.update(
        status=ScanStatus.COMPLETED_PARTIAL,
        terminal_reason="control_follow_up_required",
    )

    with pytest.raises(ContractError, match=message):
        build_contract_bundle(**values, control_coverage=invalid)


def _rebuild(document: ContractDocument, payload: dict[str, Any]) -> ContractDocument:
    content = canonical_bytes(payload)
    return ContractDocument(
        document.name,
        payload,
        content,
        hashlib.sha256(content).hexdigest(),
    )


def test_verifier_rejects_unknown_profile_even_with_matching_digest(
    tmp_path: Path,
) -> None:
    values = _contract_arguments(tmp_path)
    bundle = build_contract_bundle(
        **values,
        control_coverage=_control_snapshot(complete=True),
    )
    assert bundle.control_coverage is not None
    payload = deepcopy(bundle.control_coverage.payload)
    payload["profiles"][0]["profileId"] = "unknown-profile"
    payload["applicabilityDigest"] = canonical_sha256(payload["profiles"])
    tampered = replace(
        bundle,
        control_coverage=_rebuild(bundle.control_coverage, payload),
    )

    with pytest.raises(ContractError, match="control-coverage-v1"):
        verify_contract_bundle(tampered)


def test_verifier_uses_document_names_and_rejects_unknown_mapping(
    tmp_path: Path,
) -> None:
    values = _contract_arguments(tmp_path)
    values["recipe"] = {}
    bundle = build_contract_bundle(**values)
    renamed = replace(bundle.manifest, name="unexpected.json")

    with pytest.raises(ContractError, match="unknown, duplicate, or missing"):
        verify_contract_bundle(replace(bundle, manifest=renamed))


def test_verifier_enforces_control_recipe_marker_cross_document_invariant(
    tmp_path: Path,
) -> None:
    values = _contract_arguments(tmp_path)
    new_bundle = build_contract_bundle(
        **values,
        control_coverage=_control_snapshot(complete=True),
    )

    with pytest.raises(ContractError, match="present together"):
        verify_contract_bundle(replace(new_bundle, control_coverage=None))

    assert new_bundle.control_coverage is not None
    manifest_without_marker = deepcopy(new_bundle.manifest.payload)
    manifest_without_marker["recipe"] = {}
    with pytest.raises(ContractError, match="present together"):
        verify_contract_bundle(
            replace(
                new_bundle,
                manifest=_rebuild(new_bundle.manifest, manifest_without_marker),
            )
        )

    manifest_wrong_digest = deepcopy(new_bundle.manifest.payload)
    manifest_wrong_digest["recipe"]["resources"]["controlCatalog"] = "f" * 64
    with pytest.raises(ContractError, match="digest disagrees"):
        verify_contract_bundle(
            replace(
                new_bundle,
                manifest=_rebuild(new_bundle.manifest, manifest_wrong_digest),
            )
        )

    manifest_uppercase_digest = deepcopy(new_bundle.manifest.payload)
    manifest_uppercase_digest["recipe"]["resources"]["controlCatalog"] = "A" * 64
    with pytest.raises(ContractError, match="lowercase SHA-256"):
        verify_contract_bundle(
            replace(
                new_bundle,
                manifest=_rebuild(new_bundle.manifest, manifest_uppercase_digest),
            )
        )
