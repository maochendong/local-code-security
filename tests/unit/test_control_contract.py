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
from code_security.application.control_catalog import load_bundled_control_catalog
from code_security.application.control_projection import project_control_coverage
from code_security.contracts.canonical import canonical_bytes, canonical_sha256
from code_security.contracts.registry import ContractError
from code_security.contracts.resources import ResourceRegistry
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
    return load_bundled_control_catalog(ResourceRegistry())


def _applicability(
    catalog: ControlCatalog,
    *,
    applicable_profiles: frozenset[str] = frozenset(),
) -> ControlApplicabilitySnapshot:
    return ControlApplicabilitySnapshot(
        catalog.digest,
        tuple(
            ControlProfileDecision(
                profile_id=profile_id,
                applicable=profile_id in applicable_profiles,
                source=(
                    "operator_enabled"
                    if profile_id in applicable_profiles
                    else "operator_disabled"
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


def _control_snapshot(
    *,
    applicable_profiles: frozenset[str] = frozenset(),
) -> ControlCoverageSnapshot:
    catalog = _catalog()
    return project_control_coverage(
        catalog,
        _applicability(catalog, applicable_profiles=applicable_profiles),
        (),
        CandidateLedger("scan-1"),
        scan_id="scan-1",
    )


def _replace_assessment(
    snapshot: ControlCoverageSnapshot,
    assessment: ControlAssessment,
) -> ControlCoverageSnapshot:
    assessments = tuple(
        assessment if item.control_id == assessment.control_id else item
        for item in snapshot.assessments
    )
    return ControlCoverageSnapshot(
        snapshot.catalog,
        snapshot.applicability,
        assessments,
        ControlCoverageSummary.from_assessments(assessments),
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
            control_coverage=_control_snapshot(),
        )

    values = _contract_arguments(tmp_path / "wrong-digest")
    values["recipe"] = {"resources": {"controlCatalog": "f" * 64}}
    with pytest.raises(ContractError, match="bundled control catalog"):
        build_contract_bundle(
            **values,
            control_coverage=_control_snapshot(),
        )


def test_control_contract_rejects_unknown_finding_reference(tmp_path: Path) -> None:
    snapshot = _control_snapshot()
    assessment = replace(
        snapshot.by_control["AC-004"],
        disposition=ControlDisposition.VIOLATED,
        reason="reportable_finding_cross_references_control",
        finding_ids=("finding_" + "f" * 24,),
    )
    invalid = _replace_assessment(snapshot, assessment)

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
        control_coverage=_control_snapshot(),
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
    assert len(payload["assessments"]) == 110
    assert payload["assessments"][0]["controlId"] == "AC-001"
    assert payload["counts"] == {
        "total": 110,
        "byDisposition": {
            "met": 0,
            "violated": 0,
            "notApplicable": 110,
            "needsFollowUp": 0,
            "notAssessed": 0,
        },
        "byDomain": [
            {"domain": "access-control", "total": 20},
            {"domain": "api-security", "total": 12},
            {"domain": "data-protection", "total": 27},
            {"domain": "file-transfer", "total": 11},
            {"domain": "mobile-client", "total": 7},
            {"domain": "session-security", "total": 18},
            {"domain": "transaction-security", "total": 9},
            {"domain": "transport-security", "total": 6},
        ],
        "byMode": [
            {"assessmentMode": "hybrid", "total": 31},
            {"assessmentMode": "manual_evidence", "total": 23},
            {"assessmentMode": "model", "total": 56},
        ],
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
            control_coverage=_control_snapshot(
                applicable_profiles=frozenset({"access-control"})
            ),
        )


def test_control_contract_requires_every_catalog_control(tmp_path: Path) -> None:
    snapshot = _control_snapshot()
    missing = replace(
        snapshot,
        assessments=snapshot.assessments[:-1],
        summary=ControlCoverageSummary.from_assessments(snapshot.assessments[:-1]),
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
                candidate_ids=("candidate_" + "f" * 24,),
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
    invalid = _replace_assessment(
        original,
        replace(
            assessment,
            disposition=ControlDisposition.NEEDS_FOLLOW_UP,
            reason="insufficient_or_conflicting_evidence",
        ),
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


def _valid_control_bundle(tmp_path: Path):
    return build_contract_bundle(
        **_contract_arguments(tmp_path),
        control_coverage=_control_snapshot(),
    )


def test_builder_rejects_nonbundled_control_catalog(tmp_path: Path) -> None:
    snapshot = _control_snapshot()
    forged_catalog = replace(snapshot.catalog, digest="f" * 64)
    forged_applicability = replace(snapshot.applicability, catalog_digest="f" * 64)
    forged_snapshot = ControlCoverageSnapshot(
        forged_catalog,
        forged_applicability,
        snapshot.assessments,
        snapshot.summary,
    )
    values = _contract_arguments(tmp_path)
    values["recipe"] = {"resources": {"controlCatalog": "f" * 64}}

    with pytest.raises(ContractError, match="bundled control catalog"):
        build_contract_bundle(**values, control_coverage=forged_snapshot)


def test_verifier_rejects_bundled_digest_with_only_one_assessment(
    tmp_path: Path,
) -> None:
    bundle = _valid_control_bundle(tmp_path)
    assert bundle.control_coverage is not None
    payload = deepcopy(bundle.control_coverage.payload)
    payload["assessments"] = [payload["assessments"][0]]
    payload["counts"] = {
        "total": 1,
        "byDisposition": {
            "met": 0,
            "violated": 0,
            "notApplicable": 1,
            "needsFollowUp": 0,
            "notAssessed": 0,
        },
        "byDomain": [{"domain": "access-control", "total": 1}],
        "byMode": [{"assessmentMode": "hybrid", "total": 1}],
    }

    with pytest.raises(ContractError, match="110 bundled controls"):
        verify_contract_bundle(
            replace(
                bundle,
                control_coverage=_rebuild(bundle.control_coverage, payload),
            )
        )


def test_external_verifier_rejects_unknown_control_finding_reference(
    tmp_path: Path,
) -> None:
    bundle = _valid_control_bundle(tmp_path)
    assert bundle.control_coverage is not None
    payload = deepcopy(bundle.control_coverage.payload)
    assessment = next(
        item for item in payload["assessments"] if item["controlId"] == "AC-004"
    )
    assessment["disposition"] = "violated"
    assessment["reason"] = "reportable_finding_cross_references_control"
    assessment["findingIds"] = ["finding_" + "f" * 24]
    payload["counts"]["byDisposition"]["notApplicable"] -= 1
    payload["counts"]["byDisposition"]["violated"] += 1

    with pytest.raises(ContractError, match="unknown finding"):
        verify_contract_bundle(
            replace(
                bundle,
                control_coverage=_rebuild(bundle.control_coverage, payload),
            )
        )


def test_external_verifier_restricts_not_assessed_to_manual_controls(
    tmp_path: Path,
) -> None:
    bundle = _valid_control_bundle(tmp_path)
    assert bundle.control_coverage is not None
    payload = deepcopy(bundle.control_coverage.payload)
    assessment = next(
        item for item in payload["assessments"] if item["controlId"] == "AC-001"
    )
    assessment["disposition"] = "not_assessed"
    assessment["reason"] = "manual_evidence_required"
    payload["counts"]["byDisposition"]["notApplicable"] -= 1
    payload["counts"]["byDisposition"]["notAssessed"] += 1

    with pytest.raises(ContractError, match=r"not_assessed.*manual"):
        verify_contract_bundle(
            replace(
                bundle,
                control_coverage=_rebuild(bundle.control_coverage, payload),
            )
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [("domain", "api-security"), ("assessmentMode", "model")],
)
def test_external_verifier_rejects_control_metadata_drift(
    tmp_path: Path,
    field: str,
    value: str,
) -> None:
    bundle = _valid_control_bundle(tmp_path)
    assert bundle.control_coverage is not None
    payload = deepcopy(bundle.control_coverage.payload)
    assessment = next(
        item for item in payload["assessments"] if item["controlId"] == "AC-001"
    )
    assessment[field] = value

    with pytest.raises(ContractError, match="metadata disagrees"):
        verify_contract_bundle(
            replace(
                bundle,
                control_coverage=_rebuild(bundle.control_coverage, payload),
            )
        )


def test_external_verifier_allows_shared_and_unrelated_findings(tmp_path: Path) -> None:
    bundle = _valid_control_bundle(tmp_path)
    assert bundle.control_coverage is not None
    linked_id = "finding_" + "a" * 24
    unrelated_id = "finding_" + "b" * 24
    findings_payload = deepcopy(bundle.findings.payload)
    findings_payload["findings"] = [
        _external_finding(linked_id, "a"),
        _external_finding(unrelated_id, "b"),
    ]
    control_payload = deepcopy(bundle.control_coverage.payload)
    for control_id in ("AC-001", "AC-002"):
        assessment = next(
            item
            for item in control_payload["assessments"]
            if item["controlId"] == control_id
        )
        assessment["disposition"] = "violated"
        assessment["reason"] = "reportable_finding_cross_references_control"
        assessment["findingIds"] = [linked_id]
    control_payload["counts"]["byDisposition"]["notApplicable"] -= 2
    control_payload["counts"]["byDisposition"]["violated"] += 2

    verify_contract_bundle(
        replace(
            bundle,
            findings=_rebuild(bundle.findings, findings_payload),
            control_coverage=_rebuild(bundle.control_coverage, control_payload),
        )
    )


def _external_finding(finding_id: str, suffix: str) -> dict[str, Any]:
    return {
        "findingId": finding_id,
        "occurrenceId": "occurrence_" + suffix * 24,
        "fingerprint": "finding:v1:" + suffix * 64,
        "title": f"External finding {suffix}",
        "familyId": "broken-access-control",
        "severity": "high",
        "confidence": 0.9,
        "summary": "Evidence-backed external finding.",
        "locations": [{"path": "app.py"}],
        "attackPath": {},
    }


def test_verifier_rejects_unknown_profile_even_with_matching_digest(
    tmp_path: Path,
) -> None:
    values = _contract_arguments(tmp_path)
    bundle = build_contract_bundle(
        **values,
        control_coverage=_control_snapshot(),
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
        control_coverage=_control_snapshot(),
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
