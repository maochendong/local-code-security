from __future__ import annotations

import hashlib

import pytest

from code_security.application.control_catalog import load_bundled_control_catalog
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.resources import ResourceRegistry
from code_security.domain.controls import (
    AUTOMATED_CONTROL_PROFILES,
    ControlApplicabilitySnapshot,
    ControlAssessment,
    ControlAssessmentMode,
    ControlCatalog,
    ControlCatalogError,
    ControlCoverageSnapshot,
    ControlCoverageSummary,
    ControlDisposition,
    ControlInvariantError,
    ControlProfileDecision,
)


def _catalog_mapping(
    *,
    control_id: str = "AC-001",
    mode: str = "model",
    profiles: list[str] | None = None,
) -> dict[str, object]:
    return {
        "version": "security-controls-v1",
        "controls": [
            {
                "controlId": control_id,
                "title": "Permission control",
                "objective": "Internal systems enforce permissions.",
                "domain": "access-control",
                "profileIds": profiles or ["access-control"],
                "assessmentMode": mode,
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


def test_bundled_catalog_has_stable_unique_ids() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())

    assert catalog.version == "security-controls-v1"
    assert tuple(catalog.by_id) == tuple(sorted(catalog.by_id))
    assert len(catalog.by_id) == 110
    assert len(catalog.by_id) == len(set(catalog.by_id))
    assert catalog.digest == hashlib.sha256(canonical_bytes(catalog.to_mapping())).hexdigest()
    assert {control.control_id.split("-", maxsplit=1)[0] for control in catalog.controls} == {
        "AC",
        "SE",
        "API",
        "TX",
        "DP",
        "FS",
        "TR",
        "MB",
    }


def test_automatic_control_cannot_use_manual_profile_only() -> None:
    value = _catalog_mapping(
        control_id="AC-001",
        mode="model",
        profiles=["mobile-client"],
    )

    with pytest.raises(ControlCatalogError, match="automated profile"):
        ControlCatalog.from_mapping(value)


def test_catalog_rejects_unknown_fields_and_unsorted_ids() -> None:
    unknown = _catalog_mapping()
    first = unknown["controls"]
    assert isinstance(first, list) and isinstance(first[0], dict)
    first[0]["modelDisposition"] = "met"
    with pytest.raises(ControlCatalogError, match="exact keys"):
        ControlCatalog.from_mapping(unknown)

    unsorted = _catalog_mapping(control_id="AC-002")
    controls = unsorted["controls"]
    assert isinstance(controls, list)
    controls.append(_catalog_mapping(control_id="AC-001")["controls"][0])  # type: ignore[index]
    with pytest.raises(ControlCatalogError, match="sorted"):
        ControlCatalog.from_mapping(unsorted)


def test_control_id_prefix_must_match_its_frozen_domain() -> None:
    value = _catalog_mapping()
    controls = value["controls"]
    assert isinstance(controls, list) and isinstance(controls[0], dict)
    controls[0]["domain"] = "mobile-client"

    with pytest.raises(ControlCatalogError, match=r"prefix.*domain"):
        ControlCatalog.from_mapping(value)


def test_bundled_catalog_modes_and_profiles_match_automation_boundary() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())

    for control in catalog.controls:
        assert control.positive_evidence
        assert control.violation_evidence
        assert control.source_references
        if control.assessment_mode.value != "manual_evidence":
            assert set(control.profile_ids) & AUTOMATED_CONTROL_PROFILES

    assert catalog.by_id["AC-007"].assessment_mode.value == "manual_evidence"
    assert catalog.by_id["TX-003"].assessment_mode.value == "manual_evidence"
    assert catalog.by_id["TR-004"].assessment_mode.value == "manual_evidence"
    assert catalog.by_id["MB-007"].assessment_mode.value == "manual_evidence"

    expected_ids = {
        *(f"AC-{index:03d}" for index in range(1, 21)),
        *(f"API-{index:03d}" for index in range(1, 13)),
        *(f"DP-{index:03d}" for index in range(1, 28)),
        *(f"FS-{index:03d}" for index in range(1, 12)),
        *(f"MB-{index:03d}" for index in range(1, 8)),
        *(f"SE-{index:03d}" for index in range(1, 19)),
        *(f"TR-{index:03d}" for index in range(1, 7)),
        *(f"TX-{index:03d}" for index in range(1, 10)),
    }
    assert set(catalog.by_id) == expected_ids

    manual_ids = {
        "AC-007",
        "AC-008",
        "AC-011",
        "AC-017",
        "AC-018",
        "DP-004",
        "DP-026",
        "DP-027",
        "TR-004",
        *(f"TX-{index:03d}" for index in range(3, 10)),
        *(f"MB-{index:03d}" for index in range(1, 8)),
    }
    hybrid_ids = {
        "AC-001",
        "AC-003",
        "AC-004",
        "AC-005",
        "AC-006",
        "AC-010",
        "AC-014",
        "AC-015",
        "API-003",
        "API-004",
        "API-005",
        "API-006",
        "API-011",
        "DP-003",
        "DP-007",
        "DP-025",
        "FS-002",
        "FS-004",
        "FS-005",
        "FS-006",
        "FS-008",
        "FS-010",
        "SE-002",
        "SE-004",
        "SE-006",
        "SE-012",
        "SE-013",
        "SE-016",
        "TR-005",
        "TR-006",
        "TX-001",
    }
    assert {
        item.control_id
        for item in catalog.controls
        if item.assessment_mode is ControlAssessmentMode.MANUAL_EVIDENCE
    } == manual_ids
    assert {
        item.control_id
        for item in catalog.controls
        if item.assessment_mode is ControlAssessmentMode.HYBRID
    } == hybrid_ids


def test_control_snapshot_rejects_automatic_not_assessed_and_wrong_summary() -> None:
    catalog = ControlCatalog.from_mapping(_catalog_mapping())
    decisions = tuple(
        ControlProfileDecision(
            profile_id=profile_id,
            applicable=profile_id == "access-control",
            source="operator_enabled" if profile_id == "access-control" else "not_detected",
            evidence_reference="test:profile-decision",
            evidence_digest="a" * 64,
            may_prove_not_applicable=True,
        )
        for profile_id in (
            "access-control",
            "browser-session",
            "data-privacy",
            "file-exchange",
            "high-risk-transaction",
            "mobile-client",
            "transport-security",
            "web-api",
        )
    )
    applicability = ControlApplicabilitySnapshot(catalog.digest, decisions)
    assessment = ControlAssessment(
        control_id="AC-001",
        disposition=ControlDisposition.NOT_ASSESSED,
        reason="missing manual evidence",
    )
    summary = ControlCoverageSummary.from_assessments((assessment,))

    with pytest.raises(ControlInvariantError, match="manual_evidence"):
        ControlCoverageSnapshot(catalog, applicability, (assessment,), summary)

    valid = ControlAssessment(
        control_id="AC-001",
        disposition=ControlDisposition.NEEDS_FOLLOW_UP,
        reason="insufficient positive evidence",
    )
    with pytest.raises(ControlInvariantError, match="summary"):
        ControlCoverageSnapshot(
            catalog,
            applicability,
            (valid,),
            ControlCoverageSummary(1, 1, 0, 0, 0, 0),
        )
