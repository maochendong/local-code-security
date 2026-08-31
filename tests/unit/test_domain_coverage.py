from __future__ import annotations

from dataclasses import asdict, replace

import pytest

from code_security.domain.coverage import (
    BASELINE_RISK_SURFACES,
    CoverageDisposition,
    CoverageEvidence,
    CoverageEvidenceKind,
    CoverageSnapshot,
    FileCoverage,
    FileCoverageSnapshot,
    FileDisposition,
    PartialContractPreconditions,
    PartialSealViolation,
    RiskSurface,
    SupplementalOpenQuestion,
    SurfaceCoverage,
)
from code_security.domain.errors import CoverageInvariantError, PartialContractNotSealable
from code_security.domain.models import sha256_text
from code_security.domain.states import ScanPhase


def sealable_preconditions() -> PartialContractPreconditions:
    return PartialContractPreconditions(
        snapshot_sealed=True,
        inventory_sealed=True,
        in_flight_work=0,
        unabandoned_staged_submissions=0,
        pending_files=0,
        accepted_candidates_without_final_validation=0,
        reportable_candidates_without_attack_path=0,
        incomplete_candidates_not_deferred=0,
        open_baseline_surfaces=0,
        findings_without_complete_evidence=0,
        partial_reason_present=True,
        unreviewed_scope_recorded=True,
        schemas_valid=True,
        digests_valid=True,
        user_cancel_committed=False,
    )


def test_initial_coverage_instantiates_exactly_13_baseline_surfaces() -> None:
    coverage = CoverageSnapshot.initial()
    assert len(BASELINE_RISK_SURFACES) == 13
    assert tuple(item.surface for item in coverage.surfaces) == BASELINE_RISK_SURFACES
    assert coverage.unresolved == BASELINE_RISK_SURFACES
    assert not coverage.is_complete


def test_coverage_closes_only_after_every_baseline_surface_is_final() -> None:
    coverage = CoverageSnapshot.initial()
    for surface in BASELINE_RISK_SURFACES:
        coverage = coverage.with_surface(
            SurfaceCoverage(surface, CoverageDisposition.REVIEWED, reason="reviewed")
        )
    assert coverage.is_complete
    coverage.require_complete()


def test_needs_follow_up_is_closed_for_partial_but_not_complete() -> None:
    coverage = CoverageSnapshot(
        tuple(
            SurfaceCoverage(
                surface,
                CoverageDisposition.NEEDS_FOLLOW_UP,
                reason="deep_discovery_capped",
            )
            for surface in BASELINE_RISK_SURFACES
        )
    )

    assert coverage.is_closed_for_partial
    assert not coverage.is_complete
    with pytest.raises(CoverageInvariantError, match="not complete"):
        coverage.require_complete()

    reopened = coverage.with_surface(SurfaceCoverage(BASELINE_RISK_SURFACES[0]))
    assert not reopened.is_closed_for_partial


def test_snapshot_rejects_missing_duplicate_and_extra_surfaces() -> None:
    initial = CoverageSnapshot.initial()
    with pytest.raises(CoverageInvariantError):
        CoverageSnapshot(initial.surfaces[:-1])
    with pytest.raises(CoverageInvariantError):
        CoverageSnapshot((*initial.surfaces[:-1], initial.surfaces[0]))
    with pytest.raises(CoverageInvariantError):
        SurfaceCoverage("model-invented-surface")  # type: ignore[arg-type]


def test_not_applicable_requires_host_verified_deterministic_evidence() -> None:
    digest = sha256_text("inventory detector output")
    with pytest.raises(CoverageInvariantError):
        SurfaceCoverage(
            RiskSurface.NETWORK_SSRF,
            CoverageDisposition.NOT_APPLICABLE,
            evidence=(
                CoverageEvidence(
                    CoverageEvidenceKind.REVIEW,
                    "model said there is no networking",
                    digest,
                ),
            ),
        )
    with pytest.raises(CoverageInvariantError):
        SurfaceCoverage(
            RiskSurface.NETWORK_SSRF,
            CoverageDisposition.NOT_APPLICABLE,
            evidence=(
                CoverageEvidence(
                    CoverageEvidenceKind.DETERMINISTIC_DETECTOR,
                    "network-import-detector-v1",
                    digest,
                    host_verified=False,
                ),
            ),
        )

    result = SurfaceCoverage(
        RiskSurface.NETWORK_SSRF,
        CoverageDisposition.NOT_APPLICABLE,
        evidence=(
            CoverageEvidence(
                CoverageEvidenceKind.DETERMINISTIC_DETECTOR,
                "network-import-detector-v1",
                digest,
            ),
        ),
    )
    assert result.is_closed


def test_reported_surface_requires_candidate_reference() -> None:
    with pytest.raises(CoverageInvariantError):
        SurfaceCoverage(RiskSurface.INJECTION, CoverageDisposition.REPORTED)
    result = SurfaceCoverage(
        RiskSurface.INJECTION,
        CoverageDisposition.REPORTED,
        candidate_refs=("candidate-1",),
    )
    assert result.is_closed


def test_unknown_model_suggestion_is_supplemental_and_keeps_parent_open() -> None:
    coverage = CoverageSnapshot.initial().with_surface(
        SurfaceCoverage(RiskSurface.AUTHORIZATION, CoverageDisposition.REVIEWED)
    )
    updated = coverage.with_open_question(
        SupplementalOpenQuestion(
            RiskSurface.AUTHORIZATION,
            "Could delegated admin scopes introduce another control boundary?",
            sha256_text("suggestion"),
        )
    )
    assert updated.by_surface[RiskSurface.AUTHORIZATION].disposition is (
        CoverageDisposition.NEEDS_FOLLOW_UP
    )
    assert RiskSurface.AUTHORIZATION in updated.unresolved
    assert len(updated.surfaces) == 13
    assert len(updated.open_questions) == 1


def test_file_coverage_complete_and_partial_closure_are_distinct() -> None:
    partial = FileCoverageSnapshot(
        (
            FileCoverage("src/reviewed.py", FileDisposition.REVIEWED),
            FileCoverage(
                "src/skipped.py",
                FileDisposition.NOT_REVIEWED,
                machine_reason="budget_exhausted",
                last_attempt_phase=ScanPhase.DISCOVERY,
            ),
        )
    )
    assert partial.is_closed_for_partial
    assert not partial.is_complete

    complete = FileCoverageSnapshot(
        (
            FileCoverage("src/reviewed.py", FileDisposition.REVIEWED),
            FileCoverage("generated/data.bin", FileDisposition.EXCLUDED),
            FileCoverage("legacy/file.xyz", FileDisposition.UNSUPPORTED),
        )
    )
    assert complete.is_closed_for_partial
    assert complete.is_complete


def test_not_reviewed_file_requires_machine_reason_and_last_phase() -> None:
    with pytest.raises(CoverageInvariantError):
        FileCoverage("src/a.py", FileDisposition.NOT_REVIEWED)
    with pytest.raises(CoverageInvariantError):
        FileCoverage(
            "src/a.py",
            FileDisposition.NOT_REVIEWED,
            machine_reason="made_up_reason",
            last_attempt_phase=ScanPhase.DISCOVERY,
        )


def test_failed_file_requires_auditable_reason_and_last_phase() -> None:
    with pytest.raises(CoverageInvariantError):
        FileCoverage("src/a.py", FileDisposition.FAILED)
    assert (
        FileCoverage(
            "src/a.py",
            FileDisposition.FAILED,
            machine_reason="model_backend_failed",
            last_attempt_phase=ScanPhase.DISCOVERY,
        ).disposition
        is FileDisposition.FAILED
    )


@pytest.mark.parametrize(
    ("field", "value", "violation"),
    [
        ("snapshot_sealed", False, PartialSealViolation.SNAPSHOT_NOT_SEALED),
        ("inventory_sealed", False, PartialSealViolation.INVENTORY_NOT_SEALED),
        ("in_flight_work", 1, PartialSealViolation.IN_FLIGHT_WORK),
        (
            "unabandoned_staged_submissions",
            1,
            PartialSealViolation.UNABANDONED_STAGED_SUBMISSION,
        ),
        ("pending_files", 1, PartialSealViolation.PENDING_FILES),
        (
            "accepted_candidates_without_final_validation",
            1,
            PartialSealViolation.CANDIDATE_VALIDATION_INCOMPLETE,
        ),
        (
            "reportable_candidates_without_attack_path",
            1,
            PartialSealViolation.REPORTABLE_ATTACK_PATH_INCOMPLETE,
        ),
        (
            "incomplete_candidates_not_deferred",
            1,
            PartialSealViolation.INCOMPLETE_CANDIDATE_NOT_DEFERRED,
        ),
        (
            "open_baseline_surfaces",
            1,
            PartialSealViolation.BASELINE_SURFACES_OPEN,
        ),
        (
            "findings_without_complete_evidence",
            1,
            PartialSealViolation.FINDING_EVIDENCE_INCOMPLETE,
        ),
        ("partial_reason_present", False, PartialSealViolation.PARTIAL_REASON_MISSING),
        (
            "unreviewed_scope_recorded",
            False,
            PartialSealViolation.UNREVIEWED_SCOPE_MISSING,
        ),
        ("schemas_valid", False, PartialSealViolation.SCHEMA_INVALID),
        ("digests_valid", False, PartialSealViolation.DIGEST_INVALID),
        (
            "user_cancel_committed",
            True,
            PartialSealViolation.USER_CANCEL_PRECEDES_SEAL,
        ),
    ],
)
def test_each_partial_contract_precondition_is_mandatory(
    field: str, value: bool | int, violation: PartialSealViolation
) -> None:
    preconditions = replace(sealable_preconditions(), **{field: value})
    assert not preconditions.can_seal
    assert preconditions.violations == (violation,)
    with pytest.raises(PartialContractNotSealable) as raised:
        preconditions.require_sealable()
    assert raised.value.violations == (violation,)


def test_sealable_partial_contract_has_no_hidden_precondition_failure() -> None:
    preconditions = sealable_preconditions()
    assert preconditions.can_seal
    assert preconditions.violations == ()
    preconditions.require_sealable()


@pytest.mark.parametrize(
    "field",
    [
        "in_flight_work",
        "unabandoned_staged_submissions",
        "pending_files",
        "accepted_candidates_without_final_validation",
        "reportable_candidates_without_attack_path",
        "incomplete_candidates_not_deferred",
        "open_baseline_surfaces",
        "findings_without_complete_evidence",
    ],
)
def test_partial_precondition_counts_cannot_be_negative_or_boolean(field: str) -> None:
    values = asdict(sealable_preconditions())
    values[field] = -1
    with pytest.raises(ValueError):
        PartialContractPreconditions(**values)
    values[field] = True
    with pytest.raises(ValueError):
        PartialContractPreconditions(**values)


def test_partial_precondition_flags_must_be_actual_booleans() -> None:
    values = asdict(sealable_preconditions())
    values["schemas_valid"] = 1
    with pytest.raises(ValueError):
        PartialContractPreconditions(**values)
