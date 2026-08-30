from __future__ import annotations

from dataclasses import replace

import pytest

from code_security.application.candidates import (
    AttackDecision,
    CandidateAttackPath,
    CandidateLedger,
    CandidateLocation,
    CandidateRecord,
    CandidateValidation,
    ValidationDisposition,
)
from code_security.application.control_assessment import (
    ControlEvidenceLocation,
    ControlObservation,
    ControlObservationKind,
)
from code_security.application.control_catalog import load_bundled_control_catalog
from code_security.application.control_projection import (
    ControlProjectionError,
    project_control_coverage,
)
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import (
    CONTROL_PROFILES,
    CandidateObservation,
    ControlApplicabilitySnapshot,
    ControlCatalog,
    ControlProfileDecision,
    OriginKind,
    StrongCandidateIdentity,
    canonical_symbol_id,
)


def _catalog(*, mode: str = "model") -> ControlCatalog:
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
    )


def _applicability(catalog: ControlCatalog, *, applicable: bool = True):
    decisions = tuple(
        ControlProfileDecision(
            profile_id=profile_id,
            applicable=applicable if profile_id == "access-control" else False,
            source=(
                "operator_enabled"
                if profile_id == "access-control" and applicable
                else "not_detected"
            ),
            evidence_reference=f"test:{profile_id}",
            evidence_digest="a" * 64,
            may_prove_not_applicable=True,
        )
        for profile_id in CONTROL_PROFILES
    )
    return ControlApplicabilitySnapshot(catalog.digest, decisions)


def _observation(
    *,
    kind: ControlObservationKind = ControlObservationKind.POSITIVE,
    candidate_id: str | None = None,
    suffix: str = "b",
    control_id: str = "AC-004",
    accepted: bool = True,
) -> ControlObservation:
    return ControlObservation(
        observation_id="control-observation:" + suffix * 64,
        control_id=control_id,
        kind=kind,
        rationale="Authorization guard verified.",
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
        candidate_id=candidate_id,
        accepted=accepted,
    )


def _ledger(*, candidate_state: str | None = None) -> CandidateLedger:
    ledger = CandidateLedger("scan-1")
    if candidate_state is None:
        return ledger
    identity = StrongCandidateIdentity(
        family_id="broken-access-control",
        symbol_id=canonical_symbol_id("app.py", "function", "delete_user"),
        source_boundary_kind="path-param",
        control_kind="authorization-check",
        sink_kind="authorization-decision",
        instance_discriminator="delete-user",
    )
    candidate = CandidateRecord(
        candidate_id="candidate_ac004",
        identity=identity,
        identity_key=identity.stable_key,
        title="Missing authorization check",
        family_id="broken-access-control",
        cwe=("CWE-862",),
        source_boundary_kind="path-param",
        control_kind="authorization-check",
        sink_kind="authorization-decision",
        instance_discriminator="delete-user",
        attacker_input="user identifier",
        broken_control="server-side authorization",
        impact="unauthorized deletion",
        locations=(
            CandidateLocation(
                path="app.py",
                start_line=1,
                end_line=1,
                role="sink",
                description="protected action",
                content_digest="c" * 64,
                symbol_id=identity.symbol_id,
                symbol="delete_user",
            ),
        ),
    )
    ledger.add(
        candidate,
        CandidateObservation(
            OriginKind.STRUCTURED_MODEL,
            "control-assessment:test",
            "d" * 64,
            task_id="control-pack:test",
        ),
    )
    disposition = {
        "reportable": ValidationDisposition.REPORTABLE,
        "deferred": ValidationDisposition.DEFERRED,
        "suppressed": ValidationDisposition.SUPPRESSED,
    }[candidate_state]
    ledger.apply_validation(
        candidate.candidate_id,
        CandidateValidation(disposition, 0.9, f"{candidate_state} result"),
    )
    if candidate_state == "reportable":
        ledger.apply_attack_path(
            candidate.candidate_id,
            CandidateAttackPath(
                AttackDecision.REPORTABLE,
                "reachable",
                ("path parameter", "delete action"),
                "high",
                "Attacker-controlled identifier reaches the protected action.",
            ),
        )
    return ledger


def test_positive_host_evidence_projects_met() -> None:
    catalog = _catalog()

    snapshot = project_control_coverage(
        catalog,
        _applicability(catalog),
        (_observation(),),
        CandidateLedger("scan-1"),
        scan_id="scan-1",
    )

    assessment = snapshot.by_control["AC-004"]
    assert assessment.disposition.value == "met"
    assert assessment.observation_ids == ("control-observation:" + "b" * 64,)
    assert assessment.candidate_ids == ()
    assert assessment.finding_ids == ()
    assert snapshot.automatic_complete is True


def test_projector_emits_exactly_one_assessment_for_every_bundled_control() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())

    snapshot = project_control_coverage(
        catalog,
        _applicability(catalog),
        (),
        CandidateLedger("scan-1"),
        scan_id="scan-1",
    )

    assert len(snapshot.assessments) == 110
    assert tuple(item.control_id for item in snapshot.assessments) == tuple(catalog.by_id)


@pytest.mark.parametrize(
    ("mode", "positive", "candidate_state", "expected"),
    [
        ("model", True, None, "met"),
        ("model", True, "reportable", "violated"),
        ("model", False, "reportable", "violated"),
        ("model", False, "deferred", "needs_follow_up"),
        ("model", False, "suppressed", "needs_follow_up"),
        ("manual_evidence", False, None, "not_assessed"),
    ],
)
def test_projector_precedence(
    mode: str,
    positive: bool,
    candidate_state: str | None,
    expected: str,
) -> None:
    catalog = _catalog(mode=mode)
    ledger = _ledger(candidate_state=candidate_state)
    observations = []
    if positive:
        observations.append(_observation())
    if candidate_state is not None:
        observations.append(
            _observation(
                kind=ControlObservationKind.VIOLATION,
                candidate_id="candidate_ac004",
                suffix="e",
            )
        )

    snapshot = project_control_coverage(
        catalog,
        _applicability(catalog),
        tuple(observations),
        ledger,
        scan_id="scan-1",
    )

    assessment = snapshot.by_control["AC-004"]
    assert assessment.disposition.value == expected
    assert assessment.candidate_ids == (
        ("candidate_ac004",) if candidate_state is not None else ()
    )
    expected_findings = (
        (ledger.get("candidate_ac004").finding_payload("scan-1")["findingId"],)
        if candidate_state == "reportable"
        else ()
    )
    assert assessment.finding_ids == expected_findings


def test_positive_and_violation_evidence_without_finding_requires_follow_up() -> None:
    catalog = _catalog()
    ledger = _ledger(candidate_state="suppressed")

    snapshot = project_control_coverage(
        catalog,
        _applicability(catalog),
        (
            _observation(),
            _observation(
                kind=ControlObservationKind.VIOLATION,
                candidate_id="candidate_ac004",
                suffix="e",
            ),
        ),
        ledger,
        scan_id="scan-1",
    )

    assert snapshot.by_control["AC-004"].disposition.value == "needs_follow_up"


def test_host_not_applicable_precedes_missing_evidence() -> None:
    catalog = _catalog()

    snapshot = project_control_coverage(
        catalog,
        _applicability(catalog, applicable=False),
        (),
        CandidateLedger("scan-1"),
        scan_id="scan-1",
    )

    assert snapshot.by_control["AC-004"].disposition.value == "not_applicable"
    assert snapshot.automatic_complete is True


@pytest.mark.parametrize(
    "observation",
    [
        replace(_observation(), locations=()),
        replace(_observation(), accepted=False),
    ],
)
def test_projector_rejects_unverified_positive_evidence(
    observation: ControlObservation,
) -> None:
    catalog = _catalog()

    with pytest.raises(ControlProjectionError, match=r"accepted|evidence anchor"):
        project_control_coverage(
            catalog,
            _applicability(catalog),
            (observation,),
            CandidateLedger("scan-1"),
            scan_id="scan-1",
        )


@pytest.mark.parametrize(
    ("observations", "ledger", "scan_id", "message"),
    [
        (
            (_observation(control_id="AC-999"),),
            CandidateLedger("scan-1"),
            "scan-1",
            "unknown Control ID",
        ),
        (
            (_observation(), _observation()),
            CandidateLedger("scan-1"),
            "scan-1",
            "duplicate observation",
        ),
        (
            (
                _observation(
                    kind=ControlObservationKind.VIOLATION,
                    candidate_id="candidate_missing",
                ),
            ),
            CandidateLedger("scan-1"),
            "scan-1",
            "unknown candidate",
        ),
        ((), CandidateLedger("scan-other"), "scan-1", "scan ID"),
    ],
)
def test_projector_rejects_unknown_duplicate_and_cross_scan_references(
    observations: tuple[ControlObservation, ...],
    ledger: CandidateLedger,
    scan_id: str,
    message: str,
) -> None:
    catalog = _catalog()

    with pytest.raises(ControlProjectionError, match=message):
        project_control_coverage(
            catalog,
            _applicability(catalog),
            observations,
            ledger,
            scan_id=scan_id,
        )
