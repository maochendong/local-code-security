from __future__ import annotations

from collections.abc import Sequence

from code_security.application.candidates import CandidateError, CandidateLedger
from code_security.application.control_assessment import (
    ControlObservation,
    ControlObservationKind,
)
from code_security.domain import (
    ControlApplicabilitySnapshot,
    ControlAssessment,
    ControlAssessmentMode,
    ControlCatalog,
    ControlCoverageSnapshot,
    ControlCoverageSummary,
    ControlDisposition,
)


class ControlProjectionError(ValueError):
    """The host cannot deterministically project the supplied control evidence."""


def project_control_coverage(
    catalog: ControlCatalog,
    applicability: ControlApplicabilitySnapshot,
    observations: Sequence[ControlObservation],
    ledger: CandidateLedger,
    *,
    scan_id: str,
) -> ControlCoverageSnapshot:
    """Project accepted observations into one host-owned result per catalog control."""

    if not scan_id.strip() or scan_id != ledger.scan_id:
        raise ControlProjectionError("control projection scan ID does not match its ledger")
    if applicability.catalog_digest != catalog.digest:
        raise ControlProjectionError("control applicability catalog digest mismatch")

    known_candidates = {item.candidate_id: item for item in ledger.candidates}
    known_controls = catalog.by_id
    seen_observations: set[str] = set()
    observations_by_control: dict[str, list[ControlObservation]] = {
        item.control_id: [] for item in catalog.controls
    }
    for observation in observations:
        if not observation.accepted:
            raise ControlProjectionError("control projection requires accepted observations")
        if (
            observation.kind
            in {ControlObservationKind.POSITIVE, ControlObservationKind.VIOLATION}
            and not observation.locations
        ):
            raise ControlProjectionError(
                "positive and violation observations require a verified evidence anchor"
            )
        if observation.control_id not in known_controls:
            raise ControlProjectionError(
                f"observation references an unknown Control ID: {observation.control_id}"
            )
        if observation.observation_id in seen_observations:
            raise ControlProjectionError(
                f"duplicate observation reference: {observation.observation_id}"
            )
        seen_observations.add(observation.observation_id)
        if (
            observation.candidate_id is not None
            and observation.candidate_id not in known_candidates
        ):
            raise ControlProjectionError(
                f"observation references an unknown candidate: {observation.candidate_id}"
            )
        observations_by_control[observation.control_id].append(observation)

    assessments: list[ControlAssessment] = []
    for control in catalog.controls:
        matching = tuple(
            sorted(
                observations_by_control[control.control_id],
                key=lambda item: item.observation_id,
            )
        )
        applicable_decisions = tuple(
            applicability.by_profile[profile_id] for profile_id in control.profile_ids
        )
        applicable = any(item.applicable for item in applicable_decisions)
        host_proved_not_applicable = not applicable and all(
            item.may_prove_not_applicable for item in applicable_decisions
        )

        if matching and not applicable:
            raise ControlProjectionError(
                f"accepted observation targets a non-applicable control: {control.control_id}"
            )
        if matching and control.assessment_mode is ControlAssessmentMode.MANUAL_EVIDENCE:
            raise ControlProjectionError(
                f"manual control has an automatic observation: {control.control_id}"
            )

        candidate_ids = tuple(
            sorted(
                {
                    item.candidate_id
                    for item in matching
                    if item.candidate_id is not None
                }
            )
        )
        finding_ids: list[str] = []
        for candidate_id in candidate_ids:
            candidate = known_candidates[candidate_id]
            if not candidate.is_reportable:
                continue
            try:
                finding_ids.append(candidate.finding_payload(scan_id)["findingId"])
            except CandidateError as exc:  # defensive: is_reportable and payload must agree
                raise ControlProjectionError(str(exc)) from exc

        positive = any(item.kind is ControlObservationKind.POSITIVE for item in matching)
        conflict_or_insufficient = any(
            item.kind
            in {ControlObservationKind.VIOLATION, ControlObservationKind.INSUFFICIENT}
            for item in matching
        )
        if host_proved_not_applicable:
            disposition = ControlDisposition.NOT_APPLICABLE
            reason = "host_applicability_excluded_control"
        elif control.assessment_mode is ControlAssessmentMode.MANUAL_EVIDENCE:
            disposition = ControlDisposition.NOT_ASSESSED
            reason = "manual_evidence_required"
        elif finding_ids:
            disposition = ControlDisposition.VIOLATED
            reason = "reportable_finding_cross_references_control"
        elif positive and not conflict_or_insufficient:
            disposition = ControlDisposition.MET
            reason = "host_verified_positive_evidence"
        else:
            disposition = ControlDisposition.NEEDS_FOLLOW_UP
            reason = "insufficient_or_conflicting_evidence"
        assessments.append(
            ControlAssessment(
                control_id=control.control_id,
                disposition=disposition,
                reason=reason,
                observation_ids=tuple(item.observation_id for item in matching),
                candidate_ids=candidate_ids,
                finding_ids=tuple(sorted(finding_ids)),
            )
        )
    values = tuple(assessments)
    return ControlCoverageSnapshot(
        catalog,
        applicability,
        values,
        ControlCoverageSummary.from_assessments(values),
    )
