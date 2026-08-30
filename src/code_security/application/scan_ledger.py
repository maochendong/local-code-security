from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from code_security.adapters.chunks import ChunkIndex
from code_security.adapters.inventory import Inventory
from code_security.adapters.sqlite import (
    AttackPathEntry,
    CandidateEntry,
    CandidateLocationEntry,
    CandidateObservationEntry,
    ChunkEntry,
    ControlAssessmentEntry,
    ControlObservationEntry,
    ControlObservationLocationEntry,
    ControlProfileEntry,
    FileDispositionEntry,
    FindingProjectionEntry,
    InventoryFileEntry,
    Lease,
    ScanPassRecord,
    SQLiteScanRepository,
    ValidationEntry,
)
from code_security.application.candidates import CandidateLedger, ValidationDisposition
from code_security.application.control_assessment import (
    ControlObservation,
    ControlObservationRejection,
)
from code_security.contracts.canonical import canonical_sha256
from code_security.domain import CandidateObservation, FileCoverageSnapshot, ScanPhase
from code_security.domain.controls import (
    ControlApplicabilitySnapshot,
    ControlCoverageSnapshot,
)


class ScanLedgerFenceRejected(RuntimeError):
    """The active executor can no longer mutate the authoritative scan ledger."""


class ScanLedgerInvariantError(RuntimeError):
    """The durable pass ledger disagrees with host-owned scan state."""


class ScanLedgerSink(Protocol):
    def record_inventory(self, inventory: Inventory) -> None: ...

    def record_chunks(self, chunks: ChunkIndex) -> None: ...

    def record_candidates(self, ledger: CandidateLedger) -> None: ...

    def record_validations(self, ledger: CandidateLedger) -> None: ...

    def record_attack_paths(self, ledger: CandidateLedger) -> None: ...

    def record_file_coverage(self, coverage: FileCoverageSnapshot) -> None: ...

    def record_findings(
        self, ledger: CandidateLedger, findings: Sequence[Mapping[str, Any]]
    ) -> None: ...

    def record_control_profiles(self, snapshot: ControlApplicabilitySnapshot) -> None: ...

    def record_control_observations(
        self,
        observations: Sequence[ControlObservation],
        *,
        rejected: Sequence[ControlObservationRejection] = (),
    ) -> None: ...

    def record_control_assessments(self, snapshot: ControlCoverageSnapshot) -> None: ...

    def begin_scan_pass(
        self,
        *,
        pass_id: str,
        pass_index: int,
        focus: str,
        input_size: int,
        prompt_digest: str | None,
    ) -> None: ...

    def authoritative_new_candidates(
        self, *, pass_id: str, observed_new_candidates: int
    ) -> int: ...

    def complete_scan_pass(
        self,
        *,
        pass_id: str,
        new_candidates: int,
        stop_reason: str | None,
    ) -> int: ...

    def fail_scan_pass(
        self,
        *,
        pass_id: str,
        error_code: str,
        new_candidates: int,
        stop_reason: str | None,
        count_error: bool = True,
    ) -> int: ...

    def stop_scan_pass(
        self,
        *,
        pass_id: str,
        reason: str,
        new_candidates: int,
        budget_diagnostics: Mapping[str, Any] | None = None,
    ) -> int: ...


class NullScanLedgerSink:
    """Compatibility sink for direct engine use outside a repository lease."""

    def record_inventory(self, inventory: Inventory) -> None:
        del inventory

    def record_chunks(self, chunks: ChunkIndex) -> None:
        del chunks

    def record_candidates(self, ledger: CandidateLedger) -> None:
        del ledger

    def record_validations(self, ledger: CandidateLedger) -> None:
        del ledger

    def record_attack_paths(self, ledger: CandidateLedger) -> None:
        del ledger

    def record_file_coverage(self, coverage: FileCoverageSnapshot) -> None:
        del coverage

    def record_findings(
        self, ledger: CandidateLedger, findings: Sequence[Mapping[str, Any]]
    ) -> None:
        del ledger, findings

    def record_control_profiles(self, snapshot: ControlApplicabilitySnapshot) -> None:
        del snapshot

    def record_control_observations(
        self,
        observations: Sequence[ControlObservation],
        *,
        rejected: Sequence[ControlObservationRejection] = (),
    ) -> None:
        del observations, rejected

    def record_control_assessments(self, snapshot: ControlCoverageSnapshot) -> None:
        del snapshot

    def begin_scan_pass(
        self,
        *,
        pass_id: str,
        pass_index: int,
        focus: str,
        input_size: int,
        prompt_digest: str | None,
    ) -> None:
        del pass_id, pass_index, focus, input_size, prompt_digest

    def authoritative_new_candidates(
        self, *, pass_id: str, observed_new_candidates: int
    ) -> int:
        del pass_id
        return observed_new_candidates

    def complete_scan_pass(
        self,
        *,
        pass_id: str,
        new_candidates: int,
        stop_reason: str | None,
    ) -> int:
        del pass_id, stop_reason
        return new_candidates

    def fail_scan_pass(
        self,
        *,
        pass_id: str,
        error_code: str,
        new_candidates: int,
        stop_reason: str | None,
        count_error: bool = True,
    ) -> int:
        del pass_id, error_code, stop_reason, count_error
        return new_candidates

    def stop_scan_pass(
        self,
        *,
        pass_id: str,
        reason: str,
        new_candidates: int,
        budget_diagnostics: Mapping[str, Any] | None = None,
    ) -> int:
        del pass_id, reason, budget_diagnostics
        return new_candidates


class RepositoryScanLedgerSink:
    """Translate engine value objects into fenced, durable repository writes."""

    def __init__(
        self,
        repository: SQLiteScanRepository,
        lease: Lease,
        *,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.repository = repository
        self.lease = lease
        self.wall_clock = wall_clock

    def record_inventory(self, inventory: Inventory) -> None:
        accepted = self.repository.record_inventory(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            snapshot_digest=inventory.snapshot_digest,
            revision=inventory.revision,
            files=tuple(
                InventoryFileEntry(
                    path=item.path,
                    digest=item.digest,
                    language=item.language,
                    size_bytes=item.size,
                    token_estimate=item.estimated_tokens,
                    disposition=item.disposition,
                    machine_reason=item.reason,
                    last_attempt_phase=(
                        ScanPhase.INVENTORY if item.disposition == "failed" else None
                    ),
                )
                for item in inventory.files
            ),
            now=self.wall_clock(),
        )
        self._require_fence(accepted)

    def record_chunks(self, chunks: ChunkIndex) -> None:
        accepted = self.repository.record_chunks(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            chunks=tuple(
                ChunkEntry(
                    chunk_id=item.chunk_id,
                    path=item.path,
                    symbol_id=item.symbol_id,
                    symbol_name=item.symbol,
                    symbol_kind=item.kind,
                    start_line=item.start_line,
                    end_line=item.end_line,
                    content_digest=item.digest,
                    token_count=item.estimated_tokens,
                    summary=item.summary,
                    risk_tags=item.risk_tags,
                    cache_key_digest=item.cache_key,
                )
                for item in chunks.chunks
            ),
            now=self.wall_clock(),
        )
        self._require_fence(accepted)

    def record_candidates(self, ledger: CandidateLedger) -> None:
        for candidate in ledger.candidates:
            entry = CandidateEntry(
                candidate_id=candidate.candidate_id,
                stable_key=candidate.identity_key,
                identity_strength=candidate.identity_strength.value,
                family_id=candidate.family_id,
                title=candidate.title,
                cwe=candidate.cwe,
                source_boundary_kind=candidate.source_boundary_kind,
                control_kind=candidate.control_kind,
                sink_kind=candidate.sink_kind,
                instance_discriminator=candidate.instance_discriminator,
                attacker_input=candidate.attacker_input,
                broken_control=candidate.broken_control,
                impact=candidate.impact,
                evidence_summary="; ".join(
                    sorted({location.description for location in candidate.locations})
                ),
                first_pass=_first_pass(candidate.observations),
            )
            locations = tuple(
                CandidateLocationEntry(
                    path=item.path,
                    start_line=item.start_line,
                    end_line=item.end_line,
                    evidence_role=item.role,
                    description=item.description,
                    content_digest=item.content_digest,
                    symbol_id=item.symbol_id,
                    symbol_name=item.symbol,
                )
                for item in candidate.locations
            )
            for observation in candidate.observations:
                result = self.repository.record_candidate(
                    scan_id=self.lease.scan_id,
                    lease_id=self.lease.lease_id,
                    generation=self.lease.generation,
                    candidate=entry,
                    observation=CandidateObservationEntry(
                        origin_kind=observation.origin_kind.value,
                        origin_source_id=observation.origin_source_id,
                        evidence_anchor_digest=observation.evidence_anchor_digest,
                        task_id=observation.task_id,
                        pass_id=observation.pass_id,
                    ),
                    locations=locations,
                    now=self.wall_clock(),
                )
                self._require_fence(result is not None)

    def record_validations(self, ledger: CandidateLedger) -> None:
        stored = {
            item.candidate.candidate_id: item
            for item in self.repository.candidate_snapshots(self.lease.scan_id)
        }
        for candidate in ledger.candidates:
            validation = candidate.validation
            if validation is None:
                continue
            persisted = stored.get(candidate.candidate_id)
            persisted_validation = None if persisted is None else persisted.validation
            desired = ValidationEntry(
                disposition=validation.disposition.value,
                confidence=validation.confidence,
                rationale=validation.rationale,
                counterevidence=validation.counterevidence,
                missing_evidence=validation.missing_evidence,
                model_call_id=validation.model_call_id,
            )
            if persisted_validation == desired:
                continue
            if (
                persisted_validation is not None
                and persisted_validation.disposition == "reportable"
                and validation.disposition is ValidationDisposition.DEFERRED
            ):
                reason = (
                    validation.missing_evidence[-1]
                    if validation.missing_evidence
                    else "incomplete_attack_path"
                )
                accepted = self.repository.defer_incomplete_candidate(
                    scan_id=self.lease.scan_id,
                    lease_id=self.lease.lease_id,
                    generation=self.lease.generation,
                    candidate_id=candidate.candidate_id,
                    reason=reason,
                    now=self.wall_clock(),
                )
            else:
                accepted = self.repository.record_validation(
                    scan_id=self.lease.scan_id,
                    lease_id=self.lease.lease_id,
                    generation=self.lease.generation,
                    candidate_id=candidate.candidate_id,
                    validation=desired,
                    now=self.wall_clock(),
                )
            self._require_fence(accepted)

    def record_attack_paths(self, ledger: CandidateLedger) -> None:
        for candidate in ledger.candidates:
            item = candidate.attack_path
            if item is None:
                continue
            accepted = self.repository.record_attack_path(
                scan_id=self.lease.scan_id,
                lease_id=self.lease.lease_id,
                generation=self.lease.generation,
                candidate_id=candidate.candidate_id,
                attack_path=AttackPathEntry(
                    decision=item.decision.value,
                    reachability=item.reachability,
                    dataflow=item.dataflow,
                    severity=item.severity,
                    rationale=item.rationale,
                    change_conditions=item.change_conditions,
                    model_call_id=item.model_call_id,
                ),
                now=self.wall_clock(),
            )
            self._require_fence(accepted)

    def record_file_coverage(self, coverage: FileCoverageSnapshot) -> None:
        accepted = self.repository.record_file_dispositions(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            files=tuple(
                FileDispositionEntry(
                    path=item.path,
                    disposition=item.disposition.value,
                    machine_reason=item.machine_reason,
                    last_attempt_phase=item.last_attempt_phase,
                )
                for item in coverage.files
            ),
            now=self.wall_clock(),
        )
        self._require_fence(accepted)

    def record_findings(
        self, ledger: CandidateLedger, findings: Sequence[Mapping[str, Any]]
    ) -> None:
        candidates = tuple(item for item in ledger.candidates if item.is_reportable)
        expected = tuple(
            sorted(
                (item.finding_payload(self.lease.scan_id) for item in candidates),
                key=lambda item: (item["severity"], item["fingerprint"]),
            )
        )
        supplied = tuple(dict(item) for item in findings)
        if supplied != expected:
            raise ScanLedgerInvariantError(
                "contract findings disagree with the host-canonical candidate ledger"
            )
        candidates_by_finding_id = {
            item.finding_payload(self.lease.scan_id)["findingId"]: item
            for item in candidates
        }
        projected: list[FindingProjectionEntry] = []
        for payload in expected:
            candidate = candidates_by_finding_id[str(payload["findingId"])]
            projected.append(
                FindingProjectionEntry(
                    finding_id=str(payload["findingId"]),
                    fingerprint=str(payload["fingerprint"]),
                    rule_id=str(payload["familyId"]),
                    identity_anchor=candidate.identity_key,
                    instance_discriminator=candidate.instance_discriminator,
                    occurrence_id=str(payload["occurrenceId"]),
                    candidate_id=candidate.candidate_id,
                    title=str(payload["title"]),
                    summary=str(payload["summary"]),
                    severity=str(payload["severity"]),
                    confidence=float(payload["confidence"]),
                )
            )
        accepted = self.repository.project_findings(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            findings=tuple(projected),
            now=self.wall_clock(),
        )
        self._require_fence(accepted)

    def record_control_profiles(self, snapshot: ControlApplicabilitySnapshot) -> None:
        accepted = self.repository.record_control_profiles(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            entries=tuple(
                ControlProfileEntry(
                    profile_id=item.profile_id,
                    applicable=item.applicable,
                    source_kind=item.source,
                    evidence_reference=item.evidence_reference,
                    evidence_digest=item.evidence_digest,
                )
                for item in snapshot.decisions
            ),
            now=self.wall_clock(),
        )
        self._require_fence(accepted)

    def record_control_observations(
        self,
        observations: Sequence[ControlObservation],
        *,
        rejected: Sequence[ControlObservationRejection] = (),
    ) -> None:
        entries: list[ControlObservationEntry] = []
        for observation in observations:
            locations = tuple(
                sorted(
                    (
                        ControlObservationLocationEntry(
                            path=item.path,
                            start_line=item.start_line,
                            end_line=item.end_line,
                            role=item.role,
                            digest=item.digest,
                            symbol_id=item.symbol_id,
                        )
                        for item in observation.locations
                    ),
                    key=lambda item: (
                        item.path,
                        item.start_line,
                        item.end_line,
                        item.role,
                        item.digest,
                        item.symbol_id or "",
                    ),
                )
            )
            entries.append(
                ControlObservationEntry(
                    observation_id=observation.observation_id,
                    control_id=observation.control_id,
                    kind=observation.kind.value,
                    accepted=observation.accepted,
                    rejection_reason=None,
                    rationale=observation.rationale,
                    locations=locations,
                    evidence_digest=canonical_sha256(
                        [_control_location_payload(item) for item in locations]
                    ),
                    task_id=observation.task_id,
                    candidate_id=observation.candidate_id,
                )
            )
        for item in rejected:
            entries.append(
                ControlObservationEntry(
                    observation_id=item.audit_id,
                    control_id=None,
                    kind="insufficient",
                    accepted=False,
                    rejection_reason=item.reason,
                    rationale="rejected_model_observation",
                    locations=(),
                    evidence_digest=item.payload_digest,
                    task_id=item.task_id,
                    candidate_id=None,
                )
            )
        accepted = self.repository.record_control_observations(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            entries=tuple(entries),
            now=self.wall_clock(),
        )
        self._require_fence(accepted)

    def record_control_assessments(self, snapshot: ControlCoverageSnapshot) -> None:
        accepted = self.repository.record_control_assessments(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            entries=tuple(
                ControlAssessmentEntry(
                    control_id=item.control_id,
                    disposition=item.disposition.value,
                    observation_ids=item.observation_ids,
                    candidate_ids=item.candidate_ids,
                    finding_ids=item.finding_ids,
                    reason=item.reason,
                )
                for item in snapshot.assessments
            ),
            automatic_complete=snapshot.automatic_complete,
            now=self.wall_clock(),
        )
        self._require_fence(accepted)

    def begin_scan_pass(
        self,
        *,
        pass_id: str,
        pass_index: int,
        focus: str,
        input_size: int,
        prompt_digest: str | None,
    ) -> None:
        record = self.repository.begin_scan_pass(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            pass_id=pass_id,
            pass_index=pass_index,
            focus=focus,
            input_size=input_size,
            prompt_digest=prompt_digest,
            now=self.wall_clock(),
        )
        self._require_fence(record is not None)

    def authoritative_new_candidates(
        self, *, pass_id: str, observed_new_candidates: int
    ) -> int:
        if observed_new_candidates < 0:
            raise ValueError("observed_new_candidates must be non-negative")
        running = self._scan_pass(pass_id)
        if running.status != "running":
            raise ScanLedgerInvariantError("Deep scan pass is not running")
        candidates_after = len(self.repository.candidate_snapshots(self.lease.scan_id))
        if candidates_after < running.candidates_before:
            raise ScanLedgerInvariantError("candidate ledger shrank during a Deep scan pass")
        return candidates_after - running.candidates_before

    def complete_scan_pass(
        self,
        *,
        pass_id: str,
        new_candidates: int,
        stop_reason: str | None,
    ) -> int:
        record = self.repository.complete_scan_pass(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            pass_id=pass_id,
            stop_reason=stop_reason,
            now=self.wall_clock(),
        )
        return self._require_new_candidate_count(record, new_candidates)

    def fail_scan_pass(
        self,
        *,
        pass_id: str,
        error_code: str,
        new_candidates: int,
        stop_reason: str | None,
        count_error: bool = True,
    ) -> int:
        record = self.repository.fail_scan_pass(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            pass_id=pass_id,
            error_code=error_code,
            stop_reason=stop_reason,
            count_error=count_error,
            now=self.wall_clock(),
        )
        return self._require_new_candidate_count(record, new_candidates)

    def stop_scan_pass(
        self,
        *,
        pass_id: str,
        reason: str,
        new_candidates: int,
        budget_diagnostics: Mapping[str, Any] | None = None,
    ) -> int:
        record = self.repository.stop_scan_pass(
            scan_id=self.lease.scan_id,
            lease_id=self.lease.lease_id,
            generation=self.lease.generation,
            pass_id=pass_id,
            reason=reason,
            now=self.wall_clock(),
        )
        persisted_new = self._require_new_candidate_count(record, new_candidates)
        if budget_diagnostics is not None:
            accepted = self.repository.append_fenced_event(
                scan_id=self.lease.scan_id,
                lease_id=self.lease.lease_id,
                generation=self.lease.generation,
                event_type="scan.budget_exhausted",
                payload={
                    "passId": pass_id,
                    "budget": dict(budget_diagnostics),
                },
                now=self.wall_clock(),
            )
            self._require_fence(accepted)
        return persisted_new

    def _scan_pass(self, pass_id: str) -> ScanPassRecord:
        for record in self.repository.scan_passes(self.lease.scan_id):
            if record.pass_id == pass_id:
                return record
        raise ScanLedgerInvariantError(f"Deep scan pass is not persisted: {pass_id}")

    def _require_new_candidate_count(
        self, record: ScanPassRecord | None, expected: int
    ) -> int:
        self._require_fence(record is not None)
        assert record is not None
        if record.new_candidates != expected:
            raise ScanLedgerInvariantError(
                "repository Deep pass candidate count disagrees with authoritative pre-count"
            )
        return record.new_candidates

    @staticmethod
    def _require_fence(accepted: bool) -> None:
        if not accepted:
            raise ScanLedgerFenceRejected("scan ledger write was rejected by the lease fence")


_PASS_SUFFIX = re.compile(r"(?:^|[-_])pass[-_]?([0-9]+)$")


def _first_pass(observations: Sequence[CandidateObservation]) -> int | None:
    values: list[int] = []
    for item in observations:
        pass_id = getattr(item, "pass_id", None)
        if not isinstance(pass_id, str):
            continue
        match = _PASS_SUFFIX.search(pass_id)
        if match is not None:
            values.append(int(match.group(1)))
    return min(values) if values else None


def _control_location_payload(item: ControlObservationLocationEntry) -> dict[str, Any]:
    return {
        "path": item.path,
        "startLine": item.start_line,
        "endLine": item.end_line,
        "role": item.role,
        "digest": item.digest,
        "symbolId": item.symbol_id,
    }
