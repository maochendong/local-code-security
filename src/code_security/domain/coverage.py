from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from types import MappingProxyType

from .errors import CoverageInvariantError, PartialContractNotSealable
from .models import canonical_relative_path, require_sha256
from .states import ScanPhase


class RiskSurface(StrEnum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    TENANT_ISOLATION = "tenant-isolation"
    INJECTION = "injection"
    COMMAND_EXECUTION = "command-execution"
    TEMPLATE_EXPRESSION = "template-expression"
    FILE_PATH_ARCHIVE = "file-path-archive"
    PARSER_DESERIALIZATION = "parser-deserialization"
    NETWORK_SSRF = "network-ssrf"
    SECRETS_CRYPTOGRAPHY = "secrets-cryptography"
    CONFIGURATION_SUPPLY_CHAIN = "configuration-supply-chain"
    BUSINESS_LOGIC_STATE = "business-logic-state"
    CONCURRENCY_RESOURCE_EXHAUSTION = "concurrency-resource-exhaustion"


BASELINE_RISK_SURFACES: tuple[RiskSurface, ...] = tuple(RiskSurface)


class CoverageDisposition(StrEnum):
    REVIEWED = "reviewed"
    REPORTED = "reported"
    REJECTED = "rejected"
    NOT_APPLICABLE = "not_applicable"
    NEEDS_FOLLOW_UP = "needs_follow_up"


class CoverageEvidenceKind(StrEnum):
    DETERMINISTIC_DETECTOR = "deterministic_detector"
    REPOSITORY_EVIDENCE = "repository_evidence"
    CANDIDATE = "candidate"
    REVIEW = "review"


@dataclass(frozen=True, slots=True)
class CoverageEvidence:
    kind: CoverageEvidenceKind
    reference: str
    digest: str | None = None
    host_verified: bool = True

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "kind", CoverageEvidenceKind(self.kind))
        except ValueError as error:
            raise CoverageInvariantError("unknown coverage evidence kind") from error
        if not self.reference.strip():
            raise CoverageInvariantError("coverage evidence reference must not be empty")
        if self.digest is not None:
            object.__setattr__(self, "digest", require_sha256(self.digest))


@dataclass(frozen=True, slots=True)
class SurfaceCoverage:
    surface: RiskSurface
    disposition: CoverageDisposition | None = None
    evidence: tuple[CoverageEvidence, ...] = ()
    candidate_refs: tuple[str, ...] = ()
    reason: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence", tuple(self.evidence))
        object.__setattr__(self, "candidate_refs", tuple(self.candidate_refs))
        try:
            object.__setattr__(self, "surface", RiskSurface(self.surface))
        except ValueError as error:
            raise CoverageInvariantError("surface is not in the baseline taxonomy") from error
        if self.disposition is not None:
            try:
                object.__setattr__(self, "disposition", CoverageDisposition(self.disposition))
            except ValueError as error:
                raise CoverageInvariantError("unknown coverage disposition") from error
        if any(not reference.strip() for reference in self.candidate_refs):
            raise CoverageInvariantError("candidate references must not be empty")
        if self.disposition is CoverageDisposition.NOT_APPLICABLE:
            qualifying = {
                CoverageEvidenceKind.DETERMINISTIC_DETECTOR,
                CoverageEvidenceKind.REPOSITORY_EVIDENCE,
            }
            if not any(
                item.kind in qualifying and item.host_verified for item in self.evidence
            ):
                raise CoverageInvariantError(
                    "not_applicable requires host-verified detector or repository evidence",
                    details={"surface": self.surface},
                )
        if self.disposition is CoverageDisposition.REPORTED and not self.candidate_refs:
            raise CoverageInvariantError(
                "reported coverage requires at least one candidate reference",
                details={"surface": self.surface},
            )
        if self.disposition is CoverageDisposition.NEEDS_FOLLOW_UP and not (
            self.reason and self.reason.strip()
        ):
            raise CoverageInvariantError(
                "needs_follow_up requires a reason",
                details={"surface": self.surface},
            )

    @property
    def is_closed(self) -> bool:
        return (
            self.disposition is not None
            and self.disposition is not CoverageDisposition.NEEDS_FOLLOW_UP
        )


@dataclass(frozen=True, slots=True)
class SupplementalOpenQuestion:
    parent_surface: RiskSurface
    question: str
    source_digest: str | None = None

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "parent_surface", RiskSurface(self.parent_surface))
        except ValueError as error:
            raise CoverageInvariantError(
                "open question parent is not a baseline surface"
            ) from error
        if not self.question.strip():
            raise CoverageInvariantError("open question must not be empty")
        if self.source_digest is not None:
            object.__setattr__(self, "source_digest", require_sha256(self.source_digest))


@dataclass(frozen=True, slots=True)
class CoverageSnapshot:
    """Immutable, exactly-once representation of the 13 baseline surfaces."""

    surfaces: tuple[SurfaceCoverage, ...]
    open_questions: tuple[SupplementalOpenQuestion, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "surfaces", tuple(self.surfaces))
        object.__setattr__(self, "open_questions", tuple(self.open_questions))
        seen = [item.surface for item in self.surfaces]
        if len(seen) != len(set(seen)):
            raise CoverageInvariantError("coverage contains a duplicate baseline surface")
        if set(seen) != set(BASELINE_RISK_SURFACES):
            missing = sorted(item for item in set(BASELINE_RISK_SURFACES) - set(seen))
            unexpected = sorted(item for item in set(seen) - set(BASELINE_RISK_SURFACES))
            raise CoverageInvariantError(
                "coverage must instantiate exactly the 13 baseline surfaces",
                details={"missing": missing, "unexpected": unexpected},
            )

    @classmethod
    def initial(cls) -> CoverageSnapshot:
        return cls(tuple(SurfaceCoverage(surface=item) for item in BASELINE_RISK_SURFACES))

    @property
    def by_surface(self) -> Mapping[RiskSurface, SurfaceCoverage]:
        return MappingProxyType({item.surface: item for item in self.surfaces})

    @property
    def unresolved(self) -> tuple[RiskSurface, ...]:
        return tuple(item.surface for item in self.surfaces if not item.is_closed)

    @property
    def is_complete(self) -> bool:
        return not self.unresolved

    @property
    def is_closed_for_partial(self) -> bool:
        """Whether every baseline surface has an explicit final or follow-up state."""

        return all(item.disposition is not None for item in self.surfaces)

    def with_surface(self, coverage: SurfaceCoverage) -> CoverageSnapshot:
        if coverage.surface not in self.by_surface:
            raise CoverageInvariantError("model-created completeness surfaces are forbidden")
        updated = tuple(
            coverage if item.surface is coverage.surface else item for item in self.surfaces
        )
        return CoverageSnapshot(updated, self.open_questions)

    def with_open_question(self, question: SupplementalOpenQuestion) -> CoverageSnapshot:
        current = self.by_surface[question.parent_surface]
        follow_up = replace(
            current,
            disposition=CoverageDisposition.NEEDS_FOLLOW_UP,
            reason="supplemental_open_question",
        )
        updated = self.with_surface(follow_up)
        return CoverageSnapshot(updated.surfaces, (*updated.open_questions, question))

    def require_complete(self) -> None:
        if not self.is_complete:
            raise CoverageInvariantError(
                "baseline coverage is not complete",
                details={"unresolved": self.unresolved},
            )


class FileDisposition(StrEnum):
    PENDING = "pending"
    REVIEWED = "reviewed"
    EXCLUDED = "excluded"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    NOT_REVIEWED = "not_reviewed"


class NotReviewedReason(StrEnum):
    BUDGET_EXHAUSTED = "budget_exhausted"
    PHASE_FAILED = "phase_failed"
    UNSUPPORTED_BACKEND = "unsupported_backend"


@dataclass(frozen=True, slots=True)
class FileCoverage:
    path: str
    disposition: FileDisposition = FileDisposition.PENDING
    machine_reason: str | None = None
    last_attempt_phase: ScanPhase | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", canonical_relative_path(self.path))
        try:
            disposition = FileDisposition(self.disposition)
        except ValueError as error:
            raise CoverageInvariantError("unknown file coverage disposition") from error
        object.__setattr__(self, "disposition", disposition)
        if self.last_attempt_phase is not None:
            try:
                object.__setattr__(self, "last_attempt_phase", ScanPhase(self.last_attempt_phase))
            except ValueError as error:
                raise CoverageInvariantError("unknown last attempted phase") from error
        if disposition is FileDisposition.NOT_REVIEWED:
            if self.machine_reason not in {item.value for item in NotReviewedReason}:
                raise CoverageInvariantError(
                    "not_reviewed requires a recognized machine reason",
                    details={"path": self.path},
                )
            if self.last_attempt_phase is None:
                raise CoverageInvariantError(
                    "not_reviewed requires the last attempted phase",
                    details={"path": self.path},
                )
        if disposition is FileDisposition.FAILED and (
            not self.machine_reason or self.last_attempt_phase is None
        ):
            raise CoverageInvariantError(
                "failed file coverage requires a machine reason and last attempted phase",
                details={"path": self.path},
            )
        if self.machine_reason is not None and not self.machine_reason.strip():
            raise CoverageInvariantError("machine reason must not be blank")


@dataclass(frozen=True, slots=True)
class FileCoverageSnapshot:
    files: tuple[FileCoverage, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "files", tuple(self.files))
        paths = [item.path for item in self.files]
        if len(paths) != len(set(paths)):
            raise CoverageInvariantError("file coverage contains duplicate paths")

    @property
    def pending_count(self) -> int:
        return sum(item.disposition is FileDisposition.PENDING for item in self.files)

    @property
    def is_closed_for_partial(self) -> bool:
        return self.pending_count == 0

    @property
    def is_complete(self) -> bool:
        forbidden = {
            FileDisposition.PENDING,
            FileDisposition.FAILED,
            FileDisposition.NOT_REVIEWED,
        }
        return all(item.disposition not in forbidden for item in self.files)


class PartialSealViolation(StrEnum):
    SNAPSHOT_NOT_SEALED = "snapshot_not_sealed"
    INVENTORY_NOT_SEALED = "inventory_not_sealed"
    IN_FLIGHT_WORK = "in_flight_work"
    UNABANDONED_STAGED_SUBMISSION = "unabandoned_staged_submission"
    PENDING_FILES = "pending_files"
    CANDIDATE_VALIDATION_INCOMPLETE = "candidate_validation_incomplete"
    REPORTABLE_ATTACK_PATH_INCOMPLETE = "reportable_attack_path_incomplete"
    INCOMPLETE_CANDIDATE_NOT_DEFERRED = "incomplete_candidate_not_deferred"
    BASELINE_SURFACES_OPEN = "baseline_surfaces_open"
    FINDING_EVIDENCE_INCOMPLETE = "finding_evidence_incomplete"
    PARTIAL_REASON_MISSING = "partial_reason_missing"
    UNREVIEWED_SCOPE_MISSING = "unreviewed_scope_missing"
    SCHEMA_INVALID = "schema_invalid"
    DIGEST_INVALID = "digest_invalid"
    USER_CANCEL_PRECEDES_SEAL = "user_cancel_precedes_seal"


@dataclass(frozen=True, slots=True)
class PartialContractPreconditions:
    """Evidence required before a partial contract may be formally sealed."""

    snapshot_sealed: bool
    inventory_sealed: bool
    in_flight_work: int
    unabandoned_staged_submissions: int
    pending_files: int
    accepted_candidates_without_final_validation: int
    reportable_candidates_without_attack_path: int
    incomplete_candidates_not_deferred: int
    open_baseline_surfaces: int
    findings_without_complete_evidence: int
    partial_reason_present: bool
    unreviewed_scope_recorded: bool
    schemas_valid: bool
    digests_valid: bool
    user_cancel_committed: bool

    def __post_init__(self) -> None:
        for field_name in (
            "snapshot_sealed",
            "inventory_sealed",
            "partial_reason_present",
            "unreviewed_scope_recorded",
            "schemas_valid",
            "digests_valid",
            "user_cancel_committed",
        ):
            if not isinstance(getattr(self, field_name), bool):
                raise ValueError(f"{field_name} must be boolean")
        for field_name in (
            "in_flight_work",
            "unabandoned_staged_submissions",
            "pending_files",
            "accepted_candidates_without_final_validation",
            "reportable_candidates_without_attack_path",
            "incomplete_candidates_not_deferred",
            "open_baseline_surfaces",
            "findings_without_complete_evidence",
        ):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field_name} must be a non-negative integer")

    @property
    def violations(self) -> tuple[PartialSealViolation, ...]:
        checks = (
            (not self.snapshot_sealed, PartialSealViolation.SNAPSHOT_NOT_SEALED),
            (not self.inventory_sealed, PartialSealViolation.INVENTORY_NOT_SEALED),
            (self.in_flight_work > 0, PartialSealViolation.IN_FLIGHT_WORK),
            (
                self.unabandoned_staged_submissions > 0,
                PartialSealViolation.UNABANDONED_STAGED_SUBMISSION,
            ),
            (self.pending_files > 0, PartialSealViolation.PENDING_FILES),
            (
                self.accepted_candidates_without_final_validation > 0,
                PartialSealViolation.CANDIDATE_VALIDATION_INCOMPLETE,
            ),
            (
                self.reportable_candidates_without_attack_path > 0,
                PartialSealViolation.REPORTABLE_ATTACK_PATH_INCOMPLETE,
            ),
            (
                self.incomplete_candidates_not_deferred > 0,
                PartialSealViolation.INCOMPLETE_CANDIDATE_NOT_DEFERRED,
            ),
            (
                self.open_baseline_surfaces > 0,
                PartialSealViolation.BASELINE_SURFACES_OPEN,
            ),
            (
                self.findings_without_complete_evidence > 0,
                PartialSealViolation.FINDING_EVIDENCE_INCOMPLETE,
            ),
            (not self.partial_reason_present, PartialSealViolation.PARTIAL_REASON_MISSING),
            (
                not self.unreviewed_scope_recorded,
                PartialSealViolation.UNREVIEWED_SCOPE_MISSING,
            ),
            (not self.schemas_valid, PartialSealViolation.SCHEMA_INVALID),
            (not self.digests_valid, PartialSealViolation.DIGEST_INVALID),
            (
                self.user_cancel_committed,
                PartialSealViolation.USER_CANCEL_PRECEDES_SEAL,
            ),
        )
        return tuple(violation for failed, violation in checks if failed)

    @property
    def can_seal(self) -> bool:
        return not self.violations

    def require_sealable(self) -> None:
        if not self.can_seal:
            raise PartialContractNotSealable(tuple(self.violations))
