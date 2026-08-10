from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from itertools import pairwise

from .errors import DomainError, ErrorCode, InvalidPhaseTransition, InvalidStateTransition


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_PARTIAL = "completed_partial"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"

    @property
    def is_terminal(self) -> bool:
        return self in TERMINAL_SCAN_STATUSES

    @property
    def has_formal_contract(self) -> bool:
        return self in {ScanStatus.COMPLETED, ScanStatus.COMPLETED_PARTIAL}


TERMINAL_SCAN_STATUSES = frozenset(
    {
        ScanStatus.COMPLETED,
        ScanStatus.COMPLETED_PARTIAL,
        ScanStatus.FAILED,
        ScanStatus.CANCELLED,
        ScanStatus.INTERRUPTED,
    }
)

_STATUS_TRANSITIONS: dict[ScanStatus, frozenset[ScanStatus]] = {
    ScanStatus.QUEUED: frozenset({ScanStatus.RUNNING, ScanStatus.CANCELLED}),
    ScanStatus.RUNNING: TERMINAL_SCAN_STATUSES,
    ScanStatus.COMPLETED: frozenset(),
    ScanStatus.COMPLETED_PARTIAL: frozenset(),
    ScanStatus.FAILED: frozenset(),
    ScanStatus.CANCELLED: frozenset(),
    ScanStatus.INTERRUPTED: frozenset(),
}


def can_transition_status(current: ScanStatus, requested: ScanStatus) -> bool:
    return requested in _STATUS_TRANSITIONS[current]


def require_status_transition(current: ScanStatus, requested: ScanStatus) -> None:
    if not can_transition_status(current, requested):
        raise InvalidStateTransition(current, requested)


class ScanPhase(StrEnum):
    """The deterministic Standard Scan phase order.

    A phase records work, not terminal status. Failures and cancellations leave
    the phase at the point where work stopped and transition ``ScanStatus``.
    """

    QUEUED = "queued"
    PREFLIGHT = "preflight"
    INVENTORY = "inventory"
    SEMANTIC_CHUNKS = "semantic_chunks"
    SEMGREP = "semgrep"
    THREAT_MODEL = "threat_model"
    DISCOVERY = "discovery"
    CANONICALIZATION = "canonicalization"
    VALIDATION = "validation"
    ATTACK_PATH = "attack_path"
    COVERAGE = "coverage"
    CONTRACTS = "contracts"
    REPORTS = "reports"
    FINALIZATION = "finalization"

    # Stable aliases used in externally visible phase descriptions.
    STATIC_ANALYSIS = "semgrep"
    COVERAGE_VALIDATION = "coverage"
    SEAL = "finalization"
    RENDER = "reports"


STANDARD_PHASE_ORDER: tuple[ScanPhase, ...] = (
    ScanPhase.QUEUED,
    ScanPhase.PREFLIGHT,
    ScanPhase.INVENTORY,
    ScanPhase.SEMANTIC_CHUNKS,
    ScanPhase.SEMGREP,
    ScanPhase.THREAT_MODEL,
    ScanPhase.DISCOVERY,
    ScanPhase.CANONICALIZATION,
    ScanPhase.VALIDATION,
    ScanPhase.ATTACK_PATH,
    ScanPhase.COVERAGE,
    ScanPhase.CONTRACTS,
    ScanPhase.REPORTS,
    ScanPhase.FINALIZATION,
)

_NEXT_PHASE: dict[ScanPhase, ScanPhase] = dict(pairwise(STANDARD_PHASE_ORDER))


def next_phase(current: ScanPhase) -> ScanPhase | None:
    return _NEXT_PHASE.get(current)


def can_transition_phase(current: ScanPhase, requested: ScanPhase) -> bool:
    return next_phase(current) is requested


def require_phase_transition(current: ScanPhase, requested: ScanPhase) -> None:
    if not can_transition_phase(current, requested):
        raise InvalidPhaseTransition(current, requested)


@dataclass(frozen=True, slots=True)
class ScanLifecycle:
    status: ScanStatus = ScanStatus.QUEUED
    phase: ScanPhase = ScanPhase.QUEUED

    def __post_init__(self) -> None:
        if self.status is ScanStatus.QUEUED and self.phase is not ScanPhase.QUEUED:
            raise InvalidStateTransition(self.status, f"phase={self.phase}")
        if self.status is ScanStatus.RUNNING and self.phase is ScanPhase.QUEUED:
            raise InvalidStateTransition(self.status, f"phase={self.phase}")

    def start(self) -> ScanLifecycle:
        require_status_transition(self.status, ScanStatus.RUNNING)
        require_phase_transition(self.phase, ScanPhase.PREFLIGHT)
        return ScanLifecycle(status=ScanStatus.RUNNING, phase=ScanPhase.PREFLIGHT)

    def advance(self, requested: ScanPhase) -> ScanLifecycle:
        if self.status is not ScanStatus.RUNNING:
            raise InvalidStateTransition(self.status, f"advance_phase={requested}")
        require_phase_transition(self.phase, requested)
        return ScanLifecycle(status=self.status, phase=requested)

    def finish(
        self,
        requested: ScanStatus,
        *,
        evidence: TerminalStateEvidence,
    ) -> ScanLifecycle:
        require_status_transition(self.status, requested)
        require_terminal_invariants(requested, evidence)
        return ScanLifecycle(status=requested, phase=self.phase)


@dataclass(frozen=True, slots=True)
class TerminalStateEvidence:
    """Formal-contract facts required for a terminal state transition."""

    formal_contract_sealed: bool
    coverage_complete: bool
    coverage_partial: bool

    def __post_init__(self) -> None:
        for field_name in (
            "formal_contract_sealed",
            "coverage_complete",
            "coverage_partial",
        ):
            if not isinstance(getattr(self, field_name), bool):
                raise TypeError(f"{field_name} must be boolean")
        if self.coverage_complete and self.coverage_partial:
            raise ValueError("coverage cannot be both complete and partial")

    @classmethod
    def no_contract(cls) -> TerminalStateEvidence:
        return cls(False, False, False)

    @classmethod
    def complete_contract(cls) -> TerminalStateEvidence:
        return cls(True, True, False)

    @classmethod
    def partial_contract(cls) -> TerminalStateEvidence:
        return cls(True, False, True)


def require_terminal_invariants(
    status: ScanStatus,
    evidence: TerminalStateEvidence,
) -> None:
    if not status.is_terminal:
        raise InvalidStateTransition(status, "terminal invariant validation")
    if status is ScanStatus.COMPLETED:
        valid = evidence == TerminalStateEvidence.complete_contract()
    elif status is ScanStatus.COMPLETED_PARTIAL:
        valid = evidence == TerminalStateEvidence.partial_contract()
    else:
        valid = evidence == TerminalStateEvidence.no_contract()
    if not valid:
        raise InvalidStateTransition(status, "terminal contract invariant mismatch")


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def meets_or_exceeds(self, threshold: Severity) -> bool:
        return self.rank >= threshold.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ExitCode(IntEnum):
    SUCCESS = 0
    POLICY_FINDING = 1
    SCAN_INCOMPLETE = 2
    USER_CANCELLED = 130


def exit_code_for(
    status: ScanStatus,
    finding_severities: Iterable[Severity] = (),
    fail_on_severity: Severity | None = None,
) -> ExitCode:
    """Apply the documented terminal-state-first exit-code priority."""

    if not status.is_terminal:
        raise DomainError(
            ErrorCode.SCAN_NOT_TERMINAL,
            "an exit code is only defined for a terminal scan",
            details={"status": status},
        )
    if status is ScanStatus.CANCELLED:
        return ExitCode.USER_CANCELLED
    if status in {
        ScanStatus.FAILED,
        ScanStatus.INTERRUPTED,
        ScanStatus.COMPLETED_PARTIAL,
    }:
        return ExitCode.SCAN_INCOMPLETE
    if fail_on_severity is not None and any(
        severity.meets_or_exceeds(fail_on_severity) for severity in finding_severities
    ):
        return ExitCode.POLICY_FINDING
    return ExitCode.SUCCESS
