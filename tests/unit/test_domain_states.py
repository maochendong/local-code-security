from __future__ import annotations

from itertools import pairwise, product

import pytest
from hypothesis import given
from hypothesis import strategies as st

from code_security.domain.errors import DomainError, InvalidPhaseTransition, InvalidStateTransition
from code_security.domain.states import (
    STANDARD_PHASE_ORDER,
    ExitCode,
    ScanLifecycle,
    ScanPhase,
    ScanStatus,
    Severity,
    TerminalStateEvidence,
    can_transition_phase,
    can_transition_status,
    exit_code_for,
    require_phase_transition,
    require_status_transition,
)

EXPECTED_STATUS_EDGES = {
    (ScanStatus.QUEUED, ScanStatus.RUNNING),
    (ScanStatus.QUEUED, ScanStatus.CANCELLED),
    (ScanStatus.RUNNING, ScanStatus.COMPLETED),
    (ScanStatus.RUNNING, ScanStatus.COMPLETED_PARTIAL),
    (ScanStatus.RUNNING, ScanStatus.FAILED),
    (ScanStatus.RUNNING, ScanStatus.CANCELLED),
    (ScanStatus.RUNNING, ScanStatus.INTERRUPTED),
}


@pytest.mark.parametrize(("current", "requested"), product(ScanStatus, repeat=2))
def test_scan_status_fsm_has_only_the_declared_edges(
    current: ScanStatus, requested: ScanStatus
) -> None:
    expected = (current, requested) in EXPECTED_STATUS_EDGES
    assert can_transition_status(current, requested) is expected
    if expected:
        require_status_transition(current, requested)
    else:
        with pytest.raises(InvalidStateTransition):
            require_status_transition(current, requested)


@pytest.mark.parametrize(("current", "requested"), product(ScanPhase, repeat=2))
def test_standard_phase_fsm_only_advances_one_phase(
    current: ScanPhase, requested: ScanPhase
) -> None:
    expected_edges = set(pairwise(STANDARD_PHASE_ORDER))
    expected = (current, requested) in expected_edges
    assert can_transition_phase(current, requested) is expected
    if expected:
        require_phase_transition(current, requested)
    else:
        with pytest.raises(InvalidPhaseTransition):
            require_phase_transition(current, requested)


def test_lifecycle_is_immutable_and_cannot_advance_after_terminal() -> None:
    queued = ScanLifecycle()
    running = queued.start()
    inventory = running.advance(ScanPhase.INVENTORY)
    failed = inventory.finish(
        ScanStatus.FAILED,
        evidence=TerminalStateEvidence.no_contract(),
    )

    assert queued == ScanLifecycle()
    assert running.phase is ScanPhase.PREFLIGHT
    assert failed.status is ScanStatus.FAILED
    with pytest.raises(InvalidStateTransition):
        failed.advance(ScanPhase.SEMANTIC_CHUNKS)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (ScanStatus.CANCELLED, ExitCode.USER_CANCELLED),
        (ScanStatus.FAILED, ExitCode.SCAN_INCOMPLETE),
        (ScanStatus.INTERRUPTED, ExitCode.SCAN_INCOMPLETE),
        (ScanStatus.COMPLETED_PARTIAL, ExitCode.SCAN_INCOMPLETE),
        (ScanStatus.COMPLETED, ExitCode.SUCCESS),
    ],
)
def test_terminal_status_has_priority_over_finding_policy(
    status: ScanStatus, expected: ExitCode
) -> None:
    assert exit_code_for(status, [Severity.CRITICAL], Severity.LOW) is (
        ExitCode.POLICY_FINDING if status is ScanStatus.COMPLETED else expected
    )


@given(
    finding=st.sampled_from(list(Severity)),
    threshold=st.sampled_from(list(Severity)),
)
def test_completed_scan_finding_threshold_is_ordered(
    finding: Severity, threshold: Severity
) -> None:
    expected = (
        ExitCode.POLICY_FINDING
        if finding.rank >= threshold.rank
        else ExitCode.SUCCESS
    )
    assert exit_code_for(ScanStatus.COMPLETED, [finding], threshold) is expected


def test_exit_code_is_undefined_before_terminal_state() -> None:
    with pytest.raises(DomainError) as raised:
        exit_code_for(ScanStatus.RUNNING)
    assert raised.value.code == "SCAN_NOT_TERMINAL"


@pytest.mark.parametrize(
    ("status", "valid_evidence"),
    [
        (ScanStatus.COMPLETED, TerminalStateEvidence.complete_contract()),
        (ScanStatus.COMPLETED_PARTIAL, TerminalStateEvidence.partial_contract()),
        (ScanStatus.FAILED, TerminalStateEvidence.no_contract()),
        (ScanStatus.CANCELLED, TerminalStateEvidence.no_contract()),
        (ScanStatus.INTERRUPTED, TerminalStateEvidence.no_contract()),
    ],
)
def test_terminal_status_requires_matching_contract_and_coverage_evidence(
    status: ScanStatus, valid_evidence: TerminalStateEvidence
) -> None:
    lifecycle = ScanLifecycle().start()
    assert lifecycle.finish(status, evidence=valid_evidence).status is status
    invalid_evidence = (
        TerminalStateEvidence.no_contract()
        if valid_evidence.formal_contract_sealed
        else TerminalStateEvidence.complete_contract()
    )
    with pytest.raises(InvalidStateTransition):
        lifecycle.finish(status, evidence=invalid_evidence)


def test_terminal_evidence_rejects_conflicting_coverage_and_non_booleans() -> None:
    with pytest.raises(ValueError):
        TerminalStateEvidence(True, True, True)
    with pytest.raises(TypeError):
        TerminalStateEvidence(1, False, False)  # type: ignore[arg-type]
