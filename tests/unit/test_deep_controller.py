from __future__ import annotations

import json
from importlib.resources import files

import pytest

from code_security.domain import (
    FIXED_DEEP_FOCUSES,
    DeepPassController,
    DeepPassDirective,
    DeepPassStatus,
    DeepScanPolicy,
    DeepStopDecision,
    DeepStopReason,
    RiskSurface,
)


def _start(controller: DeepPassController, **signals: object) -> DeepPassDirective:
    decision = controller.start_next(**signals)  # type: ignore[arg-type]
    assert isinstance(decision, DeepPassDirective)
    return decision


def test_deep_scan_runs_all_fixed_focuses_before_saturation() -> None:
    controller = DeepPassController(DeepScanPolicy(stop_after_no_new=3))

    observed = []
    for expected_index, _expected_focus in enumerate(FIXED_DEEP_FOCUSES, start=1):
        directive = _start(controller)
        observed.append(directive.focus.focus_id)
        assert directive.pass_index == expected_index
        result = controller.complete(directive, new_candidates=0)
        if expected_index < len(FIXED_DEEP_FOCUSES):
            assert result.stop_reason is None

    assert observed == [focus.focus_id for focus in FIXED_DEEP_FOCUSES]
    assert result.stop_reason is DeepStopReason.SATURATED
    stopped = controller.start_next()
    assert stopped == DeepStopDecision(
        reason=DeepStopReason.SATURATED,
        passes_attempted=7,
        no_new_streak=7,
        consecutive_errors=0,
    )


def test_new_candidate_resets_no_new_and_success_resets_errors() -> None:
    controller = DeepPassController(
        DeepScanPolicy(stop_after_no_new=3, stop_after_consecutive_errors=2)
    )

    first = _start(controller)
    failed = controller.fail(first, error_code="MODEL_TIMEOUT")
    assert failed.status is DeepPassStatus.FAILED
    assert failed.no_new_streak == 0
    assert failed.consecutive_errors == 1

    second = _start(controller)
    completed = controller.complete(second, new_candidates=2)
    assert completed.status is DeepPassStatus.COMPLETED
    assert completed.no_new_streak == 0
    assert completed.consecutive_errors == 0

    third = _start(controller)
    empty = controller.complete(third, new_candidates=0)
    assert empty.no_new_streak == 1


def test_consecutive_errors_stop_without_counting_as_no_new() -> None:
    controller = DeepPassController(
        DeepScanPolicy(stop_after_consecutive_errors=2)
    )

    first = _start(controller)
    controller.complete(first, new_candidates=0)
    second = _start(controller)
    controller.fail(second, error_code="MODEL_TIMEOUT")
    third = _start(controller)
    stopped = controller.fail(third, error_code="MODEL_SCHEMA_INVALID")

    assert stopped.no_new_streak == 1
    assert stopped.consecutive_errors == 2
    assert stopped.stop_reason is DeepStopReason.CONSECUTIVE_ERRORS
    assert isinstance(controller.start_next(), DeepStopDecision)


def test_pass_cap_is_a_distinct_discovery_stop_reason() -> None:
    controller = DeepPassController(
        DeepScanPolicy(
            stop_after_no_new=99,
            max_discovery_passes=len(FIXED_DEEP_FOCUSES),
        )
    )

    for _ in FIXED_DEEP_FOCUSES:
        directive = _start(controller)
        result = controller.complete(directive, new_candidates=1)

    assert result.stop_reason is DeepStopReason.CAPPED
    assert controller.start_next() == DeepStopDecision(
        reason=DeepStopReason.CAPPED,
        passes_attempted=7,
        no_new_streak=0,
        consecutive_errors=0,
    )


def test_adaptive_focus_uses_deterministic_priority_and_strict_taxonomy() -> None:
    controller = DeepPassController(DeepScanPolicy(stop_after_no_new=99))
    for _ in FIXED_DEEP_FOCUSES:
        controller.complete(_start(controller), new_candidates=1)

    directive = _start(
        controller,
        needs_follow_up=(RiskSurface.NETWORK_SSRF,),
        deferred=(RiskSurface.AUTHORIZATION,),
        unreviewed=(RiskSurface.INJECTION,),
    )
    assert directive.focus.focus_id == "adaptive:network-ssrf"
    assert directive.focus.surface_ids == (RiskSurface.NETWORK_SSRF,)
    assert directive.focus.adaptive is True

    controller.complete(directive, new_candidates=1)
    with pytest.raises(ValueError, match="unknown adaptive risk surface"):
        controller.start_next(needs_follow_up=("model-invented-focus",))


def test_adaptive_focus_rotates_deterministically_without_signals() -> None:
    controller = DeepPassController(DeepScanPolicy(stop_after_no_new=99))
    for _ in FIXED_DEEP_FOCUSES:
        controller.complete(_start(controller), new_candidates=1)

    first = _start(controller)
    controller.complete(first, new_candidates=1)
    second = _start(controller)

    assert first.focus.focus_id == "adaptive:authentication"
    assert second.focus.focus_id == "adaptive:authorization"


def test_failed_fixed_focus_is_retried_before_adaptive_focuses() -> None:
    controller = DeepPassController(DeepScanPolicy(stop_after_no_new=99))

    failed = _start(controller)
    controller.fail(failed, error_code="MODEL_TIMEOUT")
    for _ in FIXED_DEEP_FOCUSES[1:]:
        controller.complete(_start(controller), new_candidates=1)

    retry = _start(controller)
    assert retry.pass_index == len(FIXED_DEEP_FOCUSES) + 1
    assert retry.focus == FIXED_DEEP_FOCUSES[0]

    controller.complete(retry, new_candidates=1)
    assert _start(controller).focus.adaptive is True


def test_budget_stop_is_terminal_without_advancing_saturation_or_errors() -> None:
    controller = DeepPassController()
    directive = _start(controller)

    stopped = controller.stop(directive)

    assert stopped.status is DeepPassStatus.BUDGET_STOPPED
    assert stopped.stop_reason is DeepStopReason.BUDGET_EXHAUSTED
    assert stopped.no_new_streak == 0
    assert stopped.consecutive_errors == 0
    assert controller.start_next() == DeepStopDecision(
        reason=DeepStopReason.BUDGET_EXHAUSTED,
        passes_attempted=1,
        no_new_streak=0,
        consecutive_errors=0,
    )


def test_controller_rejects_invalid_policy_and_out_of_order_results() -> None:
    with pytest.raises(ValueError, match="at least 7"):
        DeepScanPolicy(max_discovery_passes=6)
    with pytest.raises(ValueError, match="positive"):
        DeepScanPolicy(stop_after_no_new=0)

    controller = DeepPassController()
    directive = _start(controller)
    with pytest.raises(ValueError, match="already active"):
        controller.start_next()
    with pytest.raises(ValueError, match="non-negative"):
        controller.complete(directive, new_candidates=-1)

    other = DeepPassDirective(directive.pass_index, FIXED_DEEP_FOCUSES[1])
    with pytest.raises(ValueError, match="active pass"):
        controller.complete(other, new_candidates=0)


def test_fixed_focuses_are_declared_in_the_bundled_taxonomy() -> None:
    resource = files("code_security").joinpath("resources", "taxonomy", "v1.json")
    taxonomy = json.loads(resource.read_text(encoding="utf-8"))

    declared = {
        item["id"]: tuple(item["surfaceIds"]) for item in taxonomy["deepFocuses"]
    }
    assert declared == {
        focus.focus_id: tuple(surface.value for surface in focus.surface_ids)
        for focus in FIXED_DEEP_FOCUSES
    }
