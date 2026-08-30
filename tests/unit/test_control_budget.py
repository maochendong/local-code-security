from __future__ import annotations

from dataclasses import dataclass

import pytest

from code_security.domain.budget import (
    BudgetDimension,
    ResourceBudget,
    ResourceCapacityRequest,
    ResourceTracker,
    TokenUsage,
)
from code_security.domain.errors import BudgetExceeded


@dataclass
class FakeClock:
    value: float = 100.0

    def monotonic(self) -> float:
        return self.value


def _tracker() -> ResourceTracker:
    return ResourceTracker(ResourceBudget(100, 5, 3, 10_000), FakeClock())


def test_default_calls_cannot_consume_held_future_capacity() -> None:
    tracker = _tracker()
    hold = tracker.reserve_capacity(
        "controls-and-finality",
        ResourceCapacityRequest(
            model_calls=3,
            agent_tasks=1,
            estimated_input_tokens=6_000,
        ),
    )

    for _ in range(2):
        reservation = tracker.begin_model_call(2_000)
        tracker.finish_model_call(reservation, TokenUsage.measured(2_000))

    with pytest.raises(BudgetExceeded) as raised:
        tracker.begin_model_call(1)
    assert BudgetDimension.MODEL_CALLS.value in raised.value.details["dimensions"]

    reservation = hold.begin_model_call(2_000)
    hold.finish_model_call(reservation, TokenUsage.measured(1_900))


def test_hold_release_returns_unused_capacity_exactly_once() -> None:
    tracker = _tracker()
    hold = tracker.reserve_capacity(
        "control",
        ResourceCapacityRequest(
            model_calls=3,
            agent_tasks=1,
            estimated_input_tokens=6_000,
        ),
    )

    assert not tracker.evaluate_model_call(6_001).allowed
    hold.release()
    assert tracker.evaluate_model_call(6_001).allowed
    with pytest.raises(ValueError, match="already released"):
        hold.release()


def test_hold_actions_consume_only_their_reserved_dimensions() -> None:
    tracker = _tracker()
    hold = tracker.reserve_capacity(
        "controls-and-finality",
        ResourceCapacityRequest(
            model_calls=1,
            agent_tasks=1,
            estimated_input_tokens=2_000,
        ),
    )

    hold.begin_agent_task()
    reservation = hold.begin_model_call(2_000)
    hold.abandon_model_call(reservation)

    with pytest.raises(ValueError, match="model-call capacity"):
        hold.begin_model_call(1)
    with pytest.raises(ValueError, match="agent-task capacity"):
        hold.begin_agent_task()


def test_reservation_checks_pending_calls_and_other_holds() -> None:
    tracker = _tracker()
    pending = tracker.begin_model_call(2_000)
    first = tracker.reserve_capacity(
        "first",
        ResourceCapacityRequest(
            model_calls=2,
            agent_tasks=1,
            estimated_input_tokens=4_000,
        ),
    )

    with pytest.raises(BudgetExceeded) as raised:
        tracker.reserve_capacity(
            "second",
            ResourceCapacityRequest(
                model_calls=3,
                agent_tasks=2,
                estimated_input_tokens=4_001,
            ),
        )
    assert set(raised.value.details["dimensions"]) == {
        BudgetDimension.MODEL_CALLS.value,
        BudgetDimension.TOTAL_INPUT_TOKENS.value,
    }

    tracker.finish_model_call(pending, TokenUsage.measured(1_500))
    first.release()


def test_wall_clock_is_checked_for_each_held_action() -> None:
    clock = FakeClock()
    tracker = ResourceTracker(ResourceBudget(1, 5, 3, 10_000), clock)
    hold = tracker.reserve_capacity(
        "control",
        ResourceCapacityRequest(
            model_calls=1,
            agent_tasks=1,
            estimated_input_tokens=100,
        ),
    )
    clock.value += 1

    with pytest.raises(BudgetExceeded) as raised:
        hold.begin_agent_task()
    assert raised.value.details["dimensions"] == (BudgetDimension.WALL_CLOCK.value,)
