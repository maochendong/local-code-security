from __future__ import annotations

from dataclasses import dataclass

import pytest
from hypothesis import given
from hypothesis import strategies as st

from code_security.domain.budget import (
    BudgetDimension,
    ResourceBudget,
    ResourceTracker,
    TokenUsage,
    UsageAvailability,
)
from code_security.domain.errors import BudgetExceeded, MonotonicClockRegression


@dataclass
class ManualClock:
    value: float = 100.0

    def monotonic(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def budget(**overrides: int | float) -> ResourceBudget:
    values: dict[str, int | float] = {
        "max_wall_clock_seconds": 10,
        "max_model_calls": 3,
        "max_agent_tasks": 2,
        "max_total_input_tokens": 10,
    }
    values.update(overrides)
    return ResourceBudget(**values)  # type: ignore[arg-type]


def test_standard_and_deep_defaults_match_the_frozen_recipe() -> None:
    assert ResourceBudget.standard_defaults() == ResourceBudget(14_400, 128, 64, 4_000_000)
    assert ResourceBudget.deep_defaults() == ResourceBudget(86_400, 512, 256, 16_000_000)


def test_model_call_limit_allows_n_calls_and_rejects_n_plus_one() -> None:
    tracker = ResourceTracker(budget(), ManualClock())
    for _ in range(3):
        reservation = tracker.begin_model_call(1)
        tracker.finish_model_call(reservation, TokenUsage.measured(1))

    assert tracker.snapshot().model_calls == 3
    assert tracker.evaluate_model_call(1).exhausted_dimensions == (
        BudgetDimension.MODEL_CALLS,
    )
    with pytest.raises(BudgetExceeded):
        tracker.begin_model_call(1)


def test_token_limit_checks_n_minus_one_n_and_n_plus_one() -> None:
    tracker = ResourceTracker(budget(), ManualClock())
    first = tracker.begin_model_call(9)
    tracker.finish_model_call(first, TokenUsage.measured(9))

    assert tracker.evaluate_model_call(1).allowed
    assert tracker.evaluate_model_call(2).exhausted_dimensions == (
        BudgetDimension.TOTAL_INPUT_TOKENS,
    )
    second = tracker.begin_model_call(1)
    tracker.finish_model_call(second, TokenUsage.measured(1))
    assert tracker.evaluate_continuation().exhausted_dimensions == (
        BudgetDimension.TOTAL_INPUT_TOKENS,
    )


def test_missing_provider_usage_is_unavailable_not_zero() -> None:
    tracker = ResourceTracker(budget(), ManualClock())
    measured = tracker.begin_model_call(4)
    tracker.finish_model_call(measured, TokenUsage.measured(4))
    missing = tracker.begin_model_call(3)
    tracker.finish_model_call(missing, TokenUsage.unavailable())

    snapshot = tracker.snapshot()
    assert snapshot.input_tokens.availability is UsageAvailability.UNAVAILABLE
    assert snapshot.input_tokens.input_tokens is None
    assert snapshot.measured_input_tokens == 4
    assert snapshot.unavailable_input_usage_calls == 1
    # Calls and wall clock remain enforceable even when token usage is unavailable.
    assert tracker.evaluate_model_call().allowed


def test_budget_error_reports_used_limits_and_unavailable_token_usage() -> None:
    tracker = ResourceTracker(
        budget(max_model_calls=1),
        ManualClock(),
    )
    reservation = tracker.begin_model_call(4)
    tracker.finish_model_call(reservation, TokenUsage.unavailable())

    with pytest.raises(BudgetExceeded) as raised:
        tracker.begin_model_call(2)

    diagnostics = raised.value.details["budget"]
    assert diagnostics["dimensions"] == ["model_calls"]
    assert diagnostics["usage"]["modelCalls"] == {"used": 1, "limit": 1}
    assert diagnostics["usage"]["totalInputTokens"] == {
        "used": None,
        "limit": 10,
        "usageAvailable": False,
        "measuredUsed": 0,
        "unavailableCalls": 1,
        "reservedEstimate": 0,
        "requestedEstimate": 2,
    }


def test_token_budget_error_reports_actual_and_requested_usage() -> None:
    tracker = ResourceTracker(budget(), ManualClock())
    reservation = tracker.begin_model_call(9)
    tracker.finish_model_call(reservation, TokenUsage.measured(9))

    with pytest.raises(BudgetExceeded) as raised:
        tracker.begin_model_call(2)

    diagnostics = raised.value.details["budget"]
    assert diagnostics["dimensions"] == ["total_input_tokens"]
    assert diagnostics["usage"]["totalInputTokens"] == {
        "used": 9,
        "limit": 10,
        "usageAvailable": True,
        "measuredUsed": 9,
        "unavailableCalls": 0,
        "reservedEstimate": 0,
        "requestedEstimate": 2,
    }


def test_abandoned_request_counts_as_a_call_with_unavailable_usage() -> None:
    tracker = ResourceTracker(budget(), ManualClock())
    reservation = tracker.begin_model_call(5)
    tracker.abandon_model_call(reservation)
    snapshot = tracker.snapshot()
    assert snapshot.model_calls == 1
    assert snapshot.pending_model_calls == 0
    assert snapshot.input_tokens.input_tokens is None


def test_pending_call_estimates_are_reserved_for_future_concurrency() -> None:
    tracker = ResourceTracker(budget(max_model_calls=4), ManualClock())
    reservation = tracker.begin_model_call(7)
    assert tracker.snapshot().reserved_estimated_input_tokens == 7
    assert tracker.evaluate_model_call(4).exhausted_dimensions == (
        BudgetDimension.TOTAL_INPUT_TOKENS,
    )
    tracker.finish_model_call(reservation, TokenUsage.measured(6))
    assert tracker.snapshot().reserved_estimated_input_tokens == 0


def test_wall_clock_uses_exact_limit_and_rejects_clock_regression() -> None:
    clock = ManualClock()
    tracker = ResourceTracker(budget(), clock)
    clock.advance(10)
    assert tracker.evaluate_continuation().exhausted_dimensions == (
        BudgetDimension.WALL_CLOCK,
    )
    clock.value = 109
    with pytest.raises(MonotonicClockRegression):
        tracker.snapshot()


def test_agent_task_limit_is_independent_from_model_usage() -> None:
    tracker = ResourceTracker(budget(), ManualClock())
    tracker.begin_agent_task()
    tracker.begin_agent_task()
    assert tracker.evaluate_agent_task().exhausted_dimensions == (
        BudgetDimension.AGENT_TASKS,
    )


@given(
    limit=st.integers(min_value=1, max_value=20),
    measured=st.integers(min_value=0, max_value=20),
    estimate=st.integers(min_value=0, max_value=20),
)
def test_token_preflight_is_equivalent_to_sum_exceeding_limit(
    limit: int, measured: int, estimate: int
) -> None:
    model_call_limit = max(measured > 0, 1) + 1
    tracker = ResourceTracker(
        budget(max_total_input_tokens=max(limit, measured), max_model_calls=model_call_limit),
        ManualClock(),
    )
    if measured:
        reservation = tracker.begin_model_call(0)
        tracker.finish_model_call(reservation, TokenUsage.measured(measured))
    actual_limit = max(limit, measured)
    exhausted = BudgetDimension.TOTAL_INPUT_TOKENS in tracker.evaluate_model_call(
        estimate
    ).exhausted_dimensions
    assert exhausted is (measured + estimate > actual_limit)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_wall_clock_seconds": 0},
        {"max_model_calls": 0},
        {"max_agent_tasks": -1},
        {"max_total_input_tokens": True},
    ],
)
def test_budget_rejects_non_positive_or_boolean_limits(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        budget(**kwargs)  # type: ignore[arg-type]
