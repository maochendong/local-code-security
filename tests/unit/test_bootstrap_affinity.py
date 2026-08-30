from __future__ import annotations

import pytest

from code_security.adapters.sqlite import RepositoryError
from code_security.application.bootstrap import _persisted_resource_budget


def test_persisted_resource_budget_preserves_all_four_dimensions() -> None:
    budget = _persisted_resource_budget(
        {
            "maxWallClockSeconds": 61.5,
            "maxModelCalls": 7,
            "maxAgentTasks": 5,
            "maxTotalInputTokens": 123_456,
        }
    )

    assert budget.max_wall_clock_seconds == 61.5
    assert budget.max_model_calls == 7
    assert budget.max_agent_tasks == 5
    assert budget.max_total_input_tokens == 123_456


@pytest.mark.parametrize(
    "payload",
    (
        {},
        {
            "maxWallClockSeconds": 60,
            "maxModelCalls": 7,
            "maxAgentTasks": 5,
        },
        {
            "maxWallClockSeconds": 60,
            "maxModelCalls": True,
            "maxAgentTasks": 5,
            "maxTotalInputTokens": 123_456,
        },
        {
            "maxWallClockSeconds": float("inf"),
            "maxModelCalls": 7,
            "maxAgentTasks": 5,
            "maxTotalInputTokens": 123_456,
        },
    ),
)
def test_persisted_resource_budget_fails_closed_on_invalid_data(
    payload: object,
) -> None:
    with pytest.raises(RepositoryError, match="persisted resource budget"):
        _persisted_resource_budget(payload)
