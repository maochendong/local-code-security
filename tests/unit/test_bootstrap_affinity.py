from __future__ import annotations

from dataclasses import replace

import pytest

from code_security.adapters.sqlite import RepositoryError
from code_security.application.bootstrap import (
    _executor_affinity_digest,
    _persisted_resource_budget,
)
from code_security.config import ControlConfig, default_config
from code_security.contracts.resources import ResourceRegistry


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


def test_executor_affinity_covers_control_config_and_catalog_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resources = ResourceRegistry()
    base = default_config()
    configured = replace(
        base,
        controls=ControlConfig(enabled_profiles=("web-api",)),
    )

    base_digest = _executor_affinity_digest(
        base,
        resources,
        semgrep_rules_digest=resources.semgrep_rules().sha256,
    )
    configured_digest = _executor_affinity_digest(
        configured,
        resources,
        semgrep_rules_digest=resources.semgrep_rules().sha256,
    )
    assert configured_digest != base_digest

    monkeypatch.setattr(resources, "control_catalog_digest", lambda: "f" * 64)
    changed_catalog_digest = _executor_affinity_digest(
        base,
        resources,
        semgrep_rules_digest=resources.semgrep_rules().sha256,
    )
    assert changed_catalog_digest != base_digest
