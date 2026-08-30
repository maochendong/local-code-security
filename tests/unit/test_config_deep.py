from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from code_security.config import ConfigError, ResourceLimits, default_config, load_config


def test_default_config_has_independent_standard_and_deep_limits() -> None:
    config = default_config()

    assert config.limits_for("standard") == ResourceLimits(
        max_wall_clock_seconds=14_400,
        max_model_calls=128,
        max_agent_tasks=64,
        max_total_input_tokens=4_000_000,
    )
    assert config.limits_for("deep") == ResourceLimits(
        max_wall_clock_seconds=86_400,
        max_model_calls=512,
        max_agent_tasks=256,
        max_total_input_tokens=16_000_000,
    )
    assert config.deep_scan.stop_after_no_new == 3
    assert config.deep_scan.max_discovery_passes == 12
    assert config.deep_scan.stop_after_consecutive_errors == 2


def test_load_config_reads_deep_policy_and_both_limit_profiles(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"

[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = { type = "conservative" }

[deep_scan]
stop_after_no_new = 4
max_discovery_passes = 15
stop_after_consecutive_errors = 3

[limits.standard]
max_wall_clock_seconds = 60
max_model_calls = 4
max_agent_tasks = 3
max_total_input_tokens = 100000

[limits.deep]
max_wall_clock_seconds = 600
max_model_calls = 40
max_agent_tasks = 30
max_total_input_tokens = 1000000
""",
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.limits_for("standard").max_model_calls == 4
    assert config.limits_for("deep").max_model_calls == 40
    assert config.deep_scan.max_discovery_passes == 15
    assert config.limits is config.limits_for("standard")
    recipe = config.public_recipe()
    assert recipe["limits"]["standard"]["max_model_calls"] == 4
    assert recipe["limits"]["deep"]["max_model_calls"] == 40
    assert recipe["deepScan"]["stop_after_no_new"] == 4


def test_standard_override_does_not_change_default_deep_limits(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = { type = "conservative" }
[limits.standard]
max_model_calls = 1
""",
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.limits_for("standard").max_model_calls == 1
    assert config.limits_for("deep").max_model_calls == 512


@pytest.mark.parametrize(
    ("field", "value", "message"),
    (
        ("stop_after_no_new", 0, "positive"),
        ("max_discovery_passes", 6, "at least 7"),
        ("stop_after_consecutive_errors", 0, "positive"),
    ),
)
def test_load_config_rejects_invalid_deep_policy(
    tmp_path: Path, field: str, value: int, message: str
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = {{ type = "conservative" }}
[deep_scan]
{field} = {value}
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=message):
        load_config(path)


def test_app_validation_rejects_invalid_deep_resource_limit() -> None:
    config = default_config()
    invalid = replace(
        config,
        deep_limits=replace(config.deep_limits, max_total_input_tokens=0),
    )

    with pytest.raises(ConfigError, match="deep resource limits must be positive"):
        # Exercise the same public load-time invariant without reaching into TOML parsing.
        invalid.validate()


def test_limits_for_rejects_unknown_scan_mode() -> None:
    config = default_config()

    with pytest.raises(ConfigError, match="scan mode must be standard or deep"):
        config.limits_for("turbo")


def test_example_config_declares_deep_policy_and_limits() -> None:
    root = Path(__file__).resolve().parents[2]
    config = load_config(root / "config.example.toml")

    assert config.deep_scan.max_discovery_passes == 12
    assert config.limits_for("deep").max_total_input_tokens == 16_000_000
