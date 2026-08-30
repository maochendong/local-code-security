from __future__ import annotations

from pathlib import Path

import pytest

from code_security.config import (
    ConfigError,
    ExecutionConfig,
    default_config,
    load_config,
)

_BASE_CONFIG = """
selected_model = "local"

[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = { type = "conservative" }
"""

_AGENT_SECTION = """
[agents.local]
command = ["code-security-agent-jsonl"]
protocol = "code-security-agent-jsonl/v1"
model_profile = "local"
"""

_FULL_AGENT_SECTION = """
[agents.local]
command = ["code-security-agent-jsonl"]
protocol = "code-security-agent-jsonl/v1"
model_profile = "local"
startup_timeout_seconds = 10
task_timeout_seconds = 1800
cancel_grace_seconds = 5
completion_exit_grace_seconds = 2
session_mode = "per_task"
"""


def _write_config(tmp_path: Path, *sections: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(_BASE_CONFIG + "".join(sections), encoding="utf-8")
    return path


def test_load_config_parses_full_agent_and_execution_sections(tmp_path: Path) -> None:
    path = _write_config(
        tmp_path,
        """
[agents.local]
command = ["code-security-agent-jsonl", "--verbose"]
protocol = "code-security-agent-jsonl/v1"
model_profile = "local"
startup_timeout_seconds = 5
task_timeout_seconds = 900
cancel_grace_seconds = 3
completion_exit_grace_seconds = 1
session_mode = "per_task"
allow_unsandboxed_agent = true

[execution]
threat_model = "agent:local"
discovery = "agent:local"
validation = "model:local"
attack_path = "model:local"
""",
    )

    config = load_config(path)

    agent = config.agents["local"]
    assert agent.command == ("code-security-agent-jsonl", "--verbose")
    assert agent.protocol == "code-security-agent-jsonl/v1"
    assert agent.model_profile == "local"
    assert agent.startup_timeout_seconds == 5
    assert agent.task_timeout_seconds == 900
    assert agent.cancel_grace_seconds == 3
    assert agent.completion_exit_grace_seconds == 1
    assert agent.session_mode == "per_task"
    assert agent.allow_unsandboxed_agent is True
    assert config.execution.backend_for("threat_model") == "agent:local"
    assert config.execution.backend_for("discovery") == "agent:local"
    assert config.execution.backend_for("validation") == "model:local"
    assert config.execution.backend_for("attack_path") == "model:local"


def test_agent_section_uses_documented_defaults(tmp_path: Path) -> None:
    config = load_config(_write_config(tmp_path, _AGENT_SECTION))

    agent = config.agents["local"]
    assert agent.startup_timeout_seconds == 10
    assert agent.task_timeout_seconds == 1800
    assert agent.cancel_grace_seconds == 5
    assert agent.completion_exit_grace_seconds == 2
    assert agent.session_mode == "per_task"
    assert agent.allow_unsandboxed_agent is False
    assert config.execution == ExecutionConfig()
    assert config.execution.backend_for("discovery") is None


def test_config_without_agent_sections_uses_empty_defaults(tmp_path: Path) -> None:
    config = load_config(_write_config(tmp_path))

    assert dict(config.agents) == {}
    assert config.execution == ExecutionConfig()


def test_default_config_has_no_agents_or_execution_overrides() -> None:
    config = default_config()

    assert dict(config.agents) == {}
    assert config.execution == ExecutionConfig()


def test_backend_for_rejects_unknown_phase() -> None:
    with pytest.raises(ConfigError, match="unknown execution phase"):
        ExecutionConfig().backend_for("retrospective")


def test_public_recipe_includes_agents_and_execution(tmp_path: Path) -> None:
    path = _write_config(
        tmp_path,
        _AGENT_SECTION,
        """
[execution]
threat_model = "agent:local"
""",
    )

    recipe = load_config(path).public_recipe()

    assert recipe["agents"] == {
        "local": {
            "protocol": "code-security-agent-jsonl/v1",
            "model_profile": "local",
            "session_mode": "per_task",
            "allow_unsandboxed_agent": False,
            "startup_timeout_seconds": 10,
            "task_timeout_seconds": 1800,
            "cancel_grace_seconds": 5,
            "completion_exit_grace_seconds": 2,
            "max_model_calls_per_task": 8,
            "command": ["code-security-agent-jsonl"],
        }
    }
    assert recipe["execution"] == {
        "threat_model": "agent:local",
        "discovery": None,
        "validation": None,
        "attack_path": None,
    }


@pytest.mark.parametrize(
    ("original", "replacement", "message"),
    (
        (
            'command = ["code-security-agent-jsonl"]',
            "command = []",
            "command must be a non-empty array",
        ),
        (
            'command = ["code-security-agent-jsonl"]',
            'command = ["code-security-agent-jsonl", ""]',
            "command must be a non-empty array",
        ),
        (
            'command = ["code-security-agent-jsonl"]',
            'command = "code-security-agent-jsonl"',
            "command must be an array",
        ),
        (
            'protocol = "code-security-agent-jsonl/v1"',
            'protocol = "code-security-agent-jsonl/v2"',
            "protocol must be exactly",
        ),
        (
            'session_mode = "per_task"',
            'session_mode = "per_scan"',
            "session_mode must be per_task",
        ),
        (
            "startup_timeout_seconds = 10",
            "startup_timeout_seconds = 0",
            "must be positive",
        ),
        (
            "task_timeout_seconds = 1800",
            "task_timeout_seconds = -1",
            "must be positive",
        ),
        (
            "cancel_grace_seconds = 5",
            "cancel_grace_seconds = 0",
            "must be positive",
        ),
        (
            "completion_exit_grace_seconds = 2",
            "completion_exit_grace_seconds = -0.5",
            "must be positive",
        ),
        (
            'model_profile = "local"',
            'model_profile = "missing"',
            "model_profile does not exist",
        ),
    ),
)
def test_load_config_rejects_invalid_agent_values(
    tmp_path: Path, original: str, replacement: str, message: str
) -> None:
    section = _FULL_AGENT_SECTION.replace(original, replacement)
    assert section != _FULL_AGENT_SECTION
    with pytest.raises(ConfigError, match=message):
        load_config(_write_config(tmp_path, section))


@pytest.mark.parametrize(
    ("line", "message"),
    (
        ('threat_model = "agent:ghost"', "references unknown agent"),
        ('validation = "model:ghost"', "references unknown model profile"),
        ('discovery = "local"', "model:<name> or agent:<name>"),
        ('attack_path = "agent:"', "model:<name> or agent:<name>"),
        ('threat_model = "worker:local"', "model:<name> or agent:<name>"),
    ),
)
def test_load_config_rejects_invalid_execution_backends(
    tmp_path: Path, line: str, message: str
) -> None:
    section = f"\n[execution]\n{line}\n"
    with pytest.raises(ConfigError, match=message):
        load_config(_write_config(tmp_path, _AGENT_SECTION, section))
