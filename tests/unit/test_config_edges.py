from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from code_security.config import (
    AgentConfig,
    AppConfig,
    ConfigError,
    ModelProfile,
    ResourceLimits,
    SchedulerConfig,
    SecurityConfig,
    SemgrepConfig,
    TokenizerConfig,
    _validate_app_config,
    default_state_dir,
    load_config,
)


def _profile(**changes: Any) -> ModelProfile:
    values: dict[str, Any] = {
        "name": "local",
        "base_url": "http://127.0.0.1:8000/v1",
        "model": "qwen",
        "tokenizer": TokenizerConfig(kind="conservative"),
    }
    values.update(changes)
    return ModelProfile(**values)


def _app(**changes: Any) -> AppConfig:
    values: dict[str, Any] = {
        "state_dir": Path("state"),
        "selected_model": "local",
        "models": {"local": _profile()},
    }
    values.update(changes)
    return AppConfig(**values)


@pytest.mark.parametrize(
    ("value", "message"),
    (
        ({"type": "mystery"}, "tokenizer.type"),
        ({"type": "file", "path": "tokenizer.json"}, "requires path and sha256"),
        (
            {"type": "file", "path": "tokenizer.json", "sha256": "short"},
            "64-character",
        ),
        ({"type": "endpoint", "url": "http://tokenizer.test"}, "requires url and model"),
        (
            {
                "type": "endpoint",
                "url": "http://user:secret@tokenizer.test",
                "model": "qwen",
            },
            "must not contain credentials",
        ),
        ({"type": "conservative", "chars_per_token": 0}, "must be positive"),
        ({"type": "conservative", "safety_margin": 1}, "must be in"),
        ({"type": "conservative", "fallback": "implicit"}, "only be conservative"),
    ),
)
def test_tokenizer_mapping_rejects_unsafe_or_ambiguous_values(
    value: dict[str, object], message: str
) -> None:
    with pytest.raises(ConfigError, match=message):
        TokenizerConfig.from_mapping(value)


@pytest.mark.parametrize(
    ("changes", "message"),
    (
        ({"base_url": "model.test/v1"}, "absolute http"),
        ({"base_url": "http://user:secret@model.test/v1"}, "credentials"),
        ({"model": ""}, "model is required"),
        ({"working_context": 16_383}, "max_output_tokens <= working_context"),
        ({"structured_output": "text"}, "structured_output is invalid"),
        ({"reasoning_mode": "automatic"}, "reasoning_mode is invalid"),
        ({"reasoning_request": {}}, "explicitly disable thinking"),
        ({"max_schema_retries": 3}, "between 0 and 2"),
        ({"qualification": "unknown"}, "qualification is invalid"),
    ),
)
def test_model_profile_rejects_values_that_break_backend_contract(
    changes: dict[str, object], message: str
) -> None:
    profile = replace(_profile(), **changes)
    with pytest.raises(ConfigError, match=message):
        profile.validate()


def test_reasoning_request_must_be_a_table_and_cannot_override_host_fields() -> None:
    base: dict[str, object] = {
        "base_url": "http://127.0.0.1:8000/v1",
        "model": "qwen",
        "tokenizer": {"type": "conservative"},
    }
    with pytest.raises(ConfigError, match="reasoning_request must be a table"):
        ModelProfile.from_mapping(
            "edge",
            {**base, "reasoning_request": ["disabled"]},
        )
    with pytest.raises(ConfigError, match=r"cannot override request fields.*messages"):
        ModelProfile.from_mapping(
            "edge",
            {**base, "reasoning_request": {"messages": []}},
        )


@pytest.mark.parametrize(
    ("changes", "message"),
    (
        (
            {"scheduler": SchedulerConfig(max_active_scans=0)},
            "concurrency limits must be positive",
        ),
        (
            {"scheduler": SchedulerConfig(per_target_limit=0)},
            "concurrency limits must be positive",
        ),
        (
            {"scheduler": SchedulerConfig(max_model_requests=2)},
            "max_model_requests = 1",
        ),
        (
            {"scheduler": SchedulerConfig(max_active_scans=1, per_target_limit=2)},
            "cannot exceed",
        ),
        (
            {"limits": replace(ResourceLimits(), max_model_calls=0)},
            "resource limits must be positive",
        ),
        (
            {"semgrep": SemgrepConfig(command=("semgrep", "scan"))},
            "exactly one executable",
        ),
        (
            {"semgrep": SemgrepConfig(command=("",))},
            "exactly one executable",
        ),
        (
            {"semgrep": SemgrepConfig(expected_version="latest")},
            "exact semantic version",
        ),
        (
            {"semgrep": SemgrepConfig(timeout_seconds=0)},
            "Semgrep limits must be positive",
        ),
        (
            {"security": SecurityConfig(max_response_bytes=0)},
            "security size limits must be positive",
        ),
    ),
)
def test_app_validation_rejects_invalid_operational_limits(
    changes: dict[str, object], message: str
) -> None:
    with pytest.raises(ConfigError, match=message):
        _validate_app_config(_app(**changes))


def test_app_validation_rejects_unknown_selected_profile() -> None:
    with pytest.raises(ConfigError, match="selected model profile does not exist"):
        _validate_app_config(_app(selected_model="missing"))


def test_app_validation_rejects_benchmark_before_selected_model_or_url_checks() -> None:
    benchmark = _profile(
        base_url="not-a-url",
        qualification="benchmark_qualified",
        qualification_bundle=Path("missing-receipt"),
    )
    config = _app(selected_model="missing", models={"benchmark": benchmark})

    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        config.validate()


def test_candidate_and_agent_model_call_caps_are_public_and_bounded() -> None:
    agent = AgentConfig(
        command=("code-security-agent-jsonl",),
        protocol="code-security-agent-jsonl/v1",
        model_profile="local",
    )
    config = _app(agents={"reference": agent})

    assert config.security.max_candidates_per_scan == 25
    assert agent.max_model_calls_per_task == 8
    assert config.public_recipe()["security"]["maxCandidatesPerScan"] == 25
    assert config.public_recipe()["agents"]["reference"]["max_model_calls_per_task"] == 8

    with pytest.raises(ConfigError, match="max_candidates_per_scan"):
        _validate_app_config(
            _app(security=SecurityConfig(max_candidates_per_scan=101))
        )
    with pytest.raises(ConfigError, match="max_model_calls_per_task"):
        replace(agent, max_model_calls_per_task=0).validate()


def test_default_state_dir_obeys_xdg_then_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CODE_SECURITY_STATE_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert default_state_dir() == (tmp_path / "xdg" / "code-security").resolve()

    monkeypatch.delenv("XDG_STATE_HOME")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert default_state_dir() == (
        tmp_path / "home" / ".local" / "state" / "code-security"
    ).resolve()


@pytest.mark.parametrize("contents", ("broken = [", "selected_model = 'local'"))
def test_load_config_reports_unreadable_or_incomplete_toml(
    tmp_path: Path, contents: str
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(contents, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)

    with pytest.raises(ConfigError, match="cannot load config"):
        load_config(tmp_path / "missing.toml")


def test_load_config_accepts_nested_limits_and_allowlisted_endpoint(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    rules_path = tmp_path / "rules"
    path.write_text(
        f"""
state_dir = "{tmp_path / 'state'}"
selected_model = "local"

[scheduler]
max_active_scans = 2
max_model_requests = 1
per_target_limit = 2

[limits.standard]
max_wall_clock_seconds = 60
max_model_calls = 4
max_agent_tasks = 3
max_total_input_tokens = 100000

[semgrep]
command = ["semgrep"]
expected_version = "1.170.0+local"
rules_path = "{rules_path}"
timeout_seconds = 30
max_output_bytes = 4096

[security]
max_file_bytes = 1024
max_response_bytes = 2048
allowed_tokenizer_hosts = ["TOKENIZER.TEST"]

[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
structured_output = "grammar"
reasoning_mode = "enabled"
reasoning_request = {{}}
qualification = "compatible"
tokenizer = {{ type = "endpoint", url = "http://tokenizer.test/tokenize", model = "qwen" }}
""",
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.limits.max_model_calls == 4
    assert config.semgrep.rules_path == rules_path.resolve()
    assert config.model.tokenizer.kind == "endpoint"
    assert config.public_recipe()["semgrep"]["rulesPath"] == str(rules_path.resolve())


def test_file_tokenizer_path_is_serialized_in_public_profile(tmp_path: Path) -> None:
    tokenizer_path = tmp_path / "tokenizer.json"
    tokenizer = TokenizerConfig.from_mapping(
        {"type": "file", "path": str(tokenizer_path), "sha256": "a" * 64}
    )
    profile = _profile(tokenizer=tokenizer)

    assert profile.public_dict()["tokenizer"]["path"] == str(tokenizer_path)
