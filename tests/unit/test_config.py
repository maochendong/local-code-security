from __future__ import annotations

from pathlib import Path

import pytest

from code_security.config import ConfigError, default_config, load_config


def test_default_config_is_explicit_and_experimental(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODE_SECURITY_STATE_DIR", "/tmp/code-security-test-state")
    config = default_config()
    assert config.model.tokenizer.kind == "conservative"
    assert config.model.qualification == "experimental"
    assert config.model.working_context == 65_536
    assert config.model.max_output_tokens == 16_384


def test_load_config_rejects_bare_tokenizer(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = "qwen"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="explicit table"):
        load_config(path)


def test_load_config_rejects_small_completion_budget(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
working_context = 65536
max_output_tokens = 8192
tokenizer = { type = "conservative", chars_per_token = 3.0 }
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="at least 16384"):
        load_config(path)


def test_tokenizer_endpoint_must_be_allowlisted(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = { type = "endpoint", url = "https://tokenizer.example.test/tokenize", model = "qwen" }
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="not allowed"):
        load_config(path)


def test_public_recipe_contains_no_api_key_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VERY_SECRET_KEY", "secret-sentinel")
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
state_dir = "{tmp_path / 'state'}"
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
api_key_env = "VERY_SECRET_KEY"
tokenizer = {{ type = "conservative", chars_per_token = 3.0 }}
""",
        encoding="utf-8",
    )
    recipe = load_config(path).public_recipe()
    assert "secret-sentinel" not in repr(recipe)
    assert recipe["model"]["api_key_env"] == "VERY_SECRET_KEY"
