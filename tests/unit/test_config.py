from __future__ import annotations

from pathlib import Path

import pytest

from code_security.config import ConfigError, ControlConfig, default_config, load_config


def test_default_config_is_explicit_and_experimental(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODE_SECURITY_STATE_DIR", "/tmp/code-security-test-state")
    config = default_config()
    assert config.model.tokenizer.kind == "conservative"
    assert config.model.qualification == "experimental"
    assert config.model.working_context == 65_536
    assert config.model.max_output_tokens == 16_384
    assert config.controls == ControlConfig()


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


def test_nonselected_model_tokenizer_endpoint_must_also_be_allowlisted(
    tmp_path: Path,
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = { type = "conservative" }

[models.routed]
base_url = "http://127.0.0.1:8001/v1"
model = "deepseek"
tokenizer = { type = "endpoint", url = "https://bad.test/t", model = "deepseek" }

[execution]
validation = "model:routed"
""",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match=r"models\.routed.*not allowed"):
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


def test_public_recipe_freezes_routed_models_and_security_limits(
    tmp_path: Path,
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"

[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = { type = "conservative" }

[models.routed]
base_url = "http://127.0.0.1:8001/v1"
model = "deepseek"
tokenizer = { type = "conservative" }

[execution]
validation = "model:routed"

[security]
max_file_bytes = 12345
max_response_bytes = 23456

[semgrep]
max_output_bytes = 34567
""",
        encoding="utf-8",
    )

    recipe = load_config(path).public_recipe()

    assert list(recipe["models"]) == ["local", "routed"]
    assert recipe["models"]["routed"]["model"] == "deepseek"
    assert recipe["execution"]["validation"] == "model:routed"
    assert recipe["security"]["maxFileBytes"] == 12345
    assert recipe["security"]["maxResponseBytes"] == 23456
    assert recipe["semgrep"]["maxOutputBytes"] == 34567


def test_controls_config_is_validated_and_frozen_in_recipes(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        """
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = { type = "conservative" }

[controls]
enabled_profiles = ["web-api", "access-control"]
disabled_profiles = ["mobile-client"]
max_controls_per_pack = 8
max_candidate_proposals_per_pack = 20
""",
        encoding="utf-8",
    )

    config = load_config(path)

    assert config.controls.enabled_profiles == ("access-control", "web-api")
    assert config.controls.disabled_profiles == ("mobile-client",)
    assert config.public_recipe()["controls"] == {
        "enabledProfiles": ["access-control", "web-api"],
        "disabledProfiles": ["mobile-client"],
        "maxControlsPerPack": 8,
        "maxCandidateProposalsPerPack": 20,
    }
    assert config.executor_capability_recipe()["controls"] == config.public_recipe()[
        "controls"
    ]


@pytest.mark.parametrize(
    ("body", "message"),
    (
        (
            'enabled_profiles = ["web-api"]\ndisabled_profiles = ["web-api"]',
            "both enabled and disabled",
        ),
        ('enabled_profiles = ["unknown"]', "unknown profile"),
        ("max_controls_per_pack = 7", "between 8 and 12"),
        ("max_candidate_proposals_per_pack = 21", "between 1 and 20"),
    ),
)
def test_controls_config_rejects_invalid_values(
    tmp_path: Path, body: str, message: str
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
selected_model = "local"
[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen"
tokenizer = {{ type = "conservative" }}

[controls]
{body}
""",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match=message):
        load_config(path)
