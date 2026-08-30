from __future__ import annotations

from pathlib import Path

import pytest

from code_security.config import ConfigError, McpConfig


def test_mcp_config_resolves_allowlist_and_freezes_runtime_bounds(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()

    config = McpConfig(
        allowed_repository_roots=(allowed,),
        max_wait_timeout_ms=25_000,
        event_page_limit=64,
    )
    config.validate()

    assert config.allowed_repository_roots == (allowed.resolve(),)
    assert config.max_wait_timeout_ms == 25_000
    assert config.event_page_limit == 64


@pytest.mark.parametrize(
    "config",
    [
        McpConfig(max_wait_timeout_ms=-1),
        McpConfig(max_wait_timeout_ms=30_001),
        McpConfig(event_page_limit=0),
    ],
)
def test_mcp_config_rejects_unbounded_wait_and_invalid_page_size(config: McpConfig) -> None:
    with pytest.raises(ConfigError):
        config.validate()
