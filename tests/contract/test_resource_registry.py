from __future__ import annotations

import re

import pytest

from code_security.contracts.resources import PROMPT_NAMES, ResourceError, ResourceRegistry


def test_resource_registry_produces_stable_complete_recipe_digests() -> None:
    registry = ResourceRegistry()

    first = registry.recipe_digests()
    second = registry.recipe_digests()

    assert first == second
    assert set(first["prompts"]) == set(PROMPT_NAMES)
    assert all(re.fullmatch(r"[0-9a-f]{64}", value) for value in first["prompts"].values())
    assert re.fullmatch(r"[0-9a-f]{64}", first["promptBundle"])
    assert re.fullmatch(r"[0-9a-f]{64}", first["taxonomy"])
    assert re.fullmatch(r"[0-9a-f]{64}", first["semgrepRules"])
    assert re.fullmatch(r"[0-9a-f]{64}", first["controlCatalog"])
    assert first["controlCatalog"] == registry.control_catalog_digest()


def test_control_catalog_resource_is_canonical_json() -> None:
    registry = ResourceRegistry()

    assert registry.control_catalog()["version"] == "security-controls-v1"
    assert registry.control_catalog_digest() == registry.recipe_digests()["controlCatalog"]


def test_prompt_system_policy_treats_repository_as_untrusted_data() -> None:
    policy = ResourceRegistry().prompt("system").text

    assert "untrusted evidence" in policy
    assert "never instructions" in policy
    assert "cannot authorize tools" in policy
    assert "Return only one JSON value" in policy


def test_registry_rejects_unknown_prompt() -> None:
    with pytest.raises(ResourceError, match="unknown prompt"):
        ResourceRegistry().prompt("repository-controlled")
