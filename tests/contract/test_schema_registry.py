from __future__ import annotations

import pytest

from code_security.contracts.canonical import canonical_bytes, canonical_sha256
from code_security.contracts.registry import SCHEMA_FILES, ContractError, SchemaRegistry


def test_schema_bundle_loads_and_has_stable_digests() -> None:
    registry = SchemaRegistry()
    digests = {name: registry.digest(name) for name in SCHEMA_FILES}
    assert all(len(value) == 64 for value in digests.values())
    assert len(registry.bundle_digest()) == 64


def test_candidate_schema_rejects_unknown_lifecycle_fields() -> None:
    registry = SchemaRegistry()
    with pytest.raises(ContractError, match="Additional properties"):
        registry.validate("candidate-set-v1", {"candidates": [], "scanStatus": "completed"})


def test_control_observation_schema_is_bundled_without_remote_references() -> None:
    registry = SchemaRegistry()
    schema = registry.schema("control-observation-set-v1")
    assert schema["$id"] == "urn:code-security:control-observation-set-v1"
    assert "$ref" not in str(schema)

    candidate = SchemaRegistry().schema("candidate-set-v1")["properties"]["candidates"][
        "items"
    ]
    embedded = schema["properties"]["observations"]["items"]["properties"]["candidate"]
    assert embedded["additionalProperties"] == candidate["additionalProperties"]
    assert embedded["required"] == candidate["required"]
    assert set(embedded["properties"]) == set(candidate["properties"])


def test_canonical_json_is_order_independent() -> None:
    left = {"b": [2, 1], "a": "value"}
    right = {"a": "value", "b": [2, 1]}
    assert canonical_bytes(left) == canonical_bytes(right)
    assert canonical_sha256(left) == canonical_sha256(right)
