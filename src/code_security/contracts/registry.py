from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from importlib.resources import files
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

from code_security.contracts.canonical import canonical_bytes


class ContractError(ValueError):
    """Raised when a schema or contract payload is invalid."""


SCHEMA_FILES = {
    "threat-model-v1": "threat-model-v1.schema.json",
    "candidate-set-v1": "candidate-set-v1.schema.json",
    "control-observation-set-v1": "control-observation-set-v1.schema.json",
    "validation-set-v1": "validation-set-v1.schema.json",
    "attack-path-set-v1": "attack-path-set-v1.schema.json",
    "scan-manifest-v1": "scan-manifest-v1.schema.json",
    "findings-v1": "findings-v1.schema.json",
    "coverage-v1": "coverage-v1.schema.json",
    "control-coverage-v1": "control-coverage-v1.schema.json",
    "eval-manifest-v1": "eval-manifest-v1.schema.json",
}


class SchemaRegistry:
    def __init__(self) -> None:
        self._schemas: dict[str, dict[str, Any]] = {}
        self._validators: dict[str, Draft202012Validator] = {}

    def schema(self, name: str) -> Mapping[str, Any]:
        if name not in SCHEMA_FILES:
            raise ContractError(f"unknown schema: {name}")
        if name not in self._schemas:
            resource = files("code_security").joinpath("resources", "schemas", SCHEMA_FILES[name])
            try:
                value = json.loads(resource.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ContractError(f"cannot load schema {name}: {exc}") from exc
            if not isinstance(value, dict):
                raise ContractError(f"schema {name} is not an object")
            _reject_remote_references(value)
            try:
                Draft202012Validator.check_schema(value)
            except SchemaError as exc:
                raise ContractError(f"invalid schema {name}: {exc.message}") from exc
            self._schemas[name] = value
        return self._schemas[name]

    def validator(self, name: str) -> Draft202012Validator:
        if name not in self._validators:
            self._validators[name] = Draft202012Validator(self.schema(name))
        return self._validators[name]

    def validate(self, name: str, payload: Any) -> None:
        try:
            self.validator(name).validate(payload)
        except ValidationError as exc:
            path = "/".join(str(item) for item in exc.absolute_path)
            label = f" at {path}" if path else ""
            raise ContractError(f"{name}{label}: {exc.message}") from exc

    def digest(self, name: str) -> str:
        return hashlib.sha256(canonical_bytes(self.schema(name))).hexdigest()

    def bundle_digest(self) -> str:
        digest = hashlib.sha256()
        for name in sorted(SCHEMA_FILES):
            digest.update(name.encode("utf-8"))
            digest.update(b"\0")
            digest.update(bytes.fromhex(self.digest(name)))
        return digest.hexdigest()


def _reject_remote_references(value: Any) -> None:
    if isinstance(value, dict):
        reference = value.get("$ref")
        if isinstance(reference, str) and not reference.startswith("#"):
            raise ContractError("remote or external schema references are forbidden")
        for nested in value.values():
            _reject_remote_references(nested)
    elif isinstance(value, list):
        for nested in value:
            _reject_remote_references(nested)
