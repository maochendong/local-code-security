from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.resources import as_file, files
from pathlib import Path
from typing import Any

from code_security.contracts.canonical import canonical_bytes


class ResourceError(ValueError):
    """Raised when a bundled, versioned scanner resource is invalid."""


PROMPT_NAMES = (
    "system",
    "threat_model",
    "discovery",
    "control_assessment",
    "validation",
    "attack_path",
)

POLICY_NAMES = ("agent_system",)


@dataclass(frozen=True, slots=True)
class BundledResource:
    name: str
    content: bytes
    sha256: str

    @property
    def text(self) -> str:
        return self.content.decode("utf-8")


class ResourceRegistry:
    """Loads only package-owned resources and exposes reproducibility digests."""

    def prompt(self, name: str) -> BundledResource:
        if name not in PROMPT_NAMES:
            raise ResourceError(f"unknown prompt: {name}")
        return self._read("prompts", f"{name}.md", name=f"prompt:{name}")

    def prompt_bundle_digest(self) -> str:
        digest = hashlib.sha256()
        for name in PROMPT_NAMES:
            prompt = self.prompt(name)
            digest.update(name.encode("utf-8"))
            digest.update(b"\0")
            digest.update(bytes.fromhex(prompt.sha256))
        return digest.hexdigest()

    def policy(self, name: str) -> BundledResource:
        if name not in POLICY_NAMES:
            raise ResourceError(f"unknown policy: {name}")
        return self._read("policies", f"{name}.md", name=f"policy:{name}")

    def policy_bundle_digest(self) -> str:
        digest = hashlib.sha256()
        for name in POLICY_NAMES:
            policy = self.policy(name)
            digest.update(name.encode("utf-8"))
            digest.update(b"\0")
            digest.update(bytes.fromhex(policy.sha256))
        return digest.hexdigest()

    def taxonomy(self) -> Mapping[str, Any]:
        resource = self._read("taxonomy", "v1.json", name="taxonomy:v1")
        try:
            value = json.loads(resource.content)
        except json.JSONDecodeError as exc:
            raise ResourceError("bundled taxonomy is invalid JSON") from exc
        if not isinstance(value, dict):
            raise ResourceError("bundled taxonomy must be a JSON object")
        return value

    def taxonomy_digest(self) -> str:
        return hashlib.sha256(canonical_bytes(self.taxonomy())).hexdigest()

    def control_catalog(self) -> Mapping[str, Any]:
        resource = self._read(
            "controls", "security-controls-v1.json", name="controls:security-controls-v1"
        )
        try:
            value = json.loads(resource.content)
        except json.JSONDecodeError as exc:
            raise ResourceError("bundled control catalog is invalid JSON") from exc
        if not isinstance(value, dict):
            raise ResourceError("bundled control catalog must be a JSON object")
        return value

    def control_catalog_digest(self) -> str:
        return hashlib.sha256(canonical_bytes(self.control_catalog())).hexdigest()

    def semgrep_rules(self) -> BundledResource:
        return self._read(
            "semgrep", "python-security.yml", name="semgrep:python-security-v1"
        )

    @contextmanager
    def semgrep_rule_path(self) -> Iterator[Path]:
        resource = files("code_security").joinpath(
            "resources", "semgrep", "python-security.yml"
        )
        with as_file(resource) as path:
            yield path

    def recipe_digests(self) -> dict[str, Any]:
        return {
            "promptBundle": self.prompt_bundle_digest(),
            "prompts": {name: self.prompt(name).sha256 for name in PROMPT_NAMES},
            "taxonomy": self.taxonomy_digest(),
            "controlCatalog": self.control_catalog_digest(),
            "semgrepRules": self.semgrep_rules().sha256,
        }

    @staticmethod
    def _read(directory: str, filename: str, *, name: str) -> BundledResource:
        resource = files("code_security").joinpath("resources", directory, filename)
        try:
            content = resource.read_bytes()
        except OSError as exc:
            raise ResourceError(f"cannot load bundled resource {name}") from exc
        if not content:
            raise ResourceError(f"bundled resource {name} is empty")
        return BundledResource(name, content, hashlib.sha256(content).hexdigest())
