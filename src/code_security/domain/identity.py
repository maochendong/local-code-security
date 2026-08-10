from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from .errors import InvalidIdentity
from .models import canonical_relative_path, digest_components, require_sha256

IDENTITY_VERSION: Final = "identity-v1"
WEAK_IDENTITY_VERSION: Final = "identity-weak-v1"
FINDING_FINGERPRINT_VERSION: Final = "finding-v1"
SYMBOL_ID_VERSION: Final = "symbol-v1"

FAMILY_IDS = frozenset(
    {
        "archive-extraction",
        "authentication-bypass",
        "broken-access-control",
        "command-injection",
        "cryptographic-failure",
        "path-traversal",
        "race-condition",
        "secret-exposure",
        "sql-injection",
        "ssrf",
        "supply-chain",
        "template-injection",
        "unsafe-deserialization",
    }
)
SOURCE_BOUNDARY_KINDS = frozenset(
    {
        "archive-entry",
        "config",
        "environment",
        "file",
        "header",
        "http-query",
        "path-param",
        "request-body",
        "tenant-context",
        "unknown",
    }
)
CONTROL_KINDS = frozenset(
    {
        "archive-path-validation",
        "authentication",
        "authorization-check",
        "canonicalization",
        "none",
        "output-encoding",
        "parameterization",
        "redirect-validation",
        "shell-escaping",
        "tenant-scope",
        "unknown",
    }
)
SINK_KINDS = frozenset(
    {
        "archive-extract",
        "authorization-decision",
        "deserialize",
        "file-read",
        "file-write",
        "http-request",
        "process-execute",
        "secret-log",
        "sql-execute",
        "template-render",
        "unknown",
    }
)

_FAMILY_ALIASES = {
    "sqli": "sql-injection",
    "sql-injection": "sql-injection",
    "server-side-request-forgery": "ssrf",
    "path-traversal-directory-traversal": "path-traversal",
    "remote-command-execution": "command-injection",
}
_SYMBOL_ID_PATTERN = re.compile(rf"^{SYMBOL_ID_VERSION}:[0-9a-f]{{64}}$")


class IdentityStrength(StrEnum):
    STRONG = "strong"
    WEAK = "weak"


class OriginKind(StrEnum):
    SEMGREP = "semgrep"
    STRUCTURED_MODEL = "structured_model"
    LOCAL_AGENT = "local_agent"


def canonical_taxonomy_id(
    value: str,
    *,
    allowed: frozenset[str],
    field: str,
    aliases: dict[str, str] | None = None,
) -> str:
    normalized = _slug(value)
    normalized = (aliases or {}).get(normalized, normalized)
    if normalized not in allowed:
        raise InvalidIdentity(field, f"unknown taxonomy value {normalized!r}")
    return normalized


def canonical_family_id(value: str) -> str:
    return canonical_taxonomy_id(
        value,
        allowed=FAMILY_IDS,
        field="family_id",
        aliases=_FAMILY_ALIASES,
    )


def canonical_symbol_id(
    path: str,
    syntax_node_kind: str,
    qualified_symbol_name: str,
) -> str:
    canonical_path = canonical_relative_path(path)
    node_kind = _slug(syntax_node_kind)
    if not node_kind:
        raise InvalidIdentity("syntax_node_kind", "must contain an identifier")
    qualified_name = unicodedata.normalize("NFC", qualified_symbol_name).strip()
    if not qualified_name:
        raise InvalidIdentity("qualified_symbol_name", "must not be empty")
    if any(ord(character) < 32 or ord(character) == 127 for character in qualified_name):
        raise InvalidIdentity("qualified_symbol_name", "contains a control character")
    symbol_digest = digest_components(
        SYMBOL_ID_VERSION,
        canonical_path,
        node_kind,
        qualified_name,
    )
    return f"{SYMBOL_ID_VERSION}:{symbol_digest}"


@dataclass(frozen=True, slots=True)
class StrongCandidateIdentity:
    family_id: str
    symbol_id: str
    source_boundary_kind: str
    control_kind: str
    sink_kind: str
    instance_discriminator: str = "default"

    def __post_init__(self) -> None:
        object.__setattr__(self, "family_id", canonical_family_id(self.family_id))
        if not _SYMBOL_ID_PATTERN.fullmatch(self.symbol_id):
            raise InvalidIdentity("symbol_id", "must be a canonical symbol-v1 identifier")
        object.__setattr__(
            self,
            "source_boundary_kind",
            canonical_taxonomy_id(
                self.source_boundary_kind,
                allowed=SOURCE_BOUNDARY_KINDS,
                field="source_boundary_kind",
            ),
        )
        object.__setattr__(
            self,
            "control_kind",
            canonical_taxonomy_id(
                self.control_kind,
                allowed=CONTROL_KINDS,
                field="control_kind",
            ),
        )
        object.__setattr__(
            self,
            "sink_kind",
            canonical_taxonomy_id(
                self.sink_kind,
                allowed=SINK_KINDS,
                field="sink_kind",
            ),
        )
        for field_name in ("source_boundary_kind", "control_kind", "sink_kind"):
            if getattr(self, field_name) == "unknown":
                raise InvalidIdentity(
                    field_name,
                    "strong identity requires a resolved controlled taxonomy value",
                )
        object.__setattr__(
            self,
            "instance_discriminator",
            _canonical_instance(self.instance_discriminator),
        )

    @property
    def strength(self) -> IdentityStrength:
        return IdentityStrength.STRONG

    @property
    def components(self) -> tuple[str, ...]:
        return (
            self.family_id,
            self.symbol_id,
            self.source_boundary_kind,
            self.control_kind,
            self.sink_kind,
            self.instance_discriminator,
        )

    @property
    def stable_key(self) -> str:
        return f"{IDENTITY_VERSION}:{digest_components(IDENTITY_VERSION, *self.components)}"


@dataclass(frozen=True, slots=True)
class WeakCandidateIdentity:
    origin_kind: OriginKind
    origin_source_id: str
    family_id: str
    normalized_path: str
    evidence_anchor_digest: str
    instance_discriminator: str = "default"

    def __post_init__(self) -> None:
        try:
            origin_kind = OriginKind(self.origin_kind)
        except ValueError as error:
            raise InvalidIdentity("origin_kind", "unknown origin kind") from error
        object.__setattr__(self, "origin_kind", origin_kind)
        object.__setattr__(
            self,
            "origin_source_id",
            _canonical_origin_source_id(self.origin_source_id),
        )
        object.__setattr__(self, "family_id", canonical_family_id(self.family_id))
        object.__setattr__(
            self,
            "normalized_path",
            canonical_relative_path(self.normalized_path),
        )
        object.__setattr__(
            self,
            "evidence_anchor_digest",
            require_sha256(self.evidence_anchor_digest),
        )
        object.__setattr__(
            self,
            "instance_discriminator",
            _canonical_instance(self.instance_discriminator),
        )

    @property
    def strength(self) -> IdentityStrength:
        return IdentityStrength.WEAK

    @property
    def components(self) -> tuple[str, ...]:
        return (
            self.origin_kind,
            self.origin_source_id,
            self.family_id,
            self.normalized_path,
            self.evidence_anchor_digest,
            self.instance_discriminator,
        )

    def scan_local_key(self, scan_id: str) -> str:
        canonical_scan_id = scan_id.strip()
        if not canonical_scan_id or any(
            character.isspace() or ord(character) < 32 or ord(character) == 127
            for character in canonical_scan_id
        ):
            raise InvalidIdentity("scan_id", "must be a non-empty opaque identifier")
        digest = digest_components(WEAK_IDENTITY_VERSION, canonical_scan_id, *self.components)
        return f"{WEAK_IDENTITY_VERSION}:{digest}"


CandidateIdentity = StrongCandidateIdentity | WeakCandidateIdentity


def candidate_identity_key(identity: CandidateIdentity, *, scan_id: str | None = None) -> str:
    if isinstance(identity, StrongCandidateIdentity):
        return identity.stable_key
    if scan_id is None:
        raise InvalidIdentity("scan_id", "weak identities require scan-local scope")
    return identity.scan_local_key(scan_id)


def finding_fingerprint(identity: StrongCandidateIdentity) -> str:
    if not isinstance(identity, StrongCandidateIdentity):
        raise InvalidIdentity(
            "identity_strength",
            "only a strong candidate identity can produce a cross-scan fingerprint",
        )
    digest = digest_components(FINDING_FINGERPRINT_VERSION, *identity.components)
    return f"{FINDING_FINGERPRINT_VERSION}:{digest}"


@dataclass(frozen=True, slots=True)
class CandidateObservation:
    origin_kind: OriginKind
    origin_source_id: str
    evidence_anchor_digest: str
    task_id: str | None = None
    pass_id: str | None = None

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "origin_kind", OriginKind(self.origin_kind))
        except ValueError as error:
            raise InvalidIdentity("origin_kind", "unknown origin kind") from error
        object.__setattr__(
            self,
            "origin_source_id",
            _canonical_origin_source_id(self.origin_source_id),
        )
        object.__setattr__(
            self,
            "evidence_anchor_digest",
            require_sha256(self.evidence_anchor_digest),
        )
        for field_name in ("task_id", "pass_id"):
            value = getattr(self, field_name)
            if value is not None and not value.strip():
                raise InvalidIdentity(field_name, "must be non-empty when supplied")


def _slug(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value).strip().lower()
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", normalized)).strip("-")


def _canonical_instance(value: str) -> str:
    normalized = _slug(value)
    if not normalized:
        raise InvalidIdentity("instance_discriminator", "must contain an identifier")
    if len(normalized) > 128:
        raise InvalidIdentity("instance_discriminator", "must not exceed 128 characters")
    return normalized


def _canonical_origin_source_id(value: str) -> str:
    source_id = unicodedata.normalize("NFC", value).strip()
    if not source_id or len(source_id) > 512:
        raise InvalidIdentity("origin_source_id", "must contain 1 to 512 characters")
    if any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in source_id
    ):
        raise InvalidIdentity("origin_source_id", "must not contain whitespace or controls")
    return source_id
