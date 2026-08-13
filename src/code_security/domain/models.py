from __future__ import annotations

import hashlib
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .errors import InvalidCanonicalPath, InvalidDigest

SHA256_HEX_LENGTH = 64
REDACTED = "[REDACTED]"

_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_AUTHORIZATION_PATTERN = re.compile(
    r"(?i)(\bauthorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+"
)
_BEARER_PATTERN = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
_NAMED_SECRET_PATTERN = re.compile(
    r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|secret|password)"
    r"\s*[:=]\s*['\"]?)[^\s,'\"}]+"
)
_TOKEN_SHAPE_PATTERN = re.compile(
    r"\b(?:sk|key|token)-[A-Za-z0-9_-]{12,}\b"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
    r"|github_pat_[A-Za-z0-9_]{20,}\b"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
)
_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "refresh_token",
        "password",
        "secret",
        "token",
    }
)


def canonical_relative_path(path: str | os.PathLike[str]) -> str:
    """Validate and return a canonical repository-relative POSIX path.

    The function intentionally rejects rather than repairs ambiguous input.
    Callers must resolve filesystem objects and symlink containment separately;
    this value object prevents alternate spellings from entering identities.
    """

    raw = os.fspath(path)
    if not isinstance(raw, str):
        raise TypeError("path must resolve to text")
    if not raw:
        raise InvalidCanonicalPath(raw, "empty path")
    if "\x00" in raw:
        raise InvalidCanonicalPath(raw, "NUL byte")
    if "\\" in raw:
        raise InvalidCanonicalPath(raw, "backslashes are not permitted")
    if raw.startswith("/"):
        raise InvalidCanonicalPath(raw, "absolute paths are not permitted")
    if raw.endswith("/"):
        raise InvalidCanonicalPath(raw, "trailing slash is not canonical")
    parts = raw.split("/")
    if any(part == "" for part in parts):
        raise InvalidCanonicalPath(raw, "empty path segment")
    if any(part == "." for part in parts):
        raise InvalidCanonicalPath(raw, "dot segments are not canonical")
    if any(part == ".." for part in parts):
        raise InvalidCanonicalPath(raw, "parent traversal is not permitted")
    if re.match(r"^[A-Za-z]:", parts[0]):
        raise InvalidCanonicalPath(raw, "drive-qualified paths are not permitted")
    normalized = unicodedata.normalize("NFC", raw)
    if any(ord(character) < 32 or ord(character) == 127 for character in normalized):
        raise InvalidCanonicalPath(raw, "control characters are not permitted")
    return normalized


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def require_sha256(value: str) -> str:
    if not _SHA256_PATTERN.fullmatch(value):
        raise InvalidDigest(value)
    return value.lower()


def digest_components(domain: str, *components: str) -> str:
    """Hash a versioned tuple without delimiter ambiguity."""

    if not domain or "\x00" in domain:
        raise ValueError("digest domain must be a non-empty text value without NUL")
    digest = hashlib.sha256()
    for value in (domain, *components):
        encoded = value.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, byteorder="big", signed=False))
        digest.update(encoded)
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class Redactor:
    """Best-effort diagnostic redaction with explicit-secret support.

    Redaction is a last-mile safety control, not permission to persist raw
    prompts, responses, or source code. Explicit runtime secrets should always
    be supplied because pattern matching cannot recognize arbitrary values.
    """

    secrets: tuple[str, ...] = field(default_factory=tuple)
    replacement: str = REDACTED

    def __post_init__(self) -> None:
        clean = tuple(
            sorted(
                {secret for secret in self.secrets if secret},
                key=len,
                reverse=True,
            )
        )
        object.__setattr__(self, "secrets", clean)
        if not self.replacement:
            raise ValueError("redaction replacement must not be empty")

    def text(self, value: str) -> str:
        redacted = value
        for secret in self.secrets:
            redacted = redacted.replace(secret, self.replacement)
        redacted = _AUTHORIZATION_PATTERN.sub(
            lambda match: f"{match.group(1)}{self.replacement}", redacted
        )
        redacted = _BEARER_PATTERN.sub(lambda _match: self.replacement, redacted)
        redacted = _NAMED_SECRET_PATTERN.sub(
            lambda match: f"{match.group(1)}{self.replacement}", redacted
        )
        return _TOKEN_SHAPE_PATTERN.sub(lambda _match: self.replacement, redacted)

    def value(self, value: Any, *, key: str | None = None) -> Any:
        if key is not None and _normalize_sensitive_key(key) in _SENSITIVE_KEYS:
            return self.replacement
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, Mapping):
            return {
                str(item_key): self.value(item, key=str(item_key))
                for item_key, item in value.items()
            }
        if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
            return [self.value(item) for item in value]
        return value


def _normalize_sensitive_key(key: str) -> str:
    return re.sub(r"[-\s]+", "_", key.strip().lower())
