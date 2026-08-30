from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Final, Protocol

from code_security.adapters.model import CancellationToken, ModelCancelled
from code_security.contracts.canonical import canonical_sha256
from code_security.domain.errors import InvalidCanonicalPath, InvalidDigest, InvalidIdentity
from code_security.domain.identity import (
    CONTROL_KINDS,
    SINK_KINDS,
    SOURCE_BOUNDARY_KINDS,
    CandidateIdentity,
    OriginKind,
    StrongCandidateIdentity,
    WeakCandidateIdentity,
    canonical_family_id,
    canonical_taxonomy_id,
)
from code_security.domain.models import canonical_relative_path, require_sha256

RULE_BUNDLE_VERSION: Final = "semgrep-rules-v1"
ANALYZER_ID: Final = "semgrep"
DEFAULT_TIMEOUT_SECONDS: Final = 900.0
DEFAULT_MAX_OUTPUT_BYTES: Final = 64 * 1024 * 1024
DEFAULT_MAX_STDERR_BYTES: Final = 128 * 1024

_VERSION_PATTERN = re.compile(r"(?:semgrep\s+)?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)")
_CWE_PATTERN = re.compile(r"(?i)^CWE-(\d+)(?:\s*:.*)?$")
_INSTANCE_PATTERN = re.compile(r"[^a-z0-9]+")
_SECURITY_FIELDS = frozenset(
    {
        "family_id",
        "cwe",
        "source_boundary",
        "control_kind",
        "sink_kind",
        "instance_kind",
        "control_ids",
    }
)
_CONTROL_ID_PATTERN = re.compile(r"^(AC|SE|API|TX|DP|FS|TR|MB)-([0-9]{3})$")
_CONTROL_ID_LIMITS = {
    "AC": 20,
    "API": 12,
    "DP": 27,
    "FS": 11,
    "MB": 7,
    "SE": 18,
    "TR": 6,
    "TX": 9,
}


class _HashWriter(Protocol):
    def update(self, value: bytes, /) -> object: ...


class SemgrepError(RuntimeError):
    """Base class for stable, explicit Semgrep adapter failures."""

    code = "SEMGREP_ERROR"


class SemgrepUnavailable(SemgrepError):
    code = "SEMGREP_UNAVAILABLE"


class SemgrepVersionMismatch(SemgrepError):
    code = "SEMGREP_VERSION_MISMATCH"


class SemgrepRulesMismatch(SemgrepError):
    code = "SEMGREP_RULES_MISMATCH"


class SemgrepTimeout(SemgrepError):
    code = "SEMGREP_TIMEOUT"


class SemgrepOutputTooLarge(SemgrepError):
    code = "SEMGREP_OUTPUT_TOO_LARGE"


class SemgrepExecutionError(SemgrepError):
    code = "SEMGREP_EXECUTION_FAILED"


class SemgrepInvalidOutput(SemgrepError):
    code = "SEMGREP_INVALID_OUTPUT"


class SemgrepMetadataError(SemgrepError):
    code = "SEMGREP_METADATA_INVALID"


@dataclass(frozen=True, slots=True)
class SourcePosition:
    line: int
    column: int
    offset: int | None = None


@dataclass(frozen=True, slots=True)
class SemgrepMetavariable:
    name: str
    abstract_content: str
    start: SourcePosition | None
    end: SourcePosition | None


@dataclass(frozen=True, slots=True)
class SemgrepSecurityMetadata:
    family_id: str
    cwe: tuple[str, ...]
    source_boundary_kind: str | None
    control_kind: str | None
    sink_kind: str | None
    instance_discriminator: str
    control_ids: tuple[str, ...] = ()

    @property
    def supports_strong_identity(self) -> bool:
        return all(
            value is not None and value != "unknown"
            for value in (
                self.source_boundary_kind,
                self.control_kind,
                self.sink_kind,
            )
        )


@dataclass(frozen=True, slots=True)
class SemgrepMatch:
    analyzer_id: str
    analyzer_version: str
    rules_digest: str
    rule_id: str
    path: str
    start: SourcePosition
    end: SourcePosition
    message: str
    severity: str
    security: SemgrepSecurityMetadata
    metavariables: tuple[SemgrepMetavariable, ...]
    matched_code_digest: str
    syntax_anchor_digest: str
    result_digest: str
    semgrep_fingerprint: str | None = None


@dataclass(frozen=True, slots=True)
class SemgrepRunResult:
    version: str
    rules_digest: str
    command: tuple[str, ...]
    matches: tuple[SemgrepMatch, ...]


@dataclass(frozen=True, slots=True)
class _ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class SemgrepRunner:
    """Run a pinned local Semgrep executable against a read-only snapshot."""

    def __init__(
        self,
        *,
        executable: str | os.PathLike[str] = "semgrep",
        rules: Sequence[Path],
        expected_version: str,
        expected_rules_digest: str,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
    ) -> None:
        executable_text = os.fspath(executable)
        if not executable_text or "\x00" in executable_text:
            raise SemgrepUnavailable("Semgrep executable must be a non-empty path or command")
        if not rules:
            raise SemgrepRulesMismatch("at least one local Semgrep rule config is required")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_output_bytes <= 0 or max_stderr_bytes <= 0:
            raise ValueError("Semgrep output limits must be positive")
        try:
            expected_digest = require_sha256(expected_rules_digest)
        except InvalidDigest as exc:
            raise SemgrepRulesMismatch("expected rules digest is not a SHA-256 value") from exc
        self.executable = executable_text
        self.rules = tuple(Path(os.path.abspath(rule)) for rule in rules)
        self.expected_version = _normalize_expected_version(expected_version)
        self.expected_rules_digest = expected_digest
        self.timeout_seconds = float(timeout_seconds)
        self.max_output_bytes = max_output_bytes
        self.max_stderr_bytes = max_stderr_bytes

    def run(
        self,
        target_root: Path,
        cancellation: CancellationToken | None = None,
    ) -> SemgrepRunResult:
        _raise_if_cancelled(cancellation)
        try:
            target = target_root.expanduser().resolve(strict=True)
        except OSError as exc:
            raise SemgrepExecutionError("Semgrep target does not exist") from exc
        if not target.is_dir():
            raise SemgrepExecutionError("Semgrep target must be a directory")

        actual_rules_digest = compute_rules_digest(self.rules)
        if actual_rules_digest != self.expected_rules_digest:
            raise SemgrepRulesMismatch(
                "Semgrep rule bundle digest differs from the configured frozen digest"
            )

        executable = _resolve_executable(self.executable)
        environment = os.environ.copy()
        environment["SEMGREP_SEND_METRICS"] = "off"
        environment["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        version_result = _run_bounded_process(
            (executable, "--version"),
            cwd=None,
            environment=environment,
            timeout_seconds=min(max(self.timeout_seconds, 1.0), 10.0),
            max_stdout_bytes=4096,
            max_stderr_bytes=self.max_stderr_bytes,
            cancellation=cancellation,
        )
        if version_result.returncode != 0:
            raise _execution_error("Semgrep version probe", version_result)
        actual_version = _parse_version(version_result.stdout)
        if actual_version != self.expected_version:
            raise SemgrepVersionMismatch(
                f"Semgrep version mismatch: expected {self.expected_version!r}, "
                f"received {actual_version!r}"
            )

        _raise_if_cancelled(cancellation)

        command_parts: list[str] = [
            executable,
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--no-rewrite-rule-ids",
        ]
        for rule in self.rules:
            command_parts.extend(("--config", str(rule)))
        command_parts.append(".")
        command = tuple(command_parts)
        process_result = _run_bounded_process(
            command,
            cwd=target,
            environment=environment,
            timeout_seconds=self.timeout_seconds,
            max_stdout_bytes=self.max_output_bytes,
            max_stderr_bytes=self.max_stderr_bytes,
            cancellation=cancellation,
        )
        _raise_if_cancelled(cancellation)
        if process_result.returncode != 0:
            raise _execution_error("Semgrep scan", process_result)
        post_run_rules_digest = compute_rules_digest(self.rules)
        if post_run_rules_digest != actual_rules_digest:
            raise SemgrepRulesMismatch("Semgrep rule bundle changed during execution")
        matches = parse_semgrep_output(
            process_result.stdout,
            target_root=target,
            analyzer_version=actual_version,
            rules_digest=actual_rules_digest,
        )
        return SemgrepRunResult(actual_version, actual_rules_digest, command, matches)


def compute_rules_digest(rules: Sequence[Path]) -> str:
    """Hash a local rule bundle without depending on its absolute install path."""

    if not rules:
        raise SemgrepRulesMismatch("at least one local Semgrep rule config is required")
    digest = hashlib.sha256()
    _hash_field(digest, RULE_BUNDLE_VERSION.encode())
    seen: set[Path] = set()
    file_count = 0
    for index, supplied in enumerate(rules):
        path = supplied.expanduser()
        if path.is_symlink():
            raise SemgrepRulesMismatch(f"Semgrep rule config is a symbolic link: {path.name}")
        try:
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise SemgrepRulesMismatch(f"Semgrep rule config is unavailable: {path.name}") from exc
        if resolved in seen:
            raise SemgrepRulesMismatch("duplicate Semgrep rule config")
        seen.add(resolved)

        entries: tuple[tuple[str, Path], ...]
        if resolved.is_file():
            entries = (("<file>", resolved),)
        elif resolved.is_dir():
            discovered: list[tuple[str, Path]] = []
            for child in resolved.rglob("*"):
                if child.is_symlink():
                    relative = child.relative_to(resolved).as_posix()
                    raise SemgrepRulesMismatch(
                        f"Semgrep rule bundle contains a symbolic link: {relative}"
                    )
                if child.is_file():
                    discovered.append((child.relative_to(resolved).as_posix(), child))
                elif not child.is_dir():
                    raise SemgrepRulesMismatch("Semgrep rule bundle contains a non-regular entry")
            entries = tuple(sorted(discovered, key=lambda entry: entry[0]))
            if not entries:
                raise SemgrepRulesMismatch("Semgrep rule directory contains no regular files")
        else:
            raise SemgrepRulesMismatch("Semgrep rule config is not a regular file or directory")

        _hash_field(digest, str(index).encode("ascii"))
        for relative, entry in entries:
            try:
                content = entry.read_bytes()
            except OSError as exc:
                raise SemgrepRulesMismatch(
                    f"Semgrep rule file cannot be read: {relative}"
                ) from exc
            _hash_field(digest, relative.encode("utf-8"))
            _hash_field(digest, content)
            file_count += 1
    if file_count == 0:
        raise SemgrepRulesMismatch("Semgrep rule bundle contains no regular files")
    return digest.hexdigest()


def parse_semgrep_output(
    payload: bytes,
    *,
    target_root: Path,
    analyzer_version: str,
    rules_digest: str,
) -> tuple[SemgrepMatch, ...]:
    """Parse and normalize Semgrep JSON without treating errors as empty results."""

    version = _normalize_expected_version(analyzer_version)
    try:
        canonical_rules_digest = require_sha256(rules_digest)
    except InvalidDigest as exc:
        raise SemgrepInvalidOutput("rules digest is not a SHA-256 value") from exc
    try:
        document = json.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SemgrepInvalidOutput("Semgrep stdout is not valid UTF-8 JSON") from exc
    if not isinstance(document, Mapping):
        raise SemgrepInvalidOutput("Semgrep JSON root must be an object")

    reported_version = document.get("version")
    if reported_version is not None:
        if not isinstance(reported_version, str):
            raise SemgrepInvalidOutput("Semgrep JSON version must be text")
        normalized_reported = _normalize_expected_version(reported_version)
        if normalized_reported != version:
            raise SemgrepVersionMismatch(
                f"Semgrep JSON version differs from version probe: {normalized_reported!r}"
            )

    errors = document.get("errors")
    if not isinstance(errors, list):
        raise SemgrepInvalidOutput("Semgrep JSON errors must be an array")
    if errors:
        error_digest = canonical_sha256(errors)
        raise SemgrepExecutionError(
            f"Semgrep reported errors (count={len(errors)}, sha256={error_digest})"
        )
    raw_results = document.get("results")
    if not isinstance(raw_results, list):
        raise SemgrepInvalidOutput("Semgrep JSON results must be an array")

    try:
        root = target_root.expanduser().resolve(strict=True)
    except OSError as exc:
        raise SemgrepInvalidOutput("Semgrep target root is unavailable") from exc
    if not root.is_dir():
        raise SemgrepInvalidOutput("Semgrep target root must be a directory")

    normalized: list[SemgrepMatch] = []
    for index, raw_result in enumerate(raw_results):
        if not isinstance(raw_result, Mapping):
            raise SemgrepInvalidOutput(f"Semgrep result {index} must be an object")
        normalized.append(
            _parse_match(
                raw_result,
                target_root=root,
                analyzer_version=version,
                rules_digest=canonical_rules_digest,
                index=index,
            )
        )
    normalized.sort(
        key=lambda match: (
            match.path,
            match.start.line,
            match.start.column,
            match.end.line,
            match.end.column,
            match.rule_id,
            match.result_digest,
        )
    )
    return tuple(normalized)


def candidate_identity_for_match(
    match: SemgrepMatch,
    *,
    symbol_id: str | None = None,
) -> CandidateIdentity:
    """Build the strongest identity supported by trusted symbol and rule metadata."""

    metadata = match.security
    if symbol_id is not None and metadata.supports_strong_identity:
        assert metadata.source_boundary_kind is not None
        assert metadata.control_kind is not None
        assert metadata.sink_kind is not None
        return StrongCandidateIdentity(
            family_id=metadata.family_id,
            symbol_id=symbol_id,
            source_boundary_kind=metadata.source_boundary_kind,
            control_kind=metadata.control_kind,
            sink_kind=metadata.sink_kind,
            instance_discriminator=metadata.instance_discriminator,
        )
    return WeakCandidateIdentity(
        origin_kind=OriginKind.SEMGREP,
        origin_source_id=f"semgrep:{match.rule_id}",
        family_id=metadata.family_id,
        normalized_path=match.path,
        evidence_anchor_digest=match.syntax_anchor_digest,
        instance_discriminator=metadata.instance_discriminator,
    )


def _parse_match(
    raw: Mapping[str, object],
    *,
    target_root: Path,
    analyzer_version: str,
    rules_digest: str,
    index: int,
) -> SemgrepMatch:
    rule_id = _required_text(raw, "check_id", f"result {index}")
    if len(rule_id) > 512 or any(
        character.isspace() or ord(character) < 32 for character in rule_id
    ):
        raise SemgrepInvalidOutput(f"Semgrep result {index} has an invalid rule ID")
    raw_path = _required_text(raw, "path", f"result {index}")
    path = _normalize_result_path(raw_path, target_root)
    start = _parse_position(raw.get("start"), field=f"result {index} start")
    end = _parse_position(raw.get("end"), field=f"result {index} end")
    if (end.line, end.column) < (start.line, start.column):
        raise SemgrepInvalidOutput(f"Semgrep result {index} has an inverted location")
    _validate_result_location(target_root, path, start, end, index=index)

    extra = raw.get("extra")
    if not isinstance(extra, Mapping):
        raise SemgrepInvalidOutput(f"Semgrep result {index} extra must be an object")
    message = _optional_text(extra.get("message"), field=f"result {index} message") or ""
    severity = (
        _optional_text(extra.get("severity"), field=f"result {index} severity") or "unknown"
    ).strip().lower()
    lines = _optional_text(extra.get("lines"), field=f"result {index} lines")
    if lines is None:
        raise SemgrepInvalidOutput(f"Semgrep result {index} must contain matched lines")
    normalized_lines = lines.replace("\r\n", "\n").replace("\r", "\n")
    security = _parse_security_metadata(extra.get("metadata"), index=index)
    metavariables = _parse_metavariables(extra.get("metavars", {}), index=index)
    fingerprint = _optional_text(
        extra.get("fingerprint"), field=f"result {index} fingerprint"
    )

    matched_code_digest = hashlib.sha256(normalized_lines.encode("utf-8")).hexdigest()
    anchor_value = {
        "version": "semgrep-syntax-anchor-v1",
        "ruleId": rule_id,
        "matchedLines": normalized_lines,
        "metavariables": [
            {"name": metavariable.name, "abstractContent": metavariable.abstract_content}
            for metavariable in metavariables
        ],
    }
    syntax_anchor_digest = canonical_sha256(anchor_value)
    result_value = {
        "version": "semgrep-result-v1",
        "analyzerVersion": analyzer_version,
        "rulesDigest": rules_digest,
        "ruleId": rule_id,
        "path": path,
        "start": _position_value(start),
        "end": _position_value(end),
        "familyId": security.family_id,
        "cwe": list(security.cwe),
        "sourceBoundaryKind": security.source_boundary_kind,
        "controlKind": security.control_kind,
        "sinkKind": security.sink_kind,
        "instanceDiscriminator": security.instance_discriminator,
        "controlIds": list(security.control_ids),
        "matchedCodeDigest": matched_code_digest,
        "syntaxAnchorDigest": syntax_anchor_digest,
    }
    result_digest = canonical_sha256(result_value)
    return SemgrepMatch(
        analyzer_id=ANALYZER_ID,
        analyzer_version=analyzer_version,
        rules_digest=rules_digest,
        rule_id=rule_id,
        path=path,
        start=start,
        end=end,
        message=message,
        severity=severity,
        security=security,
        metavariables=metavariables,
        matched_code_digest=matched_code_digest,
        syntax_anchor_digest=syntax_anchor_digest,
        result_digest=result_digest,
        semgrep_fingerprint=fingerprint,
    )


def _parse_security_metadata(value: object, *, index: int) -> SemgrepSecurityMetadata:
    if not isinstance(value, Mapping):
        raise SemgrepMetadataError(f"Semgrep result {index} metadata must be an object")
    security = value.get("security")
    if not isinstance(security, Mapping):
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security must be an object"
        )
    fields = {str(field) for field in security}
    unknown = fields - _SECURITY_FIELDS
    if unknown:
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security has unknown fields: {sorted(unknown)}"
        )
    if "family_id" not in security:
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.family_id is required"
        )
    if "cwe" not in security:
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.cwe is required"
        )
    family_raw = security["family_id"]
    if not isinstance(family_raw, str) or not family_raw.strip():
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.family_id must be text"
        )
    try:
        family_id = canonical_family_id(family_raw)
        source = _optional_taxonomy(
            security,
            "source_boundary",
            SOURCE_BOUNDARY_KINDS,
            "source_boundary_kind",
        )
        control = _optional_taxonomy(
            security,
            "control_kind",
            CONTROL_KINDS,
            "control_kind",
        )
        sink = _optional_taxonomy(
            security,
            "sink_kind",
            SINK_KINDS,
            "sink_kind",
        )
    except InvalidIdentity as exc:
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security taxonomy is invalid: {exc}"
        ) from exc

    cwe_raw = security["cwe"]
    if not isinstance(cwe_raw, list):
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.cwe must be an array"
        )
    cwe: set[str] = set()
    for entry in cwe_raw:
        if not isinstance(entry, str) or not (match := _CWE_PATTERN.fullmatch(entry.strip())):
            raise SemgrepMetadataError(
                f"Semgrep result {index} metadata.security.cwe contains an invalid CWE"
            )
        cwe.add(f"CWE-{int(match.group(1))}")

    instance_raw = security.get("instance_kind", "default")
    if instance_raw is None:
        instance_raw = "default"
    if not isinstance(instance_raw, str):
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.instance_kind must be text"
        )
    instance = _canonical_instance(instance_raw, index=index)
    control_ids = _control_ids(security.get("control_ids", []), index=index)
    return SemgrepSecurityMetadata(
        family_id=family_id,
        cwe=tuple(sorted(cwe)),
        source_boundary_kind=source,
        control_kind=control,
        sink_kind=sink,
        instance_discriminator=instance,
        control_ids=control_ids,
    )


def _control_ids(value: object, *, index: int) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.control_ids must be an array"
        )
    result: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or (match := _CONTROL_ID_PATTERN.fullmatch(entry)) is None:
            raise SemgrepMetadataError(
                f"Semgrep result {index} metadata.security.control_ids contains an invalid ID"
            )
        prefix, number = match.groups()
        if not 1 <= int(number) <= _CONTROL_ID_LIMITS[prefix]:
            raise SemgrepMetadataError(
                f"Semgrep result {index} metadata.security.control_ids contains an unknown ID"
            )
        result.append(entry)
    if result != sorted(result) or len(result) != len(set(result)):
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.control_ids must be sorted and unique"
        )
    return tuple(result)


def _optional_taxonomy(
    metadata: Mapping[object, object],
    key: str,
    allowed: frozenset[str],
    field: str,
) -> str | None:
    value = metadata.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise InvalidIdentity(field, "optional taxonomy value must be non-empty text")
    return canonical_taxonomy_id(value, allowed=allowed, field=field)


def _canonical_instance(value: str, *, index: int) -> str:
    normalized = _INSTANCE_PATTERN.sub("-", value.strip().lower()).strip("-")
    if not normalized:
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.instance_kind is empty"
        )
    if len(normalized) > 128:
        raise SemgrepMetadataError(
            f"Semgrep result {index} metadata.security.instance_kind is too long"
        )
    return normalized


def _parse_metavariables(value: object, *, index: int) -> tuple[SemgrepMetavariable, ...]:
    if not isinstance(value, Mapping):
        raise SemgrepInvalidOutput(f"Semgrep result {index} metavars must be an object")
    result: list[SemgrepMetavariable] = []
    for raw_name, raw_value in sorted(value.items(), key=lambda item: str(item[0])):
        if not isinstance(raw_name, str) or not raw_name.startswith("$"):
            raise SemgrepInvalidOutput(f"Semgrep result {index} has an invalid metavariable name")
        if not isinstance(raw_value, Mapping):
            raise SemgrepInvalidOutput(
                f"Semgrep result {index} metavariable {raw_name} must be an object"
            )
        content = raw_value.get("abstract_content", "")
        if not isinstance(content, str):
            raise SemgrepInvalidOutput(
                f"Semgrep result {index} metavariable {raw_name} content must be text"
            )
        start_raw = raw_value.get("start")
        end_raw = raw_value.get("end")
        start = (
            _parse_position(start_raw, field=f"metavariable {raw_name} start")
            if start_raw is not None
            else None
        )
        end = (
            _parse_position(end_raw, field=f"metavariable {raw_name} end")
            if end_raw is not None
            else None
        )
        if (start is None) != (end is None):
            raise SemgrepInvalidOutput(
                f"Semgrep result {index} metavariable {raw_name} has a partial location"
            )
        if (
            start is not None
            and end is not None
            and (end.line, end.column) < (start.line, start.column)
        ):
            raise SemgrepInvalidOutput(
                f"Semgrep result {index} metavariable {raw_name} has an inverted location"
            )
        result.append(SemgrepMetavariable(raw_name, content, start, end))
    return tuple(result)


def _parse_position(value: object, *, field: str) -> SourcePosition:
    if not isinstance(value, Mapping):
        raise SemgrepInvalidOutput(f"{field} must be an object")
    line = _positive_int(value.get("line"), field=f"{field}.line")
    column = _positive_int(value.get("col"), field=f"{field}.col")
    raw_offset = value.get("offset")
    if raw_offset is None:
        offset = None
    elif isinstance(raw_offset, bool) or not isinstance(raw_offset, int) or raw_offset < 0:
        raise SemgrepInvalidOutput(f"{field}.offset must be a non-negative integer")
    else:
        offset = raw_offset
    return SourcePosition(line, column, offset)


def _normalize_result_path(raw: str, target_root: Path) -> str:
    value = raw[2:] if raw.startswith("./") else raw
    candidate = Path(value)
    try:
        if candidate.is_absolute():
            resolved = candidate.resolve(strict=False)
            value = resolved.relative_to(target_root).as_posix()
        canonical = canonical_relative_path(value)
    except (InvalidCanonicalPath, ValueError) as exc:
        raise SemgrepInvalidOutput("Semgrep result path escapes or is not canonical") from exc
    filesystem_path = target_root / canonical
    if filesystem_path.is_symlink():
        raise SemgrepInvalidOutput("Semgrep result path is a symbolic link")
    try:
        resolved_file = filesystem_path.resolve(strict=True)
        resolved_file.relative_to(target_root)
    except (OSError, ValueError) as exc:
        raise SemgrepInvalidOutput("Semgrep result path does not identify a target file") from exc
    if not resolved_file.is_file():
        raise SemgrepInvalidOutput("Semgrep result path does not identify a regular file")
    return canonical


def _validate_result_location(
    target_root: Path,
    path: str,
    start: SourcePosition,
    end: SourcePosition,
    *,
    index: int,
) -> None:
    try:
        content = (target_root / path).read_bytes()
    except OSError as exc:
        raise SemgrepInvalidOutput("Semgrep result path cannot be read") from exc
    line_count = max(1, len(content.splitlines()))
    if start.line > line_count or end.line > line_count:
        raise SemgrepInvalidOutput(
            f"Semgrep result {index} location is outside the target file"
        )


def _required_text(value: Mapping[str, object], key: str, context: str) -> str:
    result = value.get(key)
    if not isinstance(result, str) or not result.strip():
        raise SemgrepInvalidOutput(f"{context} {key} must be non-empty text")
    return result.strip()


def _optional_text(value: object, *, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SemgrepInvalidOutput(f"{field} must be text")
    return value


def _positive_int(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise SemgrepInvalidOutput(f"{field} must be a positive integer")
    return value


def _position_value(position: SourcePosition) -> dict[str, int | None]:
    return {"line": position.line, "column": position.column, "offset": position.offset}


def _normalize_expected_version(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SemgrepVersionMismatch("expected Semgrep version must be non-empty text")
    match = _VERSION_PATTERN.fullmatch(value.strip())
    if match is None:
        raise SemgrepVersionMismatch("Semgrep version is not a pinned semantic version")
    return match.group(1)


def _parse_version(payload: bytes) -> str:
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SemgrepInvalidOutput("Semgrep version output is not UTF-8") from exc
    for line in text.splitlines():
        if match := _VERSION_PATTERN.fullmatch(line.strip()):
            return match.group(1)
    raise SemgrepInvalidOutput("Semgrep version output did not contain a semantic version")


def _resolve_executable(value: str) -> str:
    resolved = shutil.which(value)
    if resolved is None:
        raise SemgrepUnavailable("configured Semgrep executable was not found")
    path = Path(resolved)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise SemgrepUnavailable("configured Semgrep executable is not executable")
    return str(path.resolve())


def _execution_error(operation: str, result: _ProcessResult) -> SemgrepExecutionError:
    stderr_digest = hashlib.sha256(result.stderr).hexdigest()
    return SemgrepExecutionError(
        f"{operation} exited with status {result.returncode}; stderr sha256={stderr_digest}"
    )


def _run_bounded_process(
    arguments: Sequence[str],
    *,
    cwd: Path | None,
    environment: Mapping[str, str],
    timeout_seconds: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    cancellation: CancellationToken | None = None,
) -> _ProcessResult:
    _raise_if_cancelled(cancellation)
    if not arguments or any(
        not isinstance(argument, str) or "\x00" in argument for argument in arguments
    ):
        raise SemgrepExecutionError("Semgrep command contains an invalid argument")
    try:
        process = subprocess.Popen(
            list(arguments),
            cwd=str(cwd) if cwd is not None else None,
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=os.name == "posix",
        )
    except FileNotFoundError as exc:
        raise SemgrepUnavailable("configured Semgrep executable was not found") from exc
    except OSError as exc:
        raise SemgrepExecutionError("Semgrep process could not be started") from exc
    assert process.stdout is not None
    assert process.stderr is not None

    overflow = threading.Event()
    stdout_result: list[bytes] = []
    stderr_result: list[bytes] = []
    stdout_thread = threading.Thread(
        target=_read_bounded,
        args=(process.stdout, max_stdout_bytes, overflow, stdout_result),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=_read_bounded,
        args=(process.stderr, max_stderr_bytes, overflow, stderr_result),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()
    deadline = time.monotonic() + timeout_seconds
    timed_out = False
    cancelled = False
    try:
        while process.poll() is None:
            if cancellation is not None and cancellation.cancelled:
                cancelled = True
                break
            if overflow.wait(timeout=min(0.01, max(0.0, deadline - time.monotonic()))):
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
        if process.poll() is None:
            _kill_process(process)
        process.wait(timeout=2.0)
    finally:
        if process.poll() is None:
            _kill_process(process)
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)
        process.stdout.close()
        process.stderr.close()

    if stdout_thread.is_alive() or stderr_thread.is_alive():
        raise SemgrepExecutionError("Semgrep output readers did not terminate")
    stdout = stdout_result[0] if stdout_result else b""
    stderr = stderr_result[0] if stderr_result else b""
    if cancelled:
        assert cancellation is not None
        raise ModelCancelled(cancellation.reason or "cancelled")
    if overflow.is_set():
        raise SemgrepOutputTooLarge("Semgrep stdout or stderr exceeded its configured limit")
    if timed_out:
        raise SemgrepTimeout(f"Semgrep process exceeded {timeout_seconds:g} seconds")
    return _ProcessResult(process.returncode, stdout, stderr)


def _raise_if_cancelled(cancellation: CancellationToken | None) -> None:
    if cancellation is not None and cancellation.cancelled:
        raise ModelCancelled(cancellation.reason or "cancelled")


def _read_bounded(
    stream: BinaryIO,
    limit: int,
    overflow: threading.Event,
    destination: list[bytes],
) -> None:
    content = bytearray()
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            remaining = limit + 1 - len(content)
            if remaining > 0:
                content.extend(chunk[:remaining])
            if len(content) > limit or len(chunk) > remaining:
                overflow.set()
                break
    finally:
        destination.append(bytes(content))


def _kill_process(process: subprocess.Popen[bytes]) -> None:
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        return


def _hash_field(digest: _HashWriter, value: bytes) -> None:
    digest.update(len(value).to_bytes(8, byteorder="big", signed=False))
    digest.update(value)
