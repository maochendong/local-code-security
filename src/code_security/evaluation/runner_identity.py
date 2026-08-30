from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .execution_attestation import (
    ExecutionAttestationError,
    PrivateExecutionAuthority,
    TrustedExecutionAuthority,
)
from .external_adapter import ExternalAdapterConfig, ExternalAdapterProtocolError

RUNNER_IDENTITY_VERSION: Final = "code-security-eval-runner-identity/v1"
_CONFIG_MAX_BYTES: Final = 1024 * 1024
_RUNNER_FILE_MAX_BYTES: Final = 64 * 1024 * 1024
_RUNNER_TREE_MAX_BYTES: Final = 256 * 1024 * 1024
_RUNNER_TREE_MAX_FILES: Final = 8_192
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class RunnerIdentityError(ValueError):
    """A runner identity or approval is unsafe, malformed, or mismatched."""


@dataclass(frozen=True, slots=True)
class SandboxProof:
    backend: str
    profile_digest: str
    probe_version_digest: str
    authorizing: bool

    def __post_init__(self) -> None:
        if self.backend not in {"macos-seatbelt", "linux-bwrap", "diagnostic"}:
            raise RunnerIdentityError("runner sandbox backend is unsupported")
        _require_digest(self.profile_digest, "runner sandbox profile digest")
        _require_digest(self.probe_version_digest, "runner sandbox probe version digest")
        if not isinstance(self.authorizing, bool):
            raise RunnerIdentityError("runner sandbox authorizing must be a boolean")
        if self.authorizing and self.backend not in {"macos-seatbelt", "linux-bwrap"}:
            raise RunnerIdentityError("diagnostic sandbox cannot be authorizing")

    def to_mapping(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "profileDigest": self.profile_digest,
            "probeVersionDigest": self.probe_version_digest,
            "authorizing": self.authorizing,
        }


@dataclass(frozen=True, slots=True)
class RunnerIdentity:
    executable_sha256: str
    executable_size: int
    command_digest: str
    adapter_tree_digest: str
    adapter_config_digest: str
    dependency_roots: tuple[tuple[str, str], ...]
    model_profile_digest: str
    execution_profile_digest: str
    environment_names: tuple[str, ...]
    sandbox_proof: SandboxProof
    digest: str

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": "runner-identity-v1",
            "runnerVersion": RUNNER_IDENTITY_VERSION,
            "executableSha256": self.executable_sha256,
            "executableSize": self.executable_size,
            "commandDigest": self.command_digest,
            "adapterTreeDigest": self.adapter_tree_digest,
            "adapterConfigDigest": self.adapter_config_digest,
            "dependencyRoots": [
                {"rootId": root_id, "treeDigest": digest}
                for root_id, digest in self.dependency_roots
            ],
            "modelProfileDigest": self.model_profile_digest,
            "executionProfileDigest": self.execution_profile_digest,
            "environmentNames": list(self.environment_names),
            "sandbox": self.sandbox_proof.to_mapping(),
        }


@dataclass(frozen=True, slots=True)
class RunnerApproval:
    approval_id: str
    approval_digest: str
    identity_digest: str
    signed_statement: Mapping[str, Any]

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": "runner-approval-envelope-v1",
            "approvalId": self.approval_id,
            "approvalDigest": self.approval_digest,
            "identityDigest": self.identity_digest,
            "statement": dict(self.signed_statement),
        }


@dataclass(frozen=True, slots=True)
class VerifiedRunnerApproval:
    approval_id: str
    approval_digest: str
    identity_digest: str
    authority_digest: str


def compute_runner_identity(
    adapter_config_path: Path,
    *,
    model_profile: Mapping[str, Any],
    execution_profile: Mapping[str, Any],
    sandbox_proof: SandboxProof,
    dependency_roots: Sequence[Path] = (),
) -> RunnerIdentity:
    """Safely hash one immutable runner without importing or executing it."""

    config_path = Path(adapter_config_path).expanduser().absolute()
    config_bytes = _read_unique_regular(
        config_path,
        context="runner adapter config",
        maximum_bytes=_CONFIG_MAX_BYTES,
        require_readonly=True,
    )
    try:
        raw_config = json.loads(config_bytes.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RunnerIdentityError("runner adapter config is not valid UTF-8 JSON") from exc
    if not isinstance(raw_config, Mapping):
        raise RunnerIdentityError("runner adapter config must be an object")
    try:
        config = ExternalAdapterConfig.from_mapping(
            cast(Mapping[str, Any], raw_config),
            base_dir=config_path.parent,
        )
    except ExternalAdapterProtocolError as exc:
        raise RunnerIdentityError(f"runner adapter config is invalid: {exc}") from exc

    executable = _resolved_executable(config)
    executable_bytes = _read_unique_regular(
        executable,
        context="runner executable",
        maximum_bytes=_RUNNER_FILE_MAX_BYTES,
        require_readonly=True,
    )
    adapter_tree_digest = _tree_digest(config.cwd, "runner adapter tree")
    dependencies: list[tuple[str, str]] = []
    for index, root in enumerate(dependency_roots):
        resolved = Path(root).expanduser().absolute()
        dependencies.append((f"dependency-{index:04d}", _tree_digest(resolved, "dependency root")))

    material = {
        "schemaVersion": "runner-identity-v1",
        "runnerVersion": RUNNER_IDENTITY_VERSION,
        "executableSha256": hashlib.sha256(executable_bytes).hexdigest(),
        "executableSize": len(executable_bytes),
        "commandDigest": _digest_json(
            [hashlib.sha256(executable_bytes).hexdigest(), *config.command[1:]],
            "runner command",
        ),
        "adapterTreeDigest": adapter_tree_digest,
        "adapterConfigDigest": hashlib.sha256(config_bytes).hexdigest(),
        "dependencyRoots": [
            {"rootId": root_id, "treeDigest": digest} for root_id, digest in dependencies
        ],
        "modelProfileDigest": _digest_json(model_profile, "runner model profile"),
        "executionProfileDigest": _digest_json(execution_profile, "runner execution profile"),
        "environmentNames": list(config.env_allowlist),
        "sandbox": sandbox_proof.to_mapping(),
    }
    identity_digest = _digest_json(material, "runner identity")
    return RunnerIdentity(
        executable_sha256=cast(str, material["executableSha256"]),
        executable_size=cast(int, material["executableSize"]),
        command_digest=cast(str, material["commandDigest"]),
        adapter_tree_digest=adapter_tree_digest,
        adapter_config_digest=cast(str, material["adapterConfigDigest"]),
        dependency_roots=tuple(dependencies),
        model_profile_digest=cast(str, material["modelProfileDigest"]),
        execution_profile_digest=cast(str, material["executionProfileDigest"]),
        environment_names=config.env_allowlist,
        sandbox_proof=sandbox_proof,
        digest=identity_digest,
    )


def approve_runner(
    identity: RunnerIdentity,
    authority: PrivateExecutionAuthority,
) -> RunnerApproval:
    """Sign one authorizing runner identity under the installation authority."""

    if not identity.sandbox_proof.authorizing:
        raise RunnerIdentityError("diagnostic runner identity cannot be approved")
    unsigned: dict[str, object] = {
        "schemaVersion": "runner-approval-v1",
        "purpose": "runner_approval",
        "authorityDigest": authority.public_key_digest,
        "runnerVersion": RUNNER_IDENTITY_VERSION,
        "identityDigest": identity.digest,
        "identity": identity.to_mapping(),
    }
    approval_id = _digest_json(unsigned, "runner approval ID")
    try:
        signed = authority.sign_statement(unsigned)
    except ExecutionAttestationError as exc:
        raise RunnerIdentityError(f"runner approval could not be signed: {exc}") from exc
    approval_digest = _digest_json(signed, "runner approval")
    return RunnerApproval(approval_id, approval_digest, identity.digest, signed)


def verify_runner_approval(
    value: Mapping[str, Any],
    authority: TrustedExecutionAuthority,
    *,
    recomputed_identity: RunnerIdentity,
) -> VerifiedRunnerApproval:
    """Verify one approval against its authority and freshly recomputed identity."""

    if set(value) != {
        "schemaVersion",
        "approvalId",
        "approvalDigest",
        "identityDigest",
        "statement",
    } or value.get("schemaVersion") != "runner-approval-envelope-v1":
        raise RunnerIdentityError("runner approval envelope is malformed")
    approval_id = _require_digest(value.get("approvalId"), "runner approval ID")
    approval_digest = _require_digest(value.get("approvalDigest"), "runner approval digest")
    identity_digest = _require_digest(value.get("identityDigest"), "runner identity digest")
    statement = value.get("statement")
    if not isinstance(statement, Mapping):
        raise RunnerIdentityError("runner approval statement is malformed")
    try:
        verified = authority.verify_statement(cast(Mapping[str, Any], statement))
    except ExecutionAttestationError as exc:
        raise RunnerIdentityError(f"runner approval signature is invalid: {exc}") from exc
    unsigned = {key: item for key, item in statement.items() if key != "signature"}
    if not _equal_digest(approval_id, _digest_json(unsigned, "runner approval ID")):
        raise RunnerIdentityError("runner approval ID does not match")
    if not _equal_digest(approval_digest, _digest_json(statement, "runner approval")):
        raise RunnerIdentityError("runner approval digest does not match")
    if (
        verified.get("purpose") != "runner_approval"
        or verified.get("runnerVersion") != RUNNER_IDENTITY_VERSION
        or verified.get("identityDigest") != identity_digest
        or verified.get("identity") != recomputed_identity.to_mapping()
        or not _equal_digest(identity_digest, recomputed_identity.digest)
    ):
        raise RunnerIdentityError("runner approval does not match recomputed identity")
    return VerifiedRunnerApproval(
        approval_id,
        approval_digest,
        identity_digest,
        authority.public_key_digest,
    )


def verify_embedded_runner_approval(
    value: Mapping[str, Any],
    authority: TrustedExecutionAuthority,
) -> VerifiedRunnerApproval:
    """Verify a sealed approval and its internally content-addressed identity."""

    if set(value) != {
        "schemaVersion",
        "approvalId",
        "approvalDigest",
        "identityDigest",
        "statement",
    } or value.get("schemaVersion") != "runner-approval-envelope-v1":
        raise RunnerIdentityError("runner approval envelope is malformed")
    approval_id = _require_digest(value.get("approvalId"), "runner approval ID")
    approval_digest = _require_digest(value.get("approvalDigest"), "runner approval digest")
    identity_digest = _require_digest(value.get("identityDigest"), "runner identity digest")
    statement = value.get("statement")
    if not isinstance(statement, Mapping):
        raise RunnerIdentityError("runner approval statement is malformed")
    try:
        verified = authority.verify_statement(cast(Mapping[str, Any], statement))
    except ExecutionAttestationError as exc:
        raise RunnerIdentityError(f"runner approval signature is invalid: {exc}") from exc
    unsigned = {key: item for key, item in statement.items() if key != "signature"}
    identity = verified.get("identity")
    if not isinstance(identity, Mapping):
        raise RunnerIdentityError("runner approval identity is malformed")
    sandbox = identity.get("sandbox")
    if (
        not isinstance(sandbox, Mapping)
        or sandbox.get("authorizing") is not True
        or sandbox.get("backend") not in {"macos-seatbelt", "linux-bwrap"}
    ):
        raise RunnerIdentityError("runner approval sandbox is not authorizing")
    if (
        verified.get("purpose") != "runner_approval"
        or verified.get("runnerVersion") != RUNNER_IDENTITY_VERSION
        or verified.get("identityDigest") != identity_digest
        or not _equal_digest(identity_digest, _digest_json(identity, "runner identity"))
        or not _equal_digest(approval_id, _digest_json(unsigned, "runner approval ID"))
        or not _equal_digest(approval_digest, _digest_json(statement, "runner approval"))
    ):
        raise RunnerIdentityError("runner approval content binding does not match")
    return VerifiedRunnerApproval(
        approval_id,
        approval_digest,
        identity_digest,
        authority.public_key_digest,
    )


def load_runner_approval(path: Path) -> Mapping[str, Any]:
    """Load one immutable approval envelope without following links or racing reads."""

    content = _read_unique_regular(
        Path(path).expanduser().absolute(),
        context="runner approval",
        maximum_bytes=_CONFIG_MAX_BYTES,
        require_readonly=True,
    )
    try:
        value = json.loads(content.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RunnerIdentityError("runner approval is not valid UTF-8 JSON") from exc
    if not isinstance(value, Mapping):
        raise RunnerIdentityError("runner approval must be an object")
    return cast(Mapping[str, Any], value)


def _resolved_executable(config: ExternalAdapterConfig) -> Path:
    raw = config.command[0]
    candidate = Path(raw)
    if candidate.is_absolute():
        selected = candidate
    elif len(candidate.parts) > 1:
        selected = config.cwd / candidate
    else:
        found = shutil.which(raw, path=config.environment.get("PATH"))
        if found is None:
            raise RunnerIdentityError("runner executable could not be resolved")
        selected = Path(found)
    try:
        return selected.resolve(strict=True)
    except OSError as exc:
        raise RunnerIdentityError("runner executable could not be resolved") from exc


def _tree_digest(root: Path, context: str) -> str:
    absolute = Path(root).expanduser().absolute()
    _reject_symlink_components(absolute, context)
    try:
        root_stat = absolute.lstat()
    except OSError as exc:
        raise RunnerIdentityError(f"{context} is missing or unsafe") from exc
    if not stat.S_ISDIR(root_stat.st_mode) or root_stat.st_mode & 0o222:
        raise RunnerIdentityError(f"{context} must be a read-only real directory")
    rows: list[dict[str, object]] = []
    total_bytes = 0
    for path in sorted(absolute.rglob("*")):
        relative = path.relative_to(absolute).as_posix()
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise RunnerIdentityError(f"{context} changed while it was inspected") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise RunnerIdentityError(f"{context} contains a symbolic link")
        if stat.S_ISDIR(metadata.st_mode):
            if metadata.st_mode & 0o222:
                raise RunnerIdentityError(f"{context} contains a writable directory")
            rows.append(
                {
                    "path": relative,
                    "kind": "directory",
                    "mode": stat.S_IMODE(metadata.st_mode),
                }
            )
            continue
        if not stat.S_ISREG(metadata.st_mode):
            raise RunnerIdentityError(f"{context} contains a non-regular file")
        content = _read_unique_regular(
            path,
            context=f"{context} file",
            maximum_bytes=_RUNNER_FILE_MAX_BYTES,
            require_readonly=True,
        )
        total_bytes += len(content)
        if total_bytes > _RUNNER_TREE_MAX_BYTES:
            raise RunnerIdentityError(f"{context} exceeds the byte limit")
        rows.append(
            {
                "path": relative,
                "kind": "file",
                "mode": stat.S_IMODE(metadata.st_mode),
                "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        )
        if len(rows) > _RUNNER_TREE_MAX_FILES:
            raise RunnerIdentityError(f"{context} exceeds the file limit")
    final_stat = absolute.lstat()
    if _stat_identity(final_stat) != _stat_identity(root_stat):
        raise RunnerIdentityError(f"{context} changed while it was inspected")
    return _digest_json(rows, context)


def _read_unique_regular(
    path: Path,
    *,
    context: str,
    maximum_bytes: int,
    require_readonly: bool,
) -> bytes:
    absolute = Path(path).expanduser().absolute()
    _reject_symlink_components(absolute.parent, context)
    try:
        before = absolute.lstat()
    except OSError as exc:
        raise RunnerIdentityError(f"{context} is missing or unsafe") from exc
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(absolute, flags)
    except OSError as exc:
        raise RunnerIdentityError(f"{context} is missing or unsafe") from exc
    try:
        opened = os.fstat(descriptor)
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise RunnerIdentityError(f"{context} changed before it was read")
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise RunnerIdentityError(f"{context} must be a unique regular file")
        if require_readonly and opened.st_mode & 0o222:
            raise RunnerIdentityError(f"{context} must be read-only")
        if not 0 < opened.st_size <= maximum_bytes:
            raise RunnerIdentityError(f"{context} has an unsafe size")
        content = bytearray()
        while len(content) <= maximum_bytes:
            chunk = os.read(descriptor, min(1024 * 1024, maximum_bytes + 1 - len(content)))
            if not chunk:
                break
            content.extend(chunk)
        after = os.fstat(descriptor)
        if (
            _stat_identity(after) != _stat_identity(opened)
            or len(content) != opened.st_size
            or len(content) > maximum_bytes
        ):
            raise RunnerIdentityError(f"{context} changed while it was read")
        return bytes(content)
    finally:
        os.close(descriptor)


def _reject_symlink_components(path: Path, context: str) -> None:
    absolute = path.absolute()
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise RunnerIdentityError(f"{context} parent path is missing or unsafe") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise RunnerIdentityError(f"{context} path contains a symbolic link")


def _stat_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _digest_json(value: object, context: str) -> str:
    try:
        return hashlib.sha256(canonical_bytes(value)).hexdigest()
    except CanonicalizationError as exc:
        raise RunnerIdentityError(f"{context} is not canonicalizable: {exc}") from exc


def _require_digest(value: object, context: str) -> str:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise RunnerIdentityError(f"{context} must be a lowercase sha256 digest")
    return value


def _equal_digest(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)
