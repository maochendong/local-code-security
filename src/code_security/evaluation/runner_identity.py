from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
from collections.abc import Mapping, Sequence
from contextlib import suppress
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

RUNNER_IDENTITY_VERSION: Final = "code-security-eval-runner-identity/v2"
_CONFIG_MAX_BYTES: Final = 1024 * 1024
_RUNNER_FILE_MAX_BYTES: Final = 64 * 1024 * 1024
_RUNNER_TREE_MAX_BYTES: Final = 256 * 1024 * 1024
_RUNNER_TREE_MAX_FILES: Final = 8_192
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_CAPSULE_ROLES: Final = {"entrypoint", "module", "config", "data"}
_FORBIDDEN_CAPSULE_PARTS: Final = {
    "authority",
    "control-gold",
    "control-predictions",
    "control-repos",
    "control-suite",
    "fixtures",
    "gold",
    "perfect-predictions",
    "task-packets",
}


class RunnerIdentityError(ValueError):
    """A runner identity or approval is unsafe, malformed, or mismatched."""


@dataclass(frozen=True, slots=True)
class RunnerCapsuleAsset:
    path: str
    role: str
    size: int
    sha256: str
    mode: int

    def to_mapping(self) -> dict[str, object]:
        return {
            "path": self.path,
            "role": self.role,
            "size": self.size,
            "sha256": self.sha256,
            "mode": self.mode,
        }


@dataclass(frozen=True, slots=True)
class RunnerCapsuleManifest:
    entrypoint: str
    assets: tuple[RunnerCapsuleAsset, ...]

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> RunnerCapsuleManifest:
        if (
            set(value) != {"schemaVersion", "entrypoint", "assets"}
            or value.get("schemaVersion") != "runner-capsule-v1"
        ):
            raise RunnerIdentityError("runner capsule manifest is malformed")
        entrypoint = _capsule_path(value.get("entrypoint"), "runner capsule entrypoint")
        raw_assets = value.get("assets")
        if not isinstance(raw_assets, list) or not raw_assets:
            raise RunnerIdentityError("runner capsule assets must be a non-empty array")
        assets: list[RunnerCapsuleAsset] = []
        for raw in raw_assets:
            if not isinstance(raw, Mapping) or set(raw) != {
                "path",
                "role",
                "size",
                "sha256",
                "mode",
            }:
                raise RunnerIdentityError("runner capsule asset is malformed")
            path = _capsule_path(raw.get("path"), "runner capsule asset path")
            role = raw.get("role")
            size = raw.get("size")
            mode = raw.get("mode")
            if role not in _CAPSULE_ROLES:
                raise RunnerIdentityError("runner capsule asset role is invalid")
            if (
                isinstance(size, bool)
                or not isinstance(size, int)
                or not 0 <= size <= _RUNNER_FILE_MAX_BYTES
            ):
                raise RunnerIdentityError("runner capsule asset size is invalid")
            digest = _require_digest(raw.get("sha256"), "runner capsule asset digest")
            expected_mode = 0o555 if role == "entrypoint" else 0o444
            if isinstance(mode, bool) or mode != expected_mode:
                raise RunnerIdentityError("runner capsule asset mode is invalid")
            assets.append(RunnerCapsuleAsset(path, cast(str, role), size, digest, mode))
        paths = [asset.path for asset in assets]
        if paths != sorted(paths) or len(paths) != len(set(paths)):
            raise RunnerIdentityError("runner capsule assets must be sorted and unique")
        entrypoints = [asset.path for asset in assets if asset.role == "entrypoint"]
        if entrypoints != [entrypoint]:
            raise RunnerIdentityError("runner capsule must contain exactly its entrypoint")
        return cls(entrypoint, tuple(assets))

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": "runner-capsule-v1",
            "entrypoint": self.entrypoint,
            "assets": [asset.to_mapping() for asset in self.assets],
        }

    @property
    def digest(self) -> str:
        return _digest_json(self.to_mapping(), "runner capsule manifest")


@dataclass(frozen=True, slots=True)
class MaterializedRunnerCapsule:
    root: Path
    manifest: RunnerCapsuleManifest
    digest: str

    @property
    def entrypoint(self) -> Path:
        return self.root / self.manifest.entrypoint

    def verify(self) -> str:
        """Reopen only the sealed stage and require the approved bytes and layout."""

        _verify_materialized_capsule(self.root, self.manifest)
        return self.digest


# v0.1 keeps runner-approval readers for legacy inspection, while runner
# approval creation is rejected before handler dispatch.  Exclude only that
# authoring side; embedded approval verification remains measured below.
def materialize_runner_capsule(  # pragma: no cover - v0.1 authoring disabled
    manifest: RunnerCapsuleManifest,
    source_root: Path,
    stage_root: Path,
    *,
    denied_roots: Sequence[Path] = (),
) -> MaterializedRunnerCapsule:
    """Copy the exact approved asset list into one sealed, self-verifying stage."""

    source = Path(source_root).expanduser().absolute()
    stage = Path(stage_root).expanduser().absolute()
    _reject_symlink_components(source, "runner capsule source")
    try:
        source_stat = source.lstat()
    except OSError as exc:
        raise RunnerIdentityError("runner capsule source is missing or unsafe") from exc
    if not stat.S_ISDIR(source_stat.st_mode):
        raise RunnerIdentityError("runner capsule source must be a real directory")
    try:
        stage.relative_to(source)
    except ValueError:
        pass
    else:
        raise RunnerIdentityError("runner capsule stage must be outside its source")
    denied = tuple(Path(path).expanduser().absolute() for path in denied_roots)
    try:
        stage.mkdir(mode=0o700, parents=False, exist_ok=False)
        created_directories: set[Path] = {stage}
        for asset in manifest.assets:
            source_path = source / asset.path
            _reject_denied_capsule_source(source_path, denied)
            content = _read_unique_regular(
                source_path,
                context="runner capsule source asset",
                maximum_bytes=_RUNNER_FILE_MAX_BYTES,
                require_readonly=True,
            )
            if len(content) != asset.size or not hmac.compare_digest(
                hashlib.sha256(content).hexdigest(), asset.sha256
            ):
                raise RunnerIdentityError("runner capsule source asset does not match manifest")
            destination = stage / asset.path
            pending: list[Path] = []
            parent = destination.parent
            while parent not in created_directories:
                pending.append(parent)
                parent = parent.parent
            for directory in reversed(pending):
                directory.mkdir(mode=0o700)
                created_directories.add(directory)
            _write_capsule_asset(destination, content, asset.mode)
        for directory in sorted(
            created_directories, key=lambda item: len(item.parts), reverse=True
        ):
            directory.chmod(0o555)
        _verify_materialized_capsule(stage, manifest)
    except BaseException:
        if stage.exists() and not stage.is_symlink():
            for path in sorted(stage.rglob("*"), key=lambda item: len(item.parts), reverse=True):
                with suppress(OSError):
                    path.chmod(0o700)
            with suppress(OSError):
                stage.chmod(0o700)
            shutil.rmtree(stage, ignore_errors=True)
        raise
    return MaterializedRunnerCapsule(stage, manifest, manifest.digest)


def load_runner_capsule_manifest(  # pragma: no cover - v0.1 authoring disabled
    path: Path,
) -> RunnerCapsuleManifest:
    content = _read_unique_regular(
        Path(path).expanduser().absolute(),
        context="runner capsule manifest",
        maximum_bytes=_CONFIG_MAX_BYTES,
        require_readonly=True,
    )
    try:
        value = json.loads(content.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RunnerIdentityError("runner capsule manifest is not valid UTF-8 JSON") from exc
    if not isinstance(value, Mapping):
        raise RunnerIdentityError("runner capsule manifest must be an object")
    return RunnerCapsuleManifest.from_mapping(cast(Mapping[str, Any], value))


def _capsule_path(  # pragma: no cover - v0.1 authoring disabled
    value: object,
    context: str,
) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise RunnerIdentityError(f"{context} is invalid")
    candidate = Path(value)
    if (
        candidate.is_absolute()
        or value != candidate.as_posix()
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise RunnerIdentityError(f"{context} must be a normalized relative path")
    lowered = {part.lower() for part in candidate.parts}
    if lowered & _FORBIDDEN_CAPSULE_PARTS:
        raise RunnerIdentityError(f"{context} names evaluation trust material")
    return value


def _reject_denied_capsule_source(  # pragma: no cover - v0.1 authoring disabled
    path: Path,
    denied_roots: Sequence[Path],
) -> None:
    absolute = path.absolute()
    for denied in denied_roots:
        try:
            absolute.relative_to(denied)
        except ValueError:
            continue
        raise RunnerIdentityError("runner capsule asset is evaluation trust material")


def _write_capsule_asset(  # pragma: no cover - v0.1 authoring disabled
    path: Path,
    content: bytes,
    mode: int,
) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise RunnerIdentityError("runner capsule stage asset could not be created") from exc
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise RunnerIdentityError("runner capsule stage asset is not a unique regular file")
        view = memoryview(content)
        written = 0
        while written < len(view):
            written += os.write(descriptor, view[written:])
        os.fsync(descriptor)
        os.fchmod(descriptor, mode)
    finally:
        os.close(descriptor)


def _verify_materialized_capsule(  # pragma: no cover - v0.1 authoring disabled
    root: Path,
    manifest: RunnerCapsuleManifest,
) -> None:
    absolute = Path(root).absolute()
    _reject_symlink_components(absolute, "runner capsule stage")
    try:
        root_stat = absolute.lstat()
    except OSError as exc:
        raise RunnerIdentityError("runner capsule stage is missing or changed") from exc
    if not stat.S_ISDIR(root_stat.st_mode) or stat.S_IMODE(root_stat.st_mode) != 0o555:
        raise RunnerIdentityError("runner capsule stage changed")
    expected_files = {asset.path for asset in manifest.assets}
    actual_files: set[str] = set()
    for path in sorted(absolute.rglob("*")):
        relative = path.relative_to(absolute).as_posix()
        metadata = path.lstat()
        if stat.S_ISDIR(metadata.st_mode):
            if stat.S_IMODE(metadata.st_mode) != 0o555:
                raise RunnerIdentityError("runner capsule stage changed")
            continue
        if not stat.S_ISREG(metadata.st_mode):
            raise RunnerIdentityError("runner capsule stage changed")
        actual_files.add(relative)
    if actual_files != expected_files:
        raise RunnerIdentityError("runner capsule stage changed")
    for asset in manifest.assets:
        content = _read_unique_regular(
            absolute / asset.path,
            context="runner capsule staged asset",
            maximum_bytes=_RUNNER_FILE_MAX_BYTES,
            require_readonly=True,
        )
        metadata = (absolute / asset.path).lstat()
        if (
            stat.S_IMODE(metadata.st_mode) != asset.mode
            or len(content) != asset.size
            or not hmac.compare_digest(hashlib.sha256(content).hexdigest(), asset.sha256)
        ):
            raise RunnerIdentityError("runner capsule stage changed")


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
    capsule_digest: str | None
    model_profile_digest: str
    execution_profile_digest: str
    environment_names: tuple[str, ...]
    sandbox_proof: SandboxProof
    digest: str

    def to_mapping(self) -> dict[str, object]:
        return {
            "schemaVersion": "runner-identity-v2",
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
            "capsuleDigest": self.capsule_digest,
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
            "schemaVersion": "runner-approval-envelope-v2",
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


def compute_runner_identity(  # pragma: no cover - v0.1 authoring disabled
    adapter_config_path: Path,
    *,
    model_profile: Mapping[str, Any],
    execution_profile: Mapping[str, Any],
    sandbox_proof: SandboxProof,
    dependency_roots: Sequence[Path] = (),
    capsule_digest: str | None = None,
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

    if sandbox_proof.authorizing and capsule_digest is None:
        raise RunnerIdentityError("authorizing runner identity requires a staged capsule")
    if capsule_digest is not None:
        _require_digest(capsule_digest, "runner capsule digest")
    material = {
        "schemaVersion": "runner-identity-v2",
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
        "capsuleDigest": capsule_digest,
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
        capsule_digest=capsule_digest,
        model_profile_digest=cast(str, material["modelProfileDigest"]),
        execution_profile_digest=cast(str, material["executionProfileDigest"]),
        environment_names=config.env_allowlist,
        sandbox_proof=sandbox_proof,
        digest=identity_digest,
    )


def approve_runner(  # pragma: no cover - v0.1 authoring disabled
    identity: RunnerIdentity,
    authority: PrivateExecutionAuthority,
) -> RunnerApproval:
    """Sign one authorizing runner identity under the installation authority."""

    if not identity.sandbox_proof.authorizing:
        raise RunnerIdentityError("diagnostic runner identity cannot be approved")
    unsigned: dict[str, object] = {
        "schemaVersion": "runner-approval-v2",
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

    if (
        set(value)
        != {
            "schemaVersion",
            "approvalId",
            "approvalDigest",
            "identityDigest",
            "statement",
        }
        or value.get("schemaVersion") != "runner-approval-envelope-v2"
    ):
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

    if (
        set(value)
        != {
            "schemaVersion",
            "approvalId",
            "approvalDigest",
            "identityDigest",
            "statement",
        }
        or value.get("schemaVersion") != "runner-approval-envelope-v2"
    ):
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
        or sandbox.get("backend") != "macos-seatbelt"
        or not isinstance(identity.get("capsuleDigest"), str)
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


def _resolved_executable(  # pragma: no cover - v0.1 authoring disabled
    config: ExternalAdapterConfig,
) -> Path:
    raw = config.command[0]
    candidate = Path(raw)
    if config.schema_version == "eval-external-adapter-config-v3":
        selected = config.cwd / candidate
    elif candidate.is_absolute():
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


def _tree_digest(  # pragma: no cover - v0.1 authoring disabled
    root: Path,
    context: str,
) -> str:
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
