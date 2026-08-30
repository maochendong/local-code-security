from __future__ import annotations

import hashlib
import os
import shutil
import stat
import uuid
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from code_security.adapters import safefs
from code_security.adapters.inventory import InventoryError, ensure_path_outside_repository
from code_security.application.contracts import (
    ContractBundle,
    ContractDocument,
    verify_contract_bundle,
)
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import ContractError, SchemaRegistry
from code_security.domain.errors import DomainError
from code_security.domain.models import canonical_relative_path, sha256_bytes
from code_security.reports import render_markdown, render_sarif


class ArtifactError(RuntimeError):
    """Raised when an artifact generation cannot be prepared safely."""


@dataclass(frozen=True, slots=True)
class ArtifactRef:
    """Digest-addressed artifact metadata suitable for durable persistence."""

    logical_name: str
    relative_path: str
    media_type: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class PreparedArtifactSet:
    """A complete, read-only filesystem generation awaiting DB promotion.

    ``filesystem_sealed`` means the generation passed digest verification and
    has no writable permission bits.  It is not the authoritative scan
    contract until a repository records these refs in its terminal transaction.
    """

    generation_id: str
    relative_path: str
    scan_id: str
    scan_status: str
    artifacts: tuple[ArtifactRef, ...]
    filesystem_sealed: bool = True

    def artifact(self, logical_name: str) -> ArtifactRef:
        for reference in self.artifacts:
            if reference.logical_name == logical_name:
                return reference
        raise KeyError(logical_name)


_ARTIFACT_MEDIA_TYPES = {
    "scan-manifest.json": "application/json",
    "findings.json": "application/json",
    "coverage.json": "application/json",
    "control-coverage.json": "application/json",
    "report.md": "text/markdown; charset=utf-8",
    "exports/results.sarif": "application/sarif+json",
}


class ArtifactStore:
    """Prepare immutable, content-addressed contract artifact generations."""

    def __init__(
        self,
        *,
        repository_root: Path,
        scan_root: Path,
        schema_registry: SchemaRegistry | None = None,
    ) -> None:
        repository = repository_root.expanduser().resolve()
        if not repository.is_dir():
            raise ArtifactError(f"repository root is not a directory: {repository}")

        requested_root = scan_root.expanduser()
        if requested_root.is_symlink():
            raise ArtifactError("scan output root must not be a symbolic link")
        _require_no_symlink_components(requested_root.absolute())
        root = requested_root.resolve()
        try:
            ensure_path_outside_repository(repository, root)
        except InventoryError as exc:
            raise ArtifactError(str(exc)) from exc
        try:
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise ArtifactError(f"cannot create scan output root: {exc}") from exc
        if root.is_symlink() or not root.is_dir():
            raise ArtifactError("scan output root is not a safe directory")
        _require_no_symlink_components(root)
        if root.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ArtifactError("scan output root must not be group- or world-writable")
        # Resolve and check again after creation to catch a path component that
        # was redirected while the directory was being established.
        if root.resolve() != root:
            raise ArtifactError("scan output root changed through a symbolic link")
        try:
            ensure_path_outside_repository(repository, root)
        except InventoryError as exc:
            raise ArtifactError(str(exc)) from exc

        self._repository_root = repository
        self._root = root
        self._registry = schema_registry or SchemaRegistry()
        self._generations = self._safe_directory("generations")

    @property
    def root(self) -> Path:
        return self._root

    def prepare_contract(
        self,
        *,
        manifest: Mapping[str, Any],
        findings: Mapping[str, Any],
        coverage: Mapping[str, Any],
        control_coverage: Mapping[str, Any] | None = None,
    ) -> PreparedArtifactSet:
        """Validate, render, durably stage, and make a generation read-only."""

        self._validate_contract_set(manifest, findings, coverage, control_coverage)
        try:
            contents = {
                "scan-manifest.json": canonical_bytes(manifest),
                "findings.json": canonical_bytes(findings),
                "coverage.json": canonical_bytes(coverage),
                "report.md": render_markdown(
                    manifest, findings, coverage, control_coverage
                ).encode("utf-8"),
                "exports/results.sarif": canonical_bytes(
                    render_sarif(manifest, findings, coverage, control_coverage)
                ),
            }
            if control_coverage is not None:
                contents["control-coverage.json"] = canonical_bytes(control_coverage)
        except (TypeError, ValueError) as exc:
            raise ArtifactError(f"cannot project canonical artifacts: {exc}") from exc

        generation_id = _generation_digest(contents)
        final_directory = self._generation_directory(generation_id)
        references = self._references(generation_id, contents)
        prepared = PreparedArtifactSet(
            generation_id=generation_id,
            relative_path=canonical_relative_path(f"generations/{generation_id}"),
            scan_id=str(manifest["scanId"]),
            scan_status=str(manifest["scanStatus"]),
            artifacts=references,
        )

        if final_directory.exists() or final_directory.is_symlink():
            self.verify(prepared)
            return prepared

        temporary = self._generations / f".stage-{generation_id}-{uuid.uuid4().hex}"
        try:
            os.mkdir(temporary, mode=0o700)
            for logical_name in sorted(contents):
                self._write_file(temporary, logical_name, contents[logical_name])
            _fsync_tree_directories(temporary)
            _make_tree_read_only(temporary)
            _fsync_tree_directories(temporary)
            try:
                os.rename(temporary, final_directory)
            except FileExistsError:
                _remove_tree(temporary)
            except OSError:
                if final_directory.exists() or final_directory.is_symlink():
                    _remove_tree(temporary)
                else:
                    raise
            _fsync_directory(self._generations)
            self.verify(prepared)
            return prepared
        except (OSError, ArtifactError) as exc:
            if temporary.exists() and not temporary.is_symlink():
                _remove_tree(temporary)
            if isinstance(exc, ArtifactError):
                raise
            raise ArtifactError(f"cannot prepare artifact generation: {exc}") from exc

    def verify(self, prepared: PreparedArtifactSet) -> None:
        """Verify containment, exact contents, digests, and read-only state."""

        self.read_verified_generation(prepared)

    def read_verified_generation(
        self,
        prepared: PreparedArtifactSet,
        *,
        max_bytes: int | None = None,
    ) -> dict[str, bytes]:
        """Verify a generation and return the exact descriptor-pinned bytes read."""

        if prepared.relative_path != f"generations/{prepared.generation_id}":
            raise ArtifactError("prepared generation path does not match its generation ID")
        directory = self._generation_directory(prepared.generation_id)
        if directory.is_symlink() or not directory.is_dir():
            raise ArtifactError("artifact generation is missing or is a symbolic link")
        _require_contained(directory, self._generations)
        _require_no_symlink_components(directory, self._root)
        if directory.lstat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            raise ArtifactError("artifact generation is not read-only")

        expected_paths = {reference.relative_path for reference in prepared.artifacts}
        actual_paths: set[str] = set()
        for path in directory.rglob("*"):
            if path.is_symlink():
                raise ArtifactError("artifact generation contains a symbolic link")
            mode = path.lstat().st_mode
            if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                raise ArtifactError("artifact generation is not read-only")
            if path.is_file():
                if path.lstat().st_nlink != 1:
                    raise ArtifactError("artifact generation contains a hard-linked file")
                actual_paths.add(path.relative_to(self._root).as_posix())
            elif not path.is_dir():
                raise ArtifactError("artifact generation contains a non-regular object")
        if actual_paths != expected_paths:
            raise ArtifactError("artifact generation file set does not match its refs")

        generation_contents: dict[str, bytes] = {}
        for reference in prepared.artifacts:
            generation_contents[reference.logical_name] = self.read_verified(
                reference, max_bytes=max_bytes
            )

        if _generation_digest(generation_contents) != prepared.generation_id:
            raise ArtifactError("artifact generation digest mismatch")
        return generation_contents

    def read_verified(
        self,
        reference: ArtifactRef,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        """Return one ref's bounded bytes from a single securely opened descriptor."""

        if max_bytes is not None and reference.size_bytes > max_bytes:
            raise ArtifactError("artifact exceeds the configured read limit")
        effective_max_bytes = (
            reference.size_bytes
            if max_bytes is None
            else min(reference.size_bytes, max_bytes)
        )
        path = self._artifact_path(reference.relative_path)
        _require_no_symlink_components(path, self._root)
        content = safefs.read_regular_file_beneath(
            self._root,
            reference.relative_path,
            ArtifactError,
            max_bytes=effective_max_bytes,
            # The root and ``generations`` directory remain writable so new
            # immutable generations can be staged.  A generation and every
            # descendant carrying sealed content must be read-only.
            read_only_after_parts=1,
        )
        if len(content) != reference.size_bytes or sha256_bytes(content) != reference.sha256:
            raise ArtifactError("artifact ref digest mismatch")
        return content

    def path_for(self, reference: ArtifactRef) -> Path:
        """Resolve a verified ref without accepting caller-controlled absolute paths."""

        path = self._artifact_path(reference.relative_path)
        _require_no_symlink_components(path, self._root)
        content = _read_regular_file(path)
        if len(content) != reference.size_bytes or sha256_bytes(content) != reference.sha256:
            raise ArtifactError("artifact ref digest mismatch")
        return path

    def _validate_contract_set(
        self,
        manifest: Mapping[str, Any],
        findings: Mapping[str, Any],
        coverage: Mapping[str, Any],
        control_coverage: Mapping[str, Any] | None,
    ) -> None:
        try:
            self._registry.validate("scan-manifest-v1", manifest)
            self._registry.validate("findings-v1", findings)
            self._registry.validate("coverage-v1", coverage)
            if control_coverage is not None:
                self._registry.validate("control-coverage-v1", control_coverage)
        except ContractError as exc:
            raise ArtifactError(f"invalid contract document: {exc}") from exc

        scan_id = manifest.get("scanId")
        status = manifest.get("scanStatus")
        reason = manifest.get("terminalReason")
        documents = (findings, coverage) + (
            (control_coverage,) if control_coverage is not None else ()
        )
        if any(document.get("scanId") != scan_id for document in documents):
            raise ArtifactError("contract documents have different scan IDs")
        if any(document.get("scanStatus") != status for document in documents):
            raise ArtifactError("contract documents have different scan statuses")
        if any(document.get("terminalReason") != reason for document in documents):
            raise ArtifactError("contract documents have different terminal reasons")

        manifest_complete = manifest.get("coverageComplete") is True
        coverage_complete = coverage.get("complete") is True
        if manifest_complete != coverage_complete:
            raise ArtifactError("manifest and coverage completeness disagree")
        if status == "completed" and not manifest_complete:
            raise ArtifactError("completed scan requires complete coverage")
        if status == "completed_partial":
            if manifest_complete:
                raise ArtifactError("partial scan cannot claim complete coverage")
            if not isinstance(reason, str) or not reason.strip():
                raise ArtifactError("partial scan requires a terminal reason")
            if "terminalReason" not in findings or "terminalReason" not in coverage:
                raise ArtifactError("partial exports must carry their terminal reason")
            if "unreviewedSummary" not in manifest:
                raise ArtifactError("partial manifest must carry an unreviewed summary")

        try:
            verify_contract_bundle(
                ContractBundle(
                    _contract_document("manifest.json", manifest),
                    _contract_document("findings.json", findings),
                    _contract_document("coverage.json", coverage),
                    (
                        _contract_document("control-coverage.json", control_coverage)
                        if control_coverage is not None
                        else None
                    ),
                ),
                self._registry,
            )
        except ContractError as exc:
            raise ArtifactError(f"invalid contract bundle: {exc}") from exc

    def _safe_directory(self, relative_path: str) -> Path:
        try:
            normalized = canonical_relative_path(relative_path)
        except DomainError as exc:
            raise ArtifactError(f"unsafe artifact directory: {relative_path!r}") from exc
        target = self._root.joinpath(*normalized.split("/"))
        _require_contained(target, self._root)
        if target.is_symlink():
            raise ArtifactError("artifact directory must not be a symbolic link")
        try:
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise ArtifactError(f"cannot create artifact directory: {exc}") from exc
        if target.is_symlink() or not target.is_dir():
            raise ArtifactError("artifact path is not a directory")
        _require_no_symlink_components(target, self._root)
        return target

    def _generation_directory(self, generation_id: str) -> Path:
        if len(generation_id) != 64 or any(
            character not in "0123456789abcdef" for character in generation_id
        ):
            raise ArtifactError("invalid artifact generation ID")
        target = self._generations / generation_id
        _require_contained(target, self._generations)
        return target

    def _artifact_path(self, relative_path: str) -> Path:
        try:
            normalized = canonical_relative_path(relative_path)
        except DomainError as exc:
            raise ArtifactError(f"unsafe artifact ref: {relative_path!r}") from exc
        path = self._root.joinpath(*normalized.split("/"))
        _require_contained(path, self._root)
        return path

    def _write_file(self, generation: Path, logical_name: str, content: bytes) -> None:
        try:
            normalized = canonical_relative_path(logical_name)
        except DomainError as exc:
            raise ArtifactError(f"unsafe logical artifact name: {logical_name!r}") from exc
        target = generation.joinpath(*normalized.split("/"))
        _require_contained(target, generation)
        parent = target.parent
        if parent != generation:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_no_symlink_components(parent, generation)
        if parent.is_symlink() or target.is_symlink():
            raise ArtifactError("artifact path traverses a symbolic link")

        safefs.write_new_file(target, content, ArtifactError)

    def _references(
        self, generation_id: str, contents: Mapping[str, bytes]
    ) -> tuple[ArtifactRef, ...]:
        references: list[ArtifactRef] = []
        for logical_name in sorted(contents):
            content = contents[logical_name]
            relative = canonical_relative_path(f"generations/{generation_id}/{logical_name}")
            references.append(
                ArtifactRef(
                    logical_name=logical_name,
                    relative_path=relative,
                    media_type=_ARTIFACT_MEDIA_TYPES[logical_name],
                    sha256=sha256_bytes(content),
                    size_bytes=len(content),
                )
            )
        return tuple(references)


def _generation_digest(contents: Mapping[str, bytes]) -> str:
    digest = hashlib.sha256()
    digest.update(b"code-security-artifact-generation-v1\0")
    for logical_name in sorted(contents):
        name = logical_name.encode("utf-8")
        content_digest = hashlib.sha256(contents[logical_name]).digest()
        digest.update(len(name).to_bytes(8, "big"))
        digest.update(name)
        digest.update(content_digest)
    return digest.hexdigest()


def _contract_document(name: str, payload: Mapping[str, Any]) -> ContractDocument:
    content = canonical_bytes(payload)
    return ContractDocument(name, payload, content, hashlib.sha256(content).hexdigest())


def _require_contained(path: Path, root: Path) -> None:
    safefs.require_contained(path, root, ArtifactError)


def _require_no_symlink_components(path: Path, root: Path | None = None) -> None:
    """Reject an existing symlink in a path, including parent components."""

    safefs.require_no_symlink_components(path, root, ArtifactError)


def _fsync_directory(path: Path) -> None:
    safefs.fsync_directory(path)


def _read_regular_file(path: Path) -> bytes:
    return safefs.read_regular_file(path, ArtifactError)


def _fsync_tree_directories(root: Path) -> None:
    directories = [path for path in root.rglob("*") if path.is_dir()]
    for directory in sorted(directories, key=lambda item: len(item.parts), reverse=True):
        if directory.is_symlink():
            raise ArtifactError("artifact staging tree contains a symbolic link")
        _fsync_directory(directory)
    _fsync_directory(root)


def _make_tree_read_only(root: Path) -> None:
    paths = sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True)
    for path in paths:
        if path.is_symlink():
            raise ArtifactError("artifact staging tree contains a symbolic link")
        if path.is_file():
            path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        elif path.is_dir():
            path.chmod(
                stat.S_IRUSR
                | stat.S_IXUSR
                | stat.S_IRGRP
                | stat.S_IXGRP
                | stat.S_IROTH
                | stat.S_IXOTH
            )
    root.chmod(
        stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
    )


def _remove_tree(path: Path) -> None:
    for item in path.rglob("*"):
        if not item.is_symlink():
            with suppress(OSError):
                item.chmod(stat.S_IRUSR | stat.S_IWUSR | (stat.S_IXUSR if item.is_dir() else 0))
    with suppress(OSError):
        path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    shutil.rmtree(path, ignore_errors=True)
