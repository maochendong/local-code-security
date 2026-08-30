from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from code_security.adapters import safefs


class InventoryError(RuntimeError):
    """Raised when a deterministic, safe repository inventory cannot be built."""


@dataclass(frozen=True)
class InventoryFile:
    path: str
    digest: str | None
    language: str
    size: int
    estimated_tokens: int
    disposition: str = "pending"
    reason: str | None = None


@dataclass(frozen=True)
class Inventory:
    root: Path
    target_id: str
    revision: str | None
    snapshot_digest: str
    files: tuple[InventoryFile, ...]

    @property
    def reviewable_files(self) -> tuple[InventoryFile, ...]:
        return tuple(item for item in self.files if item.disposition == "pending")


@dataclass(frozen=True)
class TargetIdentity:
    root: Path
    target_id: str


LANGUAGES = {
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cs": "csharp",
    ".go": "go",
    ".h": "c",
    ".hpp": "cpp",
    ".html": "html",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".json": "json",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".md": "markdown",
    ".php": "php",
    ".py": "python",
    ".rb": "ruby",
    ".rs": "rust",
    ".sh": "shell",
    ".sql": "sql",
    ".toml": "toml",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".xml": "xml",
    ".yaml": "yaml",
    ".yml": "yaml",
}

DEFAULT_EXCLUDES = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".svn",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "vendor",
}


def build_inventory(
    root: Path,
    *,
    max_file_bytes: int = 2 * 1024 * 1024,
    cancel_probe: Callable[[], None] | None = None,
) -> Inventory:
    _probe_cancel(cancel_probe)
    identity = resolve_target_identity(root)
    canonical_root = identity.root
    if max_file_bytes <= 0:
        raise InventoryError("max_file_bytes must be positive")

    relative_paths = _git_paths(canonical_root)
    if relative_paths is None:
        relative_paths = tuple(_walk_paths(canonical_root))
    _probe_cancel(cancel_probe)

    entries: list[InventoryFile] = []
    for relative in sorted(set(relative_paths)):
        _probe_cancel(cancel_probe)
        normalized = normalize_relative_path(relative)
        candidate = canonical_root / Path(normalized)
        try:
            file_stat = candidate.lstat()
        except OSError as exc:
            entries.append(
                InventoryFile(normalized, None, "unknown", 0, 0, "failed", type(exc).__name__)
            )
            continue
        if stat.S_ISLNK(file_stat.st_mode):
            entries.append(
                InventoryFile(
                    normalized,
                    None,
                    "unknown",
                    file_stat.st_size,
                    0,
                    "excluded",
                    "symlink",
                )
            )
            continue
        if not stat.S_ISREG(file_stat.st_mode):
            entries.append(
                InventoryFile(
                    normalized,
                    None,
                    "unknown",
                    file_stat.st_size,
                    0,
                    "excluded",
                    "not_regular_file",
                )
            )
            continue
        try:
            content = safefs.read_regular_file_beneath(
                canonical_root,
                normalized,
                InventoryError,
                max_bytes=max_file_bytes,
            )
        except InventoryError as exc:
            too_large = "configured read limit" in str(exc)
            entries.append(
                InventoryFile(
                    normalized,
                    None,
                    language_for_path(normalized),
                    file_stat.st_size,
                    0,
                    "unsupported" if too_large else "failed",
                    "file_too_large" if too_large else "unsafe_repository_path",
                )
            )
            continue
        _probe_cancel(cancel_probe)
        digest = sha256_bytes(content)
        if _looks_binary(content):
            entries.append(
                InventoryFile(
                    normalized,
                    digest,
                    "binary",
                    len(content),
                    0,
                    "excluded",
                    "binary",
                )
            )
            continue
        text = content.decode("utf-8", errors="replace")
        entries.append(
            InventoryFile(
                normalized,
                digest,
                language_for_path(normalized),
                len(content),
                estimate_tokens(text),
            )
        )

    _probe_cancel(cancel_probe)
    revision = _git_output(canonical_root, ["rev-parse", "HEAD"])
    _probe_cancel(cancel_probe)
    snapshot_hasher = hashlib.sha256()
    snapshot_hasher.update(b"snapshot-v1\0")
    for item in entries:
        snapshot_hasher.update(item.path.encode("utf-8"))
        snapshot_hasher.update(b"\0")
        snapshot_hasher.update((item.digest or "").encode("ascii"))
        snapshot_hasher.update(b"\0")
        snapshot_hasher.update(item.disposition.encode("ascii"))
        snapshot_hasher.update(b"\0")
    return Inventory(
        root=canonical_root,
        target_id=identity.target_id,
        revision=revision,
        snapshot_digest=snapshot_hasher.hexdigest(),
        files=tuple(entries),
    )


def resolve_target_identity(root: Path) -> TargetIdentity:
    """Resolve the stable target identity without enumerating repository files."""

    canonical_root = root.expanduser().resolve()
    if not canonical_root.is_dir():
        raise InventoryError(f"repository is not a directory: {canonical_root}")
    remote = _git_output(canonical_root, ["config", "--get", "remote.origin.url"])
    target_material = f"target-v1\0{canonical_root.as_posix()}\0{remote or ''}".encode()
    return TargetIdentity(
        root=canonical_root,
        target_id=f"target_{sha256_bytes(target_material)[:24]}",
    )


def create_readonly_snapshot(
    inventory: Inventory,
    destination: Path,
    *,
    cancel_probe: Callable[[], None] | None = None,
) -> Path:
    _probe_cancel(cancel_probe)
    destination = destination.resolve()
    ensure_path_outside_repository(inventory.root, destination)
    if destination.exists() and any(destination.iterdir()):
        raise InventoryError(f"snapshot destination is not empty: {destination}")
    destination.mkdir(parents=True, exist_ok=True)
    for item in inventory.reviewable_files:
        _probe_cancel(cancel_probe)
        try:
            content = safefs.read_regular_file_beneath(
                inventory.root,
                item.path,
                InventoryError,
                max_bytes=item.size,
            )
        except InventoryError as exc:
            raise InventoryError(
                f"source path became unsafe after inventory: {item.path}"
            ) from exc
        _probe_cancel(cancel_probe)
        if sha256_bytes(content) != item.digest:
            raise InventoryError(f"source changed after inventory: {item.path}")
        target = destination / item.path
        target.parent.mkdir(parents=True, exist_ok=True)
        safefs.write_new_file(target, content, InventoryError)
        target.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        _probe_cancel(cancel_probe)
    return destination


def verify_inventory(inventory: Inventory) -> bool:
    for item in inventory.reviewable_files:
        try:
            content = safefs.read_regular_file_beneath(
                inventory.root,
                item.path,
                InventoryError,
                max_bytes=item.size,
            )
        except InventoryError:
            return False
        if sha256_bytes(content) != item.digest:
            return False
    return True


def remove_snapshot(path: Path) -> None:
    if not path.exists():
        return
    for child in path.rglob("*"):
        if child.is_file() and not child.is_symlink():
            child.chmod(stat.S_IRUSR | stat.S_IWUSR)
    shutil.rmtree(path)


def ensure_path_outside_repository(repository: Path, destination: Path) -> None:
    repo = repository.expanduser().resolve()
    dest = destination.expanduser().resolve()
    if _is_relative_to(dest, repo) or _is_relative_to(repo, dest):
        raise InventoryError("scan state/output path must be outside the repository")
    for worktree in git_worktrees(repo):
        if _is_relative_to(dest, worktree):
            raise InventoryError("scan state/output path must be outside every Git worktree")


def git_worktrees(repository: Path) -> tuple[Path, ...]:
    result = _run_git(repository, ["worktree", "list", "--porcelain"])
    if result is None or result.returncode != 0:
        return ()
    paths: list[Path] = []
    for line in result.stdout.decode("utf-8", errors="replace").splitlines():
        if line.startswith("worktree "):
            paths.append(Path(line.removeprefix("worktree ")).resolve())
    return tuple(paths)


def normalize_relative_path(value: str) -> str:
    if "\\" in value:
        raise InventoryError("repository paths must use POSIX separators")
    raw_parts = value.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise InventoryError(f"unsafe repository-relative path: {value}")
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts:
        raise InventoryError(f"unsafe repository-relative path: {value}")
    return path.as_posix()


def language_for_path(value: str) -> str:
    return LANGUAGES.get(PurePosixPath(value).suffix.lower(), "text")


def estimate_tokens(text: str, *, chars_per_token: float = 3.0, margin: float = 0.25) -> int:
    effective = chars_per_token * (1.0 - margin)
    return max(1, int((len(text) + effective - 1) // effective))


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _git_paths(root: Path) -> tuple[str, ...] | None:
    result = _run_git(root, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    if result is None or result.returncode != 0:
        return None
    return tuple(
        value.decode("utf-8", errors="surrogateescape")
        for value in result.stdout.split(b"\0")
        if value
    )


def _walk_paths(root: Path) -> Iterable[str]:
    for current, directories, files in os.walk(root, followlinks=False):
        directories[:] = sorted(name for name in directories if name not in DEFAULT_EXCLUDES)
        current_path = Path(current)
        for name in sorted(files):
            yield (current_path / name).relative_to(root).as_posix()


def _run_git(root: Path, args: list[str]) -> subprocess.CompletedProcess[bytes] | None:
    environment = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "GIT_TERMINAL_PROMPT": "0",
        "PAGER": "cat",
    }
    try:
        return subprocess.run(
            [
                "git",
                "-c",
                "core.fsmonitor=false",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "core.pager=cat",
                "-C",
                str(root),
                *args,
            ],
            check=False,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _git_output(root: Path, args: list[str]) -> str | None:
    result = _run_git(root, args)
    if result is None or result.returncode != 0:
        return None
    value = result.stdout.decode("utf-8", errors="replace").strip()
    return value or None


def _looks_binary(content: bytes) -> bool:
    return b"\0" in content[:8192]


def _probe_cancel(cancel_probe: Callable[[], None] | None) -> None:
    if cancel_probe is not None:
        cancel_probe()


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False
