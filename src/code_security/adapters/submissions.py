"""Agent task directories and the two-phase submission staging store.

Each agent task gets an isolated directory under ``<scan root>/tasks/`` with a
host-only ``host/`` area.  Accepted results are staged durably (write temp,
fsync, atomic rename, digest the final bytes, fsync directory) so the database
promotion step can treat the file as the first half of a two-phase commit.
All paths reject symbolic links and escapes; the implementation is synchronous
because the host driver calls it from an executor thread.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from code_security.adapters import safefs
from code_security.domain.models import Redactor, sha256_bytes

EVENTS_LOG_LIMIT_BYTES = 16 * 1024 * 1024
STDERR_LOG_LIMIT_BYTES = 64 * 1024

TASKS_DIRECTORY = "tasks"
STAGED_RESULT_NAME = "accepted-result.json"
_STAGING_NAME = ".accepted-result.tmp"
_TRUNCATED_EVENT_MARKER = b'{"event":"truncated","reason":"size_limit"}\n'
_TRUNCATED_STDERR_MARKER = b"\n[stderr truncated]\n"
_TASK_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")


class SubmissionStoreError(RuntimeError):
    code = "SUBMISSION_STORE_ERROR"


class SubmissionConflict(SubmissionStoreError):
    code = "SUBMISSION_CONFLICT"


class SubmissionNotFound(SubmissionStoreError):
    code = "SUBMISSION_NOT_FOUND"


class SubmissionPathUnsafe(SubmissionStoreError):
    code = "SUBMISSION_PATH_UNSAFE"


class SubmissionStore:
    """Manage per-task directories and staged accepted results under a scan root."""

    def __init__(self, *, scan_root: Path, redactor: Redactor | None = None) -> None:
        requested = scan_root.expanduser()
        if requested.is_symlink():
            raise SubmissionPathUnsafe("scan root must not be a symbolic link")
        safefs.require_no_symlink_components(requested.absolute(), None, SubmissionPathUnsafe)
        root = requested.resolve()
        try:
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise SubmissionPathUnsafe(f"cannot create scan root: {exc}") from exc
        if root.is_symlink() or not root.is_dir():
            raise SubmissionPathUnsafe("scan root is not a safe directory")
        if root.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SubmissionPathUnsafe("scan root must not be group- or world-writable")
        # Resolve and check again after creation to catch a path component that
        # was redirected while the directory was being established.
        if root.resolve() != root:
            raise SubmissionPathUnsafe("scan root changed through a symbolic link")

        tasks = root / TASKS_DIRECTORY
        try:
            tasks.mkdir(mode=0o700, exist_ok=True)
        except OSError as exc:
            raise SubmissionPathUnsafe(f"cannot create tasks root: {exc}") from exc
        if tasks.is_symlink() or not tasks.is_dir():
            raise SubmissionPathUnsafe("tasks root is not a safe directory")
        safefs.require_no_symlink_components(tasks, root, SubmissionPathUnsafe)
        if stat.S_IMODE(tasks.stat().st_mode) & 0o077:
            raise SubmissionPathUnsafe("tasks root must not be accessible by group or other")

        self._root = tasks
        self._redactor = redactor if redactor is not None else Redactor()

    @property
    def root(self) -> Path:
        """The ``tasks/`` directory every task directory lives under."""

        return self._root

    def create_task_dir(self, task_id: str, request: bytes) -> Path:
        """Create the task directory layout and write the request payload."""

        target = self._task_directory(task_id)
        try:
            os.mkdir(target, mode=0o700)
        except FileExistsError as exc:
            raise SubmissionConflict(f"task directory already exists: {task_id}") from exc
        except OSError as exc:
            raise SubmissionStoreError(f"cannot create task directory: {exc}") from exc
        try:
            safefs.write_new_file(target / "request.json", request, SubmissionStoreError)
            os.mkdir(target / "agent-work", mode=0o700)
            os.mkdir(target / "host", mode=0o700)
            safefs.write_new_file(target / "events.jsonl", b"", SubmissionStoreError)
            safefs.write_new_file(target / "stderr.log", b"", SubmissionStoreError)
        except OSError as exc:
            raise SubmissionStoreError(f"cannot initialize task directory: {exc}") from exc
        safefs.fsync_directory(target)
        safefs.fsync_directory(self._root)
        return target

    def stage_accepted_result(self, task_id: str, canonical_payload: bytes) -> str:
        """Durably stage the accepted canonical payload and return its sha256.

        Staging is idempotent for identical bytes; a different payload for the
        same task is a conflict because the first accepted payload wins.  A
        leftover temporary file means a crash interrupted an earlier attempt
        before the rename, so it is replaced.
        """

        host = self._host_directory(task_id)
        final = host / STAGED_RESULT_NAME
        temporary = host / _STAGING_NAME

        if temporary.is_symlink():
            raise SubmissionPathUnsafe("staging path must not be a symbolic link")
        if temporary.exists():
            temporary.unlink()
        safefs.write_new_file(temporary, canonical_payload, SubmissionStoreError)

        if final.is_symlink():
            temporary.unlink()
            raise SubmissionPathUnsafe("staged result path must not be a symbolic link")
        if final.exists():
            existing = safefs.read_regular_file(final, SubmissionStoreError)
            temporary.unlink()
            if existing == canonical_payload:
                safefs.fsync_directory(host)
                return sha256_bytes(existing)
            raise SubmissionConflict("task already has a different staged result")

        try:
            os.rename(temporary, final)
        except OSError as exc:
            raise SubmissionStoreError(f"cannot promote staged result: {exc}") from exc
        content = safefs.read_regular_file(final, SubmissionStoreError)
        if content != canonical_payload:
            raise SubmissionStoreError("staged result changed during promotion")
        digest = sha256_bytes(content)
        safefs.fsync_directory(host)
        return digest

    def read_staged_result(self, task_id: str) -> tuple[bytes, str]:
        """Re-read the staged result and return ``(content, sha256)``."""

        host = self._host_directory(task_id)
        final = host / STAGED_RESULT_NAME
        if final.is_symlink():
            raise SubmissionPathUnsafe("staged result path must not be a symbolic link")
        if not final.exists():
            raise SubmissionNotFound(f"no staged result for task: {task_id}")
        content = safefs.read_regular_file(final, SubmissionStoreError)
        digest = sha256_bytes(content)
        reread = safefs.read_regular_file(final, SubmissionStoreError)
        if sha256_bytes(reread) != digest:
            raise SubmissionStoreError("staged result changed while being read")
        return content, digest

    def list_staged_results(self) -> Mapping[str, str]:
        """Map task IDs with a staged result to the staged file path (orphan GC input)."""

        staged: dict[str, str] = {}
        for child in sorted(self._root.iterdir()):
            if child.is_symlink() or not child.is_dir():
                continue
            if not _TASK_ID_PATTERN.fullmatch(child.name):
                continue
            host = child / "host"
            if host.is_symlink() or not host.is_dir():
                continue
            final = host / STAGED_RESULT_NAME
            if final.is_symlink() or not final.is_file():
                continue
            staged[child.name] = str(final)
        return staged

    def remove_staged_result(self, task_id: str) -> None:
        """Remove a staged result (and any leftover temp file) for orphan GC."""

        host = self._host_directory(task_id)
        final = host / STAGED_RESULT_NAME
        if final.is_symlink():
            raise SubmissionPathUnsafe("staged result path must not be a symbolic link")
        if not final.exists():
            raise SubmissionNotFound(f"no staged result for task: {task_id}")
        final.unlink()
        temporary = host / _STAGING_NAME
        if temporary.is_symlink():
            raise SubmissionPathUnsafe("staging path must not be a symbolic link")
        if temporary.exists():
            temporary.unlink()
        safefs.fsync_directory(host)

    def append_event(self, task_id: str, line: bytes) -> None:
        """Append one events.jsonl line, capping the file at the size limit."""

        task_directory = self._require_task_directory(task_id)
        if not line.endswith(b"\n"):
            line = line + b"\n"
        self._append_limited(
            task_directory / "events.jsonl",
            line,
            limit=EVENTS_LOG_LIMIT_BYTES,
            marker=_TRUNCATED_EVENT_MARKER,
        )

    def append_stderr(self, task_id: str, data: bytes) -> None:
        """Append redacted agent stderr, capping the file at the size limit."""

        task_directory = self._require_task_directory(task_id)
        redacted = self._redactor.text(data.decode("utf-8", errors="replace")).encode("utf-8")
        self._append_limited(
            task_directory / "stderr.log",
            redacted,
            limit=STDERR_LOG_LIMIT_BYTES,
            marker=_TRUNCATED_STDERR_MARKER,
        )

    def _task_directory(self, task_id: str) -> Path:
        if not _TASK_ID_PATTERN.fullmatch(task_id):
            raise SubmissionPathUnsafe(f"unsafe task ID: {task_id!r}")
        target = self._root / task_id
        safefs.require_contained(target, self._root, SubmissionPathUnsafe)
        safefs.require_no_symlink_components(target, self._root, SubmissionPathUnsafe)
        return target

    def _require_task_directory(self, task_id: str) -> Path:
        target = self._task_directory(task_id)
        if target.is_symlink():
            raise SubmissionPathUnsafe("task directory must not be a symbolic link")
        if not target.is_dir():
            raise SubmissionNotFound(f"task directory not found: {task_id}")
        return target

    def _host_directory(self, task_id: str) -> Path:
        host = self._require_task_directory(task_id) / "host"
        if host.is_symlink():
            raise SubmissionPathUnsafe("task host directory must not be a symbolic link")
        if not host.is_dir():
            raise SubmissionStoreError(f"task host directory is missing: {task_id}")
        safefs.require_no_symlink_components(host, self._root, SubmissionPathUnsafe)
        return host

    def _append_limited(self, path: Path, data: bytes, *, limit: int, marker: bytes) -> None:
        safefs.require_no_symlink_components(path, self._root, SubmissionPathUnsafe)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags, 0o600)
        except OSError as exc:
            raise SubmissionStoreError(f"cannot open log file: {exc}") from exc
        try:
            file_stat = os.fstat(descriptor)
            if not stat.S_ISREG(file_stat.st_mode):
                raise SubmissionPathUnsafe("log path is not a regular file")
            payload = data
            size = file_stat.st_size
            if size + len(payload) > limit:
                room = max(limit - size, 0)
                if room >= len(marker):
                    payload = payload[: room - len(marker)] + marker
                else:
                    payload = payload[:room]
            view = memoryview(payload)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise SubmissionStoreError("short log write")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
