"""Shared safe-filesystem primitives for adapter storage implementations.

Every helper raises the caller-provided ``error_type`` so each adapter keeps its
own error taxonomy while sharing one implementation of the safety checks.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path


def require_contained(path: Path, root: Path, error_type: type[RuntimeError]) -> None:
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise error_type("path escapes the configured root") from exc


def require_no_symlink_components(
    path: Path,
    root: Path | None,
    error_type: type[RuntimeError],
) -> None:
    """Reject an existing symlink in a path, including parent components."""

    absolute = path.absolute()
    if root is None:
        anchor = Path(absolute.anchor)
        relative_parts = absolute.parts[1:]
    else:
        root_absolute = root.absolute()
        require_contained(absolute, root_absolute, error_type)
        anchor = root_absolute
        relative_parts = absolute.relative_to(root_absolute).parts
        if anchor.is_symlink():
            raise error_type("path traverses a symbolic link")

    current = anchor
    for component in relative_parts:
        current /= component
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise error_type(f"cannot inspect path component: {exc}") from exc
        if stat.S_ISLNK(mode):
            raise error_type("path traverses a symbolic link")


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_regular_file(path: Path, error_type: type[RuntimeError]) -> bytes:
    """Read a path that must resolve to a unique regular file, never a symlink."""

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise error_type("path does not resolve to a regular file") from exc
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
            raise error_type("path does not resolve to a unique regular file")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 1024 * 1024):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def write_new_file(target: Path, content: bytes, error_type: type[RuntimeError]) -> None:
    """Write a file that must not exist yet: O_EXCL, no symlink follow, fsync."""

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags, 0o600)
    except OSError as exc:
        raise error_type(f"cannot create file: {exc}") from exc
    try:
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise error_type("short file write")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
