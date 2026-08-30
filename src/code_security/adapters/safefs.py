"""Shared safe-filesystem primitives for adapter storage implementations.

Every helper raises the caller-provided ``error_type`` so each adapter keeps its
own error taxonomy while sharing one implementation of the safety checks.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path, PurePosixPath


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


def read_regular_file_beneath(
    root: Path,
    relative_path: str,
    error_type: type[RuntimeError],
    *,
    max_bytes: int | None = None,
    read_only_after_parts: int | None = None,
) -> bytes:
    """Read a regular file through a pinned directory-descriptor walk.

    Repository paths are attacker-controlled input.  Checking ``Path.is_symlink``
    and then opening the path leaves a race in which an intermediate directory can
    be replaced with a symlink.  This helper opens every component relative to the
    already-open parent directory and applies ``O_NOFOLLOW`` at every step.

    The primitive intentionally fails closed on platforms that cannot provide the
    required ``openat``/``O_NOFOLLOW`` semantics.  Callers must not silently fall
    back to an ordinary path open for untrusted repository content.
    """

    if max_bytes is not None and max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    if read_only_after_parts is not None and read_only_after_parts < 0:
        raise ValueError("read_only_after_parts must be non-negative")
    path = PurePosixPath(relative_path)
    if (
        path.is_absolute()
        or not path.parts
        or any(part in {"", ".", ".."} for part in path.parts)
        or "\\" in relative_path
    ):
        raise error_type("path is not a safe repository-relative path")
    if (
        not hasattr(os, "O_NOFOLLOW")
        or os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or os.stat not in os.supports_follow_symlinks
    ):
        raise error_type("platform lacks secure repository path traversal")

    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | os.O_NOFOLLOW
    )
    file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW
    descriptors: list[int] = []
    try:
        descriptor = os.open(root, directory_flags)
        descriptors.append(descriptor)
        for index, component in enumerate(path.parts[:-1]):
            descriptor = os.open(component, directory_flags, dir_fd=descriptor)
            descriptors.append(descriptor)
            opened_directory = os.fstat(descriptor)
            if (
                read_only_after_parts is not None
                and index >= read_only_after_parts
                and opened_directory.st_mode
                & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
            ):
                raise error_type("path traverses a writable sealed directory")

        name = path.parts[-1]
        before = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise error_type("path does not resolve to a regular file beneath root")
        file_descriptor = os.open(name, file_flags, dir_fd=descriptor)
        descriptors.append(file_descriptor)
        opened = os.fstat(file_descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_dev != before.st_dev
            or opened.st_ino != before.st_ino
        ):
            raise error_type("repository path is not a unique regular file")
        if read_only_after_parts is not None and opened.st_mode & (
            stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
        ):
            raise error_type("sealed file is writable")

        content = bytearray()
        while True:
            read_size = 1024 * 1024
            if max_bytes is not None:
                read_size = min(read_size, max(1, max_bytes + 1 - len(content)))
            chunk = os.read(file_descriptor, read_size)
            if not chunk:
                break
            content.extend(chunk)
            if max_bytes is not None and len(content) > max_bytes:
                raise error_type("repository file exceeds the configured read limit")

        after = os.fstat(file_descriptor)
        if (
            after.st_dev != opened.st_dev
            or after.st_ino != opened.st_ino
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
        ):
            raise error_type("repository file changed while it was read")
        if len(content) != opened.st_size:
            raise error_type("repository file size changed while it was read")
        return bytes(content)
    except OSError as exc:
        raise error_type("path does not resolve safely beneath the repository root") from exc
    finally:
        for descriptor in reversed(descriptors):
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
