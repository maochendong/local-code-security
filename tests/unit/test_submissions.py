from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

import pytest

from code_security.adapters.submissions import (
    EVENTS_LOG_LIMIT_BYTES,
    STDERR_LOG_LIMIT_BYTES,
    SubmissionConflict,
    SubmissionNotFound,
    SubmissionPathUnsafe,
    SubmissionStore,
    SubmissionStoreError,
)
from code_security.domain.models import REDACTED


def _store(tmp_path: Path) -> SubmissionStore:
    return SubmissionStore(scan_root=tmp_path / "scan")


def _task(store: SubmissionStore, task_id: str = "task_1") -> Path:
    return store.create_task_dir(task_id, b'{"taskId":"%s"}' % task_id.encode("utf-8"))


def test_error_codes() -> None:
    assert SubmissionStoreError.code == "SUBMISSION_STORE_ERROR"
    assert SubmissionConflict.code == "SUBMISSION_CONFLICT"
    assert SubmissionNotFound.code == "SUBMISSION_NOT_FOUND"
    assert SubmissionPathUnsafe.code == "SUBMISSION_PATH_UNSAFE"


def test_task_directory_layout_and_permissions(tmp_path: Path) -> None:
    store = _store(tmp_path)
    request = b'{"taskId":"task_1","phase":"triage"}'
    task_dir = store.create_task_dir("task_1", request)

    assert task_dir == store.root / "task_1"
    assert stat.S_IMODE(store.root.stat().st_mode) == 0o700
    assert stat.S_IMODE(task_dir.stat().st_mode) == 0o700
    for name in ("agent-work", "host"):
        subdirectory = task_dir / name
        assert subdirectory.is_dir()
        assert stat.S_IMODE(subdirectory.stat().st_mode) == 0o700
    for name in ("request.json", "events.jsonl", "stderr.log"):
        file_stat = (task_dir / name).stat()
        assert stat.S_ISREG(file_stat.st_mode)
        assert stat.S_IMODE(file_stat.st_mode) == 0o600
    assert (task_dir / "request.json").read_bytes() == request
    assert (task_dir / "events.jsonl").read_bytes() == b""
    assert (task_dir / "stderr.log").read_bytes() == b""


def test_create_task_dir_rejects_duplicates(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _task(store)
    with pytest.raises(SubmissionConflict):
        _task(store)


@pytest.mark.parametrize(
    "task_id",
    [
        "",
        "../escape",
        "a/b",
        ".hidden",
        "-leading",
        "_leading",
        "with space",
        "with.dot",
        "unicode-é",
        "a" * 129,
    ],
)
def test_task_id_validation(tmp_path: Path, task_id: str) -> None:
    store = _store(tmp_path)
    with pytest.raises(SubmissionPathUnsafe):
        store.create_task_dir(task_id, b"{}")
    with pytest.raises(SubmissionPathUnsafe):
        store.stage_accepted_result(task_id, b"{}")
    with pytest.raises(SubmissionPathUnsafe):
        store.read_staged_result(task_id)


def test_task_id_boundary_accepted(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_id = "Ab_-" * 32  # 128 characters
    assert len(task_id) == 128
    task_dir = store.create_task_dir(task_id, b"{}")
    assert task_dir.name == task_id


def test_constructor_rejects_symlink_scan_root(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(SubmissionPathUnsafe):
        SubmissionStore(scan_root=link)


def test_constructor_rejects_group_accessible_tasks_root(tmp_path: Path) -> None:
    store = _store(tmp_path)
    os.chmod(store.root, 0o770)
    with pytest.raises(SubmissionPathUnsafe):
        SubmissionStore(scan_root=tmp_path / "scan")


def test_create_task_dir_rejects_symlink_task_path(tmp_path: Path) -> None:
    store = _store(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (store.root / "task_1").symlink_to(outside, target_is_directory=True)
    with pytest.raises(SubmissionPathUnsafe):
        _task(store)


def test_stage_rejects_symlink_host_directory(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    outside = tmp_path / "outside"
    outside.mkdir()
    (task_dir / "host").rmdir()
    (task_dir / "host").symlink_to(outside, target_is_directory=True)
    with pytest.raises(SubmissionPathUnsafe):
        store.stage_accepted_result("task_1", b"{}")


def test_stage_rejects_symlink_staged_path(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    target = tmp_path / "target.json"
    target.write_bytes(b"{}")
    (task_dir / "host" / "accepted-result.json").symlink_to(target)
    with pytest.raises(SubmissionPathUnsafe):
        store.stage_accepted_result("task_1", b"{}")
    with pytest.raises(SubmissionPathUnsafe):
        store.read_staged_result("task_1")


def test_append_event_rejects_symlink_log(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    target = tmp_path / "target.log"
    target.write_bytes(b"")
    (task_dir / "events.jsonl").unlink()
    (task_dir / "events.jsonl").symlink_to(target)
    with pytest.raises(SubmissionPathUnsafe):
        store.append_event("task_1", b"{}")


def test_stage_accepted_result_happy_path(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    payload = b'{"schemaVersion":"phase-result-v1","findings":[]}'

    digest = store.stage_accepted_result("task_1", payload)

    assert digest == hashlib.sha256(payload).hexdigest()
    final = task_dir / "host" / "accepted-result.json"
    assert final.read_bytes() == payload
    assert stat.S_IMODE(final.stat().st_mode) == 0o600
    assert not (task_dir / "host" / ".accepted-result.tmp").exists()

    content, read_digest = store.read_staged_result("task_1")
    assert content == payload
    assert read_digest == digest


def test_stage_accepted_result_idempotent_for_same_bytes(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _task(store)
    payload = b'{"same":true}'

    first = store.stage_accepted_result("task_1", payload)
    second = store.stage_accepted_result("task_1", payload)

    assert first == second == hashlib.sha256(payload).hexdigest()
    content, digest = store.read_staged_result("task_1")
    assert content == payload
    assert digest == first


def test_stage_accepted_result_conflicts_on_different_bytes(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    payload = b'{"original":true}'
    original_digest = store.stage_accepted_result("task_1", payload)

    with pytest.raises(SubmissionConflict) as excinfo:
        store.stage_accepted_result("task_1", b'{"different":true}')
    assert excinfo.value.code == "SUBMISSION_CONFLICT"

    final = task_dir / "host" / "accepted-result.json"
    assert final.read_bytes() == payload
    assert not (task_dir / "host" / ".accepted-result.tmp").exists()
    content, digest = store.read_staged_result("task_1")
    assert content == payload
    assert digest == original_digest


def test_stage_recovers_from_leftover_tmp(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    leftover = task_dir / "host" / ".accepted-result.tmp"
    leftover.write_bytes(b"crash residue")
    payload = b'{"recovered":true}'

    digest = store.stage_accepted_result("task_1", payload)

    assert digest == hashlib.sha256(payload).hexdigest()
    assert not leftover.exists()
    assert (task_dir / "host" / "accepted-result.json").read_bytes() == payload


def test_stage_rejects_symlink_leftover_tmp(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    target = tmp_path / "target.tmp"
    target.write_bytes(b"residue")
    (task_dir / "host" / ".accepted-result.tmp").symlink_to(target)
    with pytest.raises(SubmissionPathUnsafe):
        store.stage_accepted_result("task_1", b"{}")


def test_read_staged_result_missing(tmp_path: Path) -> None:
    store = _store(tmp_path)
    with pytest.raises(SubmissionNotFound):
        store.read_staged_result("ghost")
    _task(store)
    with pytest.raises(SubmissionNotFound):
        store.read_staged_result("task_1")


def test_read_staged_result_recomputes_digest_from_current_bytes(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    payload = b'{"version":1}'
    original_digest = store.stage_accepted_result("task_1", payload)

    tampered = b'{"version":2}'
    final = task_dir / "host" / "accepted-result.json"
    final.write_bytes(tampered)

    content, digest = store.read_staged_result("task_1")
    assert content == tampered
    assert digest == hashlib.sha256(tampered).hexdigest()
    assert digest != original_digest


def test_list_and_remove_staged_results(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _task(store, "task_a")
    _task(store, "task_b")
    (store.root / "not a task!").mkdir()
    (store.root / "task_c").mkdir()  # no host layout, never listed

    assert store.list_staged_results() == {}

    store.stage_accepted_result("task_a", b"payload-a")
    expected_a = str(store.root / "task_a" / "host" / "accepted-result.json")
    assert store.list_staged_results() == {"task_a": expected_a}

    store.stage_accepted_result("task_b", b"payload-b")
    listing = store.list_staged_results()
    assert set(listing) == {"task_a", "task_b"}

    store.remove_staged_result("task_a")
    assert set(store.list_staged_results()) == {"task_b"}
    assert not (store.root / "task_a" / "host" / "accepted-result.json").exists()

    with pytest.raises(SubmissionNotFound):
        store.remove_staged_result("task_a")
    with pytest.raises(SubmissionNotFound):
        store.remove_staged_result("ghost")


def test_append_event_appends_lines(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    store.append_event("task_1", b'{"event":"started"}')
    store.append_event("task_1", b'{"event":"progress"}\n')
    assert (task_dir / "events.jsonl").read_bytes() == (
        b'{"event":"started"}\n{"event":"progress"}\n'
    )


def test_append_event_truncates_at_limit_and_marks(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    big = b"x" * (EVENTS_LOG_LIMIT_BYTES + 10)
    store.append_event("task_1", big)

    logged = (task_dir / "events.jsonl").read_bytes()
    assert len(logged) <= EVENTS_LOG_LIMIT_BYTES
    assert b'"event":"truncated"' in logged

    size_after = len(logged)
    store.append_event("task_1", b'{"event":"more"}')
    assert (task_dir / "events.jsonl").stat().st_size == size_after


def test_append_stderr_redacts_secrets(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    store.append_stderr("task_1", b"api_key=supersecretvalue\n")

    logged = (task_dir / "stderr.log").read_bytes()
    assert b"supersecretvalue" not in logged
    assert REDACTED.encode("utf-8") in logged


def test_append_stderr_truncates_at_limit_and_marks(tmp_path: Path) -> None:
    store = _store(tmp_path)
    task_dir = _task(store)
    big = b"y" * (STDERR_LOG_LIMIT_BYTES + 10)
    store.append_stderr("task_1", big)

    logged = (task_dir / "stderr.log").read_bytes()
    assert len(logged) <= STDERR_LOG_LIMIT_BYTES
    assert b"[stderr truncated]" in logged

    size_after = len(logged)
    store.append_stderr("task_1", b"more noise")
    assert (task_dir / "stderr.log").stat().st_size == size_after
