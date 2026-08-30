from __future__ import annotations

import time
from dataclasses import replace
from pathlib import Path

import pytest

from code_security.adapters.inventory import build_inventory, resolve_target_identity
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.service import (
    ScanSubmissionService,
    TargetAuthorizationMismatch,
)
from code_security.config import ResourceLimits, default_config


class NeverExecutor:
    executor_affinity_digest = "f" * 64

    async def execute(self, lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        raise AssertionError("submission must not execute work")


def test_submission_preserves_target_identity_and_session_ownership(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    config = replace(default_config(), state_dir=tmp_path / "state")
    service = ScanSubmissionService(config, repository, NeverExecutor())  # type: ignore[arg-type]

    handle = service.submit(
        target,
        requested_by="mcp",
        submission_session_id="mcp-session-1",
    )

    identity = resolve_target_identity(target)
    assert identity.target_id == build_inventory(target).target_id
    record = repository.get_scan(handle.scan_id)
    assert record.target_id == identity.target_id
    assert record.requested_by == "mcp"
    assert record.submission_session_id == "mcp-session-1"
    assert record.executor_affinity_digest == NeverExecutor.executor_affinity_digest
    context = repository.get_scan_context(handle.scan_id)
    assert (
        context.recipe["executorAffinityDigest"]
        == NeverExecutor.executor_affinity_digest
    )


def test_deep_submission_uses_deep_mode_and_its_independent_budget(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    deep_limits = ResourceLimits(
        max_wall_clock_seconds=99,
        max_model_calls=88,
        max_agent_tasks=77,
        max_total_input_tokens=66,
    )
    config = replace(
        default_config(),
        state_dir=tmp_path / "state",
        deep_limits=deep_limits,
    )
    service = ScanSubmissionService(config, repository, NeverExecutor())  # type: ignore[arg-type]

    handle = service.submit(target, mode="deep")

    context = repository.get_scan_context(handle.scan_id)
    assert context.executor_affinity_digest == NeverExecutor.executor_affinity_digest
    assert context.mode == "deep"
    assert context.resource_budget == {
        "maxWallClockSeconds": 99,
        "maxModelCalls": 88,
        "maxAgentTasks": 77,
        "maxTotalInputTokens": 66,
    }


def test_submission_rejects_rebound_authorized_canonical_root(tmp_path: Path) -> None:
    target = tmp_path / "allowed" / "repo"
    original = tmp_path / "allowed" / "original"
    outside = tmp_path / "outside"
    target.mkdir(parents=True)
    outside.mkdir()
    authorized = target.resolve()
    target.rename(original)
    target.symlink_to(outside, target_is_directory=True)

    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    service = ScanSubmissionService(
        replace(default_config(), state_dir=tmp_path / "state"),
        repository,
        NeverExecutor(),  # type: ignore[arg-type]
    )

    with pytest.raises(TargetAuthorizationMismatch):
        service.submit(target, expected_authorized_root=authorized)

    connection = repository._connect()
    try:
        assert connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
    finally:
        connection.close()
