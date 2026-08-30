from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from code_security.adapters.inventory import resolve_target_identity
from code_security.adapters.model import ModelCancelled
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.coordinator import (
    ConcurrencyPolicy,
    InProcessTaskExecutor,
    ScanCoordinator,
)
from code_security.application.scan_ledger import ScanLedgerFenceRejected
from code_security.domain import ScanStatus

pytestmark = pytest.mark.integration


def _submit(
    repository: SQLiteScanRepository,
    target: Path,
    scan_id: str,
    session_id: str,
    now: float,
) -> None:
    identity = resolve_target_identity(target)
    repository.submit(
        scan_id=scan_id,
        executor_affinity_digest="f" * 64,
        target_id=identity.target_id,
        target_path=str(identity.root),
        output_dir=str(repository.database_path.parent / "scans" / scan_id),
        recipe={},
        resource_budget={},
        requested_by="mcp",
        submission_session_id=session_id,
        now=now,
    )


async def _eventually_terminal(
    repository: SQLiteScanRepository,
    scan_ids: tuple[str, ...],
) -> None:
    async with asyncio.timeout(2):
        while not all(repository.get_scan(scan_id).status.is_terminal for scan_id in scan_ids):
            await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_session_coordinator_serves_multiple_fifo_scans_until_shutdown(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, "scan-1", "session-1", 1.0)
    _submit(repository, target, "scan-2", "session-1", 2.0)
    executed: list[str] = []

    async def fail(lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        executed.append(lease.scan_id)
        raise RuntimeError("expected test failure")

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(fail, executor_affinity_digest="f" * 64),
        policy=ConcurrencyPolicy(1, 1, 30, 0.05, 0.01),
        submission_session_id="session-1",
    )
    serving = asyncio.create_task(coordinator.serve())
    await _eventually_terminal(repository, ("scan-1", "scan-2"))
    coordinator.shutdown()
    await asyncio.wait_for(serving, timeout=1)

    assert executed == ["scan-1", "scan-2"]
    assert repository.get_scan("scan-1").status is ScanStatus.FAILED
    assert repository.get_scan("scan-2").status is ScanStatus.FAILED


@pytest.mark.asyncio
async def test_shutdown_interrupts_owned_queued_and_own_lease_but_not_other_session(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, "running", "session-1", 1.0)
    entered = asyncio.Event()

    async def block(lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        entered.set()
        await cancellation.wait()
        raise ModelCancelled(cancellation.reason or "cancelled")

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(block, executor_affinity_digest="f" * 64),
        policy=ConcurrencyPolicy(1, 1, 30, 0.05, 0.01),
        submission_session_id="session-1",
    )
    serving = asyncio.create_task(coordinator.serve())
    await asyncio.wait_for(entered.wait(), timeout=1)
    _submit(repository, target, "owned-queued", "session-1", 2.0)
    _submit(repository, target, "other-queued", "session-2", 3.0)

    coordinator.shutdown()
    await asyncio.wait_for(serving, timeout=1)

    assert repository.get_scan("running").status is ScanStatus.INTERRUPTED
    assert repository.get_scan("owned-queued").status is ScanStatus.INTERRUPTED
    assert repository.get_scan("other-queued").status is ScanStatus.QUEUED


@pytest.mark.asyncio
async def test_shutdown_reason_wins_when_executor_exits_with_an_error(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, "running", "session-1", 1.0)
    entered = asyncio.Event()

    async def error_after_cancel(lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        entered.set()
        await cancellation.wait()
        raise RuntimeError("executor stopped during shutdown")

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(
            error_after_cancel,
            executor_affinity_digest="f" * 64,
        ),
        policy=ConcurrencyPolicy(1, 1, 30, 0.05, 0.01),
        submission_session_id="session-1",
    )
    serving = asyncio.create_task(coordinator.serve())
    await asyncio.wait_for(entered.wait(), timeout=1)

    coordinator.shutdown()
    await asyncio.wait_for(serving, timeout=1)

    record = repository.get_scan("running")
    assert record.status is ScanStatus.INTERRUPTED
    assert record.terminal_reason == "coordinator_shutdown"


@pytest.mark.asyncio
async def test_shutdown_terminalizes_a_control_fenced_executor(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, "running", "session-1", 1.0)
    entered = asyncio.Event()

    async def fenced_after_cancel(  # type: ignore[no-untyped-def]
        lease, cancellation, phase_observer
    ):
        del lease, phase_observer
        entered.set()
        await cancellation.wait()
        raise ScanLedgerFenceRejected("shutdown fenced phase ledger")

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(
            fenced_after_cancel,
            executor_affinity_digest="f" * 64,
        ),
        policy=ConcurrencyPolicy(1, 1, 30, 0.05, 0.01),
        submission_session_id="session-1",
    )
    serving = asyncio.create_task(coordinator.serve())
    await asyncio.wait_for(entered.wait(), timeout=1)

    coordinator.shutdown()
    await asyncio.wait_for(serving, timeout=1)

    record = repository.get_scan("running")
    assert record.status is ScanStatus.INTERRUPTED
    assert record.terminal_reason == "coordinator_shutdown"
