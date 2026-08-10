from __future__ import annotations

import asyncio
from typing import Any

import pytest

from code_security.adapters.sqlite import CancelOutcome, ScanRecord
from code_security.application.service import ScanHandle
from code_security.domain import ScanPhase, ScanStatus


def _record(status: ScanStatus) -> ScanRecord:
    return ScanRecord(
        scan_id="scan-1",
        target_id="target-1",
        status=status,
        phase=ScanPhase.PREFLIGHT,
        lease_id="lease-1" if status is ScanStatus.RUNNING else None,
        lease_generation=1,
        executor_id="executor-1" if status is ScanStatus.RUNNING else None,
        lease_expires_at=10.0 if status is ScanStatus.RUNNING else None,
        terminal_reason=None,
    )


class WaitingCoordinator:
    def __init__(self, released: asyncio.Event) -> None:
        self.released = released
        self.completed = False

    async def run_until_terminal(self, scan_id: str) -> ScanRecord:
        assert scan_id == "scan-1"
        await self.released.wait()
        self.completed = True
        return _record(ScanStatus.CANCELLED)


class CancelRepository:
    def __init__(self, released: asyncio.Event) -> None:
        self.released = released
        self.requests: list[dict[str, Any]] = []

    def request_cancel(self, **values: Any) -> CancelOutcome:
        self.requests.append(values)
        self.released.set()
        return CancelOutcome.ACCEPTED_RUNNING


@pytest.mark.asyncio
async def test_foreground_wait_commits_cancel_before_propagating_task_cancellation() -> None:
    released = asyncio.Event()
    repository = CancelRepository(released)
    coordinator = WaitingCoordinator(released)
    handle = ScanHandle("scan-1", repository, coordinator)  # type: ignore[arg-type]

    waiting = asyncio.create_task(handle.wait())
    await asyncio.sleep(0)
    waiting.cancel()

    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert coordinator.completed
    assert repository.requests == [
        {
            "scan_id": "scan-1",
            "idempotency_key": "foreground-wait-scan-1",
            "reason": "foreground_wait_cancelled",
            "now": repository.requests[0]["now"],
            "requested_by": "cli",
        }
    ]


@pytest.mark.asyncio
async def test_foreground_wait_returns_terminal_record_without_cancel_request() -> None:
    released = asyncio.Event()
    released.set()
    repository = CancelRepository(released)
    coordinator = WaitingCoordinator(released)
    handle = ScanHandle("scan-1", repository, coordinator)  # type: ignore[arg-type]

    record = await handle.wait()

    assert record.status is ScanStatus.CANCELLED
    assert not repository.requests
