from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from code_security.adapters.inventory import resolve_target_identity
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.queries import ScanQueryService
from code_security.domain import ScanStatus

pytestmark = pytest.mark.integration


def _submit(
    repository: SQLiteScanRepository,
    target: Path,
    *,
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


def test_event_pages_advance_a_bounded_cursor_without_duplicates(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=1.0)
    _submit(repository, target, scan_id="scan-1", session_id="session-1", now=2.0)
    lease = repository.claim_next(
        executor_id="executor-1",
        executor_affinity_digest="f" * 64,
        lease_id="lease-1",
        now=3.0,
        lease_ttl_seconds=30,
    )
    assert lease is not None

    first = repository.events_page("scan-1", after_seq=0, limit=1)
    second = repository.events_page("scan-1", after_seq=first[-1].seq, limit=1)
    exhausted = repository.events_page("scan-1", after_seq=second[-1].seq, limit=1)

    assert [event.seq for event in first] == [1]
    assert [event.seq for event in second] == [2]
    assert exhausted == ()

    first_page = repository.event_page("scan-1", after_seq=0, limit=1)
    second_page = repository.event_page("scan-1", after_seq=1, limit=1)
    empty_page = repository.event_page("scan-1", after_seq=2, limit=1)
    assert [event.seq for event in first_page.events] == [1]
    assert first_page.global_latest_seq == 2
    assert first_page.has_more is True
    assert [event.seq for event in second_page.events] == [2]
    assert second_page.global_latest_seq == 2
    assert second_page.has_more is False
    assert empty_page.events == ()
    assert empty_page.global_latest_seq == 2
    assert empty_page.has_more is False


@pytest.mark.asyncio
async def test_terminal_wait_drains_every_bounded_page_before_signalling_terminal(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=1.0)
    _submit(repository, target, scan_id="scan-1", session_id="session-1", now=2.0)
    repository.request_cancel(
        scan_id="scan-1",
        idempotency_key="cancel-1",
        reason="test",
        requested_by="mcp",
        now=3.0,
    )
    query = ScanQueryService(repository, event_limit=1, poll_seconds=0.005)

    first = await query.wait("scan-1", after_seq=0, timeout_ms=0)
    second = await query.wait("scan-1", after_seq=first["latestSeq"], timeout_ms=0)
    exhausted = await query.wait("scan-1", after_seq=second["latestSeq"], timeout_ms=0)

    assert [event["seq"] for event in first["events"]] == [1]
    assert first["hasMore"] is True
    assert first["terminal"] is False
    assert [event["seq"] for event in second["events"]] == [2]
    assert second["hasMore"] is False
    assert second["terminal"] is True
    assert exhausted["events"] == []
    assert exhausted["latestSeq"] == 2
    assert exhausted["hasMore"] is False
    assert exhausted["terminal"] is True


def test_session_shutdown_interrupts_only_its_unclaimed_scans(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, scan_id="owned", session_id="session-1", now=1.0)
    _submit(repository, target, scan_id="other", session_id="session-2", now=2.0)

    interrupted = repository.interrupt_session_owned_queued(
        submission_session_id="session-1",
        terminal_reason="coordinator_shutdown",
        now=3.0,
    )

    assert interrupted == ("owned",)
    assert repository.get_scan("owned").status is ScanStatus.INTERRUPTED
    assert repository.get_scan("owned").terminal_reason == "coordinator_shutdown"
    assert repository.get_scan("other").status is ScanStatus.QUEUED
    assert repository.events_since("owned")[-1].event_type == "scan.interrupted"


@pytest.mark.asyncio
async def test_wait_handles_existing_timeout_arrival_terminal_and_pages(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, scan_id="scan-1", session_id="session-1", now=1.0)
    query = ScanQueryService(repository, event_limit=1, poll_seconds=0.005)

    existing = await query.wait("scan-1", after_seq=0, timeout_ms=10)
    timed_out = await query.wait("scan-1", after_seq=1, timeout_ms=10)
    waiting = asyncio.create_task(query.wait("scan-1", after_seq=1, timeout_ms=1_000))
    await asyncio.sleep(0.02)
    repository.request_cancel(
        scan_id="scan-1",
        idempotency_key="cancel-1",
        reason="test",
        requested_by="mcp",
        now=time.time(),
    )
    arrived = await waiting
    terminal = await query.wait("scan-1", after_seq=2, timeout_ms=1_000)

    assert [event["seq"] for event in existing["events"]] == [1]
    assert existing["hasMore"] is False
    assert not existing["timedOut"]
    assert timed_out["timedOut"] and timed_out["events"] == []
    assert timed_out["hasMore"] is False
    assert [event["seq"] for event in arrived["events"]] == [2]
    assert arrived["hasMore"] is False
    assert arrived["terminal"] and not arrived["timedOut"]
    assert terminal["terminal"] and terminal["events"] == []
    assert terminal["hasMore"] is False
    assert not terminal["timedOut"]


@pytest.mark.asyncio
async def test_wait_second_query_closes_the_registration_window(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, scan_id="scan-1", session_id="session-1", now=1.0)

    class ArrivalOnSecondPage:
        def __init__(self) -> None:
            self.pages = 0

        def event_page(self, scan_id: str, *, after_seq: int, limit: int):  # type: ignore[no-untyped-def]
            self.pages += 1
            if self.pages == 2:
                repository.request_cancel(
                    scan_id=scan_id,
                    idempotency_key="window-cancel",
                    reason="test",
                    now=time.time(),
                )
            return repository.event_page(scan_id, after_seq=after_seq, limit=limit)

        def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
            return getattr(repository, name)

    boundary = ArrivalOnSecondPage()
    query = ScanQueryService(boundary, poll_seconds=1)  # type: ignore[arg-type]

    result = await query.wait("scan-1", after_seq=1, timeout_ms=1_000)

    assert boundary.pages == 2
    assert result["terminal"]
    assert result["hasMore"] is False
    assert [event["seq"] for event in result["events"]] == [2]


@pytest.mark.asyncio
async def test_event_arriving_after_a_page_snapshot_is_observed_on_the_next_cursor(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, scan_id="scan-1", session_id="session-1", now=1.0)

    class ArrivalAfterFirstPage:
        def __init__(self) -> None:
            self.pages = 0

        def event_page(self, scan_id: str, *, after_seq: int, limit: int):  # type: ignore[no-untyped-def]
            page = repository.event_page(scan_id, after_seq=after_seq, limit=limit)
            self.pages += 1
            if self.pages == 1:
                repository.request_cancel(
                    scan_id=scan_id,
                    idempotency_key="boundary-cancel",
                    reason="test",
                    now=time.time(),
                )
            return page

        def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
            return getattr(repository, name)

    boundary = ArrivalAfterFirstPage()
    query = ScanQueryService(boundary, event_limit=1, poll_seconds=0.005)  # type: ignore[arg-type]

    first = await query.wait("scan-1", after_seq=0, timeout_ms=0)
    second = await query.wait("scan-1", after_seq=first["latestSeq"], timeout_ms=0)

    assert [event["seq"] for event in first["events"]] == [1]
    assert first["hasMore"] is False
    assert first["terminal"] is False
    assert [event["seq"] for event in second["events"]] == [2]
    assert second["hasMore"] is False
    assert second["terminal"] is True
