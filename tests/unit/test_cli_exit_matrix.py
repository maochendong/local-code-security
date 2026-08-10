from __future__ import annotations

import argparse
import json
from typing import Any

import pytest

import code_security.cli as cli
from code_security.adapters.sqlite import ScanRecord
from code_security.config import default_config
from code_security.domain import ScanPhase, ScanStatus, Severity


def _record(status: ScanStatus) -> ScanRecord:
    return ScanRecord(
        scan_id="scan-1",
        target_id="target-1",
        status=status,
        phase=ScanPhase.FINALIZATION,
        lease_id=None,
        lease_generation=1,
        executor_id=None,
        lease_expires_at=None,
        terminal_reason=None,
    )


class FakeHandle:
    scan_id = "scan-1"

    def __init__(self, record: ScanRecord) -> None:
        self.record = record

    async def wait(self) -> ScanRecord:
        return self.record


class FakeRepository:
    def artifacts(self, scan_id: str) -> tuple[()]:
        assert scan_id == "scan-1"
        return ()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "threshold", "findings", "expected"),
    [
        (ScanStatus.COMPLETED, None, (), 0),
        (ScanStatus.COMPLETED, "high", (Severity.CRITICAL,), 1),
        (ScanStatus.COMPLETED_PARTIAL, "low", (Severity.CRITICAL,), 2),
        (ScanStatus.FAILED, None, (), 2),
        (ScanStatus.CANCELLED, "low", (Severity.CRITICAL,), 130),
    ],
)
async def test_foreground_scan_exit_code_priority_matrix(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    status: ScanStatus,
    threshold: str | None,
    findings: tuple[Severity, ...],
    expected: int,
) -> None:
    record = _record(status)
    handle = FakeHandle(record)
    submitted: dict[str, Any] = {}

    class FakeService:
        def __init__(self, *_: Any) -> None:
            pass

        def submit(self, *args: Any, **kwargs: Any) -> FakeHandle:
            submitted.update({"args": args, "kwargs": kwargs})
            return handle

    monkeypatch.setattr(cli, "build_in_process_executor", lambda *_: object())
    monkeypatch.setattr(cli, "ScanSubmissionService", FakeService)
    monkeypatch.setattr(cli, "_finding_severities", lambda *_: findings)
    arguments = argparse.Namespace(
        repository="/repo",
        mode="standard",
        fail_on_severity=threshold,
        output_dir=None,
    )

    result = await cli._run_scan(
        arguments,
        default_config(),
        FakeRepository(),  # type: ignore[arg-type]
    )

    assert result == expected
    assert submitted["kwargs"]["fail_on_severity"] == (
        Severity(threshold) if threshold else None
    )
    output = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert output[0] == {"scanId": "scan-1", "status": "queued"}
    assert output[1]["status"] == status.value
