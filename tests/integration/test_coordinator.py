from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.inventory import build_inventory
from code_security.adapters.model import (
    ModelCallAttempt,
    ModelCancelled,
    ModelResult,
    ModelUsage,
)
from code_security.adapters.semgrep import SemgrepRunResult
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.coordinator import (
    ConcurrencyPolicy,
    InProcessTaskExecutor,
    ScanCoordinator,
)
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.standard import (
    StandardScanEngine,
    StandardScanRequest,
)
from code_security.config import ModelProfile, TokenizerConfig
from code_security.domain import ScanStatus

pytestmark = pytest.mark.integration


class FakeBackend:
    def __init__(self, payloads: list[Mapping[str, Any]]) -> None:
        self.payloads = list(payloads)

    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        payload = self.payloads.pop(0)
        usage = ModelUsage(5, 5, True)
        attempt = ModelCallAttempt(0, 1, 5, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


class EmptySemgrep:
    def run(self, target_root: Path) -> SemgrepRunResult:
        return SemgrepRunResult("1.170.0", "a" * 64, ("semgrep", "scan"), ())


def _profile() -> ModelProfile:
    return ModelProfile(
        name="test",
        base_url="http://127.0.0.1:8000/v1",
        model="test",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


def _submit(repository: SQLiteScanRepository, target: Path, output: Path) -> None:
    inventory = build_inventory(target)
    repository.submit(
        scan_id="scan-1",
        target_id=inventory.target_id,
        target_path=str(target.resolve()),
        output_dir=str(output.resolve()),
        recipe={},
        resource_budget={},
        now=time.time(),
    )


@pytest.mark.asyncio
async def test_coordinator_promotes_every_phase_and_seals_single_terminal_contract(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, tmp_path / "state" / "scans" / "scan-1")

    async def run(lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        context = repository.get_scan_context(lease.scan_id)
        backend = FakeBackend(
            [
                {
                    "summary": "simple application",
                    "entrypoints": [],
                    "assets": [],
                    "trustBoundaries": [],
                    "applicableSurfaces": [],
                },
                {"candidates": []},
            ]
        )
        engine = StandardScanEngine(
            phases=StructuredPhaseRunner(backend, _profile()),
            semgrep=EmptySemgrep(),
            phase_observer=phase_observer,
        )
        return await engine.run(
            StandardScanRequest(
                lease.scan_id,
                Path(context.target_path),
                Path(context.output_dir),
                context.recipe,
            ),
            cancellation,
        )

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(run),
        policy=ConcurrencyPolicy(1, 1, 2, 0.05, 0.01),
    )

    record = await coordinator.run_until_terminal("scan-1")

    assert record.status is ScanStatus.COMPLETED
    assert len(repository.artifacts("scan-1")) == 5
    events = repository.events_since("scan-1")
    assert sum(event.is_terminal for event in events) == 1
    assert events[-1].event_type == "scan.completed"


@pytest.mark.asyncio
async def test_cross_process_style_cancel_is_acknowledged_by_lease_holder(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, tmp_path / "state" / "scans" / "scan-1")
    entered = asyncio.Event()

    async def block(_lease, cancellation, _phase_observer):  # type: ignore[no-untyped-def]
        entered.set()
        await cancellation.wait()
        raise ModelCancelled(cancellation.reason or "cancelled")

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(block),
        policy=ConcurrencyPolicy(1, 1, 2, 0.02, 0.01),
    )
    execution = asyncio.create_task(coordinator.run_until_terminal("scan-1"))
    await entered.wait()

    repository.request_cancel(
        scan_id="scan-1",
        idempotency_key="cancel-once",
        reason="test user cancel",
        now=time.time(),
    )
    record = await asyncio.wait_for(execution, timeout=2)

    assert record.status is ScanStatus.CANCELLED
    assert not repository.artifacts("scan-1")
