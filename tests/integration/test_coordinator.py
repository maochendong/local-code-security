from __future__ import annotations

import asyncio
import stat
import sys
import threading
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
from code_security.adapters.semgrep import (
    SemgrepRunner,
    SemgrepRunResult,
    compute_rules_digest,
)
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.coordinator import (
    ConcurrencyPolicy,
    InProcessTaskExecutor,
    ScanCoordinator,
)
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.scan_ledger import (
    RepositoryScanLedgerSink,
    ScanLedgerFenceRejected,
)
from code_security.application.standard import (
    StandardScanEngine,
    StandardScanRequest,
)
from code_security.config import ModelProfile, TokenizerConfig
from code_security.domain import STANDARD_PHASE_ORDER, ScanPhase, ScanStatus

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
    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        return SemgrepRunResult("1.170.0", "a" * 64, ("semgrep", "scan"), ())


def _profile() -> ModelProfile:
    return ModelProfile(
        name="test",
        base_url="http://127.0.0.1:8000/v1",
        model="test",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


def _submit(
    repository: SQLiteScanRepository,
    target: Path,
    output: Path,
    *,
    mode: str = "standard",
) -> None:
    inventory = build_inventory(target)
    repository.submit(
        scan_id="scan-1",
        executor_affinity_digest="f" * 64,
        target_id=inventory.target_id,
        target_path=str(target.resolve()),
        output_dir=str(output.resolve()),
        recipe={},
        resource_budget={},
        mode=mode,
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
            ledger_sink=RepositoryScanLedgerSink(repository, lease),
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
        InProcessTaskExecutor(run, executor_affinity_digest="f" * 64),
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
        InProcessTaskExecutor(block, executor_affinity_digest="f" * 64),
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


@pytest.mark.asyncio
async def test_cancel_acknowledgement_survives_a_control_request_ledger_fence(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, tmp_path / "state" / "scans" / "scan-1")
    entered = asyncio.Event()

    async def fenced(_lease, cancellation, _phase_observer):  # type: ignore[no-untyped-def]
        entered.set()
        await cancellation.wait()
        # Mirrors a phase ``finally`` block attempting a ledger write after
        # request_cancel has intentionally fenced ordinary mutations.
        raise ScanLedgerFenceRejected("control request fenced phase ledger")

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(fenced, executor_affinity_digest="f" * 64),
        policy=ConcurrencyPolicy(1, 1, 2, 0.02, 0.01),
    )
    execution = asyncio.create_task(coordinator.run_until_terminal("scan-1"))
    await entered.wait()

    repository.request_cancel(
        scan_id="scan-1",
        idempotency_key="cancel-fenced-phase",
        reason="test user cancel",
        now=time.time(),
    )
    record = await asyncio.wait_for(execution, timeout=2)

    assert record.status is ScanStatus.CANCELLED
    assert record.terminal_reason == "user_cancelled"


@pytest.mark.asyncio
async def test_cancel_during_deep_discovery_closes_the_fenced_running_pass(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(
        repository,
        target,
        tmp_path / "state" / "scans" / "scan-1",
        mode="deep",
    )
    entered = asyncio.Event()

    async def fenced_pass(lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        for phase in STANDARD_PHASE_ORDER[1:]:
            phase_observer(phase)
            if phase is ScanPhase.DISCOVERY:
                break
        sink = RepositoryScanLedgerSink(repository, lease)
        sink.begin_scan_pass(
            pass_id=f"{lease.scan_id}:deep-pass-0001",
            pass_index=1,
            focus="deep-broad-review",
            input_size=1,
            prompt_digest=None,
        )
        entered.set()
        await cancellation.wait()
        # The pending cancel fences this ordinary ledger write. Coordinator
        # must still acknowledge cancel; that terminal transaction closes it.
        sink.fail_scan_pass(
            pass_id=f"{lease.scan_id}:deep-pass-0001",
            error_code="MODEL_CANCELLED",
            new_candidates=0,
            stop_reason=None,
        )
        raise AssertionError("control-fenced pass write unexpectedly succeeded")

    coordinator = ScanCoordinator(
        repository,
        InProcessTaskExecutor(fenced_pass, executor_affinity_digest="f" * 64),
        policy=ConcurrencyPolicy(1, 1, 2, 0.02, 0.01),
    )
    execution = asyncio.create_task(coordinator.run_until_terminal("scan-1"))
    await asyncio.wait_for(entered.wait(), timeout=1)
    repository.request_cancel(
        scan_id="scan-1",
        idempotency_key="cancel-deep-pass",
        reason="user cancelled Deep discovery",
        now=time.time(),
    )

    record = await asyncio.wait_for(execution, timeout=2)

    assert record.status is ScanStatus.CANCELLED
    passes = repository.scan_passes("scan-1")
    assert len(passes) == 1
    assert passes[0].status == "failed"
    assert passes[0].error_code == "MODEL_CANCELLED"
    events = repository.events_since("scan-1")
    assert events[-2].event_type == "scan.pass_failed"
    assert events[-1].event_type == "scan.cancelled"
    assert events[-1].is_terminal


@pytest.mark.asyncio
async def test_semgrep_keeps_lease_heartbeats_live_and_cancel_kills_its_process_group(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    ready = tmp_path / "semgrep-ready"
    child_heartbeat = tmp_path / "semgrep-child-heartbeat"
    child = (
        "import pathlib,time\n"
        f"path=pathlib.Path({str(child_heartbeat)!r})\n"
        "while True:\n"
        "    with path.open('a', encoding='utf-8') as stream:\n"
        "        stream.write('x')\n"
        "    time.sleep(0.01)\n"
    )
    executable = tmp_path / "blocking-semgrep"
    executable.write_text(
        "#!" + sys.executable + "\n"
        "import json, pathlib, subprocess, sys, time\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    print('1.99.0')\n"
        "    raise SystemExit(0)\n"
        f"heartbeat=pathlib.Path({str(child_heartbeat)!r})\n"
        f"subprocess.Popen([sys.executable, '-c', {child!r}])\n"
        "while not heartbeat.exists():\n"
        "    time.sleep(0.005)\n"
        f"pathlib.Path({str(ready)!r}).write_text('ready', encoding='utf-8')\n"
        "while True:\n"
        "    time.sleep(1)\n",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, tmp_path / "state" / "scans" / "scan-1")

    async def run(lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        context = repository.get_scan_context(lease.scan_id)
        engine = StandardScanEngine(
            phases=StructuredPhaseRunner(FakeBackend([]), _profile()),
            semgrep=SemgrepRunner(
                executable=executable,
                rules=(rule,),
                expected_version="1.99.0",
                expected_rules_digest=compute_rules_digest((rule,)),
                timeout_seconds=3,
            ),
            phase_observer=phase_observer,
            ledger_sink=RepositoryScanLedgerSink(repository, lease),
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
        InProcessTaskExecutor(run, executor_affinity_digest="f" * 64),
        policy=ConcurrencyPolicy(1, 1, 1.0, 0.05, 0.01),
    )
    execution = asyncio.create_task(coordinator.run_until_terminal("scan-1"))
    try:
        async with asyncio.timeout(10):
            while not ready.exists() and not execution.done():
                await asyncio.sleep(0.01)
        if execution.done():
            premature = await execution
            pytest.fail(
                f"scan terminated before Semgrep blocked: {premature.status.value} "
                f"{premature.terminal_reason!r}"
            )

        # Wait beyond the original lease expiry. The coordinator can extend it
        # only if the synchronous scanner is off the event-loop thread.
        await asyncio.sleep(1.1)
        assert (repository.get_scan("scan-1").lease_expires_at or 0) > time.time()
        repository.request_cancel(
            scan_id="scan-1",
            idempotency_key="cancel-blocked-semgrep",
            reason="user cancelled blocked static analysis",
            now=time.time(),
        )
        record = await asyncio.wait_for(asyncio.shield(execution), timeout=3)

        assert record.status is ScanStatus.CANCELLED
        await asyncio.sleep(0.1)
        settled_size = child_heartbeat.stat().st_size
        await asyncio.sleep(0.15)
        assert child_heartbeat.stat().st_size == settled_size
    finally:
        if not execution.done():
            repository.request_cancel(
                scan_id="scan-1",
                idempotency_key="cleanup-blocked-semgrep",
                reason="test cleanup",
                now=time.time(),
            )
            try:
                await asyncio.wait_for(asyncio.shield(execution), timeout=5)
            except TimeoutError:
                execution.cancel()
        await asyncio.gather(execution, return_exceptions=True)


@pytest.mark.asyncio
async def test_blocking_inventory_ledger_write_does_not_starve_heartbeat_or_cancel(
    tmp_path: Path,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _submit(repository, target, tmp_path / "state" / "scans" / "scan-1")
    entered = threading.Event()
    release = threading.Event()

    class BlockingInventorySink(RepositoryScanLedgerSink):
        def record_inventory(self, inventory):  # type: ignore[no-untyped-def]
            entered.set()
            if not release.wait(timeout=1.0):
                raise AssertionError("test did not release blocking inventory sink")
            super().record_inventory(inventory)

    async def run(lease, cancellation, phase_observer):  # type: ignore[no-untyped-def]
        context = repository.get_scan_context(lease.scan_id)
        engine = StandardScanEngine(
            phases=StructuredPhaseRunner(FakeBackend([]), _profile()),
            semgrep=None,
            phase_observer=phase_observer,
            ledger_sink=BlockingInventorySink(repository, lease),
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
        InProcessTaskExecutor(run, executor_affinity_digest="f" * 64),
        policy=ConcurrencyPolicy(1, 1, 0.15, 0.02, 0.01),
    )
    execution = asyncio.create_task(coordinator.run_until_terminal("scan-1"))
    fallback_release: threading.Timer | None = None
    try:
        async with asyncio.timeout(5):
            while not entered.is_set():
                if execution.done():
                    await execution
                    raise AssertionError("scan terminated before inventory persistence")
                await asyncio.sleep(0.005)

        fallback_release = threading.Timer(0.8, release.set)
        fallback_release.start()

        # Stay blocked beyond the original lease TTL. Only an event-loop-safe
        # ledger write lets the coordinator keep extending the holder lease.
        await asyncio.sleep(0.2)
        assert (repository.get_scan("scan-1").lease_expires_at or 0) > time.time()

        repository.request_cancel(
            scan_id="scan-1",
            idempotency_key="cancel-blocking-inventory-ledger",
            reason="user cancelled blocked inventory persistence",
            now=time.time(),
        )
        release.set()
        record = await asyncio.wait_for(execution, timeout=5)
        assert record.status is ScanStatus.CANCELLED
    finally:
        if fallback_release is not None:
            fallback_release.cancel()
        release.set()
        if not execution.done():
            repository.request_cancel(
                scan_id="scan-1",
                idempotency_key="cleanup-blocking-inventory-ledger",
                reason="test cleanup",
                now=time.time(),
            )
            await asyncio.gather(execution, return_exceptions=True)
