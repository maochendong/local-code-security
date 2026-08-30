from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Protocol

from code_security.adapters.model import CancellationToken, ModelCancelled
from code_security.adapters.sqlite import (
    ArtifactToSeal,
    Lease,
    ScanRecord,
    SQLiteScanRepository,
)
from code_security.application.scan_ledger import ScanLedgerFenceRejected
from code_security.application.standard import StandardScanOutcome
from code_security.domain import ScanPhase, ScanStatus
from code_security.domain.models import require_sha256


class StaleExecutor(RuntimeError):
    """The executor lost its lease fence and must discard late work."""


@dataclass(frozen=True, slots=True)
class ConcurrencyPolicy:
    max_active_scans: int = 1
    per_target_limit: int = 1
    lease_seconds: float = 30.0
    heartbeat_seconds: float = 5.0
    poll_seconds: float = 0.1

    def __post_init__(self) -> None:
        if self.max_active_scans < 1 or self.per_target_limit < 1:
            raise ValueError("concurrency limits must be positive")
        if self.per_target_limit > self.max_active_scans:
            raise ValueError("per-target limit cannot exceed the global limit")
        if self.lease_seconds <= 0 or self.heartbeat_seconds <= 0 or self.poll_seconds <= 0:
            raise ValueError("lease, heartbeat, and poll intervals must be positive")
        if self.heartbeat_seconds >= self.lease_seconds:
            raise ValueError("heartbeat interval must be shorter than lease TTL")


class TaskExecutor(Protocol):
    @property
    def executor_affinity_digest(self) -> str: ...

    async def execute(
        self,
        lease: Lease,
        cancellation: CancellationToken,
        phase_observer: Callable[[ScanPhase], None],
    ) -> StandardScanOutcome: ...


class InProcessTaskExecutor:
    """In-process executor boundary, replaceable without changing coordination."""

    def __init__(
        self,
        runner: Callable[
            [Lease, CancellationToken, Callable[[ScanPhase], None]],
            Awaitable[StandardScanOutcome],
        ],
        *,
        executor_affinity_digest: str,
    ) -> None:
        self._runner = runner
        self.executor_affinity_digest = require_sha256(executor_affinity_digest)

    async def execute(
        self,
        lease: Lease,
        cancellation: CancellationToken,
        phase_observer: Callable[[ScanPhase], None],
    ) -> StandardScanOutcome:
        return await self._runner(lease, cancellation, phase_observer)


class ScanCoordinator:
    def __init__(
        self,
        repository: SQLiteScanRepository,
        executor: TaskExecutor,
        *,
        policy: ConcurrencyPolicy | None = None,
        executor_id: str | None = None,
        submission_session_id: str | None = None,
        wall_clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.repository = repository
        self.executor = executor
        self.executor_affinity_digest = require_sha256(
            executor.executor_affinity_digest
        )
        self.policy = policy or ConcurrencyPolicy()
        self.executor_id = executor_id or f"executor-{uuid.uuid4().hex}"
        self.submission_session_id = submission_session_id
        self.wall_clock = wall_clock
        self.sleep = sleep
        self._shutdown = False
        self._wake = asyncio.Event()
        self._serving = False
        self._active_cancellation: CancellationToken | None = None

    async def serve(self) -> None:
        """Run one long-lived FIFO coordinator loop for a local session."""

        if self._serving:
            raise RuntimeError("coordinator is already serving")
        self._serving = True
        try:
            while not self._shutdown:
                now = self.wall_clock()
                self.repository.reap_expired(now=now)
                lease = self.repository.claim_next(
                    executor_id=self.executor_id,
                    executor_affinity_digest=self.executor_affinity_digest,
                    lease_id=f"lease-{uuid.uuid4().hex}",
                    now=now,
                    lease_ttl_seconds=self.policy.lease_seconds,
                    global_limit=self.policy.max_active_scans,
                    per_target_limit=self.policy.per_target_limit,
                )
                if lease is None:
                    await self._wait_for_work()
                    continue
                await self._execute_lease(lease)
        finally:
            self._serving = False

    def wake(self) -> None:
        self._wake.set()

    async def run_until_terminal(self, scan_id: str) -> ScanRecord:
        """Drive the shared FIFO until the requested scan reaches a terminal state."""

        while True:
            record = self.repository.get_scan(scan_id)
            if record.status.is_terminal:
                return record
            if self._shutdown:
                return record
            now = self.wall_clock()
            self.repository.reap_expired(now=now)
            lease = self.repository.claim_next(
                executor_id=self.executor_id,
                executor_affinity_digest=self.executor_affinity_digest,
                lease_id=f"lease-{uuid.uuid4().hex}",
                now=now,
                lease_ttl_seconds=self.policy.lease_seconds,
                global_limit=self.policy.max_active_scans,
                per_target_limit=self.policy.per_target_limit,
            )
            if lease is None:
                await self.sleep(self.policy.poll_seconds)
                continue
            await self._execute_lease(lease)

    def shutdown(self) -> None:
        if self._shutdown:
            return
        self._shutdown = True
        if self.submission_session_id is not None:
            self.repository.interrupt_session_owned_queued(
                submission_session_id=self.submission_session_id,
                terminal_reason="coordinator_shutdown",
                now=self.wall_clock(),
            )
        if self._active_cancellation is not None:
            self._active_cancellation.cancel("coordinator_shutdown")
        self._wake.set()

    async def _wait_for_work(self) -> None:
        self._wake.clear()
        if self._shutdown:
            return
        with suppress(TimeoutError):
            await asyncio.wait_for(self._wake.wait(), timeout=self.policy.poll_seconds)

    async def _execute_lease(self, lease: Lease) -> None:
        cancellation = CancellationToken()
        self._active_cancellation = cancellation
        try:
            await self._execute_lease_body(lease, cancellation)
        finally:
            if self._active_cancellation is cancellation:
                self._active_cancellation = None

    async def _execute_lease_body(
        self,
        lease: Lease,
        cancellation: CancellationToken,
    ) -> None:
        current_phase = ScanPhase.PREFLIGHT

        def promote(requested: ScanPhase) -> None:
            nonlocal current_phase
            if requested is ScanPhase.PREFLIGHT:
                if current_phase is not ScanPhase.PREFLIGHT:
                    raise StaleExecutor("executor attempted to restart preflight")
                return
            changed = self.repository.promote_phase(
                scan_id=lease.scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                expected_phase=current_phase,
                requested_phase=requested,
                now=self.wall_clock(),
            )
            if not changed:
                raise StaleExecutor("phase promotion rejected by lease fence")
            current_phase = requested

        execution = asyncio.create_task(self.executor.execute(lease, cancellation, promote))
        while not execution.done():
            if self._shutdown:
                cancellation.cancel("coordinator_shutdown")
            if self.repository.pending_cancel(lease.scan_id):
                cancellation.cancel("user_cancelled")
            done, _ = await asyncio.wait({execution}, timeout=self.policy.heartbeat_seconds)
            if done:
                break
            alive = self.repository.heartbeat(
                scan_id=lease.scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                now=self.wall_clock(),
                lease_ttl_seconds=self.policy.lease_seconds,
            )
            if not alive:
                cancellation.cancel("stale_lease")

        try:
            outcome = await execution
        except ModelCancelled:
            if self.repository.pending_cancel(lease.scan_id):
                self.repository.acknowledge_cancel(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    now=self.wall_clock(),
                )
            elif self._shutdown:
                self.repository.finish_without_contract(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    status=ScanStatus.INTERRUPTED,
                    terminal_reason="coordinator_shutdown",
                    now=self.wall_clock(),
                )
            return
        except (StaleExecutor, ScanLedgerFenceRejected):
            # A pending control request deliberately fences ordinary ledger
            # writes.  Do not mistake that rejection for a genuinely stale
            # executor: the current holder still owns the terminal handshake.
            if self.repository.pending_cancel(lease.scan_id):
                self.repository.acknowledge_cancel(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    now=self.wall_clock(),
                )
            elif self._shutdown:
                self.repository.finish_without_contract(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    status=ScanStatus.INTERRUPTED,
                    terminal_reason="coordinator_shutdown",
                    now=self.wall_clock(),
                )
            return
        except BaseException as exc:
            if self.repository.pending_cancel(lease.scan_id):
                self.repository.acknowledge_cancel(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    now=self.wall_clock(),
                )
            else:
                interrupted = self._shutdown
                self.repository.finish_without_contract(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    status=(ScanStatus.INTERRUPTED if interrupted else ScanStatus.FAILED),
                    terminal_reason=("coordinator_shutdown" if interrupted else type(exc).__name__),
                    now=self.wall_clock(),
                )
            return

        if self._shutdown:
            if self.repository.pending_cancel(lease.scan_id):
                self.repository.acknowledge_cancel(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    now=self.wall_clock(),
                )
            else:
                self.repository.finish_without_contract(
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    status=ScanStatus.INTERRUPTED,
                    terminal_reason="coordinator_shutdown",
                    now=self.wall_clock(),
                )
            return

        for surface in outcome.contracts.coverage.payload["surfaces"]:
            if not self.repository.set_coverage_surface(
                scan_id=lease.scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                taxonomy_id=surface["taxonomyId"],
                disposition=surface["disposition"],
                reason=surface["reason"],
                candidate_refs=tuple(surface.get("candidateIds", ())),
                now=self.wall_clock(),
            ):
                return
        sealed = self.repository.seal(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            status=outcome.status,
            artifacts=_artifacts_to_seal(outcome),
            coverage_complete=outcome.status is ScanStatus.COMPLETED,
            terminal_reason=outcome.terminal_reason,
            now=self.wall_clock(),
        )
        if not sealed and self.repository.pending_cancel(lease.scan_id):
            self.repository.acknowledge_cancel(
                scan_id=lease.scan_id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                now=self.wall_clock(),
            )


def _artifacts_to_seal(outcome: StandardScanOutcome) -> tuple[ArtifactToSeal, ...]:
    kinds = {
        "scan-manifest.json": "manifest",
        "findings.json": "findings",
        "coverage.json": "coverage",
        "control-coverage.json": "control_coverage",
        "report.md": "report",
        "exports/results.sarif": "sarif",
    }
    return tuple(
        ArtifactToSeal(
            kinds[reference.logical_name],
            reference.relative_path,
            reference.media_type,
            reference.sha256,
        )
        for reference in outcome.artifacts.artifacts
    )
