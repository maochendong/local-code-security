from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from code_security.adapters.inventory import build_inventory
from code_security.adapters.sqlite import CancelOutcome, ScanRecord, SQLiteScanRepository
from code_security.application.coordinator import (
    ConcurrencyPolicy,
    ScanCoordinator,
    TaskExecutor,
)
from code_security.config import AppConfig
from code_security.domain import DomainError, ErrorCode, Severity


@dataclass(slots=True)
class ScanHandle:
    scan_id: str
    repository: SQLiteScanRepository
    coordinator: ScanCoordinator

    async def wait(self) -> ScanRecord:
        worker = asyncio.create_task(self.coordinator.run_until_terminal(self.scan_id))
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            self.cancel(
                reason="foreground_wait_cancelled",
                idempotency_key=f"foreground-wait-{self.scan_id}",
            )
            await asyncio.gather(worker, return_exceptions=True)
            raise

    def status(self) -> ScanRecord:
        return self.repository.get_scan(self.scan_id)

    def cancel(
        self,
        *,
        reason: str = "user_cancelled",
        idempotency_key: str | None = None,
    ) -> CancelOutcome:
        return self.repository.request_cancel(
            scan_id=self.scan_id,
            idempotency_key=idempotency_key or f"cancel-{uuid.uuid4().hex}",
            reason=reason,
            now=time.time(),
            requested_by="cli",
        )


class ScanSubmissionService:
    """Single submission boundary shared by CLI and future MCP/HTTP adapters."""

    def __init__(
        self,
        config: AppConfig,
        repository: SQLiteScanRepository,
        executor: TaskExecutor,
    ) -> None:
        self.config = config
        self.repository = repository
        self.executor = executor

    def submit(
        self,
        repository_root: Path,
        *,
        mode: str = "standard",
        fail_on_severity: Severity | None = None,
        output_dir: Path | None = None,
    ) -> ScanHandle:
        if mode != "standard":
            raise DomainError(
                ErrorCode.FEATURE_NOT_AVAILABLE,
                "Deep Scan is planned for M3 and is not available in M1",
                details={"mode": mode},
            )
        inventory = build_inventory(repository_root)
        scan_id = f"scan-{uuid.uuid4().hex}"
        scan_output = (
            output_dir.expanduser().resolve()
            if output_dir is not None
            else (self.config.state_dir / "scans" / scan_id).resolve()
        )
        recipe = {
            **self.config.public_recipe(),
            "failOnSeverity": fail_on_severity.value if fail_on_severity else None,
        }
        self.repository.submit(
            scan_id=scan_id,
            target_id=inventory.target_id,
            target_path=str(inventory.root),
            output_dir=str(scan_output),
            mode=mode,
            recipe=recipe,
            resource_budget={
                "maxWallClockSeconds": self.config.limits.max_wall_clock_seconds,
                "maxModelCalls": self.config.limits.max_model_calls,
                "maxAgentTasks": self.config.limits.max_agent_tasks,
                "maxTotalInputTokens": self.config.limits.max_total_input_tokens,
            },
            now=time.time(),
            requested_by="cli",
            submission_session_id=f"session-{uuid.uuid4().hex}",
        )
        policy = ConcurrencyPolicy(
            max_active_scans=self.config.scheduler.max_active_scans,
            per_target_limit=self.config.scheduler.per_target_limit,
            lease_seconds=self.config.scheduler.lease_seconds,
            heartbeat_seconds=self.config.scheduler.heartbeat_seconds,
            poll_seconds=self.config.scheduler.poll_seconds,
        )
        coordinator = ScanCoordinator(self.repository, self.executor, policy=policy)
        return ScanHandle(scan_id, self.repository, coordinator)
