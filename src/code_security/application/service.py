from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from code_security.adapters.inventory import resolve_target_identity
from code_security.adapters.sqlite import CancelOutcome, ScanRecord, SQLiteScanRepository
from code_security.application.coordinator import (
    ConcurrencyPolicy,
    ScanCoordinator,
    TaskExecutor,
)
from code_security.config import AppConfig
from code_security.contracts.canonical import canonical_sha256
from code_security.contracts.registry import SchemaRegistry
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import Severity
from code_security.domain.models import require_sha256


class TargetAuthorizationMismatch(RuntimeError):
    """The repository no longer resolves to the root authorized by its caller."""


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
    """Single submission boundary shared by CLI and public MCP adapters."""

    def __init__(
        self,
        config: AppConfig,
        repository: SQLiteScanRepository,
        executor: TaskExecutor,
        *,
        coordinator: ScanCoordinator | None = None,
    ) -> None:
        self.config = config
        self.repository = repository
        self.executor = executor
        self.executor_affinity_digest = require_sha256(executor.executor_affinity_digest)
        policy = ConcurrencyPolicy(
            max_active_scans=self.config.scheduler.max_active_scans,
            per_target_limit=self.config.scheduler.per_target_limit,
            lease_seconds=self.config.scheduler.lease_seconds,
            heartbeat_seconds=self.config.scheduler.heartbeat_seconds,
            poll_seconds=self.config.scheduler.poll_seconds,
        )
        self.coordinator = coordinator or ScanCoordinator(
            self.repository,
            self.executor,
            policy=policy,
        )
        if self.coordinator.executor_affinity_digest != self.executor_affinity_digest:
            raise ValueError("submission executor and coordinator affinity must match")
        self.resources = ResourceRegistry()
        self.schemas = SchemaRegistry()

    def submit(
        self,
        repository_root: Path,
        *,
        mode: str = "standard",
        fail_on_severity: Severity | None = None,
        output_dir: Path | None = None,
        requested_by: str = "cli",
        submission_session_id: str | None = None,
        expected_authorized_root: Path | None = None,
    ) -> ScanHandle:
        limits = self.config.limits_for(mode)
        identity = resolve_target_identity(repository_root)
        if expected_authorized_root is not None and identity.root != expected_authorized_root:
            raise TargetAuthorizationMismatch("repository target changed after authorization")
        scan_id = f"scan-{uuid.uuid4().hex}"
        scan_output = (
            output_dir.expanduser().resolve()
            if output_dir is not None
            else (self.config.state_dir / "scans" / scan_id).resolve()
        )
        recipe = {
            **self.config.public_recipe(),
            "executorAffinityDigest": self.executor_affinity_digest,
            "failOnSeverity": fail_on_severity.value if fail_on_severity else None,
            "resources": {
                **self.resources.recipe_digests(),
                "schemas": {
                    name: self.schemas.digest(name)
                    for name in (
                        "control-observation-set-v1",
                        "control-coverage-v1",
                    )
                },
                "controlProfileConfig": canonical_sha256(self.config.controls.public_dict()),
            },
        }
        self.repository.submit(
            scan_id=scan_id,
            target_id=identity.target_id,
            target_path=str(identity.root),
            output_dir=str(scan_output),
            executor_affinity_digest=self.executor_affinity_digest,
            mode=mode,
            recipe=recipe,
            resource_budget={
                "maxWallClockSeconds": limits.max_wall_clock_seconds,
                "maxModelCalls": limits.max_model_calls,
                "maxAgentTasks": limits.max_agent_tasks,
                "maxTotalInputTokens": limits.max_total_input_tokens,
            },
            now=time.time(),
            requested_by=requested_by,
            submission_session_id=(submission_session_id or f"session-{uuid.uuid4().hex}"),
        )
        self.coordinator.wake()
        return ScanHandle(scan_id, self.repository, self.coordinator)
