from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path

from code_security.adapters.model import CancellationToken, StructuredModelBackend
from code_security.adapters.semgrep import SemgrepRunner, compute_rules_digest
from code_security.adapters.sqlite import Lease, SQLiteScanRepository
from code_security.application.coordinator import InProcessTaskExecutor
from code_security.application.model_budget import ResourceBudgetObserver
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.standard import (
    StandardScanEngine,
    StandardScanOutcome,
    StandardScanRequest,
)
from code_security.config import AppConfig
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import ResourceBudget, ResourceTracker, ScanPhase


def build_in_process_executor(
    config: AppConfig,
    repository: SQLiteScanRepository,
) -> InProcessTaskExecutor:
    resources = ResourceRegistry()

    async def run(
        lease: Lease,
        cancellation: CancellationToken,
        phase_observer: Callable[[ScanPhase], None],
    ) -> StandardScanOutcome:
        context = repository.get_scan_context(lease.scan_id)
        budget = ResourceBudget(
            max_wall_clock_seconds=config.limits.max_wall_clock_seconds,
            max_model_calls=config.limits.max_model_calls,
            max_agent_tasks=config.limits.max_agent_tasks,
            max_total_input_tokens=config.limits.max_total_input_tokens,
        )
        tracker = ResourceTracker(budget)
        backend = StructuredModelBackend(config.model, config.security)
        phases = StructuredPhaseRunner(
            backend,
            config.model,
            resources=resources,
            observer=ResourceBudgetObserver(tracker),
        )

        configured_rules = config.semgrep.rules_path
        rule_context = (
            nullcontext(configured_rules)
            if configured_rules is not None
            else resources.semgrep_rule_path()
        )
        with rule_context as rules_path:
            static_analyzer = None
            if config.semgrep.required:
                rules = (Path(rules_path),)
                static_analyzer = SemgrepRunner(
                    executable=config.semgrep.command[0],
                    rules=rules,
                    expected_version=config.semgrep.expected_version,
                    expected_rules_digest=compute_rules_digest(rules),
                    timeout_seconds=config.semgrep.timeout_seconds,
                    max_output_bytes=config.semgrep.max_output_bytes,
                )
            engine = StandardScanEngine(
                phases=phases,
                semgrep=static_analyzer,
                resources=resources,
                phase_observer=phase_observer,
            )
            return await engine.run(
                StandardScanRequest(
                    scan_id=lease.scan_id,
                    repository_root=Path(context.target_path),
                    scan_root=Path(context.output_dir),
                    recipe=context.recipe,
                    semgrep_required=config.semgrep.required,
                ),
                cancellation,
            )

    return InProcessTaskExecutor(run)
