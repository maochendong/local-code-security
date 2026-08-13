from __future__ import annotations

import hashlib
from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path

from code_security.adapters.agent_host import AgentHostDriver
from code_security.adapters.model import CancellationToken, StructuredModelBackend
from code_security.adapters.semgrep import SemgrepRunner, compute_rules_digest
from code_security.adapters.sqlite import Lease, SQLiteScanRepository
from code_security.application.agent_backend import (
    LocalAgentBackend,
    RepositoryModelAuditObserver,
)
from code_security.application.agent_tools import AgentPhaseContext
from code_security.application.coordinator import InProcessTaskExecutor
from code_security.application.model_budget import ResourceBudgetObserver
from code_security.application.model_phases import (
    PhaseRoutingBackend,
    StructuredBackend,
    StructuredPhaseRunner,
)
from code_security.application.standard import (
    StandardScanEngine,
    StandardScanOutcome,
    StandardScanRequest,
)
from code_security.config import AppConfig, ModelProfile
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import ResourceBudget, ResourceTracker, ScanPhase

_STRUCTURED_PHASES = ("threat_model", "discovery", "validation", "attack_path")


def _profile_digest(profile: ModelProfile) -> str:
    material = canonical_bytes(profile.public_dict())
    return hashlib.sha256(material).hexdigest()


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
        scan_root = Path(context.output_dir)
        budget = ResourceBudget(
            max_wall_clock_seconds=config.limits.max_wall_clock_seconds,
            max_model_calls=config.limits.max_model_calls,
            max_agent_tasks=config.limits.max_agent_tasks,
            max_total_input_tokens=config.limits.max_total_input_tokens,
        )
        tracker = ResourceTracker(budget)
        agent_context = AgentPhaseContext()
        driver = AgentHostDriver(
            repository=repository,
            scan_root=scan_root,
            state_dir=config.state_dir,
        )

        backends: dict[str, StructuredBackend] = {}
        origin_labels: dict[str, str] = {}
        profile_digests: dict[str, str] = {}
        for phase in _STRUCTURED_PHASES:
            selection = config.execution.backend_for(phase)
            kind, _, name = (
                selection.partition(":") if selection is not None else ("model", "", "")
            )
            if kind == "agent":
                agent_config = config.agents[name]
                profile = config.models[agent_config.model_profile]
                audit = RepositoryModelAuditObserver(
                    repository,
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    profile=profile,
                    backend="local_agent",
                )
                backends[phase] = LocalAgentBackend(
                    agent_name=name,
                    agent=agent_config,
                    profile=profile,
                    driver=driver,
                    context=agent_context,
                    resources=resources,
                    tracker=tracker,
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    audit=audit,
                )
                origin_labels[phase] = "agent"
            else:
                profile = config.models[name] if name else config.model
                audit = RepositoryModelAuditObserver(
                    repository,
                    scan_id=lease.scan_id,
                    lease_id=lease.lease_id,
                    generation=lease.generation,
                    profile=profile,
                    backend="structured_model",
                )
                backends[phase] = StructuredModelBackend(
                    profile, config.security, execution_observer=audit
                )
            profile_digests[phase] = _profile_digest(profile)

        phases = StructuredPhaseRunner(
            PhaseRoutingBackend(backends),
            config.model,
            resources=resources,
            observer=ResourceBudgetObserver(tracker),
            origin_labels=origin_labels,
            phase_profile_digests=profile_digests,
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
                agent_context=agent_context,
                staged_submission_count=lambda: (
                    repository.count_unabandoned_staged_submissions(lease.scan_id)
                ),
            )
            return await engine.run(
                StandardScanRequest(
                    scan_id=lease.scan_id,
                    repository_root=Path(context.target_path),
                    scan_root=scan_root,
                    recipe=context.recipe,
                    semgrep_required=config.semgrep.required,
                ),
                cancellation,
            )

    return InProcessTaskExecutor(run)
