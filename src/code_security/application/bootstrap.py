from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path
from typing import cast

from code_security import __version__
from code_security.adapters.agent_host import AgentHostDriver
from code_security.adapters.model import (
    DEFAULT_MAX_TRANSPORT_ATTEMPTS,
    CancellationToken,
    StructuredModelBackend,
)
from code_security.adapters.semgrep import (
    ANALYZER_ID,
    RULE_BUNDLE_VERSION,
    SemgrepRunner,
    compute_rules_digest,
)
from code_security.adapters.sqlite import Lease, RepositoryError, SQLiteScanRepository
from code_security.application.agent_backend import (
    LocalAgentBackend,
    RepositoryModelAuditObserver,
)
from code_security.application.agent_tools import AgentPhaseContext
from code_security.application.control_catalog import load_bundled_control_catalog
from code_security.application.coordinator import (
    ConcurrencyPolicy,
    InProcessTaskExecutor,
    ScanCoordinator,
)
from code_security.application.discovery import (
    ScanMode,
    SerialDeepDiscoveryStrategy,
    StandardDiscoveryStrategy,
)
from code_security.application.model_budget import (
    BudgetScopedBackend,
    BudgetScopeRegistry,
    PhaseCapacity,
    agent_phase_capacity,
    structured_phase_capacity,
)
from code_security.application.model_phases import (
    PhaseRoutingBackend,
    StructuredBackend,
    StructuredPhaseRunner,
)
from code_security.application.queries import ScanQueryService
from code_security.application.scan_ledger import RepositoryScanLedgerSink
from code_security.application.service import ScanSubmissionService
from code_security.application.standard import (
    ScanEngine,
    ScanOutcome,
    ScanRequest,
)
from code_security.config import AppConfig, ConfigError, ModelProfile
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import SchemaRegistry
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import ResourceBudget, ResourceTracker, ScanPhase
from code_security.mcp.runtime import PublicMcpRuntime
from code_security.mcp.server import create_public_mcp_server
from code_security.mcp.tools import PublicMcpTools

_STRUCTURED_PHASES = ("threat_model", "discovery", "validation", "attack_path")
_EXECUTOR_AFFINITY_VERSION = "executor-capability-v1"
_EXECUTION_SCHEMA_NAMES = (
    "attack-path-set-v1",
    "candidate-set-v1",
    "control-coverage-v1",
    "control-observation-set-v1",
    "coverage-v1",
    "findings-v1",
    "scan-manifest-v1",
    "threat-model-v1",
    "validation-set-v1",
)


def _profile_digest(profile: ModelProfile) -> str:
    material = canonical_bytes(profile.public_dict())
    return hashlib.sha256(material).hexdigest()


def _configured_semgrep_rules_digest(
    config: AppConfig,
    resources: ResourceRegistry,
) -> str | None:
    if not config.semgrep.required:
        return None
    configured_rules = config.semgrep.rules_path
    rule_context = (
        nullcontext(configured_rules)
        if configured_rules is not None
        else resources.semgrep_rule_path()
    )
    with rule_context as rules_path:
        return compute_rules_digest((Path(rules_path),))


def _executor_affinity_digest(
    config: AppConfig,
    resources: ResourceRegistry,
    *,
    semgrep_rules_digest: str | None,
) -> str:
    resource_digests = resources.recipe_digests()
    schemas = SchemaRegistry()
    material = {
        "version": _EXECUTOR_AFFINITY_VERSION,
        "scannerVersion": __version__,
        "config": config.executor_capability_recipe(),
        "resources": {
            "promptBundle": resource_digests["promptBundle"],
            "prompts": resource_digests["prompts"],
            "taxonomy": resource_digests["taxonomy"],
            "controlCatalog": resource_digests["controlCatalog"],
            "agentPolicyBundle": resources.policy_bundle_digest(),
            "schemas": {name: schemas.digest(name) for name in _EXECUTION_SCHEMA_NAMES},
            "semgrepRules": semgrep_rules_digest,
            "semgrepAdapter": {
                "analyzerId": ANALYZER_ID,
                "ruleBundleVersion": RULE_BUNDLE_VERSION,
            },
        },
    }
    return hashlib.sha256(canonical_bytes(material)).hexdigest()


def _persisted_resource_budget(value: object) -> ResourceBudget:
    if not isinstance(value, dict):
        raise RepositoryError("persisted resource budget is not a JSON object")
    expected = {
        "maxWallClockSeconds",
        "maxModelCalls",
        "maxAgentTasks",
        "maxTotalInputTokens",
    }
    if set(value) != expected:
        raise RepositoryError("persisted resource budget has an invalid shape")
    wall_clock = value["maxWallClockSeconds"]
    integer_values = (
        value["maxModelCalls"],
        value["maxAgentTasks"],
        value["maxTotalInputTokens"],
    )
    if (
        isinstance(wall_clock, bool)
        or not isinstance(wall_clock, (int, float))
        or any(isinstance(item, bool) or not isinstance(item, int) for item in integer_values)
    ):
        raise RepositoryError("persisted resource budget has invalid value types")
    try:
        return ResourceBudget(
            max_wall_clock_seconds=wall_clock,
            max_model_calls=integer_values[0],
            max_agent_tasks=integer_values[1],
            max_total_input_tokens=integer_values[2],
        )
    except ValueError as exc:
        raise RepositoryError("persisted resource budget has invalid values") from exc


def build_in_process_executor(
    config: AppConfig,
    repository: SQLiteScanRepository,
) -> InProcessTaskExecutor:
    resources = ResourceRegistry()
    semgrep_rules_digest = _configured_semgrep_rules_digest(config, resources)
    executor_affinity_digest = _executor_affinity_digest(
        config,
        resources,
        semgrep_rules_digest=semgrep_rules_digest,
    )

    async def run(
        lease: Lease,
        cancellation: CancellationToken,
        phase_observer: Callable[[ScanPhase], None],
    ) -> ScanOutcome:
        context = repository.get_scan_context(lease.scan_id)
        if context.executor_affinity_digest != executor_affinity_digest:
            raise RepositoryError("claimed scan executor affinity does not match")
        scan_root = Path(context.output_dir)
        budget = _persisted_resource_budget(dict(context.resource_budget))
        tracker = ResourceTracker(budget)
        budget_scopes = BudgetScopeRegistry(tracker)
        agent_context = AgentPhaseContext()
        driver = AgentHostDriver(
            repository=repository,
            scan_root=scan_root,
            state_dir=config.state_dir,
            max_model_response_bytes=config.security.max_response_bytes,
        )

        backends: dict[str, StructuredBackend] = {}
        origin_labels: dict[str, str] = {}
        profile_digests: dict[str, str] = {}
        phase_profiles: dict[str, ModelProfile] = {}
        phase_capacities: dict[str, PhaseCapacity] = {}
        for phase in _STRUCTURED_PHASES:
            selection = config.execution.backend_for(phase)
            kind, _, name = selection.partition(":") if selection is not None else ("model", "", "")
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
                backend: StructuredBackend = LocalAgentBackend(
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
                    max_response_bytes=config.security.max_response_bytes,
                    budget_scopes=budget_scopes,
                    audit=audit,
                )
                origin_labels[phase] = "agent"
                phase_capacities[phase] = agent_phase_capacity(
                    profile,
                    max_model_calls_per_task=agent_config.max_model_calls_per_task,
                )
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
                backend = StructuredModelBackend(profile, config.security, execution_observer=audit)
                phase_capacities[phase] = structured_phase_capacity(
                    profile,
                    max_transport_attempts=DEFAULT_MAX_TRANSPORT_ATTEMPTS,
                )
            backends[phase] = BudgetScopedBackend(backend, budget_scopes)
            profile_digests[phase] = _profile_digest(profile)
            phase_profiles[phase] = profile

        phases = StructuredPhaseRunner(
            PhaseRoutingBackend(backends),
            config.model,
            resources=resources,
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
                    expected_rules_digest=cast(str, semgrep_rules_digest),
                    timeout_seconds=config.semgrep.timeout_seconds,
                    max_output_bytes=config.semgrep.max_output_bytes,
                )
            discovery = (
                SerialDeepDiscoveryStrategy(config.deep_scan)
                if context.mode == "deep"
                else StandardDiscoveryStrategy()
            )
            engine = ScanEngine(
                phases=phases,
                semgrep=static_analyzer,
                discovery_strategy=discovery,
                resources=resources,
                phase_observer=phase_observer,
                agent_context=agent_context,
                staged_submission_count=lambda: repository.count_unabandoned_staged_submissions(
                    lease.scan_id
                ),
                ledger_sink=RepositoryScanLedgerSink(repository, lease),
                control_catalog=load_bundled_control_catalog(resources),
                control_config=config.controls,
                budget_scopes=budget_scopes,
                phase_profiles=phase_profiles,
                phase_capacities=phase_capacities,
            )
            return await engine.run(
                ScanRequest(
                    scan_id=lease.scan_id,
                    repository_root=Path(context.target_path),
                    scan_root=scan_root,
                    recipe=context.recipe,
                    semgrep_required=config.semgrep.required,
                    mode=cast(ScanMode, context.mode),
                    expected_target_id=context.target_id,
                    max_file_bytes=config.security.max_file_bytes,
                    max_candidates=config.security.max_candidates_per_scan,
                ),
                cancellation,
            )

    return InProcessTaskExecutor(
        run,
        executor_affinity_digest=executor_affinity_digest,
    )


def build_public_mcp_runtime(
    config: AppConfig,
    repository: SQLiteScanRepository,
) -> PublicMcpRuntime:
    """Assemble one authorized stdio session for Standard and Deep scans."""

    if not config.mcp.allowed_repository_roots:
        raise ConfigError("mcp.allowed_repository_roots must contain at least one directory")
    session_id = f"mcp-session-{uuid.uuid4().hex}"
    executor = build_in_process_executor(config, repository)
    policy = ConcurrencyPolicy(
        max_active_scans=config.scheduler.max_active_scans,
        per_target_limit=config.scheduler.per_target_limit,
        lease_seconds=config.scheduler.lease_seconds,
        heartbeat_seconds=config.scheduler.heartbeat_seconds,
        poll_seconds=config.scheduler.poll_seconds,
    )
    coordinator = ScanCoordinator(
        repository,
        executor,
        policy=policy,
        submission_session_id=session_id,
    )
    submission = ScanSubmissionService(
        config,
        repository,
        executor,
        coordinator=coordinator,
    )
    query = ScanQueryService(
        repository,
        event_limit=config.mcp.event_page_limit,
        poll_seconds=config.scheduler.poll_seconds,
        max_artifact_bytes=config.security.max_response_bytes,
    )
    tools = PublicMcpTools(
        submission=submission,
        query=query,
        repository=repository,
        submission_session_id=session_id,
        allowed_repository_roots=config.mcp.allowed_repository_roots,
        max_wait_timeout_ms=config.mcp.max_wait_timeout_ms,
        protected_paths=(config.state_dir,),
        max_output_bytes=config.security.max_response_bytes,
    )
    return PublicMcpRuntime(create_public_mcp_server(tools), coordinator)
