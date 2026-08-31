from __future__ import annotations

import asyncio
import hashlib
import math
import tempfile
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from code_security.adapters.artifacts import ArtifactStore, PreparedArtifactSet
from code_security.adapters.chunks import (
    ChunkIndex,
    ReviewBatch,
    build_chunk_index,
    pack_review_batches,
)
from code_security.adapters.inventory import (
    Inventory,
    build_inventory,
    create_readonly_snapshot,
    remove_snapshot,
)
from code_security.adapters.model import (
    DEFAULT_MAX_TRANSPORT_ATTEMPTS,
    CancellationToken,
    ModelBackendError,
    ModelCancelled,
)
from code_security.adapters.semgrep import SemgrepError, SemgrepRunResult
from code_security.application.agent_tools import AgentPhaseContext
from code_security.application.candidates import (
    CANDIDATE_SET_MAX_ITEMS,
    CandidateLedger,
    CandidateLimitReached,
    ValidationDisposition,
)
from code_security.application.contracts import ContractBundle, build_contract_bundle
from code_security.application.control_assessment import (
    ControlAssessmentContext,
    ControlAssessmentError,
    ControlAssessmentIncomplete,
    ControlAssessmentPack,
    ControlAssessmentStrategy,
    ControlEvidenceLocation,
    ControlObservation,
    ControlObservationRejection,
    build_control_packs,
)
from code_security.application.control_catalog import resolve_control_applicability
from code_security.application.control_projection import project_control_coverage
from code_security.application.discovery import (
    DiscoveryContext,
    DiscoveryPassError,
    DiscoveryStrategy,
    DiscoverySummary,
    ScanMode,
    StandardDiscoveryStrategy,
    candidate_risk_surface,
)
from code_security.application.model_budget import (
    BudgetScopeRegistry,
    PhaseCapacity,
    structured_phase_capacity,
)
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.scan_ledger import NullScanLedgerSink, ScanLedgerSink
from code_security.application.static_analysis import (
    StaticIngestIncomplete,
    ingest_semgrep_result,
)
from code_security.config import ControlConfig, ModelProfile
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import (
    BASELINE_RISK_SURFACES,
    STANDARD_PHASE_ORDER,
    CoverageDisposition,
    CoverageEvidence,
    CoverageEvidenceKind,
    CoverageSnapshot,
    FileCoverage,
    FileCoverageSnapshot,
    FileDisposition,
    PartialContractPreconditions,
    RiskSurface,
    ScanPhase,
    ScanStatus,
    SurfaceCoverage,
)
from code_security.domain.budget import ResourceCapacityRequest
from code_security.domain.controls import (
    ControlApplicabilitySnapshot,
    ControlCatalog,
    ControlCoverageSnapshot,
    ControlProfileDecision,
)
from code_security.domain.errors import BudgetExceeded


class StandardScanError(RuntimeError):
    """The scan could not produce a trustworthy complete or partial contract."""


class TargetIdentityMismatch(StandardScanError):
    """The repository identity changed after the scan was submitted."""


class StaticControlObservationConflict(StandardScanError):
    """Trusted static evidence reused an observation ID for different payloads."""

    code = "conflicting_static_control_observation"

    def __init__(self) -> None:
        super().__init__(self.code)


class StaticAnalyzer(Protocol):
    def run(
        self,
        target_root: Path,
        cancellation: CancellationToken | None = None,
    ) -> SemgrepRunResult: ...


@dataclass(frozen=True, slots=True)
class ScanRequest:
    scan_id: str
    repository_root: Path
    scan_root: Path
    recipe: Mapping[str, Any]
    semgrep_required: bool = True
    mode: ScanMode = "standard"
    expected_target_id: str | None = None
    max_file_bytes: int = 2 * 1024 * 1024
    max_candidates: int | None = None

    def __post_init__(self) -> None:
        if self.mode not in {"standard", "deep"}:
            raise ValueError("scan mode must be standard or deep")
        if self.expected_target_id is not None and not self.expected_target_id.strip():
            raise ValueError("expected_target_id must not be empty")
        if (
            isinstance(self.max_file_bytes, bool)
            or not isinstance(self.max_file_bytes, int)
            or self.max_file_bytes <= 0
        ):
            raise ValueError("max_file_bytes must be a positive integer")
        if self.max_candidates is not None and (
            isinstance(self.max_candidates, bool)
            or not isinstance(self.max_candidates, int)
            or self.max_candidates <= 0
        ):
            raise ValueError("max_candidates must be a positive integer or None")


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    status: ScanStatus
    terminal_reason: str | None
    inventory: Inventory
    chunks: ChunkIndex
    ledger: CandidateLedger
    contracts: ContractBundle
    artifacts: PreparedArtifactSet
    started_at: datetime
    completed_at: datetime
    discovery: DiscoverySummary | None = None
    control_coverage: ControlCoverageSnapshot | None = None


class ScanEngine:
    """Single-process scan engine shared by Standard and Deep discovery."""

    def __init__(
        self,
        *,
        phases: StructuredPhaseRunner,
        semgrep: StaticAnalyzer | None,
        resources: ResourceRegistry | None = None,
        now: Callable[[], datetime] | None = None,
        phase_observer: Callable[[ScanPhase], None] | None = None,
        agent_context: AgentPhaseContext | None = None,
        staged_submission_count: Callable[[], int] | None = None,
        ledger_sink: ScanLedgerSink | None = None,
        discovery_strategy: DiscoveryStrategy | None = None,
        control_catalog: ControlCatalog | None = None,
        control_config: ControlConfig | None = None,
        budget_scopes: BudgetScopeRegistry | None = None,
        phase_profiles: Mapping[str, ModelProfile] | None = None,
        phase_capacities: Mapping[str, PhaseCapacity] | None = None,
    ) -> None:
        self.phases = phases
        self.semgrep = semgrep
        self.resources = resources or ResourceRegistry()
        self.now = now or (lambda: datetime.now(UTC))
        self.phase_observer = phase_observer or (lambda _phase: None)
        self.agent_context = agent_context
        self._staged_submission_count = staged_submission_count or (lambda: 0)
        self.ledger_sink = ledger_sink or NullScanLedgerSink()
        self.discovery_strategy = discovery_strategy or StandardDiscoveryStrategy()
        self.control_catalog = control_catalog
        self.control_config = control_config
        self.budget_scopes = budget_scopes
        self.phase_profiles = dict(phase_profiles or {})
        self.phase_capacities = dict(phase_capacities or {})
        if (control_catalog is None) is not (control_config is None):
            raise ValueError("control catalog and configuration must be supplied together")
        if control_catalog is not None and budget_scopes is None:
            raise ValueError("control-enabled engine requires a budget scope registry")

    async def run(
        self,
        request: ScanRequest,
        cancellation: CancellationToken | None = None,
    ) -> ScanOutcome:
        if request.mode != self.discovery_strategy.mode:
            raise StandardScanError(
                f"request mode {request.mode!r} does not match discovery strategy "
                f"{self.discovery_strategy.mode!r}"
            )
        cancellation = cancellation or CancellationToken()
        started_at = _aware(self.now())
        last_phase = ScanPhase.QUEUED

        def observe(phase: ScanPhase) -> None:
            nonlocal last_phase
            self.phase_observer(phase)
            last_phase = phase

        observe(ScanPhase.PREFLIGHT)
        artifact_store = ArtifactStore(
            repository_root=request.repository_root,
            scan_root=request.scan_root,
        )
        inventory: Inventory | None = None
        chunks: ChunkIndex | None = None
        ledger = CandidateLedger(request.scan_id, max_candidates=request.max_candidates)
        if self.agent_context is not None:
            self.agent_context.ledger = ledger
        snapshot_root: Path | None = None
        phase_error: BaseException | None = None
        threat_model: Mapping[str, Any] = {}
        discovery_summary: DiscoverySummary | None = None
        control_applicability: ControlApplicabilitySnapshot | None = None
        control_observations: tuple[ControlObservation, ...] = ()
        control_rejected: tuple[ControlObservationRejection, ...] = ()
        control_assessment_failed = False
        control_hold_active = False
        control_budget_diagnostics: Mapping[str, Any] | None = None
        control_observations_recorded = False
        batches: tuple[ReviewBatch, ...] = ()
        try:
            _raise_if_cancelled(cancellation)
            observe(ScanPhase.INVENTORY)
            inventory = await asyncio.to_thread(
                build_inventory,
                request.repository_root,
                max_file_bytes=request.max_file_bytes,
                cancel_probe=lambda: _raise_if_cancelled(cancellation),
            )
            _raise_if_cancelled(cancellation)
            if (
                request.expected_target_id is not None
                and inventory.target_id != request.expected_target_id
            ):
                raise TargetIdentityMismatch(
                    "repository target identity changed after scan submission"
                )
            await asyncio.to_thread(self.ledger_sink.record_inventory, inventory)
            _raise_if_cancelled(cancellation)
            snapshot_root = Path(tempfile.mkdtemp(prefix=f"code-security-{request.scan_id}-"))
            if snapshot_root.is_relative_to(
                artifact_store.root
            ) or artifact_store.root.is_relative_to(snapshot_root):
                await _remove_snapshot(snapshot_root)
                snapshot_root = None
                raise StandardScanError("snapshot directory overlaps the scan output root")
            await asyncio.to_thread(
                create_readonly_snapshot,
                inventory,
                snapshot_root,
                cancel_probe=lambda: _raise_if_cancelled(cancellation),
            )
            _raise_if_cancelled(cancellation)

            observe(ScanPhase.SEMANTIC_CHUNKS)
            chunks = await asyncio.to_thread(
                build_chunk_index,
                snapshot_root,
                inventory,
                cancel_probe=lambda: _raise_if_cancelled(cancellation),
            )
            _raise_if_cancelled(cancellation)
            await asyncio.to_thread(self.ledger_sink.record_chunks, chunks)
            _raise_if_cancelled(cancellation)
            if self.agent_context is not None:
                self.agent_context.snapshot_root = snapshot_root
                self.agent_context.chunk_index = chunks

            observe(ScanPhase.SEMGREP)
            if self.semgrep is None:
                if request.semgrep_required:
                    raise StandardScanError("SEMGREP_REQUIRED_BUT_UNAVAILABLE")
            else:
                static_result = await asyncio.to_thread(
                    self.semgrep.run,
                    snapshot_root,
                    cancellation,
                )
                static_limit_error: StaticIngestIncomplete | None = None
                try:
                    static_ingest = await asyncio.to_thread(
                        ingest_semgrep_result,
                        static_result,
                        scan_id=request.scan_id,
                        chunks=chunks,
                        ledger=ledger,
                    )
                except StaticIngestIncomplete as exc:
                    static_ingest = exc.result
                    static_limit_error = exc
                control_observations = _canonical_static_control_observations(
                    static_ingest.control_observations,
                    chunks,
                )
                _raise_if_cancelled(cancellation)
                await asyncio.to_thread(self.ledger_sink.record_candidates, ledger)
                _raise_if_cancelled(cancellation)
                if static_limit_error is not None:
                    raise static_limit_error

            _raise_if_cancelled(cancellation)
            observe(ScanPhase.THREAT_MODEL)
            threat_model = await self.phases.threat_model(inventory, chunks, cancellation)
            if self.agent_context is not None:
                self.agent_context.threat_model = threat_model

            can_run_model_phases = True
            if self.control_catalog is not None:
                assert self.control_config is not None
                assert self.budget_scopes is not None
                control_applicability = resolve_control_applicability(
                    self.control_catalog,
                    inventory,
                    chunks,
                    self.control_config,
                )
                control_applicability = _widen_static_control_applicability(
                    self.control_catalog,
                    control_applicability,
                    control_observations,
                )
                control_observations = _applicable_static_observations(
                    self.control_catalog,
                    control_applicability,
                    control_observations,
                )
                await asyncio.to_thread(
                    self.ledger_sink.record_control_profiles,
                    control_applicability,
                )
                packs = build_control_packs(
                    self.control_catalog,
                    control_applicability,
                    chunks,
                    max_controls=self.control_config.max_controls_per_pack,
                    max_candidate_proposals=(self.control_config.max_candidate_proposals_per_pack),
                    static_observations=control_observations,
                )
                batches = await asyncio.to_thread(
                    pack_review_batches,
                    chunks.chunks,
                    cancel_probe=lambda: _raise_if_cancelled(cancellation),
                )
                planned_discovery_tasks = len(batches)
                policy = getattr(self.discovery_strategy, "policy", None)
                if request.mode == "deep" and policy is not None:
                    planned_discovery_tasks *= policy.max_discovery_passes
                candidate_upper_bound = (
                    len(ledger.candidates)
                    + (planned_discovery_tasks * CANDIDATE_SET_MAX_ITEMS)
                    + sum(pack.max_candidate_proposals for pack in packs)
                )
                if ledger.max_candidates is not None:
                    candidate_upper_bound = min(
                        ledger.max_candidates,
                        candidate_upper_bound,
                    )
                try:
                    self.budget_scopes.reserve(
                        "controls-and-finality",
                        _control_capacity_request(
                            packs,
                            candidate_upper_bound=candidate_upper_bound,
                            default_profile=self.phases.profile,
                            phase_profiles=self.phase_profiles,
                            phase_capacities=self.phase_capacities,
                        ),
                    )
                    control_hold_active = True
                except BudgetExceeded as exc:
                    phase_error = exc
                    control_assessment_failed = True
                    can_run_model_phases = False
                    diagnostics = exc.details.get("budget")
                    if isinstance(diagnostics, Mapping):
                        control_budget_diagnostics = dict(diagnostics)

            observe(ScanPhase.DISCOVERY)
            if can_run_model_phases:
                if not batches:
                    batches = await asyncio.to_thread(
                        pack_review_batches,
                        chunks.chunks,
                        cancel_probe=lambda: _raise_if_cancelled(cancellation),
                    )
                _raise_if_cancelled(cancellation)
                discovery_summary = await self.discovery_strategy.run(
                    DiscoveryContext(
                        scan_id=request.scan_id,
                        inventory=inventory,
                        chunks=chunks,
                        batches=batches,
                        snapshot_root=snapshot_root,
                        threat_model=threat_model,
                        ledger=ledger,
                        cancellation=cancellation,
                        phases=self.phases,
                        on_ledger_change=lambda: asyncio.to_thread(
                            self.ledger_sink.record_candidates, ledger
                        ),
                        pass_ledger=self.ledger_sink,
                        discovery_prompt_digest=self.phases.resources.prompt("discovery").sha256,
                    )
                )
                _raise_if_cancelled(cancellation)

                if self.control_catalog is not None:
                    assert self.control_config is not None
                    assert control_applicability is not None
                    try:
                        control_summary = await ControlAssessmentStrategy(
                            self.phases,
                            max_controls=self.control_config.max_controls_per_pack,
                            max_candidate_proposals=(
                                self.control_config.max_candidate_proposals_per_pack
                            ),
                        ).run(
                            ControlAssessmentContext(
                                catalog=self.control_catalog,
                                applicability=control_applicability,
                                inventory=inventory,
                                chunks=chunks,
                                snapshot_root=snapshot_root,
                                ledger=ledger,
                                scan_id=request.scan_id,
                                cancellation=cancellation,
                                static_observations=control_observations,
                            )
                        )
                    except ModelCancelled:
                        raise
                    except ControlAssessmentIncomplete as exc:
                        control_assessment_failed = True
                        control_observations = exc.summary.observations
                        control_rejected = exc.summary.rejected
                        if isinstance(exc.__cause__, (BudgetExceeded, CandidateLimitReached)):
                            phase_error = exc.__cause__
                    except (BudgetExceeded, ModelBackendError, ControlAssessmentError):
                        control_assessment_failed = True
                    else:
                        control_observations = control_summary.observations
                        control_rejected = control_summary.rejected

            if self.control_catalog is not None:
                await asyncio.to_thread(self.ledger_sink.record_candidates, ledger)
                await asyncio.to_thread(
                    self.ledger_sink.record_control_observations,
                    control_observations,
                    rejected=control_rejected,
                )
                control_observations_recorded = True
                _raise_if_cancelled(cancellation)

            observe(ScanPhase.CANONICALIZATION)
            if can_run_model_phases:
                observe(ScanPhase.VALIDATION)
                try:
                    await self.phases.validate(ledger, snapshot_root, cancellation)
                except BaseException:
                    await asyncio.to_thread(self.ledger_sink.record_validations, ledger)
                    raise
                ledger.defer_weak_reportable()
                await asyncio.to_thread(self.ledger_sink.record_validations, ledger)
                _raise_if_cancelled(cancellation)

                observe(ScanPhase.ATTACK_PATH)
                try:
                    await self.phases.attack_paths(ledger, snapshot_root, cancellation)
                finally:
                    await asyncio.to_thread(self.ledger_sink.record_attack_paths, ledger)
                _raise_if_cancelled(cancellation)
                if discovery_summary is not None and discovery_summary.partial_reason is not None:
                    phase_error = StandardScanError(discovery_summary.partial_reason)
        except ModelCancelled:
            if snapshot_root is not None:
                await _remove_snapshot(snapshot_root)
            raise
        except TargetIdentityMismatch:
            if snapshot_root is not None:
                await _remove_snapshot(snapshot_root)
            raise
        except (
            BudgetExceeded,
            CandidateLimitReached,
            DiscoveryPassError,
            ModelBackendError,
            SemgrepError,
            StandardScanError,
        ) as exc:
            phase_error = exc
        except BaseException:
            if snapshot_root is not None:
                await _remove_snapshot(snapshot_root)
            raise
        finally:
            if control_hold_active:
                assert self.budget_scopes is not None
                self.budget_scopes.release("controls-and-finality")

        if inventory is None or chunks is None:
            if snapshot_root is not None:
                await _remove_snapshot(snapshot_root)
            raise StandardScanError("inventory or semantic chunks were not safely completed")

        if self.control_catalog is not None:
            assert self.control_config is not None
            if control_applicability is None:
                if STANDARD_PHASE_ORDER.index(last_phase) < STANDARD_PHASE_ORDER.index(
                    ScanPhase.THREAT_MODEL
                ):
                    _advance_observer(last_phase, ScanPhase.THREAT_MODEL, observe)
                control_applicability = resolve_control_applicability(
                    self.control_catalog,
                    inventory,
                    chunks,
                    self.control_config,
                )
                control_applicability = _widen_static_control_applicability(
                    self.control_catalog,
                    control_applicability,
                    control_observations,
                )
                control_observations = _applicable_static_observations(
                    self.control_catalog,
                    control_applicability,
                    control_observations,
                )
                await asyncio.to_thread(
                    self.ledger_sink.record_control_profiles,
                    control_applicability,
                )
                control_assessment_failed = True
            if not control_observations_recorded:
                if STANDARD_PHASE_ORDER.index(last_phase) < STANDARD_PHASE_ORDER.index(
                    ScanPhase.DISCOVERY
                ):
                    _advance_observer(last_phase, ScanPhase.DISCOVERY, observe)
                await asyncio.to_thread(self.ledger_sink.record_candidates, ledger)
                await asyncio.to_thread(
                    self.ledger_sink.record_control_observations,
                    control_observations,
                    rejected=control_rejected,
                )
                control_observations_recorded = True

        try:
            _raise_if_cancelled(cancellation)
            if control_assessment_failed and phase_error is None:
                phase_error = StandardScanError("control_assessment_incomplete")
            status = (
                ScanStatus.COMPLETED_PARTIAL
                if phase_error is not None or _inventory_requires_partial(inventory)
                else ScanStatus.COMPLETED
            )
            reason = _terminal_reason(phase_error, inventory, status)
            if status is ScanStatus.COMPLETED_PARTIAL:
                ledger.defer_incomplete(reason or "scan_incomplete")
            _require_candidate_finality(ledger)

            control_coverage: ControlCoverageSnapshot | None = None
            if self.control_catalog is not None:
                assert control_applicability is not None
                control_coverage = project_control_coverage(
                    self.control_catalog,
                    control_applicability,
                    control_observations,
                    ledger,
                    scan_id=request.scan_id,
                )
                if not control_coverage.automatic_complete and status is ScanStatus.COMPLETED:
                    status = ScanStatus.COMPLETED_PARTIAL
                    reason = "control_assessment_incomplete"

            _advance_observer(last_phase, ScanPhase.COVERAGE, observe)
            await asyncio.to_thread(self.ledger_sink.record_validations, ledger)
            _raise_if_cancelled(cancellation)
            file_coverage = await asyncio.to_thread(
                _file_coverage,
                inventory,
                status,
                reason,
                discovery_summary,
            )
            surface_coverage = await asyncio.to_thread(
                _surface_coverage,
                ledger,
                status,
                reason,
                mode=request.mode,
            )
            _raise_if_cancelled(cancellation)
            await asyncio.to_thread(self.ledger_sink.record_file_coverage, file_coverage)
            _raise_if_cancelled(cancellation)
            if status is ScanStatus.COMPLETED_PARTIAL:
                _partial_preconditions(
                    file_coverage=file_coverage,
                    surface_coverage=surface_coverage,
                    ledger=ledger,
                    reason=reason,
                    unabandoned_staged=self._staged_submission_count(),
                ).require_sealable()

            observe(ScanPhase.CONTRACTS)
            completed_at = _aware(self.now())
            recipe = {
                **dict(request.recipe),
                "resourceDigests": self.resources.recipe_digests(),
                "threatModelDigest": (
                    hashlib.sha256(canonical_bytes(threat_model)).hexdigest()
                    if threat_model
                    else None
                ),
                "discovery": (discovery_summary.public_dict() if discovery_summary else None),
                "controlBudgetReservation": (
                    dict(control_budget_diagnostics)
                    if control_budget_diagnostics is not None
                    else None
                ),
            }
            contracts = await asyncio.to_thread(
                build_contract_bundle,
                scan_id=request.scan_id,
                inventory=inventory,
                status=status,
                terminal_reason=reason,
                recipe=recipe,
                started_at=started_at,
                completed_at=completed_at,
                ledger=ledger,
                file_coverage=file_coverage,
                surface_coverage=surface_coverage,
                mode=request.mode,
                control_coverage=control_coverage,
            )
            _raise_if_cancelled(cancellation)

            observe(ScanPhase.REPORTS)
            observe(ScanPhase.FINALIZATION)
            findings_payload = contracts.findings.payload["findings"]
            if not isinstance(findings_payload, list):
                raise StandardScanError("canonical findings contract is not an array")
            await asyncio.to_thread(
                self.ledger_sink.record_findings,
                ledger,
                tuple(findings_payload),
            )
            _raise_if_cancelled(cancellation)
            if control_coverage is not None:
                await asyncio.to_thread(
                    self.ledger_sink.record_control_assessments,
                    control_coverage,
                )
                _raise_if_cancelled(cancellation)
            artifacts = await asyncio.to_thread(
                artifact_store.prepare_contract,
                manifest=contracts.manifest.payload,
                findings=contracts.findings.payload,
                coverage=contracts.coverage.payload,
                control_coverage=(
                    contracts.control_coverage.payload
                    if contracts.control_coverage is not None
                    else None
                ),
            )
            _raise_if_cancelled(cancellation)
            return ScanOutcome(
                status=status,
                terminal_reason=reason,
                inventory=inventory,
                chunks=chunks,
                ledger=ledger,
                contracts=contracts,
                artifacts=artifacts,
                started_at=started_at,
                completed_at=completed_at,
                discovery=discovery_summary,
                control_coverage=control_coverage,
            )
        finally:
            if snapshot_root is not None:
                await _remove_snapshot(snapshot_root)


def _control_capacity_request(
    packs: tuple[ControlAssessmentPack, ...],
    *,
    candidate_upper_bound: int,
    default_profile: ModelProfile,
    phase_profiles: Mapping[str, ModelProfile],
    phase_capacities: Mapping[str, PhaseCapacity],
) -> ResourceCapacityRequest:
    """Conservatively reserve control packs and centralized finality batches."""

    profiles = {
        phase: phase_profiles.get(phase, default_profile)
        for phase in ("discovery", "validation", "attack_path")
    }
    finality_groups = max(1, math.ceil(candidate_upper_bound / 10))
    logical_calls = {
        "discovery": len(packs),
        "validation": finality_groups,
        "attack_path": finality_groups,
    }
    capacities = {
        phase: phase_capacities.get(
            phase,
            structured_phase_capacity(
                profiles[phase],
                max_transport_attempts=DEFAULT_MAX_TRANSPORT_ATTEMPTS,
            ),
        )
        for phase in logical_calls
    }
    model_calls = sum(
        logical_calls[phase] * capacities[phase].model_calls_per_task for phase in logical_calls
    )
    agent_tasks = sum(
        logical_calls[phase] * capacities[phase].agent_tasks_per_task for phase in logical_calls
    )
    estimated_input_tokens = sum(
        logical_calls[phase] * capacities[phase].estimated_input_tokens_per_task
        for phase in logical_calls
    )
    return ResourceCapacityRequest(
        model_calls=model_calls,
        agent_tasks=agent_tasks,
        estimated_input_tokens=estimated_input_tokens,
    )


def _canonical_static_control_observations(
    observations: tuple[ControlObservation, ...],
    chunks: ChunkIndex,
) -> tuple[ControlObservation, ...]:
    """Bind trusted Semgrep locations to canonical inventory/chunk digests."""

    by_path: dict[str, list[Any]] = {}
    for chunk in chunks.chunks:
        by_path.setdefault(chunk.path, []).append(chunk)
    result: dict[str, tuple[bytes, ControlObservation]] = {}
    for observation in observations:
        locations: list[ControlEvidenceLocation] = []
        for location in observation.locations:
            containing = tuple(
                item
                for item in by_path.get(location.path, ())
                if item.start_line <= location.start_line and location.end_line <= item.end_line
            )
            if not containing:
                locations = []
                break
            selected = min(
                containing,
                key=lambda item: (item.end_line - item.start_line, item.chunk_id),
            )
            locations.append(
                replace(
                    location,
                    digest=selected.digest,
                    symbol_id=selected.symbol_id,
                )
            )
        if not locations:
            continue
        canonical = replace(observation, locations=tuple(locations))
        payload = canonical_bytes(_control_observation_payload(canonical))
        existing = result.get(canonical.observation_id)
        if existing is None:
            result[canonical.observation_id] = (payload, canonical)
        elif existing[0] != payload:
            raise StaticControlObservationConflict()
    return tuple(result[item][1] for item in sorted(result))


def _control_observation_payload(observation: ControlObservation) -> Mapping[str, Any]:
    return {
        "observationId": observation.observation_id,
        "controlId": observation.control_id,
        "kind": observation.kind.value,
        "rationale": observation.rationale,
        "locations": [
            {
                "path": location.path,
                "startLine": location.start_line,
                "endLine": location.end_line,
                "role": location.role,
                "digest": location.digest,
                "symbolId": location.symbol_id,
            }
            for location in observation.locations
        ],
        "taskId": observation.task_id,
        "candidateId": observation.candidate_id,
        "accepted": observation.accepted,
    }


def _widen_static_control_applicability(
    catalog: ControlCatalog,
    snapshot: ControlApplicabilitySnapshot,
    observations: tuple[ControlObservation, ...],
) -> ControlApplicabilitySnapshot:
    """Let trusted static evidence add scope without overriding operator disables."""

    decisions = {item.profile_id: item for item in snapshot.decisions}
    for observation in observations:
        control = catalog.by_id.get(observation.control_id)
        if control is None or any(decisions[item].applicable for item in control.profile_ids):
            continue
        eligible = tuple(
            profile_id
            for profile_id in control.profile_ids
            if decisions[profile_id].source != "operator_disabled"
        )
        if not eligible:
            continue
        profile_id = eligible[0]
        evidence = f"semgrep-control:{observation.control_id}:{observation.observation_id}"
        material = {
            "profileId": profile_id,
            "applicable": True,
            "source": "deterministic_signal",
            "evidence": [evidence],
            "mayProveNotApplicable": True,
        }
        decisions[profile_id] = ControlProfileDecision(
            profile_id=profile_id,
            applicable=True,
            source="deterministic_signal",
            evidence_reference=evidence,
            evidence_digest=hashlib.sha256(canonical_bytes(material)).hexdigest(),
            may_prove_not_applicable=True,
        )
    return ControlApplicabilitySnapshot(
        snapshot.catalog_digest,
        tuple(decisions[profile_id] for profile_id in sorted(decisions)),
    )


def _applicable_static_observations(
    catalog: ControlCatalog,
    applicability: ControlApplicabilitySnapshot,
    observations: tuple[ControlObservation, ...],
) -> tuple[ControlObservation, ...]:
    return tuple(
        observation
        for observation in observations
        if (
            (control := catalog.by_id.get(observation.control_id)) is not None
            and any(
                applicability.by_profile[profile_id].applicable
                for profile_id in control.profile_ids
            )
        )
    )


def _file_coverage(
    inventory: Inventory,
    status: ScanStatus,
    reason: str | None,
    discovery: DiscoverySummary | None,
) -> FileCoverageSnapshot:
    values: list[FileCoverage] = []
    for item in inventory.files:
        if item.disposition == "pending":
            if status is ScanStatus.COMPLETED or (
                discovery is not None and discovery.completed_full_passes > 0
            ):
                values.append(FileCoverage(item.path, FileDisposition.REVIEWED))
            else:
                values.append(
                    FileCoverage(
                        item.path,
                        FileDisposition.NOT_REVIEWED,
                        machine_reason=_not_reviewed_reason(reason),
                        last_attempt_phase=ScanPhase.DISCOVERY,
                    )
                )
        elif item.disposition == "excluded":
            values.append(FileCoverage(item.path, FileDisposition.EXCLUDED, item.reason))
        elif item.disposition == "unsupported":
            values.append(FileCoverage(item.path, FileDisposition.UNSUPPORTED, item.reason))
        else:
            values.append(
                FileCoverage(
                    item.path,
                    FileDisposition.FAILED,
                    machine_reason=item.reason or "inventory_failed",
                    last_attempt_phase=ScanPhase.INVENTORY,
                )
            )
    return FileCoverageSnapshot(tuple(values))


def _surface_coverage(
    ledger: CandidateLedger,
    status: ScanStatus,
    reason: str | None,
    *,
    mode: ScanMode,
) -> CoverageSnapshot:
    candidates_by_surface: dict[RiskSurface, list[str]] = {
        surface: [] for surface in BASELINE_RISK_SURFACES
    }
    reportable: set[str] = set()
    rejected: set[str] = set()
    for candidate in ledger.candidates:
        surface = candidate_risk_surface(candidate.family_id)
        candidates_by_surface[surface].append(candidate.candidate_id)
        if candidate.is_reportable:
            reportable.add(candidate.candidate_id)
        elif candidate.validation is not None and candidate.validation.disposition in {
            ValidationDisposition.SUPPRESSED,
            ValidationDisposition.NOT_APPLICABLE,
        }:
            rejected.add(candidate.candidate_id)

    evidence = CoverageEvidence(CoverageEvidenceKind.REVIEW, f"{mode}-scan-host-review")
    surfaces: list[SurfaceCoverage] = []
    for surface in BASELINE_RISK_SURFACES:
        references = tuple(sorted(candidates_by_surface[surface]))
        if reportable.intersection(references):
            disposition = CoverageDisposition.REPORTED
        elif rejected.intersection(references):
            disposition = CoverageDisposition.REJECTED
        elif status is ScanStatus.COMPLETED:
            disposition = CoverageDisposition.REVIEWED
        else:
            disposition = CoverageDisposition.NEEDS_FOLLOW_UP
        scope = "reviewed scope only" if status is ScanStatus.COMPLETED_PARTIAL else "full scope"
        surfaces.append(
            SurfaceCoverage(
                surface,
                disposition,
                evidence=(evidence,),
                candidate_refs=references if disposition is CoverageDisposition.REPORTED else (),
                reason=(
                    f"{mode.title()} Scan reviewed {scope}; terminal reason={reason or 'none'}"
                ),
            )
        )
    return CoverageSnapshot(tuple(surfaces))


def _partial_preconditions(
    *,
    file_coverage: FileCoverageSnapshot,
    surface_coverage: CoverageSnapshot,
    ledger: CandidateLedger,
    reason: str | None,
    unabandoned_staged: int,
) -> PartialContractPreconditions:
    return PartialContractPreconditions(
        snapshot_sealed=True,
        inventory_sealed=True,
        in_flight_work=0,
        unabandoned_staged_submissions=unabandoned_staged,
        pending_files=file_coverage.pending_count,
        accepted_candidates_without_final_validation=sum(
            candidate.validation is None for candidate in ledger.candidates
        ),
        reportable_candidates_without_attack_path=sum(
            candidate.validation is not None
            and candidate.validation.disposition is ValidationDisposition.REPORTABLE
            and candidate.attack_path is None
            for candidate in ledger.candidates
        ),
        incomplete_candidates_not_deferred=sum(
            candidate.validation is None for candidate in ledger.candidates
        ),
        open_baseline_surfaces=sum(item.disposition is None for item in surface_coverage.surfaces),
        findings_without_complete_evidence=sum(
            candidate.is_reportable and candidate.attack_path is None
            for candidate in ledger.candidates
        ),
        partial_reason_present=bool(reason and reason.strip()),
        unreviewed_scope_recorded=(
            any(
                item.disposition in {FileDisposition.NOT_REVIEWED, FileDisposition.FAILED}
                for item in file_coverage.files
            )
            or any(
                item.disposition is CoverageDisposition.NEEDS_FOLLOW_UP
                for item in surface_coverage.surfaces
            )
        ),
        schemas_valid=True,
        digests_valid=True,
        user_cancel_committed=False,
    )


def _require_candidate_finality(ledger: CandidateLedger) -> None:
    incomplete = [item.candidate_id for item in ledger.candidates if item.validation is None]
    if incomplete:
        raise StandardScanError("candidate finality was not established")


def _inventory_requires_partial(inventory: Inventory) -> bool:
    return any(item.disposition == "failed" for item in inventory.files)


def _terminal_reason(
    error: BaseException | None, inventory: Inventory, status: ScanStatus
) -> str | None:
    if status is ScanStatus.COMPLETED:
        return None
    if error is not None:
        code = getattr(error, "code", None)
        return str(code or error).strip()[:240] or type(error).__name__
    if _inventory_requires_partial(inventory):
        return "inventory_failed"
    return "scan_incomplete"


def _not_reviewed_reason(reason: str | None) -> str:
    if reason and "BUDGET" in reason.upper():
        return "budget_exhausted"
    if reason and "BACKEND" in reason.upper():
        return "unsupported_backend"
    return "phase_failed"


def _raise_if_cancelled(cancellation: CancellationToken) -> None:
    if cancellation.cancelled:
        raise ModelCancelled(cancellation.reason or "cancelled")


async def _remove_snapshot(path: Path) -> None:
    """Finish cleanup even when the owning asyncio task is being cancelled."""

    cleanup = asyncio.create_task(asyncio.to_thread(remove_snapshot, path))
    try:
        await asyncio.shield(cleanup)
    except asyncio.CancelledError:
        with suppress(Exception):
            await cleanup
        raise


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise StandardScanError("scan clock must return timezone-aware timestamps")
    return value


def _advance_observer(
    current: ScanPhase,
    target: ScanPhase,
    observer: Callable[[ScanPhase], None],
) -> None:
    current_index = STANDARD_PHASE_ORDER.index(current)
    target_index = STANDARD_PHASE_ORDER.index(target)
    if target_index <= current_index:
        raise StandardScanError("phase observer cannot move backwards")
    for phase in STANDARD_PHASE_ORDER[current_index + 1 : target_index + 1]:
        observer(phase)


# Compatibility exports retained for M1/M2 callers.
StandardScanRequest = ScanRequest
StandardScanOutcome = ScanOutcome
StandardScanEngine = ScanEngine
