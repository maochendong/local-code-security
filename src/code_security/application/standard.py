from __future__ import annotations

import hashlib
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from code_security.adapters.artifacts import ArtifactStore, PreparedArtifactSet
from code_security.adapters.chunks import ChunkIndex, build_chunk_index, pack_review_batches
from code_security.adapters.inventory import (
    Inventory,
    build_inventory,
    create_readonly_snapshot,
    remove_snapshot,
)
from code_security.adapters.model import CancellationToken, ModelBackendError, ModelCancelled
from code_security.adapters.semgrep import SemgrepError, SemgrepRunResult
from code_security.application.agent_tools import AgentPhaseContext
from code_security.application.candidates import CandidateLedger, ValidationDisposition
from code_security.application.contracts import ContractBundle, build_contract_bundle
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.static_analysis import ingest_semgrep_result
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
from code_security.domain.errors import BudgetExceeded


class StandardScanError(RuntimeError):
    """The scan could not produce a trustworthy complete or partial contract."""


class StaticAnalyzer(Protocol):
    def run(self, target_root: Path) -> SemgrepRunResult: ...


@dataclass(frozen=True, slots=True)
class StandardScanRequest:
    scan_id: str
    repository_root: Path
    scan_root: Path
    recipe: Mapping[str, Any]
    semgrep_required: bool = True


@dataclass(frozen=True, slots=True)
class StandardScanOutcome:
    status: ScanStatus
    terminal_reason: str | None
    inventory: Inventory
    chunks: ChunkIndex
    ledger: CandidateLedger
    contracts: ContractBundle
    artifacts: PreparedArtifactSet
    started_at: datetime
    completed_at: datetime


class StandardScanEngine:
    """Single-process Standard Scan; state promotion remains a repository concern."""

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
    ) -> None:
        self.phases = phases
        self.semgrep = semgrep
        self.resources = resources or ResourceRegistry()
        self.now = now or (lambda: datetime.now(UTC))
        self.phase_observer = phase_observer or (lambda _phase: None)
        self.agent_context = agent_context
        self._staged_submission_count = staged_submission_count or (lambda: 0)

    async def run(
        self,
        request: StandardScanRequest,
        cancellation: CancellationToken | None = None,
    ) -> StandardScanOutcome:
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
        ledger = CandidateLedger(request.scan_id)
        if self.agent_context is not None:
            self.agent_context.ledger = ledger
        snapshot_root: Path | None = None
        phase_error: BaseException | None = None
        threat_model: Mapping[str, Any] = {}
        try:
            _raise_if_cancelled(cancellation)
            observe(ScanPhase.INVENTORY)
            inventory = build_inventory(request.repository_root)
            snapshot_root = Path(tempfile.mkdtemp(prefix=f"code-security-{request.scan_id}-"))
            if snapshot_root.is_relative_to(
                artifact_store.root
            ) or artifact_store.root.is_relative_to(snapshot_root):
                remove_snapshot(snapshot_root)
                snapshot_root = None
                raise StandardScanError("snapshot directory overlaps the scan output root")
            create_readonly_snapshot(inventory, snapshot_root)

            observe(ScanPhase.SEMANTIC_CHUNKS)
            chunks = build_chunk_index(snapshot_root, inventory)
            if self.agent_context is not None:
                self.agent_context.snapshot_root = snapshot_root
                self.agent_context.chunk_index = chunks

            observe(ScanPhase.SEMGREP)
            if self.semgrep is None:
                if request.semgrep_required:
                    raise StandardScanError("SEMGREP_REQUIRED_BUT_UNAVAILABLE")
            else:
                static_result = self.semgrep.run(snapshot_root)
                ingest_semgrep_result(
                    static_result,
                    scan_id=request.scan_id,
                    chunks=chunks,
                    ledger=ledger,
                )

            _raise_if_cancelled(cancellation)
            observe(ScanPhase.THREAT_MODEL)
            threat_model = await self.phases.threat_model(inventory, chunks, cancellation)
            if self.agent_context is not None:
                self.agent_context.threat_model = threat_model

            observe(ScanPhase.DISCOVERY)
            batches = pack_review_batches(chunks.chunks)
            for index, batch in enumerate(batches):
                _raise_if_cancelled(cancellation)
                await self.phases.discover(
                    scan_id=request.scan_id,
                    inventory=inventory,
                    chunks=chunks,
                    batch=batch,
                    snapshot_root=snapshot_root,
                    threat_model=threat_model,
                    ledger=ledger,
                    cancellation=cancellation,
                    task_id=f"discovery-{index:04d}",
                )

            observe(ScanPhase.CANONICALIZATION)
            observe(ScanPhase.VALIDATION)
            await self.phases.validate(ledger, snapshot_root, cancellation)
            ledger.defer_weak_reportable()

            observe(ScanPhase.ATTACK_PATH)
            await self.phases.attack_paths(ledger, snapshot_root, cancellation)
        except ModelCancelled:
            if snapshot_root is not None:
                remove_snapshot(snapshot_root)
            raise
        except (BudgetExceeded, ModelBackendError, SemgrepError, StandardScanError) as exc:
            phase_error = exc
        except BaseException:
            if snapshot_root is not None:
                remove_snapshot(snapshot_root)
            raise

        if inventory is None or chunks is None:
            if snapshot_root is not None:
                remove_snapshot(snapshot_root)
            raise StandardScanError("inventory or semantic chunks were not safely completed")

        try:
            _raise_if_cancelled(cancellation)
            status = (
                ScanStatus.COMPLETED_PARTIAL
                if phase_error is not None or _inventory_requires_partial(inventory)
                else ScanStatus.COMPLETED
            )
            reason = _terminal_reason(phase_error, inventory, status)
            if status is ScanStatus.COMPLETED_PARTIAL:
                ledger.defer_incomplete(reason or "scan_incomplete")
            _require_candidate_finality(ledger)

            _advance_observer(last_phase, ScanPhase.COVERAGE, observe)
            file_coverage = _file_coverage(inventory, status, reason)
            surface_coverage = _surface_coverage(ledger, status, reason)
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
            }
            contracts = build_contract_bundle(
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
            )

            observe(ScanPhase.REPORTS)
            artifacts = artifact_store.prepare_contract(
                manifest=contracts.manifest.payload,
                findings=contracts.findings.payload,
                coverage=contracts.coverage.payload,
            )
            observe(ScanPhase.FINALIZATION)
            return StandardScanOutcome(
                status,
                reason,
                inventory,
                chunks,
                ledger,
                contracts,
                artifacts,
                started_at,
                completed_at,
            )
        finally:
            if snapshot_root is not None:
                remove_snapshot(snapshot_root)


def _file_coverage(
    inventory: Inventory, status: ScanStatus, reason: str | None
) -> FileCoverageSnapshot:
    values: list[FileCoverage] = []
    for item in inventory.files:
        if item.disposition == "pending":
            if status is ScanStatus.COMPLETED:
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
    ledger: CandidateLedger, status: ScanStatus, reason: str | None
) -> CoverageSnapshot:
    candidates_by_surface: dict[RiskSurface, list[str]] = {
        surface: [] for surface in BASELINE_RISK_SURFACES
    }
    reportable: set[str] = set()
    rejected: set[str] = set()
    for candidate in ledger.candidates:
        surface = _family_surface(candidate.family_id)
        candidates_by_surface[surface].append(candidate.candidate_id)
        if candidate.is_reportable:
            reportable.add(candidate.candidate_id)
        elif candidate.validation is not None and candidate.validation.disposition in {
            ValidationDisposition.SUPPRESSED,
            ValidationDisposition.NOT_APPLICABLE,
        }:
            rejected.add(candidate.candidate_id)

    evidence = CoverageEvidence(CoverageEvidenceKind.REVIEW, "standard-scan-host-review")
    surfaces: list[SurfaceCoverage] = []
    for surface in BASELINE_RISK_SURFACES:
        references = tuple(sorted(candidates_by_surface[surface]))
        if reportable.intersection(references):
            disposition = CoverageDisposition.REPORTED
        elif rejected.intersection(references):
            disposition = CoverageDisposition.REJECTED
        else:
            disposition = CoverageDisposition.REVIEWED
        scope = "reviewed scope only" if status is ScanStatus.COMPLETED_PARTIAL else "full scope"
        surfaces.append(
            SurfaceCoverage(
                surface,
                disposition,
                evidence=(evidence,),
                candidate_refs=references if disposition is CoverageDisposition.REPORTED else (),
                reason=f"Standard Scan reviewed {scope}; terminal reason={reason or 'none'}",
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
        open_baseline_surfaces=len(surface_coverage.unresolved),
        findings_without_complete_evidence=sum(
            candidate.is_reportable and candidate.attack_path is None
            for candidate in ledger.candidates
        ),
        partial_reason_present=bool(reason and reason.strip()),
        unreviewed_scope_recorded=any(
            item.disposition in {FileDisposition.NOT_REVIEWED, FileDisposition.FAILED}
            for item in file_coverage.files
        ),
        schemas_valid=True,
        digests_valid=True,
        user_cancel_committed=False,
    )


def _require_candidate_finality(ledger: CandidateLedger) -> None:
    incomplete = [
        item.candidate_id for item in ledger.candidates if item.validation is None
    ]
    if incomplete:
        raise StandardScanError("candidate finality was not established")


def _family_surface(family_id: str) -> RiskSurface:
    return {
        "authentication-bypass": RiskSurface.AUTHENTICATION,
        "broken-access-control": RiskSurface.AUTHORIZATION,
        "sql-injection": RiskSurface.INJECTION,
        "command-injection": RiskSurface.COMMAND_EXECUTION,
        "template-injection": RiskSurface.TEMPLATE_EXPRESSION,
        "path-traversal": RiskSurface.FILE_PATH_ARCHIVE,
        "archive-extraction": RiskSurface.FILE_PATH_ARCHIVE,
        "unsafe-deserialization": RiskSurface.PARSER_DESERIALIZATION,
        "ssrf": RiskSurface.NETWORK_SSRF,
        "secret-exposure": RiskSurface.SECRETS_CRYPTOGRAPHY,
        "cryptographic-failure": RiskSurface.SECRETS_CRYPTOGRAPHY,
        "supply-chain": RiskSurface.CONFIGURATION_SUPPLY_CHAIN,
        "race-condition": RiskSurface.CONCURRENCY_RESOURCE_EXHAUSTION,
    }.get(family_id, RiskSurface.BUSINESS_LOGIC_STATE)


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
