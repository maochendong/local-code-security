from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from code_security.adapters.chunks import ChunkIndex, ReviewBatch
from code_security.adapters.inventory import Inventory
from code_security.adapters.model import (
    CancellationToken,
    ModelBackendError,
    ModelCancelled,
)
from code_security.application.candidates import (
    CandidateLedger,
    CandidateLimitReached,
    ValidationDisposition,
)
from code_security.application.scan_ledger import NullScanLedgerSink, ScanLedgerSink
from code_security.domain import (
    DeepFocus,
    DeepPassController,
    DeepPassDirective,
    DeepScanPolicy,
    DeepStopDecision,
    DeepStopReason,
    RiskSurface,
)
from code_security.domain.errors import BudgetExceeded

ScanMode = Literal["standard", "deep"]


class DiscoveryPassError(RuntimeError):
    """A recoverable Deep discovery pass failure."""

    code = "DISCOVERY_PASS_ERROR"


@dataclass(frozen=True, slots=True)
class DiscoveryBatchResult:
    new_candidates: int
    duplicate_candidates: int
    rejected_candidates: int

    def __post_init__(self) -> None:
        for name in (
            "new_candidates",
            "duplicate_candidates",
            "rejected_candidates",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")


@dataclass(frozen=True, slots=True)
class DiscoveryPassSummary:
    pass_id: str
    pass_index: int
    focus: DeepFocus | None
    status: Literal["completed", "failed", "budget_stopped"]
    new_candidates: int
    duplicate_candidates: int
    rejected_candidates: int
    completed_batches: int
    error_code: str | None = None
    budget_diagnostics: Mapping[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class DiscoverySummary:
    mode: ScanMode
    passes: tuple[DiscoveryPassSummary, ...]
    stop_reason: DeepStopReason | None = None

    @property
    def new_candidates(self) -> int:
        return sum(item.new_candidates for item in self.passes)

    @property
    def duplicate_candidates(self) -> int:
        return sum(item.duplicate_candidates for item in self.passes)

    @property
    def rejected_candidates(self) -> int:
        return sum(item.rejected_candidates for item in self.passes)

    @property
    def completed_full_passes(self) -> int:
        return sum(item.status == "completed" for item in self.passes)

    @property
    def partial_reason(self) -> str | None:
        if self.stop_reason in {
            DeepStopReason.CAPPED,
            DeepStopReason.CONSECUTIVE_ERRORS,
            DeepStopReason.BUDGET_EXHAUSTED,
        }:
            return f"deep_discovery_{self.stop_reason.value}"
        return None

    def public_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "stopReason": self.stop_reason.value if self.stop_reason else None,
            "newCandidates": self.new_candidates,
            "duplicateCandidates": self.duplicate_candidates,
            "rejectedCandidates": self.rejected_candidates,
            "passes": [
                {
                    "passId": item.pass_id,
                    "passIndex": item.pass_index,
                    "focusId": item.focus.focus_id if item.focus else None,
                    "surfaceIds": (
                        [surface.value for surface in item.focus.surface_ids]
                        if item.focus
                        else []
                    ),
                    "status": item.status,
                    "newCandidates": item.new_candidates,
                    "duplicateCandidates": item.duplicate_candidates,
                    "rejectedCandidates": item.rejected_candidates,
                    "completedBatches": item.completed_batches,
                    "errorCode": item.error_code,
                    "budget": (
                        dict(item.budget_diagnostics)
                        if item.budget_diagnostics is not None
                        else None
                    ),
                }
                for item in self.passes
            ],
        }


class DiscoveryPhaseRunner(Protocol):
    async def discover(
        self,
        *,
        scan_id: str,
        inventory: Inventory,
        chunks: ChunkIndex,
        batch: ReviewBatch,
        snapshot_root: Path,
        threat_model: Mapping[str, Any],
        ledger: CandidateLedger,
        cancellation: CancellationToken,
        task_id: str,
        pass_id: str,
        pass_index: int,
        focus: DeepFocus | None,
    ) -> DiscoveryBatchResult: ...


def _ignore_batch(_result: DiscoveryBatchResult) -> None:
    return None


async def _ignore_ledger_change() -> None:
    return None


@dataclass(frozen=True, slots=True)
class DiscoveryContext:
    scan_id: str
    inventory: Inventory
    chunks: ChunkIndex
    batches: Sequence[ReviewBatch]
    snapshot_root: Path
    threat_model: Mapping[str, Any]
    ledger: CandidateLedger
    cancellation: CancellationToken
    phases: DiscoveryPhaseRunner
    on_batch_complete: Callable[[DiscoveryBatchResult], None] = field(
        default=_ignore_batch
    )
    on_ledger_change: Callable[[], Awaitable[None]] = field(
        default=_ignore_ledger_change
    )
    pass_ledger: ScanLedgerSink = field(default_factory=NullScanLedgerSink)
    discovery_prompt_digest: str | None = None


@dataclass(frozen=True, slots=True)
class AdaptiveEvidence:
    needs_follow_up: tuple[RiskSurface | str, ...] = ()
    deferred: tuple[RiskSurface | str, ...] = ()
    unreviewed: tuple[RiskSurface | str, ...] = ()


class DiscoveryStrategy(Protocol):
    mode: ScanMode

    async def run(self, context: DiscoveryContext) -> DiscoverySummary: ...


class StandardDiscoveryStrategy:
    mode: ScanMode = "standard"

    async def run(self, context: DiscoveryContext) -> DiscoverySummary:
        pass_id = "standard-pass-1"
        results: list[DiscoveryBatchResult] = []
        for index, batch in enumerate(context.batches):
            _raise_if_cancelled(context.cancellation)
            try:
                result = await context.phases.discover(
                    scan_id=context.scan_id,
                    inventory=context.inventory,
                    chunks=context.chunks,
                    batch=batch,
                    snapshot_root=context.snapshot_root,
                    threat_model=context.threat_model,
                    ledger=context.ledger,
                    cancellation=context.cancellation,
                    task_id=f"standard-pass-0001-batch-{index:04d}",
                    pass_id=pass_id,
                    pass_index=1,
                    focus=None,
                )
            finally:
                await context.on_ledger_change()
            results.append(result)
            context.on_batch_complete(result)
        return DiscoverySummary(
            mode=self.mode,
            passes=(
                DiscoveryPassSummary(
                    pass_id=pass_id,
                    pass_index=1,
                    focus=None,
                    status="completed",
                    new_candidates=sum(item.new_candidates for item in results),
                    duplicate_candidates=sum(
                        item.duplicate_candidates for item in results
                    ),
                    rejected_candidates=sum(item.rejected_candidates for item in results),
                    completed_batches=len(results),
                ),
            ),
        )


AdaptiveEvidenceProvider = Callable[
    [DiscoveryContext, Sequence[DiscoveryPassSummary]], AdaptiveEvidence
]


def candidate_risk_surface(family_id: str) -> RiskSurface:
    """Map a canonical candidate family into the fixed host taxonomy."""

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


def host_adaptive_evidence(
    context: DiscoveryContext,
    passes: Sequence[DiscoveryPassSummary],
) -> AdaptiveEvidence:
    """Derive adaptive focus evidence only from host-owned canonical state."""

    needs_follow_up: set[RiskSurface] = set()
    deferred: set[RiskSurface] = set()
    unreviewed: set[RiskSurface] = set()
    for candidate in context.ledger.candidates:
        surface = candidate_risk_surface(candidate.family_id)
        validation = candidate.validation
        if validation is None:
            needs_follow_up.add(surface)
        elif validation.disposition is ValidationDisposition.DEFERRED:
            deferred.add(surface)
        elif (
            validation.disposition is ValidationDisposition.REPORTABLE
            and candidate.attack_path is None
        ):
            needs_follow_up.add(surface)
    for item in passes:
        if item.status == "failed" and item.focus is not None:
            unreviewed.update(item.focus.surface_ids)
    return AdaptiveEvidence(
        needs_follow_up=_ordered_surfaces(needs_follow_up),
        deferred=_ordered_surfaces(deferred),
        unreviewed=_ordered_surfaces(unreviewed),
    )


def _ordered_surfaces(values: set[RiskSurface]) -> tuple[RiskSurface, ...]:
    return tuple(surface for surface in RiskSurface if surface in values)


class SerialDeepDiscoveryStrategy:
    mode: ScanMode = "deep"

    def __init__(
        self,
        policy: DeepScanPolicy | None = None,
        *,
        adaptive_evidence: AdaptiveEvidenceProvider | None = None,
    ) -> None:
        self.policy = policy or DeepScanPolicy()
        self._adaptive_evidence = adaptive_evidence or host_adaptive_evidence

    async def run(self, context: DiscoveryContext) -> DiscoverySummary:
        controller = DeepPassController(self.policy)
        passes: list[DiscoveryPassSummary] = []
        while True:
            evidence = self._adaptive_evidence(context, passes)
            decision = controller.start_next(
                needs_follow_up=evidence.needs_follow_up,
                deferred=evidence.deferred,
                unreviewed=evidence.unreviewed,
            )
            if isinstance(decision, DeepStopDecision):
                return DiscoverySummary(self.mode, tuple(passes), decision.reason)
            directive = decision
            # ``scan_passes.pass_id`` is an opaque, globally unique ledger key;
            # include the scan identity so independent scans can both own pass 1.
            pass_id = f"{context.scan_id}:deep-pass-{directive.pass_index:04d}"
            await asyncio.to_thread(
                context.pass_ledger.begin_scan_pass,
                pass_id=pass_id,
                pass_index=directive.pass_index,
                focus=directive.focus.focus_id,
                input_size=sum(batch.estimated_tokens for batch in context.batches),
                prompt_digest=context.discovery_prompt_digest,
            )
            results: list[DiscoveryBatchResult] = []
            try:
                for batch_index, batch in enumerate(context.batches):
                    _raise_if_cancelled(context.cancellation)
                    try:
                        result = await context.phases.discover(
                            scan_id=context.scan_id,
                            inventory=context.inventory,
                            chunks=context.chunks,
                            batch=batch,
                            snapshot_root=context.snapshot_root,
                            threat_model=context.threat_model,
                            ledger=context.ledger,
                            cancellation=context.cancellation,
                            task_id=(
                                f"deep-pass-{directive.pass_index:04d}-"
                                f"batch-{batch_index:04d}"
                            ),
                            pass_id=pass_id,
                            pass_index=directive.pass_index,
                            focus=directive.focus,
                        )
                    finally:
                        await context.on_ledger_change()
                    results.append(result)
                    context.on_batch_complete(result)
            except ModelCancelled as exc:
                authoritative_new = await asyncio.to_thread(
                    _authoritative_new,
                    context,
                    pass_id=pass_id,
                    results=results,
                )
                persisted_new = await asyncio.to_thread(
                    context.pass_ledger.fail_scan_pass,
                    pass_id=pass_id,
                    error_code=_error_code(exc),
                    new_candidates=authoritative_new,
                    stop_reason=None,
                )
                _require_matching_count(persisted_new, authoritative_new)
                raise
            except CandidateLimitReached as exc:
                authoritative_new = await asyncio.to_thread(
                    _authoritative_new,
                    context,
                    pass_id=pass_id,
                    results=results,
                )
                persisted_new = await asyncio.to_thread(
                    context.pass_ledger.fail_scan_pass,
                    pass_id=pass_id,
                    error_code=exc.code,
                    new_candidates=authoritative_new,
                    stop_reason=exc.code,
                    count_error=False,
                )
                _require_matching_count(persisted_new, authoritative_new)
                raise
            except BudgetExceeded as exc:
                authoritative_new = await asyncio.to_thread(
                    _authoritative_new,
                    context,
                    pass_id=pass_id,
                    results=results,
                )
                state = controller.stop(directive)
                budget_diagnostics = _budget_diagnostics(exc)
                persisted_new = await asyncio.to_thread(
                    context.pass_ledger.stop_scan_pass,
                    pass_id=pass_id,
                    reason=DeepStopReason.BUDGET_EXHAUSTED.value,
                    new_candidates=authoritative_new,
                    budget_diagnostics=budget_diagnostics,
                )
                _require_matching_count(persisted_new, authoritative_new)
                passes.append(
                    _pass_summary(
                        directive,
                        pass_id,
                        results,
                        status="budget_stopped",
                        error_code=str(exc.code),
                        new_candidates=authoritative_new,
                        budget_diagnostics=budget_diagnostics,
                    )
                )
            except (DiscoveryPassError, ModelBackendError) as exc:
                authoritative_new = await asyncio.to_thread(
                    _authoritative_new,
                    context,
                    pass_id=pass_id,
                    results=results,
                )
                state = controller.fail(directive, error_code=_error_code(exc))
                persisted_new = await asyncio.to_thread(
                    context.pass_ledger.fail_scan_pass,
                    pass_id=pass_id,
                    error_code=_error_code(exc),
                    new_candidates=authoritative_new,
                    stop_reason=(
                        state.stop_reason.value if state.stop_reason else None
                    ),
                )
                _require_matching_count(persisted_new, authoritative_new)
                passes.append(
                    _pass_summary(
                        directive,
                        pass_id,
                        results,
                        status="failed",
                        error_code=_error_code(exc),
                        new_candidates=authoritative_new,
                    )
                )
            else:
                authoritative_new = await asyncio.to_thread(
                    _authoritative_new,
                    context,
                    pass_id=pass_id,
                    results=results,
                )
                state = controller.complete(
                    directive,
                    new_candidates=authoritative_new,
                )
                persisted_new = await asyncio.to_thread(
                    context.pass_ledger.complete_scan_pass,
                    pass_id=pass_id,
                    new_candidates=authoritative_new,
                    stop_reason=(
                        state.stop_reason.value if state.stop_reason else None
                    ),
                )
                _require_matching_count(persisted_new, authoritative_new)
                passes.append(
                    _pass_summary(
                        directive,
                        pass_id,
                        results,
                        status="completed",
                        new_candidates=authoritative_new,
                    )
                )
            if state.stop_reason is not None:
                return DiscoverySummary(self.mode, tuple(passes), state.stop_reason)


def _pass_summary(
    directive: DeepPassDirective,
    pass_id: str,
    results: Sequence[DiscoveryBatchResult],
    *,
    status: Literal["completed", "failed", "budget_stopped"],
    error_code: str | None = None,
    new_candidates: int | None = None,
    budget_diagnostics: Mapping[str, Any] | None = None,
) -> DiscoveryPassSummary:
    return DiscoveryPassSummary(
        pass_id=pass_id,
        pass_index=directive.pass_index,
        focus=directive.focus,
        status=status,
        new_candidates=(
            sum(item.new_candidates for item in results)
            if new_candidates is None
            else new_candidates
        ),
        duplicate_candidates=sum(item.duplicate_candidates for item in results),
        rejected_candidates=sum(item.rejected_candidates for item in results),
        completed_batches=len(results),
        error_code=error_code,
        budget_diagnostics=budget_diagnostics,
    )


def _authoritative_new(
    context: DiscoveryContext,
    *,
    pass_id: str,
    results: Sequence[DiscoveryBatchResult],
) -> int:
    return context.pass_ledger.authoritative_new_candidates(
        pass_id=pass_id,
        observed_new_candidates=sum(item.new_candidates for item in results),
    )


def _require_matching_count(persisted: int, expected: int) -> None:
    if persisted != expected:
        raise DiscoveryPassError("pass ledger returned a conflicting candidate count")


def _error_code(error: BaseException) -> str:
    value = getattr(error, "code", type(error).__name__)
    return str(value).strip() or type(error).__name__


def _budget_diagnostics(error: BudgetExceeded) -> Mapping[str, Any]:
    value = error.details.get("budget")
    if isinstance(value, Mapping):
        return dict(value)
    return {
        "dimensions": list(error.dimensions),
        "usage": None,
    }


def _raise_if_cancelled(cancellation: CancellationToken) -> None:
    if cancellation.cancelled:
        raise ModelCancelled(cancellation.reason or "cancelled")
