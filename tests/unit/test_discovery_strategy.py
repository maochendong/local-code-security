from __future__ import annotations

from pathlib import Path

import pytest

from code_security.adapters.chunks import ReviewBatch, build_chunk_index
from code_security.adapters.inventory import build_inventory
from code_security.adapters.model import CancellationToken, ModelBackendError, ModelCancelled
from code_security.application.candidates import CandidateLedger, CandidateRecord
from code_security.application.discovery import (
    DiscoveryBatchResult,
    DiscoveryContext,
    SerialDeepDiscoveryStrategy,
    StandardDiscoveryStrategy,
)
from code_security.domain import (
    FIXED_DEEP_FOCUSES,
    CandidateObservation,
    DeepScanPolicy,
    DeepStopReason,
    OriginKind,
    ResourceBudget,
    ResourceTracker,
    TokenUsage,
    WeakCandidateIdentity,
    candidate_identity_key,
)
from code_security.domain.models import sha256_text


class _PhaseRunner:
    def __init__(self, results: list[DiscoveryBatchResult]) -> None:
        self.results = list(results)
        self.calls: list[dict[str, object]] = []

    async def discover(self, **kwargs: object) -> DiscoveryBatchResult:
        self.calls.append(kwargs)
        return self.results.pop(0)


class _FailingPhaseRunner(_PhaseRunner):
    async def discover(self, **kwargs: object) -> DiscoveryBatchResult:
        self.calls.append(kwargs)
        raise ModelBackendError("backend unavailable")


class _CancellingPhaseRunner(_PhaseRunner):
    async def discover(self, **kwargs: object) -> DiscoveryBatchResult:
        self.calls.append(kwargs)
        raise ModelCancelled("user requested cancellation")


class _BudgetPhaseRunner(_PhaseRunner):
    def __init__(self, dimension: str) -> None:
        super().__init__([])
        self.dimension = dimension
        self.clock = _ManualClock()
        self.tracker = ResourceTracker(
            ResourceBudget(
                max_wall_clock_seconds=10,
                max_model_calls=2 if dimension == "model_calls" else 100,
                max_agent_tasks=2 if dimension == "agent_tasks" else 100,
                max_total_input_tokens=(
                    2 if dimension == "total_input_tokens" else 100
                ),
            ),
            self.clock,
        )
        self.work_started = 0

    async def discover(self, **kwargs: object) -> DiscoveryBatchResult:
        self.calls.append(kwargs)
        if self.dimension == "wall_clock" and self.work_started == 2:
            self.clock.value = 10
        if self.dimension == "agent_tasks":
            self.tracker.begin_agent_task()
        else:
            reservation = self.tracker.begin_model_call(1)
            self.tracker.finish_model_call(reservation, TokenUsage.measured(1))
        # Crossing this line represents spawning an Agent or issuing model I/O.
        # Budget admission above must reject the third unit before that happens.
        self.work_started += 1
        return DiscoveryBatchResult(0, 0, 0)


class _ManualClock:
    value = 0.0

    def monotonic(self) -> float:
        return self.value


def _context(
    tmp_path: Path,
    runner: _PhaseRunner,
    *,
    on_batch_complete=None,  # type: ignore[no-untyped-def]
    pass_ledger=None,  # type: ignore[no-untyped-def]
) -> DiscoveryContext:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("print('a')\n", encoding="utf-8")
    (repo / "b.py").write_text("print('b')\n", encoding="utf-8")
    inventory = build_inventory(repo)
    chunks = build_chunk_index(repo, inventory)
    batches = tuple(
        ReviewBatch(f"batch-{index}", (chunk,), chunk.estimated_tokens)
        for index, chunk in enumerate(chunks.chunks)
    )
    values = dict(
        scan_id="scan-1",
        inventory=inventory,
        chunks=chunks,
        batches=batches,
        snapshot_root=repo,
        threat_model={"summary": "test"},
        ledger=CandidateLedger("scan-1"),
        cancellation=CancellationToken(),
        phases=runner,
    )
    if on_batch_complete is not None:
        values["on_batch_complete"] = on_batch_complete
    if pass_ledger is not None:
        values["pass_ledger"] = pass_ledger
        values["discovery_prompt_digest"] = "d" * 64
    return DiscoveryContext(**values)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_standard_strategy_runs_one_pass_and_aggregates_host_counts(
    tmp_path: Path,
) -> None:
    runner = _PhaseRunner(
        [
            DiscoveryBatchResult(1, 2, 3),
            DiscoveryBatchResult(4, 5, 6),
        ]
    )
    observed: list[DiscoveryBatchResult] = []
    context = _context(tmp_path, runner, on_batch_complete=observed.append)

    summary = await StandardDiscoveryStrategy().run(context)

    assert summary.mode == "standard"
    assert summary.new_candidates == 5
    assert summary.duplicate_candidates == 7
    assert summary.rejected_candidates == 9
    assert summary.stop_reason is None
    assert summary.completed_full_passes == 1
    assert len(summary.passes) == 1
    assert observed == [DiscoveryBatchResult(1, 2, 3), DiscoveryBatchResult(4, 5, 6)]
    assert [call["pass_id"] for call in runner.calls] == [
        "standard-pass-1",
        "standard-pass-1",
    ]
    assert [call["task_id"] for call in runner.calls] == [
        "standard-pass-0001-batch-0000",
        "standard-pass-0001-batch-0001",
    ]


@pytest.mark.asyncio
async def test_deep_strategy_runs_fixed_then_adaptive_passes_until_saturated(
    tmp_path: Path,
) -> None:
    # Two review batches per pass. A new stable key in fixed pass seven resets
    # saturation, requiring three deterministic adaptive no-new passes.
    results = [DiscoveryBatchResult(0, 0, 0) for _ in range(20)]
    results[12] = DiscoveryBatchResult(1, 0, 0)
    runner = _PhaseRunner(results)
    context = _context(tmp_path, runner)

    summary = await SerialDeepDiscoveryStrategy(DeepScanPolicy()).run(context)

    assert summary.mode == "deep"
    assert summary.stop_reason is DeepStopReason.SATURATED
    assert summary.new_candidates == 1
    assert len(summary.passes) == 10
    assert [item.focus.focus_id for item in summary.passes if item.focus] == [
        *(item.focus_id for item in FIXED_DEEP_FOCUSES),
        "adaptive:authentication",
        "adaptive:authorization",
        "adaptive:tenant-isolation",
    ]
    assert [call["pass_index"] for call in runner.calls] == [
        index for index in range(1, 11) for _ in range(2)
    ]
    assert all(call["focus"] is not None for call in runner.calls)


@pytest.mark.asyncio
async def test_default_adaptive_evidence_prioritizes_host_candidate_taxonomy(
    tmp_path: Path,
) -> None:
    results = [DiscoveryBatchResult(0, 0, 0) for _ in range(20)]
    results[12] = DiscoveryBatchResult(1, 0, 0)
    runner = _PhaseRunner(results)
    context = _context(tmp_path, runner)
    identity = WeakCandidateIdentity(
        OriginKind.STRUCTURED_MODEL,
        "structured:test:discovery-v1",
        "ssrf",
        "a.py",
        sha256_text("ssrf-anchor"),
        "request",
    )
    candidate = CandidateRecord(
        candidate_id="candidate-ssrf",
        identity=identity,
        identity_key=candidate_identity_key(identity, scan_id="scan-1"),
        title="SSRF",
        family_id="ssrf",
        cwe=("CWE-918",),
        source_boundary_kind="http-url",
        control_kind="url-allowlist",
        sink_kind="http-request",
        instance_discriminator="request",
        attacker_input="URL",
        broken_control="allowlist missing",
        impact="internal network access",
        locations=(),
    )
    context.ledger.add(
        candidate,
        CandidateObservation(
            OriginKind.STRUCTURED_MODEL,
            "structured:test:discovery-v1",
            sha256_text("ssrf-anchor"),
        ),
    )

    summary = await SerialDeepDiscoveryStrategy().run(context)

    assert summary.stop_reason is DeepStopReason.SATURATED
    assert [item.focus.focus_id for item in summary.passes[7:] if item.focus] == [
        "adaptive:network-ssrf",
        "adaptive:network-ssrf",
        "adaptive:network-ssrf",
    ]


@pytest.mark.asyncio
async def test_deep_strategy_stops_after_consecutive_pass_errors(tmp_path: Path) -> None:
    runner = _FailingPhaseRunner([])
    pass_ledger = _AuthoritativePassLedger()

    summary = await SerialDeepDiscoveryStrategy(
        DeepScanPolicy(stop_after_consecutive_errors=2)
    ).run(_context(tmp_path, runner, pass_ledger=pass_ledger))

    assert summary.stop_reason is DeepStopReason.CONSECUTIVE_ERRORS
    assert [item.status for item in summary.passes] == ["failed", "failed"]
    assert [item.error_code for item in summary.passes] == ["MODEL_ERROR", "MODEL_ERROR"]
    assert summary.partial_reason == "deep_discovery_consecutive_errors"
    assert len(pass_ledger.failed) == 2
    assert pass_ledger.failed[-1]["stop_reason"] == "consecutive_errors"


@pytest.mark.asyncio
async def test_deep_strategy_closes_the_running_pass_then_reraises_cancellation(
    tmp_path: Path,
) -> None:
    runner = _CancellingPhaseRunner([])
    pass_ledger = _AuthoritativePassLedger()

    with pytest.raises(ModelCancelled, match="user requested cancellation"):
        await SerialDeepDiscoveryStrategy().run(
            _context(tmp_path, runner, pass_ledger=pass_ledger)
        )

    assert len(pass_ledger.started) == 1
    assert pass_ledger.failed == [
        {
            "pass_id": "scan-1:deep-pass-0001",
            "error_code": "MODEL_CANCELLED",
            "new_candidates": 0,
            "stop_reason": None,
        }
    ]
    assert pass_ledger.stopped == []


class _AuthoritativePassLedger:
    def __init__(self) -> None:
        self.started: list[dict[str, object]] = []
        self.completed: list[dict[str, object]] = []
        self.failed: list[dict[str, object]] = []
        self.stopped: list[dict[str, object]] = []

    def begin_scan_pass(self, **values: object) -> None:
        self.started.append(values)

    def authoritative_new_candidates(
        self, *, pass_id: str, observed_new_candidates: int
    ) -> int:
        del pass_id, observed_new_candidates
        return 0

    def complete_scan_pass(self, **values: object) -> int:
        self.completed.append(values)
        return int(values["new_candidates"])

    def fail_scan_pass(self, **values: object) -> int:
        self.failed.append(values)
        return int(values["new_candidates"])

    def stop_scan_pass(self, **values: object) -> int:
        self.stopped.append(values)
        return int(values["new_candidates"])


@pytest.mark.asyncio
async def test_deep_controller_uses_persisted_candidate_delta_and_records_pass_metadata(
    tmp_path: Path,
) -> None:
    # The model-facing batches claim new output, but only the durable candidate
    # ledger may decide whether a stable key was truly new.
    runner = _PhaseRunner([DiscoveryBatchResult(1, 0, 0) for _ in range(14)])
    pass_ledger = _AuthoritativePassLedger()

    summary = await SerialDeepDiscoveryStrategy().run(
        _context(tmp_path, runner, pass_ledger=pass_ledger)
    )

    assert summary.stop_reason is DeepStopReason.SATURATED
    assert summary.new_candidates == 0
    assert len(pass_ledger.started) == 7
    first = pass_ledger.started[0]
    assert first["focus"] == "deep-broad-review"
    assert first["input_size"] > 0
    assert first["prompt_digest"] == "d" * 64
    assert pass_ledger.completed[-1]["stop_reason"] == "saturated"


@pytest.mark.asyncio
async def test_deep_pass_cap_is_persisted_on_the_terminal_completed_pass(
    tmp_path: Path,
) -> None:
    runner = _PhaseRunner([DiscoveryBatchResult(0, 0, 0) for _ in range(14)])
    pass_ledger = _AuthoritativePassLedger()

    summary = await SerialDeepDiscoveryStrategy(
        DeepScanPolicy(stop_after_no_new=99, max_discovery_passes=7)
    ).run(_context(tmp_path, runner, pass_ledger=pass_ledger))

    assert summary.stop_reason is DeepStopReason.CAPPED
    assert summary.partial_reason == "deep_discovery_capped"
    assert pass_ledger.completed[-1]["stop_reason"] == "capped"


@pytest.mark.parametrize(
    "dimension",
    ("wall_clock", "model_calls", "agent_tasks", "total_input_tokens"),
)
@pytest.mark.asyncio
async def test_deep_budget_stop_preserves_completed_passes_and_starts_no_more_work(
    tmp_path: Path, dimension: str
) -> None:
    runner = _BudgetPhaseRunner(dimension)
    pass_ledger = _AuthoritativePassLedger()

    summary = await SerialDeepDiscoveryStrategy().run(
        _context(tmp_path, runner, pass_ledger=pass_ledger)
    )

    assert summary.stop_reason is DeepStopReason.BUDGET_EXHAUSTED
    assert summary.partial_reason == "deep_discovery_budget_exhausted"
    assert summary.completed_full_passes == 1
    assert [item.status for item in summary.passes] == [
        "completed",
        "budget_stopped",
    ]
    assert len(runner.calls) == 3
    assert runner.work_started == 2
    assert pass_ledger.stopped == [
        {
            "pass_id": "scan-1:deep-pass-0002",
            "reason": "budget_exhausted",
            "new_candidates": 0,
            "budget_diagnostics": summary.passes[-1].budget_diagnostics,
        }
    ]
    diagnostics = summary.passes[-1].budget_diagnostics
    assert diagnostics is not None
    assert diagnostics["dimensions"] == [dimension]
    assert diagnostics["usage"]["wallClockSeconds"]["limit"] == 10
    assert diagnostics["usage"]["modelCalls"]["limit"] == (
        2 if dimension == "model_calls" else 100
    )
    assert diagnostics["usage"]["agentTasks"]["limit"] == (
        2 if dimension == "agent_tasks" else 100
    )
    assert diagnostics["usage"]["totalInputTokens"]["limit"] == (
        2 if dimension == "total_input_tokens" else 100
    )
    public_pass = summary.public_dict()["passes"][-1]
    assert public_pass["budget"] == diagnostics
