"""Unit tests for LocalAgentBackend and PhaseRoutingBackend (M2 Task 8)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.agent_host import AgentRunOutcome
from code_security.adapters.agent_protocol import (
    AgentCancelled,
    AgentExited,
    AgentProtocolError,
    AgentStartFailed,
)
from code_security.adapters.chunks import ChunkIndex
from code_security.adapters.model import (
    CancellationToken,
    ModelCancelled,
    ModelUsage,
    StructuredTask,
)
from code_security.application.agent_backend import (
    LocalAgentBackend,
    LocalAgentBackendError,
)
from code_security.application.agent_tools import AgentPhaseContext
from code_security.application.candidates import CandidateLedger
from code_security.application.model_phases import (
    PhaseRoutingBackend,
    PhaseRunnerError,
    StructuredPhaseRunner,
)
from code_security.config import AgentConfig, ModelProfile, TokenizerConfig
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import ResourceBudget, ResourceTracker

SCAN_ID = "scan_1"


class FakeDriver:
    def __init__(self, results: list[Any]) -> None:
        self.results = list(results)
        self.requests: list[Any] = []

    async def run(self, request: Any, cancellation: CancellationToken) -> AgentRunOutcome:
        self.requests.append(request)
        item = self.results.pop(0)
        if isinstance(item, BaseException):
            raise item
        # AgentHostDriver updates this task-shared sink while proxying each
        # request. Mirror that boundary so LocalAgentBackend's logical audit is
        # tested against host-observed telemetry, not the JSONL completion usage.
        telemetry = request.model_telemetry
        if telemetry is not None:
            telemetry.request_count += item.request_count
            telemetry.measured_input_tokens += item.measured_input_tokens
            telemetry.measured_output_tokens += item.measured_output_tokens
            telemetry.usage_unavailable_count += item.usage_unavailable_count
        return item


class RecordingObserver:
    def __init__(self) -> None:
        self.events: list[tuple[str, Any, Any]] = []

    def started(self, estimated_input_tokens: int) -> object:
        self.events.append(("started", estimated_input_tokens, None))
        return len(self.events)

    def finished(self, reservation: object, usage: ModelUsage) -> None:
        self.events.append(("finished", reservation, usage))

    def abandoned(self, reservation: object) -> None:
        self.events.append(("abandoned", reservation, None))


class RecordingAudit:
    def __init__(self) -> None:
        self.records: list[Any] = []

    def recorded(self, audit: Any) -> None:
        self.records.append(audit)


def _outcome(payload: dict[str, Any] | None = None) -> AgentRunOutcome:
    return AgentRunOutcome(
        task_id="task_x",
        submission_id="submission_x",
        payload_digest="d" * 64,
        payload=payload if payload is not None else {"candidates": []},
        usage=ModelUsage(100, 20, True),
        denied_tool_calls=0,
        schema_rejections=0,
        request_count=1,
        measured_input_tokens=100,
        measured_output_tokens=20,
        usage_unavailable_count=0,
    )


def _task(packet: dict[str, Any] | None = None) -> StructuredTask:
    return StructuredTask(
        phase="discovery",
        schema_name="candidate-set-v1",
        schema={"type": "object"},
        system_prompt="system",
        user_prompt="prompt",
        packet={"scanId": SCAN_ID} if packet is None else packet,
    )


def _profile(max_schema_retries: int = 1) -> ModelProfile:
    return ModelProfile(
        name="agent-model",
        base_url="http://127.0.0.1:8000/v1",
        model="fake-local",
        tokenizer=TokenizerConfig(kind="conservative"),
        max_schema_retries=max_schema_retries,
    )


def _context(tmp_path: Path, *, ready: bool = True) -> AgentPhaseContext:
    context = AgentPhaseContext()
    if ready:
        context.snapshot_root = tmp_path
        context.chunk_index = ChunkIndex(chunks=(), symbols=())
        context.ledger = CandidateLedger(SCAN_ID)
        context.threat_model = {"summary": "x"}
    return context


def _backend(
    tmp_path: Path,
    driver: FakeDriver,
    *,
    tracker: ResourceTracker | None = None,
    context: AgentPhaseContext | None = None,
    audit: RecordingAudit | None = None,
    profile: ModelProfile | None = None,
) -> LocalAgentBackend:
    return LocalAgentBackend(
        agent_name="local",
        agent=AgentConfig(
            command=("true",),
            protocol="code-security-agent-jsonl/v1",
            model_profile="agent-model",
        ),
        profile=profile or _profile(),
        driver=driver,  # type: ignore[arg-type]
        context=context if context is not None else _context(tmp_path),
        resources=ResourceRegistry(),
        tracker=tracker
        or ResourceTracker(
            ResourceBudget(
                max_wall_clock_seconds=100.0,
                max_model_calls=100,
                max_agent_tasks=10,
                max_total_input_tokens=1_000_000,
            )
        ),
        scan_id=SCAN_ID,
        lease_id="lease-1",
        generation=1,
        max_response_bytes=16 * 1024 * 1024,
        audit=audit,
    )


async def test_happy_path_returns_model_result(tmp_path: Path) -> None:
    driver = FakeDriver([_outcome()])
    observer = RecordingObserver()
    audit = RecordingAudit()
    tracker = ResourceTracker(
        ResourceBudget(
            max_wall_clock_seconds=100.0,
            max_model_calls=100,
            max_agent_tasks=10,
            max_total_input_tokens=1_000_000,
        )
    )
    backend = _backend(tmp_path, driver, tracker=tracker, audit=audit)

    result = await backend.execute(_task(), CancellationToken(), observer)

    assert result.payload == {"candidates": []}
    assert result.usage.available is True
    assert result.attempts[0].transport_attempts == 1
    # The host-side per-HTTP proxy, not the logical agent task wrapper, owns
    # model-call accounting. The fake driver does not issue HTTP requests.
    assert observer.events == []
    assert tracker.snapshot().agent_tasks == 1
    assert len(audit.records) == 1
    assert audit.records[0].status == "completed"
    assert audit.records[0].phase == "discovery"
    assert audit.records[0].request_count == 1
    assert audit.records[0].measured_input_tokens == 100
    assert audit.records[0].measured_output_tokens == 20
    assert audit.records[0].usage_unavailable_count == 0
    assert audit.records[0].usage_available is True
    assert audit.records[0].input_tokens == 100
    assert audit.records[0].output_tokens == 20
    request = driver.requests[0]
    assert request.parent_task_id is None
    assert request.result_schema == "candidate-set-v1"
    assert request.task_input == {"scanId": SCAN_ID}
    assert request.model_call_observer is observer
    assert request.token_counter is not None


async def test_prompt_name_selects_digest_without_changing_public_phase(tmp_path: Path) -> None:
    driver = FakeDriver([_outcome({"observations": []})])
    backend = _backend(tmp_path, driver)
    task = StructuredTask(
        phase="discovery",
        schema_name="control-observation-set-v1",
        schema={"type": "object"},
        system_prompt="system",
        user_prompt="prompt",
        packet={"scanId": SCAN_ID},
        prompt_name="control_assessment",
        budget_scope="controls-and-finality",
    )

    await backend.execute(task, CancellationToken(), RecordingObserver())

    request = driver.requests[0]
    assert request.phase.value == "discovery"
    assert request.prompt_digest == ResourceRegistry().prompt("control_assessment").sha256
    assert task.budget_scope == "controls-and-finality"


async def test_retry_uses_fresh_task_id_with_parent_link(tmp_path: Path) -> None:
    driver = FakeDriver([AgentProtocolError("garbage line"), _outcome({"candidates": []})])
    backend = _backend(tmp_path, driver)

    result = await backend.execute(_task(), CancellationToken(), RecordingObserver())

    assert result.payload == {"candidates": []}
    assert len(driver.requests) == 2
    first, second = driver.requests
    assert first.task_id != second.task_id
    assert second.parent_task_id == first.task_id


async def test_exhausted_retries_raise_backend_error_with_code(tmp_path: Path) -> None:
    driver = FakeDriver([AgentExited("gone"), AgentProtocolError("bad")])
    audit = RecordingAudit()
    backend = _backend(tmp_path, driver, audit=audit)

    with pytest.raises(LocalAgentBackendError) as captured:
        await backend.execute(_task(), CancellationToken(), RecordingObserver())
    assert captured.value.code == "AGENT_PROTOCOL_ERROR"
    assert audit.records[-1].status == "failed"
    assert audit.records[-1].error_code == "AGENT_PROTOCOL_ERROR"


async def test_non_agent_failure_audits_requests_already_forwarded(tmp_path: Path) -> None:
    from code_security.domain.errors import BudgetExceeded

    class BudgetFailingDriver:
        async def run(self, request: Any, cancellation: CancellationToken) -> AgentRunOutcome:
            del cancellation
            telemetry = request.model_telemetry
            assert telemetry is not None
            telemetry.request_count = 1
            telemetry.usage_unavailable_count = 1
            raise BudgetExceeded(("model_calls",))

    audit = RecordingAudit()
    backend = _backend(
        tmp_path,
        BudgetFailingDriver(),  # type: ignore[arg-type]
        audit=audit,
    )

    with pytest.raises(BudgetExceeded):
        await backend.execute(_task(), CancellationToken(), RecordingObserver())

    assert len(audit.records) == 1
    recorded = audit.records[0]
    assert recorded.status == "failed"
    assert recorded.error_code == "RESOURCE_BUDGET_EXHAUSTED"
    assert recorded.request_count == 1
    assert recorded.usage_unavailable_count == 1
    assert recorded.usage_available is False
    assert recorded.input_tokens is None
    assert recorded.output_tokens is None


async def test_agent_cancel_maps_to_model_cancel(tmp_path: Path) -> None:
    driver = FakeDriver([AgentCancelled("user_cancelled")])
    observer = RecordingObserver()
    backend = _backend(tmp_path, driver)

    with pytest.raises(ModelCancelled, match="user_cancelled"):
        await backend.execute(_task(), CancellationToken(), observer)
    assert observer.events == []
    task = driver.requests[0]
    assert task.task_id.startswith("task_")
    assert task.model_call_observer is observer


async def test_uninitialized_context_fails_all_attempts(tmp_path: Path) -> None:
    driver = FakeDriver([_outcome(), _outcome()])
    backend = _backend(tmp_path, driver, context=_context(tmp_path, ready=False))

    with pytest.raises(LocalAgentBackendError) as captured:
        await backend.execute(_task(), CancellationToken(), RecordingObserver())
    assert captured.value.code == AgentStartFailed.code
    assert driver.requests == []  # context check happens before any spawn


async def test_missing_packet_is_an_explicit_error(tmp_path: Path) -> None:
    backend = _backend(tmp_path, FakeDriver([]))
    task = _task()
    task = StructuredTask(
        phase=task.phase,
        schema_name=task.schema_name,
        schema=task.schema,
        system_prompt=task.system_prompt,
        user_prompt=task.user_prompt,
        packet=None,
    )
    with pytest.raises(LocalAgentBackendError) as captured:
        await backend.execute(task, CancellationToken(), RecordingObserver())
    assert captured.value.code == AgentStartFailed.code


async def test_agent_task_budget_is_enforced(tmp_path: Path) -> None:
    from code_security.domain.errors import BudgetExceeded

    tracker = ResourceTracker(
        ResourceBudget(
            max_wall_clock_seconds=100.0,
            max_model_calls=100,
            max_agent_tasks=1,
            max_total_input_tokens=1_000_000,
        )
    )
    driver = FakeDriver([AgentExited("gone"), AgentExited("gone")])
    backend = _backend(tmp_path, driver, tracker=tracker)

    with pytest.raises(BudgetExceeded):
        await backend.execute(_task(), CancellationToken(), RecordingObserver())
    assert len(driver.requests) == 1  # the retry was blocked by the budget


def test_phase_routing_backend_dispatches_by_phase() -> None:
    class Stub:
        def __init__(self, marker: str) -> None:
            self.marker = marker
            self.seen: list[str] = []

        async def execute(self, task: Any, cancellation: Any = None, observer: Any = None) -> str:
            self.seen.append(task.phase)
            return self.marker

    discovery = Stub("d")
    validation = Stub("v")
    router = PhaseRoutingBackend({"discovery": discovery, "validation": validation})  # type: ignore[dict-item]

    import asyncio

    async def check() -> None:
        assert await router.execute(_task()) == "d"
        other = StructuredTask(
            phase="validation",
            schema_name="validation-set-v1",
            schema={},
            system_prompt="",
            user_prompt="",
            packet={},
        )
        assert await router.execute(other) == "v"
        unknown = StructuredTask(
            phase="attack_path",
            schema_name="attack-path-set-v1",
            schema={},
            system_prompt="",
            user_prompt="",
            packet={},
        )
        with pytest.raises(PhaseRunnerError, match="no backend configured"):
            await router.execute(unknown)

    asyncio.run(check())


def test_origin_source_id_uses_per_phase_labels() -> None:
    runner = StructuredPhaseRunner(
        PhaseRoutingBackend({}),
        _profile(),
        origin_labels={"discovery": "agent"},
        phase_profile_digests={"discovery": "f" * 64},
    )
    structured = runner.origin_source_id("validation")
    agent = runner.origin_source_id("discovery")
    assert structured.startswith("structured:")
    assert agent.startswith(f"agent:{'f' * 64}:")
    assert agent.endswith(":discovery-v1")
