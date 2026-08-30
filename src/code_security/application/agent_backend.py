"""LocalAgentBackend: run structured phase tasks through a JSONL agent.

Implements the ``StructuredBackend`` protocol from
:mod:`code_security.application.model_phases`, so the Standard Scan engine can
route any phase to a sandboxed local agent subprocess (design spec §3.3, §5).
Each logical ``execute`` drives one or more agent tasks through
:class:`AgentHostDriver`; retries always create a fresh task ID linked by
``parent_task_id`` because a staged submission may never be reused.
"""

from __future__ import annotations

import contextlib
import time
import uuid
from collections.abc import Callable, Mapping
from typing import Any

from code_security.adapters.agent_host import (
    AgentHostDriver,
    AgentModelTelemetry,
    AgentRunOutcome,
    AgentRunRequest,
)
from code_security.adapters.agent_protocol import (
    AgentBackendError,
    AgentCancelled,
    AgentStartFailed,
)
from code_security.adapters.model import (
    CancellationToken,
    ModelBackendError,
    ModelCallAttempt,
    ModelCallObserver,
    ModelCancelled,
    ModelContextExceeded,
    ModelExecutionAudit,
    ModelExecutionObserver,
    ModelResult,
    StructuredTask,
    build_token_counter,
)
from code_security.adapters.sqlite import ModelCallEntry, RepositoryError, SQLiteScanRepository
from code_security.application.agent_tools import AgentPhaseContext, AgentToolset
from code_security.application.model_budget import BudgetScopeRegistry
from code_security.config import AgentConfig, ModelProfile
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import ResourceTracker
from code_security.domain.models import sha256_bytes
from code_security.domain.states import ScanPhase


class LocalAgentBackendError(ModelBackendError):
    """A logical agent-backed phase call failed after all task retries."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class LocalAgentBackend:
    """Executes one structured phase call through sandboxed agent tasks."""

    def __init__(
        self,
        *,
        agent_name: str,
        agent: AgentConfig,
        profile: ModelProfile,
        driver: AgentHostDriver,
        context: AgentPhaseContext,
        resources: ResourceRegistry,
        tracker: ResourceTracker,
        scan_id: str,
        lease_id: str,
        generation: int,
        max_response_bytes: int,
        budget_scopes: BudgetScopeRegistry | None = None,
        audit: ModelExecutionObserver | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._agent_name = agent_name
        self._agent = agent
        self._profile = profile
        self._driver = driver
        self._context = context
        self._resources = resources
        self._tracker = tracker
        self._scan_id = scan_id
        self._lease_id = lease_id
        self._generation = generation
        self._budget_scopes = budget_scopes
        self._audit = audit
        self._clock = clock
        self._token_counter = build_token_counter(
            profile.tokenizer,
            max_response_bytes=max_response_bytes,
        )

    async def execute(
        self,
        task: StructuredTask,
        cancellation: CancellationToken | None = None,
        observer: ModelCallObserver | None = None,
    ) -> ModelResult:
        cancellation = cancellation or CancellationToken()
        if task.packet is None:
            raise LocalAgentBackendError(
                AgentStartFailed.code,
                f"agent task for phase {task.phase!r} lacks a structured packet",
            )
        estimated_input = await self._token_counter.count(
            canonical_bytes(task.packet).decode("utf-8")
        )
        if estimated_input + self._profile.max_output_tokens > self._profile.working_context:
            raise ModelContextExceeded(
                f"estimated input {estimated_input} + reserved completion "
                f"{self._profile.max_output_tokens} exceeds working context "
                f"{self._profile.working_context}"
            )

        started = time.monotonic()
        model_telemetry = AgentModelTelemetry()
        attempts = 0
        parent_task_id: str | None = None
        last_error: AgentBackendError | None = None
        for _ in range(self._profile.max_schema_retries + 1):
            if cancellation.cancelled:
                self._record_audit(
                    task,
                    status="cancelled",
                    error_code=ModelCancelled.code,
                    estimated_input=estimated_input,
                    outcome=None,
                    started=started,
                    attempts=attempts,
                    model_telemetry=model_telemetry,
                )
                raise ModelCancelled(cancellation.reason or "cancelled")
            attempts += 1
            task_id = f"task_{uuid.uuid4().hex}"
            try:
                if self._budget_scopes is None:
                    self._tracker.begin_agent_task()
                else:
                    self._budget_scopes.begin_agent_task(task.budget_scope)
                outcome = await self._driver.run(
                    self._run_request(
                        task,
                        task_id,
                        parent_task_id,
                        observer,
                        model_telemetry,
                    ),
                    cancellation,
                )
            except AgentCancelled as exc:
                self._record_audit(
                    task,
                    status="cancelled",
                    error_code=AgentCancelled.code,
                    estimated_input=estimated_input,
                    outcome=None,
                    started=started,
                    attempts=attempts,
                    model_telemetry=model_telemetry,
                )
                raise ModelCancelled(str(exc) or "cancelled") from exc
            except AgentBackendError as exc:
                last_error = exc
                parent_task_id = task_id
                continue
            except BaseException as exc:
                self._record_audit(
                    task,
                    status="failed",
                    error_code=str(getattr(exc, "code", type(exc).__name__)),
                    estimated_input=estimated_input,
                    outcome=None,
                    started=started,
                    attempts=attempts,
                    model_telemetry=model_telemetry,
                )
                raise
            self._record_audit(
                task,
                status="completed",
                error_code=None,
                estimated_input=estimated_input,
                outcome=outcome,
                started=started,
                attempts=attempts,
                model_telemetry=model_telemetry,
            )
            return self._result(task, estimated_input, outcome, started, attempts)
        assert last_error is not None
        self._record_audit(
            task,
            status="failed",
            error_code=last_error.code,
            estimated_input=estimated_input,
            outcome=None,
            started=started,
            attempts=attempts,
            model_telemetry=model_telemetry,
        )
        raise LocalAgentBackendError(
            last_error.code,
            f"agent phase {task.phase!r} failed after {attempts} task(s): {last_error}",
        )

    def _run_request(
        self,
        task: StructuredTask,
        task_id: str,
        parent_task_id: str | None,
        observer: ModelCallObserver | None,
        model_telemetry: AgentModelTelemetry,
    ) -> AgentRunRequest:
        assert task.packet is not None
        context = self._context
        if context.snapshot_root is None or context.chunk_index is None or context.ledger is None:
            raise AgentStartFailed("agent phase context is not initialized")
        threat_model: Mapping[str, Any] | None = (
            None if task.phase == "threat_model" else context.threat_model
        )
        toolset = AgentToolset(
            snapshot_root=context.snapshot_root,
            chunk_index=context.chunk_index,
            ledger=context.ledger,
            threat_model=threat_model,
        )
        return AgentRunRequest(
            task_id=task_id,
            scan_id=self._scan_id,
            phase=ScanPhase(task.phase),
            result_schema=task.schema_name,
            task_input=task.packet,
            agent_name=self._agent_name,
            agent=self._agent,
            profile=self._profile,
            prompt_digest=self._resources.prompt(task.prompt_name or task.phase).sha256,
            snapshot_root=context.snapshot_root,
            toolset=toolset,
            lease_id=self._lease_id,
            generation=self._generation,
            parent_task_id=parent_task_id,
            model_call_observer=observer,
            token_counter=self._token_counter,
            model_telemetry=model_telemetry,
        )

    @staticmethod
    def _result(
        task: StructuredTask,
        estimated_input: int,
        outcome: AgentRunOutcome,
        started: float,
        attempts: int,
    ) -> ModelResult:
        assert task.packet is not None
        attempt = ModelCallAttempt(
            schema_attempt=0,
            transport_attempts=attempts,
            estimated_input_tokens=estimated_input,
            request_digest=sha256_bytes(canonical_bytes(task.packet)),
            response_digest=outcome.payload_digest,
            finish_reason=None,
            usage=outcome.usage,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        return ModelResult(outcome.payload, outcome.usage, None, (attempt,))

    def _record_audit(
        self,
        task: StructuredTask,
        *,
        status: str,
        error_code: str | None,
        estimated_input: int,
        outcome: AgentRunOutcome | None,
        started: float,
        attempts: int,
        model_telemetry: AgentModelTelemetry,
    ) -> None:
        if self._audit is None:
            return
        request_count = model_telemetry.request_count
        available = request_count > 0 and model_telemetry.usage_unavailable_count == 0
        self._audit.recorded(
            ModelExecutionAudit(
                phase=task.phase,
                schema_name=task.schema_name,
                status=status,
                error_code=error_code,
                schema_attempts=attempts,
                estimated_input_tokens=estimated_input,
                request_count=request_count,
                measured_input_tokens=model_telemetry.measured_input_tokens,
                measured_output_tokens=model_telemetry.measured_output_tokens,
                usage_unavailable_count=model_telemetry.usage_unavailable_count,
                input_tokens=(model_telemetry.measured_input_tokens if available else None),
                output_tokens=(model_telemetry.measured_output_tokens if available else None),
                usage_available=available,
                request_digest=sha256_bytes(canonical_bytes(task.packet or {})),
                response_digest=outcome.payload_digest if outcome else None,
                duration_ms=int((time.monotonic() - started) * 1000),
                finish_reason=None,
            )
        )


class RepositoryModelAuditObserver:
    """Persists one redacted ``model_calls`` row per logical structured task.

    The write is fenced to the holder phase; a stale lease simply drops the
    audit row, matching the late-result semantics of the phase ledger.
    """

    def __init__(
        self,
        repository: SQLiteScanRepository,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        profile: ModelProfile,
        backend: str,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._repository = repository
        self._scan_id = scan_id
        self._lease_id = lease_id
        self._generation = generation
        self._profile = profile
        self._backend = backend
        self._clock = clock

    def recorded(self, audit: ModelExecutionAudit) -> None:
        try:
            phase = ScanPhase(audit.phase)
        except ValueError:
            return
        entry = ModelCallEntry(
            call_id=f"call_{uuid.uuid4().hex}",
            phase=phase,
            schema_name=audit.schema_name,
            provider=self._backend,
            model=self._profile.model,
            context_window=self._profile.context_window,
            working_context=self._profile.working_context,
            estimated_input_tokens=audit.estimated_input_tokens,
            request_count=audit.request_count,
            measured_input_tokens=audit.measured_input_tokens,
            measured_output_tokens=audit.measured_output_tokens,
            usage_unavailable_count=audit.usage_unavailable_count,
            usage_available=audit.usage_available,
            input_tokens=audit.input_tokens,
            output_tokens=audit.output_tokens,
            request_digest=audit.request_digest,
            status=audit.status,
            duration_seconds=audit.duration_ms / 1000.0,
            finish_reason=audit.finish_reason,
            schema_attempts=audit.schema_attempts,
            response_digest=audit.response_digest,
            error_code=audit.error_code,
        )
        # Audit loss must not kill a running scan; entry validation errors
        # (TypeError/ValueError) are programming bugs and still propagate.
        with contextlib.suppress(RepositoryError):
            self._repository.record_model_call(
                scan_id=self._scan_id,
                lease_id=self._lease_id,
                generation=self._generation,
                entry=entry,
                now=self._clock(),
            )
