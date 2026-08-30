from __future__ import annotations

from typing import Protocol

from code_security.adapters.model import (
    CancellationToken,
    ModelCallObserver,
    ModelResult,
    ModelUsage,
    StructuredTask,
)
from code_security.domain import ResourceTracker, TokenUsage
from code_security.domain.budget import ResourceCapacityHold, ResourceCapacityRequest


class _StructuredBackend(Protocol):
    async def execute(
        self,
        task: StructuredTask,
        cancellation: CancellationToken | None = None,
        observer: ModelCallObserver | None = None,
    ) -> ModelResult: ...


class ResourceBudgetObserver:
    """Bridges model schema attempts to the scan-level deterministic budget."""

    def __init__(
        self,
        tracker: ResourceTracker,
        hold: ResourceCapacityHold | None = None,
    ) -> None:
        self.tracker = tracker
        self.hold = hold

    def started(self, estimated_input_tokens: int) -> object:
        if self.hold is not None:
            return self.hold.begin_model_call(estimated_input_tokens)
        return self.tracker.begin_model_call(estimated_input_tokens)

    def finished(self, reservation: object, usage: ModelUsage) -> None:
        identifier = _reservation_id(reservation)
        measured = usage.input_tokens if usage.available else None
        usage_value = TokenUsage(measured)
        if self.hold is not None:
            self.hold.finish_model_call(identifier, usage_value)
            return
        self.tracker.finish_model_call(identifier, usage_value)

    def abandoned(self, reservation: object) -> None:
        identifier = _reservation_id(reservation)
        if self.hold is not None:
            self.hold.abandon_model_call(identifier)
            return
        self.tracker.abandon_model_call(identifier)


class BudgetScopeRegistry:
    """Bind structured task scopes to tracker-owned future-capacity holds."""

    def __init__(self, tracker: ResourceTracker) -> None:
        self.tracker = tracker
        self._holds: dict[str, ResourceCapacityHold] = {}
        self._default_observer = ResourceBudgetObserver(tracker)

    def reserve(
        self,
        scope: str,
        request: ResourceCapacityRequest,
    ) -> ResourceCapacityHold:
        if scope == "default":
            raise ValueError("default budget scope cannot own a capacity hold")
        if scope in self._holds:
            raise ValueError(f"budget scope already has a capacity hold: {scope}")
        hold = self.tracker.reserve_capacity(scope, request)
        self._holds[scope] = hold
        return hold

    def observer_for(self, scope: str) -> ResourceBudgetObserver:
        if scope == "default":
            return self._default_observer
        try:
            hold = self._holds[scope]
        except KeyError as exc:
            raise ValueError(f"budget scope has no active capacity hold: {scope}") from exc
        return ResourceBudgetObserver(self.tracker, hold)

    def begin_agent_task(self, scope: str) -> None:
        if scope == "default":
            self.tracker.begin_agent_task()
            return
        try:
            hold = self._holds[scope]
        except KeyError as exc:
            raise ValueError(f"budget scope has no active capacity hold: {scope}") from exc
        hold.begin_agent_task()

    def release(self, scope: str) -> None:
        try:
            hold = self._holds[scope]
        except KeyError as exc:
            raise ValueError(f"budget scope has no active capacity hold: {scope}") from exc
        hold.release()
        self._holds.pop(scope)


class BudgetScopedBackend:
    """Select the authoritative HTTP observer from ``StructuredTask.budget_scope``."""

    def __init__(self, backend: _StructuredBackend, scopes: BudgetScopeRegistry) -> None:
        self._backend = backend
        self._scopes = scopes

    async def execute(
        self,
        task: StructuredTask,
        cancellation: CancellationToken | None = None,
        observer: ModelCallObserver | None = None,
    ) -> ModelResult:
        del observer
        return await self._backend.execute(
            task,
            cancellation,
            self._scopes.observer_for(task.budget_scope),
        )


def _reservation_id(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("model call observer reservation must be an integer")
    return value
