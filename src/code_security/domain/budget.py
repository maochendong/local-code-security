from __future__ import annotations

import math
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from .errors import BudgetExceeded, MonotonicClockRegression


class MonotonicClock(Protocol):
    def monotonic(self) -> float: ...


class SystemMonotonicClock:
    def monotonic(self) -> float:
        return time.monotonic()


class UsageAvailability(StrEnum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class TokenUsage:
    """One provider-reported input-token measurement.

    Missing provider usage is represented by ``None`` and never coerced to
    zero. This lets contracts distinguish an unused model from an unmetered
    model call.
    """

    input_tokens: int | None

    def __post_init__(self) -> None:
        if self.input_tokens is not None:
            _require_non_negative_int("input_tokens", self.input_tokens)

    @property
    def availability(self) -> UsageAvailability:
        if self.input_tokens is None:
            return UsageAvailability.UNAVAILABLE
        return UsageAvailability.AVAILABLE

    @classmethod
    def unavailable(cls) -> TokenUsage:
        return cls(input_tokens=None)

    @classmethod
    def measured(cls, input_tokens: int) -> TokenUsage:
        return cls(input_tokens=input_tokens)


@dataclass(frozen=True, slots=True)
class ResourceBudget:
    max_wall_clock_seconds: float
    max_model_calls: int
    max_agent_tasks: int
    max_total_input_tokens: int

    def __post_init__(self) -> None:
        if not math.isfinite(self.max_wall_clock_seconds) or self.max_wall_clock_seconds <= 0:
            raise ValueError("max_wall_clock_seconds must be finite and positive")
        _require_positive_int("max_model_calls", self.max_model_calls)
        _require_positive_int("max_agent_tasks", self.max_agent_tasks)
        _require_positive_int("max_total_input_tokens", self.max_total_input_tokens)

    @classmethod
    def standard_defaults(cls) -> ResourceBudget:
        return cls(
            max_wall_clock_seconds=14_400,
            max_model_calls=128,
            max_agent_tasks=64,
            max_total_input_tokens=4_000_000,
        )

    @classmethod
    def deep_defaults(cls) -> ResourceBudget:
        return cls(
            max_wall_clock_seconds=86_400,
            max_model_calls=512,
            max_agent_tasks=256,
            max_total_input_tokens=16_000_000,
        )


@dataclass(frozen=True, slots=True)
class ResourceCapacityRequest:
    """Future non-wall-clock capacity protected from ordinary scan work."""

    model_calls: int
    agent_tasks: int
    estimated_input_tokens: int

    def __post_init__(self) -> None:
        for name in ("model_calls", "agent_tasks", "estimated_input_tokens"):
            _require_non_negative_int(name, getattr(self, name))
        if not (self.model_calls or self.agent_tasks or self.estimated_input_tokens):
            raise ValueError("capacity request must reserve at least one resource")


class BudgetDimension(StrEnum):
    WALL_CLOCK = "wall_clock"
    MODEL_CALLS = "model_calls"
    AGENT_TASKS = "agent_tasks"
    TOTAL_INPUT_TOKENS = "total_input_tokens"


@dataclass(frozen=True, slots=True)
class ResourceUsageSnapshot:
    wall_clock_seconds: float
    model_calls: int
    agent_tasks: int
    input_tokens: TokenUsage
    measured_input_tokens: int
    unavailable_input_usage_calls: int
    pending_model_calls: int
    reserved_estimated_input_tokens: int

    def __post_init__(self) -> None:
        if not math.isfinite(self.wall_clock_seconds) or self.wall_clock_seconds < 0:
            raise ValueError("wall_clock_seconds must be finite and non-negative")
        for name in (
            "model_calls",
            "agent_tasks",
            "measured_input_tokens",
            "unavailable_input_usage_calls",
            "pending_model_calls",
            "reserved_estimated_input_tokens",
        ):
            _require_non_negative_int(name, getattr(self, name))
        if (
            self.input_tokens.availability is UsageAvailability.AVAILABLE
            and self.input_tokens.input_tokens != self.measured_input_tokens
        ):
            raise ValueError("available input_tokens must equal measured_input_tokens")
        if (
            self.input_tokens.availability is UsageAvailability.UNAVAILABLE
            and self.unavailable_input_usage_calls == 0
        ):
            raise ValueError("unavailable aggregate usage requires an unavailable call")


@dataclass(frozen=True, slots=True)
class BudgetDecision:
    exhausted_dimensions: tuple[BudgetDimension, ...]
    usage: ResourceUsageSnapshot | None = None
    resource_budget: ResourceBudget | None = None
    requested_input_tokens: int | None = None

    @property
    def allowed(self) -> bool:
        return not self.exhausted_dimensions

    def require_allowed(self) -> None:
        if not self.allowed:
            raise BudgetExceeded(
                tuple(self.exhausted_dimensions),
                budget=self.diagnostics(),
            )

    def diagnostics(self) -> dict[str, object] | None:
        if self.usage is None or self.resource_budget is None:
            return None
        usage = self.usage
        budget = self.resource_budget
        return {
            "dimensions": [item.value for item in self.exhausted_dimensions],
            "usage": {
                "wallClockSeconds": {
                    "used": usage.wall_clock_seconds,
                    "limit": budget.max_wall_clock_seconds,
                },
                "modelCalls": {
                    "used": usage.model_calls,
                    "limit": budget.max_model_calls,
                },
                "agentTasks": {
                    "used": usage.agent_tasks,
                    "limit": budget.max_agent_tasks,
                },
                "totalInputTokens": {
                    "used": usage.input_tokens.input_tokens,
                    "limit": budget.max_total_input_tokens,
                    "usageAvailable": (
                        usage.input_tokens.availability is UsageAvailability.AVAILABLE
                    ),
                    "measuredUsed": usage.measured_input_tokens,
                    "unavailableCalls": usage.unavailable_input_usage_calls,
                    "reservedEstimate": usage.reserved_estimated_input_tokens,
                    "requestedEstimate": self.requested_input_tokens,
                },
            },
        }


class ResourceTracker:
    """Scan-level budget accounting anchored to an injected monotonic clock.

    Construct this object when the scan successfully acquires its lease. Queue
    time is therefore excluded. ``begin_model_call`` reserves a call before
    I/O; every reservation must later be finished or abandoned, and either path
    records unavailable provider usage when no measurement exists.
    """

    def __init__(self, budget: ResourceBudget, clock: MonotonicClock | None = None) -> None:
        self.budget = budget
        self._clock = clock or SystemMonotonicClock()
        self._started_at = self._read_clock()
        self._last_clock = self._started_at
        self._model_calls = 0
        self._agent_tasks = 0
        self._measured_input_tokens = 0
        self._unavailable_input_usage_calls = 0
        self._next_reservation = 1
        self._pending_model_calls: dict[int, int | None] = {}
        self._pending_model_call_holds: dict[int, int | None] = {}
        self._next_hold = 1
        self._holds: dict[int, _CapacityHoldState] = {}
        self._hold_scopes: dict[str, int] = {}

    def snapshot(self) -> ResourceUsageSnapshot:
        elapsed = self._elapsed()
        aggregate = (
            TokenUsage.unavailable()
            if self._unavailable_input_usage_calls
            else TokenUsage.measured(self._measured_input_tokens)
        )
        return ResourceUsageSnapshot(
            wall_clock_seconds=elapsed,
            model_calls=self._model_calls,
            agent_tasks=self._agent_tasks,
            input_tokens=aggregate,
            measured_input_tokens=self._measured_input_tokens,
            unavailable_input_usage_calls=self._unavailable_input_usage_calls,
            pending_model_calls=len(self._pending_model_calls),
            reserved_estimated_input_tokens=sum(
                value for value in self._pending_model_calls.values() if value is not None
            )
            + sum(item.estimated_input_tokens for item in self._holds.values()),
        )

    def reserve_capacity(
        self,
        scope: str,
        request: ResourceCapacityRequest,
    ) -> ResourceCapacityHold:
        """Atomically protect future capacity from calls outside ``scope``."""

        if not isinstance(scope, str) or not scope.strip() or scope != scope.strip():
            raise ValueError("capacity scope must be non-empty canonical text")
        if scope in self._hold_scopes:
            raise ValueError(f"capacity scope is already reserved: {scope}")
        snapshot = self.snapshot()
        exhausted: list[BudgetDimension] = []
        if (
            snapshot.model_calls + self._held_model_calls() + request.model_calls
            > self.budget.max_model_calls
        ):
            exhausted.append(BudgetDimension.MODEL_CALLS)
        if (
            snapshot.agent_tasks + self._held_agent_tasks() + request.agent_tasks
            > self.budget.max_agent_tasks
        ):
            exhausted.append(BudgetDimension.AGENT_TASKS)
        if (
            snapshot.measured_input_tokens
            + snapshot.reserved_estimated_input_tokens
            + request.estimated_input_tokens
            > self.budget.max_total_input_tokens
        ):
            exhausted.append(BudgetDimension.TOTAL_INPUT_TOKENS)
        BudgetDecision(
            tuple(exhausted),
            snapshot,
            self.budget,
            request.estimated_input_tokens,
        ).require_allowed()

        identifier = self._next_hold
        self._next_hold += 1
        self._holds[identifier] = _CapacityHoldState(
            scope=scope,
            model_calls=request.model_calls,
            agent_tasks=request.agent_tasks,
            estimated_input_tokens=request.estimated_input_tokens,
        )
        self._hold_scopes[scope] = identifier
        return ResourceCapacityHold(self, identifier, scope)

    def evaluate_model_call(self, estimated_input_tokens: int | None = None) -> BudgetDecision:
        if estimated_input_tokens is not None:
            _require_non_negative_int("estimated_input_tokens", estimated_input_tokens)
        snapshot = self.snapshot()
        exhausted = self._common_exhaustion(snapshot)
        if snapshot.model_calls + self._held_model_calls() >= self.budget.max_model_calls:
            exhausted.append(BudgetDimension.MODEL_CALLS)
        if (
            estimated_input_tokens is not None
            and snapshot.measured_input_tokens
            + snapshot.reserved_estimated_input_tokens
            + estimated_input_tokens
            > self.budget.max_total_input_tokens
        ):
            exhausted.append(BudgetDimension.TOTAL_INPUT_TOKENS)
        return BudgetDecision(
            tuple(dict.fromkeys(exhausted)),
            snapshot,
            self.budget,
            estimated_input_tokens,
        )

    def begin_model_call(self, estimated_input_tokens: int | None = None) -> int:
        self.evaluate_model_call(estimated_input_tokens).require_allowed()
        reservation = self._next_reservation
        self._next_reservation += 1
        self._model_calls += 1
        self._pending_model_calls[reservation] = estimated_input_tokens
        self._pending_model_call_holds[reservation] = None
        return reservation

    def finish_model_call(self, reservation: int, usage: TokenUsage) -> None:
        self._take_reservation(reservation, expected_hold=None)
        if usage.input_tokens is None:
            self._unavailable_input_usage_calls += 1
        else:
            self._measured_input_tokens += usage.input_tokens

    def abandon_model_call(self, reservation: int) -> None:
        """Close a started call for which no trustworthy usage was returned."""

        self.finish_model_call(reservation, TokenUsage.unavailable())

    def evaluate_agent_task(self) -> BudgetDecision:
        snapshot = self.snapshot()
        exhausted = self._common_exhaustion(snapshot)
        if snapshot.agent_tasks + self._held_agent_tasks() >= self.budget.max_agent_tasks:
            exhausted.append(BudgetDimension.AGENT_TASKS)
        return BudgetDecision(
            tuple(dict.fromkeys(exhausted)),
            snapshot,
            self.budget,
        )

    def begin_agent_task(self) -> None:
        self.evaluate_agent_task().require_allowed()
        self._agent_tasks += 1

    def evaluate_continuation(self) -> BudgetDecision:
        snapshot = self.snapshot()
        exhausted = self._common_exhaustion(snapshot)
        if (
            snapshot.input_tokens.availability is UsageAvailability.AVAILABLE
            and snapshot.measured_input_tokens >= self.budget.max_total_input_tokens
        ):
            exhausted.append(BudgetDimension.TOTAL_INPUT_TOKENS)
        return BudgetDecision(
            tuple(dict.fromkeys(exhausted)),
            snapshot,
            self.budget,
        )

    def _common_exhaustion(self, snapshot: ResourceUsageSnapshot) -> list[BudgetDimension]:
        if snapshot.wall_clock_seconds >= self.budget.max_wall_clock_seconds:
            return [BudgetDimension.WALL_CLOCK]
        return []

    def _elapsed(self) -> float:
        now = self._read_clock()
        if now < self._last_clock:
            raise MonotonicClockRegression(self._last_clock, now)
        self._last_clock = now
        return now - self._started_at

    def _read_clock(self) -> float:
        value = self._clock.monotonic()
        if not math.isfinite(value):
            raise ValueError("monotonic clock must return a finite value")
        return value

    def _take_reservation(
        self,
        reservation: int,
        *,
        expected_hold: int | None,
    ) -> int | None:
        try:
            owner = self._pending_model_call_holds[reservation]
            if owner != expected_hold:
                raise ValueError("model-call reservation belongs to a different capacity scope")
            self._pending_model_call_holds.pop(reservation)
            return self._pending_model_calls.pop(reservation)
        except KeyError as error:
            raise ValueError("unknown or already completed model-call reservation") from error

    def _held_model_calls(self) -> int:
        return sum(item.model_calls for item in self._holds.values())

    def _held_agent_tasks(self) -> int:
        return sum(item.agent_tasks for item in self._holds.values())

    def _hold_state(self, identifier: int, scope: str) -> _CapacityHoldState:
        try:
            state = self._holds[identifier]
        except KeyError as exc:
            raise ValueError(f"capacity hold is already released: {scope}") from exc
        if state.scope != scope:
            raise ValueError("capacity hold scope does not match its tracker state")
        return state

    def _begin_held_model_call(
        self,
        identifier: int,
        scope: str,
        estimated_input_tokens: int,
    ) -> int:
        _require_non_negative_int("estimated_input_tokens", estimated_input_tokens)
        state = self._hold_state(identifier, scope)
        if state.model_calls == 0:
            BudgetDecision(
                (BudgetDimension.MODEL_CALLS,),
                self.snapshot(),
                self.budget,
                estimated_input_tokens,
            ).require_allowed()
        if estimated_input_tokens > state.estimated_input_tokens:
            BudgetDecision(
                (BudgetDimension.TOTAL_INPUT_TOKENS,),
                self.snapshot(),
                self.budget,
                estimated_input_tokens,
            ).require_allowed()
        snapshot = self.snapshot()
        exhausted = self._common_exhaustion(snapshot)
        if (
            snapshot.measured_input_tokens + snapshot.reserved_estimated_input_tokens
            > self.budget.max_total_input_tokens
        ):
            exhausted.append(BudgetDimension.TOTAL_INPUT_TOKENS)
        BudgetDecision(
            tuple(exhausted),
            snapshot,
            self.budget,
            estimated_input_tokens,
        ).require_allowed()

        state.model_calls -= 1
        state.estimated_input_tokens -= estimated_input_tokens
        reservation = self._next_reservation
        self._next_reservation += 1
        self._model_calls += 1
        self._pending_model_calls[reservation] = estimated_input_tokens
        self._pending_model_call_holds[reservation] = identifier
        return reservation

    def _finish_held_model_call(
        self,
        identifier: int,
        scope: str,
        reservation: int,
        usage: TokenUsage,
    ) -> None:
        self._hold_state(identifier, scope)
        self._take_reservation(reservation, expected_hold=identifier)
        if usage.input_tokens is None:
            self._unavailable_input_usage_calls += 1
        else:
            self._measured_input_tokens += usage.input_tokens

    def _begin_held_agent_task(self, identifier: int, scope: str) -> None:
        state = self._hold_state(identifier, scope)
        if state.agent_tasks == 0:
            BudgetDecision(
                (BudgetDimension.AGENT_TASKS,),
                self.snapshot(),
                self.budget,
            ).require_allowed()
        snapshot = self.snapshot()
        BudgetDecision(
            tuple(self._common_exhaustion(snapshot)),
            snapshot,
            self.budget,
        ).require_allowed()
        state.agent_tasks -= 1
        self._agent_tasks += 1

    def _release_hold(self, identifier: int, scope: str) -> None:
        self._hold_state(identifier, scope)
        if identifier in self._pending_model_call_holds.values():
            raise ValueError("capacity hold cannot release pending model calls")
        self._holds.pop(identifier)
        self._hold_scopes.pop(scope)


@dataclass(slots=True)
class _CapacityHoldState:
    scope: str
    model_calls: int
    agent_tasks: int
    estimated_input_tokens: int


class ResourceCapacityHold:
    """A tracker-owned capability for consuming one protected phase reservation."""

    __slots__ = ("_identifier", "_tracker", "scope")

    def __init__(self, tracker: ResourceTracker, identifier: int, scope: str) -> None:
        self._tracker = tracker
        self._identifier = identifier
        self.scope = scope

    def begin_model_call(self, estimated_input_tokens: int) -> int:
        return self._tracker._begin_held_model_call(
            self._identifier,
            self.scope,
            estimated_input_tokens,
        )

    def finish_model_call(self, reservation: int, usage: TokenUsage) -> None:
        self._tracker._finish_held_model_call(
            self._identifier,
            self.scope,
            reservation,
            usage,
        )

    def abandon_model_call(self, reservation: int) -> None:
        self.finish_model_call(reservation, TokenUsage.unavailable())

    def begin_agent_task(self) -> None:
        self._tracker._begin_held_agent_task(self._identifier, self.scope)

    def release(self) -> None:
        self._tracker._release_hold(self._identifier, self.scope)


def _require_non_negative_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


def _require_positive_int(name: str, value: int) -> None:
    _require_non_negative_int(name, value)
    if value == 0:
        raise ValueError(f"{name} must be positive")
