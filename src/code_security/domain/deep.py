from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from .coverage import BASELINE_RISK_SURFACES, RiskSurface


class DeepPassStatus(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    BUDGET_STOPPED = "budget_stopped"


class DeepStopReason(StrEnum):
    SATURATED = "saturated"
    CAPPED = "capped"
    CONSECUTIVE_ERRORS = "consecutive_errors"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass(frozen=True, slots=True)
class DeepScanPolicy:
    stop_after_no_new: int = 3
    max_discovery_passes: int = 12
    stop_after_consecutive_errors: int = 2

    def __post_init__(self) -> None:
        for name in ("stop_after_no_new", "stop_after_consecutive_errors"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if (
            isinstance(self.max_discovery_passes, bool)
            or not isinstance(self.max_discovery_passes, int)
            or self.max_discovery_passes < len(FIXED_DEEP_FOCUSES)
        ):
            raise ValueError(
                "max_discovery_passes must be at least "
                f"{len(FIXED_DEEP_FOCUSES)}"
            )


@dataclass(frozen=True, slots=True)
class DeepFocus:
    focus_id: str
    surface_ids: tuple[RiskSurface, ...]
    adaptive: bool = False

    def __post_init__(self) -> None:
        if not self.focus_id.strip():
            raise ValueError("deep focus ID must not be empty")
        surfaces = tuple(RiskSurface(item) for item in self.surface_ids)
        if not surfaces or len(surfaces) != len(set(surfaces)):
            raise ValueError("deep focus must reference unique taxonomy surfaces")
        object.__setattr__(self, "surface_ids", surfaces)


FIXED_DEEP_FOCUSES: tuple[DeepFocus, ...] = (
    DeepFocus("deep-broad-review", BASELINE_RISK_SURFACES),
    DeepFocus(
        "deep-auth-boundaries",
        (
            RiskSurface.AUTHENTICATION,
            RiskSurface.AUTHORIZATION,
            RiskSurface.TENANT_ISOLATION,
        ),
    ),
    DeepFocus(
        "deep-injection-execution",
        (
            RiskSurface.INJECTION,
            RiskSurface.COMMAND_EXECUTION,
            RiskSurface.TEMPLATE_EXPRESSION,
        ),
    ),
    DeepFocus(
        "deep-file-parser",
        (RiskSurface.FILE_PATH_ARCHIVE, RiskSurface.PARSER_DESERIALIZATION),
    ),
    DeepFocus("deep-network-ssrf", (RiskSurface.NETWORK_SSRF,)),
    DeepFocus(
        "deep-config-supply-chain",
        (
            RiskSurface.SECRETS_CRYPTOGRAPHY,
            RiskSurface.CONFIGURATION_SUPPLY_CHAIN,
        ),
    ),
    DeepFocus(
        "deep-business-logic-concurrency",
        (
            RiskSurface.BUSINESS_LOGIC_STATE,
            RiskSurface.CONCURRENCY_RESOURCE_EXHAUSTION,
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class DeepPassDirective:
    pass_index: int
    focus: DeepFocus


@dataclass(frozen=True, slots=True)
class DeepPassResult:
    pass_index: int
    focus: DeepFocus
    status: DeepPassStatus
    new_candidates: int
    no_new_streak: int
    consecutive_errors: int
    stop_reason: DeepStopReason | None = None
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class DeepStopDecision:
    reason: DeepStopReason
    passes_attempted: int
    no_new_streak: int
    consecutive_errors: int


class DeepPassController:
    """Deterministically schedule serial Deep discovery passes.

    Exactly one directive may be active. Callers must complete or fail it before
    asking for the next pass. Fixed focus failures are retried after the initial
    seven-focus schedule, before ordinary adaptive rotation.
    """

    def __init__(self, policy: DeepScanPolicy | None = None) -> None:
        self.policy = policy or DeepScanPolicy()
        self._passes_attempted = 0
        self._no_new_streak = 0
        self._consecutive_errors = 0
        self._adaptive_rotation_index = 0
        self._completed_fixed: set[str] = set()
        self._active: DeepPassDirective | None = None
        self._stop_reason: DeepStopReason | None = None

    def start_next(
        self,
        *,
        needs_follow_up: Iterable[RiskSurface | str] = (),
        deferred: Iterable[RiskSurface | str] = (),
        unreviewed: Iterable[RiskSurface | str] = (),
    ) -> DeepPassDirective | DeepStopDecision:
        if self._active is not None:
            raise ValueError("a Deep discovery pass is already active")
        if self._stop_reason is not None:
            return self._stop_decision()
        if self._passes_attempted >= self.policy.max_discovery_passes:
            self._stop_reason = DeepStopReason.CAPPED
            return self._stop_decision()

        if self._passes_attempted < len(FIXED_DEEP_FOCUSES):
            focus = FIXED_DEEP_FOCUSES[self._passes_attempted]
        else:
            incomplete_fixed = next(
                (
                    item
                    for item in FIXED_DEEP_FOCUSES
                    if item.focus_id not in self._completed_fixed
                ),
                None,
            )
            focus = incomplete_fixed or self._adaptive_focus(
                needs_follow_up=needs_follow_up,
                deferred=deferred,
                unreviewed=unreviewed,
            )

        self._passes_attempted += 1
        self._active = DeepPassDirective(self._passes_attempted, focus)
        return self._active

    def complete(
        self, directive: DeepPassDirective, *, new_candidates: int
    ) -> DeepPassResult:
        if (
            isinstance(new_candidates, bool)
            or not isinstance(new_candidates, int)
            or new_candidates < 0
        ):
            raise ValueError("new_candidates must be a non-negative integer")
        self._require_active(directive)
        self._active = None
        self._consecutive_errors = 0
        if new_candidates:
            self._no_new_streak = 0
        else:
            self._no_new_streak += 1
        if not directive.focus.adaptive:
            self._completed_fixed.add(directive.focus.focus_id)
        self._apply_success_stop()
        return self._result(
            directive,
            status=DeepPassStatus.COMPLETED,
            new_candidates=new_candidates,
        )

    def fail(self, directive: DeepPassDirective, *, error_code: str) -> DeepPassResult:
        if not error_code.strip():
            raise ValueError("error_code must not be empty")
        self._require_active(directive)
        self._active = None
        self._consecutive_errors += 1
        if self._consecutive_errors >= self.policy.stop_after_consecutive_errors:
            self._stop_reason = DeepStopReason.CONSECUTIVE_ERRORS
        elif self._passes_attempted >= self.policy.max_discovery_passes:
            self._stop_reason = DeepStopReason.CAPPED
        return self._result(
            directive,
            status=DeepPassStatus.FAILED,
            new_candidates=0,
            error_code=error_code,
        )

    def stop(self, directive: DeepPassDirective) -> DeepPassResult:
        """Stop the active pass because its scan resource budget is exhausted."""

        self._require_active(directive)
        self._active = None
        self._stop_reason = DeepStopReason.BUDGET_EXHAUSTED
        return self._result(
            directive,
            status=DeepPassStatus.BUDGET_STOPPED,
            new_candidates=0,
            error_code=DeepStopReason.BUDGET_EXHAUSTED.value,
        )

    def _adaptive_focus(
        self,
        *,
        needs_follow_up: Iterable[RiskSurface | str],
        deferred: Iterable[RiskSurface | str],
        unreviewed: Iterable[RiskSurface | str],
    ) -> DeepFocus:
        prioritized = (
            *self._risk_surfaces(needs_follow_up),
            *self._risk_surfaces(deferred),
            *self._risk_surfaces(unreviewed),
        )
        surface = next(iter(dict.fromkeys(prioritized)), None)
        if surface is None:
            surface = BASELINE_RISK_SURFACES[
                self._adaptive_rotation_index % len(BASELINE_RISK_SURFACES)
            ]
            self._adaptive_rotation_index += 1
        return DeepFocus(f"adaptive:{surface.value}", (surface,), adaptive=True)

    @staticmethod
    def _risk_surfaces(values: Iterable[RiskSurface | str]) -> tuple[RiskSurface, ...]:
        result: list[RiskSurface] = []
        for value in values:
            try:
                result.append(RiskSurface(value))
            except ValueError as error:
                raise ValueError(f"unknown adaptive risk surface: {value!r}") from error
        return tuple(result)

    def _apply_success_stop(self) -> None:
        fixed_complete = len(self._completed_fixed) == len(FIXED_DEEP_FOCUSES)
        if fixed_complete and self._no_new_streak >= self.policy.stop_after_no_new:
            self._stop_reason = DeepStopReason.SATURATED
        elif self._passes_attempted >= self.policy.max_discovery_passes:
            self._stop_reason = DeepStopReason.CAPPED

    def _require_active(self, directive: DeepPassDirective) -> None:
        if self._active != directive:
            raise ValueError("result does not match the active pass")

    def _result(
        self,
        directive: DeepPassDirective,
        *,
        status: DeepPassStatus,
        new_candidates: int,
        error_code: str | None = None,
    ) -> DeepPassResult:
        return DeepPassResult(
            directive.pass_index,
            directive.focus,
            status,
            new_candidates,
            self._no_new_streak,
            self._consecutive_errors,
            self._stop_reason,
            error_code,
        )

    def _stop_decision(self) -> DeepStopDecision:
        assert self._stop_reason is not None
        return DeepStopDecision(
            self._stop_reason,
            self._passes_attempted,
            self._no_new_streak,
            self._consecutive_errors,
        )
