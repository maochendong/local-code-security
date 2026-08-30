from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Any


class ErrorCode(StrEnum):
    """Stable machine-readable domain error codes."""

    INVALID_STATE_TRANSITION = "INVALID_STATE_TRANSITION"
    INVALID_PHASE_TRANSITION = "INVALID_PHASE_TRANSITION"
    SCAN_NOT_TERMINAL = "SCAN_NOT_TERMINAL"
    INVALID_SEVERITY = "INVALID_SEVERITY"
    RESOURCE_BUDGET_EXHAUSTED = "RESOURCE_BUDGET_EXHAUSTED"
    MONOTONIC_CLOCK_REGRESSION = "MONOTONIC_CLOCK_REGRESSION"
    INVALID_CANONICAL_PATH = "INVALID_CANONICAL_PATH"
    INVALID_DIGEST = "INVALID_DIGEST"
    INVALID_IDENTITY = "INVALID_IDENTITY"
    INVALID_COVERAGE = "INVALID_COVERAGE"
    PARTIAL_CONTRACT_NOT_SEALABLE = "PARTIAL_CONTRACT_NOT_SEALABLE"
    FEATURE_NOT_AVAILABLE = "FEATURE_NOT_AVAILABLE"


class DomainError(Exception):
    """Base class for failures caused by a rejected domain operation.

    ``code`` is safe to persist or expose through a protocol. ``message`` and
    ``details`` still have to pass through the shared redactor before logging.
    """

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = MappingProxyType(dict(details or {}))

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


class InvalidStateTransition(DomainError):
    def __init__(self, current: str, requested: str) -> None:
        super().__init__(
            ErrorCode.INVALID_STATE_TRANSITION,
            f"scan status cannot transition from {current!r} to {requested!r}",
            details={"current": current, "requested": requested},
        )


class InvalidPhaseTransition(DomainError):
    def __init__(self, current: str, requested: str) -> None:
        super().__init__(
            ErrorCode.INVALID_PHASE_TRANSITION,
            f"scan phase cannot transition from {current!r} to {requested!r}",
            details={"current": current, "requested": requested},
        )


class BudgetExceeded(DomainError):
    def __init__(
        self,
        dimensions: tuple[str, ...],
        *,
        budget: Mapping[str, Any] | None = None,
    ) -> None:
        normalized = tuple(str(item) for item in dimensions)
        details: dict[str, Any] = {"dimensions": normalized}
        if budget is not None:
            details["budget"] = dict(budget)
        super().__init__(
            ErrorCode.RESOURCE_BUDGET_EXHAUSTED,
            "one or more scan resource budgets are exhausted",
            details=details,
        )
        self.dimensions = normalized


class MonotonicClockRegression(DomainError):
    def __init__(self, previous: float, current: float) -> None:
        super().__init__(
            ErrorCode.MONOTONIC_CLOCK_REGRESSION,
            "monotonic clock moved backwards",
            details={"previous": previous, "current": current},
        )


class InvalidCanonicalPath(DomainError):
    def __init__(self, path: str, reason: str) -> None:
        super().__init__(
            ErrorCode.INVALID_CANONICAL_PATH,
            f"path is not a canonical repository-relative POSIX path: {reason}",
            details={"path": path, "reason": reason},
        )


class InvalidDigest(DomainError):
    def __init__(self, digest: str, algorithm: str = "sha256") -> None:
        super().__init__(
            ErrorCode.INVALID_DIGEST,
            f"value is not a valid {algorithm} digest",
            details={"algorithm": algorithm, "digest": digest},
        )


class InvalidIdentity(DomainError):
    def __init__(self, field: str, reason: str) -> None:
        super().__init__(
            ErrorCode.INVALID_IDENTITY,
            f"candidate identity field {field!r} is invalid: {reason}",
            details={"field": field, "reason": reason},
        )


class CoverageInvariantError(DomainError):
    def __init__(self, reason: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(ErrorCode.INVALID_COVERAGE, reason, details=details)


class PartialContractNotSealable(DomainError):
    def __init__(self, violations: tuple[str, ...]) -> None:
        super().__init__(
            ErrorCode.PARTIAL_CONTRACT_NOT_SEALABLE,
            "partial contract preconditions are not satisfied",
            details={"violations": violations},
        )
        self.violations = violations
