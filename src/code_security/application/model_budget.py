from __future__ import annotations

from code_security.adapters.model import ModelUsage
from code_security.domain import ResourceTracker, TokenUsage


class ResourceBudgetObserver:
    """Bridges model schema attempts to the scan-level deterministic budget."""

    def __init__(self, tracker: ResourceTracker) -> None:
        self.tracker = tracker

    def started(self, estimated_input_tokens: int) -> object:
        return self.tracker.begin_model_call(estimated_input_tokens)

    def finished(self, reservation: object, usage: ModelUsage) -> None:
        identifier = _reservation_id(reservation)
        measured = usage.input_tokens if usage.available else None
        self.tracker.finish_model_call(identifier, TokenUsage(measured))

    def abandoned(self, reservation: object) -> None:
        self.tracker.abandon_model_call(_reservation_id(reservation))


def _reservation_id(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("model call observer reservation must be an integer")
    return value
