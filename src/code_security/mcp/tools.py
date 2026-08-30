from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from code_security.application.queries import ScanQueryError
from code_security.application.service import TargetAuthorizationMismatch
from code_security.domain import DomainError, Redactor, Severity
from code_security.mcp.contracts import (
    PublicErrorCode,
    PublicToolContractError,
    PublicToolResult,
    public_tool_definitions,
    validate_tool_input,
    validate_tool_output,
)


class SubmissionHandle(Protocol):
    scan_id: str


class ScanSubmission(Protocol):
    def submit(
        self,
        repository_root: Path,
        *,
        mode: str = "standard",
        fail_on_severity: Severity | None = None,
        output_dir: Path | None = None,
        requested_by: str = "cli",
        submission_session_id: str | None = None,
        expected_authorized_root: Path | None = None,
    ) -> SubmissionHandle: ...


class PublicScanQuery(Protocol):
    def status(self, scan_id: str) -> Mapping[str, Any]: ...

    def wait(
        self,
        scan_id: str,
        after_seq: int,
        timeout_ms: int,
    ) -> Awaitable[Mapping[str, Any]]: ...

    def result(self, scan_id: str) -> Mapping[str, Any]: ...

    def finding(self, scan_id: str, finding_id: str) -> Mapping[str, Any]: ...


class CancellationRepository(Protocol):
    def request_cancel(
        self,
        *,
        scan_id: str,
        idempotency_key: str,
        reason: str,
        now: float,
        requested_by: str | None = None,
    ) -> Any: ...


class PublicMcpTools:
    """Transport-independent implementation of the six public MCP tools."""

    def __init__(
        self,
        *,
        submission: ScanSubmission,
        query: PublicScanQuery,
        repository: CancellationRepository,
        submission_session_id: str,
        allowed_repository_roots: Sequence[Path],
        protected_paths: Sequence[Path] = (),
        max_wait_timeout_ms: int = 30_000,
        max_output_bytes: int = 16 * 1024 * 1024,
        wall_clock: Callable[[], float] = time.time,
        redactor: Redactor | None = None,
    ) -> None:
        if max_wait_timeout_ms < 0 or max_wait_timeout_ms > 30_000:
            raise ValueError("max_wait_timeout_ms must be between 0 and 30000")
        if isinstance(max_output_bytes, bool) or max_output_bytes < 256:
            raise ValueError("max_output_bytes must be at least 256")
        if not submission_session_id or any(
            character.isspace() for character in submission_session_id
        ):
            raise ValueError("submission_session_id must be a non-empty identifier")
        roots: list[Path] = []
        for root in allowed_repository_roots:
            resolved = root.expanduser().resolve(strict=True)
            if not resolved.is_dir():
                raise ValueError(f"allowed repository root is not a directory: {resolved}")
            roots.append(resolved)
        if not roots:
            raise ValueError("at least one allowed repository root is required")
        self._submission = submission
        self._query = query
        self._repository = repository
        self._submission_session_id = submission_session_id
        self._allowed_roots = tuple(roots)
        self._protected_paths = tuple(
            path.expanduser().resolve(strict=False) for path in protected_paths
        )
        self._max_wait_timeout_ms = max_wait_timeout_ms
        self._max_output_bytes = max_output_bytes
        self._wall_clock = wall_clock
        self._redactor = redactor or Redactor()
        self._handlers = {
            "security_scan_start": self._start,
            "security_scan_status": self._status,
            "security_scan_wait": self._wait,
            "security_scan_cancel": self._cancel,
            "security_scan_result": self._result,
            "security_finding_get": self._finding,
        }
        if tuple(self._handlers) != tuple(item.name for item in public_tool_definitions()):
            raise RuntimeError("public MCP handler order does not match the frozen contract")

    async def call(self, name: str, arguments: object) -> PublicToolResult:
        if name not in self._handlers:
            raise PublicToolContractError(f"unknown public MCP tool: {name}")
        try:
            values = validate_tool_input(name, arguments)
        except PublicToolContractError as exc:
            return self._bounded(self._error(PublicErrorCode.INVALID_ARGUMENT, str(exc)))

        try:
            payload = await self._handlers[name](values)
            validated = validate_tool_output(name, payload)
        except ScanQueryError as exc:
            return self._bounded(self._error(exc.code, exc.message, details=exc.details))
        except DomainError as exc:
            return self._bounded(self._error(exc.code.value, exc.message, details=exc.details))
        except KeyError:
            return self._bounded(
                self._error(
                    PublicErrorCode.SCAN_NOT_FOUND,
                    "scan does not exist",
                    details={"scanId": values.get("scanId")},
                )
            )
        except PublicToolContractError:
            return self._bounded(
                self._error(
                    PublicErrorCode.INTERNAL_ERROR,
                    "public MCP tool produced an invalid result",
                )
            )
        except Exception:
            return self._bounded(
                self._error(
                    PublicErrorCode.INTERNAL_ERROR,
                    "public MCP tool failed",
                )
            )
        return self._bounded(PublicToolResult(validated))

    async def _start(self, values: Mapping[str, Any]) -> Mapping[str, Any]:
        repository = self._authorized_repository(str(values["repository"]))
        threshold = Severity(str(values["failOnSeverity"])) if "failOnSeverity" in values else None
        try:
            handle = self._submission.submit(
                repository,
                mode=str(values.get("mode", "standard")),
                fail_on_severity=threshold,
                output_dir=None,
                requested_by="mcp",
                submission_session_id=self._submission_session_id,
                expected_authorized_root=repository,
            )
        except TargetAuthorizationMismatch as exc:
            raise ScanQueryError(
                PublicErrorCode.TARGET_NOT_ALLOWED.value,
                "repository changed after authorization",
            ) from exc
        return {"scanId": handle.scan_id, "status": "queued"}

    async def _status(self, values: Mapping[str, Any]) -> Mapping[str, Any]:
        return self._query.status(str(values["scanId"]))

    async def _wait(self, values: Mapping[str, Any]) -> Mapping[str, Any]:
        timeout_ms = int(values.get("timeoutMs", self._max_wait_timeout_ms))
        if timeout_ms > self._max_wait_timeout_ms:
            raise ScanQueryError(
                PublicErrorCode.MCP_WAIT_LIMIT_EXCEEDED.value,
                "timeoutMs exceeds the configured MCP wait limit",
                details={"maxTimeoutMs": self._max_wait_timeout_ms},
            )
        return await self._query.wait(
            str(values["scanId"]),
            int(values.get("afterSeq", 0)),
            timeout_ms,
        )

    async def _cancel(self, values: Mapping[str, Any]) -> Mapping[str, Any]:
        scan_id = str(values["scanId"])
        outcome = self._repository.request_cancel(
            scan_id=scan_id,
            idempotency_key=str(values["idempotencyKey"]),
            reason=str(values.get("reason", "user_cancelled")),
            requested_by="mcp",
            now=self._wall_clock(),
        )
        public_outcome = outcome.value if hasattr(outcome, "value") else str(outcome)
        return {"scanId": scan_id, "cancelOutcome": public_outcome}

    async def _result(self, values: Mapping[str, Any]) -> Mapping[str, Any]:
        return self._query.result(str(values["scanId"]))

    async def _finding(self, values: Mapping[str, Any]) -> Mapping[str, Any]:
        return self._query.finding(str(values["scanId"]), str(values["findingId"]))

    def _authorized_repository(self, raw: str) -> Path:
        try:
            candidate = Path(raw).expanduser().resolve(strict=True)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ScanQueryError(
                PublicErrorCode.TARGET_NOT_ALLOWED.value,
                "repository is not an authorized directory",
            ) from exc
        if not candidate.is_dir() or not any(
            candidate == root or candidate.is_relative_to(root) for root in self._allowed_roots
        ):
            raise ScanQueryError(
                PublicErrorCode.TARGET_NOT_ALLOWED.value,
                "repository is not under an allowed root",
            )
        if any(
            candidate == protected
            or candidate.is_relative_to(protected)
            or protected.is_relative_to(candidate)
            for protected in self._protected_paths
        ):
            raise ScanQueryError(
                PublicErrorCode.TARGET_NOT_ALLOWED.value,
                "repository overlaps scanner-owned state",
            )
        return candidate

    def _error(
        self,
        code: PublicErrorCode | str,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> PublicToolResult:
        error: dict[str, Any] = {
            "code": str(code),
            "message": self._redactor.text(message),
        }
        if details:
            error["details"] = self._redactor.value(details)
        return PublicToolResult({"error": error}, is_error=True)

    def _bounded(self, result: PublicToolResult) -> PublicToolResult:
        if len(result.text.encode("utf-8")) <= self._max_output_bytes:
            return result
        return self._error(
            PublicErrorCode.INTERNAL_ERROR,
            "public MCP tool result exceeds the configured size limit",
        )
