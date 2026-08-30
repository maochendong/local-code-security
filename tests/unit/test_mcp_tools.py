from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from code_security.adapters.artifacts import ArtifactStore
from code_security.adapters.sqlite import (
    ArtifactToSeal,
    CancelOutcome,
    FindingOccurrenceRecord,
    ScanContext,
    ScanRecord,
)
from code_security.application.queries import ScanQueryError, ScanQueryService
from code_security.domain import ScanPhase, ScanStatus, Severity
from code_security.mcp.contracts import PublicToolContractError
from code_security.mcp.tools import PublicMcpTools


def _record(status: ScanStatus, *, reason: str | None = None) -> ScanRecord:
    return ScanRecord(
        scan_id="scan-1",
        target_id="target-1",
        status=status,
        phase=ScanPhase.FINALIZATION if status.is_terminal else ScanPhase.DISCOVERY,
        lease_id="lease-1" if status is ScanStatus.RUNNING else None,
        lease_generation=3,
        executor_id="executor-1" if status is ScanStatus.RUNNING else None,
        lease_expires_at=100.0 if status is ScanStatus.RUNNING else None,
        terminal_reason=reason,
    )


PROGRESS = {
    "files_total": 3,
    "files_reviewed": 2,
    "chunks_total": 4,
    "candidates_total": 1,
    "validations_total": 1,
    "findings_total": 1,
    "current_pass": 0,
    "no_new_streak": 0,
    "model_calls": 4,
    "agent_tasks": 0,
    "measured_input_tokens": 100,
    "input_usage_unavailable_calls": 0,
    "wall_clock_seconds": 1.5,
}


@dataclass
class FakeSubmission:
    submitted: dict[str, Any] | None = None

    def submit(self, repository_root: Path, **kwargs: Any) -> SimpleNamespace:
        self.submitted = {"repository_root": repository_root, **kwargs}
        return SimpleNamespace(scan_id="scan-new")


class FakeQuery:
    def __init__(self) -> None:
        self.error: Exception | None = None

    def status(self, scan_id: str) -> dict[str, Any]:
        if self.error:
            raise self.error
        return {
            "scanId": scan_id,
            "targetId": "target-1",
            "status": "running",
            "phase": "discovery",
            "terminal": False,
            "terminalReason": None,
            "leaseGeneration": 1,
            "progress": _public_progress(),
        }

    async def wait(self, scan_id: str, after_seq: int, timeout_ms: int) -> dict[str, Any]:
        if self.error:
            raise self.error
        return {
            "scanId": scan_id,
            "status": "running",
            "terminal": False,
            "latestSeq": after_seq,
            "hasMore": False,
            "events": [],
            "progress": _public_progress(),
            "timedOut": timeout_ms == 0,
        }

    def result(self, scan_id: str) -> dict[str, Any]:
        if self.error:
            raise self.error
        return {
            "scanId": scan_id,
            "status": "completed",
            "partial": False,
            "terminalReason": None,
            "artifacts": _artifact_payloads(),
        }

    def finding(self, scan_id: str, finding_id: str) -> dict[str, Any]:
        if self.error:
            raise self.error
        return {
            "scanId": scan_id,
            "dataClassification": "untrusted_scan_output",
            "finding": _finding(finding_id),
        }


@dataclass
class FakeCancelRepository:
    outcome: CancelOutcome = CancelOutcome.ACCEPTED_RUNNING
    requested: dict[str, Any] | None = None

    def request_cancel(self, **kwargs: Any) -> CancelOutcome:
        self.requested = kwargs
        return self.outcome


def _public_progress() -> dict[str, int | float]:
    return {
        "filesTotal": 3,
        "filesReviewed": 2,
        "chunksTotal": 4,
        "candidatesTotal": 1,
        "validationsTotal": 1,
        "findingsTotal": 1,
        "controlsTotal": 0,
        "controlsAssessed": 0,
        "controlsViolated": 0,
        "controlsFollowUp": 0,
        "currentPass": 0,
        "noNewStreak": 0,
        "modelCalls": 4,
        "agentTasks": 0,
        "measuredInputTokens": 100,
        "inputUsageUnavailableCalls": 0,
        "wallClockSeconds": 1.5,
    }


def _artifact_payloads() -> list[dict[str, str]]:
    return [
        {
            "kind": kind,
            "path": f"generations/g/{filename}",
            "mediaType": media_type,
            "sha256": str(index) * 64,
        }
        for index, (kind, filename, media_type) in enumerate(
            (
                ("coverage", "coverage.json", "application/json"),
                ("findings", "findings.json", "application/json"),
                ("manifest", "scan-manifest.json", "application/json"),
                ("report", "report.md", "text/markdown; charset=utf-8"),
                ("sarif", "exports/results.sarif", "application/sarif+json"),
            ),
            start=1,
        )
    ]


def _finding(finding_id: str = "finding-1") -> dict[str, Any]:
    return {
        "findingId": finding_id,
        "occurrenceId": "occurrence-1",
        "fingerprint": "finding:v1:abc",
        "title": "Path traversal",
        "familyId": "path-traversal",
        "severity": "high",
        "confidence": 0.9,
        "summary": "User input reaches a file open operation.",
        "locations": [{"path": "app.py", "startLine": 3}],
        "attackPath": {"reachability": "reachable"},
    }


def _tools(
    allowed_root: Path,
) -> tuple[PublicMcpTools, FakeSubmission, FakeQuery, FakeCancelRepository]:
    submission = FakeSubmission()
    query = FakeQuery()
    repository = FakeCancelRepository()
    tools = PublicMcpTools(
        submission=submission,
        query=query,
        repository=repository,
        submission_session_id="mcp-session-1",
        allowed_repository_roots=(allowed_root,),
        wall_clock=lambda: 42.0,
    )
    return tools, submission, query, repository


@pytest.mark.asyncio
async def test_start_accepts_only_authorized_repository_and_returns_queued_scan_id(
    tmp_path: Path,
) -> None:
    allowed = tmp_path / "allowed"
    repository_path = allowed / "repo"
    repository_path.mkdir(parents=True)
    tools, submission, _, _ = _tools(allowed)

    result = await tools.call(
        "security_scan_start",
        {
            "repository": str(repository_path),
            "mode": "deep",
            "failOnSeverity": "high",
        },
    )

    assert not result.is_error
    assert result.structured_content == {"scanId": "scan-new", "status": "queued"}
    assert submission.submitted == {
        "repository_root": repository_path.resolve(),
        "expected_authorized_root": repository_path.resolve(),
        "mode": "deep",
        "fail_on_severity": Severity.HIGH,
        "output_dir": None,
        "requested_by": "mcp",
        "submission_session_id": "mcp-session-1",
    }


@pytest.mark.asyncio
async def test_start_rejects_outside_and_symlink_escape_without_submitting(
    tmp_path: Path,
) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    link = allowed / "escape"
    os.symlink(outside, link)
    tools, submission, _, _ = _tools(allowed)

    for target in (outside, link):
        result = await tools.call("security_scan_start", {"repository": str(target)})
        assert result.is_error
        assert result.structured_content["error"]["code"] == "TARGET_NOT_ALLOWED"
    assert submission.submitted is None


@pytest.mark.asyncio
async def test_tools_map_status_wait_result_finding_and_cancel_outputs(tmp_path: Path) -> None:
    allowed = tmp_path / "repo"
    allowed.mkdir()
    tools, _, _, repository = _tools(allowed)

    status = await tools.call("security_scan_status", {"scanId": "scan-1"})
    waited = await tools.call(
        "security_scan_wait",
        {"scanId": "scan-1", "afterSeq": 9, "timeoutMs": 0},
    )
    result = await tools.call("security_scan_result", {"scanId": "scan-1"})
    finding = await tools.call(
        "security_finding_get",
        {"scanId": "scan-1", "findingId": "finding-1"},
    )
    cancelled = await tools.call(
        "security_scan_cancel",
        {"scanId": "scan-1", "idempotencyKey": "once", "reason": "operator"},
    )

    assert status.structured_content["status"] == "running"
    assert waited.structured_content["latestSeq"] == 9
    assert waited.structured_content["hasMore"] is False
    assert waited.structured_content["timedOut"] is True
    assert result.structured_content["artifacts"] == _artifact_payloads()
    assert finding.structured_content["finding"]["findingId"] == "finding-1"
    assert cancelled.structured_content == {
        "scanId": "scan-1",
        "cancelOutcome": "accepted_running",
    }
    assert repository.requested == {
        "scan_id": "scan-1",
        "idempotency_key": "once",
        "reason": "operator",
        "requested_by": "mcp",
        "now": 42.0,
    }


@pytest.mark.asyncio
async def test_wait_limit_and_business_errors_are_stable_and_internal_errors_are_redacted(
    tmp_path: Path,
) -> None:
    allowed = tmp_path / "repo"
    allowed.mkdir()
    tools, _, query, _ = _tools(allowed)

    too_long = await tools.call(
        "security_scan_wait",
        {"scanId": "scan-1", "timeoutMs": 30_001},
    )
    assert too_long.is_error
    assert too_long.structured_content["error"]["code"] == "MCP_WAIT_LIMIT_EXCEEDED"

    query.error = ScanQueryError("SCAN_NOT_FOUND", "scan does not exist")
    missing = await tools.call("security_scan_status", {"scanId": "missing"})
    assert missing.structured_content["error"]["code"] == "SCAN_NOT_FOUND"

    query.error = RuntimeError("Authorization: Bearer secret-token-value")
    internal = await tools.call("security_scan_status", {"scanId": "scan-1"})
    assert internal.structured_content == {
        "error": {"code": "INTERNAL_ERROR", "message": "public MCP tool failed"}
    }
    assert "secret-token-value" not in internal.text


@pytest.mark.asyncio
async def test_unknown_tool_and_invalid_arguments_do_not_reach_dependencies(
    tmp_path: Path,
) -> None:
    allowed = tmp_path / "repo"
    allowed.mkdir()
    tools, submission, _, _ = _tools(allowed)

    with pytest.raises(PublicToolContractError, match="unknown public MCP tool"):
        await tools.call("security_scan_delete", {})
    invalid = await tools.call(
        "security_scan_start",
        {"repository": str(allowed), "outputDir": "/tmp/not-authorized"},
    )

    assert invalid.is_error
    assert invalid.structured_content["error"]["code"] == "INVALID_ARGUMENT"
    assert submission.submitted is None


class QueryRepository:
    def __init__(
        self,
        record: ScanRecord,
        *,
        context: ScanContext | None = None,
        artifacts: tuple[ArtifactToSeal, ...] = (),
        occurrences: tuple[FindingOccurrenceRecord, ...] = (),
    ) -> None:
        self.record = record
        self.context = context
        self._artifacts = artifacts
        self._occurrences = occurrences

    def get_scan(self, scan_id: str) -> ScanRecord:
        if scan_id != self.record.scan_id:
            raise KeyError(scan_id)
        return self.record

    def get_scan_context(self, scan_id: str) -> ScanContext:
        if scan_id != self.record.scan_id or self.context is None:
            raise KeyError(scan_id)
        return self.context

    def scan_progress(self, scan_id: str) -> dict[str, int | float]:
        if scan_id != self.record.scan_id:
            raise KeyError(scan_id)
        return dict(PROGRESS)

    def artifacts(self, scan_id: str) -> tuple[ArtifactToSeal, ...]:
        if scan_id != self.record.scan_id:
            raise KeyError(scan_id)
        return self._artifacts

    def finding_occurrences(self, scan_id: str) -> tuple[FindingOccurrenceRecord, ...]:
        if scan_id != self.record.scan_id:
            raise KeyError(scan_id)
        return self._occurrences

    def events_page(
        self,
        scan_id: str,
        *,
        after_seq: int = 0,
        limit: int = 256,
    ) -> tuple[()]:
        if scan_id != self.record.scan_id:
            raise KeyError(scan_id)
        return ()


@pytest.mark.parametrize("status", [ScanStatus.QUEUED, ScanStatus.RUNNING])
def test_query_result_rejects_nonterminal_scan(status: ScanStatus) -> None:
    query = ScanQueryService(QueryRepository(_record(status)))  # type: ignore[arg-type]

    with pytest.raises(ScanQueryError) as raised:
        query.result("scan-1")

    assert raised.value.code == "SCAN_NOT_TERMINAL"
    assert raised.value.details["status"] == status.value


@pytest.mark.parametrize(
    "status",
    [ScanStatus.FAILED, ScanStatus.CANCELLED, ScanStatus.INTERRUPTED],
)
def test_query_result_returns_diagnostics_reference_for_contract_free_terminal(
    status: ScanStatus,
) -> None:
    query = ScanQueryService(
        QueryRepository(_record(status, reason="coordinator_shutdown"))  # type: ignore[arg-type]
    )

    with pytest.raises(ScanQueryError) as raised:
        query.result("scan-1")

    assert raised.value.code == "SCAN_RESULT_UNAVAILABLE"
    assert raised.value.details["diagnosticsRef"] == {
        "kind": "scan_terminal",
        "scanId": "scan-1",
        "status": status.value,
        "terminalReason": "coordinator_shutdown",
    }


@pytest.mark.parametrize(
    ("status", "reason", "partial"),
    [
        (ScanStatus.COMPLETED, None, False),
        (ScanStatus.COMPLETED_PARTIAL, "budget_exhausted", True),
    ],
)
def test_query_result_projects_only_sealed_artifact_references(
    status: ScanStatus,
    reason: str | None,
    partial: bool,
) -> None:
    artifacts = tuple(
        ArtifactToSeal(item["kind"], item["path"], item["mediaType"], item["sha256"])
        for item in _artifact_payloads()
    )
    context = ScanContext(
        "scan-1",
        "target-1",
        "/repositories/scan-1",
        "/scan-output/scan-1",
        "standard",
        ".",
        {},
        {},
    )
    query = ScanQueryService(
        QueryRepository(
            _record(status, reason=reason),
            context=context,
            artifacts=artifacts,
        )  # type: ignore[arg-type]
    )

    result = query.result("scan-1")

    assert result == {
        "scanId": "scan-1",
        "status": status.value,
        "partial": partial,
        "terminalReason": reason,
        "artifacts": _artifact_payloads(),
    }


def test_query_finding_reads_only_digest_verified_schema_valid_sealed_artifact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository_root = tmp_path / "repo"
    scan_root = tmp_path / "state" / "scan-1"
    artifact_path = scan_root / "generations" / "generation-1" / "findings.json"
    repository_root.mkdir()
    artifact_path.parent.mkdir(parents=True)
    document = {
        "schemaVersion": "findings-v1",
        "scanId": "scan-1",
        "scanStatus": "completed",
        "terminalReason": None,
        "findings": [_finding()],
    }
    content = json.dumps(document, sort_keys=True).encode()
    artifact_path.write_bytes(content)
    artifact_path.chmod(0o444)
    artifact_path.parent.chmod(0o555)
    reference = ArtifactToSeal(
        "findings",
        "generations/generation-1/findings.json",
        "application/json",
        hashlib.sha256(content).hexdigest(),
    )
    context = ScanContext(
        "scan-1",
        "target-1",
        str(repository_root),
        str(scan_root),
        "standard",
        ".",
        {},
        {},
    )
    query = ScanQueryService(
        QueryRepository(
            _record(ScanStatus.COMPLETED),
            context=context,
            artifacts=(reference,),
            occurrences=(_occurrence(),),
        )  # type: ignore[arg-type]
    )

    def reject_path_reopen(*_args: object, **_kwargs: object) -> Path:
        raise AssertionError("query reopened a verified artifact path")

    monkeypatch.setattr(ArtifactStore, "path_for", reject_path_reopen)

    result = query.finding("scan-1", "finding-1")

    assert result["finding"] == _finding()
    assert result["dataClassification"] == "untrusted_scan_output"

    with pytest.raises(ScanQueryError) as missing:
        query.finding("scan-1", "finding-missing")
    assert missing.value.code == "FINDING_NOT_FOUND"

    artifact_path.chmod(0o644)
    artifact_path.write_text('{"findings": []}', encoding="utf-8")
    artifact_path.chmod(0o444)
    with pytest.raises(ScanQueryError) as raised:
        query.finding("scan-1", "finding-1")
    assert raised.value.code == "SCAN_RESULT_UNAVAILABLE"


def _occurrence(**changes: Any) -> FindingOccurrenceRecord:
    values: dict[str, Any] = {
        "occurrence_id": "occurrence-1",
        "finding_id": "finding-1",
        "scan_id": "scan-1",
        "candidate_id": "candidate-1",
        "provisional": False,
        "title": "Path traversal",
        "summary": "User input reaches a file open operation.",
        "severity": "high",
        "confidence": 0.9,
    }
    values.update(changes)
    return FindingOccurrenceRecord(**values)


@pytest.mark.parametrize(
    "occurrences",
    [
        (),
        (_occurrence(provisional=True),),
        (_occurrence(occurrence_id="occurrence-other"),),
        (_occurrence(title="different title"),),
        (_occurrence(summary="different summary"),),
        (_occurrence(severity="low"),),
        (_occurrence(confidence=0.1),),
        (
            _occurrence(),
            _occurrence(
                finding_id="finding-extra",
                occurrence_id="occurrence-extra",
                candidate_id="candidate-extra",
            ),
        ),
    ],
)
def test_query_finding_fails_closed_when_sealed_artifact_disagrees_with_ledger(
    tmp_path: Path,
    occurrences: tuple[FindingOccurrenceRecord, ...],
) -> None:
    repository_root = tmp_path / "repo"
    scan_root = tmp_path / "state" / "scan-1"
    artifact_path = scan_root / "generations" / "generation-1" / "findings.json"
    repository_root.mkdir()
    artifact_path.parent.mkdir(parents=True)
    document = {
        "schemaVersion": "findings-v1",
        "scanId": "scan-1",
        "scanStatus": "completed",
        "terminalReason": None,
        "findings": [_finding()],
    }
    content = json.dumps(document, sort_keys=True).encode()
    artifact_path.write_bytes(content)
    artifact_path.chmod(0o444)
    artifact_path.parent.chmod(0o555)
    reference = ArtifactToSeal(
        "findings",
        "generations/generation-1/findings.json",
        "application/json",
        hashlib.sha256(content).hexdigest(),
    )
    context = ScanContext(
        "scan-1",
        "target-1",
        str(repository_root),
        str(scan_root),
        "standard",
        ".",
        {},
        {},
    )
    query = ScanQueryService(
        QueryRepository(
            _record(ScanStatus.COMPLETED),
            context=context,
            artifacts=(reference,),
            occurrences=occurrences,
        )  # type: ignore[arg-type]
    )

    with pytest.raises(ScanQueryError) as raised:
        query.finding("scan-1", "finding-1")

    assert raised.value.code == "SCAN_RESULT_UNAVAILABLE"


def test_query_finding_distinguishes_missing_scan_and_missing_finding(tmp_path: Path) -> None:
    repository = QueryRepository(_record(ScanStatus.COMPLETED))
    query = ScanQueryService(repository)  # type: ignore[arg-type]

    with pytest.raises(ScanQueryError) as missing_scan:
        query.status("missing")
    assert missing_scan.value.code == "SCAN_NOT_FOUND"

    repository.context = ScanContext(
        "scan-1",
        "target-1",
        str(tmp_path / "repo"),
        str(tmp_path / "state"),
        "standard",
        ".",
        {},
        {},
    )
    (tmp_path / "repo").mkdir()
    with pytest.raises(ScanQueryError) as unavailable:
        query.finding("scan-1", "finding-missing")
    assert unavailable.value.code == "SCAN_RESULT_UNAVAILABLE"
