from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol

from code_security.adapters.artifacts import (
    ArtifactError,
    ArtifactRef,
    ArtifactStore,
    PreparedArtifactSet,
)
from code_security.adapters.sqlite import (
    ArtifactToSeal,
    ControlAssessmentEntry,
    ControlProfileEntry,
    FindingOccurrenceRecord,
    RepositoryError,
    ScanEvent,
    ScanEventPage,
    ScanRecord,
)
from code_security.application.contracts import (
    ContractBundle,
    ContractDocument,
    verify_contract_bundle,
)
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import ContractError, SchemaRegistry
from code_security.domain import DomainError, Redactor, ScanStatus, canonical_relative_path
from code_security.reports import render_markdown, render_sarif


class ScanQueryError(RuntimeError):
    """Stable application error suitable for CLI, MCP, and future HTTP adapters."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = MappingProxyType(dict(details or {}))


class ScanQueryRepository(Protocol):
    def get_scan(self, scan_id: str) -> ScanRecord: ...

    def get_scan_context(self, scan_id: str) -> Any: ...

    def scan_progress(self, scan_id: str) -> Mapping[str, int | float | str | None]: ...

    def event_page(
        self,
        scan_id: str,
        *,
        after_seq: int = 0,
        limit: int = 256,
    ) -> ScanEventPage: ...

    def artifacts(self, scan_id: str) -> Sequence[ArtifactToSeal]: ...

    def finding_occurrences(self, scan_id: str) -> Sequence[FindingOccurrenceRecord]: ...

    def control_profiles(self, scan_id: str) -> Sequence[ControlProfileEntry]: ...

    def control_assessments(self, scan_id: str) -> Sequence[ControlAssessmentEntry]: ...


_PROGRESS_NAMES = {
    "files_total": "filesTotal",
    "files_reviewed": "filesReviewed",
    "chunks_total": "chunksTotal",
    "candidates_total": "candidatesTotal",
    "validations_total": "validationsTotal",
    "findings_total": "findingsTotal",
    "controls_total": "controlsTotal",
    "controls_assessed": "controlsAssessed",
    "controls_violated": "controlsViolated",
    "controls_follow_up": "controlsFollowUp",
    "current_pass": "currentPass",
    "current_focus": "currentFocus",
    "no_new_streak": "noNewStreak",
    "consecutive_errors": "consecutiveErrors",
    "deep_stop_reason": "deepStopReason",
    "model_calls": "modelCalls",
    "agent_tasks": "agentTasks",
    "measured_input_tokens": "measuredInputTokens",
    "input_usage_unavailable_calls": "inputUsageUnavailableCalls",
    "wall_clock_seconds": "wallClockSeconds",
}

_ARTIFACT_LOGICAL_NAMES = {
    "manifest": "scan-manifest.json",
    "findings": "findings.json",
    "coverage": "coverage.json",
    "control_coverage": "control-coverage.json",
    "report": "report.md",
    "sarif": "exports/results.sarif",
}
_LEGACY_ARTIFACT_KINDS = frozenset(_ARTIFACT_LOGICAL_NAMES) - {"control_coverage"}
_CONTROL_ARTIFACT_KINDS = frozenset(_ARTIFACT_LOGICAL_NAMES)
_ARTIFACT_MEDIA_TYPES = {
    "manifest": "application/json",
    "findings": "application/json",
    "coverage": "application/json",
    "control_coverage": "application/json",
    "report": "text/markdown; charset=utf-8",
    "sarif": "application/sarif+json",
}


@dataclass(frozen=True, slots=True)
class _WaitSnapshot:
    scan_id: str
    status: ScanStatus
    events: tuple[ScanEvent, ...]
    global_latest_seq: int
    has_more: bool
    progress: Mapping[str, Any]


class ScanQueryService:
    """Read-only projection over the durable scan ledger and sealed artifacts."""

    def __init__(
        self,
        repository: ScanQueryRepository,
        *,
        event_limit: int = 256,
        poll_seconds: float = 0.1,
        max_artifact_bytes: int = 16 * 1024 * 1024,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        redactor: Redactor | None = None,
        schema_registry: SchemaRegistry | None = None,
    ) -> None:
        if event_limit < 1:
            raise ValueError("event_limit must be positive")
        if poll_seconds <= 0:
            raise ValueError("poll_seconds must be positive")
        if max_artifact_bytes < 1:
            raise ValueError("max_artifact_bytes must be positive")
        self._repository = repository
        self._event_limit = event_limit
        self._poll_seconds = poll_seconds
        self._max_artifact_bytes = max_artifact_bytes
        self._monotonic = monotonic
        self._sleep = sleep
        self._redactor = redactor or Redactor()
        self._schemas = schema_registry or SchemaRegistry()

    def status(self, scan_id: str) -> dict[str, Any]:
        record = self._record(scan_id)
        return self._status_payload(record)

    async def wait(
        self,
        scan_id: str,
        after_seq: int = 0,
        timeout_ms: int = 30_000,
    ) -> dict[str, Any]:
        if isinstance(after_seq, bool) or after_seq < 0:
            raise ScanQueryError("INVALID_ARGUMENT", "afterSeq must be non-negative")
        if isinstance(timeout_ms, bool) or timeout_ms < 0:
            raise ScanQueryError("INVALID_ARGUMENT", "timeoutMs must be non-negative")
        deadline = self._monotonic() + timeout_ms / 1_000
        current = self._wait_snapshot(scan_id, after_seq)
        if current.events or current.status.is_terminal:
            return self._wait_payload(after_seq, current, timed_out=False)

        while True:
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                return self._wait_payload(after_seq, current, timed_out=True)

            # Start the polling window, then query again. An event committed
            # between the initial query and poll registration is observed by
            # this second read instead of becoming a lost wake-up.
            poll: asyncio.Future[None] = asyncio.ensure_future(
                self._sleep(min(self._poll_seconds, remaining))
            )
            second = self._wait_snapshot(scan_id, after_seq)
            if second.events or second.status.is_terminal:
                poll.cancel()
                with suppress(asyncio.CancelledError):
                    await poll
                return self._wait_payload(after_seq, second, timed_out=False)
            await poll
            current = self._wait_snapshot(scan_id, after_seq)
            if current.events or current.status.is_terminal:
                return self._wait_payload(after_seq, current, timed_out=False)

    def result(self, scan_id: str) -> dict[str, Any]:
        record = self._record(scan_id)
        self._require_formal_contract(record)
        try:
            references = tuple(self._repository.artifacts(scan_id))
            context = self._repository.get_scan_context(scan_id)
        except (KeyError, RepositoryError, TypeError, ValueError) as exc:
            raise self._unavailable(record, "sealed artifact ledger is unavailable") from exc
        control_catalog_scan = _recipe_has_control_catalog(context.recipe)
        expected_kinds = (
            _CONTROL_ARTIFACT_KINDS if control_catalog_scan else _LEGACY_ARTIFACT_KINDS
        )
        kinds = tuple(item.kind for item in references)
        if len(kinds) != len(set(kinds)) or set(kinds) != expected_kinds:
            label = "sealed control artifact set" if control_catalog_scan else "sealed artifact set"
            raise self._unavailable(record, f"{label} is incomplete or inconsistent")
        if control_catalog_scan:
            self._verify_control_generation(record, context, references)
        artifacts = [self._artifact_payload(item) for item in references]
        return {
            "scanId": scan_id,
            "status": record.status.value,
            "partial": record.status is ScanStatus.COMPLETED_PARTIAL,
            "terminalReason": record.terminal_reason,
            "artifacts": artifacts,
        }

    def _verify_control_generation(
        self,
        record: ScanRecord,
        context: Any,
        references: Sequence[ArtifactToSeal],
    ) -> None:
        try:
            output_root = Path(str(context.output_dir))
            store = ArtifactStore(
                repository_root=Path(str(context.target_path)),
                scan_root=output_root,
                schema_registry=self._schemas,
            )
            artifact_refs: list[ArtifactRef] = []
            generation_ids: set[str] = set()
            refs_by_kind: dict[str, ArtifactRef] = {}
            for reference in references:
                logical_name = _ARTIFACT_LOGICAL_NAMES[reference.kind]
                if reference.media_type != _ARTIFACT_MEDIA_TYPES[reference.kind]:
                    raise ArtifactError("sealed artifact media type does not match its kind")
                relative_path = canonical_relative_path(reference.relative_path)
                parts = relative_path.split("/")
                if len(parts) < 3 or parts[0] != "generations":
                    raise ArtifactError("sealed artifact is outside a canonical generation")
                generation_id = parts[1]
                if relative_path != f"generations/{generation_id}/{logical_name}":
                    raise ArtifactError("sealed artifact path does not match its kind")
                generation_ids.add(generation_id)
                candidate = store.root.joinpath(*parts)
                size = candidate.lstat().st_size
                if size > self._max_artifact_bytes:
                    raise ArtifactError("sealed control artifact exceeds the read limit")
                artifact_ref = ArtifactRef(
                    logical_name,
                    relative_path,
                    reference.media_type,
                    reference.sha256,
                    size,
                )
                artifact_refs.append(artifact_ref)
                refs_by_kind[reference.kind] = artifact_ref
            if len(generation_ids) != 1:
                raise ArtifactError("sealed artifacts do not share one generation")
            generation_id = next(iter(generation_ids))
            prepared = PreparedArtifactSet(
                generation_id=generation_id,
                relative_path=f"generations/{generation_id}",
                scan_id=record.scan_id,
                scan_status=record.status.value,
                artifacts=tuple(artifact_refs),
            )
            generation_contents = store.read_verified_generation(
                prepared, max_bytes=self._max_artifact_bytes
            )
            payloads: dict[str, Mapping[str, Any]] = {}
            documents: dict[str, ContractDocument] = {}
            contract_names = {
                "manifest": "manifest.json",
                "findings": "findings.json",
                "coverage": "coverage.json",
                "control_coverage": "control-coverage.json",
            }
            for kind, name in contract_names.items():
                contract_reference = refs_by_kind[kind]
                content = generation_contents[contract_reference.logical_name]
                payload = json.loads(content)
                if not isinstance(payload, Mapping):
                    raise ContractError("sealed contract document is not an object")
                payloads[kind] = payload
                documents[kind] = ContractDocument(
                    name,
                    payload,
                    content,
                    hashlib.sha256(content).hexdigest(),
                )
            verify_contract_bundle(
                ContractBundle(
                    documents["manifest"],
                    documents["findings"],
                    documents["coverage"],
                    documents["control_coverage"],
                ),
                self._schemas,
            )
            manifest = payloads["manifest"]
            if (
                manifest.get("scanId") != record.scan_id
                or manifest.get("targetId") != record.target_id
                or manifest.get("scanStatus") != record.status.value
                or manifest.get("terminalReason") != record.terminal_reason
            ):
                raise ContractError("sealed contract disagrees with the terminal scan ledger")
            if _recipe_control_catalog_value(
                context.recipe
            ) != _recipe_control_catalog_value(manifest.get("recipe")):
                raise ContractError(
                    "sealed control catalog marker disagrees with the scan ledger"
                )
            findings = payloads["findings"].get("findings")
            if not isinstance(findings, list):
                raise ContractError("sealed findings contract is not an array")
            self._require_authoritative_occurrences(record, tuple(findings))
            self._require_authoritative_control_ledger(
                record, payloads["control_coverage"]
            )
            expected_report = render_markdown(
                payloads["manifest"],
                payloads["findings"],
                payloads["coverage"],
                payloads["control_coverage"],
            ).encode("utf-8")
            if generation_contents[refs_by_kind["report"].logical_name] != expected_report:
                raise ContractError("sealed report disagrees with canonical control contracts")
            expected_sarif = canonical_bytes(
                render_sarif(
                    payloads["manifest"],
                    payloads["findings"],
                    payloads["coverage"],
                    payloads["control_coverage"],
                )
            )
            if generation_contents[refs_by_kind["sarif"].logical_name] != expected_sarif:
                raise ContractError("sealed SARIF disagrees with canonical control contracts")
        except (
            ArtifactError,
            ContractError,
            DomainError,
            json.JSONDecodeError,
            KeyError,
            OSError,
            RepositoryError,
            TypeError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise self._unavailable(
                record, "sealed control artifact failed authoritative control ledger verification"
            ) from exc

    def _require_authoritative_control_ledger(
        self, record: ScanRecord, control: Mapping[str, Any]
    ) -> None:
        profiles = tuple(self._repository.control_profiles(record.scan_id))
        assessments = tuple(self._repository.control_assessments(record.scan_id))
        expected_profiles = tuple(
            {
                "profileId": item.profile_id,
                "applicable": item.applicable,
                "source": item.source_kind,
                "evidenceReference": item.evidence_reference,
                "evidenceDigest": item.evidence_digest,
                "mayProveNotApplicable": item.source_kind != "model_advisory",
            }
            for item in profiles
        )
        expected_assessments = tuple(
            {
                "controlId": item.control_id,
                "disposition": item.disposition,
                "reason": item.reason,
                "observationIds": list(item.observation_ids),
                "candidateIds": list(item.candidate_ids),
                "findingIds": list(item.finding_ids),
            }
            for item in assessments
        )
        actual_profiles = tuple(control.get("profiles", ()))
        actual_assessments = tuple(
            {
                key: item.get(key)
                for key in (
                    "controlId",
                    "disposition",
                    "reason",
                    "observationIds",
                    "candidateIds",
                    "findingIds",
                )
            }
            for item in _mapping_items(control.get("assessments"))
        )
        if actual_profiles != expected_profiles or actual_assessments != expected_assessments:
            raise ContractError("control artifact disagrees with the authoritative control ledger")
        counts = control.get("counts")
        if not isinstance(counts, Mapping):
            raise ContractError("control artifact counts are missing")
        dispositions = counts.get("byDisposition")
        if not isinstance(dispositions, Mapping):
            raise ContractError("control artifact disposition counts are missing")
        progress = self._repository.scan_progress(record.scan_id)
        expected_progress = {
            "controls_total": counts.get("total"),
            "controls_assessed": sum(
                _required_count(dispositions, key)
                for key in ("met", "violated", "notApplicable", "needsFollowUp")
            ),
            "controls_violated": _required_count(dispositions, "violated"),
            "controls_follow_up": _required_count(dispositions, "needsFollowUp"),
            "control_projection_recorded": 1,
        }
        if any(progress.get(key) != value for key, value in expected_progress.items()):
            raise ContractError("control artifact counts disagree with durable progress")

    def finding(self, scan_id: str, finding_id: str) -> dict[str, Any]:
        record = self._record(scan_id)
        self._require_formal_contract(record)
        reference = next(
            (item for item in self._repository.artifacts(scan_id) if item.kind == "findings"),
            None,
        )
        if reference is None:
            raise self._unavailable(record, "sealed findings artifact is unavailable")
        try:
            context = self._repository.get_scan_context(scan_id)
            output_root = Path(str(context.output_dir))
            candidate = output_root / reference.relative_path
            size = candidate.lstat().st_size
            if size > self._max_artifact_bytes:
                raise ArtifactError("sealed findings artifact exceeds the read limit")
            artifact = ArtifactRef(
                "findings.json",
                reference.relative_path,
                reference.media_type,
                reference.sha256,
                size,
            )
            store = ArtifactStore(
                repository_root=Path(str(context.target_path)),
                scan_root=output_root,
                schema_registry=self._schemas,
            )
            payload = json.loads(
                store.read_verified(artifact, max_bytes=self._max_artifact_bytes)
            )
            self._schemas.validate("findings-v1", payload)
            findings = payload["findings"]
        except (
            ArtifactError,
            ContractError,
            json.JSONDecodeError,
            OSError,
            TypeError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise self._unavailable(record, "sealed findings artifact failed verification") from exc

        self._require_authoritative_occurrences(record, tuple(findings))
        for finding in findings:
            if finding.get("findingId") == finding_id:
                return {
                    "scanId": scan_id,
                    "dataClassification": "untrusted_scan_output",
                    "finding": dict(finding),
                }
        raise ScanQueryError(
            "FINDING_NOT_FOUND",
            "finding does not exist in the sealed scan result",
            details={"scanId": scan_id, "findingId": finding_id},
        )

    def _require_authoritative_occurrences(
        self, record: ScanRecord, findings: Sequence[Mapping[str, Any]]
    ) -> None:
        try:
            occurrences = tuple(self._repository.finding_occurrences(record.scan_id))
        except (KeyError, TypeError, ValueError) as exc:
            raise self._unavailable(
                record, "sealed finding failed authoritative ledger verification"
            ) from exc
        occurrences_by_id = {item.finding_id: item for item in occurrences}
        findings_by_id = {str(item["findingId"]): item for item in findings}
        if (
            len(occurrences_by_id) != len(occurrences)
            or len(findings_by_id) != len(findings)
            or set(occurrences_by_id) != set(findings_by_id)
        ):
            raise self._unavailable(
                record, "sealed finding failed authoritative ledger verification"
            )
        for finding_id, finding in findings_by_id.items():
            occurrence = occurrences_by_id[finding_id]
            expected = (
                occurrence.scan_id == record.scan_id,
                bool(occurrence.candidate_id),
                not occurrence.provisional,
                occurrence.occurrence_id == finding.get("occurrenceId"),
                occurrence.title == finding.get("title"),
                occurrence.summary == finding.get("summary"),
                occurrence.severity == finding.get("severity"),
                occurrence.confidence == finding.get("confidence"),
            )
            if not all(expected):
                raise self._unavailable(
                    record, "sealed finding failed authoritative ledger verification"
                )

    def _record(self, scan_id: str) -> ScanRecord:
        try:
            return self._repository.get_scan(scan_id)
        except KeyError as exc:
            raise ScanQueryError(
                "SCAN_NOT_FOUND",
                "scan does not exist",
                details={"scanId": scan_id},
            ) from exc

    def _status_payload(self, record: ScanRecord) -> dict[str, Any]:
        return {
            "scanId": record.scan_id,
            "targetId": record.target_id,
            "status": record.status.value,
            "phase": record.phase.value,
            "terminal": record.status.is_terminal,
            "terminalReason": record.terminal_reason,
            "leaseGeneration": record.lease_generation,
            "progress": self._progress(record.scan_id),
        }

    def _progress(self, scan_id: str) -> dict[str, Any]:
        persisted = self._repository.scan_progress(scan_id)
        return {
            public_name: persisted[name]
            for name, public_name in _PROGRESS_NAMES.items()
            if name in persisted
        }

    def _wait_snapshot(self, scan_id: str, after_seq: int) -> _WaitSnapshot:
        try:
            page = self._repository.event_page(
                scan_id, after_seq=after_seq, limit=self._event_limit
            )
        except KeyError as exc:
            raise ScanQueryError(
                "SCAN_NOT_FOUND",
                "scan does not exist",
                details={"scanId": scan_id},
            ) from exc
        return _WaitSnapshot(
            page.scan_id,
            page.status,
            page.events,
            page.global_latest_seq,
            page.has_more,
            self._progress(scan_id),
        )

    def _wait_payload(
        self,
        after_seq: int,
        snapshot: _WaitSnapshot,
        *,
        timed_out: bool,
    ) -> dict[str, Any]:
        events = [self._event_payload(item) for item in snapshot.events]
        latest_seq = events[-1]["seq"] if events else after_seq
        terminal = (
            snapshot.status.is_terminal
            and not snapshot.has_more
            and latest_seq >= snapshot.global_latest_seq
        )
        return {
            "scanId": snapshot.scan_id,
            "status": snapshot.status.value,
            "terminal": terminal,
            "latestSeq": latest_seq,
            "hasMore": snapshot.has_more,
            "events": events,
            "progress": dict(snapshot.progress),
            "timedOut": timed_out,
        }

    def _event_payload(self, event: ScanEvent) -> dict[str, Any]:
        redacted = self._redactor.value(event.payload)
        if not isinstance(redacted, Mapping):  # pragma: no cover - event type guarantees it
            redacted = {}
        return {
            "seq": event.seq,
            "type": event.event_type,
            "phase": event.phase.value,
            "payload": dict(redacted),
            "createdAt": event.created_at,
            "terminal": event.is_terminal,
        }

    @staticmethod
    def _artifact_payload(artifact: ArtifactToSeal) -> dict[str, str]:
        return {
            "kind": artifact.kind,
            "path": artifact.relative_path,
            "mediaType": artifact.media_type,
            "sha256": artifact.sha256,
        }

    @staticmethod
    def _require_formal_contract(record: ScanRecord) -> None:
        if record.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
            raise ScanQueryError(
                "SCAN_NOT_TERMINAL",
                "scan has not reached a terminal state",
                details={"scanId": record.scan_id, "status": record.status.value},
            )
        if not record.status.has_formal_contract:
            raise ScanQueryService._unavailable(
                record,
                "terminal scan has no formal finding contract",
            )

    @staticmethod
    def _unavailable(record: ScanRecord, message: str) -> ScanQueryError:
        return ScanQueryError(
            "SCAN_RESULT_UNAVAILABLE",
            message,
            details={
                "diagnosticsRef": {
                    "kind": "scan_terminal",
                    "scanId": record.scan_id,
                    "status": record.status.value,
                    "terminalReason": record.terminal_reason,
                }
            },
        )


def _recipe_has_control_catalog(recipe: object) -> bool:
    if not isinstance(recipe, Mapping):
        return False
    resources = recipe.get("resources")
    return isinstance(resources, Mapping) and "controlCatalog" in resources


def _recipe_control_catalog_value(recipe: object) -> object | None:
    if not isinstance(recipe, Mapping):
        return None
    resources = recipe.get("resources")
    if not isinstance(resources, Mapping):
        return None
    return resources.get("controlCatalog")


def _mapping_items(value: Any) -> tuple[Mapping[str, Any], ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return ()
    return tuple(item for item in value if isinstance(item, Mapping))


def _required_count(counts: Mapping[str, Any], key: str) -> int:
    value = counts.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ContractError(f"control artifact count {key} is invalid")
    return value
