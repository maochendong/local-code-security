from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from code_security.adapters.inventory import Inventory
from code_security.application.candidates import (
    CandidateError,
    CandidateLedger,
    ValidationDisposition,
)
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import ContractError, SchemaRegistry
from code_security.domain import (
    BASELINE_RISK_SURFACES,
    CoverageSnapshot,
    FileCoverageSnapshot,
    FileDisposition,
    IdentityStrength,
    ScanStatus,
    SurfaceCoverage,
)


@dataclass(frozen=True, slots=True)
class ContractDocument:
    name: str
    payload: Mapping[str, Any]
    content: bytes
    sha256: str


@dataclass(frozen=True, slots=True)
class ContractBundle:
    manifest: ContractDocument
    findings: ContractDocument
    coverage: ContractDocument

    @property
    def documents(self) -> tuple[ContractDocument, ...]:
        return (self.manifest, self.findings, self.coverage)


def build_contract_bundle(
    *,
    scan_id: str,
    inventory: Inventory,
    status: ScanStatus,
    terminal_reason: str | None,
    recipe: Mapping[str, Any],
    started_at: datetime,
    completed_at: datetime,
    ledger: CandidateLedger,
    file_coverage: FileCoverageSnapshot,
    surface_coverage: CoverageSnapshot,
    mode: Literal["standard", "deep"] = "standard",
    registry: SchemaRegistry | None = None,
) -> ContractBundle:
    if mode not in {"standard", "deep"}:
        raise ContractError("scan mode must be standard or deep")
    if status not in {ScanStatus.COMPLETED, ScanStatus.COMPLETED_PARTIAL}:
        raise ContractError("formal contracts require a completed scan status")
    if status is ScanStatus.COMPLETED and terminal_reason is not None:
        raise ContractError("a complete scan cannot have a terminal reason")
    if status is ScanStatus.COMPLETED_PARTIAL and not (
        terminal_reason and terminal_reason.strip()
    ):
        raise ContractError("a partial scan requires a terminal reason")
    if started_at.tzinfo is None or completed_at.tzinfo is None:
        raise ContractError("contract timestamps must be timezone-aware")
    if completed_at < started_at:
        raise ContractError("completed_at cannot precede started_at")

    files_by_path = {item.path: item for item in inventory.files}
    coverage_by_path = {item.path: item for item in file_coverage.files}
    if set(files_by_path) != set(coverage_by_path):
        raise ContractError("file coverage must exactly match deterministic inventory")
    if not file_coverage.is_closed_for_partial:
        raise ContractError("formal contracts cannot contain pending files")
    if status is ScanStatus.COMPLETED and not file_coverage.is_complete:
        raise ContractError("complete contracts cannot contain failed or unreviewed files")
    if status is ScanStatus.COMPLETED:
        surface_coverage.require_complete()
    elif not surface_coverage.is_closed_for_partial:
        raise ContractError("partial contracts must disposition every baseline surface")

    findings: list[dict[str, Any]] = []
    for candidate in ledger.candidates:
        if candidate.validation is None:
            raise ContractError(f"candidate lacks a final validation: {candidate.candidate_id}")
        if candidate.validation.disposition is ValidationDisposition.REPORTABLE:
            if candidate.identity_strength is not IdentityStrength.STRONG:
                raise ContractError(
                    f"reportable candidate lacks a strong identity: {candidate.candidate_id}"
                )
            try:
                findings.append(candidate.finding_payload(scan_id))
            except CandidateError as exc:
                raise ContractError(str(exc)) from exc

    findings.sort(key=lambda item: (item["severity"], item["fingerprint"]))
    manifest_payload: dict[str, Any] = {
        "schemaVersion": "scan-manifest-v1",
        "scanId": scan_id,
        "targetId": inventory.target_id,
        "snapshotDigest": inventory.snapshot_digest,
        "scanStatus": status.value,
        "terminalReason": terminal_reason,
        "mode": mode,
        "coverageComplete": status is ScanStatus.COMPLETED,
        "recipe": dict(recipe),
        "startedAt": _rfc3339(started_at),
        "completedAt": _rfc3339(completed_at),
        "unreviewedSummary": [
            {
                "path": item.path,
                "reason": item.machine_reason,
                "lastAttemptPhase": (
                    item.last_attempt_phase.value if item.last_attempt_phase else None
                ),
            }
            for item in file_coverage.files
            if item.disposition in {FileDisposition.FAILED, FileDisposition.NOT_REVIEWED}
        ],
    }
    findings_payload: dict[str, Any] = {
        "schemaVersion": "findings-v1",
        "scanId": scan_id,
        "scanStatus": status.value,
        "terminalReason": terminal_reason,
        "findings": findings,
    }
    coverage_payload: dict[str, Any] = {
        "schemaVersion": "coverage-v1",
        "scanId": scan_id,
        "scanStatus": status.value,
        "terminalReason": terminal_reason,
        "complete": status is ScanStatus.COMPLETED,
        "files": [
            {
                "path": item.path,
                "digest": files_by_path[item.path].digest,
                "disposition": item.disposition.value,
                "reason": item.machine_reason,
            }
            for item in sorted(file_coverage.files, key=lambda value: value.path)
        ],
        "surfaces": [_surface_payload(item) for item in surface_coverage.surfaces],
        "openQuestions": [item.question for item in surface_coverage.open_questions],
    }

    schema_registry = registry or SchemaRegistry()
    schema_registry.validate("scan-manifest-v1", manifest_payload)
    schema_registry.validate("findings-v1", findings_payload)
    schema_registry.validate("coverage-v1", coverage_payload)
    _verify_cross_references(
        inventory,
        ledger,
        findings_payload,
        coverage_payload,
        status,
    )
    return ContractBundle(
        _document("manifest.json", manifest_payload),
        _document("findings.json", findings_payload),
        _document("coverage.json", coverage_payload),
    )


def verify_contract_bundle(
    bundle: ContractBundle, registry: SchemaRegistry | None = None
) -> None:
    schema_registry = registry or SchemaRegistry()
    for document, schema_name in zip(
        bundle.documents,
        ("scan-manifest-v1", "findings-v1", "coverage-v1"),
        strict=True,
    ):
        if canonical_bytes(document.payload) != document.content:
            raise ContractError(f"{document.name} is not canonical JSON")
        if hashlib.sha256(document.content).hexdigest() != document.sha256:
            raise ContractError(f"{document.name} digest mismatch")
        schema_registry.validate(schema_name, document.payload)
    scan_ids = {document.payload["scanId"] for document in bundle.documents}
    statuses = {document.payload["scanStatus"] for document in bundle.documents}
    reasons = {document.payload.get("terminalReason") for document in bundle.documents}
    if len(scan_ids) != 1 or len(statuses) != 1 or len(reasons) != 1:
        raise ContractError("contract documents disagree on scan identity or status")


def _verify_cross_references(
    inventory: Inventory,
    ledger: CandidateLedger,
    findings: Mapping[str, Any],
    coverage: Mapping[str, Any],
    status: ScanStatus,
) -> None:
    inventory_paths = {item.path for item in inventory.files}
    candidate_ids = {item.candidate_id for item in ledger.candidates}
    fingerprints: set[str] = set()
    for finding in findings["findings"]:
        fingerprint = finding["fingerprint"]
        if fingerprint in fingerprints:
            raise ContractError("findings contain a duplicate fingerprint")
        fingerprints.add(fingerprint)
        for location in finding["locations"]:
            if location["path"] not in inventory_paths:
                raise ContractError("finding location is outside inventory")
    surfaces = coverage["surfaces"]
    taxonomy_ids = [item["taxonomyId"] for item in surfaces]
    expected = {item.value for item in BASELINE_RISK_SURFACES}
    if len(taxonomy_ids) != len(expected) or set(taxonomy_ids) != expected:
        raise ContractError("coverage must contain each baseline surface exactly once")
    for surface in surfaces:
        unknown = set(surface.get("candidateIds", ())) - candidate_ids
        if unknown:
            raise ContractError("coverage references an unknown candidate")
    if (status is ScanStatus.COMPLETED) is not bool(coverage["complete"]):
        raise ContractError("coverage completeness disagrees with scan status")


def _document(name: str, payload: Mapping[str, Any]) -> ContractDocument:
    content = canonical_bytes(payload)
    return ContractDocument(name, payload, content, hashlib.sha256(content).hexdigest())


def _surface_payload(item: SurfaceCoverage) -> dict[str, Any]:
    if item.disposition is None:
        raise ContractError(f"coverage surface remains open: {item.surface.value}")
    return {
        "taxonomyId": item.surface.value,
        "disposition": item.disposition.value,
        "reason": item.reason or f"scan_{item.disposition.value}",
        "candidateIds": sorted(item.candidate_refs),
    }


def _rfc3339(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
