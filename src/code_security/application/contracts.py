from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Literal

from code_security.adapters.inventory import Inventory
from code_security.application.candidates import (
    CandidateError,
    CandidateLedger,
    ValidationDisposition,
)
from code_security.contracts.canonical import canonical_bytes, canonical_sha256
from code_security.contracts.registry import ContractError, SchemaRegistry
from code_security.contracts.resources import ResourceError, ResourceRegistry
from code_security.domain import (
    BASELINE_RISK_SURFACES,
    CONTROL_PROFILES,
    ControlCatalog,
    ControlCatalogError,
    ControlCoverageSnapshot,
    CoverageSnapshot,
    FileCoverageSnapshot,
    FileDisposition,
    IdentityStrength,
    ScanStatus,
    SurfaceCoverage,
)

_CONTROL_OBSERVATION_ID_PATTERN = re.compile(r"^control-observation:[0-9a-f]{64}$")
_CANDIDATE_ID_PATTERN = re.compile(r"^candidate_[0-9a-f]{24}$")
_FINDING_ID_PATTERN = re.compile(r"^finding_[0-9a-f]{24}$")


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
    control_coverage: ContractDocument | None = None

    @property
    def documents(self) -> tuple[ContractDocument, ...]:
        base = (self.manifest, self.findings, self.coverage)
        if self.control_coverage is None:
            return base
        return (*base, self.control_coverage)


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
    control_coverage: ControlCoverageSnapshot | None = None,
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

    control_payload: dict[str, Any] | None = None
    recipe_catalog_digest = _recipe_control_catalog_digest(recipe)
    if control_coverage is None and recipe_catalog_digest is not None:
        raise ContractError(
            "a control-catalog scan requires a control-coverage contract"
        )
    if control_coverage is not None and recipe_catalog_digest is None:
        raise ContractError(
            "a control-coverage contract requires a control-catalog recipe marker"
        )
    trusted_catalog: ControlCatalog | None = None
    if recipe_catalog_digest is not None or control_coverage is not None:
        trusted_catalog = _bundled_control_catalog()
        if recipe_catalog_digest != trusted_catalog.digest:
            raise ContractError(
                "control-catalog recipe marker does not match the bundled control catalog"
            )
    if control_coverage is not None:
        assert trusted_catalog is not None
        control_payload = _control_coverage_payload(
            control_coverage,
            trusted_catalog=trusted_catalog,
            scan_id=scan_id,
            status=status,
            terminal_reason=terminal_reason,
        )
        _verify_control_cross_references(
            control_coverage,
            ledger=ledger,
            findings=findings_payload,
        )
        if status is ScanStatus.COMPLETED and not control_coverage.automatic_complete:
            raise ContractError(
                "a complete scan requires complete automatic control coverage"
            )

    schema_registry = registry or SchemaRegistry()
    schema_registry.validate("scan-manifest-v1", manifest_payload)
    schema_registry.validate("findings-v1", findings_payload)
    schema_registry.validate("coverage-v1", coverage_payload)
    if control_payload is not None:
        schema_registry.validate("control-coverage-v1", control_payload)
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
        (
            _document("control-coverage.json", control_payload)
            if control_payload is not None
            else None
        ),
    )


def verify_contract_bundle(
    bundle: ContractBundle, registry: SchemaRegistry | None = None
) -> None:
    schema_registry = registry or SchemaRegistry()
    schema_by_name = {
        "manifest.json": "scan-manifest-v1",
        "findings.json": "findings-v1",
        "coverage.json": "coverage-v1",
        "control-coverage.json": "control-coverage-v1",
    }
    document_names = tuple(document.name for document in bundle.documents)
    expected_names = {"manifest.json", "findings.json", "coverage.json"}
    if bundle.control_coverage is not None:
        expected_names.add("control-coverage.json")
    if len(document_names) != len(set(document_names)) or set(document_names) != expected_names:
        raise ContractError("contract bundle contains unknown, duplicate, or missing documents")
    for document in bundle.documents:
        schema_name = schema_by_name[document.name]
        if canonical_bytes(document.payload) != document.content:
            raise ContractError(f"{document.name} is not canonical JSON")
        if hashlib.sha256(document.content).hexdigest() != document.sha256:
            raise ContractError(f"{document.name} digest mismatch")
        schema_registry.validate(schema_name, document.payload)
        if document.name == "control-coverage.json":
            _verify_control_document(
                document.payload,
                trusted_catalog=_bundled_control_catalog(),
                findings=bundle.findings.payload,
            )
    scan_ids = {document.payload["scanId"] for document in bundle.documents}
    statuses = {document.payload["scanStatus"] for document in bundle.documents}
    reasons = {document.payload.get("terminalReason") for document in bundle.documents}
    if len(scan_ids) != 1 or len(statuses) != 1 or len(reasons) != 1:
        raise ContractError("contract documents disagree on scan identity or status")
    status = next(iter(statuses))
    reason = next(iter(reasons))
    if status == ScanStatus.COMPLETED.value and reason is not None:
        raise ContractError("a complete contract cannot have a terminal reason")
    if status == ScanStatus.COMPLETED_PARTIAL.value and not (
        isinstance(reason, str) and reason.strip()
    ):
        raise ContractError("a partial contract requires a terminal reason")
    recipe = bundle.manifest.payload.get("recipe")
    if not isinstance(recipe, Mapping):
        raise ContractError("manifest recipe is not an object")
    catalog_marker = _recipe_control_catalog_digest(recipe)
    has_control_document = bundle.control_coverage is not None
    if (catalog_marker is not None) is not has_control_document:
        raise ContractError(
            "control-catalog recipe marker and control document must be present together"
        )
    if catalog_marker is not None:
        if not isinstance(catalog_marker, str) or re.fullmatch(
            r"[0-9a-f]{64}", catalog_marker
        ) is None:
            raise ContractError("control-catalog recipe marker is not a lowercase SHA-256")
        assert bundle.control_coverage is not None
        if catalog_marker != bundle.control_coverage.payload["catalogDigest"]:
            raise ContractError("control catalog digest disagrees with the scan recipe")
        if catalog_marker != _bundled_control_catalog().digest:
            raise ContractError(
                "control-catalog recipe marker does not match the bundled control catalog"
            )


def _control_coverage_payload(
    snapshot: ControlCoverageSnapshot,
    *,
    trusted_catalog: ControlCatalog,
    scan_id: str,
    status: ScanStatus,
    terminal_reason: str | None,
) -> dict[str, Any]:
    if (
        snapshot.catalog.version != trusted_catalog.version
        or snapshot.catalog.digest != trusted_catalog.digest
        or canonical_bytes(snapshot.catalog.to_mapping())
        != canonical_bytes(trusted_catalog.to_mapping())
    ):
        raise ContractError("control coverage does not use the bundled control catalog")
    expected_control_ids = tuple(trusted_catalog.by_id)
    actual_control_ids = tuple(item.control_id for item in snapshot.assessments)
    if actual_control_ids != expected_control_ids:
        raise ContractError("control coverage must assess every catalog control exactly once")

    profiles = [
        {
            "profileId": item.profile_id,
            "applicable": item.applicable,
            "source": item.source,
            "evidenceReference": item.evidence_reference,
            "evidenceDigest": item.evidence_digest,
            "mayProveNotApplicable": item.may_prove_not_applicable,
        }
        for item in snapshot.applicability.decisions
    ]
    assessments = [
        {
            "controlId": item.control_id,
            "domain": trusted_catalog.by_id[item.control_id].domain,
            "assessmentMode": trusted_catalog.by_id[
                item.control_id
            ].assessment_mode.value,
            "disposition": item.disposition.value,
            "reason": item.reason,
            "observationIds": list(item.observation_ids),
            "candidateIds": list(item.candidate_ids),
            "findingIds": list(item.finding_ids),
        }
        for item in snapshot.assessments
    ]
    return {
        "schemaVersion": "control-coverage-v1",
        "scanId": scan_id,
        "scanStatus": status.value,
        "terminalReason": terminal_reason,
        "catalogVersion": trusted_catalog.version,
        "catalogDigest": trusted_catalog.digest,
        "applicabilityDigest": canonical_sha256(profiles),
        "controlCoverageComplete": snapshot.automatic_complete,
        "profiles": profiles,
        "assessments": assessments,
        "counts": _control_counts(assessments),
    }


def _control_counts(assessments: list[dict[str, Any]]) -> dict[str, Any]:
    disposition_keys = {
        "met": "met",
        "violated": "violated",
        "not_applicable": "notApplicable",
        "needs_follow_up": "needsFollowUp",
        "not_assessed": "notAssessed",
    }
    by_disposition = {value: 0 for value in disposition_keys.values()}
    by_domain: dict[str, int] = {}
    by_mode: dict[str, int] = {}
    for assessment in assessments:
        by_disposition[disposition_keys[assessment["disposition"]]] += 1
        domain = assessment["domain"]
        by_domain[domain] = by_domain.get(domain, 0) + 1
        mode = assessment["assessmentMode"]
        by_mode[mode] = by_mode.get(mode, 0) + 1
    return {
        "total": len(assessments),
        "byDisposition": by_disposition,
        "byDomain": [
            {"domain": domain, "total": total}
            for domain, total in sorted(by_domain.items())
        ],
        "byMode": [
            {"assessmentMode": mode, "total": total}
            for mode, total in sorted(by_mode.items())
        ],
    }


def _verify_control_cross_references(
    snapshot: ControlCoverageSnapshot,
    *,
    ledger: CandidateLedger,
    findings: Mapping[str, Any],
) -> None:
    known_candidates = {item.candidate_id: item for item in ledger.candidates}
    known_finding_ids = {item["findingId"] for item in findings["findings"]}
    seen_observation_ids: set[str] = set()
    for assessment in snapshot.assessments:
        if any(
            _CONTROL_OBSERVATION_ID_PATTERN.fullmatch(observation_id) is None
            for observation_id in assessment.observation_ids
        ):
            raise ContractError("control coverage references an unknown observation")
        duplicate_observations = seen_observation_ids.intersection(
            assessment.observation_ids
        )
        if duplicate_observations:
            raise ContractError("control coverage contains a duplicate observation reference")
        seen_observation_ids.update(assessment.observation_ids)
        unknown_candidates = set(assessment.candidate_ids) - set(known_candidates)
        if unknown_candidates:
            raise ContractError("control coverage references an unknown candidate")
        unknown_findings = set(assessment.finding_ids) - known_finding_ids
        if unknown_findings:
            raise ContractError("control coverage references an unknown finding")
        expected_findings = {
            known_candidates[candidate_id].finding_payload(ledger.scan_id)["findingId"]
            for candidate_id in assessment.candidate_ids
            if known_candidates[candidate_id].is_reportable
        }
        if set(assessment.finding_ids) != expected_findings:
            raise ContractError(
                "control coverage finding references do not match final candidates"
            )
        if not _violated_matches_findings(
            assessment.disposition.value, assessment.finding_ids
        ):
            raise ContractError("violated controls must exactly reference final Findings")


def _recipe_control_catalog_digest(recipe: Mapping[str, Any]) -> object | None:
    resources = recipe.get("resources")
    if not isinstance(resources, Mapping):
        return None
    return resources.get("controlCatalog")


def _verify_control_document(
    payload: Mapping[str, Any],
    *,
    trusted_catalog: ControlCatalog,
    findings: Mapping[str, Any],
) -> None:
    if (
        payload["catalogVersion"] != trusted_catalog.version
        or payload["catalogDigest"] != trusted_catalog.digest
    ):
        raise ContractError("control contract does not use the bundled control catalog")
    profiles = payload["profiles"]
    profile_ids = tuple(item["profileId"] for item in profiles)
    if profile_ids != CONTROL_PROFILES:
        raise ContractError("control profiles are not the exact frozen sorted set")
    if canonical_sha256(profiles) != payload["applicabilityDigest"]:
        raise ContractError("control applicability digest mismatch")
    assessments = payload["assessments"]
    control_ids = tuple(item["controlId"] for item in assessments)
    if control_ids != tuple(trusted_catalog.by_id):
        raise ContractError("control contract must assess all 110 bundled controls exactly once")
    expected_complete = all(
        item["assessmentMode"] == "manual_evidence"
        or item["disposition"] != "needs_follow_up"
        for item in assessments
    )
    if payload["controlCoverageComplete"] is not expected_complete:
        raise ContractError("control coverage completeness does not match assessments")
    if payload["scanStatus"] == "completed" and not expected_complete:
        raise ContractError("completed scan has incomplete automatic control coverage")
    known_finding_ids = {item["findingId"] for item in findings["findings"]}
    for item in assessments:
        definition = trusted_catalog.by_id[item["controlId"]]
        if (
            item["domain"] != definition.domain
            or item["assessmentMode"] != definition.assessment_mode.value
        ):
            raise ContractError(
                "control assessment metadata disagrees with the bundled control catalog"
            )
        if (
            item["disposition"] == "not_assessed"
            and definition.assessment_mode.value != "manual_evidence"
        ):
            raise ContractError("not_assessed is restricted to manual controls")
        if any(
            _CONTROL_OBSERVATION_ID_PATTERN.fullmatch(value) is None
            for value in item["observationIds"]
        ):
            raise ContractError("control contract has a non-canonical observation ID")
        if any(
            _CANDIDATE_ID_PATTERN.fullmatch(value) is None
            for value in item["candidateIds"]
        ):
            raise ContractError("control contract has a non-canonical Candidate ID")
        if any(
            _FINDING_ID_PATTERN.fullmatch(value) is None for value in item["findingIds"]
        ):
            raise ContractError("control contract has a non-canonical Finding ID")
        if set(item["findingIds"]) - known_finding_ids:
            raise ContractError("control coverage references an unknown finding")
        if not _violated_matches_findings(item["disposition"], item["findingIds"]):
            raise ContractError("violated controls must exactly reference final Findings")
    if payload["counts"] != _control_counts(list(assessments)):
        raise ContractError("control coverage counts do not match assessments")


def _violated_matches_findings(disposition: str, finding_ids: object) -> bool:
    return (disposition == "violated") is bool(finding_ids)


@lru_cache(maxsize=1)
def _bundled_control_catalog() -> ControlCatalog:
    try:
        return ControlCatalog.from_mapping(ResourceRegistry().control_catalog())
    except (ControlCatalogError, ResourceError, TypeError, ValueError) as exc:
        raise ContractError("bundled control catalog is invalid") from exc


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
