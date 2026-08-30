from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

from code_security.domain.errors import DomainError
from code_security.domain.models import canonical_relative_path


class ReportProjectionError(ValueError):
    """Raised when authoritative JSON cannot be safely projected."""


def render_sarif(
    manifest: Mapping[str, Any],
    findings_document: Mapping[str, Any],
    coverage: Mapping[str, Any],
    control_coverage: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project authoritative contract JSON to a deterministic SARIF 2.1.0 value."""

    scan_status = str(manifest.get("scanStatus", ""))
    partial = scan_status == "completed_partial"
    findings = sorted(
        _mapping_items(findings_document.get("findings")),
        key=lambda item: str(item.get("findingId", "")),
    )
    rule_ids = sorted({_rule_id(item) for item in findings})
    rules = [
        {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": f"Code security finding: {rule_id}"},
        }
        for rule_id in rule_ids
    ]
    results = [_finding_result(item, scan_status=scan_status) for item in findings]

    unreviewed_summary = manifest.get("unreviewedSummary", [])
    failed_review_items = [
        {
            "path": item.get("path"),
            "disposition": item.get("disposition"),
            "reason": item.get("reason"),
        }
        for item in _mapping_items(coverage.get("files"))
        if item.get("disposition") in {"failed", "not_reviewed"}
    ]
    properties: dict[str, Any] = {
        "scanId": manifest.get("scanId"),
        "scanStatus": scan_status,
        "terminalReason": manifest.get("terminalReason"),
        "coverageComplete": manifest.get("coverageComplete") is True,
        "unreviewedSummary": unreviewed_summary,
        "failedReviewItems": failed_review_items,
    }
    invocation_properties = dict(properties)
    if control_coverage is not None:
        invocation_properties.update(
            {
                "controlCoveragePresent": True,
                "controlCoverageComplete": (
                    control_coverage.get("controlCoverageComplete") is True
                ),
            }
        )
    invocation: dict[str, Any] = {
        "executionSuccessful": not partial,
        "properties": invocation_properties,
    }
    if partial:
        invocation["toolExecutionNotifications"] = [
            {
                "level": "warning",
                "message": {"text": "Incomplete scan: results cover only the reviewed scope."},
            }
        ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "automationDetails": {"id": str(manifest.get("scanId", ""))},
                "tool": {
                    "driver": {
                        "name": "Local Code Security",
                        "informationUri": "https://github.com/openai/codex-security",
                        "rules": rules,
                    }
                },
                "invocations": [invocation],
                "results": results,
                "properties": properties,
            }
        ],
    }


def _finding_result(finding: Mapping[str, Any], *, scan_status: str) -> dict[str, Any]:
    severity = str(finding.get("severity", "low"))
    result: dict[str, Any] = {
        "ruleId": _rule_id(finding),
        "level": _sarif_level(severity),
        "message": {"text": str(finding.get("summary", ""))},
        "fingerprints": {"codeSecurity/v1": str(finding.get("fingerprint", ""))},
        "properties": {
            "scanStatus": scan_status,
            "findingId": finding.get("findingId"),
            "occurrenceId": finding.get("occurrenceId"),
            "familyId": finding.get("familyId"),
            "severity": severity,
            "confidence": finding.get("confidence"),
            "attackPath": finding.get("attackPath"),
        },
    }
    locations = [
        projected
        for item in _mapping_items(finding.get("locations"))
        if (projected := _physical_location(item)) is not None
    ]
    if locations:
        result["locations"] = locations
    return result


def _physical_location(location: Mapping[str, Any]) -> dict[str, Any] | None:
    raw_path = location.get("path")
    if raw_path is None:
        return None
    if not isinstance(raw_path, str):
        raise ReportProjectionError("finding location path must be text")
    try:
        path = canonical_relative_path(raw_path)
    except DomainError as exc:
        raise ReportProjectionError(f"unsafe finding location path: {raw_path!r}") from exc

    physical: dict[str, Any] = {"artifactLocation": {"uri": quote(path, safe="/-._~")}}
    start_line = _positive_integer(location.get("startLine"), "startLine")
    end_line = _positive_integer(location.get("endLine"), "endLine")
    start_column = _positive_integer(location.get("startColumn"), "startColumn")
    end_column = _positive_integer(location.get("endColumn"), "endColumn")
    if start_line is not None:
        region: dict[str, int] = {"startLine": start_line}
        if end_line is not None:
            if end_line < start_line:
                raise ReportProjectionError("finding location endLine precedes startLine")
            region["endLine"] = end_line
        if start_column is not None:
            region["startColumn"] = start_column
        if end_column is not None:
            region["endColumn"] = end_column
        physical["region"] = region
    elif any(value is not None for value in (end_line, start_column, end_column)):
        raise ReportProjectionError("finding location region requires startLine")
    return {"physicalLocation": physical}


def _positive_integer(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ReportProjectionError(f"finding location {label} must be a positive integer")
    return int(value)


def _rule_id(finding: Mapping[str, Any]) -> str:
    value = finding.get("ruleId") or finding.get("familyId")
    return str(value or "unknown-security-finding")


def _sarif_level(severity: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }.get(severity, "warning")


def _mapping_items(value: Any) -> list[Mapping[str, Any]]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    return [item for item in value if isinstance(item, Mapping)]
