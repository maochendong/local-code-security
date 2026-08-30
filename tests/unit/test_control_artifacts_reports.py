from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_artifacts_reports import _documents, _store

from code_security.adapters.artifacts import ArtifactError, ArtifactStore, PreparedArtifactSet
from code_security.adapters.sqlite import (
    ArtifactToSeal,
    ControlAssessmentEntry,
    ControlProfileEntry,
    FindingOccurrenceRecord,
    ScanRecord,
)
from code_security.application.queries import ScanQueryError, ScanQueryService
from code_security.contracts.canonical import canonical_bytes, canonical_sha256
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import CONTROL_PROFILES, ControlCatalog, ScanPhase, ScanStatus
from code_security.mcp.tools import PublicMcpTools


def _control_document(
    manifest: dict[str, Any],
    findings: dict[str, Any],
) -> dict[str, Any]:
    catalog = ControlCatalog.from_mapping(ResourceRegistry().control_catalog())
    finding_id = "finding_" + "a" * 24
    findings["findings"][0]["findingId"] = finding_id
    profiles = [
        {
            "profileId": profile_id,
            "applicable": True,
            "source": "deterministic_signal",
            "evidenceReference": f"framework:{profile_id}",
            "evidenceDigest": canonical_sha256({"profileId": profile_id}),
            "mayProveNotApplicable": True,
        }
        for profile_id in CONTROL_PROFILES
    ]
    assessments: list[dict[str, Any]] = []
    for control in catalog.controls:
        disposition = (
            "not_assessed"
            if control.assessment_mode.value == "manual_evidence"
            else "met"
        )
        finding_ids: list[str] = []
        reason = "host_verified_positive_evidence"
        if control.control_id == "FS-008":
            disposition = "violated"
            finding_ids = [finding_id]
            candidate_ids = ["candidate_" + "b" * 24]
            reason = "Finding `injection` <script>alert(1)</script>"
        elif disposition == "not_assessed":
            reason = "manual_evidence_required"
            candidate_ids = []
        else:
            candidate_ids = []
        assessments.append(
            {
                "controlId": control.control_id,
                "domain": control.domain,
                "assessmentMode": control.assessment_mode.value,
                "disposition": disposition,
                "reason": reason,
                "observationIds": [],
                "candidateIds": candidate_ids,
                "findingIds": finding_ids,
            }
        )
    disposition_keys = {
        "met": "met",
        "violated": "violated",
        "not_applicable": "notApplicable",
        "needs_follow_up": "needsFollowUp",
        "not_assessed": "notAssessed",
    }
    dispositions = Counter(item["disposition"] for item in assessments)
    domains = Counter(item["domain"] for item in assessments)
    modes = Counter(item["assessmentMode"] for item in assessments)
    manifest["recipe"] = {
        **manifest["recipe"],
        "resources": {"controlCatalog": catalog.digest},
    }
    return {
        "schemaVersion": "control-coverage-v1",
        "scanId": manifest["scanId"],
        "scanStatus": manifest["scanStatus"],
        "terminalReason": manifest["terminalReason"],
        "catalogVersion": catalog.version,
        "catalogDigest": catalog.digest,
        "applicabilityDigest": canonical_sha256(profiles),
        "controlCoverageComplete": True,
        "profiles": profiles,
        "assessments": assessments,
        "counts": {
            "total": len(assessments),
            "byDisposition": {
                public: dispositions[internal]
                for internal, public in disposition_keys.items()
            },
            "byDomain": [
                {"domain": domain, "total": total}
                for domain, total in sorted(domains.items())
            ],
            "byMode": [
                {"assessmentMode": mode, "total": total}
                for mode, total in sorted(modes.items())
            ],
        },
    }


def test_new_generation_contains_six_artifacts_and_separate_control_report(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    controls = _control_document(manifest, findings)

    prepared = store.prepare_contract(
        manifest=manifest,
        findings=findings,
        coverage=coverage,
        control_coverage=controls,
    )

    assert {item.logical_name for item in prepared.artifacts} == {
        "scan-manifest.json",
        "findings.json",
        "coverage.json",
        "control-coverage.json",
        "report.md",
        "exports/results.sarif",
    }
    report = store.path_for(prepared.artifact("report.md")).read_text(encoding="utf-8")
    assert "## Vulnerability review coverage" in report
    assert "## Security control coverage" in report
    assert "### Violated controls" in report
    assert "### Manual evidence requirements" in report
    assert "`FS-008`" in report
    assert "`finding_aaaaaaaaaaaaaaaaaaaaaaaa`" in report
    assert "<script>" not in report

    sarif = json.loads(
        store.path_for(prepared.artifact("exports/results.sarif")).read_text(
            encoding="utf-8"
        )
    )
    invocation = sarif["runs"][0]["invocations"][0]
    assert invocation["properties"]["controlCoveragePresent"] is True
    assert invocation["properties"]["controlCoverageComplete"] is True
    assert len(sarif["runs"][0]["results"]) == len(findings["findings"])


def test_legacy_generation_remains_exactly_five_artifacts(tmp_path: Path) -> None:
    store: ArtifactStore = _store(tmp_path)
    manifest, findings, coverage = _documents()

    prepared = store.prepare_contract(
        manifest=manifest,
        findings=findings,
        coverage=coverage,
    )

    assert {item.logical_name for item in prepared.artifacts} == {
        "scan-manifest.json",
        "findings.json",
        "coverage.json",
        "report.md",
        "exports/results.sarif",
    }


def test_control_catalog_marker_cannot_stage_a_legacy_five_file_generation(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    catalog = ControlCatalog.from_mapping(ResourceRegistry().control_catalog())
    manifest["recipe"] = {
        **manifest["recipe"],
        "resources": {"controlCatalog": catalog.digest},
    }

    with pytest.raises(ArtifactError, match="control-catalog recipe marker"):
        store.prepare_contract(
            manifest=manifest,
            findings=findings,
            coverage=coverage,
        )


class _ControlQueryRepository:
    def __init__(
        self,
        *,
        target: Path,
        output: Path,
        prepared: PreparedArtifactSet,
        manifest: dict[str, Any],
        controls: dict[str, Any],
    ) -> None:
        self.record = ScanRecord(
            scan_id=str(manifest["scanId"]),
            target_id=str(manifest["targetId"]),
            status=ScanStatus(str(manifest["scanStatus"])),
            phase=ScanPhase.FINALIZATION,
            lease_id=None,
            lease_generation=1,
            executor_id=None,
            lease_expires_at=None,
            terminal_reason=manifest["terminalReason"],
        )
        self.context = SimpleNamespace(
            target_path=str(target),
            output_dir=str(output),
            recipe=manifest["recipe"],
        )
        kind_by_logical = {
            "scan-manifest.json": "manifest",
            "findings.json": "findings",
            "coverage.json": "coverage",
            "control-coverage.json": "control_coverage",
            "report.md": "report",
            "exports/results.sarif": "sarif",
        }
        self.artifact_rows = tuple(
            ArtifactToSeal(
                kind_by_logical[item.logical_name],
                item.relative_path,
                item.media_type,
                item.sha256,
            )
            for item in prepared.artifacts
        )
        self.profile_rows = tuple(
            ControlProfileEntry(
                item["profileId"],
                item["applicable"],
                item["source"],
                item["evidenceReference"],
                item["evidenceDigest"],
            )
            for item in controls["profiles"]
        )
        self.assessment_rows = tuple(
            ControlAssessmentEntry(
                item["controlId"],
                item["disposition"],
                tuple(item["observationIds"]),
                tuple(item["candidateIds"]),
                tuple(item["findingIds"]),
                item["reason"],
            )
            for item in controls["assessments"]
        )
        dispositions = controls["counts"]["byDisposition"]
        self.progress = {
            "controls_total": controls["counts"]["total"],
            "controls_assessed": (
                dispositions["met"]
                + dispositions["violated"]
                + dispositions["notApplicable"]
                + dispositions["needsFollowUp"]
            ),
            "controls_violated": dispositions["violated"],
            "controls_follow_up": dispositions["needsFollowUp"],
            "control_projection_recorded": 1,
        }
        violated = next(
            item
            for item in controls["assessments"]
            if item["controlId"] == "FS-008"
        )
        self.occurrences = (
            FindingOccurrenceRecord(
                occurrence_id="occurrence_1",
                finding_id=violated["findingIds"][0],
                scan_id=self.record.scan_id,
                candidate_id=violated["candidateIds"][0],
                provisional=False,
                title="Unsafe path <script>alert(1)</script>",
                summary="Attacker input reaches a file read.",
                severity="high",
                confidence=0.9,
            ),
        )

    def get_scan(self, scan_id: str) -> ScanRecord:
        assert scan_id == self.record.scan_id
        return self.record

    def get_scan_context(self, scan_id: str) -> Any:
        assert scan_id == self.record.scan_id
        return self.context

    def artifacts(self, scan_id: str) -> tuple[ArtifactToSeal, ...]:
        assert scan_id == self.record.scan_id
        return self.artifact_rows

    def control_profiles(self, scan_id: str) -> tuple[ControlProfileEntry, ...]:
        assert scan_id == self.record.scan_id
        return self.profile_rows

    def control_assessments(self, scan_id: str) -> tuple[ControlAssessmentEntry, ...]:
        assert scan_id == self.record.scan_id
        return self.assessment_rows

    def finding_occurrences(self, scan_id: str) -> tuple[FindingOccurrenceRecord, ...]:
        assert scan_id == self.record.scan_id
        return self.occurrences

    def scan_progress(self, scan_id: str) -> dict[str, int]:
        assert scan_id == self.record.scan_id
        return self.progress


def _control_query_repository(
    tmp_path: Path,
) -> tuple[_ControlQueryRepository, dict[str, Any]]:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    controls = _control_document(manifest, findings)
    prepared = store.prepare_contract(
        manifest=manifest,
        findings=findings,
        coverage=coverage,
        control_coverage=controls,
    )
    return (
        _ControlQueryRepository(
            target=tmp_path / "repository",
            output=store.root,
            prepared=prepared,
            manifest=manifest,
            controls=controls,
        ),
        controls,
    )


def _replace_generation_content(
    repository: _ControlQueryRepository,
    *,
    kind: str,
    content: bytes,
) -> None:
    logical_by_kind = {
        "manifest": "scan-manifest.json",
        "findings": "findings.json",
        "coverage": "coverage.json",
        "control_coverage": "control-coverage.json",
        "report": "report.md",
        "sarif": "exports/results.sarif",
    }
    output = Path(repository.context.output_dir)
    contents = {
        logical_by_kind[item.kind]: (output / item.relative_path).read_bytes()
        for item in repository.artifact_rows
    }
    contents[logical_by_kind[kind]] = content
    digest = hashlib.sha256()
    digest.update(b"code-security-artifact-generation-v1\0")
    for logical_name in sorted(contents):
        encoded = logical_name.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        digest.update(hashlib.sha256(contents[logical_name]).digest())
    generation_id = digest.hexdigest()
    generation = output / "generations" / generation_id
    generation.mkdir(mode=0o700)
    for logical_name, payload in contents.items():
        path = generation / logical_name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(payload)
        path.chmod(0o444)
    for directory in sorted(
        (item for item in generation.rglob("*") if item.is_dir()),
        key=lambda item: len(item.parts),
        reverse=True,
    ):
        directory.chmod(0o555)
    generation.chmod(0o555)
    repository.artifact_rows = tuple(
        replace(
            item,
            relative_path=(
                f"generations/{generation_id}/{logical_by_kind[item.kind]}"
            ),
            sha256=hashlib.sha256(contents[logical_by_kind[item.kind]]).hexdigest(),
        )
        for item in repository.artifact_rows
    )
def test_new_scan_query_rejects_missing_control_artifact_by_recipe_marker(
    tmp_path: Path,
) -> None:
    repository, _ = _control_query_repository(tmp_path)
    repository.artifact_rows = tuple(
        item for item in repository.artifact_rows if item.kind != "control_coverage"
    )

    with pytest.raises(ScanQueryError, match="control artifact"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]


def test_new_scan_query_returns_verified_six_file_generation(tmp_path: Path) -> None:
    repository, _ = _control_query_repository(tmp_path)

    result = ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]

    assert result["status"] == "completed"
    assert {item["kind"] for item in result["artifacts"]} == {
        "manifest",
        "findings",
        "coverage",
        "control_coverage",
        "report",
        "sarif",
    }


@pytest.mark.asyncio
async def test_public_mcp_result_returns_real_control_marker_six_file_generation(
    tmp_path: Path,
) -> None:
    repository, _ = _control_query_repository(tmp_path)
    tools = PublicMcpTools(
        submission=SimpleNamespace(),  # type: ignore[arg-type]
        query=ScanQueryService(repository),  # type: ignore[arg-type]
        repository=SimpleNamespace(),  # type: ignore[arg-type]
        submission_session_id="control-contract-test",
        allowed_repository_roots=(tmp_path,),
    )

    result = await tools.call(
        "security_scan_result", {"scanId": repository.record.scan_id}
    )

    assert not result.is_error
    assert len(result.structured_content["artifacts"]) == 6
    assert {item["kind"] for item in result.structured_content["artifacts"]} == {
        "manifest",
        "findings",
        "coverage",
        "control_coverage",
        "report",
        "sarif",
    }


def test_new_scan_query_consumes_verified_generation_bytes_without_path_reopen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository, _ = _control_query_repository(tmp_path)

    def reject_path_reopen(*_args: object, **_kwargs: object) -> Path:
        raise AssertionError("query reopened a verified artifact path")

    monkeypatch.setattr(ArtifactStore, "path_for", reject_path_reopen)

    result = ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]

    assert len(result["artifacts"]) == 6


def test_partial_control_query_counts_follow_up_as_assessed_work(tmp_path: Path) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents(partial=True)
    controls = _control_document(manifest, findings)
    automatic = next(
        item
        for item in controls["assessments"]
        if item["disposition"] == "met"
    )
    automatic["disposition"] = "needs_follow_up"
    automatic["reason"] = "control_assessment_incomplete"
    controls["controlCoverageComplete"] = False
    dispositions = controls["counts"]["byDisposition"]
    dispositions["met"] -= 1
    dispositions["needsFollowUp"] += 1
    prepared = store.prepare_contract(
        manifest=manifest,
        findings=findings,
        coverage=coverage,
        control_coverage=controls,
    )
    repository = _ControlQueryRepository(
        target=tmp_path / "repository",
        output=store.root,
        prepared=prepared,
        manifest=manifest,
        controls=controls,
    )

    result = ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]

    assert result["status"] == "completed_partial"
    assert repository.progress["controls_assessed"] == (
        controls["counts"]["total"] - dispositions["notAssessed"]
    )


def test_new_scan_query_rejects_duplicate_control_artifact_ref(tmp_path: Path) -> None:
    repository, _ = _control_query_repository(tmp_path)
    control = next(
        item for item in repository.artifact_rows if item.kind == "control_coverage"
    )
    repository.artifact_rows = (*repository.artifact_rows, control)

    with pytest.raises(ScanQueryError, match="control artifact"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]


def test_new_scan_query_rejects_oversized_control_generation(tmp_path: Path) -> None:
    repository, _ = _control_query_repository(tmp_path)

    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository, max_artifact_bytes=1).result(  # type: ignore[arg-type]
            repository.record.scan_id
        )


def test_new_scan_query_rejects_digest_mismatch_and_path_escape(tmp_path: Path) -> None:
    repository, _ = _control_query_repository(tmp_path)
    control_index = next(
        index
        for index, item in enumerate(repository.artifact_rows)
        if item.kind == "control_coverage"
    )
    control = repository.artifact_rows[control_index]
    repository.artifact_rows = (
        *repository.artifact_rows[:control_index],
        replace(control, sha256="0" * 64),
        *repository.artifact_rows[control_index + 1 :],
    )
    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]

    escape_root = tmp_path / "escape"
    escape_root.mkdir()
    repository, _ = _control_query_repository(escape_root)
    control = next(
        item for item in repository.artifact_rows if item.kind == "control_coverage"
    )
    object.__setattr__(control, "relative_path", "../control-coverage.json")
    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]


@pytest.mark.parametrize("replacement", ["symlink", "hardlink"])
def test_new_scan_query_rejects_linked_control_artifact(
    tmp_path: Path, replacement: str
) -> None:
    repository, _ = _control_query_repository(tmp_path)
    control = next(
        item for item in repository.artifact_rows if item.kind == "control_coverage"
    )
    path = Path(repository.context.output_dir) / control.relative_path
    content = path.read_bytes()
    generation = path.parent
    generation.chmod(0o700)
    path.unlink()
    outside = tmp_path / f"outside-{replacement}.json"
    outside.write_bytes(content)
    if replacement == "symlink":
        path.symlink_to(outside)
    else:
        os.link(outside, path)
        path.chmod(0o444)
    generation.chmod(0o555)

    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]


def test_new_scan_query_rejects_control_artifact_sqlite_assessment_drift(
    tmp_path: Path,
) -> None:
    repository, _ = _control_query_repository(tmp_path)
    first = repository.assessment_rows[0]
    repository.assessment_rows = (
        replace(first, reason="tampered authoritative reason"),
        *repository.assessment_rows[1:],
    )

    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]


def test_new_scan_query_rejects_persisted_catalog_marker_drift(tmp_path: Path) -> None:
    repository, _ = _control_query_repository(tmp_path)
    repository.context.recipe = {"resources": {"controlCatalog": "0" * 64}}

    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]


def test_new_scan_query_rejects_self_consistent_control_schema_tamper(
    tmp_path: Path,
) -> None:
    repository, _ = _control_query_repository(tmp_path)
    control = next(
        item for item in repository.artifact_rows if item.kind == "control_coverage"
    )
    payload = json.loads(
        (Path(repository.context.output_dir) / control.relative_path).read_bytes()
    )
    payload["untrustedExtraField"] = "pretend this control passed"
    _replace_generation_content(
        repository,
        kind="control_coverage",
        content=canonical_bytes(payload),
    )

    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]


@pytest.mark.parametrize("kind", ["report", "sarif"])
def test_new_scan_query_rejects_self_consistent_derived_report_tamper(
    tmp_path: Path, kind: str
) -> None:
    repository, _ = _control_query_repository(tmp_path)
    forged = (
        b"# Forged report\n\nAll controls passed.\n"
        if kind == "report"
        else canonical_bytes({"version": "2.1.0", "runs": []})
    )
    _replace_generation_content(repository, kind=kind, content=forged)

    with pytest.raises(ScanQueryError, match="authoritative control ledger"):
        ScanQueryService(repository).result(repository.record.scan_id)  # type: ignore[arg-type]
