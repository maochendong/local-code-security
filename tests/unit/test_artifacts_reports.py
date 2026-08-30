from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters import safefs
from code_security.adapters.artifacts import (
    ArtifactError,
    ArtifactRef,
    ArtifactStore,
    PreparedArtifactSet,
)
from code_security.contracts.canonical import canonical_bytes

SURFACES = (
    "authentication",
    "authorization",
    "tenant-isolation",
    "injection",
    "command-execution",
    "template-expression",
    "file-path-archive",
    "parser-deserialization",
    "network-ssrf",
    "secrets-cryptography",
    "configuration-supply-chain",
    "business-logic-state",
    "concurrency-resource-exhaustion",
)


def _documents(*, partial: bool = False) -> tuple[dict[str, Any], ...]:
    status = "completed_partial" if partial else "completed"
    terminal_reason = "budget_exhausted" if partial else None
    manifest: dict[str, Any] = {
        "schemaVersion": "scan-manifest-v1",
        "scanId": "scan_test",
        "targetId": "target_test",
        "snapshotDigest": "a" * 64,
        "scanStatus": status,
        "terminalReason": terminal_reason,
        "mode": "standard",
        "coverageComplete": not partial,
        "recipe": {"model": "qwen3-8b", "temperature": 0},
        "startedAt": "2026-08-07T00:00:00Z",
        "completedAt": "2026-08-07T00:01:00Z",
        "unreviewedSummary": (
            [{"path": "remaining.py", "reason": "budget_exhausted"}] if partial else []
        ),
    }
    findings: dict[str, Any] = {
        "schemaVersion": "findings-v1",
        "scanId": "scan_test",
        "scanStatus": status,
        "terminalReason": terminal_reason,
        "findings": [
            {
                "findingId": "finding_1",
                "occurrenceId": "occurrence_1",
                "fingerprint": "fingerprint_1",
                "title": "Unsafe path <script>alert(1)</script>",
                "familyId": "path-traversal",
                "severity": "high",
                "confidence": 0.9,
                "summary": "Attacker input reaches a file read.",
                "locations": [
                    {
                        "path": "src/app.py",
                        "startLine": 12,
                        "endLine": 13,
                        "role": "sink",
                    }
                ],
                "attackPath": {
                    "reachability": "reachable",
                    "dataflow": "request path to open",
                    "rationale": "No containment check.",
                },
            }
        ],
    }
    files = [
        {
            "path": "src/app.py",
            "digest": "b" * 64,
            "disposition": "reviewed",
            "reason": None,
        }
    ]
    if partial:
        files.append(
            {
                "path": "remaining.py",
                "digest": "c" * 64,
                "disposition": "not_reviewed",
                "reason": "budget_exhausted",
            }
        )
    coverage: dict[str, Any] = {
        "schemaVersion": "coverage-v1",
        "scanId": "scan_test",
        "scanStatus": status,
        "terminalReason": terminal_reason,
        "complete": not partial,
        "files": files,
        "surfaces": [
            {
                "taxonomyId": surface,
                "disposition": "reviewed",
                "reason": "reviewed by standard scan",
                "candidateIds": [],
            }
            for surface in SURFACES
        ],
        "openQuestions": [],
    }
    return manifest, findings, coverage


def _store(tmp_path: Path) -> ArtifactStore:
    repository = tmp_path / "repository"
    repository.mkdir()
    return ArtifactStore(repository_root=repository, scan_root=tmp_path / "scan-output")


def test_prepares_content_addressed_read_only_generation(tmp_path: Path) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()

    prepared = store.prepare_contract(
        manifest=manifest,
        findings=findings,
        coverage=coverage,
    )

    assert len(prepared.generation_id) == 64
    assert prepared.filesystem_sealed
    assert {item.logical_name for item in prepared.artifacts} == {
        "scan-manifest.json",
        "findings.json",
        "coverage.json",
        "report.md",
        "exports/results.sarif",
    }
    assert store.path_for(prepared.artifact("scan-manifest.json")).read_bytes() == canonical_bytes(
        manifest
    )
    assert store.path_for(prepared.artifact("findings.json")).read_bytes() == canonical_bytes(
        findings
    )
    assert store.path_for(prepared.artifact("coverage.json")).read_bytes() == canonical_bytes(
        coverage
    )
    for reference in prepared.artifacts:
        path = store.path_for(reference)
        assert stat.S_IMODE(path.stat().st_mode) & 0o222 == 0
        assert path.stat().st_size == reference.size_bytes

    generation_path = store.root / prepared.relative_path
    assert stat.S_IMODE(generation_path.stat().st_mode) & 0o222 == 0
    assert (
        store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage) == prepared
    )


def test_markdown_and_sarif_are_deterministic_authoritative_projections(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    prepared = store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)

    markdown = store.path_for(prepared.artifact("report.md")).read_text(encoding="utf-8")
    sarif = json.loads(
        store.path_for(prepared.artifact("exports/results.sarif")).read_text(encoding="utf-8")
    )
    assert "Unsafe path &lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "<script>" not in markdown
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "src/app.py"},
        "region": {"startLine": 12, "endLine": 13},
    }


def test_partial_report_is_unambiguously_incomplete(tmp_path: Path) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents(partial=True)
    prepared = store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)

    markdown = store.path_for(prepared.artifact("report.md")).read_text(encoding="utf-8")
    sarif = json.loads(
        store.path_for(prepared.artifact("exports/results.sarif")).read_text(encoding="utf-8")
    )
    invocation = sarif["runs"][0]["invocations"][0]
    assert markdown.startswith("# Code Security Report\n\n> [!WARNING]\n> **Incomplete scan.**")
    assert "must not be interpreted as a clean or complete security result" in markdown
    assert invocation["executionSuccessful"] is False
    assert invocation["properties"]["scanStatus"] == "completed_partial"
    assert invocation["properties"]["terminalReason"] == "budget_exhausted"
    assert invocation["properties"]["failedReviewItems"] == [
        {
            "path": "remaining.py",
            "disposition": "not_reviewed",
            "reason": "budget_exhausted",
        }
    ]


def test_rejects_output_root_inside_repository_or_symlink(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    with pytest.raises(ArtifactError, match="outside"):
        ArtifactStore(repository_root=repository, scan_root=repository / ".scan")

    safe_target = tmp_path / "safe-target"
    safe_target.mkdir()
    linked_root = tmp_path / "linked-output"
    linked_root.symlink_to(safe_target, target_is_directory=True)
    with pytest.raises(ArtifactError, match="symbolic link"):
        ArtifactStore(repository_root=repository, scan_root=linked_root)

    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(safe_target, target_is_directory=True)
    with pytest.raises(ArtifactError, match="symbolic link"):
        ArtifactStore(repository_root=repository, scan_root=linked_parent / "scan")


def test_rejects_cross_contract_mismatch_and_unsafe_finding_location(tmp_path: Path) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    findings["scanId"] = "different_scan"
    with pytest.raises(ArtifactError, match="different scan IDs"):
        store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)

    manifest, findings, coverage = _documents()
    findings["findings"][0]["locations"][0]["path"] = "../outside.py"
    with pytest.raises(ArtifactError, match="unsafe finding location"):
        store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)


def test_rejects_symlink_generation_and_escaping_ref(tmp_path: Path) -> None:
    store = _store(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    generation_id = "d" * 64
    (store.root / "generations" / generation_id).symlink_to(outside, target_is_directory=True)
    fake = PreparedArtifactSet(
        generation_id=generation_id,
        relative_path=f"generations/{generation_id}",
        scan_id="scan_test",
        scan_status="completed",
        artifacts=(),
    )
    with pytest.raises(ArtifactError, match="symbolic link"):
        store.verify(fake)

    escaping = ArtifactRef(
        logical_name="bad",
        relative_path="../outside/file",
        media_type="application/octet-stream",
        sha256="0" * 64,
        size_bytes=0,
    )
    with pytest.raises(ArtifactError, match="unsafe artifact ref"):
        store.path_for(escaping)

    content = b"outside"
    outside_file = outside / "file"
    outside_file.write_bytes(content)
    linked_directory = store.root / "linked-directory"
    linked_directory.symlink_to(outside, target_is_directory=True)
    parent_symlink_ref = ArtifactRef(
        logical_name="bad-parent",
        relative_path="linked-directory/file",
        media_type="application/octet-stream",
        sha256=hashlib.sha256(content).hexdigest(),
        size_bytes=len(content),
    )
    with pytest.raises(ArtifactError, match="symbolic link"):
        store.path_for(parent_symlink_ref)


def test_verified_artifact_read_is_pinned_across_path_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    prepared = store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)
    reference = prepared.artifact("findings.json")
    target = store.root / reference.relative_path
    original = target.read_bytes()
    replacement = tmp_path / "replacement.json"
    replacement.write_bytes(b'{"forged":true}')
    replacement.chmod(0o444)
    real_read = os.read
    swapped = False

    def racing_read(descriptor: int, count: int) -> bytes:
        nonlocal swapped
        if not swapped:
            swapped = True
            target.parent.chmod(0o755)
            target.rename(tmp_path / "opened-findings.json")
            replacement.rename(target)
            target.parent.chmod(0o555)
        return real_read(descriptor, count)

    monkeypatch.setattr(safefs.os, "read", racing_read)

    with pytest.raises(ArtifactError, match="changed while it was read"):
        store.read_verified(reference, max_bytes=len(original))

    assert swapped


def test_verified_artifact_read_rejects_growth_beyond_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    prepared = store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)
    reference = prepared.artifact("findings.json")
    target = store.root / reference.relative_path
    real_read = os.read
    real_open = os.open
    grew = False

    def growing_read(descriptor: int, count: int) -> bytes:
        nonlocal grew
        if not grew:
            grew = True
            target.chmod(0o644)
            writer = real_open(target, os.O_WRONLY | os.O_APPEND)
            try:
                os.write(writer, b"x")
            finally:
                os.close(writer)
                target.chmod(0o444)
        return real_read(descriptor, count)

    monkeypatch.setattr(safefs.os, "read", growing_read)

    with pytest.raises(ArtifactError, match="read limit"):
        store.read_verified(reference, max_bytes=reference.size_bytes)


def test_default_verified_artifact_read_bounds_growth_to_reference_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    manifest, findings, coverage = _documents()
    prepared = store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)
    reference = prepared.artifact("findings.json")
    target = store.root / reference.relative_path
    real_read = os.read
    real_open = os.open
    requested_bytes = 0
    grew = False

    def growing_read(descriptor: int, count: int) -> bytes:
        nonlocal grew, requested_bytes
        requested_bytes += count
        if not grew:
            grew = True
            target.chmod(0o644)
            writer = real_open(target, os.O_WRONLY | os.O_APPEND)
            try:
                os.write(writer, b"x" * (8 * 1024 * 1024))
            finally:
                os.close(writer)
                target.chmod(0o444)
        return real_read(descriptor, count)

    monkeypatch.setattr(safefs.os, "read", growing_read)

    with pytest.raises(ArtifactError, match="read limit"):
        store.read_verified(reference)

    assert requested_bytes <= reference.size_bytes + 1
