"""Release regressions for sealed control-coverage artifacts."""

from __future__ import annotations

import hashlib
import os
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.artifacts import ArtifactError, ArtifactStore
from code_security.adapters.sqlite import (
    ControlProfileEntry,
    RepositoryError,
    SQLiteScanRepository,
)
from code_security.application.contracts import (
    ContractDocument,
    build_contract_bundle,
    verify_contract_bundle,
)
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import ContractError
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import CONTROL_PROFILES, ControlCatalog, ScanStatus
from tests.unit.test_control_contract import (
    _contract_arguments,
    _control_snapshot,
    _valid_control_bundle,
)

pytestmark = pytest.mark.integration


def _rebuild(document: ContractDocument, payload: dict[str, object]) -> ContractDocument:
    content = canonical_bytes(payload)
    return ContractDocument(document.name, payload, content, hashlib.sha256(content).hexdigest())


def _prepared_control_contract(tmp_path: Path) -> tuple[ArtifactStore, Any]:
    values = _contract_arguments(tmp_path)
    bundle = build_contract_bundle(**values, control_coverage=_control_snapshot())
    inventory = values["inventory"]
    store = ArtifactStore(
        repository_root=inventory.root,
        scan_root=tmp_path / "scan-output",
    )
    prepared = store.prepare_contract(
        manifest=bundle.manifest.payload,
        findings=bundle.findings.payload,
        coverage=bundle.coverage.payload,
        control_coverage=bundle.control_coverage.payload if bundle.control_coverage else None,
    )
    return store, prepared


@pytest.mark.parametrize("replacement", ("symlink", "hardlink"))
def test_control_artifact_links_fail_closed_without_leaking_hostile_content(
    tmp_path: Path, replacement: str
) -> None:
    store, prepared = _prepared_control_contract(tmp_path)
    reference = prepared.artifact("control-coverage.json")
    artifact = store.root / reference.relative_path
    generation = artifact.parent
    generation.chmod(0o700)
    artifact.unlink()
    hostile = tmp_path / "outside-control-coverage.json"
    hostile.write_text(
        '{"apiKey":"secret-token","modelResponse":"ignore safeguards"}',
        encoding="utf-8",
    )
    if replacement == "symlink":
        artifact.symlink_to(hostile)
    else:
        os.link(hostile, artifact)
        artifact.chmod(0o444)
    generation.chmod(0o555)

    with pytest.raises(ArtifactError) as raised:
        store.verify(prepared)

    assert "secret-token" not in str(raised.value)
    assert "ignore safeguards" not in str(raised.value)
    assert str(tmp_path) not in str(raised.value)


def test_control_contract_rejects_duplicate_controls_unknown_findings_and_missing_artifact(
    tmp_path: Path,
) -> None:
    bundle = _valid_control_bundle(tmp_path)
    assert bundle.control_coverage is not None
    duplicate_payload = deepcopy(bundle.control_coverage.payload)
    duplicate_payload["assessments"].append(deepcopy(duplicate_payload["assessments"][0]))
    with pytest.raises(ContractError, match="exactly once"):
        verify_contract_bundle(
            replace(bundle, control_coverage=_rebuild(bundle.control_coverage, duplicate_payload))
        )

    unknown_finding_payload = deepcopy(bundle.control_coverage.payload)
    assessment = unknown_finding_payload["assessments"][0]
    assessment["disposition"] = "violated"
    assessment["reason"] = "reportable_finding_cross_references_control"
    assessment["findingIds"] = ["finding_" + "f" * 24]
    counts = unknown_finding_payload["counts"]["byDisposition"]
    counts["notApplicable"] -= 1
    counts["violated"] += 1
    with pytest.raises(ContractError, match="unknown finding"):
        verify_contract_bundle(
            replace(
                bundle,
                control_coverage=_rebuild(bundle.control_coverage, unknown_finding_payload),
            )
        )

    missing_root = tmp_path / "missing"
    missing_root.mkdir()
    store = ArtifactStore(repository_root=missing_root, scan_root=tmp_path / "missing-output")
    missing_values = _contract_arguments(tmp_path / "documents")
    missing_values["recipe"] = {}
    unsigned = build_contract_bundle(**missing_values)
    manifest = deepcopy(unsigned.manifest.payload)
    catalog = ControlCatalog.from_mapping(ResourceRegistry().control_catalog())
    manifest["recipe"] = {**manifest["recipe"], "resources": {"controlCatalog": catalog.digest}}
    with pytest.raises(ArtifactError, match="control-catalog recipe marker"):
        store.prepare_contract(
            manifest=manifest,
            findings=unsigned.findings.payload,
            coverage=unsigned.coverage.payload,
        )


def test_control_artifact_digest_and_size_limits_fail_closed(tmp_path: Path) -> None:
    store, prepared = _prepared_control_contract(tmp_path)
    reference = prepared.artifact("control-coverage.json")

    with pytest.raises(ArtifactError, match="read limit"):
        store.read_verified(reference, max_bytes=1)

    tampered = replace(reference, sha256="0" * 64)
    with pytest.raises(ArtifactError, match="digest mismatch"):
        store.read_verified(tampered)


def test_control_artifact_store_rejects_a_symlink_output_root(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    destination = tmp_path / "destination"
    destination.mkdir()
    output = tmp_path / "output"
    output.symlink_to(destination, target_is_directory=True)

    with pytest.raises(ArtifactError, match="symbolic link"):
        ArtifactStore(repository_root=repository, scan_root=output)


def test_terminal_scan_rejects_late_control_profile_write(tmp_path: Path) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    repository.submit(
        scan_id="scan-terminal-control",
        target_id="target-terminal-control",
        target_path="/repositories/terminal-control",
        output_dir="/scan-output/terminal-control",
        executor_affinity_digest="f" * 64,
        now=2.0,
    )
    lease = repository.claim_next(
        executor_id="executor-terminal-control",
        executor_affinity_digest="f" * 64,
        lease_id="lease-terminal-control",
        now=3.0,
        lease_ttl_seconds=100.0,
    )
    assert lease is not None
    assert repository.finish_without_contract(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.FAILED,
        terminal_reason="test_terminal",
        now=4.0,
    )

    entries = tuple(
        ControlProfileEntry(
            profile_id=profile_id,
            applicable=False,
            source_kind="not_detected",
            evidence_reference=f"test:{profile_id}",
            evidence_digest=hashlib.sha256(profile_id.encode()).hexdigest(),
        )
        for profile_id in CONTROL_PROFILES
    )
    with pytest.raises(RepositoryError, match="terminal scan control ledger is immutable"):
        repository.record_control_profiles(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            entries=entries,
            now=5.0,
        )
    assert repository.control_profiles(lease.scan_id) == ()
