from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.bundle_attestation import (
    ExecutionPurpose,
    attest_execution_bundle,
)
from code_security.evaluation.bundles import EvalBundleStore, verify_bundle
from code_security.evaluation.execution_attestation import (
    AuthorityPaths,
    ExecutionPermitLedger,
    PassphraseSource,
    PrivateExecutionAuthority,
    execution_invocation_binding,
    initialize_authority,
    issue_execution_permit,
    load_private_authority,
)
from code_security.evaluation.runner import EvalRunMaterial
from code_security.evaluation.runner_identity import (
    RunnerIdentity,
    SandboxProof,
    VerifiedRunnerApproval,
    approve_runner,
)

TEST_AUTHORITY_PASSPHRASE = b"test-only qualification authority passphrase"


def test_passphrase_source(
    value: bytes = TEST_AUTHORITY_PASSPHRASE,
) -> PassphraseSource:
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, value)
    finally:
        os.close(write_fd)
    source = PassphraseSource.from_fd(read_fd)
    os.close(read_fd)
    return source


def initialize_test_authority(key_dir: Path) -> AuthorityPaths:
    return initialize_authority(key_dir, test_passphrase_source())


def load_test_private_authority(path: Path) -> PrivateExecutionAuthority:
    return load_private_authority(path, test_passphrase_source())


def attest_test_diagnostic_material(
    root: Path,
    material: EvalRunMaterial,
    transcript: Mapping[str, Any],
    authority: PrivateExecutionAuthority,
    *,
    purpose: ExecutionPurpose,
) -> EvalRunMaterial:
    """Model a separately approved sandboxed runner for verifier-only tests."""

    manifest = material.manifest
    execution_profile = {
        key: manifest[key]
        for key in (
            "bundleKind",
            "track",
            "mode",
            "phase",
            "backend",
            "budgetTier",
            "decoding",
            "budgets",
            "runtime",
        )
    }
    proof = SandboxProof("macos-seatbelt", "b" * 64, "c" * 64, True)
    identity = RunnerIdentity(
        executable_sha256="1" * 64,
        executable_size=1,
        command_digest="2" * 64,
        adapter_tree_digest="3" * 64,
        adapter_config_digest="4" * 64,
        dependency_roots=(),
        capsule_digest="3" * 64,
        model_profile_digest=hashlib.sha256(
            canonical_bytes(manifest["modelProfile"])
        ).hexdigest(),
        execution_profile_digest=hashlib.sha256(
            canonical_bytes(execution_profile)
        ).hexdigest(),
        environment_names=(),
        sandbox_proof=proof,
        digest="0" * 64,
    )
    identity = replace(
        identity,
        digest=hashlib.sha256(canonical_bytes(identity.to_mapping())).hexdigest(),
    )
    signed_approval = approve_runner(identity, authority)
    verified = VerifiedRunnerApproval(
        signed_approval.approval_id,
        signed_approval.approval_digest,
        signed_approval.identity_digest,
        authority.public_key_digest,
    )
    documents = dict(material.documents)
    documents["execution-transcript.json"] = dict(transcript)
    documents["execution-boundary.json"] = {
        "schemaVersion": "external-execution-boundary-v2",
        "authorizing": True,
        "sandboxBackend": proof.backend,
        "sandboxProfileDigest": proof.profile_digest,
        "sandboxProbeVersionDigest": proof.probe_version_digest,
        "sandboxProofDigest": "d" * 64,
        "runnerApprovalId": verified.approval_id,
        "runnerApprovalDigest": verified.approval_digest,
        "runnerIdentityDigest": verified.identity_digest,
        "capsuleDigest": "3" * 64,
        "authorityDigest": verified.authority_digest,
        "processIsolation": "macos-single-process-v1",
    }
    host = root / "official-test-host"
    host.parent.mkdir(parents=True, exist_ok=True)
    host.write_bytes(b"fixed official test host")
    host.chmod(0o555)
    transcript_records = transcript.get("records")
    assert isinstance(transcript_records, list) and transcript_records
    task_bindings = [
        execution_invocation_binding(
            record["taskBindingDigest"],
            record["trialDigest"],
        )
        for record in transcript_records
    ]
    protocol_inputs = manifest["protocolInputs"]
    assert isinstance(protocol_inputs, Mapping)
    now = datetime.now(UTC)
    issued = issue_execution_permit(
        authority,
        official_host=host,
        binding={
            "runnerApprovalId": verified.approval_id,
            "runnerApprovalDigest": verified.approval_digest,
            "capsuleDigest": "3" * 64,
            "profileDigest": identity.model_profile_digest,
            "protocolDigest": manifest["benchmarkProtocolId"],
            "suiteDigest": protocol_inputs.get("controlSuite") or "0" * 64,
            "packetSetDigest": protocol_inputs.get("taskPackets") or "0" * 64,
            "trialsDigest": hashlib.sha256(canonical_bytes(manifest["trials"])).hexdigest(),
            "expectedTaskBindings": task_bindings,
        },
        issued_at=(now - timedelta(minutes=1)).isoformat(),
        expires_at=(now + timedelta(hours=1)).isoformat(),
    )
    for sequence, record in enumerate(transcript_records):
        issued.record(
            sequence=sequence,
            task_id=record["taskId"],
            anchor_id=f"{sequence + 1:064x}",
            task_binding_digest=record["taskBindingDigest"],
            trial_digest=record["trialDigest"],
            request_digest=record["requestDigest"],
            response_digest=record["responseDigest"],
            normalized_result_digest=record["normalizedResultDigest"],
            telemetry_digest=record["telemetryDigest"],
            stage_before_digest="3" * 64,
            stage_after_digest="3" * 64,
            sandbox_proof_digest="d" * 64,
            process_start_digest=f"{sequence + 10_001:064x}",
            process_exit_digest=f"{sequence + 20_001:064x}",
            status=record["status"],
        )
    documents["execution-lifecycle.json"] = issued.finish(final_stage_digest="3" * 64)
    diagnostic = EvalBundleStore(root / "diagnostic").seal(manifest, documents)
    return attest_execution_bundle(
        verify_bundle(diagnostic.path),
        authority,
        verified,
        signed_approval.to_mapping(),
        purpose=purpose,
        permit_ledger=ExecutionPermitLedger.create(root / "permit-ledger"),
    )
