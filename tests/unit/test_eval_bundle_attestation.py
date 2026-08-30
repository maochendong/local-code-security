from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.bundle_attestation import (
    BundleAttestationError,
    ExecutionPurpose,
    attest_execution_bundle,
    attest_reference_approval,
    attest_run_material,
    prepare_execution_attestation,
    verify_execution_attestation,
)
from code_security.evaluation.bundles import (
    EvalBundleStore,
    VerifiedEvalBundle,
    verify_bundle,
)
from code_security.evaluation.execution_attestation import (
    ExecutionPermitLedger,
    PrivateExecutionAuthority,
    execution_invocation_binding,
    issue_execution_permit,
    load_trusted_authority,
)
from code_security.evaluation.runner import EvalRunMaterial
from code_security.evaluation.runner_identity import (
    RunnerIdentity,
    SandboxProof,
    VerifiedRunnerApproval,
    approve_runner,
)
from tests.contract.test_eval_manifest_v2 import manifest
from tests.support.eval_authority import (
    initialize_test_authority,
    load_test_private_authority,
)


def _material() -> EvalRunMaterial:
    value = manifest()
    value.pop("bundleId")
    value.pop("artifacts")
    value["bundleKind"] = "candidate"
    return EvalRunMaterial.build(
        value,
        {
            "profile.json": {
                "schemaVersion": "eval-profile-v1",
                "track": value["track"],
                "mode": value["mode"],
                "phase": value["phase"],
                "backend": value["backend"],
                "modelProfile": value["modelProfile"],
                "protocolInputs": value["protocolInputs"],
            },
            "run-results.json": {"schemaVersion": "eval-run-results-v1"},
        },
    )


def _transcript() -> dict[str, object]:
    return {
        "schemaVersion": "external-execution-transcript-v1",
        "records": [
            {
                "taskId": "1" * 64,
                "kind": "core",
                "evaluationTarget": "vulnerability-assessment",
                "requestDigest": "2" * 64,
                "responseDigest": "3" * 64,
                "normalizedResultDigest": "4" * 64,
                "trialDigest": "5" * 64,
                "taskBindingDigest": "6" * 64,
                "status": "completed",
                "telemetryDigest": "7" * 64,
            }
        ],
    }


def _authorities(tmp_path: Path):
    paths = initialize_test_authority(tmp_path / "authority")
    return (
        load_test_private_authority(paths.private_key),
        load_trusted_authority(paths.public_key, paths.public_key_digest),
    )


def _diagnostic(
    tmp_path: Path,
    material: EvalRunMaterial,
    authority: PrivateExecutionAuthority,
) -> tuple[VerifiedEvalBundle, VerifiedRunnerApproval, dict[str, object]]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    identity = RunnerIdentity(
        executable_sha256="1" * 64,
        executable_size=1,
        command_digest="2" * 64,
        adapter_tree_digest="3" * 64,
        adapter_config_digest="4" * 64,
        dependency_roots=(),
        capsule_digest="3" * 64,
        model_profile_digest=hashlib.sha256(
            canonical_bytes(material.manifest["modelProfile"])
        ).hexdigest(),
        execution_profile_digest=hashlib.sha256(
            canonical_bytes(
                {
                    key: material.manifest[key]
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
            )
        ).hexdigest(),
        environment_names=(),
        sandbox_proof=SandboxProof(
            "macos-seatbelt", "b" * 64, "c" * 64, True
        ),
        digest="0" * 64,
    )
    identity = replace(
        identity,
        digest=hashlib.sha256(canonical_bytes(identity.to_mapping())).hexdigest(),
    )
    signed_approval = approve_runner(identity, authority)
    approval = VerifiedRunnerApproval(
        signed_approval.approval_id,
        signed_approval.approval_digest,
        signed_approval.identity_digest,
        authority.public_key_digest,
    )
    documents = dict(material.documents)
    documents["execution-transcript.json"] = _transcript()
    documents["execution-boundary.json"] = {
        "schemaVersion": "external-execution-boundary-v2",
        "authorizing": True,
        "sandboxBackend": "macos-seatbelt",
        "sandboxProfileDigest": "b" * 64,
        "sandboxProbeVersionDigest": "c" * 64,
        "sandboxProofDigest": "d" * 64,
        "runnerApprovalId": approval.approval_id,
        "runnerApprovalDigest": approval.approval_digest,
        "runnerIdentityDigest": approval.identity_digest,
        "capsuleDigest": identity.adapter_tree_digest,
        "authorityDigest": authority.public_key_digest,
        "processIsolation": "macos-single-process-v1",
    }
    host = tmp_path / "official-host"
    host.write_bytes(b"fixed official host")
    host.chmod(0o555)
    now = datetime.now(UTC)
    protocol_inputs = material.manifest["protocolInputs"]
    assert isinstance(protocol_inputs, dict)
    issued = issue_execution_permit(
        authority,
        official_host=host,
        binding={
            "runnerApprovalId": approval.approval_id,
            "runnerApprovalDigest": approval.approval_digest,
            "capsuleDigest": identity.adapter_tree_digest,
            "profileDigest": identity.model_profile_digest,
            "protocolDigest": material.manifest["benchmarkProtocolId"],
            "suiteDigest": protocol_inputs.get("controlSuite") or "0" * 64,
            "packetSetDigest": protocol_inputs.get("taskPackets") or "0" * 64,
            "trialsDigest": hashlib.sha256(
                canonical_bytes(material.manifest["trials"])
            ).hexdigest(),
            "expectedTaskBindings": [
                execution_invocation_binding("6" * 64, "5" * 64)
            ],
        },
        issued_at=(now - timedelta(minutes=1)).isoformat(),
        expires_at=(now + timedelta(minutes=10)).isoformat(),
    )
    issued.record(
        sequence=0,
        task_id="1" * 64,
        anchor_id="f" * 64,
        task_binding_digest="6" * 64,
        trial_digest="5" * 64,
        request_digest="2" * 64,
        response_digest="3" * 64,
        normalized_result_digest="4" * 64,
        telemetry_digest="7" * 64,
        stage_before_digest=identity.adapter_tree_digest,
        stage_after_digest=identity.adapter_tree_digest,
        sandbox_proof_digest="d" * 64,
        process_start_digest="c" * 64,
        process_exit_digest="e" * 64,
        status="completed",
    )
    documents["execution-lifecycle.json"] = issued.finish(
        final_stage_digest=identity.adapter_tree_digest
    )
    sealed = EvalBundleStore(tmp_path).seal(material.manifest, documents)
    return verify_bundle(sealed.path), approval, signed_approval.to_mapping()


def _attest(
    tmp_path: Path,
    material: EvalRunMaterial,
    private: PrivateExecutionAuthority,
    *,
    purpose: ExecutionPurpose = "candidate_execution",
) -> EvalRunMaterial:
    source, approval, approval_document = _diagnostic(
        tmp_path / "diagnostic",
        material,
        private,
    )
    return attest_execution_bundle(
        source,
        private,
        approval,
        approval_document,
        purpose=purpose,
        permit_ledger=ExecutionPermitLedger.create(tmp_path / "permit-ledger"),
    )


def test_legacy_in_process_signing_is_forbidden(tmp_path: Path) -> None:
    private, _trusted = _authorities(tmp_path)

    with pytest.raises(BundleAttestationError, match="in-process"):
        attest_run_material(
            _material(),
            _transcript(),
            private,
            purpose="candidate_execution",
        )


def test_publicly_constructed_diagnostic_cannot_be_post_run_attested(
    tmp_path: Path,
) -> None:
    private, _trusted = _authorities(tmp_path)
    source, approval, approval_document = _diagnostic(
        tmp_path / "diagnostic",
        _material(),
        private,
    )
    documents = dict(source.documents)
    documents.pop("execution-lifecycle.json")
    manifest_value = {
        key: value
        for key, value in source.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    unsigned = EvalBundleStore(tmp_path / "public-json").seal(manifest_value, documents)
    source = verify_bundle(unsigned.path)

    with pytest.raises(BundleAttestationError, match="signed lifecycle"):
        attest_execution_bundle(
            source,
            private,
            approval,
            approval_document,
            purpose="candidate_execution",
        )


def test_preparation_consumes_lifecycle_permit_before_private_signing(
    tmp_path: Path,
) -> None:
    private, trusted = _authorities(tmp_path)
    source, approval, approval_document = _diagnostic(
        tmp_path / "diagnostic",
        _material(),
        private,
    )
    ledger = ExecutionPermitLedger.create(tmp_path / "permit-ledger")

    prepared = prepare_execution_attestation(
        source,
        trusted,
        approval,
        approval_document,
        ledger,
        purpose="candidate_execution",
    )
    attested = attest_execution_bundle(
        source,
        private,
        approval,
        approval_document,
        purpose="candidate_execution",
        prepared=prepared,
    )

    assert "execution-attestation.json" in attested.documents
    with pytest.raises(BundleAttestationError, match="already been consumed"):
        prepare_execution_attestation(
            source,
            trusted,
            approval,
            approval_document,
            ledger,
            purpose="candidate_execution",
        )


def test_attested_material_binds_manifest_documents_and_transcript(
    tmp_path: Path,
) -> None:
    private, trusted = _authorities(tmp_path)
    material = _attest(tmp_path, _material(), private)
    sealed = EvalBundleStore(tmp_path / "bundles").seal(material.manifest, material.documents)

    verified = verify_execution_attestation(
        verify_bundle(sealed.path),
        trusted,
        expected_purpose="candidate_execution",
    )

    assert verified.authority_digest == trusted.public_key_digest
    assert verified.purpose == "candidate_execution"
    assert verified.transcript_records == 1
    statement = material.documents["execution-attestation.json"]
    assert isinstance(statement, dict)
    encoded = json.dumps(statement, sort_keys=True)
    assert "private" not in encoded.lower()
    assert paths_private_bytes(tmp_path) not in encoded


def test_verifier_rejects_content_resealed_with_copied_signature(tmp_path: Path) -> None:
    private, trusted = _authorities(tmp_path)
    material = _attest(tmp_path, _material(), private)
    documents = material.documents
    documents["run-results.json"] = {
        "schemaVersion": "eval-run-results-v1",
        "absoluteGatesPassed": True,
    }
    resealed = EvalBundleStore(tmp_path / "tampered").seal(material.manifest, documents)

    with pytest.raises(BundleAttestationError, match="content"):
        verify_execution_attestation(
            verify_bundle(resealed.path),
            trusted,
            expected_purpose="candidate_execution",
        )


def test_verifier_rejects_wrong_purpose_and_wrong_authority(tmp_path: Path) -> None:
    private, trusted = _authorities(tmp_path)
    material = _attest(tmp_path, _material(), private)
    sealed = EvalBundleStore(tmp_path / "bundles").seal(material.manifest, material.documents)
    other_paths = initialize_test_authority(tmp_path / "other")
    other = load_trusted_authority(other_paths.public_key, other_paths.public_key_digest)

    with pytest.raises(BundleAttestationError, match="purpose"):
        verify_execution_attestation(
            verify_bundle(sealed.path),
            trusted,
            expected_purpose="reference_execution",
        )
    with pytest.raises(BundleAttestationError, match=r"authority|signature"):
        verify_execution_attestation(
            verify_bundle(sealed.path),
            other,
            expected_purpose="candidate_execution",
        )


def test_reference_approval_requires_a_fresh_approval_attestation(
    tmp_path: Path,
) -> None:
    private, trusted = _authorities(tmp_path)
    source_material = _material()
    source_manifest = source_material.manifest
    source_manifest["bundleKind"] = "reference"
    source_manifest["referenceMetadata"] = {
        "provider": "reference-provider",
        "endpoint": "https://reference.invalid/v1",
        "region": "test",
        "apiVersion": "v1",
        "serverFingerprint": "reference-1",
        "canaryDigest": "9" * 64,
        "capturedAt": "2026-08-31T00:00:00+00:00",
        "mutableAlias": False,
        "maxBaselineAgeDays": 30,
    }
    source_material = EvalRunMaterial.build(source_manifest, source_material.documents)
    executed = _attest(
        tmp_path,
        source_material,
        private,
        purpose="reference_execution",
    )
    source_ref = EvalBundleStore(tmp_path / "source").seal(executed.manifest, executed.documents)
    source = verify_bundle(source_ref.path)
    approval = {
        "schemaVersion": "eval-baseline-approval-v1",
        "approved": True,
        "sourceBundleId": source.bundle_id,
        "approvedAt": "2026-08-31T00:00:00+00:00",
        "approvedBy": "reviewer",
        "observedCanaryDigest": "9" * 64,
    }

    approved_material = attest_reference_approval(source, approval, private)
    approved_ref = EvalBundleStore(tmp_path / "approved").seal(
        approved_material.manifest, approved_material.documents
    )
    verified = verify_execution_attestation(
        verify_bundle(approved_ref.path),
        trusted,
        expected_purpose="reference_approval",
    )

    assert verified.purpose == "reference_approval"
    assert "approval-attestation.json" in approved_material.documents

    copied_documents = dict(source.documents)
    copied_documents["approval.json"] = approval
    copied_ref = EvalBundleStore(tmp_path / "copied").seal(source_manifest, copied_documents)
    with pytest.raises(BundleAttestationError, match="approval attestation"):
        verify_execution_attestation(
            verify_bundle(copied_ref.path),
            trusted,
            expected_purpose="reference_approval",
        )


def paths_private_bytes(tmp_path: Path) -> str:
    return (tmp_path / "authority" / "private.key").read_bytes().hex()
