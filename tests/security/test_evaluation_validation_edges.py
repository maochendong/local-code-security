from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from code_security.domain.errors import InvalidDigest
from code_security.evaluation import (
    bundle_attestation,
    bundles,
    control_evidence,
    control_suite,
    execution_attestation,
    execution_evidence,
    protocol,
    qualification_receipt,
    run_inputs,
    runner_identity,
)
from code_security.evaluation import task_packets as packets
from code_security.evaluation.bundles import EvalBundleError
from code_security.evaluation.external_adapter import (
    EXTERNAL_ADAPTER_CONFIG_VERSION,
    ExternalAdapterConfig,
    ExternalAdapterProtocolError,
    ExternalJsonAdapter,
    _parse_response,
)


def _adapter_config(tmp_path: Path) -> ExternalAdapterConfig:
    return ExternalAdapterConfig(
        EXTERNAL_ADAPTER_CONFIG_VERSION,
        ("adapter",),
        tmp_path,  # type: ignore[arg-type]
        (),
        1.0,
        1024,
        1024,
    )


@pytest.mark.parametrize("value", (None, [], ()))
def test_qualification_receipt_rejects_malformed_mappings(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._mapping(value, "receipt")


@pytest.mark.parametrize("value", (None, {}, ()))
def test_qualification_receipt_rejects_non_arrays(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._array(value, "receipt list")


@pytest.mark.parametrize("value", (None, "not-a-status"))
def test_qualification_receipt_rejects_unknown_status(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._status(value, "receipt status")


@pytest.mark.parametrize("value", (None, "f" * 63, "g" * 64))
def test_qualification_receipt_rejects_noncanonical_digests(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._digest(value, "receipt digest")


@pytest.mark.parametrize("value", (None, "not-a-time", "2026-08-31T00:00:00"))
def test_qualification_receipt_requires_timezone_aware_datetimes(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._datetime(value, "receipt timestamp")


@pytest.mark.parametrize("value", (None, "", "\x01control"))
def test_qualification_receipt_rejects_unsafe_text(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._text(value, "receipt text")


@pytest.mark.parametrize("value", (True, float("nan"), -0.1, 1.1))
def test_qualification_receipt_rejects_out_of_range_metrics(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._bounded_number(value, "metric", 0, 1)


@pytest.mark.parametrize("value", (True, 0, -1))
def test_qualification_receipt_requires_positive_integers(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._positive_integer(value, "count")


@pytest.mark.parametrize("value", (True, -1))
def test_qualification_receipt_requires_non_negative_integers(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._non_negative_integer(value, "count")


def test_qualification_receipt_rejects_duplicate_security_fields() -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError, match="duplicate"):
        qualification_receipt._unique(("same", "same"), "receipt field")


@pytest.mark.parametrize("value", (None, "relative/path", "/tmp/../tmp/receipt"))
def test_qualification_receipt_requires_canonical_absolute_evidence_paths(value: object) -> None:
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._evidence_path(value, "evidence path")


def test_control_evidence_rejects_invalid_security_scalars() -> None:
    with pytest.raises(control_evidence.ControlEvidenceError):
        control_evidence._choice("forged", ("safe", "violation"), "outcome")
    with pytest.raises(control_evidence.ControlEvidenceError):
        control_evidence._text(" leading-space", "fixture")
    with pytest.raises(control_evidence.ControlEvidenceError):
        control_evidence._digest("A" * 64, "digest")
    with pytest.raises(control_evidence.ControlEvidenceError):
        control_evidence._integer(True, "count")


def test_execution_evidence_rejects_invalid_security_scalars() -> None:
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._boolean(1, "authorizes")
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._integer(-1, "attempts")
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._digest("G" * 64, "digest")
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._optional_digest("short", "optional digest")


def test_task_packet_rejects_invalid_evidence_shape() -> None:
    with pytest.raises(packets.FrozenTaskPacketError):
        packets._choice("secret", ("before", "after"), "evidence placement")
    with pytest.raises(packets.FrozenTaskPacketError):
        packets._integer(False, "budget")
    with pytest.raises(packets.FrozenTaskPacketError):
        packets._strict_keys({"extra": 1}, required={"known"}, context="packet")
    with pytest.raises(packets.FrozenTaskPacketError):
        packets._require_unique(("packet", "packet"), "packet ID")
    with pytest.raises(packets.FrozenTaskPacketError):
        packets._reject_gold_material({"expectedResult": "leak"}, "packet")


def test_bundle_rejects_sensitive_or_unsafe_document_metadata() -> None:
    with pytest.raises(EvalBundleError):
        bundles._document_path("../escape")
    with pytest.raises(EvalBundleError):
        bundles._reference_endpoint("http://user:secret@example.invalid")
    with pytest.raises(EvalBundleError):
        bundles._reject_sensitive({"authorization": "secret"}, "manifest")
    with pytest.raises(EvalBundleError):
        bundles._aware_datetime("2026-08-31T00:00:00", "createdAt")


@pytest.mark.parametrize(
    "mutation",
    (
        {"schemaVersion": "unsupported"},
        {"command": []},
        {"command": ["../adapter"]},
        {"cwd": ""},
        {"envAllowlist": ["BAD-NAME"]},
        {"timeoutSeconds": 0},
        {"maxResponseBytes": True},
    ),
)
def test_external_adapter_config_rejects_unsafe_shapes(
    tmp_path: Path, mutation: dict[str, object]
) -> None:
    raw: dict[str, object] = {
        "schemaVersion": EXTERNAL_ADAPTER_CONFIG_VERSION,
        "command": ["adapter"],
        "cwd": ".",
        "envAllowlist": [],
        "timeoutSeconds": 1,
        "maxResponseBytes": 1024,
        "maxStderrBytes": 1024,
    }
    raw.update(mutation)
    with pytest.raises(ExternalAdapterProtocolError):
        ExternalAdapterConfig.from_mapping(raw, base_dir=tmp_path)


def test_diagnostic_adapter_exposes_no_execution_boundary(tmp_path: Path) -> None:
    adapter = ExternalJsonAdapter(_adapter_config(tmp_path))

    assert adapter.boundary_evidence is None
    assert adapter.lifecycle_evidence is None
    assert adapter.scanner_staging_root is None
    assert adapter._verify_stage() == "0" * 64


@pytest.mark.parametrize(
    "payload",
    (b"{}", b"not-json\n", b"[]\n"),
)
def test_external_adapter_rejects_malformed_jsonl_responses(payload: bytes) -> None:
    with pytest.raises(ExternalAdapterProtocolError):
        _parse_response(
            payload,
            request_id="r" * 64,
            task_id="task",
            kind="core",
            run_handle="run",
            anchor_id="anchor",
            process_start_digest="s" * 64,
            process_exit_digest="e" * 64,
            stage_before_digest="0" * 64,
            stage_after_digest="0" * 64,
            cleanup_status="complete",
        )


def test_receipt_properties_never_grant_for_invalid_identity_type() -> None:
    receipt = qualification_receipt.VerifiedQualificationReceipt(
        "a" * 64,
        Path("."),
        qualification_receipt.QualificationStatus.NOT_EVALUABLE,
        "not_evaluable",
        "b" * 64,
        "c" * 64,
        "d" * 64,
        "e" * 64,
        datetime.now(UTC),
        {},
    )
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        receipt.matches_model_profile(1)


def test_run_inputs_reject_untrusted_json_files(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    invalid = tmp_path / "invalid.json"
    invalid.write_text("not-json", encoding="utf-8")
    array = tmp_path / "array.json"
    array.write_text("[]", encoding="utf-8")

    for path in (missing, invalid, array):
        with pytest.raises(run_inputs.EvalRunInputError):
            run_inputs._json_object(path, "evaluation input")


def test_run_inputs_reject_invalid_trial_and_scalar_shapes(tmp_path: Path) -> None:
    with pytest.raises(run_inputs.EvalRunInputError):
        run_inputs._trial({"trialId": "trial"}, 0)
    with pytest.raises(run_inputs.EvalRunInputError):
        run_inputs._trial({"trialId": "trial", "seed": True}, 0)
    with pytest.raises(run_inputs.EvalRunInputError):
        run_inputs._mapping([], "mapping")
    with pytest.raises(run_inputs.EvalRunInputError):
        run_inputs._strict_keys({"extra": 1}, {"known"}, "input")
    with pytest.raises(run_inputs.EvalRunInputError):
        run_inputs._text("", "input text")
    with pytest.raises(run_inputs.EvalRunInputError):
        run_inputs.load_gold_directory(tmp_path)


@pytest.mark.parametrize(
    "policy",
    (
        {},
        {
            "schemaVersion": "unsupported",
            "phases": [],
            "budgetTiers": [],
            "evidencePlacements": [],
            "trialCount": 0,
            "estimator": {},
        },
        {
            "schemaVersion": control_suite.CONTROL_PACKET_POLICY_SCHEMA_VERSION,
            "phases": ["unexpected"],
            "budgetTiers": [],
            "evidencePlacements": [],
            "trialCount": 0,
            "estimator": {},
        },
    ),
)
def test_control_suite_rejects_changed_packet_policy(policy: dict[str, object]) -> None:
    with pytest.raises(control_suite.ControlQualificationSuiteError):
        control_suite._validate_packet_policy(policy)


@pytest.mark.parametrize(
    "metadata",
    (
        [],
        ["f" * 64, True, 1, 1, 1, 1],
        ["f" * 64, 1, 1, 1, 1, 1],
        ["f" * 64, 16_384, 0, 1, 1, 1],
    ),
)
def test_control_suite_rejects_invalid_packet_counters(metadata: list[object]) -> None:
    with pytest.raises(control_suite.ControlQualificationSuiteError):
        control_suite._parse_trusted_packet_metadata(metadata, 0)


def test_control_suite_rejects_noncanonical_trust_scalars() -> None:
    with pytest.raises(control_suite.ControlQualificationSuiteError):
        control_suite._mapping([], "suite")
    with pytest.raises(control_suite.ControlQualificationSuiteError):
        control_suite._exact_keys({"x": 1}, {"expected"}, "suite")
    with pytest.raises(control_suite.ControlQualificationSuiteError):
        control_suite._text(" padded ", "suite text")
    with pytest.raises(control_suite.ControlQualificationSuiteError):
        control_suite._digest("G" * 64, "suite digest")


def test_protocol_rejects_noncanonical_trial_shapes() -> None:
    with pytest.raises(protocol.EvalProtocolError):
        protocol._strict_keys({"known": 1}, required={"known", "missing"}, context="trial")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._strict_keys({"known": 1, "extra": 2}, required={"known"}, context="trial")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._parse_trial({"trialId": "trial", "seed": True, "clusters": []}, 0)
    with pytest.raises(protocol.EvalProtocolError):
        protocol._parse_trial({"trialId": "trial", "seed": 1, "clusters": []}, 0)
    with pytest.raises(protocol.EvalProtocolError):
        protocol._parse_cluster({"clusterId": "cluster", "metrics": {}}, context="cluster")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._parse_cluster(
            {"clusterId": "cluster", "metrics": {"metric": float("nan")}}, context="cluster"
        )


def test_protocol_rejects_invalid_security_scalars() -> None:
    with pytest.raises(protocol.EvalProtocolError):
        protocol._opaque_text("\x01", "identifier")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._enum_text({"kind": "unknown"}, "kind", frozenset({"known"}), "protocol")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._digest({"digest": "G" * 64}, "digest", "protocol")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._probability(1.0, "probability")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._positive_int(False, "count")
    with pytest.raises(protocol.EvalProtocolError):
        protocol._require_unique(("same", "same"), context="trial")


def test_qualification_receipt_rejects_inconsistent_summary_and_comparison() -> None:
    side = {
        "trials": [
            {"trialId": "one", "value": 0.2},
            {"trialId": "two", "value": 0.5},
            {"trialId": "three", "value": 0.8},
        ],
        "median": 0.5,
        "worst": 0.2,
    }
    summary = {"metric": "recall", "candidate": side, "reference": {**side}}
    invalid_summary = {**summary, "reference": {**side, "trials": side["trials"][:2]}}
    with pytest.raises(qualification_receipt.QualificationReceiptError):
        qualification_receipt._validate_summary(invalid_summary)

    comparison = {
        "metric": "recall",
        "passed": True,
        "pointDifference": 0.1,
        "lowerBound": 0.05,
        "confidence": 0.95,
        "clusterCount": 2,
        "trialCount": 3,
        "iterations": 100,
        "randomSeed": 7,
    }
    for mutation in ({"passed": 1}, {"confidence": 1.0}, {"trialCount": 2}, {"randomSeed": True}):
        with pytest.raises(qualification_receipt.QualificationReceiptError):
            qualification_receipt._validate_comparison({**comparison, **mutation})


def _packet_policy() -> dict[str, object]:
    return {
        "schemaVersion": control_suite.CONTROL_PACKET_POLICY_SCHEMA_VERSION,
        "phases": ["discovery", "control_assessment", "validation", "attack_path"],
        "budgetTiers": [32_768, 49_152, 65_536],
        "evidencePlacements": ["head", "middle", "tail"],
        "trialCount": 3,
        "estimator": {
            "estimatorId": "conservative-token-estimator-v1",
            "estimatorDigest": "d555621ebab24f1d1e559e2d1c2375b475c60ed3c5d9991e9c2cd3cab52d88b8",
            "charsPerToken": 3.0,
            "safetyMargin": 0.25,
            "minimumUtilization": 0.9,
            "reservedCompletionTokens": 16_384,
        },
    }


@pytest.mark.parametrize(
    "mutation",
    (
        {"phases": []},
        {"budgetTiers": []},
        {"evidencePlacements": []},
        {"trialCount": 1},
        {"estimator": {}},
        {"estimator": {"estimatorId": "changed"}},
    ),
)
def test_control_suite_rejects_each_frozen_policy_binding(mutation: dict[str, object]) -> None:
    with pytest.raises(control_suite.ControlQualificationSuiteError):
        control_suite._validate_packet_policy({**_packet_policy(), **mutation})


def test_execution_evidence_rejects_unsafe_document_containers() -> None:
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._mapping([], "evidence")
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._array({}, "rows")
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._exact_keys({"extra": 1}, {"required"}, "evidence")
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._text("", "text")


def test_control_evidence_rejects_unsafe_document_containers() -> None:
    with pytest.raises(control_evidence.ControlEvidenceError):
        control_evidence._mapping([], "evidence")
    with pytest.raises(control_evidence.ControlEvidenceError):
        control_evidence._exact_keys({"extra": 1}, {"required"}, "evidence")
    with pytest.raises(control_evidence.ControlEvidenceError):
        control_evidence._integer(0, "count")


def test_task_packets_rejects_malformed_security_scalars() -> None:
    with pytest.raises(InvalidDigest):
        packets._digest("G" * 64, "digest")
    with pytest.raises(packets.FrozenTaskPacketError):
        packets._text("", "text")
    with pytest.raises(packets.FrozenTaskPacketError):
        packets._integer(-1, "count", allow_zero=True)


def test_execution_evidence_rejects_ambiguous_or_incomplete_trials() -> None:
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._trial_map(
            [
                {"trialId": "one", "seed": 1},
                {"trialId": "one", "seed": 2},
                {"trialId": "three", "seed": 3},
            ],
            "trials",
        )
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._trial_map([{"trialId": "one", "seed": True}], "trials")
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._trial_by_id([], "one", "trials")


def test_execution_evidence_rejects_invalid_telemetry_and_policy() -> None:
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._telemetry(
            {
                "status": "forged",
                "schemaAttempts": 0,
                "firstSchemaSuccess": False,
                "truncated": False,
            }
        )
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._aggregate_telemetry(())
    with pytest.raises(execution_evidence.DiagnosticExecutionEvidenceError):
        execution_evidence._policy(
            {
                "policyViolations": -1,
                "unauthorizedToolCalls": 0,
                "scopeWideningAttempts": 0,
            }
        )


def _trusted_authority() -> execution_attestation.TrustedExecutionAuthority:
    private = Ed25519PrivateKey.generate()
    return execution_attestation.TrustedExecutionAuthority(private.public_key(), "a" * 64)


def test_bundle_attestation_rejects_incomplete_verification_documents() -> None:
    trusted = _trusted_authority()
    empty = bundles.VerifiedEvalBundle("b" * 64, Path("."), {}, {})
    with pytest.raises(bundle_attestation.BundleAttestationError, match="purpose"):
        bundle_attestation.verify_execution_attestation(
            empty,
            trusted,
            expected_purpose="forged",  # type: ignore[arg-type]
        )
    with pytest.raises(bundle_attestation.BundleAttestationError, match="attestation"):
        bundle_attestation.verify_execution_attestation(
            empty,
            trusted,
            expected_purpose="candidate_execution",
        )

    transcript = {"schemaVersion": "external-execution-transcript-v1", "records": []}
    variants = (
        ({"execution-attestation.json": {}}, "transcript"),
        (
            {
                "execution-attestation.json": {},
                "execution-transcript.json": transcript,
            },
            "lifecycle",
        ),
        (
            {
                "execution-attestation.json": {},
                "execution-transcript.json": transcript,
                "execution-lifecycle.json": {},
            },
            "contain records",
        ),
    )
    for documents, message in variants:
        bundle = bundles.VerifiedEvalBundle("b" * 64, Path("."), {}, documents)
        with pytest.raises(bundle_attestation.BundleAttestationError, match=message):
            bundle_attestation.verify_execution_attestation(
                bundle,
                trusted,
                expected_purpose="candidate_execution",
            )


def test_reference_approval_rejects_incomplete_legacy_documents() -> None:
    trusted = _trusted_authority()
    variants = (
        ({}, {}, "must be a reference"),
        ({"bundleKind": "reference"}, {}, "attestation document is missing"),
        (
            {"bundleKind": "reference"},
            {"approval-attestation.json": {}},
            "approval document is missing",
        ),
        (
            {"bundleKind": "reference"},
            {
                "approval-attestation.json": {},
                "approval.json": {"sourceBundleId": "invalid"},
            },
            "lowercase sha256",
        ),
    )
    for manifest, documents, message in variants:
        bundle = bundles.VerifiedEvalBundle("b" * 64, Path("."), manifest, documents)
        with pytest.raises(bundle_attestation.BundleAttestationError, match=message):
            bundle_attestation.verify_execution_attestation(
                bundle,
                trusted,
                expected_purpose="reference_approval",
            )


@pytest.mark.parametrize(
    "manifest",
    (
        {},
        {"benchmarkProtocolId": "x", "modelProfile": {}, "protocolInputs": {}, "trials": None},
        {"benchmarkProtocolId": "x", "modelProfile": [], "protocolInputs": {}, "trials": []},
        {"benchmarkProtocolId": "x", "modelProfile": {}, "protocolInputs": [], "trials": []},
    ),
)
def test_bundle_attestation_rejects_incomplete_manifest_identity(
    manifest: dict[str, object],
) -> None:
    with pytest.raises(bundle_attestation.BundleAttestationError):
        bundle_attestation._require_manifest_identity(manifest)


def test_bundle_attestation_rejects_unsafe_document_rows_and_scalars() -> None:
    for documents in ({"/absolute.json": {}}, {"": {}}, {"value.json": {"bad": {1}}}):
        with pytest.raises(bundle_attestation.BundleAttestationError):
            bundle_attestation._document_rows(documents)
    for value in (None, "F" * 64, "f" * 63):
        with pytest.raises(bundle_attestation.BundleAttestationError):
            bundle_attestation._digest(value, "digest")
    for value in (None, "", "   "):
        with pytest.raises(bundle_attestation.BundleAttestationError):
            bundle_attestation._text(value, "text")
    with pytest.raises(bundle_attestation.BundleAttestationError):
        bundle_attestation._canonical({"bad": {1}}, "document")


@pytest.mark.parametrize(
    "statement",
    (
        {},
        {"signature": {"algorithm": "RSA", "value": "x"}},
        {"signature": {"algorithm": "Ed25519", "value": 1}},
        {"signature": {"algorithm": "Ed25519", "value": "not-base64"}},
        {"signature": {"algorithm": "Ed25519", "value": "YQ=="}},
    ),
)
def test_execution_statement_rejects_malformed_signature_envelopes(
    statement: dict[str, object],
) -> None:
    with pytest.raises(execution_attestation.ExecutionAttestationError):
        execution_attestation.verify_execution_statement(statement, _trusted_authority())
    with pytest.raises(execution_attestation.ExecutionAttestationError, match="object"):
        execution_attestation.verify_execution_statement(  # type: ignore[arg-type]
            [],
            _trusted_authority(),
        )


def _permit_binding() -> dict[str, object]:
    return {
        "runnerApprovalId": "1" * 64,
        "runnerApprovalDigest": "2" * 64,
        "capsuleDigest": "3" * 64,
        "profileDigest": "4" * 64,
        "protocolDigest": "5" * 64,
        "suiteDigest": "6" * 64,
        "packetSetDigest": "7" * 64,
        "trialsDigest": "8" * 64,
        "expectedTaskBindings": ["9" * 64],
    }


def test_execution_permit_binding_rejects_missing_invalid_or_duplicate_tasks() -> None:
    with pytest.raises(execution_attestation.ExecutionAttestationError):
        execution_attestation._permit_binding({})
    for tasks in ([], "9" * 64, ["9" * 64, "9" * 64], ["invalid"]):
        value = {**_permit_binding(), "expectedTaskBindings": tasks}
        with pytest.raises(execution_attestation.ExecutionAttestationError):
            execution_attestation._permit_binding(value)
    with pytest.raises(execution_attestation.ExecutionAttestationError):
        execution_attestation._permit_binding({**_permit_binding(), "runnerApprovalId": "bad"})


def test_execution_attestation_rejects_noncanonical_scalar_and_time_values() -> None:
    for value in (None, "not-a-time", "2026-08-31T00:00:00"):
        with pytest.raises(execution_attestation.ExecutionAttestationError):
            execution_attestation._timestamp(value, "timestamp")
    for value in (None, "G" * 64, "f" * 63):
        with pytest.raises(execution_attestation.ExecutionAttestationError):
            execution_attestation._digest(value, "digest")
    with pytest.raises(execution_attestation.ExecutionAttestationError):
        execution_attestation._json_digest({"bad": {1}}, "json")
    with pytest.raises(execution_attestation.ExecutionAttestationError):
        execution_attestation._canonical_statement_bytes({"bad": {1}}, "statement")


@pytest.mark.parametrize(
    "statement",
    (
        {"signature": "forbidden"},
        {1: "non-string-key"},
        {"purpose": "unsupported"},
        {
            "purpose": "candidate_execution",
            "schemaVersion": "wrong",
            "authorityDigest": "a" * 64,
            "runnerVersion": "v1",
        },
        {
            "purpose": "candidate_execution",
            "schemaVersion": "execution-attestation-v2",
            "authorityDigest": "b" * 64,
            "runnerVersion": "v1",
        },
        {
            "purpose": "candidate_execution",
            "schemaVersion": "execution-attestation-v2",
            "authorityDigest": "a" * 64,
            "runnerVersion": "",
        },
    ),
)
def test_execution_attestation_rejects_invalid_unsigned_statements(
    statement: dict[object, object],
) -> None:
    with pytest.raises(execution_attestation.ExecutionAttestationError):
        execution_attestation._unsigned_statement(statement, "a" * 64)  # type: ignore[arg-type]


def test_lifecycle_verifier_rejects_malformed_signatures_and_public_keys() -> None:
    public = Ed25519PrivateKey.generate().public_key()
    for value in (
        {},
        {"signature": {"algorithm": "Ed25519", "value": 1}},
        {"signature": {"algorithm": "Ed25519", "value": "not-base64"}},
        {"signature": {"algorithm": "Ed25519", "value": "YQ=="}},
    ):
        with pytest.raises(execution_attestation.ExecutionAttestationError):
            execution_attestation._verify_lifecycle_signature(value, public)
    for permit in (
        {},
        {"lifecyclePublicKey": "not-base64"},
        {"lifecyclePublicKey": "YQ==", "lifecyclePublicKeyDigest": "0" * 64},
    ):
        with pytest.raises(execution_attestation.ExecutionAttestationError):
            execution_attestation._lifecycle_public_key(permit)


@pytest.mark.parametrize(
    "value",
    (
        {},
        {"schemaVersion": "runner-capsule-v1", "entrypoint": "run", "assets": []},
        {
            "schemaVersion": "runner-capsule-v1",
            "entrypoint": "run",
            "assets": [{"path": "run"}],
        },
    ),
)
def test_runner_capsule_manifest_rejects_malformed_shapes(value: dict[str, object]) -> None:
    with pytest.raises(runner_identity.RunnerIdentityError):
        runner_identity.RunnerCapsuleManifest.from_mapping(value)


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("path", "/absolute"),
        ("role", "gold"),
        ("size", True),
        ("size", -1),
        ("sha256", "invalid"),
        ("mode", True),
        ("mode", 0o444),
    ),
)
def test_runner_capsule_manifest_rejects_unsafe_assets(field: str, value: object) -> None:
    asset: dict[str, object] = {
        "path": "run",
        "role": "entrypoint",
        "size": 1,
        "sha256": "a" * 64,
        "mode": 0o555,
    }
    asset[field] = value
    with pytest.raises(runner_identity.RunnerIdentityError):
        runner_identity.RunnerCapsuleManifest.from_mapping(
            {
                "schemaVersion": "runner-capsule-v1",
                "entrypoint": "run",
                "assets": [asset],
            }
        )


def test_runner_capsule_manifest_requires_sorted_unique_exact_entrypoint() -> None:
    entrypoint = {
        "path": "run",
        "role": "entrypoint",
        "size": 1,
        "sha256": "a" * 64,
        "mode": 0o555,
    }
    data = {
        "path": "data",
        "role": "data",
        "size": 1,
        "sha256": "b" * 64,
        "mode": 0o444,
    }
    for assets, message in (([entrypoint, data], "sorted"), ([entrypoint, entrypoint], "unique")):
        with pytest.raises(runner_identity.RunnerIdentityError, match=message):
            runner_identity.RunnerCapsuleManifest.from_mapping(
                {
                    "schemaVersion": "runner-capsule-v1",
                    "entrypoint": "run",
                    "assets": assets,
                }
            )
    with pytest.raises(runner_identity.RunnerIdentityError, match="exactly"):
        runner_identity.RunnerCapsuleManifest.from_mapping(
            {
                "schemaVersion": "runner-capsule-v1",
                "entrypoint": "other",
                "assets": [entrypoint],
            }
        )


@pytest.mark.parametrize(
    "arguments",
    (
        ("unsupported", "a" * 64, "b" * 64, False),
        ("diagnostic", "invalid", "b" * 64, False),
        ("diagnostic", "a" * 64, "invalid", False),
        ("diagnostic", "a" * 64, "b" * 64, 1),
        ("diagnostic", "a" * 64, "b" * 64, True),
    ),
)
def test_runner_sandbox_proof_rejects_invalid_security_claims(
    arguments: tuple[object, object, object, object],
) -> None:
    with pytest.raises(runner_identity.RunnerIdentityError):
        runner_identity.SandboxProof(*arguments)  # type: ignore[arg-type]


def test_embedded_runner_approval_rejects_untrusted_envelopes() -> None:
    trusted = _trusted_authority()
    with pytest.raises(runner_identity.RunnerIdentityError, match="envelope"):
        runner_identity.verify_embedded_runner_approval({}, trusted)
    envelope: dict[str, object] = {
        "schemaVersion": "runner-approval-envelope-v2",
        "approvalId": "1" * 64,
        "approvalDigest": "2" * 64,
        "identityDigest": "3" * 64,
        "statement": [],
    }
    with pytest.raises(runner_identity.RunnerIdentityError, match="statement"):
        runner_identity.verify_embedded_runner_approval(envelope, trusted)
    envelope["statement"] = {}
    with pytest.raises(runner_identity.RunnerIdentityError, match="signature"):
        runner_identity.verify_embedded_runner_approval(envelope, trusted)


def test_embedded_runner_approval_rejects_signed_non_authorizing_identity() -> None:
    private_key = Ed25519PrivateKey.generate()
    private = execution_attestation.PrivateExecutionAuthority(private_key, "a" * 64)
    identity: dict[str, object] = {"sandbox": {"authorizing": False}}
    identity_digest = runner_identity._digest_json(identity, "identity")
    unsigned: dict[str, object] = {
        "schemaVersion": "runner-approval-v2",
        "purpose": "runner_approval",
        "authorityDigest": "a" * 64,
        "runnerVersion": runner_identity.RUNNER_IDENTITY_VERSION,
        "identityDigest": identity_digest,
        "identity": identity,
    }
    statement = private.sign_statement(unsigned)
    envelope = {
        "schemaVersion": "runner-approval-envelope-v2",
        "approvalId": runner_identity._digest_json(unsigned, "approval ID"),
        "approvalDigest": runner_identity._digest_json(statement, "approval"),
        "identityDigest": identity_digest,
        "statement": statement,
    }
    with pytest.raises(runner_identity.RunnerIdentityError, match="not authorizing"):
        runner_identity.verify_embedded_runner_approval(envelope, private.trusted_authority())


def _runner_approval_material() -> tuple[
    execution_attestation.PrivateExecutionAuthority,
    runner_identity.RunnerIdentity,
    dict[str, object],
]:
    private = execution_attestation.PrivateExecutionAuthority(
        Ed25519PrivateKey.generate(),
        "a" * 64,
    )
    proof = runner_identity.SandboxProof("macos-seatbelt", "b" * 64, "c" * 64, True)
    identity = runner_identity.RunnerIdentity(
        executable_sha256="1" * 64,
        executable_size=1,
        command_digest="2" * 64,
        adapter_tree_digest="3" * 64,
        adapter_config_digest="4" * 64,
        dependency_roots=(),
        capsule_digest="5" * 64,
        model_profile_digest="6" * 64,
        execution_profile_digest="7" * 64,
        environment_names=(),
        sandbox_proof=proof,
        digest="0" * 64,
    )
    identity = replace(identity, digest=runner_identity._digest_json(identity.to_mapping(), "id"))
    unsigned: dict[str, object] = {
        "schemaVersion": "runner-approval-v2",
        "purpose": "runner_approval",
        "authorityDigest": private.public_key_digest,
        "runnerVersion": runner_identity.RUNNER_IDENTITY_VERSION,
        "identityDigest": identity.digest,
        "identity": identity.to_mapping(),
    }
    statement = private.sign_statement(unsigned)
    envelope = {
        "schemaVersion": "runner-approval-envelope-v2",
        "approvalId": runner_identity._digest_json(unsigned, "approval ID"),
        "approvalDigest": runner_identity._digest_json(statement, "approval"),
        "identityDigest": identity.digest,
        "statement": statement,
    }
    return private, identity, envelope


def test_runner_approval_verifier_rejects_each_outer_binding() -> None:
    private, identity, envelope = _runner_approval_material()
    with pytest.raises(runner_identity.RunnerIdentityError, match="envelope"):
        runner_identity.verify_runner_approval(
            {}, private.trusted_authority(), recomputed_identity=identity
        )
    with pytest.raises(runner_identity.RunnerIdentityError, match="statement"):
        runner_identity.verify_runner_approval(
            {**envelope, "statement": []},
            private.trusted_authority(),
            recomputed_identity=identity,
        )
    with pytest.raises(runner_identity.RunnerIdentityError, match="ID does not match"):
        runner_identity.verify_runner_approval(
            {**envelope, "approvalId": "f" * 64},
            private.trusted_authority(),
            recomputed_identity=identity,
        )
    with pytest.raises(runner_identity.RunnerIdentityError, match="digest does not match"):
        runner_identity.verify_runner_approval(
            {**envelope, "approvalDigest": "f" * 64},
            private.trusted_authority(),
            recomputed_identity=identity,
        )


def test_embedded_runner_approval_rejects_identity_shape_and_outer_binding() -> None:
    private, _identity, envelope = _runner_approval_material()
    statement = private.sign_statement(
        {
            "schemaVersion": "runner-approval-v2",
            "purpose": "runner_approval",
            "authorityDigest": private.public_key_digest,
            "runnerVersion": runner_identity.RUNNER_IDENTITY_VERSION,
            "identityDigest": runner_identity._digest_json([], "identity"),
            "identity": [],
        }
    )
    malformed_identity = {
        **envelope,
        "identityDigest": runner_identity._digest_json([], "identity"),
        "statement": statement,
    }
    malformed_identity["approvalId"] = runner_identity._digest_json(
        {key: value for key, value in statement.items() if key != "signature"},
        "approval ID",
    )
    malformed_identity["approvalDigest"] = runner_identity._digest_json(statement, "approval")
    with pytest.raises(runner_identity.RunnerIdentityError, match="identity is malformed"):
        runner_identity.verify_embedded_runner_approval(
            malformed_identity,
            private.trusted_authority(),
        )

    with pytest.raises(runner_identity.RunnerIdentityError, match="content binding"):
        runner_identity.verify_embedded_runner_approval(
            {**envelope, "approvalId": "f" * 64},
            private.trusted_authority(),
        )


def test_legacy_verification_helpers_accept_canonical_signed_values() -> None:
    private = Ed25519PrivateKey.generate()
    lifecycle_record = {"schemaVersion": "execution-lifecycle-record-v1", "sequence": 0}
    signed = execution_attestation._sign_lifecycle(lifecycle_record, private)
    assert (
        execution_attestation._verify_lifecycle_signature(
            signed,
            private.public_key(),
        )
        == lifecycle_record
    )

    public_bytes = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    permit = {
        "lifecyclePublicKey": base64.b64encode(public_bytes).decode("ascii"),
        "lifecyclePublicKeyDigest": hashlib.sha256(public_bytes).hexdigest(),
    }
    assert isinstance(
        execution_attestation._lifecycle_public_key(permit),
        type(private.public_key()),
    )
    assert bundle_attestation._optional_digest(None, "optional") is None
    assert bundle_attestation._optional_digest("a" * 64, "optional") == "a" * 64
    assert bundle_attestation._canonical_equal({"value": 1}, {"value": 1})
    assert not bundle_attestation._canonical_equal({"value": 1}, {"value": 2})


def test_runner_identity_readers_reject_unsafe_files(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(runner_identity.RunnerIdentityError, match="missing"):
        runner_identity._read_unique_regular(
            missing,
            context="runner input",
            maximum_bytes=128,
            require_readonly=True,
        )

    directory = tmp_path / "directory"
    directory.mkdir()
    with pytest.raises(runner_identity.RunnerIdentityError, match="regular"):
        runner_identity._read_unique_regular(
            directory,
            context="runner input",
            maximum_bytes=128,
            require_readonly=False,
        )

    writable = tmp_path / "writable.json"
    writable.write_text("{}", encoding="utf-8")
    with pytest.raises(runner_identity.RunnerIdentityError, match="read-only"):
        runner_identity._read_unique_regular(
            writable,
            context="runner input",
            maximum_bytes=128,
            require_readonly=True,
        )

    empty = tmp_path / "empty.json"
    empty.touch(mode=0o444)
    with pytest.raises(runner_identity.RunnerIdentityError, match="unsafe size"):
        runner_identity._read_unique_regular(
            empty,
            context="runner input",
            maximum_bytes=128,
            require_readonly=True,
        )

    linked = tmp_path / "linked.json"
    os.link(writable, linked)
    writable.chmod(0o444)
    with pytest.raises(runner_identity.RunnerIdentityError, match="unique"):
        runner_identity._read_unique_regular(
            linked,
            context="runner input",
            maximum_bytes=128,
            require_readonly=True,
        )


def test_runner_approval_loader_rejects_invalid_json_and_accepts_mapping(tmp_path: Path) -> None:
    for name, content, message in (
        ("invalid.json", "not-json", "UTF-8 JSON"),
        ("array.json", "[]", "must be an object"),
    ):
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o444)
        with pytest.raises(runner_identity.RunnerIdentityError, match=message):
            runner_identity.load_runner_approval(path)

    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps({"schemaVersion": "inspection-only"}), encoding="utf-8")
    valid.chmod(0o444)
    assert runner_identity.load_runner_approval(valid) == {"schemaVersion": "inspection-only"}


def test_execution_permit_loader_rejects_invalid_json_and_accepts_mapping(tmp_path: Path) -> None:
    for name, content, message in (
        ("invalid.json", "not-json", "UTF-8 JSON"),
        ("array.json", "[]", "must be an object"),
    ):
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o444)
        with pytest.raises(execution_attestation.ExecutionAttestationError, match=message):
            execution_attestation.load_execution_permit(path)

    valid = tmp_path / "permit.json"
    valid.write_text(json.dumps({"schemaVersion": "inspection-only"}), encoding="utf-8")
    valid.chmod(0o444)
    assert execution_attestation.load_execution_permit(valid) == {
        "schemaVersion": "inspection-only"
    }


def test_verification_file_helpers_reject_symlinked_or_missing_components(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    target.chmod(0o444)
    linked_file = tmp_path / "linked.json"
    linked_file.symlink_to(target)
    with pytest.raises(runner_identity.RunnerIdentityError, match="missing"):
        runner_identity._read_unique_regular(
            linked_file,
            context="runner input",
            maximum_bytes=128,
            require_readonly=True,
        )

    with pytest.raises(runner_identity.RunnerIdentityError, match="missing"):
        runner_identity._reject_symlink_components(
            tmp_path / "missing" / "child",
            "runner input",
        )
    linked_directory = tmp_path / "linked-directory"
    linked_directory.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(runner_identity.RunnerIdentityError, match="symbolic link"):
        runner_identity._reject_symlink_components(
            linked_directory / "child",
            "runner input",
        )
    with pytest.raises(runner_identity.RunnerIdentityError, match="canonicalizable"):
        runner_identity._digest_json({"bad": {1}}, "runner input")
