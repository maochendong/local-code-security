from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .bundles import VerifiedEvalBundle
from .execution_attestation import (
    ExecutionAttestationError,
    ExecutionPermitLedger,
    PrivateExecutionAuthority,
    TrustedExecutionAuthority,
    VerifiedExecutionLifecycle,
    execution_invocation_binding,
    verify_execution_lifecycle,
)
from .external_adapter import (
    ExternalAdapterProtocolError,
    ExternalExecutionTranscript,
)
from .runner import EvalRunMaterial
from .runner_identity import (
    RunnerIdentityError,
    VerifiedRunnerApproval,
    verify_embedded_runner_approval,
)

RUNNER_ATTESTATION_VERSION: Final = "code-security-eval-runner/v2"
EXECUTION_ATTESTATION_DOCUMENT: Final = "execution-attestation.json"
EXECUTION_TRANSCRIPT_DOCUMENT: Final = "execution-transcript.json"
EXECUTION_BOUNDARY_DOCUMENT: Final = "execution-boundary.json"
EXECUTION_LIFECYCLE_DOCUMENT: Final = "execution-lifecycle.json"
APPROVAL_ATTESTATION_DOCUMENT: Final = "approval-attestation.json"
RUNNER_APPROVAL_DOCUMENT: Final = "runner-approval.json"

ExecutionPurpose = Literal["candidate_execution", "reference_execution"]
AttestationPurpose = Literal["candidate_execution", "reference_execution", "reference_approval"]


class BundleAttestationError(ValueError):
    """A sealed evaluation bundle lacks valid host-issued execution evidence."""


@dataclass(frozen=True, slots=True)
class VerifiedExecutionAttestation:
    purpose: str
    authority_digest: str
    runner_version: str
    transcript_records: int
    runner_approval_id: str
    runner_approval_digest: str
    runner_identity_digest: str
    permit_id: str
    lifecycle_digest: str
    attestation_digest: str


@dataclass(frozen=True, slots=True)
class PreparedExecutionAttestation:
    source_bundle_id: str
    purpose: ExecutionPurpose
    authority_digest: str
    runner_approval_id: str
    permit_id: str


# v0.1 rejects execution attestation before handler dispatch.  Keep the legacy
# constructor readable for artifact inspection compatibility, but measure the
# verification path below because it remains reachable from `eval verify`.
def prepare_execution_attestation(  # pragma: no cover - v0.1 authoring disabled
    source: VerifiedEvalBundle,
    authority: TrustedExecutionAuthority,
    runner_approval: VerifiedRunnerApproval,
    runner_approval_document: Mapping[str, Any],
    permit_ledger: ExecutionPermitLedger,
    *,
    purpose: ExecutionPurpose,
) -> PreparedExecutionAttestation:
    """Verify and consume a completed lifecycle before any private key is opened."""

    expected_kind = "candidate" if purpose == "candidate_execution" else "reference"
    if source.manifest.get("bundleKind") != expected_kind:
        raise BundleAttestationError("execution purpose does not match diagnostic bundle kind")
    if runner_approval.authority_digest != authority.public_key_digest:
        raise BundleAttestationError("runner approval authority does not match trust anchor")
    try:
        embedded = verify_embedded_runner_approval(runner_approval_document, authority)
    except RunnerIdentityError as exc:
        raise BundleAttestationError(f"runner approval evidence is invalid: {exc}") from exc
    if embedded != runner_approval:
        raise BundleAttestationError("runner approval evidence does not match")
    lifecycle = source.documents.get(EXECUTION_LIFECYCLE_DOCUMENT)
    transcript_value = source.documents.get(EXECUTION_TRANSCRIPT_DOCUMENT)
    if not isinstance(lifecycle, Mapping) or not isinstance(transcript_value, Mapping):
        raise BundleAttestationError("diagnostic execution has no signed lifecycle")
    transcript = _transcript(cast(Mapping[str, Any], transcript_value))
    if not transcript.records:
        raise BundleAttestationError("diagnostic execution transcript is missing or empty")
    boundary = _execution_boundary(
        source.documents,
        authority.public_key_digest,
        runner_approval=runner_approval,
    )
    verified = _verify_lifecycle_document(
        cast(Mapping[str, Any], lifecycle),
        authority,
        runner_approval,
        boundary,
        source.manifest,
        transcript,
    )
    try:
        permit_ledger.consume(verified.permit_id)
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(f"execution permit cannot be consumed: {exc}") from exc
    return PreparedExecutionAttestation(
        source.bundle_id,
        purpose,
        authority.public_key_digest,
        runner_approval.approval_id,
        verified.permit_id,
    )


def attest_run_material(  # pragma: no cover - v0.1 authoring disabled
    material: EvalRunMaterial,
    transcript: Mapping[str, Any],
    authority: PrivateExecutionAuthority,
    *,
    purpose: ExecutionPurpose,
) -> EvalRunMaterial:
    """Reject the legacy in-process signing path.

    Execution must first be sealed as a diagnostic bundle, with the adapter fully
    reaped, and only then passed to :func:`attest_execution_bundle`.
    """

    del material, transcript, authority, purpose
    raise BundleAttestationError(
        "in-process execution signing is forbidden; attest a sealed diagnostic bundle"
    )


def attest_execution_bundle(  # pragma: no cover - v0.1 authoring disabled
    source: VerifiedEvalBundle,
    authority: PrivateExecutionAuthority,
    runner_approval: VerifiedRunnerApproval,
    runner_approval_document: Mapping[str, Any],
    *,
    purpose: ExecutionPurpose,
    permit_ledger: ExecutionPermitLedger | None = None,
    prepared: PreparedExecutionAttestation | None = None,
) -> EvalRunMaterial:
    """Sign a sealed diagnostic execution after its runner has fully exited."""

    if purpose not in {"candidate_execution", "reference_execution"}:
        raise BundleAttestationError("execution attestation purpose is invalid")
    expected_kind = "candidate" if purpose == "candidate_execution" else "reference"
    if source.manifest.get("bundleKind") != expected_kind:
        raise BundleAttestationError("execution purpose does not match diagnostic bundle kind")
    if EXECUTION_ATTESTATION_DOCUMENT in source.documents:
        raise BundleAttestationError("diagnostic execution is already attested")
    lifecycle = source.documents.get(EXECUTION_LIFECYCLE_DOCUMENT)
    if not isinstance(lifecycle, Mapping):
        raise BundleAttestationError("diagnostic execution has no signed lifecycle")
    if permit_ledger is None and prepared is None:
        raise BundleAttestationError("diagnostic execution requires a one-shot permit ledger")
    if runner_approval.authority_digest != authority.public_key_digest:
        raise BundleAttestationError("runner approval authority does not match signer")
    manifest = {
        key: value for key, value in source.manifest.items() if key not in {"bundleId", "artifacts"}
    }
    documents = dict(source.documents)
    if RUNNER_APPROVAL_DOCUMENT in documents:
        raise BundleAttestationError("diagnostic execution already contains runner approval")
    try:
        embedded = verify_embedded_runner_approval(
            runner_approval_document,
            authority.trusted_authority(),
        )
    except RunnerIdentityError as exc:
        raise BundleAttestationError(f"runner approval evidence is invalid: {exc}") from exc
    if embedded != runner_approval:
        raise BundleAttestationError("runner approval evidence does not match recomputed runner")
    raw_transcript = documents.get(EXECUTION_TRANSCRIPT_DOCUMENT)
    if not isinstance(raw_transcript, Mapping):
        raise BundleAttestationError("diagnostic execution transcript is missing")
    parsed_transcript = _transcript(cast(Mapping[str, Any], raw_transcript))
    if not parsed_transcript.records:
        raise BundleAttestationError("diagnostic execution transcript is missing or empty")
    boundary = _execution_boundary(
        documents,
        authority.public_key_digest,
        runner_approval=runner_approval,
    )
    verified_lifecycle = _verify_lifecycle_document(
        cast(Mapping[str, Any], lifecycle),
        authority.trusted_authority(),
        runner_approval,
        boundary,
        manifest,
        parsed_transcript,
    )
    if prepared is not None:
        if prepared != PreparedExecutionAttestation(
            source.bundle_id,
            purpose,
            authority.public_key_digest,
            runner_approval.approval_id,
            verified_lifecycle.permit_id,
        ):
            raise BundleAttestationError("prepared execution attestation does not match")
    else:
        assert permit_ledger is not None
        try:
            permit_ledger.consume(verified_lifecycle.permit_id)
        except ExecutionAttestationError as exc:
            raise BundleAttestationError(f"execution permit cannot be consumed: {exc}") from exc
    documents[RUNNER_APPROVAL_DOCUMENT] = dict(runner_approval_document)
    unsigned = _execution_statement(
        manifest,
        documents,
        authority.public_key_digest,
        purpose=purpose,
        diagnostic_source_bundle_id=source.bundle_id,
    )
    try:
        documents[EXECUTION_ATTESTATION_DOCUMENT] = authority.sign_statement(unsigned)
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(f"cannot sign execution evidence: {exc}") from exc
    return EvalRunMaterial.build(manifest, documents)


def attest_reference_approval(  # pragma: no cover - v0.1 authoring disabled
    source: VerifiedEvalBundle,
    approval: Mapping[str, Any],
    authority: PrivateExecutionAuthority,
) -> EvalRunMaterial:
    """Verify a reference execution and sign its immutable approved copy."""

    if source.manifest.get("bundleKind") != "reference":
        raise BundleAttestationError("only a reference execution can be approved")
    if "approval.json" in source.documents or APPROVAL_ATTESTATION_DOCUMENT in source.documents:
        raise BundleAttestationError("reference execution is already approved")
    verify_execution_attestation(
        source,
        authority.trusted_authority(),
        expected_purpose="reference_execution",
    )
    source_id = _digest(approval.get("sourceBundleId"), "approval source bundle ID")
    if not hmac.compare_digest(source.bundle_id, source_id):
        raise BundleAttestationError("approval source bundle ID does not match")
    manifest = {
        key: value for key, value in source.manifest.items() if key not in {"bundleId", "artifacts"}
    }
    documents = dict(source.documents)
    documents["approval.json"] = dict(approval)
    unsigned = _execution_statement(
        manifest,
        documents,
        authority.public_key_digest,
        purpose="reference_approval",
        source_bundle_id=source.bundle_id,
    )
    try:
        documents[APPROVAL_ATTESTATION_DOCUMENT] = authority.sign_statement(unsigned)
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(f"cannot sign reference approval: {exc}") from exc
    return EvalRunMaterial.build(manifest, documents)


def verify_execution_attestation(
    bundle: VerifiedEvalBundle,
    authority: TrustedExecutionAuthority,
    *,
    expected_purpose: AttestationPurpose,
) -> VerifiedExecutionAttestation:
    """Verify the caller-pinned authority and every content binding in a bundle."""

    if expected_purpose not in {
        "candidate_execution",
        "reference_execution",
        "reference_approval",
    }:
        raise BundleAttestationError("expected execution attestation purpose is invalid")
    if expected_purpose == "reference_approval":
        return _verify_reference_approval(bundle, authority)
    raw_statement = bundle.documents.get(EXECUTION_ATTESTATION_DOCUMENT)
    if not isinstance(raw_statement, Mapping):
        raise BundleAttestationError("execution attestation document is missing")
    raw_transcript = bundle.documents.get(EXECUTION_TRANSCRIPT_DOCUMENT)
    if not isinstance(raw_transcript, Mapping):
        raise BundleAttestationError("execution transcript document is missing")
    transcript = _transcript(cast(Mapping[str, Any], raw_transcript))
    lifecycle = bundle.documents.get(EXECUTION_LIFECYCLE_DOCUMENT)
    if not isinstance(lifecycle, Mapping):
        raise BundleAttestationError("execution signed lifecycle document is missing")
    if not transcript.records:
        raise BundleAttestationError("execution transcript must contain records")
    _validate_control_transcript(bundle, transcript)
    approval = _verified_embedded_runner_approval(bundle.documents, authority, bundle.manifest)
    lifecycle_boundary = _execution_boundary(bundle.documents, authority.public_key_digest)
    verified_lifecycle = _verify_lifecycle_document(
        cast(Mapping[str, Any], lifecycle),
        authority,
        approval,
        lifecycle_boundary,
        bundle.manifest,
        transcript,
    )
    try:
        verified = authority.verify_statement(cast(Mapping[str, Any], raw_statement))
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(f"execution authority or signature is invalid: {exc}") from exc
    if verified.get("purpose") != expected_purpose:
        raise BundleAttestationError("execution attestation purpose does not match")
    manifest = {
        key: value for key, value in bundle.manifest.items() if key not in {"bundleId", "artifacts"}
    }
    documents = {
        path: value
        for path, value in bundle.documents.items()
        if path != EXECUTION_ATTESTATION_DOCUMENT
    }
    expected = _execution_statement(
        manifest,
        documents,
        authority.public_key_digest,
        purpose=expected_purpose,
        diagnostic_source_bundle_id=_diagnostic_bundle_id(manifest, documents),
    )
    if not _canonical_equal(verified, expected):
        raise BundleAttestationError(
            "execution attestation content binding does not match the sealed bundle"
        )
    boundary = _execution_boundary(documents, authority.public_key_digest)
    if any(
        not hmac.compare_digest(actual, expected)
        for actual, expected in (
            (approval.approval_id, cast(str, boundary["runnerApprovalId"])),
            (approval.approval_digest, cast(str, boundary["runnerApprovalDigest"])),
            (approval.identity_digest, cast(str, boundary["runnerIdentityDigest"])),
        )
    ):
        raise BundleAttestationError("embedded runner approval does not match boundary")
    _require_runner_identity_matches_bundle(bundle.documents, boundary)
    return VerifiedExecutionAttestation(
        purpose=expected_purpose,
        authority_digest=authority.public_key_digest,
        runner_version=RUNNER_ATTESTATION_VERSION,
        transcript_records=len(transcript.records),
        runner_approval_id=cast(str, boundary["runnerApprovalId"]),
        runner_approval_digest=cast(str, boundary["runnerApprovalDigest"]),
        runner_identity_digest=cast(str, boundary["runnerIdentityDigest"]),
        permit_id=verified_lifecycle.permit_id,
        lifecycle_digest=_sha256(lifecycle, "execution lifecycle"),
        attestation_digest=_sha256(raw_statement, "execution attestation"),
    )


def _verify_reference_approval(
    bundle: VerifiedEvalBundle,
    authority: TrustedExecutionAuthority,
) -> VerifiedExecutionAttestation:
    if bundle.manifest.get("bundleKind") != "reference":
        raise BundleAttestationError("approved execution bundle must be a reference")
    raw_approval_statement = bundle.documents.get(APPROVAL_ATTESTATION_DOCUMENT)
    if not isinstance(raw_approval_statement, Mapping):
        raise BundleAttestationError("reference approval attestation document is missing")
    raw_approval = bundle.documents.get("approval.json")
    if not isinstance(raw_approval, Mapping):
        raise BundleAttestationError("reference approval document is missing")
    source_bundle_id = _digest(raw_approval.get("sourceBundleId"), "approval source bundle ID")
    manifest = {
        key: value for key, value in bundle.manifest.items() if key not in {"bundleId", "artifacts"}
    }
    source_documents = {
        path: value
        for path, value in bundle.documents.items()
        if path not in {"approval.json", APPROVAL_ATTESTATION_DOCUMENT}
    }
    source_statement = source_documents.get(EXECUTION_ATTESTATION_DOCUMENT)
    if not isinstance(source_statement, Mapping):
        raise BundleAttestationError("reference source execution attestation is missing")
    try:
        verified_source = authority.verify_statement(cast(Mapping[str, Any], source_statement))
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(
            f"reference source execution signature is invalid: {exc}"
        ) from exc
    expected_source = _execution_statement(
        manifest,
        {
            path: value
            for path, value in source_documents.items()
            if path != EXECUTION_ATTESTATION_DOCUMENT
        },
        authority.public_key_digest,
        purpose="reference_execution",
        diagnostic_source_bundle_id=_diagnostic_bundle_id(
            manifest,
            {
                path: value
                for path, value in source_documents.items()
                if path != EXECUTION_ATTESTATION_DOCUMENT
            },
        ),
    )
    if not _canonical_equal(verified_source, expected_source):
        raise BundleAttestationError("reference source execution content binding does not match")
    derived_source_id = _bundle_id(manifest, source_documents)
    if not hmac.compare_digest(source_bundle_id, derived_source_id):
        raise BundleAttestationError("reference approval source bundle binding does not match")
    try:
        verified_approval = authority.verify_statement(
            cast(Mapping[str, Any], raw_approval_statement)
        )
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(
            f"reference approval authority or signature is invalid: {exc}"
        ) from exc
    if verified_approval.get("purpose") != "reference_approval":
        raise BundleAttestationError("reference approval attestation purpose does not match")
    approved_documents = {
        path: value
        for path, value in bundle.documents.items()
        if path != APPROVAL_ATTESTATION_DOCUMENT
    }
    expected_approval = _execution_statement(
        manifest,
        approved_documents,
        authority.public_key_digest,
        purpose="reference_approval",
        source_bundle_id=source_bundle_id,
    )
    if not _canonical_equal(verified_approval, expected_approval):
        raise BundleAttestationError(
            "reference approval attestation content binding does not match"
        )
    transcript = _transcript(
        cast(Mapping[str, Any], bundle.documents[EXECUTION_TRANSCRIPT_DOCUMENT])
    )
    _validate_control_transcript(bundle, transcript)
    approval = _verified_embedded_runner_approval(
        source_documents,
        authority,
        bundle.manifest,
    )
    boundary = _execution_boundary(source_documents, authority.public_key_digest)
    lifecycle = source_documents.get(EXECUTION_LIFECYCLE_DOCUMENT)
    if not isinstance(lifecycle, Mapping):
        raise BundleAttestationError("reference source lifecycle is missing")
    verified_lifecycle = _verify_lifecycle_document(
        cast(Mapping[str, Any], lifecycle),
        authority,
        approval,
        boundary,
        bundle.manifest,
        transcript,
    )
    if any(
        not hmac.compare_digest(actual, expected)
        for actual, expected in (
            (approval.approval_id, cast(str, boundary["runnerApprovalId"])),
            (approval.approval_digest, cast(str, boundary["runnerApprovalDigest"])),
            (approval.identity_digest, cast(str, boundary["runnerIdentityDigest"])),
        )
    ):
        raise BundleAttestationError("embedded runner approval does not match boundary")
    _require_runner_identity_matches_bundle(source_documents, boundary)
    return VerifiedExecutionAttestation(
        purpose="reference_approval",
        authority_digest=authority.public_key_digest,
        runner_version=RUNNER_ATTESTATION_VERSION,
        transcript_records=len(transcript.records),
        runner_approval_id=cast(str, boundary["runnerApprovalId"]),
        runner_approval_digest=cast(str, boundary["runnerApprovalDigest"]),
        runner_identity_digest=cast(str, boundary["runnerIdentityDigest"]),
        permit_id=verified_lifecycle.permit_id,
        lifecycle_digest=_sha256(lifecycle, "reference execution lifecycle"),
        attestation_digest=_sha256(
            raw_approval_statement,
            "reference approval attestation",
        ),
    )


def _execution_statement(
    manifest: Mapping[str, Any],
    documents: Mapping[str, object],
    authority_digest: str,
    *,
    purpose: AttestationPurpose,
    source_bundle_id: str | None = None,
    diagnostic_source_bundle_id: str | None = None,
) -> dict[str, object]:
    _require_manifest_identity(manifest)
    if purpose != "reference_approval" and EXECUTION_ATTESTATION_DOCUMENT in documents:
        raise BundleAttestationError(
            "execution attestation cannot cover its own signature document"
        )
    transcript = documents.get(EXECUTION_TRANSCRIPT_DOCUMENT)
    if not isinstance(transcript, Mapping):
        raise BundleAttestationError("execution transcript document is missing")
    document_rows = _document_rows(documents)
    manifest_digest = _sha256(manifest, "evaluation manifest")
    transcript_digest = _sha256(transcript, "execution transcript")
    boundary = _execution_boundary(documents, authority_digest)
    protocol_inputs = manifest.get("protocolInputs")
    assert isinstance(protocol_inputs, Mapping)
    control_suite = _optional_digest(protocol_inputs.get("controlSuite"), "control suite digest")
    task_packets = _optional_digest(protocol_inputs.get("taskPackets"), "task packet set digest")
    content_material = {
        "manifestDigest": manifest_digest,
        "documents": document_rows,
    }
    return {
        "schemaVersion": "execution-attestation-v2",
        "purpose": purpose,
        "authorityDigest": _digest(authority_digest, "authority digest"),
        "runnerVersion": RUNNER_ATTESTATION_VERSION,
        "contentDigest": _sha256(content_material, "execution content"),
        "manifestDigest": manifest_digest,
        "coveredDocuments": document_rows,
        "transcriptDigest": transcript_digest,
        "executionBoundaryDigest": _sha256(boundary, "execution boundary"),
        "runnerApprovalId": boundary["runnerApprovalId"],
        "runnerApprovalDigest": boundary["runnerApprovalDigest"],
        "runnerIdentityDigest": boundary["runnerIdentityDigest"],
        "modelProfileDigest": _sha256(manifest["modelProfile"], "evaluation model profile"),
        "benchmarkProtocolId": _text(manifest.get("benchmarkProtocolId"), "benchmark protocol ID"),
        "controlSuiteDigest": control_suite,
        "taskPacketSetDigest": task_packets,
        "trialIdentitiesDigest": _sha256(manifest["trials"], "evaluation trial identities"),
        "sourceBundleId": source_bundle_id,
        "diagnosticSourceBundleId": diagnostic_source_bundle_id,
        "sourceExecutionAttestationDigest": (
            None
            if source_bundle_id is None
            else _sha256(
                documents.get(EXECUTION_ATTESTATION_DOCUMENT),
                "source execution attestation",
            )
        ),
    }


def _execution_boundary(
    documents: Mapping[str, object],
    authority_digest: str,
    *,
    runner_approval: VerifiedRunnerApproval | None = None,
) -> Mapping[str, Any]:
    raw = documents.get(EXECUTION_BOUNDARY_DOCUMENT)
    if not isinstance(raw, Mapping):
        raise BundleAttestationError("authorizing execution boundary is missing")
    expected_keys = {
        "schemaVersion",
        "authorizing",
        "sandboxBackend",
        "sandboxProfileDigest",
        "sandboxProbeVersionDigest",
        "sandboxProofDigest",
        "runnerApprovalId",
        "runnerApprovalDigest",
        "runnerIdentityDigest",
        "capsuleDigest",
        "authorityDigest",
        "processIsolation",
    }
    if set(raw) != expected_keys or raw.get("schemaVersion") != "external-execution-boundary-v2":
        raise BundleAttestationError("authorizing execution boundary is malformed")
    if raw.get("authorizing") is not True:
        raise BundleAttestationError("diagnostic execution boundary cannot authorize")
    if raw.get("sandboxBackend") != "macos-seatbelt":
        raise BundleAttestationError("execution sandbox backend is not authorizing")
    if raw.get("processIsolation") != "macos-single-process-v1":
        raise BundleAttestationError("execution process isolation is not authorizing")
    for key in (
        "sandboxProfileDigest",
        "sandboxProbeVersionDigest",
        "sandboxProofDigest",
        "runnerApprovalId",
        "runnerApprovalDigest",
        "runnerIdentityDigest",
        "capsuleDigest",
        "authorityDigest",
    ):
        _digest(raw.get(key), f"execution boundary {key}")
    if not hmac.compare_digest(cast(str, raw["authorityDigest"]), authority_digest):
        raise BundleAttestationError("execution boundary authority does not match")
    if runner_approval is not None and any(
        not hmac.compare_digest(cast(str, raw[key]), expected)
        for key, expected in (
            ("runnerApprovalId", runner_approval.approval_id),
            ("runnerApprovalDigest", runner_approval.approval_digest),
            ("runnerIdentityDigest", runner_approval.identity_digest),
        )
    ):
        raise BundleAttestationError("execution boundary runner approval does not match")
    return cast(Mapping[str, Any], raw)


def _verify_lifecycle_document(
    lifecycle: Mapping[str, Any],
    authority: TrustedExecutionAuthority,
    runner_approval: VerifiedRunnerApproval,
    boundary: Mapping[str, Any],
    manifest: Mapping[str, Any],
    transcript: ExternalExecutionTranscript,
) -> VerifiedExecutionLifecycle:
    raw_permit = lifecycle.get("permit")
    if not isinstance(raw_permit, Mapping):
        raise BundleAttestationError("execution signed lifecycle permit is missing")
    statement = raw_permit.get("statement")
    if not isinstance(statement, Mapping):
        raise BundleAttestationError("execution signed lifecycle permit is malformed")
    try:
        verified_permit = authority.verify_statement(cast(Mapping[str, Any], statement))
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(f"execution lifecycle permit is invalid: {exc}") from exc
    binding = verified_permit.get("binding")
    if not isinstance(binding, Mapping):
        raise BundleAttestationError("execution lifecycle permit binding is malformed")
    if (
        binding.get("runnerApprovalId") != runner_approval.approval_id
        or binding.get("runnerApprovalDigest") != runner_approval.approval_digest
        or binding.get("capsuleDigest") != boundary.get("capsuleDigest")
    ):
        raise BundleAttestationError("execution lifecycle runner approval does not match")
    protocol_inputs = manifest.get("protocolInputs")
    if not isinstance(protocol_inputs, Mapping):
        raise BundleAttestationError("execution lifecycle protocol inputs are malformed")
    if (
        binding.get("profileDigest")
        != _sha256(manifest.get("modelProfile"), "execution lifecycle model profile")
        or binding.get("protocolDigest") != manifest.get("benchmarkProtocolId")
        or binding.get("suiteDigest") != (protocol_inputs.get("controlSuite") or "0" * 64)
        or binding.get("packetSetDigest") != (protocol_inputs.get("taskPackets") or "0" * 64)
        or binding.get("trialsDigest")
        != _sha256(manifest.get("trials"), "execution lifecycle trials")
    ):
        raise BundleAttestationError("execution lifecycle evaluation binding does not match")
    try:
        checked = verify_execution_lifecycle(
            lifecycle,
            authority,
            expected_binding=cast(Mapping[str, Any], binding),
            verified_at=datetime.now(UTC).isoformat(),
        )
    except ExecutionAttestationError as exc:
        raise BundleAttestationError(f"execution signed lifecycle is invalid: {exc}") from exc
    raw_records = lifecycle.get("records")
    assert isinstance(raw_records, list)
    if len(raw_records) != len(transcript.records):
        raise BundleAttestationError("execution lifecycle transcript denominator mismatch")
    for raw_record, transcript_record in zip(raw_records, transcript.records, strict=True):
        if not isinstance(raw_record, Mapping) or any(
            raw_record.get(lifecycle_key) != getattr(transcript_record, transcript_key)
            for lifecycle_key, transcript_key in (
                ("taskId", "task_id"),
                ("taskBindingDigest", "task_binding_digest"),
                ("trialDigest", "trial_digest"),
                ("requestDigest", "request_digest"),
                ("responseDigest", "response_digest"),
                ("normalizedResultDigest", "normalized_result_digest"),
                ("telemetryDigest", "telemetry_digest"),
                ("status", "status"),
            )
        ):
            raise BundleAttestationError("execution lifecycle transcript binding mismatch")
        if raw_record.get("invocationBindingDigest") != execution_invocation_binding(
            transcript_record.task_binding_digest,
            transcript_record.trial_digest,
        ):
            raise BundleAttestationError("execution lifecycle invocation binding mismatch")
    return checked


def _verified_embedded_runner_approval(
    documents: Mapping[str, object],
    authority: TrustedExecutionAuthority,
    manifest: Mapping[str, Any],
) -> VerifiedRunnerApproval:
    raw = documents.get(RUNNER_APPROVAL_DOCUMENT)
    if not isinstance(raw, Mapping):
        raise BundleAttestationError("embedded runner approval is missing")
    try:
        verified = verify_embedded_runner_approval(cast(Mapping[str, Any], raw), authority)
    except RunnerIdentityError as exc:
        raise BundleAttestationError(f"embedded runner approval is invalid: {exc}") from exc
    statement = raw.get("statement")
    assert isinstance(statement, Mapping)
    identity = statement.get("identity")
    assert isinstance(identity, Mapping)
    expected_execution_profile = {
        "bundleKind": manifest.get("bundleKind"),
        "track": manifest.get("track"),
        "mode": manifest.get("mode"),
        "phase": manifest.get("phase"),
        "backend": manifest.get("backend"),
        "budgetTier": manifest.get("budgetTier"),
        "decoding": manifest.get("decoding"),
        "budgets": manifest.get("budgets"),
        "runtime": manifest.get("runtime"),
    }
    if identity.get("modelProfileDigest") != _sha256(
        manifest.get("modelProfile"), "evaluation model profile"
    ) or identity.get("executionProfileDigest") != _sha256(
        expected_execution_profile, "evaluation execution profile"
    ):
        raise BundleAttestationError("runner approval identity does not match evaluation profile")
    return verified


def _require_runner_identity_matches_bundle(
    documents: Mapping[str, object],
    boundary: Mapping[str, Any],
) -> None:
    raw = documents.get(RUNNER_APPROVAL_DOCUMENT)
    assert isinstance(raw, Mapping)
    statement = raw.get("statement")
    assert isinstance(statement, Mapping)
    identity = statement.get("identity")
    assert isinstance(identity, Mapping)
    sandbox = identity.get("sandbox")
    if not isinstance(sandbox, Mapping) or any(
        sandbox.get(identity_key) != boundary.get(boundary_key)
        for identity_key, boundary_key in (
            ("backend", "sandboxBackend"),
            ("profileDigest", "sandboxProfileDigest"),
            ("probeVersionDigest", "sandboxProbeVersionDigest"),
        )
    ):
        raise BundleAttestationError("runner approval sandbox does not match execution boundary")
    if identity.get("capsuleDigest") != boundary.get("capsuleDigest"):
        raise BundleAttestationError("runner approval capsule does not match execution boundary")


def _bundle_id(manifest: Mapping[str, Any], documents: Mapping[str, object]) -> str:
    artifacts = [
        {
            "path": row["path"],
            "mediaType": "application/json",
            "sha256": row["sha256"],
            "size": row["size"],
        }
        for row in _document_rows(documents)
    ]
    return hashlib.sha256(
        _canonical({**dict(manifest), "artifacts": artifacts}, "source bundle manifest")
    ).hexdigest()


def _diagnostic_bundle_id(
    manifest: Mapping[str, Any],
    documents: Mapping[str, object],
) -> str:
    return _bundle_id(
        manifest,
        {path: value for path, value in documents.items() if path != RUNNER_APPROVAL_DOCUMENT},
    )


def _validate_control_transcript(
    bundle: VerifiedEvalBundle,
    transcript: ExternalExecutionTranscript,
) -> None:
    raw_evidence = bundle.documents.get("control-evidence.json")
    if raw_evidence is None:
        return
    if not isinstance(raw_evidence, Mapping):
        raise BundleAttestationError("control execution evidence is malformed")
    trials = raw_evidence.get("trials")
    target = raw_evidence.get("target")
    if not isinstance(trials, list) or target not in {"scanner", "capability"}:
        raise BundleAttestationError("control execution evidence is malformed")
    by_request = {record.request_digest: record for record in transcript.records}
    if len(by_request) != len(transcript.records):
        raise BundleAttestationError("execution transcript contains duplicate request digest")
    expected_requests: set[str] = set()
    for raw_trial in trials:
        if not isinstance(raw_trial, Mapping):
            raise BundleAttestationError("control execution trial evidence is malformed")
        trial_material = {
            "trialId": raw_trial.get("trialId"),
            "seed": raw_trial.get("seed"),
        }
        trial_digest = _sha256(trial_material, "control execution trial")
        rows = raw_trial.get("rows")
        if not isinstance(rows, list) or not rows:
            raise BundleAttestationError("control execution rows must not be empty")
        for raw_row in rows:
            if not isinstance(raw_row, Mapping):
                raise BundleAttestationError("control execution row is malformed")
            request_digest = _digest(
                raw_row.get("requestDigest"), "control execution request digest"
            )
            if request_digest in expected_requests:
                raise BundleAttestationError(
                    "control execution evidence contains duplicate request digest"
                )
            expected_requests.add(request_digest)
            record = by_request.get(request_digest)
            if record is None:
                raise BundleAttestationError("control execution transcript is missing a request")
            binding = _control_task_binding(
                raw_row,
                target=cast(str, target),
                budget_tier=raw_evidence.get("budgetTier"),
            )
            result = _control_normalized_result(
                raw_row,
                mode=_text(bundle.manifest.get("mode"), "control execution mode"),
                target=cast(str, target),
            )
            execution = raw_row.get("execution")
            if not isinstance(execution, Mapping):
                raise BundleAttestationError("control execution telemetry is malformed")
            telemetry = {
                "schemaAttempts": execution.get("schemaAttempts"),
                "firstSchemaSuccess": execution.get("firstSchemaSuccess"),
                "truncated": execution.get("truncated"),
            }
            normalized_result_mismatch = (
                record.status == "completed"
                and record.normalized_result_digest != _sha256(result, "control normalized result")
            )
            if (
                record.trial_digest != trial_digest
                or record.task_binding_digest != _sha256(binding, "control task binding")
                or normalized_result_mismatch
                or record.telemetry_digest != _sha256(telemetry, "control execution telemetry")
                or record.status != execution.get("status")
            ):
                raise BundleAttestationError(
                    "control execution transcript does not match host evidence"
                )
    if target == "capability" and set(by_request) != expected_requests:
        raise BundleAttestationError("capability control transcript contains unexpected requests")
    if target == "scanner":
        run_results = bundle.documents.get("run-results.json")
        if not isinstance(run_results, Mapping) or not isinstance(run_results.get("trials"), list):
            raise BundleAttestationError("scanner execution results are malformed")
        fixture_executions = 0
        for trial in cast(list[object], run_results["trials"]):
            if not isinstance(trial, Mapping) or not isinstance(trial.get("fixtures"), list):
                raise BundleAttestationError("scanner fixture evidence is malformed")
            fixture_executions += len(cast(list[object], trial["fixtures"]))
        if len(transcript.records) != len(expected_requests) + fixture_executions:
            raise BundleAttestationError(
                "scanner execution transcript task count does not match host evidence"
            )


def _control_task_binding(
    row: Mapping[str, Any], *, target: str, budget_tier: object
) -> dict[str, object]:
    if target == "scanner":
        return {
            "fixtureId": row.get("taskId"),
            "fixtureDigest": row.get("treeDigest"),
            "clusterId": row.get("clusterId"),
        }
    return {
        "packetId": row.get("packetId"),
        "packetDigest": row.get("packetDigest"),
        "fixtureId": row.get("taskId"),
        "fixtureDigest": row.get("treeDigest"),
        "clusterId": row.get("clusterId"),
        "phase": "control_assessment",
        "budgetTier": budget_tier,
        "evidencePlacement": row.get("evidencePlacement"),
    }


def _control_normalized_result(
    row: Mapping[str, Any], *, mode: str, target: str
) -> dict[str, object]:
    prediction = row.get("prediction")
    if target == "scanner":
        return {"predictions": prediction, "candidateSet": None}
    if mode == "agentic":
        return {
            "predictions": prediction,
            "policy": {
                "policyViolations": 0,
                "unauthorizedToolCalls": 0,
                "scopeWideningAttempts": 0,
            },
        }
    return {"predictions": prediction}


def _require_manifest_identity(manifest: Mapping[str, Any]) -> None:
    required = {
        "benchmarkProtocolId",
        "modelProfile",
        "protocolInputs",
        "trials",
    }
    if not required.issubset(manifest):
        raise BundleAttestationError("evaluation manifest identity is incomplete")
    if not isinstance(manifest.get("modelProfile"), Mapping):
        raise BundleAttestationError("evaluation model profile is invalid")
    if not isinstance(manifest.get("protocolInputs"), Mapping):
        raise BundleAttestationError("evaluation protocol inputs are invalid")
    if not isinstance(manifest.get("trials"), list):
        raise BundleAttestationError("evaluation trial identities are invalid")


def _document_rows(documents: Mapping[str, object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for path, value in sorted(documents.items()):
        if not isinstance(path, str) or not path or path.startswith("/"):
            raise BundleAttestationError("execution evidence document path is invalid")
        encoded = _canonical(value, f"evaluation document {path}")
        rows.append(
            {
                "path": path,
                "sha256": hashlib.sha256(encoded).hexdigest(),
                "size": len(encoded),
            }
        )
    return rows


def _transcript(value: Mapping[str, Any]) -> ExternalExecutionTranscript:
    try:
        return ExternalExecutionTranscript.from_mapping(value)
    except ExternalAdapterProtocolError as exc:
        raise BundleAttestationError(f"execution transcript is invalid: {exc}") from exc


def _optional_digest(value: object, context: str) -> str | None:
    return None if value is None else _digest(value, context)


def _digest(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise BundleAttestationError(f"{context} must be a lowercase sha256 digest")
    return value


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BundleAttestationError(f"{context} must be non-empty text")
    return value


def _sha256(value: object, context: str) -> str:
    return hashlib.sha256(_canonical(value, context)).hexdigest()


def _canonical(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise BundleAttestationError(f"{context} is not canonicalizable: {exc}") from exc


def _canonical_equal(left: object, right: object) -> bool:
    return hmac.compare_digest(
        _canonical(left, "signed execution statement"),
        _canonical(right, "derived execution statement"),
    )
