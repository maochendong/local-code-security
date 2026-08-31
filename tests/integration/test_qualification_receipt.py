from __future__ import annotations

import hashlib
import json
import os
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.bundles import (
    EvalBundleAlreadyExists,
    EvalBundleError,
    EvalBundleStore,
    verify_bundle,
)
from code_security.evaluation.execution_attestation import (
    load_trusted_authority,
)
from code_security.evaluation.protocol import (
    BootstrapResult,
    EvalProfile,
    MetricComparison,
    QualificationStatus,
)
from code_security.evaluation.qualification import (
    MetricTrialSummary,
    QualificationAssessment,
)
from code_security.evaluation.qualification_receipt import (
    AggregateQualificationEvidence,
    QualificationReceiptError,
    seal_aggregate_qualification_receipt,
    seal_qualification_receipt,
    verify_aggregate_qualification_receipt,
    verify_qualification_receipt,
)
from tests.contract.test_eval_manifest_v2 import manifest
from tests.support.eval_authority import initialize_test_authority
from tests.support.qualification_suite import build_fake_qualification_suite

pytestmark = pytest.mark.integration


def _profile_document(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "schemaVersion": "eval-profile-v1",
        "track": value["track"],
        "mode": value["mode"],
        "phase": value["phase"],
        "backend": value["backend"],
        "modelProfile": value["modelProfile"],
        "protocolInputs": value["protocolInputs"],
    }


def _input_bundle(root: Path, *, kind: str, model_id: str) -> Path:
    value = manifest()
    value.pop("bundleId")
    value.pop("artifacts")
    value["bundleKind"] = kind
    value["modelProfile"] = {**value["modelProfile"], "modelId": model_id}
    if kind == "reference":
        value["referenceMetadata"] = {
            "provider": "fake-reference",
            "endpoint": "https://reference.invalid/v1",
            "region": "test",
            "apiVersion": "v1",
            "serverFingerprint": "fake-1",
            "canaryDigest": "9" * 64,
            "capturedAt": "2026-08-29T00:00:00Z",
            "mutableAlias": True,
            "maxBaselineAgeDays": 30,
        }
    profile = EvalProfile.from_mapping(_profile_document(value))
    value["benchmarkProtocolId"] = profile.benchmark_protocol_id
    return (
        EvalBundleStore(root)
        .seal(
            value,
            {"profile.json": _profile_document(value)},
        )
        .path
    )


def _assessment(
    status: QualificationStatus = QualificationStatus.BENCHMARK_QUALIFIED,
) -> QualificationAssessment:
    if status is not QualificationStatus.BENCHMARK_QUALIFIED:
        return QualificationAssessment(status, ("gate",), (), ())
    trials = (("trial-1", 0.9), ("trial-2", 0.9), ("trial-3", 0.9))
    summary = MetricTrialSummary(
        "discovery_recall",
        trials,
        trials,
        0.9,
        0.9,
        0.9,
        0.9,
    )
    comparison = MetricComparison(
        "discovery_recall",
        BootstrapResult(
            "discovery_recall",
            0,
            0,
            0.95,
            2,
            3,
            100,
            0,
        ),
        True,
    )
    return QualificationAssessment(status, (), (summary,), (comparison,))


def test_sealed_qualification_receipt_matches_only_exact_model_identity(
    tmp_path: Path,
) -> None:
    candidate = verify_bundle(
        _input_bundle(tmp_path / "candidate", kind="candidate", model_id="local")
    )
    baseline = verify_bundle(
        _input_bundle(tmp_path / "reference", kind="reference", model_id="reference")
    )

    receipt = seal_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        candidate=candidate,
        baseline=baseline,
        assessment=_assessment(),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
    )
    verified = verify_qualification_receipt(receipt.path)

    assert verified.status is QualificationStatus.NOT_EVALUABLE
    assert verified.provisional_outcome == "pass"
    assert verified.scope == "capability_cell"
    assert verified.authorizes_model_profile is False
    # A phase/tier comparison is diagnostic evidence only.  It cannot authorize
    # the whole ModelProfile without the Scanner E2E and complete capability
    # matrix.
    assert verified.grants_benchmark_qualification is False
    assert verified.candidate_bundle_id == candidate.bundle_id
    assert verified.baseline_bundle_id == baseline.bundle_id
    assert verified.matches_model_profile(candidate.manifest["modelProfile"])
    assert verified.matches_model_profile(verified.candidate_model_profile_digest)
    assert not verified.matches_model_profile({"modelId": "some-other-model"})
    assert not verified.grants_benchmark_for(candidate.manifest["modelProfile"])
    assert not verified.grants_benchmark_for({"modelId": "some-other-model"})


def test_not_evaluable_receipt_never_grants_benchmark_status(tmp_path: Path) -> None:
    candidate = verify_bundle(
        _input_bundle(tmp_path / "candidate", kind="candidate", model_id="local")
    )
    baseline = verify_bundle(
        _input_bundle(tmp_path / "reference", kind="reference", model_id="reference")
    )

    receipt = seal_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        candidate=candidate,
        baseline=baseline,
        assessment=_assessment(QualificationStatus.NOT_EVALUABLE),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
    )

    assert receipt.status is QualificationStatus.NOT_EVALUABLE
    assert receipt.grants_benchmark_qualification is False
    assert receipt.matches_model_profile(candidate.manifest["modelProfile"])
    assert not receipt.grants_benchmark_for(candidate.manifest["modelProfile"])


def test_receipt_rejects_non_qualification_bundle(
    tmp_path: Path,
) -> None:
    candidate_path = _input_bundle(tmp_path / "candidate", kind="candidate", model_id="local")
    with pytest.raises(QualificationReceiptError, match="bundleKind"):
        verify_qualification_receipt(candidate_path)


@pytest.mark.parametrize(
    ("field", "invalid_digest", "message"),
    (
        ("benchmarkProtocolId", "c" * 64, "protocol"),
        ("candidateModelProfileDigest", "d" * 64, "model profile"),
    ),
)
def test_receipt_rejects_inconsistent_candidate_protocol_or_model_digest(
    tmp_path: Path,
    field: str,
    invalid_digest: str,
    message: str,
) -> None:
    candidate_path = _input_bundle(tmp_path / "candidate", kind="candidate", model_id="local")
    candidate = verify_bundle(candidate_path)

    core = {
        key: value
        for key, value in candidate.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    core["bundleKind"] = "qualification"
    model_profile = candidate.manifest["modelProfile"]
    model_digest = hashlib.sha256(canonical_bytes(model_profile)).hexdigest()
    document = {
        "schemaVersion": "qualification-receipt-v1",
        "scope": "capability_cell",
        "authorizesModelProfile": False,
        "status": "benchmark_qualified",
        "candidateBundleId": candidate.bundle_id,
        "baselineBundleId": "b" * 64,
        "benchmarkProtocolId": candidate.manifest["benchmarkProtocolId"],
        "candidateModelProfileDigest": model_digest,
        "evaluatedAt": "2026-08-29T02:00:00+00:00",
        "assessment": _assessment().to_mapping(),
    }
    document[field] = invalid_digest
    inconsistent = EvalBundleStore(tmp_path / f"bad-{field}").seal(
        core,
        {"qualification.json": document},
    )

    with pytest.raises(QualificationReceiptError, match=message):
        verify_qualification_receipt(inconsistent.path)


def test_receipt_detects_tamper_and_never_overwrites_same_history(
    tmp_path: Path,
) -> None:
    candidate = verify_bundle(
        _input_bundle(tmp_path / "candidate", kind="candidate", model_id="local")
    )
    baseline = verify_bundle(
        _input_bundle(tmp_path / "reference", kind="reference", model_id="reference")
    )
    store = EvalBundleStore(tmp_path / "qualification-bundles")
    evaluated_at = datetime(2026, 8, 29, 2, tzinfo=UTC)
    receipt = seal_qualification_receipt(
        store,
        candidate=candidate,
        baseline=baseline,
        assessment=_assessment(),
        evaluated_at=evaluated_at,
    )

    with pytest.raises(EvalBundleAlreadyExists):
        seal_qualification_receipt(
            store,
            candidate=candidate,
            baseline=baseline,
            assessment=_assessment(),
            evaluated_at=evaluated_at,
        )

    document = receipt.path / "qualification.json"
    os.chmod(document, 0o644)
    value = json.loads(document.read_text(encoding="utf-8"))
    value["status"] = "not_evaluable"
    document.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvalBundleError, match=r"digest|size|canonical"):
        verify_qualification_receipt(receipt.path)


def test_public_perfect_aggregate_is_provisional_and_never_authorizes(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local-vllm",
        "modelId": "qwen3-8b",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4_k_m",
        "serverVersion": "vllm-1.0",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
    )

    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
        bootstrap_iterations=100,
    )
    verified = verify_aggregate_qualification_receipt(
        receipt.path, trusted_authority=suite.trusted_authority
    )

    assert verified.status is QualificationStatus.NOT_EVALUABLE
    assert verified.provisional_outcome == "pass"
    assert verified.authority_verified is False
    assert verified.grants_benchmark_qualification is False
    assert not verified.grants_benchmark_for(identity, verified.execution_profile)
    assert verified.required_tracks == (
        "scanner-e2e",
        "model-capability-core",
        "model-capability-agentic",
    )
    assert len(verified.capability_cells) == 24
    assert len(verified.evidence_bundle_ids) == 49
    assert verified.runner_approvals == ()
    assert len(verified.matrix_digest) == 64

    sealed_receipt = verify_bundle(receipt.path)
    assert (
        sealed_receipt.documents["aggregate-qualification.json"][
            "authorizesModelProfile"
        ]
        is False
    )
    aggregate_document = sealed_receipt.documents["aggregate-qualification.json"]
    assert aggregate_document["provenanceSummary"] == {
        "scanner": "conformance",
        "bundleCounts": {
            "local_diagnostic": 0,
            "external_diagnostic": 0,
            "conformance": 49,
            "fake": 0,
        },
    }
    assert all(
        cell["candidateProvenance"] == "conformance"
        and cell["referenceProvenance"] == "conformance"
        for cell in aggregate_document["capabilityCells"]
    )
    forged_document = deepcopy(
        sealed_receipt.documents["aggregate-qualification.json"]
    )
    forged_document["provenanceSummary"]["scanner"] = "fake"
    forged_manifest = {
        key: value
        for key, value in sealed_receipt.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    forged = EvalBundleStore(tmp_path / "forged-qualification").seal(
        forged_manifest,
        {"aggregate-qualification.json": forged_document},
    )
    with pytest.raises(QualificationReceiptError, match="reverified evidence"):
        verify_aggregate_qualification_receipt(
            forged.path,
            trusted_authority=suite.trusted_authority,
        )

    authorizing_document = deepcopy(
        sealed_receipt.documents["aggregate-qualification.json"]
    )
    authorizing_document["authorizesModelProfile"] = True
    authorizing = EvalBundleStore(tmp_path / "authorizing-qualification").seal(
        forged_manifest,
        {"aggregate-qualification.json": authorizing_document},
    )
    with pytest.raises(QualificationReceiptError, match="authorizesModelProfile"):
        verify_aggregate_qualification_receipt(authorizing.path)

    provenance_document = deepcopy(aggregate_document)
    provenance_document["capabilityCells"][0]["candidateProvenance"] = "fake"
    provenance_forgery = EvalBundleStore(tmp_path / "provenance-forgery").seal(
        forged_manifest,
        {"aggregate-qualification.json": provenance_document},
    )
    with pytest.raises(QualificationReceiptError, match="reverified evidence"):
        verify_aggregate_qualification_receipt(provenance_forgery.path)


def test_unsigned_complete_49_bundle_matrix_has_provisional_pass(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local-vllm",
        "modelId": "qwen3-8b",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4_k_m",
        "serverVersion": "vllm-1.0",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        unsigned_references=True,
    )
    assert all(
        "approval.json" not in reference.documents
        and "execution-attestation.json" not in reference.documents
        and "approval-attestation.json" not in reference.documents
        for _candidate, reference in suite.capability_pairs
    )

    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(
            suite.scanner_candidate, suite.capability_pairs
        ),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        bootstrap_iterations=20,
    )

    assert receipt.status is QualificationStatus.NOT_EVALUABLE
    assert receipt.provisional_outcome == "pass"
    assert len(receipt.evidence_bundle_ids) == 49
    assert receipt.grants_benchmark_qualification is False


def test_diagnostic_matrix_ignores_legacy_authority_and_never_authorizes(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local-vllm",
        "modelId": "qwen3-8b",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4_k_m",
        "serverVersion": "vllm-1.0",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        control_provenance="conformance",
    )

    installation = initialize_test_authority(tmp_path / "installation-authority")
    rotated = load_trusted_authority(installation.public_key, installation.public_key_digest)

    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=rotated,
        bootstrap_iterations=100,
    )
    assert receipt.status is QualificationStatus.NOT_EVALUABLE
    assert receipt.provisional_outcome == "pass"
    assert receipt.grants_benchmark_qualification is False
    assert (
        verify_aggregate_qualification_receipt(receipt.path).grants_benchmark_qualification is False
    )
    inspected_after_rotation = verify_aggregate_qualification_receipt(
        receipt.path, trusted_authority=suite.trusted_authority
    )
    assert inspected_after_rotation.authority_verified is False
    assert inspected_after_rotation.runner_approvals == ()


def test_diagnostic_aggregate_does_not_gate_on_legacy_bundle_authority(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local-vllm",
        "modelId": "qwen3-8b",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4_k_m",
        "serverVersion": "vllm-1.0",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    trusted = build_fake_qualification_suite(tmp_path / "trusted", candidate_identity=identity)
    foreign = build_fake_qualification_suite(tmp_path / "foreign", candidate_identity=identity)
    mixed_pairs = list(trusted.capability_pairs)
    mixed_pairs[0] = (foreign.capability_pairs[0][0], mixed_pairs[0][1])

    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(trusted.scanner_candidate, tuple(mixed_pairs)),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=trusted.trusted_authority,
        bootstrap_iterations=100,
    )
    assert receipt.provisional_outcome == "pass"
    assert receipt.runner_approvals == ()


@pytest.mark.parametrize(
    ("change", "message"),
    (
        (
            {"empty_scanner_fixtures": True},
            "diagnostic frozen input task denominator must not be empty",
        ),
        (
            {
                "empty_tasks_cell": (
                    "model-capability-core",
                    "control_assessment",
                    32_768,
                )
            },
            "execution evidence contains an unknown task",
        ),
    ),
)
def test_empty_summary_only_rows_cannot_grant_qualification(
    tmp_path: Path,
    change: dict[str, object],
    message: str,
) -> None:
    identity = {
        "provider": "local-vllm",
        "modelId": "qwen3-8b",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4_k_m",
        "serverVersion": "vllm-1.0",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        **change,
    )

    with pytest.raises(QualificationReceiptError, match=message):
        seal_aggregate_qualification_receipt(
            EvalBundleStore(tmp_path / "qualification-bundles"),
            evidence=AggregateQualificationEvidence(
                suite.scanner_candidate, suite.capability_pairs
            ),
            evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
            trusted_authority=suite.trusted_authority,
            bootstrap_iterations=100,
        )


@pytest.mark.parametrize(
    ("suite_change", "message"),
    (
        ({"missing_cell": ("model-capability-core", "validation", 49_152)}, "missing"),
        (
            {"wrong_identity_cell": ("model-capability-agentic", "attack_path", 65_536)},
            "model identity",
        ),
        (
            {
                "wrong_reference_identity_cell": (
                    "model-capability-agentic",
                    "discovery",
                    49_152,
                )
            },
            "reference model identity",
        ),
        (
            {"wrong_protocol_cell": ("model-capability-core", "attack_path", 32_768)},
            "protocols differ",
        ),
        (
            {
                "wrong_execution_cell": (
                    "model-capability-agentic",
                    "validation",
                    49_152,
                )
            },
            "execution",
        ),
        (
            {
                "wrong_reference_execution_cell": (
                    "model-capability-core",
                    "validation",
                    32_768,
                )
            },
            "reference execution settings",
        ),
        ({"scanner_candidate_evidence": False}, "candidate evidence"),
    ),
)
def test_aggregate_rejects_incomplete_or_untrusted_evidence(
    tmp_path: Path,
    suite_change: dict[str, object],
    message: str,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence", candidate_identity=identity, **suite_change
    )

    with pytest.raises(QualificationReceiptError, match=message):
        seal_aggregate_qualification_receipt(
            EvalBundleStore(tmp_path / "qualification-bundles"),
            evidence=AggregateQualificationEvidence(
                suite.scanner_candidate, suite.capability_pairs
            ),
            evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
            trusted_authority=suite.trusted_authority,
            bootstrap_iterations=100,
        )


def test_aggregate_seals_scanner_gate_failure_as_not_qualified(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        scanner_passed=False,
    )

    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
        bootstrap_iterations=100,
    )

    verified = verify_aggregate_qualification_receipt(
        receipt.path, trusted_authority=suite.trusted_authority
    )
    assert verified.status is QualificationStatus.NOT_EVALUABLE
    assert verified.provisional_outcome == "fail"
    assert verified.grants_benchmark_qualification is False
    assert any("Scanner E2E" in reason for reason in verified.reasons)


def test_aggregate_recomputes_scanner_control_gate_instead_of_trusting_pass_bool(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        scanner_control_passed=False,
        scanner_claimed_passed=True,
    )

    with pytest.raises(
        QualificationReceiptError,
        match="absolute gate does not match rescored evidence",
    ):
        seal_aggregate_qualification_receipt(
            EvalBundleStore(tmp_path / "qualification-bundles"),
            evidence=AggregateQualificationEvidence(
                suite.scanner_candidate, suite.capability_pairs
            ),
            evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
            trusted_authority=suite.trusted_authority,
            bootstrap_iterations=100,
        )


def test_aggregate_recomputes_control_capability_absolute_gate(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        control_gate_failure_cell=(
            "model-capability-core",
            "control_assessment",
            49_152,
        ),
    )

    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
        bootstrap_iterations=100,
    )

    verified = verify_aggregate_qualification_receipt(
        receipt.path, trusted_authority=suite.trusted_authority
    )
    assert verified.status is QualificationStatus.NOT_EVALUABLE
    assert verified.provisional_outcome == "fail"
    assert any("control" in reason.lower() for reason in verified.reasons)


def test_aggregate_rejects_control_counts_that_do_not_recompute_from_trials(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(tmp_path / "evidence", candidate_identity=identity)
    pairs = list(suite.capability_pairs)
    pair_index = next(
        index
        for index, (candidate, _reference) in enumerate(pairs)
        if candidate.manifest["phase"] == "control_assessment"
    )
    candidate, reference = pairs[pair_index]
    forged_manifest = {
        key: value
        for key, value in candidate.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    forged_documents = deepcopy(dict(candidate.documents))
    run_results = forged_documents["run-results.json"]
    assert isinstance(run_results, dict)
    trials = run_results["trials"]
    assert isinstance(trials, list)
    run_results["controlMetrics"] = deepcopy(trials[0]["controlMetrics"])
    forged_ref = EvalBundleStore(tmp_path / "forged-control").seal(
        forged_manifest, forged_documents
    )
    pairs[pair_index] = (verify_bundle(forged_ref.path), reference)

    with pytest.raises(QualificationReceiptError, match="content binding"):
        seal_aggregate_qualification_receipt(
            EvalBundleStore(tmp_path / "qualification-bundles"),
            evidence=AggregateQualificationEvidence(suite.scanner_candidate, tuple(pairs)),
            evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
            trusted_authority=suite.trusted_authority,
            bootstrap_iterations=100,
        )


def test_receipt_rejects_resealed_control_packet_digest_not_in_trust_root(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(tmp_path / "evidence", candidate_identity=identity)
    pairs = list(suite.capability_pairs)
    pair_index = next(
        index
        for index, (candidate, _reference) in enumerate(pairs)
        if candidate.manifest["phase"] == "control_assessment"
    )
    candidate, reference = pairs[pair_index]
    forged_manifest = {
        key: value
        for key, value in candidate.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    forged_documents = deepcopy(dict(candidate.documents))
    evidence = forged_documents["control-evidence.json"]
    assert isinstance(evidence, dict)
    trials = evidence["trials"]
    assert isinstance(trials, list)
    trials[0]["rows"][0]["packetDigest"] = "f" * 64
    forged_ref = EvalBundleStore(tmp_path / "forged-packet").seal(forged_manifest, forged_documents)
    pairs[pair_index] = (verify_bundle(forged_ref.path), reference)

    with pytest.raises(QualificationReceiptError, match="host evidence"):
        seal_aggregate_qualification_receipt(
            EvalBundleStore(tmp_path / "qualification-bundles"),
            evidence=AggregateQualificationEvidence(suite.scanner_candidate, tuple(pairs)),
            evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
            trusted_authority=suite.trusted_authority,
            bootstrap_iterations=100,
        )


@pytest.mark.parametrize(
    ("suite_change", "expected_provisional_outcome", "reason_fragment"),
    (
        (
            {"metric_failure_cell": ("model-capability-core", "validation", 49_152)},
            "fail",
            "non-inferiority margin",
        ),
        (
            {
                "insufficient_power_cell": (
                    "model-capability-agentic",
                    "attack_path",
                    65_536,
                )
            },
            "incomplete",
            "required sample size",
        ),
    ),
)
def test_aggregate_seals_capability_quality_and_power_results(
    tmp_path: Path,
    suite_change: dict[str, object],
    expected_provisional_outcome: str,
    reason_fragment: str,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence", candidate_identity=identity, **suite_change
    )

    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
        bootstrap_iterations=100,
    )

    verified = verify_aggregate_qualification_receipt(
        receipt.path, trusted_authority=suite.trusted_authority
    )
    assert verified.status is QualificationStatus.NOT_EVALUABLE
    assert verified.provisional_outcome == expected_provisional_outcome
    assert verified.grants_benchmark_qualification is False
    assert any(reason_fragment in reason for reason in verified.reasons)
    cell_assessments = verified.assessment["capabilityCells"]
    assert isinstance(cell_assessments, list)
    expected_cell_status = (
        "not_qualified" if expected_provisional_outcome == "fail" else "provisional"
    )
    assert any(
        cell["assessment"]["status"] == expected_cell_status
        for cell in cell_assessments
    )


@pytest.mark.parametrize("pair_index", (0, 3, -1))
def test_aggregate_verifier_rechecks_all_local_source_bundles(
    tmp_path: Path,
    pair_index: int,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
    )
    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
        bootstrap_iterations=100,
    )

    source = suite.capability_pairs[pair_index][0].path / "run-results.json"
    os.chmod(source, 0o644)
    value = json.loads(source.read_text(encoding="utf-8"))
    value["absoluteGatesPassed"] = False
    source.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(EvalBundleError, match=r"digest|size|canonical"):
        verify_aggregate_qualification_receipt(
            receipt.path, trusted_authority=suite.trusted_authority
        )


def test_diagnostic_aggregate_retains_expiry_metadata_without_ever_authorizing(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        reference_mutable_alias=True,
        reference_max_age_days=30,
    )
    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
        bootstrap_iterations=100,
    )

    assert receipt.expires_at == datetime(2026, 9, 28, tzinfo=UTC)
    at_expiry = verify_aggregate_qualification_receipt(
        receipt.path,
        now=datetime(2026, 9, 28, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
    )
    after_expiry = verify_aggregate_qualification_receipt(
        receipt.path,
        now=datetime(2026, 9, 28, 0, 0, 1, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
    )
    assert at_expiry.grants_benchmark_qualification is False
    assert after_expiry.grants_benchmark_qualification is False
    assert after_expiry.expires_at == datetime(2026, 9, 28, tzinfo=UTC)
