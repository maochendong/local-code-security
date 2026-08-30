from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.config import (
    ConfigError,
    ModelProfile,
    TokenizerConfig,
    load_config,
)
from code_security.evaluation.bundles import EvalBundleStore, verify_bundle
from code_security.evaluation.execution_attestation import initialize_authority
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
    seal_aggregate_qualification_receipt,
    seal_qualification_receipt,
)
from tests.contract.test_eval_manifest_v2 import manifest
from tests.support.qualification_suite import build_fake_qualification_suite

TOKENIZER_BYTES = b'{"version":"test-tokenizer-v1"}\n'
TOKENIZER_DIGEST = hashlib.sha256(TOKENIZER_BYTES).hexdigest()
LOCAL_IDENTITY = {
    "provider": "local-vllm",
    "modelId": "qwen3-8b",
    "artifactRevision": "revision-1",
    "artifactDigest": "a" * 64,
    "quantization": "q4_k_m",
    "serverVersion": "vllm-1.0",
    "tokenizerDigest": TOKENIZER_DIGEST,
    "chatTemplateDigest": "c" * 64,
}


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


def _input_bundle(
    root: Path,
    *,
    kind: str,
    identity: dict[str, str],
) -> Path:
    value = manifest()
    value.pop("bundleId")
    value.pop("artifacts")
    value["bundleKind"] = kind
    value["modelProfile"] = dict(identity)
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


def _assessment(status: QualificationStatus) -> QualificationAssessment:
    if status is not QualificationStatus.BENCHMARK_QUALIFIED:
        return QualificationAssessment(status, ("qualification gate did not pass",), (), ())
    trials = (("trial-1", 0.9), ("trial-2", 0.9), ("trial-3", 0.9))
    summary = MetricTrialSummary("discovery_recall", trials, trials, 0.9, 0.9, 0.9, 0.9)
    comparison = MetricComparison(
        "discovery_recall",
        BootstrapResult("discovery_recall", 0, 0, 0.95, 2, 3, 100, 0),
        True,
    )
    return QualificationAssessment(status, (), (summary,), (comparison,))


def _receipt(
    tmp_path: Path,
    *,
    status: QualificationStatus = QualificationStatus.BENCHMARK_QUALIFIED,
    candidate_identity: dict[str, str] | None = None,
) -> Path:
    candidate = verify_bundle(
        _input_bundle(
            tmp_path / "candidate",
            kind="candidate",
            identity=candidate_identity or LOCAL_IDENTITY,
        )
    )
    reference_identity = {**LOCAL_IDENTITY, "modelId": "deepseek-v4-flash"}
    reference = verify_bundle(
        _input_bundle(
            tmp_path / "reference",
            kind="reference",
            identity=reference_identity,
        )
    )
    return seal_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        candidate=candidate,
        baseline=reference,
        assessment=_assessment(status),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
    ).path


def _aggregate_receipt(
    tmp_path: Path,
    *,
    candidate_identity: dict[str, str] | None = None,
    suite_changes: dict[str, object] | None = None,
) -> Path:
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=candidate_identity or LOCAL_IDENTITY,
        **(suite_changes or {}),
    )
    return seal_aggregate_qualification_receipt(
        EvalBundleStore(tmp_path / "qualification-bundles"),
        evidence=AggregateQualificationEvidence(suite.scanner_candidate, suite.capability_pairs),
        evaluated_at=datetime(2026, 8, 29, 2, tzinfo=UTC),
        trusted_authority=suite.trusted_authority,
        bootstrap_iterations=20,
    ).path


def _config_text(
    *,
    qualification: str = "benchmark_qualified",
    qualification_bundle: str | None = None,
    identity: dict[str, str] | None = None,
    tokenizer: str | None = None,
    profile_lines: str = "",
    authority_public_key: str | None = None,
    authority_digest: str | None = None,
) -> str:
    exact = identity or LOCAL_IDENTITY
    bundle_line = (
        f'qualification_bundle = "{qualification_bundle}"'
        if qualification_bundle is not None
        else ""
    )
    authority_table = (
        ""
        if authority_public_key is None or authority_digest is None
        else f'''[qualification_authority]
public_key = "{authority_public_key}"
sha256 = "{authority_digest}"
'''
    )
    return f"""
selected_model = "local"

{authority_table}

[models.local]
base_url = "http://127.0.0.1:8000/v1"
model = "{exact["modelId"]}"
provider = "{exact["provider"]}"
artifact_revision = "{exact["artifactRevision"]}"
artifact_digest = "{exact["artifactDigest"]}"
quantization = "{exact["quantization"]}"
server_version = "{exact["serverVersion"]}"
tokenizer_digest = "{exact["tokenizerDigest"]}"
chat_template_digest = "{exact["chatTemplateDigest"]}"
qualification = "{qualification}"
{bundle_line}
{profile_lines}
tokenizer = {tokenizer or '{ type = "conservative" }'}
"""


def _write_config(
    tmp_path: Path,
    *,
    bundle: Path | None,
    qualification: str = "benchmark_qualified",
    identity: dict[str, str] | None = None,
    profile_lines: str = "",
    tokenizer_bytes: bytes = TOKENIZER_BYTES,
    tokenizer_kind: str = "file",
    authority_dir: Path | None = None,
    include_authority: bool = True,
) -> Path:
    tokenizer_path = tmp_path / "tokenizer.json"
    tokenizer_path.parent.mkdir(parents=True, exist_ok=True)
    tokenizer_path.write_bytes(tokenizer_bytes)
    tokenizer_digest = hashlib.sha256(tokenizer_bytes).hexdigest()
    tokenizer = (
        f'{{ type = "file", path = "tokenizer.json", sha256 = "{tokenizer_digest}" }}'
        if tokenizer_kind == "file"
        else '{ type = "conservative" }'
    )
    path = tmp_path / "config.toml"
    inferred_authority = authority_dir or (
        bundle.parent.parent / "evidence" / "authority"
        if bundle is not None
        else tmp_path / "qualification-authority"
    )
    if not (inferred_authority / "public.key").exists():
        inferred_authority.parent.mkdir(parents=True, exist_ok=True)
        initialize_authority(inferred_authority)
    authority_public = inferred_authority / "public.key"
    authority_digest = hashlib.sha256(authority_public.read_bytes()).hexdigest()
    relative = (
        bundle.relative_to(tmp_path).as_posix()
        if bundle is not None and bundle.is_relative_to(tmp_path)
        else str(bundle)
        if bundle is not None
        else None
    )
    path.write_text(
        _config_text(
            qualification=qualification,
            qualification_bundle=relative,
            identity=identity,
            tokenizer=tokenizer,
            profile_lines=profile_lines,
            authority_public_key=(
                (
                    authority_public.relative_to(tmp_path).as_posix()
                    if authority_public.is_relative_to(tmp_path)
                    else str(authority_public)
                )
                if include_authority
                else None
            ),
            authority_digest=authority_digest if include_authority else None,
        ),
        encoding="utf-8",
    )
    return path


def _direct_profile(bundle: Path | None, **changes: Any) -> ModelProfile:
    if bundle is None:
        tokenizer = TokenizerConfig(kind="conservative")
    else:
        tokenizer_path = bundle.parent / "tokenizer.json"
        tokenizer_path.write_bytes(TOKENIZER_BYTES)
        tokenizer = TokenizerConfig(kind="file", path=tokenizer_path, sha256=TOKENIZER_DIGEST)
    values: dict[str, Any] = {
        "name": "local",
        "base_url": "http://127.0.0.1:8000/v1",
        "model": LOCAL_IDENTITY["modelId"],
        "tokenizer": tokenizer,
        "provider": LOCAL_IDENTITY["provider"],
        "artifact_revision": LOCAL_IDENTITY["artifactRevision"],
        "artifact_digest": LOCAL_IDENTITY["artifactDigest"],
        "quantization": LOCAL_IDENTITY["quantization"],
        "server_version": LOCAL_IDENTITY["serverVersion"],
        "tokenizer_digest": LOCAL_IDENTITY["tokenizerDigest"],
        "chat_template_digest": LOCAL_IDENTITY["chatTemplateDigest"],
        "qualification": "benchmark_qualified",
        "qualification_bundle": bundle,
    }
    values.update(changes)
    return ModelProfile(**values)


def test_toml_cannot_self_report_benchmark_qualification_without_receipt(
    tmp_path: Path,
) -> None:
    config = _write_config(tmp_path, bundle=None)

    with pytest.raises(ConfigError, match="qualification_bundle"):
        load_config(config)


def test_installation_authority_is_required_and_rotation_invalidates_receipt(
    tmp_path: Path,
) -> None:
    receipt = _aggregate_receipt(tmp_path / "receipt")
    missing = _write_config(
        tmp_path / "missing",
        bundle=receipt,
        include_authority=False,
    )
    rotated_dir = tmp_path / "rotated-authority"
    rotated_dir.parent.mkdir(parents=True, exist_ok=True)
    initialize_authority(rotated_dir)
    rotated = _write_config(
        tmp_path / "rotated",
        bundle=receipt,
        authority_dir=rotated_dir,
    )

    with pytest.raises(ConfigError, match="qualification_authority"):
        load_config(missing)
    with pytest.raises(ConfigError, match=r"authority|signature"):
        load_config(rotated)


def test_model_profile_cannot_select_a_self_consistent_authority(
    tmp_path: Path,
) -> None:
    receipt = _aggregate_receipt(tmp_path)
    config = _write_config(
        tmp_path,
        bundle=receipt,
        profile_lines=f'qualification_authority_sha256 = "{"f" * 64}"',
    )

    with pytest.raises(ConfigError, match="cannot select"):
        load_config(config)


def test_config_rejects_tampered_or_not_evaluable_receipt(tmp_path: Path) -> None:
    tampered = _aggregate_receipt(tmp_path / "tampered")
    document = tampered / "aggregate-qualification.json"
    os.chmod(document, 0o644)
    value = json.loads(document.read_text(encoding="utf-8"))
    value["status"] = "not_evaluable"
    document.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(ConfigError, match=r"qualification bundle|receipt"):
        load_config(_write_config(tmp_path / "tampered", bundle=tampered))

    not_evaluable = _receipt(tmp_path / "not-evaluable", status=QualificationStatus.NOT_EVALUABLE)
    with pytest.raises(ConfigError, match=r"valid|aggregate"):
        load_config(_write_config(tmp_path / "not-evaluable", bundle=not_evaluable))


@pytest.mark.parametrize(
    "suite_changes",
    (
        {"scanner_passed": False},
        {
            "insufficient_power_cell": (
                "model-capability-agentic",
                "attack_path",
                65_536,
            )
        },
    ),
)
def test_config_rejects_non_benchmark_aggregate_receipt(
    tmp_path: Path,
    suite_changes: dict[str, object],
) -> None:
    receipt = _aggregate_receipt(tmp_path, suite_changes=suite_changes)

    with pytest.raises(ConfigError, match="does not grant"):
        load_config(_write_config(tmp_path, bundle=receipt))


def test_single_phase_receipt_cannot_authorize_model_profile(tmp_path: Path) -> None:
    diagnostic_receipt = _receipt(tmp_path)

    with pytest.raises(ConfigError, match=r"aggregate|does not grant|valid"):
        load_config(_write_config(tmp_path, bundle=diagnostic_receipt))


def test_config_rejects_receipt_for_different_model_identity(tmp_path: Path) -> None:
    other_identity = {**LOCAL_IDENTITY, "artifactDigest": "d" * 64}
    receipt = _aggregate_receipt(tmp_path, candidate_identity=other_identity)

    with pytest.raises(ConfigError, match="does not grant"):
        load_config(_write_config(tmp_path, bundle=receipt))


def test_valid_relative_sealed_receipt_binds_exact_evaluation_identity(
    tmp_path: Path,
) -> None:
    receipt = _aggregate_receipt(tmp_path)
    config_path = _write_config(tmp_path, bundle=receipt)

    profile = load_config(config_path).model

    assert profile.qualification_bundle == receipt.resolve()
    assert profile.evaluation_identity() == LOCAL_IDENTITY
    assert profile.public_dict()["qualification_bundle"] == str(receipt.resolve())


def test_direct_model_profile_validation_defers_receipt_trust_to_app_config(
    tmp_path: Path,
) -> None:
    valid = _aggregate_receipt(tmp_path / "valid")
    _direct_profile(valid).validate()

    with pytest.raises(ConfigError, match="qualification_bundle"):
        _direct_profile(None).validate()
    with pytest.raises(ConfigError, match="lowercase sha256"):
        _direct_profile(valid, artifact_digest="A" * 64).validate()
    _direct_profile(valid, chat_template_digest="d" * 64).validate()


def test_non_benchmark_status_rejects_qualification_bundle_to_avoid_ambiguity(
    tmp_path: Path,
) -> None:
    receipt = _aggregate_receipt(tmp_path)

    with pytest.raises(ConfigError, match="only valid with benchmark_qualified"):
        load_config(
            _write_config(
                tmp_path,
                bundle=receipt,
                qualification="experimental",
            )
        )


def test_receipt_location_never_changes_model_evaluation_identity(
    tmp_path: Path,
) -> None:
    first = _direct_profile(_aggregate_receipt(tmp_path / "first"))
    second = _direct_profile(_aggregate_receipt(tmp_path / "second"))

    first.validate()
    second.validate()

    assert first.qualification_bundle != second.qualification_bundle
    assert first.evaluation_identity() == second.evaluation_identity() == LOCAL_IDENTITY


@pytest.mark.parametrize(
    "profile_lines",
    (
        "context_window = 262144",
        "working_context = 49152",
        "max_output_tokens = 32768",
        'structured_output = "grammar"',
        'reasoning_mode = "enabled"',
        "max_schema_retries = 1",
        "reasoning_request = { chat_template_kwargs = { enable_thinking = true } }",
    ),
)
def test_config_rejects_execution_profile_drift(tmp_path: Path, profile_lines: str) -> None:
    receipt = _aggregate_receipt(tmp_path)

    with pytest.raises(ConfigError, match=r"execution profile|does not grant"):
        load_config(
            _write_config(
                tmp_path,
                bundle=receipt,
                profile_lines=profile_lines,
            )
        )


def test_benchmark_qualified_requires_verified_local_file_tokenizer(
    tmp_path: Path,
) -> None:
    receipt = _aggregate_receipt(tmp_path)

    with pytest.raises(ConfigError, match="file tokenizer"):
        load_config(
            _write_config(
                tmp_path / "conservative",
                bundle=receipt,
                tokenizer_kind="conservative",
            )
        )

    config_path = _write_config(tmp_path / "tampered", bundle=receipt)
    (config_path.parent / "tokenizer.json").write_bytes(b"tampered")
    with pytest.raises(ConfigError, match=r"tokenizer.*digest"):
        load_config(config_path)
