from __future__ import annotations

import hashlib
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
from tests.support.eval_authority import initialize_test_authority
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
        initialize_test_authority(inferred_authority)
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


def test_benchmark_qualified_is_unavailable_before_receipt_or_identity_validation(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "public-perfect-receipt"
    profile = _direct_profile(
        missing,
        provider=None,
        artifact_digest=None,
        tokenizer_digest=None,
    )

    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        profile.validate()


def test_from_mapping_rejects_benchmark_before_missing_tokenizer() -> None:
    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        ModelProfile.from_mapping(
            "local",
            {"qualification": "benchmark_qualified"},
        )


def test_from_mapping_rejects_benchmark_before_bogus_tokenizer() -> None:
    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        ModelProfile.from_mapping(
            "local",
            {
                "qualification": "benchmark_qualified",
                "tokenizer": {"type": "bogus"},
            },
        )


def test_from_mapping_rejects_benchmark_before_bad_context_window() -> None:
    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        ModelProfile.from_mapping(
            "local",
            {
                "qualification": "benchmark_qualified",
                "tokenizer": {"type": "conservative"},
                "context_window": "not-an-integer",
            },
        )


def test_toml_cannot_self_report_benchmark_qualification_without_receipt(
    tmp_path: Path,
) -> None:
    config = _write_config(tmp_path, bundle=None)

    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        load_config(config)


def test_benchmark_qualified_does_not_open_or_parse_configured_receipt(
    tmp_path: Path,
) -> None:
    missing_receipt = tmp_path / "missing-public-receipt"
    config = _write_config(tmp_path, bundle=missing_receipt)

    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        load_config(config)


def test_model_profile_cannot_select_a_self_consistent_authority(
    tmp_path: Path,
) -> None:
    config = _write_config(
        tmp_path,
        bundle=tmp_path / "unused-receipt",
        profile_lines=f'qualification_authority_sha256 = "{"f" * 64}"',
    )

    with pytest.raises(ConfigError, match="qualification_issuer_unavailable"):
        load_config(config)


def test_non_benchmark_status_rejects_qualification_bundle_to_avoid_ambiguity(
    tmp_path: Path,
) -> None:
    with pytest.raises(ConfigError, match="only valid with benchmark_qualified"):
        _direct_profile(
            tmp_path / "diagnostic-receipt",
            qualification="experimental",
        ).validate()


def test_receipt_location_never_changes_model_evaluation_identity(
    tmp_path: Path,
) -> None:
    first = _direct_profile(tmp_path / "first")
    second = _direct_profile(tmp_path / "second")

    assert first.qualification_bundle != second.qualification_bundle
    assert first.evaluation_identity() == second.evaluation_identity() == LOCAL_IDENTITY
