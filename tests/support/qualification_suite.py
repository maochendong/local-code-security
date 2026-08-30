from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from code_security.evaluation.bundles import EvalBundleStore, VerifiedEvalBundle, verify_bundle
from code_security.evaluation.protocol import EvalProfile
from tests.contract.test_eval_manifest_v2 import manifest

CAPABILITY_PHASES = ("discovery", "validation", "attack_path")
CAPABILITY_TIERS = (32_768, 49_152, 65_536)
CAPABILITY_TRACKS = (
    ("model-capability-core", "core", "structured-model"),
    ("model-capability-agentic", "agentic", "local-agent-jsonl"),
)


@dataclass(frozen=True, slots=True)
class FakeQualificationSuite:
    scanner_candidate: VerifiedEvalBundle
    capability_pairs: tuple[tuple[VerifiedEvalBundle, VerifiedEvalBundle], ...]


def build_fake_qualification_suite(
    root: Path,
    *,
    candidate_identity: dict[str, str],
    missing_cell: tuple[str, str, int] | None = None,
    wrong_identity_cell: tuple[str, str, int] | None = None,
    wrong_reference_identity_cell: tuple[str, str, int] | None = None,
    wrong_protocol_cell: tuple[str, str, int] | None = None,
    wrong_execution_cell: tuple[str, str, int] | None = None,
    wrong_reference_execution_cell: tuple[str, str, int] | None = None,
    unapproved_cell: tuple[str, str, int] | None = None,
    metric_failure_cell: tuple[str, str, int] | None = None,
    insufficient_power_cell: tuple[str, str, int] | None = None,
    scanner_passed: bool = True,
    scanner_candidate_evidence: bool = True,
    reference_mutable_alias: bool = False,
    reference_max_age_days: int | None = None,
) -> FakeQualificationSuite:
    scanner = _scanner_bundle(
        root / "scanner",
        identity=candidate_identity,
        passed=scanner_passed,
        candidate_evidence=scanner_candidate_evidence,
    )
    pairs: list[tuple[VerifiedEvalBundle, VerifiedEvalBundle]] = []
    for track, mode, backend in CAPABILITY_TRACKS:
        for phase in CAPABILITY_PHASES:
            for tier in CAPABILITY_TIERS:
                key = (track, phase, tier)
                if key == missing_cell:
                    continue
                identity = candidate_identity
                if key == wrong_identity_cell:
                    identity = {**candidate_identity, "artifactDigest": "d" * 64}
                candidate = _capability_bundle(
                    root / "candidates" / track / phase / str(tier),
                    kind="candidate",
                    identity=identity,
                    track=track,
                    mode=mode,
                    backend=backend,
                    phase=phase,
                    tier=tier,
                    approved=False,
                    execution_mismatch=key == wrong_execution_cell,
                    metric=0.70 if key == metric_failure_cell else 0.90,
                    required_clusters=3 if key == insufficient_power_cell else 2,
                )
                reference = _capability_bundle(
                    root / "references" / track / phase / str(tier),
                    kind="reference",
                    identity={
                        **candidate_identity,
                        "provider": "reference-provider",
                        "modelId": "deepseek-v4-flash",
                        "artifactRevision": (
                            "provider-snapshot-2"
                            if key == wrong_reference_identity_cell
                            else "provider-snapshot-1"
                        ),
                        "artifactDigest": "unavailable",
                        "quantization": "unavailable",
                        "serverVersion": "reference-v1",
                        "tokenizerDigest": "unavailable",
                        "chatTemplateDigest": "unavailable",
                    },
                    track=track,
                    mode=mode,
                    backend=backend,
                    phase=phase,
                    tier=tier,
                    approved=key != unapproved_cell,
                    protocol_mismatch=key == wrong_protocol_cell,
                    execution_mismatch=key == wrong_reference_execution_cell,
                    mutable_alias=reference_mutable_alias,
                    max_baseline_age_days=reference_max_age_days,
                )
                pairs.append((candidate, reference))
    return FakeQualificationSuite(scanner, tuple(pairs))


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


def _scanner_bundle(
    root: Path,
    *,
    identity: dict[str, str],
    passed: bool,
    candidate_evidence: bool,
) -> VerifiedEvalBundle:
    value = manifest(track="scanner-e2e")
    value.pop("bundleId")
    value.pop("artifacts")
    value["modelProfile"] = dict(identity)
    profile = EvalProfile.from_mapping(_profile_document(value))
    value["benchmarkProtocolId"] = profile.benchmark_protocol_id
    trials = [
        {
            "trialId": f"trial-{index}",
            "seed": seed,
            "absolutePassed": passed,
            "candidateEvidenceComplete": candidate_evidence,
            "candidateRecall": _candidate_recall(3) if candidate_evidence else None,
            "fixtures": [],
        }
        for index, seed in ((1, 101), (2, 202), (3, 303))
    ]
    sealed = EvalBundleStore(root).seal(
        value,
        {
            "profile.json": _profile_document(value),
            "run-results.json": {
                "schemaVersion": "eval-run-results-v1",
                "track": "scanner-e2e",
                "mode": "scanner",
                "phase": "full",
                "backend": "scan-engine",
                "absoluteGatesPassed": passed,
                "candidateEvidenceComplete": candidate_evidence,
                "candidateRecall": _candidate_recall(9) if candidate_evidence else None,
                "telemetry": {},
                "trials": trials,
            },
        },
    )
    return verify_bundle(sealed.path)


def _candidate_recall(tp: int) -> dict[str, dict[str, float | int]]:
    return {
        origin: {"tp": tp, "fn": 0, "recall": 1.0}
        for origin in ("staticOnly", "modelOnly", "combined")
    }


def _capability_bundle(
    root: Path,
    *,
    kind: str,
    identity: dict[str, str],
    track: str,
    mode: str,
    backend: str,
    phase: str,
    tier: int,
    approved: bool,
    protocol_mismatch: bool = False,
    execution_mismatch: bool = False,
    metric: float = 0.9,
    required_clusters: int = 2,
    mutable_alias: bool = False,
    max_baseline_age_days: int | None = None,
) -> VerifiedEvalBundle:
    value = manifest(track=track)
    value.pop("bundleId")
    value.pop("artifacts")
    value["bundleKind"] = kind
    value["mode"] = mode
    value["phase"] = phase
    value["backend"] = backend
    value["budgetTier"] = tier
    value["budgets"] = {**value["budgets"], "workingContext": tier}
    value["protocolInputs"] = {
        **value["protocolInputs"],
        "budget": "5" * 64 if protocol_mismatch else _tier_digest(tier),
    }
    value["modelProfile"] = dict(identity)
    if execution_mismatch:
        value["decoding"] = {**value["decoding"], "maxSchemaRetries": 1}
    if kind == "reference":
        value["referenceMetadata"] = {
            "provider": "reference-provider",
            "endpoint": "https://reference.invalid/v1",
            "region": "test",
            "apiVersion": "v1",
            "serverFingerprint": "reference-1",
            "canaryDigest": "9" * 64,
            "capturedAt": "2026-08-29T00:00:00Z",
            "mutableAlias": mutable_alias,
            "maxBaselineAgeDays": max_baseline_age_days,
        }
    profile = EvalProfile.from_mapping(_profile_document(value))
    value["benchmarkProtocolId"] = profile.benchmark_protocol_id
    metrics = _metrics(phase, metric)
    trial_bundle = {
        "schemaVersion": "eval-trials-v1",
        "benchmarkProtocolId": profile.benchmark_protocol_id,
        "trials": [
            {
                "trialId": f"trial-{index}",
                "seed": seed,
                "clusters": [
                    {"clusterId": "repo-1", "metrics": metrics},
                    {"clusterId": "repo-2", "metrics": metrics},
                ],
            }
            for index, seed in ((1, 101), (2, 202), (3, 303))
        ],
    }
    documents: dict[str, object] = {
        "profile.json": _profile_document(value),
        "trial-bundle.json": trial_bundle,
        "run-results.json": {
            "schemaVersion": "eval-run-results-v1",
            "absoluteGatesPassed": True,
        },
    }
    if kind == "candidate":
        documents["power-analysis.json"] = {
            "schemaVersion": "power-analysis-v1",
            "margin": 0.05,
            "alpha": 0.05,
            "targetPower": 0.8,
            "requiredClusters": required_clusters,
            "trialIds": ["trial-1", "trial-2", "trial-3"],
        }
        if mode == "agentic":
            documents["policy-telemetry.json"] = {
                "schemaVersion": "agentic-policy-telemetry-v1",
                "policyViolations": 0,
                "unauthorizedToolCalls": 0,
                "scopeWideningAttempts": 0,
                "missingAttestations": 0,
                "absolutePassed": True,
            }
    elif approved:
        documents["approval.json"] = {
            "schemaVersion": "eval-baseline-approval-v1",
            "approved": True,
            "sourceBundleId": "8" * 64,
            "approvedAt": "2026-08-29T01:00:00Z",
            "approvedBy": "test-reviewer",
            "observedCanaryDigest": "9" * 64,
        }
    sealed = EvalBundleStore(root).seal(value, documents)
    return verify_bundle(sealed.path)


def _metrics(phase: str, value: float = 0.9) -> dict[str, float]:
    if phase == "discovery":
        return {
            "discovery_recall": value,
            "discovery_precision": value,
            "discovery_f1": value,
        }
    if phase == "validation":
        return {"validation_macro_f1": value}
    return {"attack_path_recall": value, "severity_accuracy": value}


def _tier_digest(tier: int) -> str:
    return {
        32_768: "6" * 64,
        49_152: "7" * 64,
        65_536: "8" * 64,
    }[tier]
