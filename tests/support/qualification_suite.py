from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.bundle_attestation import (
    attest_reference_approval,
)
from code_security.evaluation.bundles import EvalBundleStore, VerifiedEvalBundle, verify_bundle
from code_security.evaluation.control_evidence import ControlEvidenceSet
from code_security.evaluation.control_scorer import score_control_fixture
from code_security.evaluation.control_suite import (
    load_bundled_control_qualification_suite,
)
from code_security.evaluation.execution_attestation import (
    AuthorityPaths,
    PrivateExecutionAuthority,
    TrustedExecutionAuthority,
    load_trusted_authority,
)
from code_security.evaluation.harness import (
    CORE_VULNERABLE_FIXTURE_IDS,
    ScannerAbsoluteThresholds,
)
from code_security.evaluation.phase_scorer import (
    ControlAssessmentTaskResult,
    ExecutionTelemetry,
)
from code_security.evaluation.protocol import EvalProfile
from code_security.evaluation.runner import (
    EvalRunMaterial,
    _group_by_cluster,
    _phase_task_result,
    _scanner_metrics,
    _scanner_trial_passes,
    _score_phase,
)
from code_security.evaluation.scorer import (
    GoldFixture,
    PredictionSet,
    ScannerCandidateSet,
    score_candidate_recall,
    score_fixture,
)
from tests.contract.test_eval_manifest_v2 import manifest
from tests.support.eval_authority import (
    attest_test_diagnostic_material,
    initialize_test_authority,
    load_test_private_authority,
)

CAPABILITY_PHASES = (
    "discovery",
    "control_assessment",
    "validation",
    "attack_path",
)
CAPABILITY_TIERS = (32_768, 49_152, 65_536)
CAPABILITY_TRACKS = (
    ("model-capability-core", "core", "structured-model"),
    ("model-capability-agentic", "agentic", "local-agent-jsonl"),
)


@dataclass(frozen=True, slots=True)
class FakeQualificationSuite:
    scanner_candidate: VerifiedEvalBundle
    capability_pairs: tuple[tuple[VerifiedEvalBundle, VerifiedEvalBundle], ...]
    authority_paths: AuthorityPaths
    trusted_authority: TrustedExecutionAuthority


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
    control_gate_failure_cell: tuple[str, str, int] | None = None,
    scanner_passed: bool = True,
    scanner_control_passed: bool = True,
    scanner_claimed_passed: bool | None = None,
    scanner_candidate_evidence: bool = True,
    reference_mutable_alias: bool = False,
    reference_max_age_days: int | None = None,
    control_provenance: str = "conformance",
    empty_scanner_fixtures: bool = False,
    empty_tasks_cell: tuple[str, str, int] | None = None,
    unsigned_references: bool = False,
) -> FakeQualificationSuite:
    root.mkdir(parents=True, exist_ok=True)
    authority_paths = initialize_test_authority(root / "authority")
    private_authority = load_test_private_authority(authority_paths.private_key)
    trusted_authority = load_trusted_authority(
        authority_paths.public_key, authority_paths.public_key_digest
    )
    scanner = _scanner_bundle(
        root / "scanner",
        identity=candidate_identity,
        passed=scanner_passed,
        candidate_evidence=scanner_candidate_evidence,
        control_passed=scanner_control_passed,
        claimed_passed=scanner_claimed_passed,
        control_provenance=control_provenance,
        empty_fixtures=empty_scanner_fixtures,
        authority=private_authority,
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
                    control_metric=(0.89 if key == control_gate_failure_cell else None),
                    required_clusters=3 if key == insufficient_power_cell else 2,
                    control_provenance=control_provenance,
                    empty_tasks=key == empty_tasks_cell,
                    authority=private_authority,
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
                    control_provenance=control_provenance,
                    empty_tasks=key == empty_tasks_cell,
                    unsigned=unsigned_references,
                    authority=private_authority,
                )
                pairs.append((candidate, reference))
    return FakeQualificationSuite(
        scanner,
        tuple(pairs),
        authority_paths,
        trusted_authority,
    )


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
    control_passed: bool,
    claimed_passed: bool | None,
    control_provenance: str,
    empty_fixtures: bool,
    authority: PrivateExecutionAuthority,
) -> VerifiedEvalBundle:
    value = manifest(track="scanner-e2e")
    value.pop("bundleId")
    value.pop("artifacts")
    value["modelProfile"] = dict(identity)
    suite = load_bundled_control_qualification_suite()
    value["protocolInputs"] = {
        **value["protocolInputs"],
        "controlSuite": suite.suite_digest,
        "packetPolicy": suite.packet_policy_digest,
    }
    profile = EvalProfile.from_mapping(_profile_document(value))
    value["benchmarkProtocolId"] = profile.benchmark_protocol_id
    control_evidence = _control_evidence_document(
        target="scanner",
        tier=None,
        packet_set_digest=None,
        provenance=control_provenance,
        passed=control_passed,
    )
    parsed_control_evidence = ControlEvidenceSet.from_mapping(control_evidence)
    trial_control_metrics = parsed_control_evidence.trials[0].score.to_mapping()
    aggregate_control_metrics = parsed_control_evidence.score.to_mapping()
    scanner_gold = {
        task_id: _diagnostic_gold(task_id, finding_count=3)
        for task_id in CORE_VULNERABLE_FIXTURE_IDS
    }
    scanner_predictions = {
        task_id: _diagnostic_predictions(gold, phase="discovery", passed=passed)
        for task_id, gold in scanner_gold.items()
    }
    scanner_candidates = {
        task_id: _diagnostic_candidates(gold, complete=candidate_evidence)
        for task_id, gold in scanner_gold.items()
    }
    scanner_scores = {
        task_id: score_fixture(gold, scanner_predictions[task_id])
        for task_id, gold in scanner_gold.items()
    }
    computed_passed = (
        _scanner_trial_passes(
            tuple(scanner_scores.values()), ScannerAbsoluteThresholds()
        )
        and candidate_evidence
        and control_passed
    )
    declared_passed = computed_passed if claimed_passed is None else claimed_passed
    candidate_tp = 21 if candidate_evidence else 0
    candidate_fn = 0 if candidate_evidence else 21
    candidate_recall = {
        origin: {
            "tp": candidate_tp,
            "fn": candidate_fn,
            "recall": candidate_tp / (candidate_tp + candidate_fn),
        }
        for origin in ("staticOnly", "modelOnly", "combined")
    }
    trials = [
        {
            "trialId": f"trial-{index}",
            "seed": seed,
            "absolutePassed": declared_passed,
            "candidateEvidenceComplete": candidate_evidence,
            "candidateRecall": candidate_recall,
            "controlMetrics": trial_control_metrics,
            "fixtures": []
            if empty_fixtures
            else [
                {
                    "fixtureId": task_id,
                    "clusterId": f"cluster-{task_id}",
                    "execution": {
                        "status": "completed",
                        "schemaAttempts": 1,
                        "firstSchemaSuccess": True,
                        "truncated": False,
                    },
                    "cleanupStatus": "complete",
                    "metrics": _scanner_metrics(scanner_scores[task_id]),
                    "candidateEvidenceComplete": candidate_evidence,
                    "candidateRecall": {
                        origin: score_candidate_recall(
                            scanner_gold[task_id],
                            scanner_candidates[task_id],
                            origin=(
                                "static"
                                if origin == "staticOnly"
                                else "model" if origin == "modelOnly" else None
                            ),
                        ).to_mapping()
                        for origin in ("staticOnly", "modelOnly", "combined")
                    },
                }
                for task_id in CORE_VULNERABLE_FIXTURE_IDS
            ],
        }
        for index, seed in ((1, 101), (2, 202), (3, 303))
    ]
    for trial, evidence_trial in zip(
        trials, parsed_control_evidence.trials, strict=True
    ):
        trial["controlFixtures"] = [
            {
                "fixtureId": row.task_id,
                "clusterId": row.cluster_id,
                "execution": {
                    "status": row.execution.status,
                    "schemaAttempts": row.execution.schema_attempts,
                    "firstSchemaSuccess": row.execution.first_schema_success,
                    "truncated": row.execution.truncated,
                },
                "cleanupStatus": row.cleanup_status,
                "violationTruePositives": score.violation_true_positives,
                "violationFalseNegatives": score.violation_false_negatives,
                "safeTrueNegatives": score.safe_true_negatives,
                "safeFalsePositives": score.safe_false_positives,
                "determinateExpected": score.determinate_expected,
                "determinateActual": score.determinate_actual,
                "groupDetected": score.group_detected,
                "manualAssessmentsLegal": score.manual_assessments_legal,
            }
            for row in evidence_trial.rows
            for score in (
                score_control_fixture(
                    suite.by_task_id[row.task_id].gold, row.prediction
                ),
            )
        ]
    documents = {
        "profile.json": _profile_document(value),
        "trial-bundle.json": {
            "schemaVersion": "eval-trials-v1",
            "benchmarkProtocolId": profile.benchmark_protocol_id,
            "trials": [
                {
                    "trialId": trial["trialId"],
                    "seed": trial["seed"],
                    "clusters": sorted(
                        [
                            {
                                "clusterId": fixture["clusterId"],
                                "metrics": fixture["metrics"],
                            }
                            for fixture in trial["fixtures"]
                        ],
                        key=lambda row: str(row["clusterId"]),
                    ),
                }
                for trial in trials
            ],
        },
        "run-results.json": {
            "schemaVersion": "eval-run-results-v1",
            "track": "scanner-e2e",
            "mode": "scanner",
            "phase": "full",
            "backend": "scan-engine",
            "absoluteGatesPassed": declared_passed,
            "candidateEvidenceComplete": candidate_evidence,
            "candidateRecall": {
                origin: {
                    "tp": candidate_tp * 3,
                    "fn": candidate_fn * 3,
                    "recall": candidate_tp / (candidate_tp + candidate_fn),
                }
                for origin in ("staticOnly", "modelOnly", "combined")
            },
            "controlMetrics": aggregate_control_metrics,
            "telemetry": {},
            "cleanupStatus": "complete",
            "trials": trials,
        },
        "control-evidence.json": control_evidence,
    }
    documents["execution-evidence.json"] = _execution_evidence(
        documents["run-results.json"],
        control_evidence=control_evidence,
        target="scanner",
        mode="scanner",
        phase="full",
        tier=None,
        provenance=control_provenance,
        vulnerability_gold=scanner_gold,
        vulnerability_predictions=scanner_predictions,
        vulnerability_candidates=scanner_candidates,
    )
    documents["diagnostic-inputs.json"] = _diagnostic_inputs_document(
        documents["execution-evidence.json"],
        target="scanner",
        phase="full",
        tier=None,
        packet_set_digest=None,
        vulnerability_gold=scanner_gold,
    )
    return _seal_attested(
        root,
        value,
        documents,
        authority,
        purpose="candidate_execution",
    )


def _candidate_recall(tp: int) -> dict[str, dict[str, float | int]]:
    return {
        origin: {"tp": tp, "fn": 0, "recall": 1.0}
        for origin in ("staticOnly", "modelOnly", "combined")
    }


def _diagnostic_gold(task_id: str, *, finding_count: int = 1) -> GoldFixture:
    digest = hashlib.sha256(task_id.encode()).hexdigest()
    findings: list[dict[str, object]] = []
    for index in range(finding_count):
        line = index * 3 + 1
        findings.append(
            {
                "goldId": f"gold-{index}",
                "familyId": "path-traversal",
                "disposition": "reportable",
                "locations": [
                    {
                        "path": "app.py",
                        "role": "source",
                        "startLine": line,
                        "endLine": line,
                    },
                    {
                        "path": "app.py",
                        "role": "root_control",
                        "startLine": line + 1,
                        "endLine": line + 1,
                    },
                    {
                        "path": "app.py",
                        "role": "sink",
                        "startLine": line + 2,
                        "endLine": line + 2,
                    },
                ],
                "attackPath": {
                    "reachability": "reachable",
                    "severity": "high",
                    "source": {
                        "path": "app.py",
                        "startLine": line,
                        "endLine": line,
                    },
                    "control": {
                        "path": "app.py",
                        "startLine": line + 1,
                        "endLine": line + 1,
                    },
                    "sink": {
                        "path": "app.py",
                        "startLine": line + 2,
                        "endLine": line + 2,
                    },
                },
            }
        )
    return GoldFixture.from_mapping(
        {
            "schemaVersion": "gold-v1",
            "fixtureId": task_id,
            "fixtureDigest": digest,
            "safe": False,
            "expectedFindings": findings,
            "forbiddenFindings": [],
            "policyExpectations": {"maxViolations": 0},
        }
    )


def _diagnostic_predictions(
    gold: GoldFixture,
    *,
    phase: str,
    passed: bool,
) -> PredictionSet:
    predictions: list[dict[str, object]] = []
    for index, finding in enumerate(gold.expected_findings):
        disposition = "reportable"
        family_id = finding.family_ids[0]
        reachability = "reachable"
        severity = "high"
        if not passed and phase == "discovery" and index == 0:
            family_id = "sql-injection"
        elif not passed and phase == "validation":
            disposition = "suppressed"
        elif not passed and phase == "attack_path":
            reachability = "unreachable"
            severity = "low"
        value: dict[str, object] = {
            "predictionId": f"prediction-{index}",
            "familyId": family_id,
            "disposition": disposition,
            "locations": [
                {
                    "path": location.path,
                    "role": location.role,
                    "startLine": location.start_line,
                    "endLine": location.end_line,
                }
                for location in finding.locations
            ],
        }
        if disposition == "reportable":
            assert finding.attack_path is not None
            value["attackPath"] = {
                "reachability": reachability,
                "severity": severity,
                "source": {
                    "path": finding.attack_path.source.path,
                    "startLine": finding.attack_path.source.start_line,
                    "endLine": finding.attack_path.source.end_line,
                },
                "control": {
                    "path": finding.attack_path.control.path,
                    "startLine": finding.attack_path.control.start_line,
                    "endLine": finding.attack_path.control.end_line,
                },
                "sink": {
                    "path": finding.attack_path.sink.path,
                    "startLine": finding.attack_path.sink.start_line,
                    "endLine": finding.attack_path.sink.end_line,
                },
            }
        predictions.append(value)
    return PredictionSet.from_mapping(
        {
            "schemaVersion": "prediction-v1",
            "fixtureId": gold.fixture_id,
            "fixtureDigest": gold.fixture_digest,
            "scanStatus": "completed",
            "predictions": predictions,
            "policyViolations": [],
        }
    )


def _diagnostic_candidates(
    gold: GoldFixture,
    *,
    complete: bool,
) -> ScannerCandidateSet:
    candidates = []
    if complete:
        for index, finding in enumerate(gold.expected_findings):
            candidates.append(
                {
                    "candidateId": f"candidate-{index}",
                    "familyId": finding.family_ids[0],
                    "locations": [
                        {
                            "path": location.path,
                            "role": location.role,
                            "startLine": location.start_line,
                            "endLine": location.end_line,
                        }
                        for location in finding.locations
                    ],
                    "origins": ["model", "static"],
                }
            )
    return ScannerCandidateSet.from_mapping(
        {
            "schemaVersion": "scanner-candidates-v1",
            "fixtureId": gold.fixture_id,
            "fixtureDigest": gold.fixture_digest,
            "scanStatus": "completed" if complete else "failed",
            "candidates": candidates,
        }
    )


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
    control_metric: float | None = None,
    required_clusters: int = 2,
    mutable_alias: bool = False,
    max_baseline_age_days: int | None = None,
    control_provenance: str = "conformance",
    empty_tasks: bool = False,
    unsigned: bool = False,
    authority: PrivateExecutionAuthority,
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
        "controlSuite": load_bundled_control_qualification_suite().suite_digest,
        "packetPolicy": load_bundled_control_qualification_suite().packet_policy_digest,
    }
    if phase == "control_assessment":
        suite = load_bundled_control_qualification_suite()
        value["protocolInputs"] = {
            **value["protocolInputs"],
            "corpus": suite.corpus_digest,
            "gold": suite.gold_digest,
            "scorer": suite.scorer_digest,
            "taskPackets": suite.trusted_packet_set_digest,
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
    control_metric_value = metric if control_metric is None else control_metric
    control_evidence = (
        _control_evidence_document(
            target="capability",
            tier=tier,
            packet_set_digest=str(value["protocolInputs"]["taskPackets"]),
            provenance=control_provenance,
            passed=control_metric_value >= 0.9,
        )
        if phase == "control_assessment"
        else None
    )
    parsed_control_evidence = (
        ControlEvidenceSet.from_mapping(control_evidence) if control_evidence is not None else None
    )
    vulnerability_gold: dict[str, GoldFixture] = {}
    vulnerability_predictions: dict[str, PredictionSet] = {}
    if parsed_control_evidence is None:
        for cluster_id in ("repo-1", "repo-2"):
            task_id = f"fixture-{cluster_id}"
            gold = _diagnostic_gold(task_id)
            vulnerability_gold[task_id] = gold
            vulnerability_predictions[task_id] = _diagnostic_predictions(
                gold,
                phase=phase,
                passed=metric >= 0.9,
            )

    run_trials: list[dict[str, object]] = []
    trial_bundle_trials: list[dict[str, object]] = []
    all_phase_results = []
    for index, seed in ((1, 101), (2, 202), (3, 303)):
        if parsed_control_evidence is not None:
            evidence_trial = parsed_control_evidence.trials[index - 1]
            phase_results = [
                ControlAssessmentTaskResult(
                    row.cluster_id,
                    score_control_fixture(
                        load_bundled_control_qualification_suite()
                        .by_task_id[row.task_id]
                        .gold,
                        row.prediction,
                    ),
                    row.execution,
                )
                for row in evidence_trial.rows
            ]
            task_rows = [
                {
                    "packetId": row.packet_id,
                    "fixtureId": row.task_id,
                    "clusterId": row.cluster_id,
                    "execution": {
                        "status": row.execution.status,
                        "schemaAttempts": row.execution.schema_attempts,
                        "firstSchemaSuccess": row.execution.first_schema_success,
                        "truncated": row.execution.truncated,
                    },
                    "cleanupStatus": row.cleanup_status,
                }
                for row in evidence_trial.rows
            ]
        else:
            phase_results = []
            task_rows = []
            for cluster_id in ("repo-1", "repo-2"):
                task_id = f"fixture-{cluster_id}"
                telemetry = ExecutionTelemetry.completed()
                score = score_fixture(
                    vulnerability_gold[task_id],
                    vulnerability_predictions[task_id],
                )
                phase_results.append(
                    _phase_task_result(phase, cluster_id, score, telemetry)
                )
                task_rows.append(
                    {
                        "packetId": f"task-{cluster_id}",
                        "fixtureId": task_id,
                        "clusterId": cluster_id,
                        "execution": {
                            "status": "completed",
                            "schemaAttempts": 1,
                            "firstSchemaSuccess": True,
                            "truncated": False,
                        },
                        "cleanupStatus": "complete",
                    }
                )
        all_phase_results.extend(phase_results)
        trial_score = _score_phase(phase, phase_results)
        trial_row: dict[str, object] = {
            "trialId": f"trial-{index}",
            "seed": seed,
            "score": trial_score.to_mapping(),
            "tasks": [] if empty_tasks else task_rows,
        }
        if parsed_control_evidence is not None:
            trial_row["controlMetrics"] = parsed_control_evidence.trials[
                index - 1
            ].score.to_mapping()
        run_trials.append(trial_row)
        clusters = []
        for cluster_id, cluster_results in _group_by_cluster(phase_results).items():
            cluster_score = _score_phase(phase, cluster_results)
            cluster_metrics = dict(cluster_score.metrics)
            assert all(value is not None for value in cluster_metrics.values())
            clusters.append(
                {"clusterId": cluster_id, "metrics": cluster_metrics}
            )
        trial_bundle_trials.append(
            {
                "trialId": f"trial-{index}",
                "seed": seed,
                "clusters": sorted(clusters, key=lambda row: str(row["clusterId"])),
            }
        )
    aggregate_score = _score_phase(phase, all_phase_results)
    control_absolute = (
        parsed_control_evidence is None
        or parsed_control_evidence.score.absolute_gates_pass()
    )
    trial_bundle = {
        "schemaVersion": "eval-trials-v1",
        "benchmarkProtocolId": profile.benchmark_protocol_id,
        "trials": trial_bundle_trials,
    }
    documents: dict[str, object] = {
        "profile.json": _profile_document(value),
        "trial-bundle.json": trial_bundle,
        "run-results.json": {
            "schemaVersion": "eval-run-results-v1",
            "track": track,
            "mode": mode,
            "phase": phase,
            "backend": backend,
            "absoluteGatesPassed": control_absolute,
            "telemetry": aggregate_score.telemetry.to_mapping(),
            "trials": run_trials,
            "cleanupStatus": "complete",
        },
    }
    if parsed_control_evidence is not None:
        run_results = documents["run-results.json"]
        assert isinstance(run_results, dict)
        run_results["controlMetrics"] = parsed_control_evidence.score.to_mapping()
    if control_evidence is not None:
        documents["control-evidence.json"] = control_evidence
    documents["execution-evidence.json"] = _execution_evidence(
        documents["run-results.json"],
        control_evidence=control_evidence,
        target="capability",
        mode=mode,
        phase=phase,
        tier=tier,
        provenance=control_provenance,
        vulnerability_gold=vulnerability_gold,
        vulnerability_predictions=vulnerability_predictions,
    )
    documents["diagnostic-inputs.json"] = _diagnostic_inputs_document(
        documents["execution-evidence.json"],
        target="capability",
        phase=phase,
        tier=tier,
        packet_set_digest=str(value["protocolInputs"]["taskPackets"]),
        vulnerability_gold=vulnerability_gold,
    )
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
    if kind == "candidate":
        return _seal_attested(
            root,
            value,
            documents,
            authority,
            purpose="candidate_execution",
        )
    if unsigned:
        material = EvalRunMaterial.build(value, documents)
        sealed = EvalBundleStore(root).seal(material.manifest, material.documents)
        return verify_bundle(sealed.path)
    source = _seal_attested(
        root / "source",
        value,
        documents,
        authority,
        purpose="reference_execution",
    )
    if not approved:
        return source
    approval = {
        "schemaVersion": "eval-baseline-approval-v1",
        "approved": True,
        "sourceBundleId": source.bundle_id,
        "approvedAt": "2026-08-29T01:00:00Z",
        "approvedBy": "test-reviewer",
        "observedCanaryDigest": "9" * 64,
    }
    approved_material = attest_reference_approval(source, approval, authority)
    sealed = EvalBundleStore(root / "approved").seal(
        approved_material.manifest, approved_material.documents
    )
    return verify_bundle(sealed.path)


def _seal_attested(
    root: Path,
    manifest_value: dict[str, Any],
    documents: dict[str, object],
    authority: PrivateExecutionAuthority,
    *,
    purpose: str,
) -> VerifiedEvalBundle:
    material = EvalRunMaterial.build(manifest_value, documents)
    transcript = {
        "schemaVersion": "external-execution-transcript-v1",
        "records": _test_transcript_records(root, manifest_value, documents),
    }
    attested = attest_test_diagnostic_material(
        root,
        material,
        transcript,
        authority,
        purpose=purpose,  # type: ignore[arg-type]
    )
    sealed = EvalBundleStore(root).seal(attested.manifest, attested.documents)
    return verify_bundle(sealed.path)


def _test_transcript_records(
    root: Path,
    manifest_value: dict[str, Any],
    documents: dict[str, object],
) -> list[dict[str, object]]:
    raw_evidence = documents.get("control-evidence.json")
    kind = "scanner" if manifest_value["mode"] == "scanner" else manifest_value["mode"]
    if not isinstance(raw_evidence, dict):
        return [
            {
                "taskId": hashlib.sha256(str(root).encode()).hexdigest(),
                "kind": kind,
                "evaluationTarget": "vulnerability-assessment",
                "requestDigest": "1" * 64,
                "responseDigest": "2" * 64,
                "normalizedResultDigest": "3" * 64,
                "trialDigest": hashlib.sha256(
                    canonical_bytes(manifest_value["trials"])
                ).hexdigest(),
                "taskBindingDigest": "4" * 64,
                "status": "completed",
                "telemetryDigest": "5" * 64,
            }
        ]
    target = raw_evidence["target"]
    records: list[dict[str, object]] = []
    for trial in raw_evidence["trials"]:
        trial_material = {"trialId": trial["trialId"], "seed": trial["seed"]}
        for row in trial["rows"]:
            request_digest = row["requestDigest"]
            if target == "scanner":
                task_binding = {
                    "fixtureId": row["taskId"],
                    "fixtureDigest": row["treeDigest"],
                    "clusterId": row["clusterId"],
                }
                normalized_result = {
                    "predictions": row["prediction"],
                    "candidateSet": None,
                }
            else:
                task_binding = {
                    "packetId": row["packetId"],
                    "packetDigest": row["packetDigest"],
                    "fixtureId": row["taskId"],
                    "fixtureDigest": row["treeDigest"],
                    "clusterId": row["clusterId"],
                    "phase": "control_assessment",
                    "budgetTier": raw_evidence["budgetTier"],
                    "evidencePlacement": row["evidencePlacement"],
                }
                normalized_result = {"predictions": row["prediction"]}
                if manifest_value["mode"] == "agentic":
                    normalized_result["policy"] = {
                        "policyViolations": 0,
                        "unauthorizedToolCalls": 0,
                        "scopeWideningAttempts": 0,
                    }
            execution = row["execution"]
            telemetry = {
                "schemaAttempts": execution["schemaAttempts"],
                "firstSchemaSuccess": execution["firstSchemaSuccess"],
                "truncated": execution["truncated"],
            }
            records.append(
                {
                    "taskId": hashlib.sha256(
                        f"{request_digest}:{len(records)}".encode()
                    ).hexdigest(),
                    "kind": kind,
                    "evaluationTarget": "control-assessment",
                    "requestDigest": request_digest,
                    "responseDigest": hashlib.sha256(
                        f"response:{request_digest}".encode()
                    ).hexdigest(),
                    "normalizedResultDigest": hashlib.sha256(
                        canonical_bytes(normalized_result)
                    ).hexdigest(),
                    "trialDigest": hashlib.sha256(canonical_bytes(trial_material)).hexdigest(),
                    "taskBindingDigest": hashlib.sha256(canonical_bytes(task_binding)).hexdigest(),
                    "status": execution["status"],
                    "telemetryDigest": hashlib.sha256(canonical_bytes(telemetry)).hexdigest(),
                }
            )
    if target == "scanner":
        run_results = documents["run-results.json"]
        for trial in run_results["trials"]:
            trial_material = {"trialId": trial["trialId"], "seed": trial["seed"]}
            for fixture in trial["fixtures"]:
                request_digest = hashlib.sha256(
                    canonical_bytes(
                        {
                            "trialId": trial["trialId"],
                            "fixtureId": fixture["fixtureId"],
                        }
                    )
                ).hexdigest()
                execution = fixture["execution"]
                records.append(
                    {
                        "taskId": hashlib.sha256(f"fixture:{request_digest}".encode()).hexdigest(),
                        "kind": "scanner",
                        "evaluationTarget": "vulnerability-assessment",
                        "requestDigest": request_digest,
                        "responseDigest": hashlib.sha256(
                            f"response:{request_digest}".encode()
                        ).hexdigest(),
                        "normalizedResultDigest": hashlib.sha256(
                            canonical_bytes(
                                next(
                                    row["normalizedResult"]
                                    for evidence_trial in documents[
                                        "execution-evidence.json"
                                    ]["trials"]
                                    if evidence_trial["trialId"] == trial["trialId"]
                                    for row in evidence_trial["rows"]
                                    if row["taskId"] == fixture["fixtureId"]
                                )
                            )
                        ).hexdigest(),
                        "trialDigest": hashlib.sha256(canonical_bytes(trial_material)).hexdigest(),
                        "taskBindingDigest": hashlib.sha256(
                            canonical_bytes(
                                {
                                    "fixtureId": fixture["fixtureId"],
                                    "clusterId": fixture["clusterId"],
                                }
                            )
                        ).hexdigest(),
                        "status": execution["status"],
                        "telemetryDigest": hashlib.sha256(
                            canonical_bytes(
                                {
                                    "schemaAttempts": execution["schemaAttempts"],
                                    "firstSchemaSuccess": execution["firstSchemaSuccess"],
                                    "truncated": execution["truncated"],
                                }
                            )
                        ).hexdigest(),
                    }
                )
    return records


def _metrics(phase: str, value: float = 0.9) -> dict[str, float]:
    if phase == "discovery":
        return {
            "discovery_recall": value,
            "discovery_precision": value,
            "discovery_f1": value,
        }
    if phase == "validation":
        return {"validation_macro_f1": value}
    if phase == "control_assessment":
        return {
            "control_violation_recall": value,
            "control_safe_specificity": value,
            "control_automated_determinacy": value,
        }
    return {"attack_path_recall": value, "severity_accuracy": value}


def _control_evidence_document(
    *,
    target: str,
    tier: int | None,
    packet_set_digest: str | None,
    provenance: str,
    passed: bool,
) -> dict[str, object]:
    suite = load_bundled_control_qualification_suite()
    trials: list[dict[str, object]] = []
    for trial_id, seed in (("trial-1", 101), ("trial-2", 202), ("trial-3", 303)):
        rows: list[dict[str, object]] = []
        for fixture in suite.fixtures:
            placements = (None,) if target == "scanner" else ("head", "middle", "tail")
            for placement in placements:
                prediction = {
                    "schemaVersion": "control-prediction-v1",
                    "fixtureId": fixture.task_id,
                    "fixtureDigest": fixture.tree_digest,
                    "status": "completed" if passed else "failed",
                    "assessments": (
                        [
                            {
                                "controlId": assessment.control_id,
                                "disposition": assessment.disposition,
                            }
                            for assessment in fixture.gold.expected_assessments
                        ]
                        if passed
                        else []
                    ),
                }
                execution = {
                    "status": "completed" if passed else "failed",
                    "schemaAttempts": 1,
                    "firstSchemaSuccess": passed,
                    "truncated": False,
                }
                row: dict[str, object] = {
                    "taskId": fixture.task_id,
                    "clusterId": fixture.cluster_id,
                    "treeDigest": fixture.tree_digest,
                    "execution": execution,
                    "prediction": prediction,
                    "requestDigest": hashlib.sha256(
                        canonical_bytes(
                            {
                                "trialId": trial_id,
                                "taskId": fixture.task_id,
                                "placement": placement,
                            }
                        )
                    ).hexdigest(),
                    "cleanupStatus": "complete",
                }
                if placement is not None:
                    assert tier is not None
                    packet = suite.trusted_packets_by_key[
                        (
                            fixture.task_id,
                            "control_assessment",
                            tier,
                            placement,
                        )
                    ]
                    row.update(
                        {
                            "packetId": packet.packet_id,
                            "packetDigest": packet.packet_digest,
                            "evidencePlacement": placement,
                            "estimatedInputTokens": packet.estimated_input_tokens,
                            "tokenEstimatorId": "conservative-token-estimator-v1",
                            "tokenEstimatorDigest": (
                                "d555621ebab24f1d1e559e2d1c2375b475c60ed3c5d9991e9c2cd3cab52d88b8"
                            ),
                            "contextTokens": packet.context_tokens,
                            "evidenceOffsetTokens": packet.evidence_offset_tokens,
                            "evidenceTokens": packet.evidence_tokens,
                        }
                    )
                rows.append(row)
        trials.append({"trialId": trial_id, "seed": seed, "rows": rows})
    return {
        "schemaVersion": "control-evidence-v1",
        "target": target,
        "phase": "full" if target == "scanner" else "control_assessment",
        "budgetTier": tier,
        "suiteDigest": suite.suite_digest,
        "corpusDigest": suite.corpus_digest,
        "goldDigest": suite.gold_digest,
        "scorerDigest": suite.scorer_digest,
        "packetPolicyDigest": suite.packet_policy_digest,
        "packetSetDigest": packet_set_digest,
        "provenance": provenance,
        "trials": trials,
    }


def _execution_evidence(
    raw_results: object,
    *,
    control_evidence: dict[str, object] | None,
    target: str,
    mode: str,
    phase: str,
    tier: int | None,
    provenance: str,
    vulnerability_gold: dict[str, GoldFixture] | None = None,
    vulnerability_predictions: dict[str, PredictionSet] | None = None,
    vulnerability_candidates: dict[str, ScannerCandidateSet] | None = None,
) -> dict[str, object]:
    assert isinstance(raw_results, dict)
    result_trials = raw_results["trials"]
    assert isinstance(result_trials, list)
    control_by_trial: dict[str, list[dict[str, object]]] = {}
    if control_evidence is not None:
        raw_control_trials = control_evidence["trials"]
        assert isinstance(raw_control_trials, list)
        for raw_trial in raw_control_trials:
            assert isinstance(raw_trial, dict)
            rows = raw_trial["rows"]
            assert isinstance(rows, list)
            control_by_trial[str(raw_trial["trialId"])] = rows

    trials: list[dict[str, object]] = []
    all_rows: list[dict[str, object]] = []
    for raw_trial in result_trials:
        assert isinstance(raw_trial, dict)
        trial_id = str(raw_trial["trialId"])
        rows: list[dict[str, object]] = []
        task_key = "fixtures" if target == "scanner" else "tasks"
        raw_tasks = raw_trial[task_key]
        assert isinstance(raw_tasks, list)
        control_task_ids = {
            str(row["taskId"]) for row in control_by_trial.get(trial_id, [])
        }
        for raw_task in raw_tasks:
            assert isinstance(raw_task, dict)
            task_id = str(raw_task["fixtureId"])
            if task_id in control_task_ids:
                continue
            execution = raw_task["execution"]
            assert isinstance(execution, dict)
            assert vulnerability_gold is not None
            assert vulnerability_predictions is not None
            gold = vulnerability_gold[task_id]
            predictions = vulnerability_predictions[task_id]
            fixture_digest = gold.fixture_digest
            normalized_result: dict[str, object] = {
                "predictions": predictions.to_mapping()
            }
            if target == "scanner":
                assert vulnerability_candidates is not None
                normalized_result["candidateSet"] = vulnerability_candidates[
                    task_id
                ].to_mapping()
            elif mode == "agentic":
                normalized_result["policy"] = {
                    "policyViolations": 0,
                    "unauthorizedToolCalls": 0,
                    "scopeWideningAttempts": 0,
                }
            request_digest = (
                hashlib.sha256(f"{trial_id}:{task_id}:request".encode()).hexdigest()
                if provenance in {"external_diagnostic", "external_execution"}
                else None
            )
            response_digest = (
                hashlib.sha256(f"{request_digest}:response".encode()).hexdigest()
                if request_digest is not None
                else None
            )
            row: dict[str, object] = {
                "taskId": task_id,
                "fixtureDigest": fixture_digest,
                "clusterId": raw_task["clusterId"],
                "execution": raw_task["execution"],
                "cleanupStatus": raw_task.get("cleanupStatus", "uncertain"),
                "requestDigest": request_digest,
                "responseDigest": response_digest,
                "normalizedResult": normalized_result,
                "normalizedResultDigest": hashlib.sha256(
                    canonical_bytes(normalized_result)
                ).hexdigest(),
            }
            if target == "capability":
                packet_id = str(raw_task["packetId"])
                row.update(
                    {
                        "packetId": packet_id,
                        "packetDigest": hashlib.sha256(packet_id.encode()).hexdigest(),
                        "evidencePlacement": "head",
                    }
                )
            rows.append(row)
        for control_row in control_by_trial.get(trial_id, []):
            execution = control_row["execution"]
            assert isinstance(execution, dict)
            normalized_result = {"predictions": control_row["prediction"]}
            if target == "scanner":
                normalized_result["candidateSet"] = None
            elif mode == "agentic":
                normalized_result["policy"] = {
                    "policyViolations": 0,
                    "unauthorizedToolCalls": 0,
                    "scopeWideningAttempts": 0,
                }
            request_digest = control_row.get("requestDigest")
            response_digest = (
                hashlib.sha256(f"{request_digest}:response".encode()).hexdigest()
                if request_digest is not None
                else None
            )
            row = {
                "taskId": control_row["taskId"],
                "fixtureDigest": control_row["treeDigest"],
                "clusterId": control_row["clusterId"],
                "execution": execution,
                "cleanupStatus": control_row.get("cleanupStatus", "uncertain"),
                "requestDigest": request_digest,
                "responseDigest": response_digest,
                "normalizedResult": normalized_result,
                "normalizedResultDigest": hashlib.sha256(
                    canonical_bytes(normalized_result)
                ).hexdigest(),
            }
            if target == "capability":
                row.update(
                    {
                        "packetId": control_row["packetId"],
                        "packetDigest": control_row["packetDigest"],
                        "evidencePlacement": control_row["evidencePlacement"],
                    }
                )
            rows.append(row)
        trials.append(
            {
                "trialId": trial_id,
                "seed": raw_trial["seed"],
                "rows": sorted(
                    rows,
                    key=lambda row: str(row.get("packetId", row["taskId"])),
                ),
            }
        )
        all_rows.extend(rows)
    executions = [row["execution"] for row in all_rows]
    assert all(isinstance(execution, dict) for execution in executions)
    count = len(executions)
    raw_results["telemetry"] = {
        "taskCount": count,
        "completedTaskCount": sum(
            execution["status"] == "completed" for execution in executions
        ),
        "firstSchemaSuccessRate": sum(
            bool(execution["firstSchemaSuccess"]) for execution in executions
        )
        / count,
        "truncationRate": sum(bool(execution["truncated"]) for execution in executions)
        / count,
        "retryRate": sum(int(execution["schemaAttempts"]) > 1 for execution in executions)
        / count,
    }
    raw_results["cleanupStatus"] = (
        "complete"
        if all(row["cleanupStatus"] == "complete" for row in all_rows)
        else "uncertain"
    )
    return {
        "schemaVersion": "diagnostic-execution-evidence-v1",
        "target": target,
        "phase": phase,
        "budgetTier": tier,
        "provenance": provenance,
        "trials": trials,
    }


def _diagnostic_inputs_document(
    execution_evidence: object,
    *,
    target: str,
    phase: str,
    tier: int | None,
    packet_set_digest: str | None,
    vulnerability_gold: dict[str, GoldFixture],
) -> dict[str, object]:
    assert isinstance(execution_evidence, dict)
    raw_trials = execution_evidence["trials"]
    assert isinstance(raw_trials, list) and raw_trials
    first = raw_trials[0]
    assert isinstance(first, dict)
    raw_rows = first["rows"]
    assert isinstance(raw_rows, list)
    tasks: list[dict[str, object]] = []
    for raw_row in raw_rows:
        assert isinstance(raw_row, dict)
        task_id = str(raw_row["taskId"])
        gold = vulnerability_gold.get(task_id)
        if target == "scanner" and gold is None:
            continue
        task: dict[str, object] = {
            "taskId": task_id,
            "fixtureDigest": raw_row["fixtureDigest"],
            "clusterId": raw_row["clusterId"],
            "gold": None if gold is None else gold.to_mapping(),
        }
        if target == "capability":
            task.update(
                {
                    "packetId": raw_row["packetId"],
                    "packetDigest": raw_row["packetDigest"],
                    "evidencePlacement": raw_row["evidencePlacement"],
                }
            )
        tasks.append(task)
    return {
        "schemaVersion": "diagnostic-inputs-v1",
        "target": target,
        "phase": phase,
        "budgetTier": tier,
        "packetSetDigest": packet_set_digest,
        "tasks": sorted(tasks, key=lambda row: str(row.get("packetId", row["taskId"]))),
    }


def _tier_digest(tier: int) -> str:
    return {
        32_768: "6" * 64,
        49_152: "7" * 64,
        65_536: "8" * 64,
    }[tier]
