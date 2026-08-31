from __future__ import annotations

from copy import deepcopy

import pytest

from code_security.evaluation.control_evidence import (
    ControlEvidenceError,
    ControlEvidenceSet,
)
from code_security.evaluation.control_suite import (
    load_bundled_control_qualification_suite,
)


def _perfect_prediction(gold: object) -> dict[str, object]:
    fixture = gold
    return {
        "schemaVersion": "control-prediction-v1",
        "fixtureId": fixture.fixture_id,  # type: ignore[attr-defined]
        "fixtureDigest": fixture.fixture_digest,  # type: ignore[attr-defined]
        "status": "completed",
        "assessments": [
            {
                "controlId": assessment.control_id,
                "disposition": assessment.disposition,
            }
            for assessment in fixture.expected_assessments  # type: ignore[attr-defined]
        ],
    }


def _scanner_evidence(*, provenance: str = "external_execution") -> dict[str, object]:
    suite = load_bundled_control_qualification_suite()
    trials: list[dict[str, object]] = []
    for trial_id, seed in (("trial-1", 101), ("trial-2", 202), ("trial-3", 303)):
        trials.append(
            {
                "trialId": trial_id,
                "seed": seed,
                "rows": [
                    {
                        "taskId": fixture.task_id,
                        "clusterId": fixture.cluster_id,
                        "treeDigest": fixture.tree_digest,
                        "execution": {
                            "status": "completed",
                            "schemaAttempts": 1,
                            "firstSchemaSuccess": True,
                            "truncated": False,
                        },
                        "prediction": _perfect_prediction(fixture.gold),
                        "requestDigest": "a" * 64,
                    }
                    for fixture in suite.fixtures
                ],
            }
        )
    return {
        "schemaVersion": "control-evidence-v1",
        "target": "scanner",
        "phase": "full",
        "budgetTier": None,
        "suiteDigest": suite.suite_digest,
        "corpusDigest": suite.corpus_digest,
        "goldDigest": suite.gold_digest,
        "scorerDigest": suite.scorer_digest,
        "packetPolicyDigest": suite.packet_policy_digest,
        "packetSetDigest": None,
        "provenance": provenance,
        "trials": trials,
    }


def _capability_evidence() -> dict[str, object]:
    suite = load_bundled_control_qualification_suite()
    tier = 32_768
    trials: list[dict[str, object]] = []
    for trial_id, seed in (("trial-1", 101), ("trial-2", 202), ("trial-3", 303)):
        rows: list[dict[str, object]] = []
        for fixture in suite.fixtures:
            for placement in ("head", "middle", "tail"):
                packet = suite.trusted_packets_by_key[
                    (fixture.task_id, "control_assessment", tier, placement)
                ]
                rows.append(
                    {
                        "taskId": fixture.task_id,
                        "clusterId": fixture.cluster_id,
                        "treeDigest": fixture.tree_digest,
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
                        "execution": {
                            "status": "completed",
                            "schemaAttempts": 1,
                            "firstSchemaSuccess": True,
                            "truncated": False,
                        },
                        "prediction": _perfect_prediction(fixture.gold),
                        "requestDigest": "a" * 64,
                    }
                )
        trials.append({"trialId": trial_id, "seed": seed, "rows": rows})
    return {
        "schemaVersion": "control-evidence-v1",
        "target": "capability",
        "phase": "control_assessment",
        "budgetTier": tier,
        "suiteDigest": suite.suite_digest,
        "corpusDigest": suite.corpus_digest,
        "goldDigest": suite.gold_digest,
        "scorerDigest": suite.scorer_digest,
        "packetPolicyDigest": suite.packet_policy_digest,
        "packetSetDigest": suite.trusted_packet_set_digest,
        "provenance": "external_execution",
        "trials": trials,
    }


def test_control_evidence_recomputes_every_fixture_and_denominator() -> None:
    evidence = ControlEvidenceSet.from_mapping(_scanner_evidence())

    assert evidence.authorizing_provenance is False
    assert len(evidence.trials) == 3
    assert all(len(trial.rows) == 24 for trial in evidence.trials)
    assert evidence.score.violation_false_negatives == 0
    assert evidence.score.safe_false_positives == 0
    assert evidence.score.determinate_actual == evidence.score.determinate_expected
    assert evidence.score.absolute_gates_pass()


@pytest.mark.parametrize(
    ("mutation", "message"),
    (
        (lambda value: value["trials"][0].update(rows=[]), "exactly 24"),
        (
            lambda value: value["trials"][0]["rows"].append(
                deepcopy(value["trials"][0]["rows"][0])
            ),
            "duplicate|exactly 24",
        ),
        (
            lambda value: value["trials"][0]["rows"][0].update(
                taskId="control-case-999"
            ),
            "unknown|missing",
        ),
        (
            lambda value: value["trials"][0]["rows"][0].update(
                treeDigest="0" * 64
            ),
            "tree digest",
        ),
        (
            lambda value: value["trials"][0]["rows"][0].update(
                requestDigest=None
            ),
            "request digest",
        ),
    ),
)
def test_control_evidence_rejects_empty_duplicate_unknown_and_digest_mismatch(
    mutation: object,
    message: str,
) -> None:
    value = _scanner_evidence()
    mutation(value)  # type: ignore[operator]

    with pytest.raises(ControlEvidenceError, match=message):
        ControlEvidenceSet.from_mapping(value)


@pytest.mark.parametrize(
    "provenance",
    ("local_diagnostic", "external_diagnostic", "conformance", "fake"),
)
def test_conformance_or_fake_control_evidence_never_authorizes(
    provenance: str,
) -> None:
    evidence = ControlEvidenceSet.from_mapping(
        _scanner_evidence(provenance=provenance)
    )

    assert evidence.score.absolute_gates_pass()
    assert evidence.authorizing_provenance is False


def test_capability_evidence_reopens_exact_trusted_packet_manifest() -> None:
    evidence = ControlEvidenceSet.from_mapping(_capability_evidence())

    assert evidence.packet_set_digest == (
        load_bundled_control_qualification_suite().trusted_packet_set_digest
    )
    assert all(len(trial.rows) == 72 for trial in evidence.trials)
    assert evidence.score.absolute_gates_pass()


@pytest.mark.parametrize(
    ("mutation", "message"),
    (
        (
            lambda value: value.update(packetSetDigest="f" * 64),
            "packet set",
        ),
        (
            lambda value: value["trials"][0]["rows"][0].update(
                packetDigest="f" * 64
            ),
            "packet",
        ),
        (
            lambda value: value["trials"][0]["rows"][0].update(
                estimatedInputTokens=(
                    value["trials"][0]["rows"][0]["estimatedInputTokens"] + 1
                )
            ),
            "packet",
        ),
    ),
)
def test_capability_evidence_must_match_every_trusted_packet_field(
    mutation: object,
    message: str,
) -> None:
    value = _capability_evidence()
    mutation(value)  # type: ignore[operator]

    with pytest.raises(ControlEvidenceError, match=message):
        ControlEvidenceSet.from_mapping(value)
