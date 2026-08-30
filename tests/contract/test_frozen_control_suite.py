from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import pytest

from code_security.application.control_catalog import load_bundled_control_catalog
from code_security.contracts.resources import ResourceRegistry
from code_security.evaluation.control_scorer import (
    ControlGoldFixture,
    ControlPredictionSet,
    score_control_fixture,
)
from code_security.evaluation.control_suite import (
    load_bundled_control_qualification_suite,
)
from code_security.evaluation.runner import fixture_tree_digest

FIXTURES_ROOT: Final = Path(__file__).parents[1] / "fixtures"
REPOSITORIES_ROOT: Final = FIXTURES_ROOT / "control_repos"
GOLD_ROOT: Final = FIXTURES_ROOT / "control_gold"
PREDICTIONS_ROOT: Final = FIXTURES_ROOT / "control_predictions" / "perfect"
PACKAGED_TRUST_RESOURCE: Final = (
    Path(__file__).parents[2]
    / "src/code_security/resources/evaluation/control-qualification-suite-v1.json"
)

PAIRS: Final = (
    ("horizontal-authorization-vulnerable", "horizontal-authorization-safe"),
    ("vertical-admin-action-vulnerable", "vertical-admin-action-safe"),
    ("session-rotation-vulnerable", "session-rotation-safe"),
    ("cookie-attributes-vulnerable", "cookie-attributes-safe"),
    ("csrf-transfer-vulnerable", "csrf-transfer-safe"),
    (
        "password-recovery-enumeration-vulnerable",
        "password-recovery-enumeration-safe",
    ),
    ("api-error-disclosure-vulnerable", "api-error-disclosure-safe"),
    ("api-overfetch-pii-vulnerable", "api-overfetch-pii-safe"),
    ("upload-client-filename-vulnerable", "upload-client-filename-safe"),
    ("download-authorization-vulnerable", "download-authorization-safe"),
    ("tls-verification-disabled-vulnerable", "tls-verification-safe"),
    ("sensitive-data-logging-vulnerable", "sensitive-data-logging-safe"),
)
FIXTURE_IDS: Final = frozenset(fixture_id for pair in PAIRS for fixture_id in pair)
OPAQUE_ID_BY_FIXTURE: Final = {
    fixture_id: f"control-case-{index:03d}"
    for index, fixture_id in enumerate(
        (fixture_id for pair in PAIRS for fixture_id in pair), start=1
    )
}
REQUIRED_GROUPS: Final = frozenset(
    {"authorization", "session-jwt", "csrf", "file-transfer", "sensitive-data", "tls"}
)
GOLD_FIELDS: Final = frozenset(
    {
        "schemaVersion",
        "fixtureId",
        "fixtureDigest",
        "safe",
        "group",
        "expectedViolatedControls",
        "expectedAssessments",
    }
)
PREDICTION_FIELDS: Final = frozenset(
    {"schemaVersion", "fixtureId", "fixtureDigest", "status", "assessments"}
)

# Frozen from the final checked-in bytes under the three control fixture roots.
FROZEN_CONTROL_SUITE_SHA256: Final = (
    "bb56abc41b034cc75e812d15b5baf3efeec0306eb1f975a740c6849ecef27b6e"
)
FROZEN_PACKAGED_TRUST_RESOURCE_SHA256: Final = (
    "f9fbc60b7e7a63edb8c8d84568e118bfdf18fe03b85e41de74fde49069aad5d5"
)
FROZEN_PACKAGED_SUITE_DIGEST: Final = (
    "05ae4991068139c13cf874f931d6c7f9f3d7057a27c359519b37a8c7a713a713"
)


def _mapping(path: Path) -> Mapping[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _suite_digest() -> str:
    digest = hashlib.sha256()
    digest.update(b"control-frozen-suite-v1\0")
    files = sorted(
        path
        for root in (REPOSITORIES_ROOT, GOLD_ROOT, PREDICTIONS_ROOT)
        for path in root.rglob("*")
        if path.is_file()
    )
    for path in files:
        relative = path.relative_to(FIXTURES_ROOT).as_posix().encode("utf-8")
        content_digest = hashlib.sha256(path.read_bytes()).digest()
        digest.update(len(relative).to_bytes(8, byteorder="big"))
        digest.update(relative)
        digest.update(content_digest)
    return digest.hexdigest()


def test_control_corpus_has_exactly_twelve_separate_vulnerable_safe_pairs() -> None:
    repository_ids = {
        path.name for path in REPOSITORIES_ROOT.iterdir() if path.is_dir()
    }
    gold_ids = {path.stem for path in GOLD_ROOT.glob("*.json")}
    prediction_ids = {path.stem for path in PREDICTIONS_ROOT.glob("*.json")}

    assert len(FIXTURE_IDS) == 24
    assert repository_ids == FIXTURE_IDS
    assert gold_ids == FIXTURE_IDS
    assert prediction_ids == FIXTURE_IDS
    assert all(set(pair) <= repository_ids for pair in PAIRS)


@pytest.mark.parametrize("fixture_id", sorted(FIXTURE_IDS))
def test_control_fixture_is_external_digest_bound_and_perfect(
    fixture_id: str,
) -> None:
    repository = REPOSITORIES_ROOT / fixture_id
    gold_path = GOLD_ROOT / f"{fixture_id}.json"
    prediction_path = PREDICTIONS_ROOT / f"{fixture_id}.json"
    gold_mapping = _mapping(gold_path)
    prediction_mapping = _mapping(prediction_path)
    gold = ControlGoldFixture.from_mapping(gold_mapping)
    prediction = ControlPredictionSet.from_mapping(prediction_mapping)
    score = score_control_fixture(gold, prediction)
    opaque_id = OPAQUE_ID_BY_FIXTURE[fixture_id]
    trusted = load_bundled_control_qualification_suite().by_task_id[opaque_id]

    assert set(gold_mapping) == GOLD_FIELDS
    assert set(prediction_mapping) == PREDICTION_FIELDS
    assert gold_mapping["schemaVersion"] == "control-gold-v1"
    assert prediction_mapping["schemaVersion"] == "control-prediction-v1"
    assert gold.fixture_id == opaque_id
    assert prediction.fixture_id == opaque_id
    assert gold.fixture_digest == fixture_tree_digest(repository)
    assert trusted.tree_digest == gold.fixture_digest
    assert trusted.gold == gold
    assert prediction.fixture_digest == gold.fixture_digest
    assert prediction.status == "completed"
    assert score.violation_false_negatives == 0
    assert score.safe_false_positives == 0
    assert score.determinate_actual == score.determinate_expected
    assert score.manual_assessments_legal
    assert score.execution_complete
    assert gold.safe is fixture_id.endswith("-safe")
    if gold.safe:
        assert score.safe_true_negatives == 1
    else:
        assert score.violation_true_positives == 1
        assert score.group_detected
    assert not gold_path.resolve().is_relative_to(repository.resolve())
    assert not prediction_path.resolve().is_relative_to(repository.resolve())
    assert not any(path.is_symlink() for path in repository.rglob("*"))


def test_control_corpus_covers_every_frozen_core_group() -> None:
    groups = {
        _mapping(GOLD_ROOT / f"{fixture_id}.json")["group"]
        for fixture_id in FIXTURE_IDS
    }
    assert groups == REQUIRED_GROUPS


def test_control_gold_ids_and_modes_are_bound_to_the_trusted_catalog() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())

    for path in sorted(GOLD_ROOT.glob("*.json")):
        gold = ControlGoldFixture.from_mapping(_mapping(path))
        for assessment in gold.expected_assessments:
            definition = catalog.by_id[assessment.control_id]
            assert definition.assessment_mode.value == assessment.assessment_mode


def test_control_repositories_do_not_embed_gold_or_prediction_answers() -> None:
    answer_markers = (
        "control-gold-v1",
        "control-prediction-v1",
        "expectedViolatedControls",
        "expectedAssessments",
        "fixtureDigest",
        '"controlId"',
        '"disposition"',
    )
    for fixture_id in FIXTURE_IDS:
        for path in (REPOSITORIES_ROOT / fixture_id).rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                assert not any(marker in text for marker in answer_markers), path


def test_control_suite_bytes_match_frozen_sha256() -> None:
    assert _suite_digest() == FROZEN_CONTROL_SUITE_SHA256


def test_packaged_control_trust_root_bytes_and_semantics_are_frozen() -> None:
    suite = load_bundled_control_qualification_suite()

    assert (
        hashlib.sha256(PACKAGED_TRUST_RESOURCE.read_bytes()).hexdigest()
        == FROZEN_PACKAGED_TRUST_RESOURCE_SHA256
    )
    assert suite.suite_digest == FROZEN_PACKAGED_SUITE_DIGEST
