from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path

import pytest

from code_security.evaluation.control_suite import (
    ControlQualificationSuiteError,
    load_bundled_control_qualification_suite,
)
from code_security.evaluation.task_packets import (
    FrozenTaskPacketError,
    generate_trusted_control_packet_set,
    validate_trusted_control_packet_set,
)

FIXTURE_ROOT = Path(__file__).parents[1] / "fixtures"


@cache
def _trusted_repository_roots() -> dict[str, Path]:
    roots: dict[str, Path] = {}
    for gold_path in (FIXTURE_ROOT / "control_gold").glob("*.json"):
        gold = json.loads(gold_path.read_text(encoding="utf-8"))
        roots[gold["fixtureId"]] = FIXTURE_ROOT / "control_repos" / gold_path.stem
    return roots


def test_bundled_control_qualification_suite_is_exact_and_opaque() -> None:
    suite = load_bundled_control_qualification_suite()

    assert suite.schema_version == "control-qualification-suite-v1"
    assert suite.suite_id == "paired-control-corpus-v1"
    assert len(suite.fixtures) == 24
    assert tuple(item.task_id for item in suite.fixtures) == tuple(
        f"control-case-{index:03d}" for index in range(1, 25)
    )
    assert all(
        re.fullmatch(r"control-case-[0-9]{3}", item.task_id)
        for item in suite.fixtures
    )
    assert all(item.gold.fixture_id == item.task_id for item in suite.fixtures)
    assert all(
        item.gold.fixture_digest == item.tree_digest for item in suite.fixtures
    )
    assert len({item.cluster_id for item in suite.fixtures}) == 12
    assert len(suite.suite_digest) == 64
    assert len(suite.corpus_digest) == 64
    assert len(suite.gold_digest) == 64
    assert len(suite.scorer_digest) == 64
    assert len(suite.packet_policy_digest) == 64
    assert len(suite.trusted_packet_set_digest) == 64
    assert len(suite.trusted_packets) == 24 * 4 * 3 * 3
    assert len(suite.trusted_packets_by_key) == 24 * 4 * 3 * 3
    first = suite.trusted_packets_by_key[
        ("control-case-001", "discovery", 32_768, "head")
    ]
    assert first.packet_id == "control-case-001:discovery:32768:head"
    assert first.task_id == "control-case-001"
    assert first.fixture_digest == suite.fixtures[0].tree_digest
    assert first.cluster_id == "control-pair-001"
    assert first.phase == "discovery"
    assert first.budget_tier == 32_768
    assert first.evidence_placement == "head"
    assert len(first.packet_digest) == 64
    assert first.reserved_completion_tokens == 16_384
    assert first.estimated_input_tokens == 14_872
    assert first.context_tokens == 14_746
    assert first.evidence_offset_tokens == 29
    assert first.evidence_tokens == 139


def test_bundled_control_qualification_suite_is_host_immutable() -> None:
    suite = load_bundled_control_qualification_suite()

    with pytest.raises(TypeError):
        suite.by_task_id["control-case-001"] = suite.fixtures[1]  # type: ignore[index]


def test_bundled_control_suite_rejects_self_inconsistent_resource() -> None:
    suite = load_bundled_control_qualification_suite()
    value = suite.to_mapping()
    fixtures = list(value["fixtures"])
    first = dict(fixtures[0])
    first["treeDigest"] = "0" * 64
    fixtures[0] = first
    value["fixtures"] = fixtures

    with pytest.raises(
        ControlQualificationSuiteError, match=r"tree digest|suiteDigest"
    ):
        type(suite).from_mapping(value)


def test_production_generator_recreates_exact_trusted_packets_from_source() -> None:
    suite = load_bundled_control_qualification_suite()

    packet_set = generate_trusted_control_packet_set(_trusted_repository_roots())

    assert packet_set.digest == (
        "92a690f912527e411b3bf1763e614df69460967fad27c64c1a575fdba977be51"
    )
    assert len(packet_set.packets) == 864
    first = packet_set.packet(
        fixture_id="control-case-001",
        phase="discovery",
        budget_tier=32_768,
        evidence_placement="head",
    )
    app_source = (_trusted_repository_roots()["control-case-001"] / "app.py").read_text()
    assert app_source in first.payload["context"]
    assert first.digest == suite.trusted_packets[0].packet_digest
    validate_trusted_control_packet_set(packet_set)


def test_trusted_packet_validator_rejects_non_packaged_packet_set() -> None:
    packet_set = generate_trusted_control_packet_set(_trusted_repository_roots())
    object.__setattr__(packet_set, "digest", "0" * 64)

    with pytest.raises(FrozenTaskPacketError, match="packetSetDigest"):
        validate_trusted_control_packet_set(packet_set)
