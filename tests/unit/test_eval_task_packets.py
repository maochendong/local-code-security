from __future__ import annotations

import hashlib
from copy import deepcopy
from typing import Any

import pytest

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.task_packets import (
    FrozenTaskPacketError,
    FrozenTaskPacketSet,
)

PHASES = ("discovery", "control_assessment", "validation", "attack_path")
TIERS = (32_768, 49_152, 65_536)
PLACEMENTS = ("head", "middle", "tail")


def _packet_material(
    phase: str,
    tier: int,
    placement: str,
    *,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    packet_id = f"fixture-a:{phase}:{tier}:{placement}"
    return {
        "schemaVersion": "frozen-task-packet-v1",
        "packetId": packet_id,
        "fixtureId": "fixture-a",
        "fixtureDigest": "a" * 64,
        "clusterId": "repo-a",
        "phase": phase,
        "budgetTier": tier,
        "evidencePlacement": placement,
        "reservedCompletionTokens": 16_384,
        "estimatedInputTokens": tier - 16_384,
        "payload": payload or {"evidence": [{"path": "app.py", "content": "x = 1"}]},
    }


def _with_digest(material: dict[str, Any]) -> dict[str, Any]:
    return {
        **material,
        "packetDigest": hashlib.sha256(canonical_bytes(material)).hexdigest(),
    }


def _packet_set(*, packets: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    values = packets or [
        _with_digest(_packet_material(phase, tier, placement))
        for phase in PHASES
        for tier in TIERS
        for placement in PLACEMENTS
    ]
    material = {
        "schemaVersion": "frozen-task-packet-set-v1",
        "packetSetId": "capability-v1",
        "packets": sorted(values, key=lambda item: item["packetId"]),
    }
    return {
        **material,
        "packetSetDigest": hashlib.sha256(canonical_bytes(material)).hexdigest(),
    }


def _reseal(raw: dict[str, Any]) -> None:
    raw["packets"] = sorted(raw["packets"], key=lambda item: item["packetId"])
    material = {
        "schemaVersion": raw["schemaVersion"],
        "packetSetId": raw["packetSetId"],
        "packets": raw["packets"],
    }
    raw["packetSetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()


def test_frozen_packet_set_verifies_declared_digests_and_complete_matrix() -> None:
    raw = _packet_set()

    packet_set = FrozenTaskPacketSet.from_mapping(raw)

    assert packet_set.packet_set_id == "capability-v1"
    assert packet_set.digest == raw["packetSetDigest"]
    assert len(packet_set.packets) == 36
    selected = packet_set.packet(
        fixture_id="fixture-a",
        phase="validation",
        budget_tier=49_152,
        evidence_placement="middle",
    )
    assert selected.cluster_id == "repo-a"
    assert selected.estimated_input_tokens + selected.reserved_completion_tokens == 49_152


def test_packet_order_does_not_change_the_declared_set_digest() -> None:
    raw = _packet_set()
    reversed_raw = deepcopy(raw)
    reversed_raw["packets"] = list(reversed(reversed_raw["packets"]))

    first = FrozenTaskPacketSet.from_mapping(raw)
    second = FrozenTaskPacketSet.from_mapping(reversed_raw)

    assert first.digest == second.digest
    assert first.packets == second.packets


def test_packet_tamper_is_rejected_even_when_set_digest_is_resealed() -> None:
    raw = _packet_set()
    raw["packets"][0]["payload"]["evidence"][0]["content"] = "tampered"
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match="packetDigest"):
        FrozenTaskPacketSet.from_mapping(raw)


@pytest.mark.parametrize(
    "forbidden_key",
    (
        "gold",
        "goldId",
        "goldDirectory",
        "expectedFindings",
        "expectedDisposition",
        "expectedLabels",
        "groundTruth",
        "score",
        "metrics",
        "thresholds",
    ),
)
def test_packet_payload_recursively_rejects_gold_or_answer_material(
    forbidden_key: str,
) -> None:
    raw = _packet_set()
    packet = raw["packets"][0]
    packet["payload"] = {"nested": {forbidden_key: "must stay outside sandbox"}}
    material = {key: value for key, value in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match=r"gold|answer|score|metric|threshold"):
        FrozenTaskPacketSet.from_mapping(raw)


def test_packet_set_rejects_missing_phase_tier_placement_combination() -> None:
    raw = _packet_set()
    raw["packets"].pop()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match="complete 36-packet matrix"):
        FrozenTaskPacketSet.from_mapping(raw)


def test_control_assessment_packets_cover_head_middle_and_tail_at_every_tier() -> None:
    packet_set = FrozenTaskPacketSet.from_mapping(_packet_set())

    controls = tuple(
        packet for packet in packet_set.packets if packet.phase == "control_assessment"
    )

    assert len(controls) == 9
    assert {
        (packet.budget_tier, packet.evidence_placement) for packet in controls
    } == {(tier, placement) for tier in TIERS for placement in PLACEMENTS}


def test_packet_set_rejects_input_plus_completion_beyond_tier() -> None:
    raw = _packet_set()
    packet = raw["packets"][0]
    packet["estimatedInputTokens"] += 1
    material = {key: value for key, value in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match="budgetTier"):
        FrozenTaskPacketSet.from_mapping(raw)
