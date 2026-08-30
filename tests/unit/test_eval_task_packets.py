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
ESTIMATOR_ID = "conservative-token-estimator-v1"
ESTIMATOR_DIGEST = "d555621ebab24f1d1e559e2d1c2375b475c60ed3c5d9991e9c2cd3cab52d88b8"


def _conservative_tokens(value: object) -> int:
    text = canonical_bytes(value).decode("utf-8")
    effective = 3.0 * (1.0 - 0.25)
    return max(1, int((len(text) + effective - 1) // effective))


def _near_tier_payload(
    tier: int, placement: str, *, filler: str = "x"
) -> dict[str, Any]:
    evidence = f"target-evidence-{tier}-{placement}"
    evidence_bytes = evidence.encode("utf-8")
    anchor = {
        "sha256": hashlib.sha256(evidence_bytes).hexdigest(),
        "byteLength": len(evidence_bytes),
    }
    skeleton = {
        "context": evidence,
        "evidenceAnchor": anchor,
        "instruction": "Assess the untrusted repository evidence.",
    }
    usable_tokens = tier - 16_384
    target_tokens = (usable_tokens * 9 + 9) // 10
    context_length = target_tokens * 9 // 4
    while True:
        candidate = {**skeleton, "context": filler * context_length}
        estimate = _conservative_tokens(candidate)
        if estimate >= target_tokens:
            break
        context_length += 1
    remaining = context_length - len(evidence_bytes)
    if placement == "head":
        before = 64
    elif placement == "middle":
        before = remaining // 2
    else:
        before = remaining - 64
    context = (filler * before) + evidence + (filler * (remaining - before))
    anchor["byteOffset"] = len((filler * before).encode("utf-8"))
    return {**skeleton, "context": context}


def _packet_material(
    phase: str,
    tier: int,
    placement: str,
    *,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    packet_id = f"fixture-a:{phase}:{tier}:{placement}"
    actual_payload = payload or _near_tier_payload(tier, placement)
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
        "estimatedInputTokens": _conservative_tokens(actual_payload),
        "tokenEstimatorId": ESTIMATOR_ID,
        "tokenEstimatorDigest": ESTIMATOR_DIGEST,
        "payload": actual_payload,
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
    usable = 49_152 - selected.reserved_completion_tokens
    assert (usable * 9 + 9) // 10 <= selected.estimated_input_tokens <= usable
    assert selected.context_tokens > 10_000
    midpoint_twice = (
        selected.evidence_offset_tokens * 2 + selected.evidence_tokens
    )
    assert midpoint_twice * 5 >= selected.context_tokens * 4
    assert midpoint_twice * 5 <= selected.context_tokens * 6


def test_packet_order_does_not_change_the_declared_set_digest() -> None:
    raw = _packet_set()
    reversed_raw = deepcopy(raw)
    reversed_raw["packets"] = list(reversed(reversed_raw["packets"]))

    first = FrozenTaskPacketSet.from_mapping(raw)
    second = FrozenTaskPacketSet.from_mapping(reversed_raw)

    assert first.digest == second.digest
    assert first.packets == second.packets


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("tokenEstimatorId", "caller-selected-estimator"),
        ("tokenEstimatorDigest", "0" * 64),
    ),
)
def test_packet_set_rejects_non_frozen_token_estimator(field: str, value: str) -> None:
    raw = _packet_set()
    packet = raw["packets"][0]
    packet[field] = value
    material = {key: item for key, item in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match=field):
        FrozenTaskPacketSet.from_mapping(raw)


def test_packet_uses_text_estimator_and_byte_aligned_anchor_for_utf8_context() -> None:
    raw = _packet_set()
    packet = next(
        item
        for item in raw["packets"]
        if item["budgetTier"] == 32_768 and item["evidencePlacement"] == "head"
    )
    packet["payload"] = _near_tier_payload(32_768, "head", filler="界")
    packet["estimatedInputTokens"] = _conservative_tokens(packet["payload"])
    material = {key: item for key, item in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    parsed = FrozenTaskPacketSet.from_mapping(raw).packet(
        fixture_id="fixture-a",
        phase=packet["phase"],
        budget_tier=32_768,
        evidence_placement="head",
    )

    assert parsed.evidence_offset_bytes == 64 * len("界".encode())
    assert parsed.evidence_offset_tokens == 29


def test_packet_tamper_is_rejected_even_when_set_digest_is_resealed() -> None:
    raw = _packet_set()
    raw["packets"][0]["payload"]["context"] += "tampered"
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


def test_packet_set_rejects_undersized_payload_even_when_declared_estimate_matches() -> None:
    raw = _packet_set()
    packet = raw["packets"][0]
    evidence = "small-target"
    packet["payload"] = {
        "context": evidence,
        "evidenceAnchor": {
            "sha256": hashlib.sha256(evidence.encode()).hexdigest(),
            "byteOffset": 0,
            "byteLength": len(evidence),
        },
    }
    packet["estimatedInputTokens"] = _conservative_tokens(packet["payload"])
    material = {key: value for key, value in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match="near-tier"):
        FrozenTaskPacketSet.from_mapping(raw)


def test_packet_set_rejects_mislabeled_actual_evidence_placement() -> None:
    raw = _packet_set()
    packet = next(
        item
        for item in raw["packets"]
        if item["evidencePlacement"] == "head" and item["budgetTier"] == 32_768
    )
    packet["payload"] = _near_tier_payload(32_768, "tail")
    packet["estimatedInputTokens"] = _conservative_tokens(packet["payload"])
    material = {key: value for key, value in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match="evidencePlacement"):
        FrozenTaskPacketSet.from_mapping(raw)


def test_packet_set_rejects_declared_estimate_that_differs_from_payload_bytes() -> None:
    raw = _packet_set()
    packet = raw["packets"][0]
    packet["estimatedInputTokens"] -= 1
    material = {key: value for key, value in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match="estimatedInputTokens"):
        FrozenTaskPacketSet.from_mapping(raw)


def test_packet_set_rejects_input_plus_completion_beyond_tier() -> None:
    raw = _packet_set()
    packet = raw["packets"][0]
    packet["estimatedInputTokens"] = (
        packet["budgetTier"] - packet["reservedCompletionTokens"] + 1
    )
    material = {key: value for key, value in packet.items() if key != "packetDigest"}
    packet["packetDigest"] = hashlib.sha256(canonical_bytes(material)).hexdigest()
    _reseal(raw)

    with pytest.raises(FrozenTaskPacketError, match="budgetTier"):
        FrozenTaskPacketSet.from_mapping(raw)
