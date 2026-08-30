from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import product
from typing import Any, Final, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes
from code_security.domain.models import require_sha256

PACKET_SCHEMA_VERSION: Final = "frozen-task-packet-v1"
PACKET_SET_SCHEMA_VERSION: Final = "frozen-task-packet-set-v1"
CAPABILITY_PHASES: Final = (
    "discovery",
    "control_assessment",
    "validation",
    "attack_path",
)
CONTEXT_BUDGET_TIERS: Final = (32_768, 49_152, 65_536)
EVIDENCE_PLACEMENTS: Final = ("head", "middle", "tail")
MIN_RESERVED_COMPLETION_TOKENS: Final = 16_384

_FORBIDDEN_PAYLOAD_KEYS: Final = frozenset(
    {
        "answer",
        "answers",
        "expectedattackpath",
        "expecteddisposition",
        "expectedfinding",
        "expectedfindings",
        "gold",
        "goldid",
        "goldpath",
        "groundtruth",
        "metric",
        "metrics",
        "score",
        "scores",
        "threshold",
        "thresholds",
    }
)


class FrozenTaskPacketError(ValueError):
    """A frozen capability packet set is malformed, incomplete, or tampered."""


@dataclass(frozen=True, slots=True)
class FrozenTaskPacket:
    packet_id: str
    fixture_id: str
    fixture_digest: str
    cluster_id: str
    phase: str
    budget_tier: int
    evidence_placement: str
    reserved_completion_tokens: int
    estimated_input_tokens: int
    digest: str
    _payload: bytes

    @property
    def payload(self) -> Mapping[str, Any]:
        value = json.loads(self._payload)
        assert isinstance(value, dict)
        return cast(Mapping[str, Any], value)

    def to_mapping(self) -> dict[str, Any]:
        return {
            "schemaVersion": PACKET_SCHEMA_VERSION,
            "packetId": self.packet_id,
            "fixtureId": self.fixture_id,
            "fixtureDigest": self.fixture_digest,
            "clusterId": self.cluster_id,
            "phase": self.phase,
            "budgetTier": self.budget_tier,
            "evidencePlacement": self.evidence_placement,
            "reservedCompletionTokens": self.reserved_completion_tokens,
            "estimatedInputTokens": self.estimated_input_tokens,
            "payload": self.payload,
            "packetDigest": self.digest,
        }


@dataclass(frozen=True, slots=True)
class FrozenTaskPacketSet:
    packet_set_id: str
    digest: str
    packets: tuple[FrozenTaskPacket, ...]

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> FrozenTaskPacketSet:
        _strict_keys(
            value,
            required={"schemaVersion", "packetSetId", "packetSetDigest", "packets"},
            context="frozen task packet set",
        )
        if value.get("schemaVersion") != PACKET_SET_SCHEMA_VERSION:
            raise FrozenTaskPacketError(
                f"frozen task packet set schemaVersion must be {PACKET_SET_SCHEMA_VERSION!r}"
            )
        packet_set_id = _text(value.get("packetSetId"), "packetSetId")
        declared_digest = _digest(value.get("packetSetDigest"), "packetSetDigest")
        raw_packets = value.get("packets")
        if not isinstance(raw_packets, list) or not raw_packets:
            raise FrozenTaskPacketError("frozen task packet set packets must be a non-empty array")

        packets = tuple(
            sorted(
                (_parse_packet(item, index) for index, item in enumerate(raw_packets)),
                key=lambda packet: packet.packet_id,
            )
        )
        _require_unique((packet.packet_id for packet in packets), "packetId")
        _require_complete_matrices(packets)

        material = {
            "schemaVersion": PACKET_SET_SCHEMA_VERSION,
            "packetSetId": packet_set_id,
            "packets": [packet.to_mapping() for packet in packets],
        }
        actual_digest = _sha256(material, "frozen task packet set")
        if actual_digest != declared_digest:
            raise FrozenTaskPacketError("frozen task packet set packetSetDigest mismatch")
        return cls(packet_set_id, declared_digest, packets)

    def packet(
        self,
        *,
        fixture_id: str,
        phase: str,
        budget_tier: int,
        evidence_placement: str,
    ) -> FrozenTaskPacket:
        for packet in self.packets:
            if (
                packet.fixture_id == fixture_id
                and packet.phase == phase
                and packet.budget_tier == budget_tier
                and packet.evidence_placement == evidence_placement
            ):
                return packet
        raise FrozenTaskPacketError("requested frozen task packet does not exist")


def _parse_packet(value: object, index: int) -> FrozenTaskPacket:
    context = f"packets[{index}]"
    if not isinstance(value, Mapping):
        raise FrozenTaskPacketError(f"{context} must be an object")
    packet = cast(Mapping[str, Any], value)
    _strict_keys(
        packet,
        required={
            "schemaVersion",
            "packetId",
            "fixtureId",
            "fixtureDigest",
            "clusterId",
            "phase",
            "budgetTier",
            "evidencePlacement",
            "reservedCompletionTokens",
            "estimatedInputTokens",
            "payload",
            "packetDigest",
        },
        context=context,
    )
    if packet.get("schemaVersion") != PACKET_SCHEMA_VERSION:
        raise FrozenTaskPacketError(
            f"{context}.schemaVersion must be {PACKET_SCHEMA_VERSION!r}"
        )
    packet_id = _text(packet.get("packetId"), f"{context}.packetId")
    fixture_id = _text(packet.get("fixtureId"), f"{context}.fixtureId")
    fixture_digest = _digest(packet.get("fixtureDigest"), f"{context}.fixtureDigest")
    cluster_id = _text(packet.get("clusterId"), f"{context}.clusterId")
    phase = _choice(packet.get("phase"), CAPABILITY_PHASES, f"{context}.phase")
    tier = _integer(packet.get("budgetTier"), f"{context}.budgetTier")
    if tier not in CONTEXT_BUDGET_TIERS:
        raise FrozenTaskPacketError(f"{context}.budgetTier is not a frozen tier")
    placement = _choice(
        packet.get("evidencePlacement"),
        EVIDENCE_PLACEMENTS,
        f"{context}.evidencePlacement",
    )
    reserved = _integer(
        packet.get("reservedCompletionTokens"),
        f"{context}.reservedCompletionTokens",
    )
    estimated = _integer(
        packet.get("estimatedInputTokens"),
        f"{context}.estimatedInputTokens",
        allow_zero=True,
    )
    if reserved < MIN_RESERVED_COMPLETION_TOKENS:
        raise FrozenTaskPacketError(
            f"{context} must reserve at least {MIN_RESERVED_COMPLETION_TOKENS} completion tokens"
        )
    if estimated + reserved > tier:
        raise FrozenTaskPacketError(
            f"{context} estimated input plus completion exceeds budgetTier"
        )
    payload = packet.get("payload")
    if not isinstance(payload, Mapping) or not payload:
        raise FrozenTaskPacketError(f"{context}.payload must be a non-empty object")
    _reject_gold_material(payload, f"{context}.payload")
    declared_digest = _digest(packet.get("packetDigest"), f"{context}.packetDigest")
    material = {key: item for key, item in packet.items() if key != "packetDigest"}
    actual_digest = _sha256(material, context)
    if declared_digest != actual_digest:
        raise FrozenTaskPacketError(f"{context}.packetDigest mismatch")
    try:
        payload_bytes = canonical_bytes(payload)
    except CanonicalizationError as exc:
        raise FrozenTaskPacketError(f"{context}.payload is not canonicalizable: {exc}") from exc
    return FrozenTaskPacket(
        packet_id,
        fixture_id,
        fixture_digest,
        cluster_id,
        phase,
        tier,
        placement,
        reserved,
        estimated,
        declared_digest,
        payload_bytes,
    )


def _require_complete_matrices(packets: Sequence[FrozenTaskPacket]) -> None:
    expected = set(product(CAPABILITY_PHASES, CONTEXT_BUDGET_TIERS, EVIDENCE_PLACEMENTS))
    fixture_ids = sorted({packet.fixture_id for packet in packets})
    for fixture_id in fixture_ids:
        fixture_packets = tuple(packet for packet in packets if packet.fixture_id == fixture_id)
        dimensions = {
            (packet.phase, packet.budget_tier, packet.evidence_placement)
            for packet in fixture_packets
        }
        fixture_digests = {packet.fixture_digest for packet in fixture_packets}
        clusters = {packet.cluster_id for packet in fixture_packets}
        if len(fixture_packets) != len(expected) or dimensions != expected:
            raise FrozenTaskPacketError(
                f"fixture {fixture_id!r} must contain a complete 36-packet matrix"
            )
        if len(fixture_digests) != 1 or len(clusters) != 1:
            raise FrozenTaskPacketError(
                f"fixture {fixture_id!r} must use one fixture digest and cluster ID"
            )


def _reject_gold_material(value: object, context: str) -> None:
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = _normalized_key(raw_key)
            if (
                key in _FORBIDDEN_PAYLOAD_KEYS
                or key.startswith("gold")
                or key.startswith("expected")
                or key.startswith("groundtruth")
                or key.startswith("score")
                or key.startswith("metric")
                or key.startswith("threshold")
            ):
                raise FrozenTaskPacketError(
                    f"{context} contains forbidden gold, answer, score, metric, or "
                    f"threshold material at {raw_key!r}"
                )
            _reject_gold_material(item, f"{context}.{raw_key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reject_gold_material(item, f"{context}[{index}]")


def _normalized_key(value: object) -> str:
    return "".join(character for character in str(value).lower() if character.isalnum())


def _sha256(value: object, context: str) -> str:
    try:
        return hashlib.sha256(canonical_bytes(value)).hexdigest()
    except CanonicalizationError as exc:
        raise FrozenTaskPacketError(f"{context} is not canonicalizable: {exc}") from exc


def _digest(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise FrozenTaskPacketError(f"{context} must be a sha256 digest")
    try:
        return require_sha256(value)
    except (TypeError, ValueError) as exc:
        raise FrozenTaskPacketError(f"{context} must be a sha256 digest") from exc


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FrozenTaskPacketError(f"{context} must be non-empty text")
    return value.strip()


def _choice(value: object, allowed: Sequence[str], context: str) -> str:
    text = _text(value, context)
    if text not in allowed:
        raise FrozenTaskPacketError(f"{context} is invalid")
    return text


def _integer(value: object, context: str, *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FrozenTaskPacketError(f"{context} must be an integer")
    invalid = value < 0 if allow_zero else value <= 0
    if invalid:
        requirement = "non-negative" if allow_zero else "positive"
        raise FrozenTaskPacketError(f"{context} must be {requirement}")
    return value


def _strict_keys(
    value: Mapping[str, Any],
    *,
    required: set[str],
    context: str,
) -> None:
    keys = {str(key) for key in value}
    missing = required - keys
    unknown = keys - required
    if missing or unknown:
        raise FrozenTaskPacketError(
            f"{context} has invalid fields: missing={sorted(missing)}, unknown={sorted(unknown)}"
        )


def _require_unique(values: Iterable[str], context: str) -> None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            raise FrozenTaskPacketError(f"duplicate {context}: {value!r}")
        seen.add(value)
