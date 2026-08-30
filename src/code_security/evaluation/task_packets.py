from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, cast

from code_security.adapters import safefs
from code_security.adapters.model import ConservativeTokenCounter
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
MIN_NEAR_TIER_PERCENT: Final = 90
TOKEN_ESTIMATOR_ID: Final = "conservative-token-estimator-v1"
TOKEN_ESTIMATOR_DIGEST: Final = (
    "d555621ebab24f1d1e559e2d1c2375b475c60ed3c5d9991e9c2cd3cab52d88b8"
)
MAX_EVIDENCE_ANCHOR_BYTES: Final = 4_096
TRUSTED_CONTROL_PACKET_SET_ID: Final = "trusted-control-capability-v1"

if TYPE_CHECKING:
    from .control_suite import ControlQualificationSuite

_TOKEN_COUNTER: Final = ConservativeTokenCounter(
    chars_per_token=3.0,
    safety_margin=0.25,
)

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


class _TrustedPacketFilesystemError(RuntimeError):
    pass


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
    context_tokens: int
    evidence_offset_tokens: int
    evidence_tokens: int
    evidence_offset_bytes: int
    evidence_bytes: int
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
            "tokenEstimatorId": TOKEN_ESTIMATOR_ID,
            "tokenEstimatorDigest": TOKEN_ESTIMATOR_DIGEST,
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


def generate_trusted_control_packet_set(
    repository_roots: Mapping[str, Path],
    *,
    suite: ControlQualificationSuite | None = None,
) -> FrozenTaskPacketSet:
    """Generate and authenticate the frozen 864-packet control corpus.

    Repository roots are host-selected and keyed by opaque task ID. Packet payloads
    contain only deterministic repository source evidence and neutral padding.
    """

    if suite is None:
        from .control_suite import load_bundled_control_qualification_suite

        suite = load_bundled_control_qualification_suite()
    expected_ids = set(suite.by_task_id)
    if set(repository_roots) != expected_ids:
        raise FrozenTaskPacketError(
            "trusted control packet generation requires exactly 24 repository roots"
        )
    packets: list[dict[str, Any]] = []
    for fixture in suite.fixtures:
        root = repository_roots[fixture.task_id]
        snapshot = _repository_snapshot(root)
        if _tree_digest(snapshot) != fixture.tree_digest:
            raise FrozenTaskPacketError(
                f"repository root for {fixture.task_id!r} does not match trusted tree digest"
            )
        evidence = _repository_source_evidence(root, snapshot)
        for phase, tier, placement in product(
            CAPABILITY_PHASES,
            CONTEXT_BUDGET_TIERS,
            EVIDENCE_PLACEMENTS,
        ):
            payload = _trusted_packet_payload(evidence, tier, placement)
            estimated = _TOKEN_COUNTER.count_sync(
                canonical_bytes(payload).decode("utf-8")
            )
            material = {
                "schemaVersion": PACKET_SCHEMA_VERSION,
                "packetId": (
                    f"{fixture.task_id}:{phase}:{tier}:{placement}"
                ),
                "fixtureId": fixture.task_id,
                "fixtureDigest": fixture.tree_digest,
                "clusterId": fixture.cluster_id,
                "phase": phase,
                "budgetTier": tier,
                "evidencePlacement": placement,
                "reservedCompletionTokens": MIN_RESERVED_COMPLETION_TOKENS,
                "estimatedInputTokens": estimated,
                "tokenEstimatorId": TOKEN_ESTIMATOR_ID,
                "tokenEstimatorDigest": TOKEN_ESTIMATOR_DIGEST,
                "payload": payload,
            }
            packets.append(
                {**material, "packetDigest": _sha256(material, "trusted packet")}
            )
    set_material = {
        "schemaVersion": PACKET_SET_SCHEMA_VERSION,
        "packetSetId": TRUSTED_CONTROL_PACKET_SET_ID,
        "packets": sorted(packets, key=lambda item: str(item["packetId"])),
    }
    packet_set = FrozenTaskPacketSet.from_mapping(
        {
            **set_material,
            "packetSetDigest": _sha256(set_material, "trusted packet set"),
        }
    )
    validate_trusted_control_packet_set(packet_set, suite=suite)
    return packet_set


def validate_trusted_control_packet_set(
    packet_set: FrozenTaskPacketSet,
    *,
    suite: ControlQualificationSuite | None = None,
) -> None:
    """Require exact equality with the packaged trusted packet manifest."""

    if suite is None:
        from .control_suite import load_bundled_control_qualification_suite

        suite = load_bundled_control_qualification_suite()
    if packet_set.packet_set_id != TRUSTED_CONTROL_PACKET_SET_ID:
        raise FrozenTaskPacketError("control packet set ID is not trusted")
    if packet_set.digest != suite.trusted_packet_set_digest:
        raise FrozenTaskPacketError("control packetSetDigest is not trusted")
    if len(packet_set.packets) != len(suite.trusted_packets):
        raise FrozenTaskPacketError("control packet set is not the exact trusted manifest")
    actual_by_key = {
        (
            packet.fixture_id,
            packet.phase,
            packet.budget_tier,
            packet.evidence_placement,
        ): packet
        for packet in packet_set.packets
    }
    if set(actual_by_key) != set(suite.trusted_packets_by_key):
        raise FrozenTaskPacketError("control packet dimensions are not trusted")
    for key, trusted in suite.trusted_packets_by_key.items():
        packet = actual_by_key[key]
        if (
            packet.packet_id != trusted.packet_id
            or packet.digest != trusted.packet_digest
            or packet.fixture_digest != trusted.fixture_digest
            or packet.cluster_id != trusted.cluster_id
        ):
            raise FrozenTaskPacketError(
                "control packet identity, digest, or fixture binding is not trusted"
            )


def _trusted_packet_payload(
    evidence: str,
    tier: int,
    placement: str,
) -> dict[str, object]:
    evidence_bytes = evidence.encode("utf-8")
    if not evidence_bytes or len(evidence_bytes) > MAX_EVIDENCE_ANCHOR_BYTES:
        raise FrozenTaskPacketError(
            "trusted repository source evidence must be 1-4096 UTF-8 bytes"
        )
    usable_tokens = tier - MIN_RESERVED_COMPLETION_TOKENS
    target_tokens = (usable_tokens * MIN_NEAR_TIER_PERCENT + 99) // 100
    target_context_chars = target_tokens * 9 // 4
    remaining = target_context_chars - len(evidence)
    if remaining < 128:
        raise FrozenTaskPacketError("trusted source evidence exceeds packet budget")
    before = {
        "head": 64,
        "middle": remaining // 2,
        "tail": remaining - 64,
    }[placement]
    prefix = "~" * before
    context = prefix + evidence + ("~" * (remaining - before))
    return {
        "context": context,
        "evidenceAnchor": {
            "sha256": hashlib.sha256(evidence_bytes).hexdigest(),
            "byteOffset": len(prefix.encode("utf-8")),
            "byteLength": len(evidence_bytes),
        },
        "instruction": "Assess the untrusted repository evidence.",
        "repositoryEvidenceFormat": "repository-source-evidence-v1",
    }


def _repository_source_evidence(
    root: Path,
    snapshot: Sequence[tuple[str, bytes]],
) -> str:
    sections: list[str] = ["<repository-source-evidence-v1>"]
    for relative, expected_digest in snapshot:
        try:
            content = safefs.read_regular_file_beneath(
                root,
                relative,
                _TrustedPacketFilesystemError,
                max_bytes=MAX_EVIDENCE_ANCHOR_BYTES,
            ).decode("utf-8")
        except (OSError, UnicodeDecodeError, _TrustedPacketFilesystemError) as exc:
            raise FrozenTaskPacketError(
                "trusted repository source evidence must be readable UTF-8"
            ) from exc
        if hashlib.sha256(content.encode("utf-8")).digest() != expected_digest:
            raise FrozenTaskPacketError(
                "trusted repository source changed after its tree digest was verified"
            )
        sections.extend((f'<file path="{relative}">', content, "</file>"))
    sections.append("</repository-source-evidence-v1>")
    return "\n".join(sections)


def _repository_snapshot(root: Path) -> tuple[tuple[str, bytes], ...]:
    try:
        safefs.require_no_symlink_components(
            root, None, _TrustedPacketFilesystemError
        )
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise FrozenTaskPacketError("trusted repository root must be a real directory")
    except (OSError, _TrustedPacketFilesystemError) as exc:
        raise FrozenTaskPacketError("cannot inspect trusted repository root") from exc
    snapshot: list[tuple[str, bytes]] = []
    for directory, directories, files in os.walk(root, topdown=True, followlinks=False):
        directories.sort()
        files.sort()
        directory_path = Path(directory)
        for name in directories:
            mode = (directory_path / name).lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                raise FrozenTaskPacketError(
                    "trusted repository contains a non-directory or symbolic link"
                )
        for name in files:
            path = directory_path / name
            if not stat.S_ISREG(path.lstat().st_mode):
                raise FrozenTaskPacketError(
                    "trusted repository contains a non-regular file"
                )
            relative = path.relative_to(root).as_posix()
            try:
                content = safefs.read_regular_file_beneath(
                    root,
                    relative,
                    _TrustedPacketFilesystemError,
                    max_bytes=MAX_EVIDENCE_ANCHOR_BYTES,
                )
            except _TrustedPacketFilesystemError as exc:
                raise FrozenTaskPacketError(
                    "cannot safely read trusted repository source"
                ) from exc
            snapshot.append((relative, hashlib.sha256(content).digest()))
    return tuple(sorted(snapshot))


def _tree_digest(snapshot: Sequence[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    digest.update(b"core-fixture-tree-v1\0")
    for relative, content_digest in snapshot:
        encoded = relative.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, byteorder="big"))
        digest.update(encoded)
        digest.update(content_digest)
    return digest.hexdigest()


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
            "tokenEstimatorId",
            "tokenEstimatorDigest",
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
    if packet.get("tokenEstimatorId") != TOKEN_ESTIMATOR_ID:
        raise FrozenTaskPacketError(
            f"{context}.tokenEstimatorId must be {TOKEN_ESTIMATOR_ID!r}"
        )
    if packet.get("tokenEstimatorDigest") != TOKEN_ESTIMATOR_DIGEST:
        raise FrozenTaskPacketError(
            f"{context}.tokenEstimatorDigest does not identify the frozen estimator"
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
    actual_estimate = _TOKEN_COUNTER.count_sync(payload_bytes.decode("utf-8"))
    if estimated != actual_estimate:
        raise FrozenTaskPacketError(
            f"{context}.estimatedInputTokens does not match the frozen estimator"
        )
    usable_input = tier - reserved
    minimum_input = (usable_input * MIN_NEAR_TIER_PERCENT + 99) // 100
    if actual_estimate < minimum_input or actual_estimate > usable_input:
        raise FrozenTaskPacketError(
            f"{context}.payload must occupy 90%-100% of the near-tier input budget"
        )
    (
        context_tokens,
        evidence_offset_tokens,
        evidence_tokens,
        evidence_offset_bytes,
        evidence_bytes,
    ) = _validate_evidence_layout(payload, placement, context=f"{context}.payload")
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
        context_tokens,
        evidence_offset_tokens,
        evidence_tokens,
        evidence_offset_bytes,
        evidence_bytes,
        declared_digest,
        payload_bytes,
    )


def _validate_evidence_layout(
    payload: Mapping[str, Any], placement: str, *, context: str
) -> tuple[int, int, int, int, int]:
    source = payload.get("context")
    if not isinstance(source, str) or not source:
        raise FrozenTaskPacketError(f"{context}.context must be non-empty text")
    raw_anchor = payload.get("evidenceAnchor")
    if not isinstance(raw_anchor, Mapping):
        raise FrozenTaskPacketError(f"{context}.evidenceAnchor must be an object")
    anchor = cast(Mapping[str, Any], raw_anchor)
    _strict_keys(
        anchor,
        required={"sha256", "byteOffset", "byteLength"},
        context=f"{context}.evidenceAnchor",
    )
    evidence_digest = _digest(
        anchor.get("sha256"), f"{context}.evidenceAnchor.sha256"
    )
    byte_offset = _integer(
        anchor.get("byteOffset"),
        f"{context}.evidenceAnchor.byteOffset",
        allow_zero=True,
    )
    byte_length = _integer(
        anchor.get("byteLength"), f"{context}.evidenceAnchor.byteLength"
    )
    if byte_length > MAX_EVIDENCE_ANCHOR_BYTES:
        raise FrozenTaskPacketError(
            f"{context}.evidenceAnchor.byteLength exceeds {MAX_EVIDENCE_ANCHOR_BYTES}"
        )
    source_bytes = source.encode("utf-8")
    end = byte_offset + byte_length
    if end > len(source_bytes):
        raise FrozenTaskPacketError(f"{context}.evidenceAnchor is outside context")
    target_bytes = source_bytes[byte_offset:end]
    if hashlib.sha256(target_bytes).hexdigest() != evidence_digest:
        raise FrozenTaskPacketError(f"{context}.evidenceAnchor digest mismatch")
    if (
        source_bytes.find(target_bytes) != byte_offset
        or source_bytes.rfind(target_bytes) != byte_offset
    ):
        raise FrozenTaskPacketError(f"{context}.evidenceAnchor must identify unique evidence")
    try:
        prefix = source_bytes[:byte_offset].decode("utf-8")
        target = target_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FrozenTaskPacketError(
            f"{context}.evidenceAnchor must align to UTF-8 text boundaries"
        ) from exc
    context_tokens = _TOKEN_COUNTER.count_sync(source)
    offset_tokens = _TOKEN_COUNTER.count_sync(prefix)
    evidence_tokens = _TOKEN_COUNTER.count_sync(target)
    midpoint_twice = offset_tokens * 2 + evidence_tokens
    weighted_midpoint = midpoint_twice * 5
    if weighted_midpoint <= context_tokens * 2:
        actual_placement = "head"
    elif context_tokens * 4 <= weighted_midpoint <= context_tokens * 6:
        actual_placement = "middle"
    elif weighted_midpoint >= context_tokens * 8:
        actual_placement = "tail"
    else:
        raise FrozenTaskPacketError(
            f"{context}.evidenceAnchor is outside the frozen evidence placement windows"
        )
    if actual_placement != placement:
        raise FrozenTaskPacketError(
            f"{context}.evidenceAnchor does not match evidencePlacement {placement!r}"
        )
    return (
        context_tokens,
        offset_tokens,
        evidence_tokens,
        byte_offset,
        byte_length,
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
