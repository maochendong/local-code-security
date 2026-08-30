from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from types import MappingProxyType
from typing import Any, Final, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .control_scorer import (
    CONTROL_REQUIRED_GROUPS,
    ControlAbsoluteThresholds,
    ControlEvalDataError,
    ControlGoldFixture,
)

CONTROL_QUALIFICATION_SUITE_SCHEMA_VERSION: Final = (
    "control-qualification-suite-v1"
)
CONTROL_QUALIFICATION_SUITE_ID: Final = "paired-control-corpus-v1"
CONTROL_QUALIFICATION_SUITE_RESOURCE: Final = (
    "control-qualification-suite-v1.json"
)
CONTROL_PACKET_POLICY_SCHEMA_VERSION: Final = "control-task-packet-policy-v1"
CONTROL_SCORER_CONTRACT_SCHEMA_VERSION: Final = "control-scorer-contract-v1"
_OPAQUE_TASK_ID = re.compile(r"control-case-[0-9]{3}\Z")
_OPAQUE_CLUSTER_ID = re.compile(r"control-pair-[0-9]{3}\Z")


class ControlQualificationSuiteError(ValueError):
    """The packaged control-qualification trust root is malformed or changed."""


@dataclass(frozen=True, slots=True)
class TrustedControlFixture:
    task_id: str
    cluster_id: str
    tree_digest: str
    gold: ControlGoldFixture
    _gold_payload: bytes

    def to_mapping(self) -> dict[str, object]:
        gold = json.loads(self._gold_payload)
        assert isinstance(gold, dict)
        return {
            "taskId": self.task_id,
            "clusterId": self.cluster_id,
            "treeDigest": self.tree_digest,
            "gold": gold,
        }


@dataclass(frozen=True, slots=True)
class TrustedControlPacket:
    packet_id: str
    packet_digest: str
    task_id: str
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


@dataclass(frozen=True, slots=True)
class ControlQualificationSuite:
    suite_id: str
    suite_digest: str
    corpus_digest: str
    gold_digest: str
    scorer_digest: str
    packet_policy_digest: str
    trusted_packet_set_digest: str
    fixtures: tuple[TrustedControlFixture, ...]
    trusted_packets: tuple[TrustedControlPacket, ...]
    _payload: bytes
    schema_version: str = CONTROL_QUALIFICATION_SUITE_SCHEMA_VERSION

    @classmethod
    def from_mapping(
        cls, value: Mapping[str, Any]
    ) -> ControlQualificationSuite:
        expected_keys = {
            "schemaVersion",
            "suiteId",
            "suiteDigest",
            "corpusDigest",
            "goldDigest",
            "scorerDigest",
            "packetPolicyDigest",
            "trustedPacketManifest",
            "scorerContract",
            "packetPolicy",
            "fixtures",
        }
        _exact_keys(value, expected_keys, "control qualification suite")
        if value.get("schemaVersion") != CONTROL_QUALIFICATION_SUITE_SCHEMA_VERSION:
            raise ControlQualificationSuiteError(
                "control qualification suite schemaVersion is unsupported"
            )
        if value.get("suiteId") != CONTROL_QUALIFICATION_SUITE_ID:
            raise ControlQualificationSuiteError(
                "control qualification suite suiteId is unsupported"
            )
        suite_digest = _digest(value.get("suiteDigest"), "suiteDigest")
        corpus_digest = _digest(value.get("corpusDigest"), "corpusDigest")
        gold_digest = _digest(value.get("goldDigest"), "goldDigest")
        scorer_digest = _digest(value.get("scorerDigest"), "scorerDigest")
        packet_policy_digest = _digest(
            value.get("packetPolicyDigest"), "packetPolicyDigest"
        )
        scorer_contract = _mapping(value.get("scorerContract"), "scorerContract")
        _validate_scorer_contract(scorer_contract)
        if _sha256(scorer_contract) != scorer_digest:
            raise ControlQualificationSuiteError("scorerDigest mismatch")
        packet_policy = _mapping(value.get("packetPolicy"), "packetPolicy")
        _validate_packet_policy(packet_policy)
        if _sha256(packet_policy) != packet_policy_digest:
            raise ControlQualificationSuiteError("packetPolicyDigest mismatch")

        raw_fixtures = value.get("fixtures")
        if not isinstance(raw_fixtures, list) or len(raw_fixtures) != 24:
            raise ControlQualificationSuiteError(
                "control qualification suite must contain exactly 24 fixtures"
            )
        fixtures = tuple(
            _parse_fixture(item, index) for index, item in enumerate(raw_fixtures)
        )
        expected_task_ids = tuple(
            f"control-case-{index:03d}" for index in range(1, 25)
        )
        if tuple(item.task_id for item in fixtures) != expected_task_ids:
            raise ControlQualificationSuiteError(
                "control qualification fixture identities must be exact, sorted, and opaque"
            )
        cluster_counts = Counter(item.cluster_id for item in fixtures)
        if tuple(sorted(cluster_counts)) != tuple(
            f"control-pair-{index:03d}" for index in range(1, 13)
        ) or any(count != 2 for count in cluster_counts.values()):
            raise ControlQualificationSuiteError(
                "control qualification fixtures must form exactly 12 pairs"
            )
        for cluster_id in sorted(cluster_counts):
            pair = tuple(item for item in fixtures if item.cluster_id == cluster_id)
            if {item.gold.safe for item in pair} != {False, True}:
                raise ControlQualificationSuiteError(
                    "each control qualification pair must contain vulnerable and safe gold"
                )
        vulnerable_groups = {
            item.gold.group for item in fixtures if not item.gold.safe
        }
        if vulnerable_groups != set(CONTROL_REQUIRED_GROUPS):
            raise ControlQualificationSuiteError(
                "control qualification suite does not cover every required group"
            )

        corpus_material = {
            "schemaVersion": "control-corpus-manifest-v1",
            "fixtures": [
                {
                    "taskId": item.task_id,
                    "clusterId": item.cluster_id,
                    "treeDigest": item.tree_digest,
                }
                for item in fixtures
            ],
        }
        gold_material = {
            "schemaVersion": "control-gold-manifest-v1",
            "fixtures": [json.loads(item._gold_payload) for item in fixtures],
        }
        if _sha256(corpus_material) != corpus_digest:
            raise ControlQualificationSuiteError("control corpus digest mismatch")
        if _sha256(gold_material) != gold_digest:
            raise ControlQualificationSuiteError("control gold digest mismatch")

        trusted_packet_set_digest, trusted_packets = _parse_trusted_packet_manifest(
            value.get("trustedPacketManifest"), fixtures
        )

        material = {key: item for key, item in value.items() if key != "suiteDigest"}
        if _sha256(material) != suite_digest:
            raise ControlQualificationSuiteError("control qualification suiteDigest mismatch")
        payload = _canonical(value, "control qualification suite")
        return cls(
            CONTROL_QUALIFICATION_SUITE_ID,
            suite_digest,
            corpus_digest,
            gold_digest,
            scorer_digest,
            packet_policy_digest,
            trusted_packet_set_digest,
            fixtures,
            trusted_packets,
            payload,
        )

    @property
    def by_task_id(self) -> Mapping[str, TrustedControlFixture]:
        return MappingProxyType({item.task_id: item for item in self.fixtures})

    @property
    def gold_by_task_id(self) -> Mapping[str, ControlGoldFixture]:
        return MappingProxyType({item.task_id: item.gold for item in self.fixtures})

    @property
    def trusted_packets_by_key(
        self,
    ) -> Mapping[tuple[str, str, int, str], TrustedControlPacket]:
        return MappingProxyType(
            {
                (
                    item.task_id,
                    item.phase,
                    item.budget_tier,
                    item.evidence_placement,
                ): item
                for item in self.trusted_packets
            }
        )

    def to_mapping(self) -> dict[str, Any]:
        value = json.loads(self._payload)
        assert isinstance(value, dict)
        return cast(dict[str, Any], value)


@cache
def load_bundled_control_qualification_suite() -> ControlQualificationSuite:
    resource = files("code_security").joinpath(
        "resources", "evaluation", CONTROL_QUALIFICATION_SUITE_RESOURCE
    )
    try:
        raw = json.loads(resource.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ControlQualificationSuiteError(
            f"cannot load bundled control qualification suite: {exc}"
        ) from exc
    if not isinstance(raw, Mapping):
        raise ControlQualificationSuiteError(
            "bundled control qualification suite must be an object"
        )
    try:
        return ControlQualificationSuite.from_mapping(cast(Mapping[str, Any], raw))
    except ControlEvalDataError as exc:
        raise ControlQualificationSuiteError(
            f"bundled control qualification gold is invalid: {exc}"
        ) from exc


def _parse_fixture(value: object, index: int) -> TrustedControlFixture:
    context = f"fixtures[{index}]"
    fixture = _mapping(value, context)
    _exact_keys(fixture, {"taskId", "clusterId", "treeDigest", "gold"}, context)
    task_id = _text(fixture.get("taskId"), f"{context}.taskId")
    if _OPAQUE_TASK_ID.fullmatch(task_id) is None:
        raise ControlQualificationSuiteError(f"{context}.taskId is not opaque")
    cluster_id = _text(fixture.get("clusterId"), f"{context}.clusterId")
    if _OPAQUE_CLUSTER_ID.fullmatch(cluster_id) is None:
        raise ControlQualificationSuiteError(f"{context}.clusterId is not opaque")
    tree_digest = _digest(fixture.get("treeDigest"), f"{context}.treeDigest")
    gold_mapping = _mapping(fixture.get("gold"), f"{context}.gold")
    gold = ControlGoldFixture.from_mapping(gold_mapping)
    if gold.fixture_id != task_id:
        raise ControlQualificationSuiteError(
            f"{context} task identity does not match trusted gold"
        )
    if gold.fixture_digest != tree_digest:
        raise ControlQualificationSuiteError(
            f"{context} tree digest does not match trusted gold"
        )
    return TrustedControlFixture(
        task_id,
        cluster_id,
        tree_digest,
        gold,
        _canonical(gold_mapping, f"{context}.gold"),
    )


def _validate_scorer_contract(value: Mapping[str, Any]) -> None:
    expected = ControlAbsoluteThresholds().to_mapping()
    contract = {
        "schemaVersion": CONTROL_SCORER_CONTRACT_SCHEMA_VERSION,
        "goldSchemaVersion": "control-gold-v1",
        "predictionSchemaVersion": "control-prediction-v1",
        "minimumViolationRecall": expected["minimumViolationRecall"],
        "minimumSafeSpecificity": expected["minimumSafeSpecificity"],
        "minimumAutomatedDeterminacy": expected["minimumAutomatedDeterminacy"],
        "requiredGroups": expected["requiredGroups"],
    }
    if _canonical(value, "scorerContract") != _canonical(
        contract, "frozen scorer contract"
    ):
        raise ControlQualificationSuiteError("scorerContract is not the frozen contract")


def _validate_packet_policy(value: Mapping[str, Any]) -> None:
    _exact_keys(
        value,
        {
            "schemaVersion",
            "phases",
            "budgetTiers",
            "evidencePlacements",
            "trialCount",
            "estimator",
        },
        "packetPolicy",
    )
    if value.get("schemaVersion") != CONTROL_PACKET_POLICY_SCHEMA_VERSION:
        raise ControlQualificationSuiteError("packetPolicy schemaVersion is unsupported")
    if value.get("phases") != [
        "discovery",
        "control_assessment",
        "validation",
        "attack_path",
    ]:
        raise ControlQualificationSuiteError("packetPolicy phases mismatch")
    if value.get("budgetTiers") != [32_768, 49_152, 65_536]:
        raise ControlQualificationSuiteError("packetPolicy budget tiers mismatch")
    if value.get("evidencePlacements") != ["head", "middle", "tail"]:
        raise ControlQualificationSuiteError("packetPolicy evidence placements mismatch")
    if value.get("trialCount") != 3:
        raise ControlQualificationSuiteError("packetPolicy trial count mismatch")
    estimator = _mapping(value.get("estimator"), "packetPolicy.estimator")
    _exact_keys(
        estimator,
        {
            "estimatorId",
            "estimatorDigest",
            "charsPerToken",
            "safetyMargin",
            "minimumUtilization",
            "reservedCompletionTokens",
        },
        "packetPolicy.estimator",
    )
    if estimator != {
        "estimatorId": "conservative-token-estimator-v1",
        "estimatorDigest": (
            "d555621ebab24f1d1e559e2d1c2375b475c60ed3c5d9991e9c2cd3cab52d88b8"
        ),
        "charsPerToken": 3.0,
        "safetyMargin": 0.25,
        "minimumUtilization": 0.9,
        "reservedCompletionTokens": 16_384,
    }:
        raise ControlQualificationSuiteError("packetPolicy estimator mismatch")


def _parse_trusted_packet_manifest(
    value: object,
    fixtures: tuple[TrustedControlFixture, ...],
) -> tuple[str, tuple[TrustedControlPacket, ...]]:
    manifest = _mapping(value, "trustedPacketManifest")
    _exact_keys(
        manifest,
        {
            "schemaVersion",
            "packetSetId",
            "packetSetDigest",
            "packetMetadata",
        },
        "trustedPacketManifest",
    )
    if manifest.get("schemaVersion") != "trusted-control-packet-manifest-v1":
        raise ControlQualificationSuiteError(
            "trustedPacketManifest schemaVersion is unsupported"
        )
    if manifest.get("packetSetId") != "trusted-control-capability-v1":
        raise ControlQualificationSuiteError("trustedPacketManifest packetSetId mismatch")
    packet_set_digest = _digest(
        manifest.get("packetSetDigest"), "trustedPacketManifest.packetSetDigest"
    )
    raw_metadata = manifest.get("packetMetadata")
    expected_count = 24 * 4 * 3 * 3
    if not isinstance(raw_metadata, list) or len(raw_metadata) != expected_count:
        raise ControlQualificationSuiteError(
            "trustedPacketManifest must contain exactly 864 packet metadata rows"
        )
    packet_metadata = tuple(
        _parse_trusted_packet_metadata(item, index)
        for index, item in enumerate(raw_metadata)
    )
    packet_digests = tuple(item[0] for item in packet_metadata)
    if len(set(packet_digests)) != expected_count:
        raise ControlQualificationSuiteError(
            "trustedPacketManifest packet digests must be unique"
        )
    phases = ("discovery", "control_assessment", "validation", "attack_path")
    tiers = (32_768, 49_152, 65_536)
    placements = ("head", "middle", "tail")
    packets: list[TrustedControlPacket] = []
    digest_index = 0
    for fixture in fixtures:
        for phase in phases:
            for tier in tiers:
                for placement in placements:
                    packets.append(
                        TrustedControlPacket(
                            f"{fixture.task_id}:{phase}:{tier}:{placement}",
                            packet_metadata[digest_index][0],
                            fixture.task_id,
                            fixture.tree_digest,
                            fixture.cluster_id,
                            phase,
                            tier,
                            placement,
                            packet_metadata[digest_index][1],
                            packet_metadata[digest_index][2],
                            packet_metadata[digest_index][3],
                            packet_metadata[digest_index][4],
                            packet_metadata[digest_index][5],
                        )
                    )
                    digest_index += 1
    return packet_set_digest, tuple(packets)


def _parse_trusted_packet_metadata(
    value: object,
    index: int,
) -> tuple[str, int, int, int, int, int]:
    context = f"trustedPacketManifest.packetMetadata[{index}]"
    if not isinstance(value, list) or len(value) != 6:
        raise ControlQualificationSuiteError(
            f"{context} must contain digest and five placement counters"
        )
    digest = _digest(value[0], f"{context}[0]")
    counters: list[int] = []
    for counter_index, item in enumerate(value[1:], start=1):
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ControlQualificationSuiteError(
                f"{context}[{counter_index}] must be a non-negative integer"
            )
        counters.append(item)
    reserved, estimated, context_tokens, offset_tokens, evidence_tokens = counters
    if reserved != 16_384:
        raise ControlQualificationSuiteError(f"{context} completion reserve mismatch")
    if estimated <= 0 or context_tokens <= 0 or evidence_tokens <= 0:
        raise ControlQualificationSuiteError(f"{context} token counters must be positive")
    return (
        digest,
        reserved,
        estimated,
        context_tokens,
        offset_tokens,
        evidence_tokens,
    )


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ControlQualificationSuiteError(f"{context} must be an object")
    return cast(Mapping[str, Any], value)


def _exact_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    actual = {str(key) for key in value}
    if actual != expected:
        raise ControlQualificationSuiteError(
            f"{context} has invalid fields: expected={sorted(expected)}, actual={sorted(actual)}"
        )


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ControlQualificationSuiteError(f"{context} must be canonical text")
    return value


def _digest(value: object, context: str) -> str:
    text = _text(value, context)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise ControlQualificationSuiteError(f"{context} must be a lowercase sha256 digest")
    return text


def _canonical(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise ControlQualificationSuiteError(
            f"{context} is not canonicalizable: {exc}"
        ) from exc


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical(value, "control qualification material")).hexdigest()
