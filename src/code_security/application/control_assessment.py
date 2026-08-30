from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from code_security.adapters.chunks import ChunkIndex, SourceChunk
from code_security.adapters.inventory import Inventory, estimate_tokens
from code_security.adapters.model import (
    CancellationToken,
    ModelBackendError,
    ModelCancelled,
    ModelResult,
)
from code_security.application.candidates import (
    CandidateLedger,
    CandidateLimitReached,
    canonicalize_model_candidates,
)
from code_security.contracts.canonical import canonical_bytes, canonical_sha256
from code_security.domain import OriginKind, canonical_relative_path, digest_components
from code_security.domain.controls import (
    ControlApplicabilitySnapshot,
    ControlAssessmentMode,
    ControlCatalog,
    ControlDefinition,
    ControlProfileDecision,
)
from code_security.domain.errors import BudgetExceeded

_EVIDENCE_ROLES = frozenset({"entrypoint", "source", "root_control", "sink", "evidence"})
_OBSERVATION_KEYS = frozenset({"controlId", "kind", "rationale", "evidence", "candidate"})
_EVIDENCE_KEYS = frozenset(
    {"path", "startLine", "endLine", "role", "digest", "symbolId"}
)
_MAX_OBSERVATIONS = 100
# A 64K working context reserves at least 16K for model output. Keep a further
# 2K below that hard 48K input boundary so provider/request framing cannot turn
# a host-valid control pack into a deterministic preflight failure.
CONTROL_SAFE_INPUT_TOKEN_CEILING = 46 * 1024
CONTROL_CHUNK_TOKEN_BUDGET = 30 * 1024
CONTROL_CANDIDATE_INDEX_TOKEN_BUDGET = 4 * 1024
_CONTROL_FIXED_REQUEST_TOKEN_RESERVE = 10 * 1024
_CONTROL_CHUNK_SERIALIZATION_MULTIPLIER = 2
_PROFILE_TERMS: Mapping[str, tuple[str, ...]] = {
    "access-control": ("auth", "permission", "role", "tenant", "owner", "policy"),
    "browser-session": ("cookie", "csrf", "jwt", "login", "session", "token"),
    "data-privacy": ("export", "mask", "personal", "privacy", "secret", "sensitive"),
    "file-exchange": ("archive", "download", "file", "filename", "upload"),
    "transport-security": ("certificate", "http", "ssl", "tls", "verify"),
    "web-api": ("api", "endpoint", "request", "response", "route", "schema"),
}


class ControlAssessmentError(ValueError):
    """Host-owned control task material is invalid or inconsistent."""


class ControlObservationKind(StrEnum):
    POSITIVE = "positive"
    VIOLATION = "violation"
    INSUFFICIENT = "insufficient"


@dataclass(frozen=True, slots=True)
class ControlAssessmentPack:
    pack_id: str
    profile_id: str
    control_ids: tuple[str, ...]
    chunk_ids: tuple[str, ...]
    estimated_tokens: int
    max_candidate_proposals: int


@dataclass(frozen=True, slots=True)
class ControlEvidenceLocation:
    path: str
    start_line: int
    end_line: int
    role: str
    digest: str
    symbol_id: str | None = None


@dataclass(frozen=True, slots=True)
class ControlObservation:
    observation_id: str
    control_id: str
    kind: ControlObservationKind
    rationale: str
    locations: tuple[ControlEvidenceLocation, ...]
    task_id: str
    candidate_id: str | None
    accepted: bool


@dataclass(frozen=True, slots=True)
class ControlObservationRejection:
    index: int
    reason: str
    task_id: str
    payload_digest: str
    audit_id: str = field(init=False)

    def __post_init__(self) -> None:
        if type(self.index) is not int or self.index < 0:
            raise ValueError("control rejection index must be a non-negative integer")
        if (
            not self.reason
            or len(self.reason) > 128
            or not self.reason[0].isalpha()
            or any(
                not (
                    character.islower()
                    or character.isdigit()
                    or character == "_"
                )
                for character in self.reason
            )
        ):
            raise ValueError("control rejection reason must be a canonical reason code")
        if not self.task_id.strip() or any(character.isspace() for character in self.task_id):
            raise ValueError("control rejection task ID is invalid")
        if (
            len(self.payload_digest) != 64
            or self.payload_digest.lower() != self.payload_digest
            or any(character not in "0123456789abcdef" for character in self.payload_digest)
        ):
            raise ValueError("control rejection payload digest is invalid")
        object.__setattr__(
            self,
            "audit_id",
            "control-rejection:"
            + digest_components(
                "control-observation-rejection-v1",
                self.task_id,
                str(self.index),
                self.reason,
                self.payload_digest,
            ),
        )

    @classmethod
    def from_untrusted(
        cls,
        *,
        index: int,
        reason: str,
        task_id: str,
        raw: object,
    ) -> ControlObservationRejection:
        """Create one redacted audit record without retaining model-controlled data."""

        return cls(
            index=index,
            reason=reason,
            task_id=task_id,
            payload_digest=_control_rejection_payload_digest(raw, index=index),
        )


@dataclass(frozen=True, slots=True)
class ControlCanonicalizationResult:
    accepted: tuple[ControlObservation, ...]
    rejected: tuple[ControlObservationRejection, ...]


@dataclass(frozen=True, slots=True)
class ControlAssessmentBatchResult:
    pack_id: str
    observations: tuple[ControlObservation, ...]
    rejected: tuple[ControlObservationRejection, ...]
    model_result: ModelResult


@dataclass(frozen=True, slots=True)
class ControlAssessmentSummary:
    packs: tuple[ControlAssessmentPack, ...]
    observations: tuple[ControlObservation, ...]
    rejected: tuple[ControlObservationRejection, ...]


class ControlAssessmentIncomplete(ControlAssessmentError):
    """A recoverable pack failure carrying all previously completed work."""

    code = "control_assessment_incomplete"

    def __init__(
        self,
        summary: ControlAssessmentSummary,
        *,
        failed_control_ids: tuple[str, ...],
        unexecuted_control_ids: tuple[str, ...],
        cause_code: str,
    ) -> None:
        super().__init__(self.code)
        self.summary = summary
        self.failed_control_ids = failed_control_ids
        self.unexecuted_control_ids = unexecuted_control_ids
        self.cause_code = cause_code


@dataclass(frozen=True, slots=True)
class ControlAssessmentContext:
    catalog: ControlCatalog
    applicability: ControlApplicabilitySnapshot
    inventory: Inventory
    chunks: ChunkIndex
    snapshot_root: Path
    ledger: CandidateLedger
    scan_id: str
    cancellation: CancellationToken
    static_observations: tuple[ControlObservation, ...] = ()


class ControlPhaseRunner(Protocol):
    async def assess_controls(
        self,
        pack: ControlAssessmentPack,
        *,
        catalog: ControlCatalog,
        applicability: ControlApplicabilitySnapshot,
        inventory: Inventory,
        chunks: ChunkIndex,
        snapshot_root: Path,
        ledger: CandidateLedger,
        cancellation: CancellationToken,
        task_id: str,
    ) -> ControlAssessmentBatchResult: ...


class ControlAssessmentStrategy:
    """Runs exactly one deterministic sequence of bounded control packs."""

    def __init__(
        self,
        runner: ControlPhaseRunner,
        *,
        max_controls: int = 12,
        max_candidate_proposals: int = 10,
    ) -> None:
        self._runner = runner
        self._max_controls = max_controls
        self._max_candidate_proposals = max_candidate_proposals

    async def run(self, context: ControlAssessmentContext) -> ControlAssessmentSummary:
        if context.scan_id != context.ledger.scan_id:
            raise ControlAssessmentError("control context scan ID does not match its ledger")
        packs = build_control_packs(
            context.catalog,
            context.applicability,
            context.chunks,
            max_controls=self._max_controls,
            max_candidate_proposals=self._max_candidate_proposals,
            static_observations=context.static_observations,
        )
        accepted: list[ControlObservation] = [
            observation
            for observation in context.static_observations
            if observation.accepted
        ]
        rejected: list[ControlObservationRejection] = []
        for index, pack in enumerate(packs):
            try:
                result = await self._runner.assess_controls(
                    pack,
                    catalog=context.catalog,
                    applicability=context.applicability,
                    inventory=context.inventory,
                    chunks=context.chunks,
                    snapshot_root=context.snapshot_root,
                    ledger=context.ledger,
                    cancellation=context.cancellation,
                    task_id=pack.pack_id,
                )
                if result.pack_id != pack.pack_id:
                    raise ControlAssessmentError(
                        "control runner returned a mismatched pack ID"
                    )
                accepted.extend(result.observations)
                rejected.extend(result.rejected)
            except ModelCancelled:
                raise
            except (
                BudgetExceeded,
                CandidateLimitReached,
                ControlAssessmentError,
                ModelBackendError,
            ) as exc:
                remaining = tuple(
                    control_id
                    for pending in packs[index + 1 :]
                    for control_id in pending.control_ids
                )
                raise ControlAssessmentIncomplete(
                    ControlAssessmentSummary(
                        packs,
                        tuple(accepted),
                        tuple(rejected),
                    ),
                    failed_control_ids=pack.control_ids,
                    unexecuted_control_ids=remaining,
                    cause_code=str(getattr(exc, "code", type(exc).__name__)),
                ) from exc
        return ControlAssessmentSummary(packs, tuple(accepted), tuple(rejected))


def build_control_packs(
    catalog: ControlCatalog,
    applicability: ControlApplicabilitySnapshot,
    chunks: ChunkIndex,
    *,
    max_controls: int,
    max_candidate_proposals: int,
    static_observations: Sequence[ControlObservation] = (),
) -> tuple[ControlAssessmentPack, ...]:
    """Partition applicable automatic controls into deterministic 8-12 sized packs."""

    if type(max_controls) is not int or not 8 <= max_controls <= 12:
        raise ControlAssessmentError("max_controls must be between 8 and 12")
    if (
        type(max_candidate_proposals) is not int
        or not 1 <= max_candidate_proposals <= 20
    ):
        raise ControlAssessmentError("max_candidate_proposals must be between 1 and 20")
    if applicability.catalog_digest != catalog.digest:
        raise ControlAssessmentError("applicability catalog digest mismatch")

    by_profile: dict[str, list[str]] = {}
    for control in catalog.controls:
        if control.assessment_mode is ControlAssessmentMode.MANUAL_EVIDENCE:
            continue
        applicable_profiles = sorted(
            profile_id
            for profile_id in control.profile_ids
            if applicability.by_profile[profile_id].applicable
        )
        if not applicable_profiles:
            continue
        by_profile.setdefault(applicable_profiles[0], []).append(control.control_id)

    packs: list[ControlAssessmentPack] = []
    static_paths: dict[str, set[str]] = {}
    for observation in static_observations:
        if not observation.accepted or observation.kind is not ControlObservationKind.VIOLATION:
            continue
        static_paths.setdefault(observation.control_id, set()).update(
            location.path for location in observation.locations
        )
    for profile_id in sorted(by_profile):
        control_ids = tuple(sorted(by_profile[profile_id]))
        for offset in range(0, len(control_ids), max_controls):
            pack_controls = control_ids[offset : offset + max_controls]
            decision = applicability.by_profile[profile_id]
            placeholder_pack_id = "control-pack:" + "0" * 64
            base_packet = _control_packet_base(
                pack_id=placeholder_pack_id,
                profile_id=profile_id,
                max_candidate_proposals=max_candidate_proposals,
                decision=decision,
                controls=tuple(catalog.by_id[item] for item in pack_controls),
            )
            base_tokens = estimate_control_packet_tokens(base_packet)
            packet_chunk_budget = (
                CONTROL_SAFE_INPUT_TOKEN_CEILING
                - base_tokens
                - CONTROL_CANDIDATE_INDEX_TOKEN_BUDGET
            )
            if packet_chunk_budget < 0:
                raise ControlAssessmentError(
                    "control definitions exceed the safe input token ceiling"
                )
            selected_chunks = _select_chunks(
                profile_id,
                pack_controls,
                catalog,
                chunks,
                token_budget=CONTROL_CHUNK_TOKEN_BUDGET,
                packet_token_budget=packet_chunk_budget,
                static_paths={
                    path
                    for control_id in pack_controls
                    for path in static_paths.get(control_id, ())
                },
            )
            chunk_ids = tuple(sorted(item.chunk_id for item in selected_chunks))
            pack_id = _control_pack_id(catalog.digest, profile_id, pack_controls, chunk_ids)
            estimated_tokens = _estimate_control_pack_tokens(
                pack_id=pack_id,
                profile_id=profile_id,
                max_candidate_proposals=max_candidate_proposals,
                decision=decision,
                controls=tuple(catalog.by_id[item] for item in pack_controls),
                chunks=selected_chunks,
            )
            if estimated_tokens > CONTROL_SAFE_INPUT_TOKEN_CEILING:
                raise ControlAssessmentError(
                    "control pack exceeds the safe input token ceiling"
                )
            packs.append(
                ControlAssessmentPack(
                    pack_id=pack_id,
                    profile_id=profile_id,
                    control_ids=pack_controls,
                    chunk_ids=chunk_ids,
                    estimated_tokens=estimated_tokens,
                    max_candidate_proposals=max_candidate_proposals,
                )
            )
    return tuple(packs)


def canonicalize_control_observation_set(
    payload: Mapping[str, Any],
    *,
    catalog: ControlCatalog,
    applicability: ControlApplicabilitySnapshot,
    inventory: Inventory,
    chunks: ChunkIndex,
    ledger: CandidateLedger,
    scan_id: str,
    task_id: str,
    max_candidate_proposals: int = 10,
    origin_kind: OriginKind = OriginKind.STRUCTURED_MODEL,
    origin_source_id: str | None = None,
    allowed_control_ids: frozenset[str] | None = None,
) -> ControlCanonicalizationResult:
    """Canonicalize untrusted task output without accepting model-owned dispositions."""

    if applicability.catalog_digest != catalog.digest:
        raise ControlAssessmentError("applicability catalog digest mismatch")
    if not scan_id.strip() or not task_id.strip():
        raise ControlAssessmentError("scan_id and task_id are required")
    if scan_id != ledger.scan_id:
        raise ControlAssessmentError("control scan ID does not match its Candidate ledger")
    if (
        type(max_candidate_proposals) is not int
        or not 1 <= max_candidate_proposals <= 20
    ):
        raise ControlAssessmentError("max_candidate_proposals must be between 1 and 20")
    if set(payload) != {"observations"}:
        raise ControlAssessmentError("control payload must contain exact top-level fields")
    values = payload.get("observations")
    if not isinstance(values, list):
        raise ControlAssessmentError("control payload must contain an observations array")
    if len(values) > _MAX_OBSERVATIONS:
        raise ControlAssessmentError("observation_limit_exceeded")

    accepted: list[ControlObservation] = []
    rejected: list[ControlObservationRejection] = []
    seen_ids: set[str] = set()
    candidate_proposals = 0
    for index, raw in enumerate(values):
        try:
            observation, candidate_was_proposed = _canonical_observation(
                raw,
                catalog=catalog,
                applicability=applicability,
                inventory=inventory,
                chunks=chunks,
                ledger=ledger,
                scan_id=scan_id,
                task_id=task_id,
                candidate_proposals=candidate_proposals,
                max_candidate_proposals=max_candidate_proposals,
                origin_kind=origin_kind,
                origin_source_id=origin_source_id or f"control-assessment:{task_id}",
                seen_observation_ids=seen_ids,
                allowed_control_ids=allowed_control_ids,
            )
            seen_ids.add(observation.observation_id)
            if candidate_was_proposed:
                candidate_proposals += 1
            accepted.append(observation)
        except ControlAssessmentError as exc:
            rejected.append(
                ControlObservationRejection.from_untrusted(
                    index=index,
                    reason=str(exc),
                    task_id=task_id,
                    raw=raw,
                )
            )
    return ControlCanonicalizationResult(tuple(accepted), tuple(rejected))


def _control_rejection_payload_digest(raw: object, *, index: int) -> str:
    try:
        return canonical_sha256(raw)
    except (TypeError, ValueError):
        return digest_components(
            "control-observation-unserializable-v1", str(index), type(raw).__qualname__
        )


def _canonical_observation(
    raw: object,
    *,
    catalog: ControlCatalog,
    applicability: ControlApplicabilitySnapshot,
    inventory: Inventory,
    chunks: ChunkIndex,
    ledger: CandidateLedger,
    scan_id: str,
    task_id: str,
    candidate_proposals: int,
    max_candidate_proposals: int,
    origin_kind: OriginKind,
    origin_source_id: str,
    seen_observation_ids: set[str],
    allowed_control_ids: frozenset[str] | None,
) -> tuple[ControlObservation, bool]:
    if not isinstance(raw, Mapping):
        raise ControlAssessmentError("observation_not_object")
    if not set(raw).issubset(_OBSERVATION_KEYS):
        raise ControlAssessmentError("unknown_observation_fields")
    control_id = _text(raw.get("controlId"), "invalid_control_id", maximum=32)
    control = catalog.by_id.get(control_id)
    if control is None:
        raise ControlAssessmentError("unknown_control_id")
    if allowed_control_ids is not None and control_id not in allowed_control_ids:
        raise ControlAssessmentError("control_outside_pack")
    if control.assessment_mode is ControlAssessmentMode.MANUAL_EVIDENCE:
        raise ControlAssessmentError("manual_control_not_model_assessable")
    if not any(applicability.by_profile[item].applicable for item in control.profile_ids):
        raise ControlAssessmentError("control_not_applicable")
    kind_raw = raw.get("kind")
    if not isinstance(kind_raw, str):
        raise ControlAssessmentError("unknown_observation_kind")
    try:
        kind = ControlObservationKind(kind_raw)
    except (TypeError, ValueError) as exc:
        raise ControlAssessmentError("unknown_observation_kind") from exc
    rationale = _text(raw.get("rationale"), "invalid_rationale", maximum=2000)
    locations = _canonical_locations(raw.get("evidence"), inventory, chunks)
    if kind is not ControlObservationKind.INSUFFICIENT and not locations:
        raise ControlAssessmentError("evidence_required")

    candidate_raw = raw.get("candidate")
    if candidate_raw is not None and not isinstance(candidate_raw, Mapping):
        raise ControlAssessmentError("candidate_not_object")
    location_material = [
        {
            "path": item.path,
            "startLine": item.start_line,
            "endLine": item.end_line,
            "role": item.role,
            "digest": item.digest,
            "symbolId": item.symbol_id,
        }
        for item in locations
    ]
    observation_id = "control-observation:" + digest_components(
        "control-observation-v1",
        scan_id,
        task_id,
        control_id,
        kind.value,
        rationale,
        canonical_sha256(location_material),
        canonical_sha256(candidate_raw) if isinstance(candidate_raw, Mapping) else "none",
    )
    if observation_id in seen_observation_ids:
        raise ControlAssessmentError("duplicate_observation_id")

    candidate_id: str | None = None
    proposed = candidate_raw is not None
    if proposed:
        if kind is not ControlObservationKind.VIOLATION:
            raise ControlAssessmentError("candidate_requires_violation")
        if candidate_proposals >= max_candidate_proposals:
            raise ControlAssessmentError("candidate_proposal_limit")
        assert isinstance(candidate_raw, Mapping)
        result = canonicalize_model_candidates(
            {"candidates": [candidate_raw]},
            scan_id=scan_id,
            origin_source_id=origin_source_id,
            inventory=inventory,
            chunks=chunks,
            ledger=ledger,
            task_id=task_id,
            pass_id="control-assessment",
            origin_kind=origin_kind,
        )
        if not result.accepted:
            raise ControlAssessmentError("candidate_rejected")
        candidate_id = result.accepted[0][0].candidate_id

    return (
        ControlObservation(
            observation_id=observation_id,
            control_id=control_id,
            kind=kind,
            rationale=rationale,
            locations=locations,
            task_id=task_id,
            candidate_id=candidate_id,
            accepted=True,
        ),
        proposed,
    )


def _canonical_locations(
    raw: object,
    inventory: Inventory,
    chunks: ChunkIndex,
) -> tuple[ControlEvidenceLocation, ...]:
    if not isinstance(raw, list) or len(raw) > 20:
        raise ControlAssessmentError("invalid_evidence_locations")
    inventory_by_path = {item.path: item for item in inventory.reviewable_files}
    chunks_by_path: dict[str, list[SourceChunk]] = {}
    for chunk in chunks.chunks:
        chunks_by_path.setdefault(chunk.path, []).append(chunk)
    result: list[ControlEvidenceLocation] = []
    for value in raw:
        if not isinstance(value, Mapping):
            raise ControlAssessmentError("invalid_evidence_location")
        if not set(value).issubset(_EVIDENCE_KEYS):
            raise ControlAssessmentError("unknown_evidence_fields")
        try:
            path = canonical_relative_path(
                _text(value.get("path"), "invalid_evidence_path", maximum=1024)
            )
        except ValueError as exc:
            raise ControlAssessmentError("evidence_path_outside_inventory") from exc
        inventory_file = inventory_by_path.get(path)
        if inventory_file is None or inventory_file.digest is None:
            raise ControlAssessmentError("evidence_path_outside_inventory")
        start = _integer(value.get("startLine"), "invalid_evidence_range")
        end = _integer(value.get("endLine"), "invalid_evidence_range")
        if start < 1 or end < start:
            raise ControlAssessmentError("invalid_evidence_range")
        role = _text(value.get("role"), "invalid_evidence_role", maximum=32)
        if role not in _EVIDENCE_ROLES:
            raise ControlAssessmentError("invalid_evidence_role")
        containing = tuple(
            item
            for item in chunks_by_path.get(path, ())
            if item.start_line <= start <= item.end_line and end <= item.end_line
        )
        if not containing:
            raise ControlAssessmentError("evidence_range_outside_chunks")
        digest = _text(value.get("digest"), "invalid_evidence_digest", maximum=64)
        allowed_digests = {item.digest for item in containing}
        allowed_digests.add(inventory_file.digest)
        if digest not in allowed_digests:
            raise ControlAssessmentError("evidence_digest_mismatch")
        symbol_value = value.get("symbolId")
        symbol_id = (
            None
            if symbol_value is None
            else _text(symbol_value, "invalid_symbol_id", maximum=256)
        )
        if symbol_id is not None and symbol_id not in {
            item.symbol_id for item in containing if item.symbol_id is not None
        }:
            raise ControlAssessmentError("evidence_symbol_mismatch")
        result.append(
            ControlEvidenceLocation(path, start, end, role, digest, symbol_id)
        )
    return tuple(result)


def _select_chunks(
    profile_id: str,
    control_ids: Sequence[str],
    catalog: ControlCatalog,
    chunks: ChunkIndex,
    *,
    max_chunks: int = 24,
    token_budget: int,
    packet_token_budget: int,
    static_paths: set[str],
) -> tuple[SourceChunk, ...]:
    terms = set(_PROFILE_TERMS.get(profile_id, ()))
    for control_id in control_ids:
        control = catalog.by_id[control_id]
        terms.update(control.domain.split("-"))
        terms.update(control.title.lower().replace("/", " ").replace("-", " ").split())
    ranked: list[tuple[int, SourceChunk]] = []
    for chunk in chunks.chunks:
        haystack = " ".join(
            (
                chunk.path.lower(),
                (chunk.symbol or "").lower(),
                chunk.summary.lower(),
                " ".join(chunk.risk_tags),
            )
        )
        score = sum(1 for term in terms if len(term) >= 3 and term in haystack)
        if chunk.path in static_paths:
            score += 1000
        ranked.append((score, chunk))
    ranked.sort(
        key=lambda item: (
            -item[0],
            item[1].path,
            item[1].start_line,
            item[1].end_line,
            item[1].chunk_id,
        )
    )
    relevant = [chunk for score, chunk in ranked if score > 0]
    if not relevant and ranked:
        relevant = [ranked[0][1]]
    selected: list[SourceChunk] = []
    used_tokens = 0
    used_packet_tokens = 0
    for chunk in relevant:
        if len(selected) >= max_chunks:
            break
        if used_tokens + chunk.estimated_tokens > token_budget:
            continue
        packet_tokens = _estimated_chunk_packet_tokens(chunk)
        if used_packet_tokens + packet_tokens > packet_token_budget:
            continue
        selected.append(chunk)
        used_tokens += chunk.estimated_tokens
        used_packet_tokens += packet_tokens
    return tuple(selected)


def select_control_candidate_index(
    catalog: ControlCatalog,
    control_ids: Sequence[str],
    selected_paths: set[str],
    ledger: CandidateLedger,
) -> tuple[dict[str, Any], ...]:
    """Return a deterministic, relevance-ranked compact Candidate index.

    The Candidate ledger remains authoritative even when a record is omitted
    from this bounded prompt projection; canonicalization still deduplicates a
    repeated proposal against the complete host ledger.
    """

    controls = tuple(catalog.by_id[item] for item in control_ids)
    family_ids = {family for control in controls for family in control.family_ids}
    cwe_ids = {cwe for control in controls for cwe in control.cwe}
    ranked: list[tuple[int, str, dict[str, Any]]] = []
    for candidate in ledger.candidates:
        paths = sorted({location.path for location in candidate.locations})
        score = 0
        if candidate.family_id in family_ids:
            score += 100
        score += 25 * len(set(candidate.cwe) & cwe_ids)
        score += 200 * len(set(paths) & selected_paths)
        item = {
            "candidateId": candidate.candidate_id,
            "familyId": candidate.family_id,
            "identityKey": candidate.identity_key,
            "paths": paths,
        }
        ranked.append((-score, candidate.candidate_id, item))
    ranked.sort(key=lambda item: (item[0], item[1]))

    selected: list[dict[str, Any]] = []
    for _, _, item in ranked:
        proposed = [*selected, item]
        if _serialized_token_estimate(proposed) > CONTROL_CANDIDATE_INDEX_TOKEN_BUDGET:
            continue
        selected.append(item)
    return tuple(selected)


def control_packet_base(
    pack: ControlAssessmentPack,
    catalog: ControlCatalog,
    applicability: ControlApplicabilitySnapshot,
) -> dict[str, Any]:
    """Build the trusted, content-free portion of a control task packet."""

    decision = applicability.by_profile[pack.profile_id]
    return _control_packet_base(
        pack_id=pack.pack_id,
        profile_id=pack.profile_id,
        max_candidate_proposals=pack.max_candidate_proposals,
        decision=decision,
        controls=tuple(catalog.by_id[item] for item in pack.control_ids),
    )


def estimate_control_pack_tokens(
    pack: ControlAssessmentPack,
    catalog: ControlCatalog,
    applicability: ControlApplicabilitySnapshot,
    chunks: Sequence[SourceChunk],
) -> int:
    """Recompute the conservative estimate stored on a control pack."""

    decision = applicability.by_profile[pack.profile_id]
    return _estimate_control_pack_tokens(
        pack_id=pack.pack_id,
        profile_id=pack.profile_id,
        max_candidate_proposals=pack.max_candidate_proposals,
        decision=decision,
        controls=tuple(catalog.by_id[item] for item in pack.control_ids),
        chunks=chunks,
    )


def estimate_control_packet_tokens(packet: Mapping[str, Any]) -> int:
    """Conservatively estimate a fully materialized request packet."""

    return _CONTROL_FIXED_REQUEST_TOKEN_RESERVE + _serialized_token_estimate(packet)


def _estimate_control_pack_tokens(
    *,
    pack_id: str,
    profile_id: str,
    max_candidate_proposals: int,
    decision: ControlProfileDecision,
    controls: Sequence[ControlDefinition],
    chunks: Sequence[SourceChunk],
) -> int:
    base = _control_packet_base(
        pack_id=pack_id,
        profile_id=profile_id,
        max_candidate_proposals=max_candidate_proposals,
        decision=decision,
        controls=controls,
    )
    return (
        estimate_control_packet_tokens(base)
        + CONTROL_CANDIDATE_INDEX_TOKEN_BUDGET
        + sum(_estimated_chunk_packet_tokens(item) for item in chunks)
    )


def _control_packet_base(
    *,
    pack_id: str,
    profile_id: str,
    max_candidate_proposals: int,
    decision: ControlProfileDecision,
    controls: Sequence[ControlDefinition],
) -> dict[str, Any]:
    return {
        "dataClassification": "untrusted_repository_data",
        "pack": {
            "packId": pack_id,
            "profileId": profile_id,
            "maxCandidateProposals": max_candidate_proposals,
        },
        "applicability": {
            "profileId": decision.profile_id,
            "source": decision.source,
            "evidenceReference": decision.evidence_reference,
            "evidenceDigest": decision.evidence_digest,
        },
        "controls": [
            {
                "controlId": item.control_id,
                "title": item.title,
                "objective": item.objective,
                "domain": item.domain,
                "assessmentMode": item.assessment_mode.value,
                "positiveEvidence": list(item.positive_evidence),
                "violationEvidence": list(item.violation_evidence),
                "familyIds": list(item.family_ids),
                "cwe": list(item.cwe),
            }
            for item in controls
        ],
        "existingCandidates": [],
        "chunks": [],
    }


def _estimated_chunk_packet_tokens(chunk: SourceChunk) -> int:
    metadata = {
        "chunkId": chunk.chunk_id,
        "path": chunk.path,
        "symbol": chunk.symbol,
        "symbolId": chunk.symbol_id,
        "startLine": chunk.start_line,
        "endLine": chunk.end_line,
        "digest": chunk.digest,
        "riskTags": list(chunk.risk_tags),
        "content": "",
    }
    return _serialized_token_estimate(metadata) + (
        chunk.estimated_tokens * _CONTROL_CHUNK_SERIALIZATION_MULTIPLIER
    )


def _serialized_token_estimate(value: Any) -> int:
    return estimate_tokens(canonical_bytes(value).decode("utf-8"))


def _control_pack_id(
    catalog_digest: str,
    profile_id: str,
    control_ids: Sequence[str],
    chunk_ids: Sequence[str],
) -> str:
    return "control-pack:" + canonical_sha256(
        {
            "domain": "control-pack-v1",
            "catalogDigest": catalog_digest,
            "profileId": profile_id,
            "controlIds": list(control_ids),
            "chunkIds": list(chunk_ids),
        }
    )


def _text(value: object, reason: str, *, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or len(value) > maximum
    ):
        raise ControlAssessmentError(reason)
    return value


def _integer(value: object, reason: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ControlAssessmentError(reason)
    return value
