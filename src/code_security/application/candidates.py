from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from code_security.adapters.chunks import ChunkIndex, Symbol
from code_security.adapters.inventory import Inventory
from code_security.domain import (
    CandidateObservation,
    DomainError,
    IdentityStrength,
    OriginKind,
    StrongCandidateIdentity,
    WeakCandidateIdentity,
    candidate_identity_key,
    canonical_family_id,
    canonical_relative_path,
    digest_components,
    finding_fingerprint,
    require_sha256,
)
from code_security.domain.identity import CONTROL_KINDS, SINK_KINDS, SOURCE_BOUNDARY_KINDS


class CandidateError(ValueError):
    """A model/static candidate failed deterministic host validation."""


class CandidateLimitReached(CandidateError):
    """The host-owned per-scan candidate ledger reached its configured cap."""

    code = "candidate_limit_reached"

    def __init__(self) -> None:
        super().__init__(self.code)


# Frozen by candidate-set-v1.schema.json. Capacity planning uses this host-owned
# upper bound rather than assuming the model will return a typical-sized batch.
CANDIDATE_SET_MAX_ITEMS = 100


class ValidationDisposition(StrEnum):
    REPORTABLE = "reportable"
    SUPPRESSED = "suppressed"
    NOT_APPLICABLE = "not_applicable"
    DEFERRED = "deferred"


class AttackDecision(StrEnum):
    REPORTABLE = "reportable"
    IGNORE = "ignore"
    DEFERRED = "deferred"


EVIDENCE_ROLES = frozenset({"entrypoint", "source", "root_control", "sink", "evidence"})
SEVERITIES = frozenset({"low", "medium", "high", "critical"})


@dataclass(frozen=True, slots=True)
class CandidateLocation:
    path: str
    start_line: int
    end_line: int
    role: str
    description: str
    content_digest: str
    symbol_id: str | None = None
    symbol: str | None = None


@dataclass(frozen=True, slots=True)
class CandidateValidation:
    disposition: ValidationDisposition
    confidence: float
    rationale: str
    counterevidence: tuple[str, ...] = ()
    missing_evidence: tuple[str, ...] = ()
    model_call_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "disposition", ValidationDisposition(self.disposition))
        if not 0 <= self.confidence <= 1:
            raise CandidateError("validation confidence must be in [0, 1]")
        if not self.rationale.strip():
            raise CandidateError("validation rationale is required")


@dataclass(frozen=True, slots=True)
class CandidateAttackPath:
    decision: AttackDecision
    reachability: str
    dataflow: tuple[str, ...]
    severity: str
    rationale: str
    change_conditions: tuple[str, ...] = ()
    model_call_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "decision", AttackDecision(self.decision))
        if self.reachability not in {"reachable", "conditional", "unreachable", "unknown"}:
            raise CandidateError("invalid attack-path reachability")
        if self.severity not in SEVERITIES:
            raise CandidateError("invalid attack-path severity")
        if not self.dataflow:
            raise CandidateError("attack path requires at least one dataflow step")
        if not self.rationale.strip():
            raise CandidateError("attack-path rationale is required")


@dataclass(slots=True)
class CandidateRecord:
    candidate_id: str
    identity: StrongCandidateIdentity | WeakCandidateIdentity
    identity_key: str
    title: str
    family_id: str
    cwe: tuple[str, ...]
    source_boundary_kind: str
    control_kind: str
    sink_kind: str
    instance_discriminator: str
    attacker_input: str
    broken_control: str | None
    impact: str
    locations: tuple[CandidateLocation, ...]
    observations: list[CandidateObservation] = field(default_factory=list)
    validation: CandidateValidation | None = None
    attack_path: CandidateAttackPath | None = None

    @property
    def identity_strength(self) -> IdentityStrength:
        return self.identity.strength

    @property
    def is_reportable(self) -> bool:
        return (
            self.validation is not None
            and self.validation.disposition is ValidationDisposition.REPORTABLE
            and self.attack_path is not None
            and self.attack_path.decision is AttackDecision.REPORTABLE
            and isinstance(self.identity, StrongCandidateIdentity)
        )

    def finding_payload(self, scan_id: str) -> dict[str, Any]:
        if not self.is_reportable or not isinstance(self.identity, StrongCandidateIdentity):
            raise CandidateError("only a strong, validated attack path can become a finding")
        assert self.validation is not None
        assert self.attack_path is not None
        fingerprint = finding_fingerprint(self.identity)
        return {
            "findingId": f"finding_{fingerprint.rsplit(':', 1)[-1][:24]}",
            "occurrenceId": (
                "occurrence_"
                f"{digest_components('occurrence-v1', scan_id, self.candidate_id)[:24]}"
            ),
            "fingerprint": fingerprint,
            "title": self.title,
            "familyId": self.family_id,
            "severity": self.attack_path.severity,
            "confidence": self.validation.confidence,
            "summary": self.impact,
            "locations": [
                {
                    "path": item.path,
                    "startLine": item.start_line,
                    "endLine": item.end_line,
                    "role": item.role,
                    "digest": item.content_digest,
                    "symbolId": item.symbol_id,
                }
                for item in self.locations
            ],
            "attackPath": {
                "reachability": self.attack_path.reachability,
                "dataflow": list(self.attack_path.dataflow),
                "rationale": self.attack_path.rationale,
                "changeConditions": list(self.attack_path.change_conditions),
            },
        }


@dataclass(frozen=True, slots=True)
class CanonicalizationRejection:
    index: int
    reason: str


@dataclass(frozen=True, slots=True)
class CanonicalizationResult:
    accepted: tuple[tuple[CandidateRecord, bool], ...]
    rejected: tuple[CanonicalizationRejection, ...]


class CandidateLedger:
    """Scan-local, host-owned candidate and provenance ledger."""

    def __init__(self, scan_id: str, *, max_candidates: int | None = None) -> None:
        if not scan_id.strip():
            raise CandidateError("scan_id is required")
        if max_candidates is not None and (
            isinstance(max_candidates, bool)
            or not isinstance(max_candidates, int)
            or max_candidates <= 0
        ):
            raise CandidateError("max_candidates must be a positive integer or None")
        self.scan_id = scan_id
        self.max_candidates = max_candidates
        self._by_key: dict[str, CandidateRecord] = {}
        self._by_id: dict[str, CandidateRecord] = {}

    @property
    def candidates(self) -> tuple[CandidateRecord, ...]:
        return tuple(sorted(self._by_id.values(), key=lambda item: item.candidate_id))

    def add(self, candidate: CandidateRecord, observation: CandidateObservation) -> bool:
        existing = self._by_key.get(candidate.identity_key)
        if existing is not None:
            if observation not in existing.observations:
                existing.observations.append(observation)
            return False
        if self.max_candidates is not None and len(self._by_id) >= self.max_candidates:
            raise CandidateLimitReached()
        candidate.observations.append(observation)
        self._by_key[candidate.identity_key] = candidate
        self._by_id[candidate.candidate_id] = candidate
        return True

    def get(self, candidate_id: str) -> CandidateRecord:
        try:
            return self._by_id[candidate_id]
        except KeyError as exc:
            raise CandidateError(f"unknown candidate: {candidate_id}") from exc

    def apply_validation(self, candidate_id: str, validation: CandidateValidation) -> None:
        candidate = self.get(candidate_id)
        if candidate.validation is not None:
            raise CandidateError(f"candidate already has a validation: {candidate_id}")
        candidate.validation = validation

    def apply_attack_path(self, candidate_id: str, attack_path: CandidateAttackPath) -> None:
        candidate = self.get(candidate_id)
        if candidate.validation is None:
            raise CandidateError("attack path cannot precede validation")
        if candidate.validation.disposition is not ValidationDisposition.REPORTABLE:
            raise CandidateError("only reportable candidates accept attack paths")
        if candidate.attack_path is not None:
            raise CandidateError(f"candidate already has an attack path: {candidate_id}")
        candidate.attack_path = attack_path

    def promote_identity(
        self, candidate_id: str, identity: StrongCandidateIdentity
    ) -> CandidateRecord:
        candidate = self.get(candidate_id)
        old_key = candidate.identity_key
        new_key = identity.stable_key
        duplicate = self._by_key.get(new_key)
        if duplicate is not None and duplicate is not candidate:
            for observation in candidate.observations:
                if observation not in duplicate.observations:
                    duplicate.observations.append(observation)
            self._by_key.pop(old_key)
            self._by_id.pop(candidate_id)
            return duplicate
        self._by_key.pop(old_key)
        candidate.identity = identity
        candidate.identity_key = new_key
        self._by_key[new_key] = candidate
        return candidate

    def defer_incomplete(self, reason: str) -> None:
        for candidate in self.candidates:
            if candidate.validation is None:
                candidate.validation = CandidateValidation(
                    ValidationDisposition.DEFERRED,
                    0.0,
                    reason,
                    missing_evidence=(reason,),
                )
            if (
                candidate.validation.disposition is ValidationDisposition.REPORTABLE
                and candidate.attack_path is None
            ):
                candidate.validation = CandidateValidation(
                    ValidationDisposition.DEFERRED,
                    candidate.validation.confidence,
                    f"{candidate.validation.rationale}; deferred: {reason}",
                    candidate.validation.counterevidence,
                    (*candidate.validation.missing_evidence, reason),
                    candidate.validation.model_call_id,
                )

    def defer_weak_reportable(self) -> None:
        for candidate in self.candidates:
            if (
                candidate.identity_strength is IdentityStrength.WEAK
                and candidate.validation is not None
                and candidate.validation.disposition is ValidationDisposition.REPORTABLE
            ):
                candidate.validation = CandidateValidation(
                    ValidationDisposition.DEFERRED,
                    candidate.validation.confidence,
                    (
                        f"{candidate.validation.rationale}; deferred because the host "
                        "could not establish a strong identity"
                    ),
                    candidate.validation.counterevidence,
                    (*candidate.validation.missing_evidence, "strong_identity_required"),
                    candidate.validation.model_call_id,
                )


def canonicalize_model_candidates(
    payload: Mapping[str, Any],
    *,
    scan_id: str,
    origin_source_id: str,
    inventory: Inventory,
    chunks: ChunkIndex,
    ledger: CandidateLedger,
    task_id: str | None = None,
    pass_id: str | None = None,
    origin_kind: OriginKind = OriginKind.STRUCTURED_MODEL,
) -> CanonicalizationResult:
    raw_items = payload.get("candidates")
    if not isinstance(raw_items, list):
        raise CandidateError("candidate payload must contain an array")
    accepted: list[tuple[CandidateRecord, bool]] = []
    rejected: list[CanonicalizationRejection] = []
    for index, raw in enumerate(raw_items):
        try:
            if not isinstance(raw, Mapping):
                raise CandidateError("candidate must be an object")
            candidate, observation = _canonical_candidate(
                raw,
                scan_id=scan_id,
                origin_source_id=origin_source_id,
                inventory=inventory,
                chunks=chunks,
                task_id=task_id,
                pass_id=pass_id,
                origin_kind=origin_kind,
            )
            is_new = ledger.add(candidate, observation)
            accepted.append((ledger.get(candidate.candidate_id), is_new))
        except CandidateLimitReached:
            raise
        except (CandidateError, DomainError, TypeError, ValueError) as exc:
            rejected.append(CanonicalizationRejection(index, str(exc)))
    return CanonicalizationResult(tuple(accepted), tuple(rejected))


def apply_validation_payload(payload: Mapping[str, Any], ledger: CandidateLedger) -> None:
    values = payload.get("validations")
    if not isinstance(values, list):
        raise CandidateError("validation payload must contain an array")
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, Mapping):
            raise CandidateError("validation must be an object")
        candidate_id = _required_text(raw, "candidateId")
        if candidate_id in seen:
            raise CandidateError(f"duplicate validation: {candidate_id}")
        seen.add(candidate_id)
        ledger.apply_validation(
            candidate_id,
            CandidateValidation(
                disposition=ValidationDisposition(_required_text(raw, "disposition")),
                confidence=_required_float(raw, "confidence"),
                rationale=_required_text(raw, "rationale"),
                counterevidence=_text_array(raw, "counterevidence"),
                missing_evidence=_text_array(raw, "missingEvidence"),
            ),
        )


def apply_attack_path_payload(payload: Mapping[str, Any], ledger: CandidateLedger) -> None:
    values = payload.get("attackPaths")
    if not isinstance(values, list):
        raise CandidateError("attack-path payload must contain an array")
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, Mapping):
            raise CandidateError("attack path must be an object")
        candidate_id = _required_text(raw, "candidateId")
        if candidate_id in seen:
            raise CandidateError(f"duplicate attack path: {candidate_id}")
        seen.add(candidate_id)
        ledger.apply_attack_path(
            candidate_id,
            CandidateAttackPath(
                decision=AttackDecision(_required_text(raw, "decision")),
                reachability=_required_text(raw, "reachability"),
                dataflow=_text_array(raw, "dataflow"),
                severity=_required_text(raw, "severity"),
                rationale=_required_text(raw, "rationale"),
                change_conditions=_text_array(raw, "changeConditions"),
            ),
        )


def _canonical_candidate(
    raw: Mapping[str, Any],
    *,
    scan_id: str,
    origin_source_id: str,
    inventory: Inventory,
    chunks: ChunkIndex,
    task_id: str | None,
    pass_id: str | None,
    origin_kind: OriginKind,
) -> tuple[CandidateRecord, CandidateObservation]:
    family_id = canonical_family_id(_required_text(raw, "familyId"))
    source_kind = _taxonomy(raw, "sourceBoundaryKind", SOURCE_BOUNDARY_KINDS)
    control_kind = _taxonomy(raw, "controlKind", CONTROL_KINDS)
    sink_kind = _taxonomy(raw, "sinkKind", SINK_KINDS)
    instance = _required_text(raw, "instanceDiscriminator")
    locations = _canonical_locations(raw.get("evidence"), inventory, chunks)
    primary = _primary_location(locations)
    anchor = digest_components(
        "evidence-anchor-v1",
        *(f"{item.path}:{item.role}:{item.content_digest}" for item in locations),
    )
    resolved_symbol = primary.symbol_id
    if (
        resolved_symbol is not None
        and source_kind != "unknown"
        and control_kind != "unknown"
        and sink_kind != "unknown"
    ):
        identity: StrongCandidateIdentity | WeakCandidateIdentity = StrongCandidateIdentity(
            family_id,
            resolved_symbol,
            source_kind,
            control_kind,
            sink_kind,
            instance,
        )
    else:
        identity = WeakCandidateIdentity(
            origin_kind,
            origin_source_id,
            family_id,
            primary.path,
            anchor,
            instance,
        )
    identity_key = candidate_identity_key(identity, scan_id=scan_id)
    candidate_id = f"candidate_{digest_components('candidate-id-v1', identity_key)[:24]}"
    cwe_value = raw.get("cwe")
    if not isinstance(cwe_value, list) or any(
        not isinstance(item, str) or not re.fullmatch(r"CWE-[0-9]+", item)
        for item in cwe_value
    ):
        raise CandidateError("cwe must be an array of CWE identifiers")
    candidate = CandidateRecord(
        candidate_id=candidate_id,
        identity=identity,
        identity_key=identity_key,
        title=_required_text(raw, "title"),
        family_id=family_id,
        cwe=tuple(sorted(set(cwe_value))),
        source_boundary_kind=source_kind,
        control_kind=control_kind,
        sink_kind=sink_kind,
        instance_discriminator=instance,
        attacker_input=_required_text(raw, "attackerInput"),
        broken_control=_optional_text(raw, "brokenControl"),
        impact=_required_text(raw, "impact"),
        locations=locations,
    )
    observation = CandidateObservation(
        origin_kind,
        origin_source_id,
        anchor,
        task_id=task_id,
        pass_id=pass_id,
    )
    return candidate, observation


def _canonical_locations(
    raw: Any, inventory: Inventory, chunks: ChunkIndex
) -> tuple[CandidateLocation, ...]:
    if not isinstance(raw, list) or not raw:
        raise CandidateError("candidate evidence must be a non-empty array")
    inventory_by_path = {item.path: item for item in inventory.files}
    symbols_by_path = chunks.symbols_by_path()
    result: list[CandidateLocation] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise CandidateError("evidence location must be an object")
        path = canonical_relative_path(_required_text(item, "path"))
        file_item = inventory_by_path.get(path)
        if file_item is None or file_item.digest is None:
            raise CandidateError(f"evidence path is outside the review inventory: {path}")
        start = _required_int(item, "startLine")
        end = _required_int(item, "endLine")
        if start < 1 or end < start:
            raise CandidateError(f"invalid evidence range: {path}:{start}-{end}")
        role = _required_text(item, "role")
        if role not in EVIDENCE_ROLES:
            raise CandidateError(f"invalid evidence role: {role}")
        requested_symbol = _optional_text(item, "symbol")
        symbol = _resolve_symbol(symbols_by_path.get(path, ()), start, end, requested_symbol)
        digest = digest_components(
            "location-v1", path, str(start), str(end), role, require_sha256(file_item.digest)
        )
        result.append(
            CandidateLocation(
                path,
                start,
                end,
                role,
                _required_text(item, "description"),
                digest,
                symbol.symbol_id if symbol else None,
                symbol.qualified_name if symbol else requested_symbol,
            )
        )
    return tuple(result)


def _resolve_symbol(
    symbols: Iterable[Symbol], start: int, end: int, requested: str | None
) -> Symbol | None:
    matches = [
        item
        for item in symbols
        if item.start_line <= start <= item.end_line
        and end <= item.end_line
        and requested in {None, item.qualified_name, item.symbol_id}
    ]
    return min(matches, key=lambda item: item.end_line - item.start_line) if matches else None


def _primary_location(locations: tuple[CandidateLocation, ...]) -> CandidateLocation:
    priority = {"sink": 0, "root_control": 1, "source": 2, "entrypoint": 3, "evidence": 4}
    return min(locations, key=lambda item: (priority[item.role], item.path, item.start_line))


def _taxonomy(raw: Mapping[str, Any], key: str, allowed: frozenset[str]) -> str:
    value = _required_text(raw, key).strip().lower()
    if value not in allowed:
        raise CandidateError(f"unknown {key}: {value}")
    return value


def _required_text(raw: Mapping[str, Any], key: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise CandidateError(f"{key} must be non-empty text")
    return value.strip()


def _optional_text(raw: Mapping[str, Any], key: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise CandidateError(f"{key} must be non-empty text or null")
    return value.strip()


def _required_int(raw: Mapping[str, Any], key: str) -> int:
    value = raw.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise CandidateError(f"{key} must be an integer")
    return value


def _required_float(raw: Mapping[str, Any], key: str) -> float:
    value = raw.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CandidateError(f"{key} must be a number")
    return float(value)


def _text_array(raw: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = raw.get(key)
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise CandidateError(f"{key} must be an array of non-empty text")
    return tuple(item.strip() for item in value)
