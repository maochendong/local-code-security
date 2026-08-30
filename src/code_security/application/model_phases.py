from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from code_security.adapters.chunks import ChunkIndex, ReviewBatch, chunk_content
from code_security.adapters.inventory import Inventory
from code_security.adapters.model import (
    CancellationToken,
    ModelCallObserver,
    ModelResult,
    StructuredTask,
)
from code_security.application.candidates import (
    CandidateError,
    CandidateLedger,
    CandidateRecord,
    ValidationDisposition,
    apply_attack_path_payload,
    apply_validation_payload,
    canonicalize_model_candidates,
)
from code_security.application.discovery import (
    DiscoveryBatchResult,
    DiscoveryPassError,
)
from code_security.config import ModelProfile
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.registry import SchemaRegistry
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import DeepFocus, OriginKind


class PhaseRunnerError(DiscoveryPassError):
    """A structured phase violated a host-owned completeness invariant."""


class StructuredBackend(Protocol):
    async def execute(
        self,
        task: StructuredTask,
        cancellation: CancellationToken | None = None,
        observer: ModelCallObserver | None = None,
    ) -> ModelResult: ...


class PhaseRoutingBackend:
    """Routes each structured task to the backend configured for its phase."""

    def __init__(self, backends: Mapping[str, StructuredBackend]) -> None:
        self._backends = dict(backends)

    async def execute(
        self,
        task: StructuredTask,
        cancellation: CancellationToken | None = None,
        observer: ModelCallObserver | None = None,
    ) -> ModelResult:
        try:
            backend = self._backends[task.phase]
        except KeyError:
            raise PhaseRunnerError(
                f"no backend configured for phase {task.phase!r}"
            ) from None
        return await backend.execute(task, cancellation, observer)


class StructuredPhaseRunner:
    """Creates independent, versioned structured calls for shared scan phases."""

    def __init__(
        self,
        backend: StructuredBackend,
        profile: ModelProfile,
        *,
        schemas: SchemaRegistry | None = None,
        resources: ResourceRegistry | None = None,
        observer: ModelCallObserver | None = None,
        origin_labels: Mapping[str, str] | None = None,
        phase_profile_digests: Mapping[str, str] | None = None,
    ) -> None:
        self.backend = backend
        self.profile = profile
        self.schemas = schemas or SchemaRegistry()
        self.resources = resources or ResourceRegistry()
        self.observer = observer
        profile_material = canonical_bytes(profile.public_dict())
        self.profile_digest = hashlib.sha256(profile_material).hexdigest()
        self._origin_labels = dict(origin_labels or {})
        self._phase_profile_digests = dict(phase_profile_digests or {})

    async def threat_model(
        self,
        inventory: Inventory,
        chunks: ChunkIndex,
        cancellation: CancellationToken,
    ) -> Mapping[str, Any]:
        packet = {
            "dataClassification": "untrusted_repository_data",
            "targetId": inventory.target_id,
            "snapshotDigest": inventory.snapshot_digest,
            "inventory": [
                {
                    "path": item.path,
                    "language": item.language,
                    "size": item.size,
                    "disposition": item.disposition,
                    "reason": item.reason,
                }
                for item in inventory.files
            ],
            "semanticSummary": [
                {
                    "path": item.path,
                    "kind": item.kind,
                    "symbol": item.symbol,
                    "summary": item.summary,
                    "riskTags": list(item.risk_tags),
                    "digest": item.digest,
                }
                for item in chunks.chunks
            ],
        }
        result = await self._call("threat_model", "threat-model-v1", packet, cancellation)
        return result.payload

    async def discover(
        self,
        *,
        scan_id: str,
        inventory: Inventory,
        chunks: ChunkIndex,
        batch: ReviewBatch,
        snapshot_root: Path,
        threat_model: Mapping[str, Any],
        ledger: CandidateLedger,
        cancellation: CancellationToken,
        task_id: str,
        pass_id: str = "standard-pass-1",
        pass_index: int = 1,
        focus: DeepFocus | None = None,
    ) -> DiscoveryBatchResult:
        packet = {
            "dataClassification": "untrusted_repository_data",
            "scanId": scan_id,
            "batchId": batch.batch_id,
            "threatModel": dict(threat_model),
            "discoveryPass": {
                "passId": pass_id,
                "passIndex": pass_index,
                "focusId": focus.focus_id if focus else None,
                "surfaceIds": (
                    [surface.value for surface in focus.surface_ids] if focus else []
                ),
            },
            "existingCandidates": [
                {
                    "candidateId": item.candidate_id,
                    "familyId": item.family_id,
                    "identityKey": item.identity_key,
                    "paths": sorted({location.path for location in item.locations}),
                }
                for item in ledger.candidates
            ],
            "chunks": [
                {
                    "path": item.path,
                    "symbol": item.symbol,
                    "symbolId": item.symbol_id,
                    "startLine": item.start_line,
                    "endLine": item.end_line,
                    "digest": item.digest,
                    "content": chunk_content(snapshot_root, item),
                }
                for item in batch.chunks
            ],
        }
        result = await self._call("discovery", "candidate-set-v1", packet, cancellation)
        try:
            canonicalized = canonicalize_model_candidates(
                result.payload,
                scan_id=scan_id,
                origin_source_id=self.origin_source_id("discovery"),
                inventory=inventory,
                chunks=chunks,
                ledger=ledger,
                task_id=task_id,
                pass_id=pass_id,
                origin_kind=(
                    OriginKind.LOCAL_AGENT
                    if self._origin_labels.get("discovery") == "agent"
                    else OriginKind.STRUCTURED_MODEL
                ),
            )
        except CandidateError as exc:
            raise PhaseRunnerError(str(exc)) from exc
        return DiscoveryBatchResult(
            new_candidates=sum(is_new for _, is_new in canonicalized.accepted),
            duplicate_candidates=sum(
                not is_new for _, is_new in canonicalized.accepted
            ),
            rejected_candidates=len(canonicalized.rejected),
        )

    async def validate(
        self,
        ledger: CandidateLedger,
        snapshot_root: Path,
        cancellation: CancellationToken,
    ) -> tuple[ModelResult, ...]:
        pending = [item for item in ledger.candidates if item.validation is None]
        results: list[ModelResult] = []
        for group in _candidate_groups(pending):
            packet = {
                "dataClassification": "untrusted_repository_data",
                "candidates": [_candidate_packet(item, snapshot_root) for item in group],
            }
            result = await self._call("validation", "validation-set-v1", packet, cancellation)
            returned = _ids(result.payload, "validations")
            expected = {item.candidate_id for item in group}
            if returned != expected:
                raise PhaseRunnerError("validation result does not cover its exact candidate batch")
            apply_validation_payload(result.payload, ledger)
            results.append(result)
        return tuple(results)

    async def attack_paths(
        self,
        ledger: CandidateLedger,
        snapshot_root: Path,
        cancellation: CancellationToken,
    ) -> tuple[ModelResult, ...]:
        pending = [
            item
            for item in ledger.candidates
            if item.validation is not None
            and item.validation.disposition is ValidationDisposition.REPORTABLE
            and item.attack_path is None
        ]
        results: list[ModelResult] = []
        for group in _candidate_groups(pending):
            packet = {
                "dataClassification": "untrusted_repository_data",
                "candidates": [_candidate_packet(item, snapshot_root) for item in group],
            }
            result = await self._call(
                "attack_path", "attack-path-set-v1", packet, cancellation
            )
            returned = _ids(result.payload, "attackPaths")
            expected = {item.candidate_id for item in group}
            if returned != expected:
                raise PhaseRunnerError(
                    "attack-path result does not cover its exact candidate batch"
                )
            apply_attack_path_payload(result.payload, ledger)
            results.append(result)
        return tuple(results)

    def origin_source_id(self, phase: str) -> str:
        prompt = self.resources.prompt(phase).sha256
        label = self._origin_labels.get(phase, "structured")
        digest = self._phase_profile_digests.get(phase, self.profile_digest)
        return f"{label}:{digest}:{prompt}:{phase}-v1"

    async def _call(
        self,
        phase: str,
        schema_name: str,
        packet: Mapping[str, Any],
        cancellation: CancellationToken,
    ) -> ModelResult:
        phase_prompt = self.resources.prompt(phase).text
        user_prompt = f"{phase_prompt}\n\nINPUT_ENVELOPE_JSON:\n{_json(packet)}"
        task = StructuredTask(
            phase=phase,
            schema_name=schema_name,
            schema=self.schemas.schema(schema_name),
            system_prompt=self.resources.prompt("system").text,
            user_prompt=user_prompt,
            packet=packet,
        )
        return await self.backend.execute(task, cancellation, self.observer)


def _candidate_packet(candidate: CandidateRecord, snapshot_root: Path) -> dict[str, Any]:
    return {
        "candidateId": candidate.candidate_id,
        "title": candidate.title,
        "familyId": candidate.family_id,
        "cwe": list(candidate.cwe),
        "sourceBoundaryKind": candidate.source_boundary_kind,
        "controlKind": candidate.control_kind,
        "sinkKind": candidate.sink_kind,
        "attackerInput": candidate.attacker_input,
        "brokenControl": candidate.broken_control,
        "impact": candidate.impact,
        "identityStrength": candidate.identity_strength.value,
        "evidence": [
            {
                "path": item.path,
                "startLine": item.start_line,
                "endLine": item.end_line,
                "role": item.role,
                "description": item.description,
                "contentDigest": item.content_digest,
                "content": _location_content(
                    snapshot_root, item.path, item.start_line, item.end_line
                ),
            }
            for item in candidate.locations
        ],
        "validation": (
            {
                "disposition": candidate.validation.disposition.value,
                "confidence": candidate.validation.confidence,
                "rationale": candidate.validation.rationale,
                "counterevidence": list(candidate.validation.counterevidence),
                "missingEvidence": list(candidate.validation.missing_evidence),
            }
            if candidate.validation
            else None
        ),
    }


def _location_content(root: Path, path: str, start: int, end: int) -> str:
    source = root / path
    if source.is_symlink() or not source.is_file():
        raise PhaseRunnerError(f"evidence source is unavailable: {path}")
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    return "".join(lines[start - 1 : end])


def _candidate_groups(
    candidates: Sequence[CandidateRecord], *, approximate_character_budget: int = 80_000
) -> tuple[tuple[CandidateRecord, ...], ...]:
    groups: list[tuple[CandidateRecord, ...]] = []
    current: list[CandidateRecord] = []
    characters = 0
    for candidate in candidates:
        estimate = sum(
            max(1, location.end_line - location.start_line + 1) * 100
            for location in candidate.locations
        ) + 2_000
        if current and characters + estimate > approximate_character_budget:
            groups.append(tuple(current))
            current = []
            characters = 0
        current.append(candidate)
        characters += estimate
    if current:
        groups.append(tuple(current))
    return tuple(groups)


def _ids(payload: Mapping[str, Any], key: str) -> set[str]:
    values = payload.get(key)
    if not isinstance(values, list):
        raise PhaseRunnerError(f"structured result lacks {key}")
    result: set[str] = set()
    for item in values:
        if not isinstance(item, Mapping) or not isinstance(item.get("candidateId"), str):
            raise PhaseRunnerError(f"{key} item lacks candidateId")
        candidate_id = str(item["candidateId"])
        if candidate_id in result:
            raise PhaseRunnerError(f"{key} contains a duplicate candidateId")
        result.add(candidate_id)
    return result


def _json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
