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
from code_security.application.control_assessment import (
    ControlAssessmentBatchResult,
    ControlAssessmentPack,
    _control_pack_id,
    canonicalize_control_observation_set,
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
from code_security.domain.controls import (
    ControlApplicabilitySnapshot,
    ControlAssessmentMode,
    ControlCatalog,
)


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
    ) -> ControlAssessmentBatchResult:
        """Run one control pack through the discovery backend and strict control Schema."""

        if applicability.catalog_digest != catalog.digest:
            raise PhaseRunnerError("control applicability catalog digest mismatch")
        if (
            not pack.control_ids
            or len(pack.control_ids) > 12
            or pack.control_ids != tuple(sorted(pack.control_ids))
            or len(pack.control_ids) != len(set(pack.control_ids))
        ):
            raise PhaseRunnerError("control pack Control IDs must be sorted, unique, and bounded")
        if (
            pack.chunk_ids != tuple(sorted(pack.chunk_ids))
            or len(pack.chunk_ids) != len(set(pack.chunk_ids))
        ):
            raise PhaseRunnerError("control pack chunk IDs must be sorted and unique")
        chunk_by_id = {item.chunk_id: item for item in chunks.chunks}
        try:
            selected_chunks = tuple(chunk_by_id[chunk_id] for chunk_id in pack.chunk_ids)
        except KeyError as exc:
            raise PhaseRunnerError(
                f"control pack references an unknown chunk: {exc.args[0]}"
            ) from exc
        try:
            controls = tuple(catalog.by_id[control_id] for control_id in pack.control_ids)
        except KeyError as exc:
            raise PhaseRunnerError(
                f"control pack references an unknown Control ID: {exc.args[0]}"
            ) from exc
        if any(
            item.assessment_mode is ControlAssessmentMode.MANUAL_EVIDENCE
            or pack.profile_id not in item.profile_ids
            for item in controls
        ):
            raise PhaseRunnerError("control pack contains a control outside its automatic profile")
        expected_pack_id = _control_pack_id(
            catalog.digest,
            pack.profile_id,
            pack.control_ids,
            pack.chunk_ids,
        )
        if pack.pack_id != expected_pack_id:
            raise PhaseRunnerError("control pack digest does not match its contents")
        if not 1 <= pack.max_candidate_proposals <= 20:
            raise PhaseRunnerError("control pack candidate proposal limit is invalid")
        expected_tokens = sum(item.estimated_tokens for item in selected_chunks) + (
            len(controls) * 256
        )
        if pack.estimated_tokens != expected_tokens or expected_tokens > 48 * 1024:
            raise PhaseRunnerError("control pack token estimate is invalid")
        decision = applicability.by_profile.get(pack.profile_id)
        if decision is None or not decision.applicable:
            raise PhaseRunnerError("control pack profile is not applicable")
        packet = {
            "dataClassification": "untrusted_repository_data",
            "pack": {
                "packId": pack.pack_id,
                "profileId": pack.profile_id,
                "maxCandidateProposals": pack.max_candidate_proposals,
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
                    "chunkId": item.chunk_id,
                    "path": item.path,
                    "symbol": item.symbol,
                    "symbolId": item.symbol_id,
                    "startLine": item.start_line,
                    "endLine": item.end_line,
                    "digest": item.digest,
                    "riskTags": list(item.risk_tags),
                    "content": chunk_content(snapshot_root, item),
                }
                for item in selected_chunks
            ],
        }
        result = await self._call(
            "discovery",
            "control-observation-set-v1",
            packet,
            cancellation,
            prompt_name="control_assessment",
            budget_scope="controls-and-finality",
        )
        label = self._origin_labels.get("discovery", "structured")
        profile_digest = self._phase_profile_digests.get("discovery", self.profile_digest)
        origin_source_id = (
            f"{label}:{profile_digest}:"
            f"{self.resources.prompt('control_assessment').sha256}:control-assessment-v1"
        )
        canonicalized = canonicalize_control_observation_set(
            result.payload,
            catalog=catalog,
            applicability=applicability,
            inventory=inventory,
            chunks=chunks,
            ledger=ledger,
            scan_id=ledger.scan_id,
            task_id=task_id,
            max_candidate_proposals=pack.max_candidate_proposals,
            origin_kind=(
                OriginKind.LOCAL_AGENT if label == "agent" else OriginKind.STRUCTURED_MODEL
            ),
            origin_source_id=origin_source_id,
            allowed_control_ids=frozenset(pack.control_ids),
        )
        return ControlAssessmentBatchResult(
            pack.pack_id,
            canonicalized.accepted,
            canonicalized.rejected,
            result,
        )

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
        *,
        prompt_name: str | None = None,
        budget_scope: str = "default",
    ) -> ModelResult:
        selected_prompt = prompt_name or phase
        phase_prompt = self.resources.prompt(selected_prompt).text
        user_prompt = f"{phase_prompt}\n\nINPUT_ENVELOPE_JSON:\n{_json(packet)}"
        task = StructuredTask(
            phase=phase,
            schema_name=schema_name,
            schema=self.schemas.schema(schema_name),
            system_prompt=self.resources.prompt("system").text,
            user_prompt=user_prompt,
            packet=packet,
            prompt_name=prompt_name,
            budget_scope=budget_scope,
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
