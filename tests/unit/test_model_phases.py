from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.chunks import build_chunk_index, pack_review_batches
from code_security.adapters.inventory import build_inventory, estimate_tokens
from code_security.adapters.model import (
    CancellationToken,
    ConservativeTokenCounter,
    ModelCallAttempt,
    ModelResult,
    ModelUsage,
    StructuredTask,
)
from code_security.application.candidates import CandidateLedger, canonicalize_model_candidates
from code_security.application.control_assessment import (
    CONTROL_CANDIDATE_INDEX_TOKEN_BUDGET,
    CONTROL_SAFE_INPUT_TOKEN_CEILING,
    ControlAssessmentPack,
    build_control_packs,
    estimate_control_packet_tokens,
    select_control_candidate_index,
)
from code_security.application.control_catalog import (
    load_bundled_control_catalog,
    resolve_control_applicability,
)
from code_security.application.model_phases import PhaseRunnerError, StructuredPhaseRunner
from code_security.config import ControlConfig, ModelProfile, TokenizerConfig
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.resources import ResourceRegistry


class FakeBackend:
    def __init__(self, payloads: list[Mapping[str, Any]]) -> None:
        self.payloads = list(payloads)
        self.tasks: list[StructuredTask] = []

    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        self.tasks.append(task)
        payload = self.payloads.pop(0)
        usage = ModelUsage(10, 5, True)
        attempt = ModelCallAttempt(0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


def _profile() -> ModelProfile:
    return ModelProfile(
        name="local",
        base_url="http://127.0.0.1:8000/v1",
        model="local",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


async def _structured_request_input_tokens(
    task: StructuredTask,
    profile: ModelProfile,
) -> int:
    request_body: dict[str, Any] = {
        "model": profile.model,
        "messages": [
            {"role": "system", "content": task.system_prompt},
            {"role": "user", "content": task.user_prompt},
        ],
        "temperature": 0,
        "max_tokens": profile.max_output_tokens,
        "stream": False,
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": task.schema_name.replace("-", "_"),
                "strict": True,
                "schema": task.schema,
            },
        },
    }
    request_body.update(profile.reasoning_request)
    return await ConservativeTokenCounter().count(canonical_bytes(request_body).decode("utf-8"))


def _repo(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n", encoding="utf-8"
    )
    inventory = build_inventory(repo)
    chunks = build_chunk_index(repo, inventory)
    return repo, inventory, chunks


def _candidate() -> dict[str, Any]:
    return {
        "title": "SQL injection",
        "familyId": "sql-injection",
        "cwe": ["CWE-89"],
        "sourceBoundaryKind": "http-query",
        "controlKind": "parameterization",
        "sinkKind": "sql-execute",
        "instanceDiscriminator": "execute",
        "attackerInput": "query parameter",
        "brokenControl": "not parameterized",
        "impact": "database compromise",
        "evidence": [
            {
                "path": "app.py",
                "startLine": 1,
                "endLine": 2,
                "role": "sink",
                "symbol": "query",
                "description": "SQL execution",
            }
        ],
    }


@pytest.mark.asyncio
async def test_discovery_uses_untrusted_envelope_and_independent_task(tmp_path: Path) -> None:
    repo, inventory, chunks = _repo(tmp_path)
    backend = FakeBackend([{"candidates": [_candidate(), _candidate(), {}]}])
    runner = StructuredPhaseRunner(backend, _profile())
    ledger = CandidateLedger("scan-1")

    result = await runner.discover(
        scan_id="scan-1",
        inventory=inventory,
        chunks=chunks,
        batch=pack_review_batches(chunks.chunks)[0],
        snapshot_root=repo,
        threat_model={"summary": "test"},
        ledger=ledger,
        cancellation=CancellationToken(),
        task_id="task-1",
    )

    task = backend.tasks[0]
    assert task.phase == "discovery"
    assert task.budget_scope == "default"
    assert "untrusted evidence" in task.system_prompt
    envelope = json.loads(task.user_prompt.split("INPUT_ENVELOPE_JSON:\n", 1)[1])
    assert envelope["dataClassification"] == "untrusted_repository_data"
    assert "db.execute" in envelope["chunks"][0]["content"]
    assert len(ledger.candidates) == 1
    assert result.new_candidates == 1
    assert result.duplicate_candidates == 1
    assert result.rejected_candidates == 1
    assert envelope["discoveryPass"] == {
        "focusId": None,
        "passId": "standard-pass-1",
        "passIndex": 1,
        "surfaceIds": [],
    }


@pytest.mark.asyncio
async def test_validation_and_attack_path_require_exact_batch_coverage(tmp_path: Path) -> None:
    repo, inventory, chunks = _repo(tmp_path)
    discovery = FakeBackend([{"candidates": [_candidate()]}])
    ledger = CandidateLedger("scan-1")
    runner = StructuredPhaseRunner(discovery, _profile())
    await runner.discover(
        scan_id="scan-1",
        inventory=inventory,
        chunks=chunks,
        batch=pack_review_batches(chunks.chunks)[0],
        snapshot_root=repo,
        threat_model={"summary": "test"},
        ledger=ledger,
        cancellation=CancellationToken(),
        task_id="task-1",
    )
    candidate_id = ledger.candidates[0].candidate_id
    backend = FakeBackend(
        [
            {
                "validations": [
                    {
                        "candidateId": candidate_id,
                        "disposition": "reportable",
                        "confidence": 0.9,
                        "rationale": "reachable",
                        "counterevidence": [],
                        "missingEvidence": [],
                    }
                ]
            },
            {
                "attackPaths": [
                    {
                        "candidateId": candidate_id,
                        "decision": "reportable",
                        "reachability": "reachable",
                        "dataflow": ["query", "execute"],
                        "severity": "high",
                        "rationale": "direct flow",
                        "changeConditions": [],
                    }
                ]
            },
        ]
    )
    runner = StructuredPhaseRunner(backend, _profile())

    await runner.validate(ledger, repo, CancellationToken())
    await runner.attack_paths(ledger, repo, CancellationToken())

    assert ledger.candidates[0].is_reportable
    assert [task.phase for task in backend.tasks] == ["validation", "attack_path"]
    assert [task.budget_scope for task in backend.tasks] == [
        "controls-and-finality",
        "controls-and-finality",
    ]


@pytest.mark.asyncio
async def test_missing_validation_is_rejected_before_ledger_mutation(tmp_path: Path) -> None:
    repo, inventory, chunks = _repo(tmp_path)
    discovery = FakeBackend([{"candidates": [_candidate()]}])
    ledger = CandidateLedger("scan-1")
    runner = StructuredPhaseRunner(discovery, _profile())
    await runner.discover(
        scan_id="scan-1",
        inventory=inventory,
        chunks=chunks,
        batch=pack_review_batches(chunks.chunks)[0],
        snapshot_root=repo,
        threat_model={"summary": "test"},
        ledger=ledger,
        cancellation=CancellationToken(),
        task_id="task-1",
    )
    runner = StructuredPhaseRunner(FakeBackend([{"validations": []}]), _profile())

    with pytest.raises(PhaseRunnerError, match="exact candidate batch"):
        await runner.validate(ledger, repo, CancellationToken())
    assert ledger.candidates[0].validation is None


@pytest.mark.asyncio
async def test_control_assessment_uses_discovery_phase_with_distinct_prompt_and_schema(
    tmp_path: Path,
) -> None:
    repo, inventory, chunks = _repo(tmp_path)
    resources = ResourceRegistry()
    catalog = load_bundled_control_catalog(resources)
    applicability = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(enabled_profiles=("access-control",)),
    )
    pack = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=2,
    )[0]
    chunk = chunks.chunks[0]
    backend = FakeBackend(
        [
            {
                "observations": [
                    {
                        "controlId": pack.control_ids[0],
                        "kind": "positive",
                        "rationale": "The implementation enforces the supplied objective.",
                        "evidence": [
                            {
                                "path": chunk.path,
                                "startLine": chunk.start_line,
                                "endLine": chunk.end_line,
                                "role": "root_control",
                                "digest": chunk.digest,
                                "symbolId": chunk.symbol_id,
                            }
                        ],
                    }
                ]
            }
        ]
    )
    ledger = CandidateLedger("scan-1")
    runner = StructuredPhaseRunner(backend, _profile(), resources=resources)

    result = await runner.assess_controls(
        pack,
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        snapshot_root=repo,
        ledger=ledger,
        cancellation=CancellationToken(),
        task_id="control-task-1",
    )

    assert len(result.observations) == 1
    task = backend.tasks[0]
    assert task.phase == "discovery"
    assert task.prompt_name == "control_assessment"
    assert task.budget_scope == "controls-and-finality"
    assert task.schema_name == "control-observation-set-v1"
    assert task.packet is not None
    assert task.packet["dataClassification"] == "untrusted_repository_data"
    assert task.packet["pack"]["packId"] == pack.pack_id
    assert "Assess only the host-supplied Control IDs" in task.user_prompt


@pytest.mark.asyncio
async def test_control_assessment_rejects_a_forged_pack_before_backend_execution(
    tmp_path: Path,
) -> None:
    repo, inventory, chunks = _repo(tmp_path)
    resources = ResourceRegistry()
    catalog = load_bundled_control_catalog(resources)
    applicability = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(enabled_profiles=("access-control",)),
    )
    backend = FakeBackend([])
    runner = StructuredPhaseRunner(backend, _profile(), resources=resources)
    forged = ControlAssessmentPack(
        pack_id="control-pack:" + "0" * 64,
        profile_id="access-control",
        control_ids=("SE-001",),
        chunk_ids=(chunks.chunks[0].chunk_id,),
        estimated_tokens=100,
        max_candidate_proposals=1,
    )

    with pytest.raises(PhaseRunnerError, match="outside its automatic profile"):
        await runner.assess_controls(
            forged,
            catalog=catalog,
            applicability=applicability,
            inventory=inventory,
            chunks=chunks,
            snapshot_root=repo,
            ledger=CandidateLedger("scan-1"),
            cancellation=CancellationToken(),
            task_id="forged-control-task",
        )
    assert backend.tasks == []


@pytest.mark.asyncio
async def test_control_assessment_rejects_catalog_digest_mismatch_before_backend(
    tmp_path: Path,
) -> None:
    repo, inventory, chunks = _repo(tmp_path)
    resources = ResourceRegistry()
    catalog = load_bundled_control_catalog(resources)
    applicability = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(enabled_profiles=("access-control",)),
    )
    pack = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=2,
    )[0]
    backend = FakeBackend([])
    runner = StructuredPhaseRunner(backend, _profile(), resources=resources)

    with pytest.raises(PhaseRunnerError, match="catalog digest mismatch"):
        await runner.assess_controls(
            pack,
            catalog=catalog,
            applicability=replace(applicability, catalog_digest="f" * 64),
            inventory=inventory,
            chunks=chunks,
            snapshot_root=repo,
            ledger=CandidateLedger("scan-1"),
            cancellation=CancellationToken(),
            task_id="mismatched-catalog-task",
        )
    assert backend.tasks == []


@pytest.mark.asyncio
async def test_control_assessment_bounds_large_candidate_index_and_dedups_omitted_proposal(
    tmp_path: Path,
) -> None:
    repo, inventory, chunks = _repo(tmp_path)
    resources = ResourceRegistry()
    catalog = load_bundled_control_catalog(resources)
    applicability = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(enabled_profiles=("access-control",)),
    )
    pack = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=2,
    )[0]
    ledger = CandidateLedger("scan-1")
    proposals = [
        {**_candidate(), "instanceDiscriminator": f"tenant-order-{index:04d}"}
        for index in range(200)
    ]
    seeded = canonicalize_model_candidates(
        {"candidates": proposals},
        scan_id="scan-1",
        origin_source_id="seed:test",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        task_id="seed-task",
    )
    assert len(seeded.accepted) == 200
    raw_by_id = {
        record.candidate_id: raw
        for raw, (record, _) in zip(proposals, seeded.accepted, strict=True)
    }
    selected_index = select_control_candidate_index(
        catalog,
        pack.control_ids,
        {item.path for item in chunks.chunks if item.chunk_id in pack.chunk_ids},
        ledger,
    )
    selected_ids = {item["candidateId"] for item in selected_index}
    omitted_id = next(
        candidate_id for candidate_id in sorted(raw_by_id) if candidate_id not in selected_ids
    )
    omitted = raw_by_id[omitted_id]
    chunk = chunks.chunks[0]
    backend = FakeBackend(
        [
            {
                "observations": [
                    {
                        "controlId": pack.control_ids[0],
                        "kind": "violation",
                        "rationale": "The same omitted candidate remains host-deduplicated.",
                        "evidence": [
                            {
                                "path": chunk.path,
                                "startLine": chunk.start_line,
                                "endLine": chunk.end_line,
                                "role": "root_control",
                                "digest": chunk.digest,
                                "symbolId": chunk.symbol_id,
                            }
                        ],
                        "candidate": omitted,
                    }
                ]
            }
        ]
    )
    before = len(ledger.candidates)

    profile = _profile()
    result = await StructuredPhaseRunner(backend, profile, resources=resources).assess_controls(
        pack,
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        snapshot_root=repo,
        ledger=ledger,
        cancellation=CancellationToken(),
        task_id="control-task-large-ledger",
    )

    task = backend.tasks[0]
    assert task.packet is not None
    assert len(task.packet["existingCandidates"]) < before
    assert estimate_control_packet_tokens(task.packet) <= CONTROL_SAFE_INPUT_TOKEN_CEILING
    estimated_input = await _structured_request_input_tokens(task, profile)
    assert estimated_input + profile.max_output_tokens <= profile.working_context
    candidate_material = json.dumps(
        task.packet["existingCandidates"], sort_keys=True, separators=(",", ":")
    )
    assert estimate_tokens(candidate_material) <= CONTROL_CANDIDATE_INDEX_TOKEN_BUDGET
    assert len(ledger.candidates) == before
    assert result.observations[0].candidate_id == omitted_id


@pytest.mark.asyncio
async def test_control_assessment_materializes_large_chunks_deterministically_below_ceiling(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "large-repo"
    repo.mkdir()
    source = "\n".join(
        (
            f"def authorize_{index:03d}(tenant_id):\n"
            f"    tenant_authorization_policy = {'x' * 8_000!r}\n"
            "    return tenant_id and tenant_authorization_policy\n"
        )
        for index in range(40)
    )
    (repo / "authorization.py").write_text(source, encoding="utf-8")
    inventory = build_inventory(repo)
    chunks = build_chunk_index(repo, inventory)
    resources = ResourceRegistry()
    catalog = load_bundled_control_catalog(resources)
    applicability = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(enabled_profiles=("access-control",)),
    )
    pack = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=2,
    )[0]
    backend = FakeBackend([{"observations": []}, {"observations": []}])
    profile = _profile()
    runner = StructuredPhaseRunner(backend, profile, resources=resources)
    ledger = CandidateLedger("scan-1")
    evidence_chunk = chunks.chunks[0]
    proposals: list[dict[str, Any]] = []
    for index in range(200):
        proposal = _candidate()
        proposal["instanceDiscriminator"] = f"large-authorization-{index:04d}"
        proposal["evidence"] = [
            {
                **proposal["evidence"][0],
                "path": evidence_chunk.path,
                "startLine": evidence_chunk.start_line,
                "endLine": evidence_chunk.end_line,
                "symbol": evidence_chunk.symbol,
            }
        ]
        proposals.append(proposal)
    seeded = canonicalize_model_candidates(
        {"candidates": proposals},
        scan_id="scan-1",
        origin_source_id="seed:large-context",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        task_id="seed-large-context",
    )
    assert len(seeded.accepted) == 200

    for task_id in ("large-control-task-1", "large-control-task-2"):
        await runner.assess_controls(
            pack,
            catalog=catalog,
            applicability=applicability,
            inventory=inventory,
            chunks=chunks,
            snapshot_root=repo,
            ledger=ledger,
            cancellation=CancellationToken(),
            task_id=task_id,
        )

    first_packet = backend.tasks[0].packet
    second_packet = backend.tasks[1].packet
    assert first_packet == second_packet
    assert first_packet is not None
    assert len(first_packet["chunks"]) < len(chunks.chunks)
    assert len(first_packet["existingCandidates"]) < len(ledger.candidates)
    assert estimate_control_packet_tokens(first_packet) <= CONTROL_SAFE_INPUT_TOKEN_CEILING
    assert estimate_control_packet_tokens(first_packet) <= pack.estimated_tokens
    estimated_input = await _structured_request_input_tokens(backend.tasks[0], profile)
    assert estimated_input + profile.max_output_tokens <= profile.working_context
