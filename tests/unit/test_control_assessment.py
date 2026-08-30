from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.chunks import ChunkIndex, SourceChunk, build_chunk_index
from code_security.adapters.inventory import build_inventory
from code_security.adapters.model import (
    CancellationToken,
    ModelCallAttempt,
    ModelResult,
    ModelSchemaInvalid,
    ModelUsage,
)
from code_security.application.candidates import CandidateLedger
from code_security.application.control_assessment import (
    CONTROL_CHUNK_TOKEN_BUDGET,
    CONTROL_SAFE_INPUT_TOKEN_CEILING,
    ControlAssessmentBatchResult,
    ControlAssessmentContext,
    ControlAssessmentIncomplete,
    ControlAssessmentStrategy,
    ControlEvidenceLocation,
    ControlObservation,
    ControlObservationKind,
    ControlObservationRejection,
    build_control_packs,
    canonicalize_control_observation_set,
)
from code_security.application.control_catalog import (
    load_bundled_control_catalog,
    resolve_control_applicability,
)
from code_security.config import ControlConfig
from code_security.contracts.registry import ContractError, SchemaRegistry
from code_security.contracts.resources import ResourceRegistry
from code_security.domain import digest_components


def _repo(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "orders.py").write_text(
        "def update_order(order_id, tenant_id, body):\n"
        "    order = db.get(order_id)\n"
        "    order.update(body)\n"
        "    return order\n",
        encoding="utf-8",
    )
    inventory = build_inventory(repo)
    chunks = build_chunk_index(repo, inventory)
    catalog = load_bundled_control_catalog(ResourceRegistry())
    applicability = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(enabled_profiles=("access-control",)),
    )
    return repo, inventory, chunks, catalog, applicability


def _evidence(chunks: Any, *, digest: str | None = None) -> dict[str, Any]:
    chunk = chunks.chunks[0]
    return {
        "path": chunk.path,
        "startLine": chunk.start_line,
        "endLine": chunk.end_line,
        "role": "root_control",
        "digest": digest or chunk.digest,
        "symbolId": chunk.symbol_id,
    }


def _observation(
    chunks: Any,
    control_id: str,
    *,
    digest: str | None = None,
    candidate: dict[str, Any] | None = None,
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "controlId": control_id,
        "kind": "violation",
        "rationale": "Tenant ownership is not checked before the update.",
        "evidence": [_evidence(chunks, digest=digest)],
    }
    if candidate is not None:
        value["candidate"] = candidate
    return value


def _candidate() -> dict[str, Any]:
    return {
        "title": "Missing tenant ownership check",
        "familyId": "broken-access-control",
        "cwe": ["CWE-862"],
        "sourceBoundaryKind": "tenant-context",
        "controlKind": "tenant-scope",
        "sinkKind": "authorization-decision",
        "instanceDiscriminator": "update-order",
        "attackerInput": "order identifier and tenant context",
        "brokenControl": "the update does not compare tenant ownership",
        "impact": "one tenant can update another tenant's order",
        "evidence": [
            {
                "path": "orders.py",
                "startLine": 1,
                "endLine": 4,
                "role": "root_control",
                "symbol": "update_order",
                "description": "The update path has no tenant ownership check.",
            }
        ],
    }


def test_control_packs_are_deterministic_bounded_and_exclude_manual_controls(
    tmp_path: Path,
) -> None:
    _, _, chunks, catalog, applicability = _repo(tmp_path)

    first = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=3,
    )
    second = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=3,
    )

    assert first == second
    assert all(pack.pack_id.startswith("control-pack:") for pack in first)
    assert all(pack.profile_id == "access-control" for pack in first)
    assert all(1 <= len(pack.control_ids) <= 8 for pack in first)
    assert all(pack.max_candidate_proposals == 3 for pack in first)
    assert all(
        catalog.by_id[control_id].assessment_mode.value != "manual_evidence"
        for pack in first
        for control_id in pack.control_ids
    )
    assert tuple(
        control_id for pack in first for control_id in pack.control_ids
    ) == tuple(sorted(control_id for pack in first for control_id in pack.control_ids))


def test_static_violation_path_is_ranked_into_its_control_pack(tmp_path: Path) -> None:
    _, _, _, catalog, applicability = _repo(tmp_path)
    neutral_chunks = ChunkIndex(
        chunks=tuple(
            SourceChunk(
                chunk_id=f"chunk-{path}",
                path=path,
                symbol_id=None,
                symbol=None,
                kind="file",
                start_line=1,
                end_line=1,
                digest="a" * 64,
                estimated_tokens=10,
                summary="neutral module",
                risk_tags=(),
                cache_key="b" * 64,
            )
            for path in ("a.py", "z.py")
        ),
        symbols=(),
    )
    static = ControlObservation(
        observation_id="control-observation:" + "c" * 64,
        control_id="AC-003",
        kind=ControlObservationKind.VIOLATION,
        rationale="Static authorization rule matched.",
        locations=(ControlEvidenceLocation("z.py", 1, 1, "root_control", "d" * 64),),
        task_id="semgrep-pass",
        candidate_id="candidate-1",
        accepted=True,
    )

    packs = build_control_packs(
        catalog,
        applicability,
        neutral_chunks,
        max_controls=8,
        max_candidate_proposals=3,
        static_observations=(static,),
    )

    target = next(pack for pack in packs if "AC-003" in pack.control_ids)
    assert "chunk-z.py" in target.chunk_ids


def test_large_chunks_produce_deterministic_packs_below_safe_input_ceiling(
    tmp_path: Path,
) -> None:
    _, _, _, catalog, applicability = _repo(tmp_path)
    chunks = ChunkIndex(
        chunks=tuple(
            SourceChunk(
                chunk_id=f"chunk-{index:03d}",
                path=f"src/authorization_{index:03d}.py",
                symbol_id=None,
                symbol=f"authorize_{index:03d}",
                kind="function",
                start_line=1,
                end_line=500,
                digest=f"{index:064x}",
                estimated_tokens=4_000,
                summary="tenant authorization policy",
                risk_tags=("secrets",),
                cache_key="b" * 64,
            )
            for index in range(40)
        ),
        symbols=(),
    )

    first = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=3,
    )
    second = build_control_packs(
        catalog,
        applicability,
        chunks,
        max_controls=8,
        max_candidate_proposals=3,
    )

    assert first == second
    assert all(pack.estimated_tokens <= CONTROL_SAFE_INPUT_TOKEN_CEILING for pack in first)
    for pack in first:
        selected = [item for item in chunks.chunks if item.chunk_id in pack.chunk_ids]
        assert sum(item.estimated_tokens for item in selected) <= CONTROL_CHUNK_TOKEN_BUDGET
        assert len(selected) < len(chunks.chunks)


@pytest.mark.asyncio
async def test_strategy_returns_static_observations_with_model_results(tmp_path: Path) -> None:
    repo, inventory, chunks, catalog, applicability = _repo(tmp_path)
    static = ControlObservation(
        observation_id="control-observation:" + "c" * 64,
        control_id="AC-003",
        kind=ControlObservationKind.VIOLATION,
        rationale="Static authorization rule matched.",
        locations=(
            ControlEvidenceLocation(
                chunks.chunks[0].path,
                chunks.chunks[0].start_line,
                chunks.chunks[0].end_line,
                "root_control",
                chunks.chunks[0].digest,
            ),
        ),
        task_id="semgrep-pass",
        candidate_id=None,
        accepted=True,
    )
    rejected_static = ControlObservation(
        observation_id="control-observation:" + "d" * 64,
        control_id="AC-003",
        kind=ControlObservationKind.VIOLATION,
        rationale="Rejected static evidence must not enter the accepted summary.",
        locations=static.locations,
        task_id="semgrep-pass",
        candidate_id=None,
        accepted=False,
    )
    usage = ModelUsage(1, 1, True)
    model_result = ModelResult(
        {"observations": []},
        usage,
        "stop",
        (ModelCallAttempt(0, 1, 1, "a" * 64, "b" * 64, "stop", usage, 1),),
    )

    class EmptyRunner:
        async def assess_controls(self, pack, **kwargs):  # type: ignore[no-untyped-def]
            del kwargs
            return ControlAssessmentBatchResult(pack.pack_id, (), (), model_result)

    context = ControlAssessmentContext(
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        snapshot_root=repo,
        ledger=CandidateLedger("scan-1"),
        scan_id="scan-1",
        cancellation=CancellationToken(),
        static_observations=(static, rejected_static),
    )

    summary = await ControlAssessmentStrategy(EmptyRunner(), max_controls=8).run(context)

    assert summary.observations == (static,)


@pytest.mark.asyncio
async def test_strategy_failure_carries_completed_pack_and_exact_remaining_controls(
    tmp_path: Path,
) -> None:
    repo, inventory, chunks, catalog, applicability = _repo(tmp_path)
    applicability = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(enabled_profiles=("access-control", "web-api")),
    )
    usage = ModelUsage(1, 1, True)
    model_result = ModelResult(
        {"observations": []},
        usage,
        "stop",
        (ModelCallAttempt(0, 1, 1, "a" * 64, "b" * 64, "stop", usage, 1),),
    )
    completed: list[Any] = []

    class LaterFailureRunner:
        async def assess_controls(self, pack, **kwargs):  # type: ignore[no-untyped-def]
            del kwargs
            completed.append(pack)
            if len(completed) == 2:
                raise ModelSchemaInvalid("later pack schema failure")
            observation = ControlObservation(
                observation_id="control-observation:" + "c" * 64,
                control_id=pack.control_ids[0],
                kind=ControlObservationKind.POSITIVE,
                rationale="The first pack has verified evidence.",
                locations=(
                    ControlEvidenceLocation(
                        chunks.chunks[0].path,
                        chunks.chunks[0].start_line,
                        chunks.chunks[0].end_line,
                        "root_control",
                        chunks.chunks[0].digest,
                        chunks.chunks[0].symbol_id,
                    ),
                ),
                task_id=pack.pack_id,
                candidate_id=None,
                accepted=True,
            )
            return ControlAssessmentBatchResult(
                pack.pack_id,
                (observation,),
                (),
                model_result,
            )

    context = ControlAssessmentContext(
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        snapshot_root=repo,
        ledger=CandidateLedger("scan-1"),
        scan_id="scan-1",
        cancellation=CancellationToken(),
    )

    with pytest.raises(ControlAssessmentIncomplete) as raised:
        await ControlAssessmentStrategy(LaterFailureRunner(), max_controls=8).run(context)

    incomplete = raised.value
    packs = incomplete.summary.packs
    assert len(packs) >= 3
    assert len(incomplete.summary.observations) == 1
    assert incomplete.failed_control_ids == packs[1].control_ids
    assert incomplete.unexecuted_control_ids == tuple(
        control_id for pack in packs[2:] for control_id in pack.control_ids
    )


def test_unknown_control_and_wrong_digest_are_rejected(tmp_path: Path) -> None:
    _, inventory, chunks, catalog, applicability = _repo(tmp_path)
    ledger = CandidateLedger("scan-1")

    result = canonicalize_control_observation_set(
        payload={
            "observations": [
                _observation(chunks, "MODEL-999"),
                _observation(chunks, "AC-003", digest="f" * 64),
            ]
        },
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        scan_id="scan-1",
        task_id="control-pack-1",
    )

    assert result.accepted == ()
    assert [item.reason for item in result.rejected] == [
        "unknown_control_id",
        "evidence_digest_mismatch",
    ]
    forged = result.rejected[0]
    assert not hasattr(forged, "control_id")
    assert forged.task_id == "control-pack-1"
    assert forged.audit_id == "control-rejection:" + digest_components(
        "control-observation-rejection-v1",
        forged.task_id,
        "0",
        forged.reason,
        forged.payload_digest,
    )
    assert len(forged.payload_digest) == 64
    assert "MODEL-999" not in repr(forged)
    with pytest.raises(TypeError):
        ControlObservationRejection(0, "unknown_control_id")  # type: ignore[call-arg]


def test_candidate_proposal_uses_existing_identity(tmp_path: Path) -> None:
    _, inventory, chunks, catalog, applicability = _repo(tmp_path)
    ledger = CandidateLedger("scan-1")

    result = canonicalize_control_observation_set(
        payload={"observations": [_observation(chunks, "AC-004", candidate=_candidate())]},
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        scan_id="scan-1",
        task_id="control-pack-1",
        max_candidate_proposals=1,
    )

    assert result.rejected == ()
    observation = result.accepted[0]
    assert observation.kind is ControlObservationKind.VIOLATION
    assert observation.candidate_id == ledger.candidates[0].candidate_id
    assert "AC-004" not in ledger.candidates[0].identity_key
    assert observation.control_id == "AC-004"


def test_candidate_proposal_limit_rejects_excess_without_adding_it(tmp_path: Path) -> None:
    _, inventory, chunks, catalog, applicability = _repo(tmp_path)
    ledger = CandidateLedger("scan-1")

    result = canonicalize_control_observation_set(
        payload={
            "observations": [
                _observation(chunks, "AC-003", candidate=_candidate()),
                _observation(chunks, "AC-004", candidate=_candidate()),
            ]
        },
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        scan_id="scan-1",
        task_id="control-pack-1",
        max_candidate_proposals=1,
    )

    assert len(result.accepted) == 1
    assert [item.reason for item in result.rejected] == ["candidate_proposal_limit"]
    assert len(ledger.candidates) == 1


def test_duplicate_observation_is_rejected_before_candidate_ledger_mutation(
    tmp_path: Path,
) -> None:
    _, inventory, chunks, catalog, applicability = _repo(tmp_path)
    ledger = CandidateLedger("scan-1")
    item = _observation(chunks, "AC-004", candidate=_candidate())

    result = canonicalize_control_observation_set(
        payload={"observations": [item, item]},
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        scan_id="scan-1",
        task_id="control-pack-1",
        max_candidate_proposals=2,
    )

    assert len(result.accepted) == 1
    assert [entry.reason for entry in result.rejected] == ["duplicate_observation_id"]
    assert len(ledger.candidates) == 1
    assert len(ledger.candidates[0].observations) == 1


def test_out_of_pack_control_and_positive_candidate_are_rejected_without_ledger_mutation(
    tmp_path: Path,
) -> None:
    _, inventory, chunks, catalog, applicability = _repo(tmp_path)
    ledger = CandidateLedger("scan-1")

    result = canonicalize_control_observation_set(
        payload={
            "observations": [
                _observation(chunks, "AC-004", candidate=_candidate()),
                {
                    **_observation(chunks, "AC-003", candidate=_candidate()),
                    "kind": "positive",
                },
            ]
        },
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        scan_id="scan-1",
        task_id="control-pack-1",
        allowed_control_ids=frozenset({"AC-003"}),
    )

    assert result.accepted == ()
    assert [entry.reason for entry in result.rejected] == [
        "control_outside_pack",
        "candidate_requires_violation",
    ]
    assert ledger.candidates == ()


def test_control_observation_schema_is_strict_and_bounds_prose() -> None:
    registry = SchemaRegistry()
    registry.validate("control-observation-set-v1", {"observations": []})

    try:
        registry.validate(
            "control-observation-set-v1",
            {
                "observations": [
                    {
                        "controlId": "AC-003",
                        "kind": "insufficient",
                        "rationale": "x" * 2001,
                        "evidence": [],
                    }
                ]
            },
        )
    except ContractError as exc:
        assert "too long" in str(exc)
    else:  # pragma: no cover - assertion helper
        raise AssertionError("oversized rationale was accepted")
