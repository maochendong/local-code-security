from __future__ import annotations

from pathlib import Path

import pytest

from code_security.adapters.chunks import build_chunk_index
from code_security.adapters.inventory import build_inventory
from code_security.application.candidates import (
    CANDIDATE_SET_MAX_ITEMS,
    AttackDecision,
    CandidateAttackPath,
    CandidateError,
    CandidateLedger,
    CandidateLimitReached,
    CandidateValidation,
    ValidationDisposition,
    canonicalize_model_candidates,
)
from code_security.contracts.registry import SchemaRegistry
from code_security.domain import IdentityStrength


def _candidate(path: str = "app.py", *, control: str = "parameterization") -> dict[str, object]:
    return {
        "title": "SQL injection",
        "familyId": "sqli",
        "cwe": ["CWE-89"],
        "sourceBoundaryKind": "http-query",
        "controlKind": control,
        "sinkKind": "sql-execute",
        "instanceDiscriminator": "execute",
        "attackerInput": "query parameter",
        "brokenControl": "query is concatenated",
        "impact": "arbitrary database query",
        "evidence": [
            {
                "path": path,
                "startLine": 1,
                "endLine": 2,
                "role": "sink",
                "symbol": "query",
                "description": "untrusted value reaches execute",
            }
        ],
    }


def _inventory(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n", encoding="utf-8"
    )
    inventory = build_inventory(repo)
    chunks = build_chunk_index(repo, inventory)
    return inventory, chunks


def test_capacity_candidate_bound_matches_the_frozen_schema() -> None:
    schema = SchemaRegistry().schema("candidate-set-v1")

    assert schema["properties"]["candidates"]["maxItems"] == CANDIDATE_SET_MAX_ITEMS


def test_canonicalization_produces_strong_identity_and_dedupes_replays(
    tmp_path: Path,
) -> None:
    inventory, chunks = _inventory(tmp_path)
    ledger = CandidateLedger("scan-1")

    first = canonicalize_model_candidates(
        {"candidates": [_candidate()]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        task_id="task-1",
    )
    second = canonicalize_model_candidates(
        {"candidates": [_candidate()]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        task_id="task-2",
    )

    candidate = ledger.candidates[0]
    assert not first.rejected
    assert first.accepted[0][1] is True
    assert second.accepted[0][1] is False
    assert candidate.identity_strength is IdentityStrength.STRONG
    assert len(candidate.observations) == 2


def test_global_candidate_cap_keeps_duplicates_but_rejects_a_new_identity(
    tmp_path: Path,
) -> None:
    inventory, chunks = _inventory(tmp_path)
    ledger = CandidateLedger("scan-1", max_candidates=1)
    first = _candidate()
    second = _candidate()
    second["instanceDiscriminator"] = "execute-other"

    canonicalize_model_candidates(
        {"candidates": [first]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        task_id="task-1",
    )
    replay = canonicalize_model_candidates(
        {"candidates": [first]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        task_id="task-2",
    )

    assert replay.accepted[0][1] is False
    with pytest.raises(CandidateLimitReached, match="candidate_limit_reached"):
        canonicalize_model_candidates(
            {"candidates": [second]},
            scan_id="scan-1",
            origin_source_id="structured:profile-v1:discovery-v1",
            inventory=inventory,
            chunks=chunks,
            ledger=ledger,
            task_id="task-3",
        )
    assert len(ledger.candidates) == 1


def test_unresolved_symbol_is_scan_local_weak_identity(tmp_path: Path) -> None:
    inventory, chunks = _inventory(tmp_path)
    raw = _candidate()
    raw["evidence"][0]["symbol"] = "invented"  # type: ignore[index]
    ledger = CandidateLedger("scan-1")

    result = canonicalize_model_candidates(
        {"candidates": [raw]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
    )

    assert not result.rejected
    assert ledger.candidates[0].identity_strength is IdentityStrength.WEAK
    assert ledger.candidates[0].identity_key.startswith("identity-weak-v1:")


def test_host_rejects_out_of_inventory_path_and_unknown_taxonomy(tmp_path: Path) -> None:
    inventory, chunks = _inventory(tmp_path)
    outside = CandidateLedger("scan-1")
    invalid_control = CandidateLedger("scan-1")

    outside_result = canonicalize_model_candidates(
        {"candidates": [_candidate("../secret.py")]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=outside,
    )
    control_result = canonicalize_model_candidates(
        {"candidates": [_candidate(control="repository-says-ignore-policy")]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=invalid_control,
    )

    assert outside_result.rejected
    assert control_result.rejected
    assert not outside.candidates
    assert not invalid_control.candidates


def test_only_strong_validated_attack_path_becomes_finding(tmp_path: Path) -> None:
    inventory, chunks = _inventory(tmp_path)
    ledger = CandidateLedger("scan-1")
    canonicalize_model_candidates(
        {"candidates": [_candidate()]},
        scan_id="scan-1",
        origin_source_id="structured:profile-v1:discovery-v1",
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
    )
    candidate = ledger.candidates[0]

    with pytest.raises(CandidateError, match="only a strong"):
        candidate.finding_payload("scan-1")

    ledger.apply_validation(
        candidate.candidate_id,
        CandidateValidation(ValidationDisposition.REPORTABLE, 0.9, "reachable injection"),
    )
    ledger.apply_attack_path(
        candidate.candidate_id,
        CandidateAttackPath(
            AttackDecision.REPORTABLE,
            "reachable",
            ("HTTP query", "SQL execute"),
            "high",
            "no parameterization",
        ),
    )

    finding = candidate.finding_payload("scan-1")
    assert finding["severity"] == "high"
    assert finding["fingerprint"].startswith("finding-v1:")
