from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.chunks import build_chunk_index, pack_review_batches
from code_security.adapters.inventory import build_inventory
from code_security.adapters.model import (
    CancellationToken,
    ModelCallAttempt,
    ModelResult,
    ModelUsage,
    StructuredTask,
)
from code_security.application.candidates import CandidateLedger
from code_security.application.model_phases import PhaseRunnerError, StructuredPhaseRunner
from code_security.config import ModelProfile, TokenizerConfig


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
