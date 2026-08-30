from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.model import (
    ModelCallAttempt,
    ModelResult,
    ModelUsage,
)
from code_security.adapters.semgrep import SemgrepRunResult
from code_security.application.model_phases import StructuredPhaseRunner
from code_security.application.standard import (
    StandardScanEngine,
    StandardScanRequest,
)
from code_security.config import ModelProfile, TokenizerConfig
from code_security.domain import STANDARD_PHASE_ORDER, ScanPhase, ScanStatus


class FakeBackend:
    def __init__(self, payloads: list[Mapping[str, Any]]) -> None:
        self.payloads = list(payloads)

    async def execute(self, task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        payload = self.payloads.pop(0)
        usage = ModelUsage(10, 5, True)
        attempt = ModelCallAttempt(0, 1, 10, "a" * 64, "b" * 64, "stop", usage, 1)
        return ModelResult(payload, usage, "stop", (attempt,))


class EmptySemgrep:
    def __init__(self) -> None:
        self.target_roots: list[Path] = []

    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        assert target_root.is_dir()
        self.target_roots.append(target_root)
        return SemgrepRunResult("1.170.0", "a" * 64, ("semgrep", "scan"), ())


class FailedSemgrep:
    def run(self, target_root: Path, cancellation=None) -> SemgrepRunResult:  # type: ignore[no-untyped-def]
        del cancellation
        raise RuntimeError("unexpected fake")


def _profile() -> ModelProfile:
    return ModelProfile(
        name="local",
        base_url="http://127.0.0.1:8000/v1",
        model="local",
        tokenizer=TokenizerConfig(kind="conservative"),
    )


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
async def test_standard_engine_runs_exact_serial_phase_order_and_prepares_contract(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n", encoding="utf-8"
    )
    candidate = _candidate()
    backend = FakeBackend(
        [
            {
                "summary": "web API",
                "entrypoints": [],
                "assets": ["database"],
                "trustBoundaries": ["HTTP"],
                "applicableSurfaces": ["injection"],
            },
            {"candidates": [candidate]},
            {"validations": []},
        ]
    )
    phases_seen: list[ScanPhase] = []
    phases = StructuredPhaseRunner(backend, _profile())
    # Candidate ID is deterministic but easier to obtain by letting validation
    # response be filled just before it is consumed.
    original_execute = backend.execute

    async def execute(task, cancellation=None, observer=None):  # type: ignore[no-untyped-def]
        if task.phase == "validation":
            packet = __import__("json").loads(
                task.user_prompt.split("INPUT_ENVELOPE_JSON:\n", 1)[1]
            )
            candidate_id = packet["candidates"][0]["candidateId"]
            backend.payloads[0] = {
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
            }
            backend.payloads.append(
                {
                    "attackPaths": [
                        {
                            "candidateId": candidate_id,
                            "decision": "reportable",
                            "reachability": "reachable",
                            "dataflow": ["HTTP", "SQL"],
                            "severity": "high",
                            "rationale": "direct",
                            "changeConditions": [],
                        }
                    ]
                }
            )
        return await original_execute(task, cancellation, observer)

    backend.execute = execute  # type: ignore[method-assign]
    semgrep = EmptySemgrep()
    scan_root = tmp_path / "state" / "scan-1"
    engine = StandardScanEngine(
        phases=phases,
        semgrep=semgrep,
        now=lambda: datetime(2026, 8, 7, tzinfo=UTC),
        phase_observer=phases_seen.append,
    )

    outcome = await engine.run(
        StandardScanRequest("scan-1", repo, scan_root, {})
    )

    assert outcome.status is ScanStatus.COMPLETED
    assert phases_seen == list(STANDARD_PHASE_ORDER[1:])
    assert outcome.artifacts.filesystem_sealed
    assert len(outcome.contracts.findings.payload["findings"]) == 1
    assert len(semgrep.target_roots) == 1
    assert not semgrep.target_roots[0].is_relative_to(scan_root)
    assert not semgrep.target_roots[0].exists()
    assert not any(path.name.startswith("code-security-") for path in scan_root.iterdir())


@pytest.mark.asyncio
async def test_required_missing_semgrep_yields_explicit_partial_contract(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    backend = FakeBackend([])
    engine = StandardScanEngine(
        phases=StructuredPhaseRunner(backend, _profile()),
        semgrep=None,
        now=lambda: datetime(2026, 8, 7, tzinfo=UTC),
    )

    outcome = await engine.run(
        StandardScanRequest("scan-1", repo, tmp_path / "state" / "scan-1", {})
    )

    assert outcome.status is ScanStatus.COMPLETED_PARTIAL
    assert outcome.terminal_reason == "SEMGREP_REQUIRED_BUT_UNAVAILABLE"
    assert outcome.contracts.coverage.payload["complete"] is False
    assert outcome.contracts.manifest.payload["unreviewedSummary"]
