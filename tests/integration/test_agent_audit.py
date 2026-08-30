"""Integration tests for RepositoryModelAuditObserver (M2 Task 8 audit wiring)."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from code_security.adapters.model import ModelExecutionAudit
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.agent_backend import RepositoryModelAuditObserver
from code_security.config import ModelProfile, TokenizerConfig
from code_security.domain.states import ScanPhase

pytestmark = pytest.mark.integration


def _audit(phase: str = "discovery") -> ModelExecutionAudit:
    return ModelExecutionAudit(
        phase=phase,
        schema_name="candidate-set-v1",
        status="completed",
        error_code=None,
        schema_attempts=1,
        estimated_input_tokens=100,
        request_count=1,
        measured_input_tokens=90,
        measured_output_tokens=10,
        usage_unavailable_count=0,
        input_tokens=90,
        output_tokens=10,
        usage_available=True,
        request_digest="a" * 64,
        response_digest="b" * 64,
        duration_ms=5,
        finish_reason=None,
    )


@pytest.fixture
def environment(tmp_path: Path) -> dict[str, object]:
    base = time.time()
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=base)
    repository.submit(
        scan_id="scan_1",
        executor_affinity_digest="f" * 64,
        target_id="target-1",
        target_path="/repositories/target-1",
        output_dir=str(tmp_path / "output"),
        now=base + 1.0,
    )
    lease = repository.claim_next(
        executor_id="executor-1",
        executor_affinity_digest="f" * 64,
        lease_id="lease-1",
        now=base + 2.0,
        lease_ttl_seconds=1_000.0,
    )
    assert lease is not None
    expected = ScanPhase.PREFLIGHT
    for offset, requested in enumerate(
        (
            ScanPhase.INVENTORY,
            ScanPhase.SEMANTIC_CHUNKS,
            ScanPhase.SEMGREP,
            ScanPhase.THREAT_MODEL,
            ScanPhase.DISCOVERY,
        )
    ):
        assert repository.promote_phase(
            scan_id="scan_1",
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=base + 3.0 + offset,
        )
        expected = requested
    return {
        "repository": repository,
        "lease": lease,
        "database": tmp_path / "ledger.sqlite3",
    }


def _observer(environment: dict[str, object], generation: int | None = None) -> object:
    lease = environment["lease"]
    return RepositoryModelAuditObserver(
        environment["repository"],  # type: ignore[arg-type]
        scan_id="scan_1",
        lease_id=lease.lease_id,  # type: ignore[union-attr]
        generation=generation if generation is not None else lease.generation,  # type: ignore[union-attr]
        profile=ModelProfile(
            name="local",
            base_url="http://127.0.0.1:8000/v1",
            model="local",
            tokenizer=TokenizerConfig(kind="conservative"),
        ),
        backend="structured_model",
    )


def _model_call_rows(database: Path) -> list[sqlite3.Row]:
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    try:
        return connection.execute(
            "SELECT phase, schema_name, provider, status, input_tokens FROM model_calls"
        ).fetchall()
    finally:
        connection.close()


def test_audit_row_is_persisted_for_the_holder_phase(
    environment: dict[str, object],
) -> None:
    observer = _observer(environment)
    observer.recorded(_audit())  # type: ignore[attr-defined]

    rows = _model_call_rows(environment["database"])  # type: ignore[arg-type]
    assert len(rows) == 1
    row = rows[0]
    assert row["phase"] == "discovery"
    assert row["schema_name"] == "candidate-set-v1"
    assert row["provider"] == "structured_model"
    assert row["status"] == "completed"
    assert row["input_tokens"] == 90


def test_stale_generation_drops_the_audit_row(environment: dict[str, object]) -> None:
    observer = _observer(environment, generation=999)
    observer.recorded(_audit())  # type: ignore[attr-defined]

    assert _model_call_rows(environment["database"]) == []  # type: ignore[arg-type]


def test_audit_for_a_non_holder_phase_is_dropped(environment: dict[str, object]) -> None:
    observer = _observer(environment)
    observer.recorded(_audit(phase="attack_path"))  # type: ignore[attr-defined]

    assert _model_call_rows(environment["database"]) == []  # type: ignore[arg-type]
