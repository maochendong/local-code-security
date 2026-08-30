from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path

from code_security.adapters.sqlite import _MIGRATIONS, SQLiteScanRepository
from code_security.application.bootstrap import build_in_process_executor
from code_security.config import (
    AgentConfig,
    DeepScanPolicy,
    ExecutionConfig,
    ResourceLimits,
    SchedulerConfig,
    SemgrepConfig,
    default_config,
)
from code_security.domain import ScanStatus
from code_security.domain.models import sha256_text


def _affinity(label: str) -> str:
    return sha256_text(f"executor-affinity:{label}")


def _submit(
    repository: SQLiteScanRepository,
    scan_id: str,
    *,
    affinity: str,
    now: float,
) -> None:
    repository.submit(
        scan_id=scan_id,
        target_id=f"target-{scan_id}",
        target_path=f"/repositories/{scan_id}",
        output_dir=f"/scan-output/{scan_id}",
        executor_affinity_digest=affinity,
        resource_budget={
            "maxWallClockSeconds": 60,
            "maxModelCalls": 4,
            "maxAgentTasks": 3,
            "maxTotalInputTokens": 1000,
        },
        now=now,
    )


def _create_v3_database_with_legacy_queue(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute(
            """
            CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                checksum TEXT NOT NULL,
                applied_at REAL NOT NULL
            )
            """
        )
        for version, (name, statements) in enumerate(_MIGRATIONS[:3], start=1):
            for statement in statements:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations VALUES(?,?,?,?)",
                (version, name, sha256_text("\n".join(statements)), 1.0),
            )
        connection.execute(
            "INSERT INTO security_targets VALUES(?,?,?,?,?,?)",
            ("legacy-target", "/repositories/legacy", "legacy", None, 1.0, 1.0),
        )
        connection.execute(
            """
            INSERT INTO scans(
              scan_id,target_id,mode,status,phase,scope,output_dir,recipe_json,
              resource_budget_json,queued_at,created_at,updated_at
            ) VALUES(?,?,'standard','queued','queued','.',?,?,?,1.0,1.0,1.0)
            """,
            (
                "legacy-scan",
                "legacy-target",
                "/scan-output/legacy",
                "{}",
                json.dumps(
                    {
                        "maxWallClockSeconds": 60,
                        "maxModelCalls": 4,
                        "maxAgentTasks": 3,
                        "maxTotalInputTokens": 1000,
                    }
                ),
            ),
        )
        connection.execute(
            "INSERT INTO scan_progress(scan_id,updated_at) VALUES('legacy-scan',1.0)"
        )
        connection.execute(
            """
            INSERT INTO scan_events(
              scan_id,seq,event_type,phase,payload_json,created_at,is_terminal
            ) VALUES('legacy-scan',1,'scan.queued','queued','{}',1.0,0)
            """
        )
        connection.commit()
    finally:
        connection.close()


def test_claim_filters_affinity_before_fifo_and_cross_repository_takeover(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ledger.sqlite3"
    first_process = SQLiteScanRepository(path)
    first_process.initialize(now=1.0)
    _submit(first_process, "incompatible-first", affinity=_affinity("a"), now=2.0)
    _submit(first_process, "compatible-second", affinity=_affinity("b"), now=3.0)

    second_process = SQLiteScanRepository(path)
    lease = second_process.claim_next(
        executor_id="executor-b",
        executor_affinity_digest=_affinity("b"),
        lease_id="lease-b",
        now=4.0,
        lease_ttl_seconds=30,
    )

    assert lease is not None
    assert lease.scan_id == "compatible-second"
    assert first_process.get_scan("incompatible-first").status is ScanStatus.QUEUED


def test_v3_upgrade_keeps_legacy_queue_visible_but_unclaimable(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ledger.sqlite3"
    _create_v3_database_with_legacy_queue(path)

    repository = SQLiteScanRepository(path)
    repository.initialize(now=2.0)

    assert repository.schema_version() == 8
    legacy = repository.get_scan("legacy-scan")
    assert legacy.status is ScanStatus.QUEUED
    assert legacy.executor_affinity_digest is None
    assert repository.get_scan_context("legacy-scan").executor_affinity_digest is None
    assert [event.event_type for event in repository.events_since("legacy-scan")] == [
        "scan.queued",
        "scan.executor_affinity_unavailable",
    ]

    _submit(repository, "compatible", affinity=_affinity("b"), now=3.0)
    lease = repository.claim_next(
        executor_id="executor-b",
        executor_affinity_digest=_affinity("b"),
        lease_id="lease-b",
        now=4.0,
        lease_ttl_seconds=30,
    )

    assert lease is not None and lease.scan_id == "compatible"
    assert repository.get_scan("legacy-scan").status is ScanStatus.QUEUED


def test_executor_affinity_excludes_limits_but_covers_execution_identity(
    tmp_path: Path,
) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    base = replace(default_config(), state_dir=tmp_path / "state")
    limits_only = replace(
        base,
        scheduler=SchedulerConfig(
            max_active_scans=2,
            per_target_limit=1,
            lease_seconds=60,
            heartbeat_seconds=10,
            poll_seconds=0.5,
        ),
        limits=ResourceLimits(60, 1, 1, 100),
        deep_limits=ResourceLimits(120, 2, 2, 200),
    )

    base_digest = build_in_process_executor(
        base, repository
    ).executor_affinity_digest
    assert len(base_digest) == 64
    assert (
        build_in_process_executor(limits_only, repository).executor_affinity_digest
        == base_digest
    )

    changed_profile = replace(
        base,
        models={"local": replace(base.model, model="different-model")},
    )
    changed_route = replace(
        base,
        models={
            **base.models,
            "alternate": replace(base.model, name="alternate", model="alternate-model"),
        },
        execution=ExecutionConfig(discovery="model:alternate"),
    )
    changed_semgrep = replace(
        base,
        semgrep=replace(base.semgrep, expected_version="1.170.1"),
    )
    changed_deep = replace(
        base,
        deep_scan=DeepScanPolicy(
            stop_after_no_new=2,
            max_discovery_passes=7,
            stop_after_consecutive_errors=2,
        ),
    )

    for changed in (changed_profile, changed_route, changed_semgrep, changed_deep):
        assert (
            build_in_process_executor(changed, repository).executor_affinity_digest
            != base_digest
        )


def test_executor_affinity_binds_agent_task_model_call_cap(tmp_path: Path) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    base = replace(default_config(), state_dir=tmp_path / "state")
    agent = AgentConfig(
        command=("reference-agent",),
        protocol="code-security-agent-jsonl/v1",
        model_profile=base.selected_model,
        max_model_calls_per_task=8,
    )
    configured = replace(
        base,
        agents={"reference": agent},
        execution=ExecutionConfig(discovery="agent:reference"),
    )
    changed = replace(
        configured,
        agents={"reference": replace(agent, max_model_calls_per_task=9)},
    )

    assert (
        build_in_process_executor(configured, repository).executor_affinity_digest
        != build_in_process_executor(changed, repository).executor_affinity_digest
    )


def test_executor_affinity_covers_configured_semgrep_rule_content(tmp_path: Path) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    base = replace(
        default_config(),
        state_dir=tmp_path / "state",
        semgrep=SemgrepConfig(rules_path=rules),
    )

    before = build_in_process_executor(base, repository).executor_affinity_digest
    rules.write_text("rules:\n  - id: changed\n", encoding="utf-8")
    after = build_in_process_executor(base, repository).executor_affinity_digest

    assert before != after
