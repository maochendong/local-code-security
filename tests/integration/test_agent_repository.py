from __future__ import annotations

import sqlite3
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest

from code_security.adapters.sqlite import (
    _MIGRATION_1,
    _MIGRATION_2,
    _MIGRATION_3,
    _MIGRATION_4,
    _MIGRATION_5,
    _MIGRATION_6,
    _MIGRATION_7,
    _MIGRATION_8,
    AgentSubmissionEntry,
    AgentSubmissionRecord,
    AgentSubmissionStatus,
    AgentTaskEntry,
    AgentTaskStatus,
    CancelOutcome,
    Lease,
    RepositoryError,
    SQLiteScanRepository,
)
from code_security.domain.models import sha256_text
from code_security.domain.states import ScanPhase, ScanStatus

pytestmark = pytest.mark.integration


@pytest.fixture
def repository(tmp_path: Path) -> SQLiteScanRepository:
    result = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    result.initialize(now=1.0)
    return result


def claim_discovery_scan(
    repository: SQLiteScanRepository,
    scan_id: str,
    *,
    now: float = 10.0,
) -> Lease:
    repository.submit(
        scan_id=scan_id,
        executor_affinity_digest="f" * 64,
        target_id=f"target-{scan_id}",
        target_path=f"/repositories/{scan_id}",
        output_dir=f"/scan-output/{scan_id}",
        now=now,
    )
    lease = repository.claim_next(
        executor_id=f"executor-{scan_id}",
        executor_affinity_digest="f" * 64,
        lease_id=f"lease-{scan_id}",
        now=now + 1,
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
            scan_id=scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            expected_phase=expected,
            requested_phase=requested,
            now=now + 2 + offset,
        )
        expected = requested
    return lease


def task_entry(
    task_id: str,
    *,
    phase: ScanPhase = ScanPhase.DISCOVERY,
    parent_task_id: str | None = None,
) -> AgentTaskEntry:
    return AgentTaskEntry(
        task_id=task_id,
        phase=phase,
        backend="local-agent",
        protocol="code-security-agent-jsonl/v1",
        agent_name="fake-agent",
        agent_version="0.1.0",
        request_digest=sha256_text(f"request:{task_id}"),
        schema_name="candidate-set/v1",
        schema_digest=sha256_text("schema:candidate-set-v1"),
        prompt_digest=sha256_text(f"prompt:{task_id}"),
        parent_task_id=parent_task_id,
    )


def submission_entry(submission_id: str, payload: str) -> AgentSubmissionEntry:
    return AgentSubmissionEntry(
        submission_id=submission_id,
        canonicalization_version="rfc8785-v1",
        payload_digest=sha256_text(payload),
        artifact_digest=sha256_text(f"artifact:{payload}"),
        host_path=f"scan/tasks/host/{submission_id}.json",
    )


def begin_task(
    repository: SQLiteScanRepository,
    lease: Lease,
    task_id: str,
    *,
    now: float = 20.0,
) -> None:
    assert repository.begin_agent_task(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task=task_entry(task_id),
        now=now,
    )


def begin_running_task(
    repository: SQLiteScanRepository,
    lease: Lease,
    task_id: str,
    *,
    now: float = 20.0,
) -> None:
    begin_task(repository, lease, task_id, now=now)
    assert repository.mark_agent_task_running(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id=task_id,
        now=now + 1,
    )


def stage(
    repository: SQLiteScanRepository,
    lease: Lease,
    task_id: str,
    submission_id: str,
    payload: str,
    *,
    now: float = 30.0,
) -> AgentSubmissionRecord:
    record = repository.stage_agent_submission(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id=task_id,
        submission=submission_entry(submission_id, payload),
        now=now,
    )
    assert record is not None
    return record


def complete(
    repository: SQLiteScanRepository,
    lease: Lease,
    task_id: str,
    submission: AgentSubmissionRecord,
    *,
    now: float = 40.0,
) -> None:
    assert repository.record_agent_completion(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id=task_id,
        submission_id=submission.submission_id,
        payload_digest=submission.payload_digest,
        input_tokens=42_000,
        output_tokens=3_100,
        now=now,
    )


def migration_rows(path: Path) -> list[sqlite3.Row]:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    try:
        return connection.execute(
            "SELECT version,name,checksum,applied_at FROM schema_migrations ORDER BY version"
        ).fetchall()
    finally:
        connection.close()


def table_names(path: Path) -> set[str]:
    connection = sqlite3.connect(path)
    try:
        return {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    finally:
        connection.close()


def test_migration_chain_applies_all_versions_on_a_new_database(tmp_path: Path) -> None:
    repository = SQLiteScanRepository(tmp_path / "ledger.sqlite3")
    repository.initialize(now=1.0)
    assert repository.schema_version() == 8
    rows = migration_rows(repository.database_path)
    assert [(row["version"], row["name"]) for row in rows] == [
        (1, "m1-active-ledger"),
        (2, "m2-agent-ledger"),
        (3, "m3-deep-and-public-mcp"),
        (4, "m4-executor-affinity"),
        (5, "m5-authoritative-findings"),
        (6, "m6-authoritative-model-usage"),
        (7, "m7-authoritative-control-coverage"),
        (8, "m8-marker-aware-control-artifacts"),
    ]
    assert rows[0]["checksum"] == sha256_text("\n".join(_MIGRATION_1))
    assert rows[1]["checksum"] == sha256_text("\n".join(_MIGRATION_2))
    assert rows[2]["checksum"] == sha256_text("\n".join(_MIGRATION_3))
    assert rows[3]["checksum"] == sha256_text("\n".join(_MIGRATION_4))
    assert rows[4]["checksum"] == sha256_text("\n".join(_MIGRATION_5))
    assert rows[5]["checksum"] == sha256_text("\n".join(_MIGRATION_6))
    assert rows[6]["checksum"] == sha256_text("\n".join(_MIGRATION_7))
    assert rows[7]["checksum"] == sha256_text("\n".join(_MIGRATION_8))
    assert {"agent_tasks", "agent_submissions"} <= table_names(repository.database_path)
    repository.initialize(now=2.0)
    rows = migration_rows(repository.database_path)
    assert [(row["version"], row["applied_at"]) for row in rows] == [
        (1, 1.0),
        (2, 1.0),
        (3, 1.0),
        (4, 1.0),
        (5, 1.0),
        (6, 1.0),
        (7, 1.0),
        (8, 1.0),
    ]


def test_migration_upgrades_a_v1_database_without_touching_its_checksum(tmp_path: Path) -> None:
    path = tmp_path / "ledger.sqlite3"
    connection = sqlite3.connect(path)
    try:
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
        for statement in _MIGRATION_1:
            connection.execute(statement)
        connection.execute(
            "INSERT INTO schema_migrations(version,name,checksum,applied_at) VALUES(?,?,?,?)",
            (1, "m1-active-ledger", sha256_text("\n".join(_MIGRATION_1)), 0.5),
        )
        connection.commit()
    finally:
        connection.close()

    repository = SQLiteScanRepository(path)
    repository.initialize(now=1.0)
    assert repository.schema_version() == 8
    rows = migration_rows(path)
    assert [(row["version"], row["name"]) for row in rows] == [
        (1, "m1-active-ledger"),
        (2, "m2-agent-ledger"),
        (3, "m3-deep-and-public-mcp"),
        (4, "m4-executor-affinity"),
        (5, "m5-authoritative-findings"),
        (6, "m6-authoritative-model-usage"),
        (7, "m7-authoritative-control-coverage"),
        (8, "m8-marker-aware-control-artifacts"),
    ]
    assert rows[0]["checksum"] == sha256_text("\n".join(_MIGRATION_1))
    assert rows[0]["applied_at"] == 0.5
    assert rows[1]["checksum"] == sha256_text("\n".join(_MIGRATION_2))
    assert rows[2]["checksum"] == sha256_text("\n".join(_MIGRATION_3))
    assert rows[3]["checksum"] == sha256_text("\n".join(_MIGRATION_4))
    assert rows[4]["checksum"] == sha256_text("\n".join(_MIGRATION_5))
    assert rows[5]["checksum"] == sha256_text("\n".join(_MIGRATION_6))
    assert rows[6]["checksum"] == sha256_text("\n".join(_MIGRATION_7))
    assert rows[7]["checksum"] == sha256_text("\n".join(_MIGRATION_8))
    assert {"agent_tasks", "agent_submissions"} <= table_names(path)
    repository.initialize(now=2.0)
    assert repository.schema_version() == 8
    repository.submit(
        scan_id="upgraded",
        executor_affinity_digest="f" * 64,
        target_id="target-upgraded",
        target_path="/repositories/upgraded",
        output_dir="/scan-output/upgraded",
        now=10.0,
    )
    assert repository.get_scan("upgraded").status is ScanStatus.QUEUED


def test_migration_v6_conservatively_backfills_request_usage_and_progress(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ledger.sqlite3"
    migrations = (
        ("m1-active-ledger", _MIGRATION_1),
        ("m2-agent-ledger", _MIGRATION_2),
        ("m3-deep-and-public-mcp", _MIGRATION_3),
        ("m4-executor-affinity", _MIGRATION_4),
        ("m5-authoritative-findings", _MIGRATION_5),
    )
    connection = sqlite3.connect(path)
    try:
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
        for version, (name, statements) in enumerate(migrations, start=1):
            for statement in statements:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations VALUES(?,?,?,?)",
                (version, name, sha256_text("\n".join(statements)), 1.0),
            )
        connection.execute(
            "INSERT INTO security_targets VALUES(?,?,?,?,?,?)",
            ("target", "/repositories/target", "target", None, 1.0, 1.0),
        )
        connection.execute(
            """
            INSERT INTO scans(
              scan_id,target_id,mode,status,phase,scope,output_dir,recipe_json,
              resource_budget_json,queued_at,created_at,updated_at
            ) VALUES('scan','target','standard','running','discovery','.',
              '/output','{}','{}',1.0,1.0,1.0)
            """
        )
        connection.execute(
            """
            INSERT INTO scan_progress(
              scan_id,model_calls,measured_input_tokens,
              input_usage_unavailable_calls,updated_at
            ) VALUES('scan',1,0,1,1.0)
            """
        )
        connection.execute(
            """
            INSERT INTO model_calls(
              call_id,scan_id,phase,schema_name,provider,model,context_window,
              working_context,estimated_input_tokens,input_tokens,output_tokens,
              usage_available,schema_attempts,request_digest,status,error_code,created_at
            ) VALUES('legacy-call','scan','discovery','candidate-set-v1','local',
              'local',131072,65536,100,NULL,NULL,0,2,?,'failed','MODEL_HTTP_ERROR',1.0)
            """,
            ("a" * 64,),
        )
        connection.commit()
    finally:
        connection.close()

    repository = SQLiteScanRepository(path)
    repository.initialize(now=2.0)

    call = repository.model_calls("scan")[0]
    assert call.request_count == 2
    assert call.measured_input_tokens == 0
    assert call.measured_output_tokens == 0
    assert call.usage_unavailable_count == 2
    progress = repository.scan_progress("scan")
    assert progress["model_calls"] == 2
    assert progress["measured_input_tokens"] == 0
    assert progress["input_usage_unavailable_calls"] == 2


def test_migration_checksum_mismatch_is_rejected_for_each_version(tmp_path: Path) -> None:
    for version in (1, 2, 3, 4, 5, 6, 7):
        path = tmp_path / f"ledger-{version}.sqlite3"
        repository = SQLiteScanRepository(path)
        repository.initialize(now=1.0)
        connection = sqlite3.connect(path)
        try:
            connection.execute(
                "UPDATE schema_migrations SET checksum='corrupt' WHERE version=?",
                (version,),
            )
            connection.commit()
        finally:
            connection.close()
        with pytest.raises(RepositoryError, match="checksum"):
            repository.initialize(now=2.0)


def test_begin_agent_task_is_fenced_counted_and_idempotent(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    entry = task_entry("task-1")
    assert not repository.begin_agent_task(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        task=entry,
        now=20.0,
    )
    assert repository.begin_agent_task(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task=entry,
        now=20.0,
    )
    record = repository.agent_task("task-1")
    assert record.status is AgentTaskStatus.STARTING
    assert record.scan_id == "scan-1"
    assert record.phase is ScanPhase.DISCOVERY
    assert record.lease_generation == lease.generation
    datetime.fromisoformat(record.created_at)
    assert repository.scan_progress("scan-1")["agent_tasks"] == 1

    assert repository.begin_agent_task(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task=entry,
        now=21.0,
    )
    assert repository.scan_progress("scan-1")["agent_tasks"] == 1
    with pytest.raises(RepositoryError, match="conflicting payload"):
        repository.begin_agent_task(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task=replace(entry, backend="other-backend"),
            now=22.0,
        )
    with pytest.raises(ValueError, match="execution phase"):
        repository.begin_agent_task(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task=task_entry("task-bad-phase", phase=ScanPhase.INVENTORY),
            now=22.0,
        )
    assert not repository.begin_agent_task(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task=task_entry("task-wrong-phase", phase=ScanPhase.VALIDATION),
        now=22.0,
    )

    assert repository.begin_agent_task(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task=task_entry("task-2", parent_task_id="task-1"),
        now=23.0,
    )
    assert repository.agent_task("task-2").parent_task_id == "task-1"
    with pytest.raises(RepositoryError, match="parent"):
        repository.begin_agent_task(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task=task_entry("task-3", parent_task_id="missing-parent"),
            now=24.0,
        )
    event_types = [event.event_type for event in repository.events_since("scan-1")]
    assert event_types.count("agent.task_started") == 2


def test_stage_agent_submission_replays_idempotently_and_rejects_conflicts(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    staged = stage(repository, lease, "task-1", "submission-1", "payload-a")
    assert staged.status is AgentSubmissionStatus.STAGED
    assert staged.task_id == "task-1"
    assert staged.scan_id == "scan-1"
    datetime.fromisoformat(staged.staged_at)
    assert repository.agent_task("task-1").status is AgentTaskStatus.SUBMISSION_STAGED

    replay = repository.stage_agent_submission(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        submission=submission_entry("submission-1-retry", "payload-a"),
        now=31.0,
    )
    assert replay == staged
    with pytest.raises(RepositoryError, match="different submission payload"):
        repository.stage_agent_submission(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="task-1",
            submission=submission_entry("submission-2", "payload-b"),
            now=32.0,
        )
    with pytest.raises(RepositoryError, match="unknown agent task"):
        repository.stage_agent_submission(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="missing",
            submission=submission_entry("submission-3", "payload-c"),
            now=32.0,
        )

    begin_task(repository, lease, "task-2", now=33.0)
    with pytest.raises(RepositoryError, match="not running"):
        repository.stage_agent_submission(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="task-2",
            submission=submission_entry("submission-4", "payload-d"),
            now=34.0,
        )
    assert (
        repository.stage_agent_submission(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation + 1,
            task_id="task-2",
            submission=submission_entry("submission-4", "payload-d"),
            now=34.0,
        )
        is None
    )
    assert repository.count_unabandoned_staged_submissions("scan-1") == 1


def test_record_agent_completion_validates_digest_and_records_usage(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    staged = stage(repository, lease, "task-1", "submission-1", "payload-a")
    with pytest.raises(RepositoryError, match="unknown submission"):
        repository.record_agent_completion(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="task-1",
            submission_id="submission-missing",
            payload_digest=staged.payload_digest,
            input_tokens=None,
            output_tokens=None,
            now=40.0,
        )
    with pytest.raises(RepositoryError, match="does not match"):
        repository.record_agent_completion(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="task-1",
            submission_id="submission-1",
            payload_digest=sha256_text("other-payload"),
            input_tokens=None,
            output_tokens=None,
            now=40.0,
        )
    with pytest.raises(ValueError, match="both input and output"):
        repository.record_agent_completion(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="task-1",
            submission_id="submission-1",
            payload_digest=staged.payload_digest,
            input_tokens=5,
            output_tokens=None,
            now=40.0,
        )

    complete(repository, lease, "task-1", staged)
    submission = repository.agent_submission("submission-1")
    assert submission.status is AgentSubmissionStatus.COMPLETION_RECEIVED
    assert submission.completion_received_at is not None
    datetime.fromisoformat(submission.completion_received_at)
    task = repository.agent_task("task-1")
    assert task.status is AgentTaskStatus.COMPLETION_RECEIVED
    assert task.completed_at is not None
    assert task.input_tokens == 42_000
    assert task.output_tokens == 3_100
    assert task.usage_available

    complete(repository, lease, "task-1", staged, now=41.0)
    with pytest.raises(RepositoryError, match="usage"):
        repository.record_agent_completion(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="task-1",
            submission_id="submission-1",
            payload_digest=staged.payload_digest,
            input_tokens=1,
            output_tokens=2,
            now=42.0,
        )

    begin_running_task(repository, lease, "task-2", now=43.0)
    staged_2 = stage(repository, lease, "task-2", "submission-2", "payload-b", now=44.0)
    assert not repository.record_agent_completion(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        task_id="task-2",
        submission_id=staged_2.submission_id,
        payload_digest=staged_2.payload_digest,
        input_tokens=None,
        output_tokens=None,
        now=45.0,
    )


def test_promote_after_cancel_affects_zero_rows_and_abandons(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    staged = stage(repository, lease, "task-1", "submission-1", "payload-a")
    complete(repository, lease, "task-1", staged)
    assert (
        repository.request_cancel(
            scan_id="scan-1", idempotency_key="cancel-1", reason="user", now=41.0
        )
        is CancelOutcome.ACCEPTED_RUNNING
    )
    assert not repository.promote_agent_submission(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        submission_id="submission-1",
        payload_digest=staged.payload_digest,
        now=42.0,
    )
    submission = repository.agent_submission("submission-1")
    assert submission.status is AgentSubmissionStatus.ABANDONED
    assert submission.abandoned_at is not None
    assert repository.agent_task("task-1").status is AgentTaskStatus.ABANDONED
    assert repository.count_unabandoned_staged_submissions("scan-1") == 0


def test_promote_before_cancel_commits_and_survives(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    staged = stage(repository, lease, "task-1", "submission-1", "payload-a")
    complete(repository, lease, "task-1", staged)
    assert repository.promote_agent_submission(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        submission_id="submission-1",
        payload_digest=staged.payload_digest,
        now=41.0,
    )
    submission = repository.agent_submission("submission-1")
    assert submission.status is AgentSubmissionStatus.PROMOTED
    assert submission.promoted_at is not None
    assert repository.agent_task("task-1").status is AgentTaskStatus.PROMOTED
    assert repository.count_unabandoned_staged_submissions("scan-1") == 0

    assert repository.promote_agent_submission(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        submission_id="submission-1",
        payload_digest=staged.payload_digest,
        now=42.0,
    )
    repository.request_cancel(scan_id="scan-1", idempotency_key="cancel-1", reason="user", now=43.0)
    assert repository.agent_submission("submission-1").status is AgentSubmissionStatus.PROMOTED


def test_stale_fence_promote_returns_false_and_abandons(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    staged = stage(repository, lease, "task-1", "submission-1", "payload-a")
    assert not repository.promote_agent_submission(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        task_id="task-1",
        submission_id="submission-1",
        payload_digest=staged.payload_digest,
        now=40.0,
    )
    assert repository.agent_submission("submission-1").status is AgentSubmissionStatus.ABANDONED
    assert repository.agent_task("task-1").status is AgentTaskStatus.ABANDONED
    assert not repository.promote_agent_submission(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        submission_id="missing",
        payload_digest=sha256_text("unknown"),
        now=41.0,
    )


def test_abandon_agent_submissions_by_scan_and_task_and_count(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1", now=20.0)
    begin_running_task(repository, lease, "task-2", now=22.0)
    begin_running_task(repository, lease, "task-3", now=24.0)
    stage(repository, lease, "task-1", "submission-1", "payload-a", now=30.0)
    staged_2 = stage(repository, lease, "task-2", "submission-2", "payload-b", now=31.0)
    complete(repository, lease, "task-2", staged_2, now=32.0)
    assert repository.count_unabandoned_staged_submissions("scan-1") == 2

    assert repository.abandon_agent_submissions(scan_id="scan-1", task_id="task-1", now=50.0) == 1
    assert repository.agent_submission("submission-1").status is AgentSubmissionStatus.ABANDONED
    assert repository.agent_task("task-1").status is AgentTaskStatus.ABANDONED
    assert repository.count_unabandoned_staged_submissions("scan-1") == 1

    assert repository.abandon_agent_submissions(scan_id="scan-1", now=51.0) == 1
    assert repository.agent_submission("submission-2").status is AgentSubmissionStatus.ABANDONED
    assert repository.agent_task("task-2").status is AgentTaskStatus.ABANDONED
    assert repository.agent_task("task-3").status is AgentTaskStatus.RUNNING
    assert repository.count_unabandoned_staged_submissions("scan-1") == 0
    assert repository.abandon_agent_submissions(scan_id="scan-1", now=52.0) == 0
    with pytest.raises(KeyError):
        repository.abandon_agent_submissions(scan_id="missing", now=53.0)


def test_pending_submission_stays_abandonable_after_scan_terminal(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    stage(repository, lease, "task-1", "submission-1", "payload-a")
    assert repository.finish_without_contract(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.FAILED,
        terminal_reason="engine_failed",
        error_code="ENGINE_FAILED",
        now=60.0,
    )
    assert repository.get_scan("scan-1").status is ScanStatus.FAILED
    terminal_events = repository.events_since("scan-1")
    assert terminal_events[-1].is_terminal
    terminal_watermark = terminal_events[-1].seq
    assert repository.abandon_agent_submissions(scan_id="scan-1", now=61.0) == 1
    submission = repository.agent_submission("submission-1")
    assert submission.status is AgentSubmissionStatus.ABANDONED
    assert repository.agent_task("task-1").status is AgentTaskStatus.ABANDONED
    events_after_cleanup = repository.events_since("scan-1")
    assert events_after_cleanup[-1].seq == terminal_watermark
    assert events_after_cleanup[-1].is_terminal


def test_late_promotion_abandons_private_rows_without_advancing_terminal_watermark(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    staged = stage(repository, lease, "task-1", "submission-1", "payload-a")
    assert repository.finish_without_contract(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.FAILED,
        terminal_reason="engine_failed",
        error_code="ENGINE_FAILED",
        now=60.0,
    )
    terminal_watermark = repository.events_since("scan-1")[-1].seq

    assert not repository.promote_agent_submission(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        submission_id="submission-1",
        payload_digest=staged.payload_digest,
        now=61.0,
    )

    assert repository.agent_submission("submission-1").status is AgentSubmissionStatus.ABANDONED
    assert repository.agent_task("task-1").status is AgentTaskStatus.ABANDONED
    events = repository.events_since("scan-1")
    assert events[-1].seq == terminal_watermark
    assert events[-1].is_terminal


def test_late_task_failure_updates_private_rows_without_advancing_terminal_watermark(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_running_task(repository, lease, "task-1")
    stage(repository, lease, "task-1", "submission-1", "payload-a")
    assert repository.finish_without_contract(
        scan_id="scan-1",
        lease_id=lease.lease_id,
        generation=lease.generation,
        status=ScanStatus.INTERRUPTED,
        terminal_reason="coordinator_shutdown",
        error_code="COORDINATOR_SHUTDOWN",
        now=60.0,
    )
    terminal_watermark = repository.events_since("scan-1")[-1].seq

    assert repository.mark_agent_task_failed(
        scan_id="scan-1",
        task_id="task-1",
        error_code="AGENT_CANCELLED",
        error_message="agent stopped after coordinator cancellation",
        now=61.0,
    )

    assert repository.agent_submission("submission-1").status is AgentSubmissionStatus.ABANDONED
    assert repository.agent_task("task-1").status is AgentTaskStatus.FAILED
    events = repository.events_since("scan-1")
    assert events[-1].seq == terminal_watermark
    assert events[-1].is_terminal


def test_agent_task_running_exited_and_failed_transitions(
    repository: SQLiteScanRepository,
) -> None:
    lease = claim_discovery_scan(repository, "scan-1")
    begin_task(repository, lease, "task-1")
    assert not repository.mark_agent_task_running(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation + 1,
        task_id="task-1",
        now=21.0,
    )
    assert repository.mark_agent_task_running(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        now=21.0,
    )
    task = repository.agent_task("task-1")
    assert task.status is AgentTaskStatus.RUNNING
    assert task.started_at is not None
    datetime.fromisoformat(task.started_at)
    assert repository.mark_agent_task_running(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        task_id="task-1",
        now=22.0,
    )
    with pytest.raises(RepositoryError, match="unknown agent task"):
        repository.mark_agent_task_running(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=lease.generation,
            task_id="missing",
            now=22.0,
        )

    assert repository.mark_agent_task_exited(
        scan_id=lease.scan_id, task_id="task-1", exit_code=0, now=23.0
    )
    task = repository.agent_task("task-1")
    assert task.exit_code == 0
    assert task.exited_at is not None
    assert repository.mark_agent_task_exited(
        scan_id=lease.scan_id, task_id="task-1", exit_code=0, now=24.0
    )
    with pytest.raises(RepositoryError, match="different code"):
        repository.mark_agent_task_exited(
            scan_id=lease.scan_id, task_id="task-1", exit_code=1, now=25.0
        )
    assert not repository.mark_agent_task_exited(
        scan_id=lease.scan_id, task_id="missing", exit_code=0, now=25.0
    )

    begin_running_task(repository, lease, "task-2", now=26.0)
    stage(repository, lease, "task-2", "submission-2", "payload-b", now=27.0)
    assert repository.mark_agent_task_failed(
        scan_id=lease.scan_id,
        task_id="task-2",
        error_code="AGENT_TASK_TIMEOUT",
        error_message="task deadline exceeded",
        now=28.0,
    )
    task = repository.agent_task("task-2")
    assert task.status is AgentTaskStatus.FAILED
    assert task.error_code == "AGENT_TASK_TIMEOUT"
    assert task.error_message == "task deadline exceeded"
    assert repository.agent_submission("submission-2").status is AgentSubmissionStatus.ABANDONED
    assert repository.mark_agent_task_failed(
        scan_id=lease.scan_id,
        task_id="task-2",
        error_code="AGENT_TASK_TIMEOUT",
        error_message="task deadline exceeded",
        now=29.0,
    )
    with pytest.raises(RepositoryError, match="different error"):
        repository.mark_agent_task_failed(
            scan_id=lease.scan_id,
            task_id="task-2",
            error_code="AGENT_EXITED",
            error_message="process exited",
            now=30.0,
        )
    assert not repository.mark_agent_task_failed(
        scan_id=lease.scan_id,
        task_id="missing",
        error_code="AGENT_EXITED",
        error_message="process exited",
        now=30.0,
    )
