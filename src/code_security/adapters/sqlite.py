from __future__ import annotations

import json
import math
import re
import sqlite3
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from functools import cache
from importlib.resources import files as resource_files
from pathlib import Path
from typing import Any, Final

from code_security.contracts.canonical import canonical_sha256
from code_security.domain.controls import (
    CONTROL_PROFILES,
    ControlAssessmentMode,
    ControlCatalog,
)
from code_security.domain.coverage import BASELINE_RISK_SURFACES
from code_security.domain.errors import DomainError
from code_security.domain.identity import StrongCandidateIdentity, finding_fingerprint
from code_security.domain.models import (
    canonical_relative_path,
    digest_components,
    require_sha256,
    sha256_text,
)
from code_security.domain.states import (
    ScanPhase,
    ScanStatus,
    require_phase_transition,
)

MIGRATION_VERSION: Final = 8
REQUIRED_ARTIFACT_KINDS: Final = frozenset(
    {"manifest", "findings", "coverage", "report", "sarif"}
)
CONTROL_REQUIRED_ARTIFACT_KINDS: Final = frozenset(
    {*REQUIRED_ARTIFACT_KINDS, "control_coverage"}
)
ALLOWED_ARTIFACT_KINDS: Final = CONTROL_REQUIRED_ARTIFACT_KINDS
_CONTROL_REJECTION_REASON_PATTERN: Final = re.compile(r"^[a-z][a-z0-9_]{0,127}$")
_CONTROL_OBSERVATION_ID_PATTERN: Final = re.compile(
    r"^control-observation:[0-9a-f]{64}$"
)
_CONTROL_REJECTION_ID_PATTERN: Final = re.compile(r"^control-rejection:[0-9a-f]{64}$")
_CONTROL_OBSERVATION_ROLES: Final = frozenset(
    {"entrypoint", "source", "root_control", "sink", "evidence"}
)
_FROZEN_CONTROL_COUNT: Final = 110
_FROZEN_MANUAL_CONTROL_IDS: Final = (
    "AC-007",
    "AC-008",
    "AC-011",
    "AC-017",
    "AC-018",
    "DP-004",
    "DP-026",
    "DP-027",
    "MB-001",
    "MB-002",
    "MB-003",
    "MB-004",
    "MB-005",
    "MB-006",
    "MB-007",
    "TR-004",
    "TX-003",
    "TX-004",
    "TX-005",
    "TX-006",
    "TX-007",
    "TX-008",
    "TX-009",
)
_FROZEN_MANUAL_CONTROL_SQL: Final = ",".join(
    f"'{control_id}'" for control_id in _FROZEN_MANUAL_CONTROL_IDS
)


class RepositoryError(RuntimeError):
    pass


class CancelOutcome(StrEnum):
    CANCELLED_QUEUED = "cancelled_queued"
    ACCEPTED_RUNNING = "accepted_running"
    ALREADY_REQUESTED = "already_requested"
    ALREADY_TERMINAL = "already_terminal"


@dataclass(frozen=True, slots=True)
class ScanRecord:
    scan_id: str
    target_id: str
    status: ScanStatus
    phase: ScanPhase
    lease_id: str | None
    lease_generation: int
    executor_id: str | None
    lease_expires_at: float | None
    terminal_reason: str | None
    requested_by: str | None = None
    submission_session_id: str | None = None
    executor_affinity_digest: str | None = None


@dataclass(frozen=True, slots=True)
class ScanContext:
    scan_id: str
    target_id: str
    target_path: str
    output_dir: str
    mode: str
    scope: str
    recipe: Mapping[str, Any]
    resource_budget: Mapping[str, Any]
    executor_affinity_digest: str | None = None


@dataclass(frozen=True, slots=True)
class Lease:
    scan_id: str
    target_id: str
    executor_id: str
    lease_id: str
    generation: int
    expires_at: float


@dataclass(frozen=True, slots=True)
class ScanEvent:
    scan_id: str
    seq: int
    event_type: str
    phase: ScanPhase
    payload: Mapping[str, Any]
    created_at: float
    is_terminal: bool


@dataclass(frozen=True, slots=True)
class ScanEventPage:
    scan_id: str
    status: ScanStatus
    events: tuple[ScanEvent, ...]
    global_latest_seq: int
    has_more: bool


@dataclass(frozen=True, slots=True)
class ArtifactToSeal:
    kind: str
    relative_path: str
    media_type: str
    sha256: str

    def __post_init__(self) -> None:
        if self.kind not in ALLOWED_ARTIFACT_KINDS:
            raise ValueError(f"unknown artifact kind: {self.kind}")
        object.__setattr__(self, "relative_path", canonical_relative_path(self.relative_path))
        if not self.media_type.strip():
            raise ValueError("artifact media_type must not be empty")
        object.__setattr__(self, "sha256", require_sha256(self.sha256))


@dataclass(frozen=True, slots=True)
class ReapedScan:
    scan_id: str
    status: ScanStatus


@dataclass(frozen=True, slots=True)
class InventoryFileEntry:
    path: str
    digest: str | None
    language: str
    size_bytes: int
    token_estimate: int
    disposition: str = "pending"
    machine_reason: str | None = None
    last_attempt_phase: ScanPhase | None = None
    review_batch: str | None = None


@dataclass(frozen=True, slots=True)
class FileDispositionEntry:
    path: str
    disposition: str
    machine_reason: str | None = None
    last_attempt_phase: ScanPhase | None = None
    review_batch: str | None = None


@dataclass(frozen=True, slots=True)
class ChunkEntry:
    chunk_id: str
    path: str
    symbol_id: str | None
    symbol_name: str | None
    symbol_kind: str
    start_line: int
    end_line: int
    content_digest: str
    token_count: int
    summary: str
    risk_tags: tuple[str, ...]
    cache_key_digest: str
    chunker_version: str = "chunker-v1"
    summary_schema_version: str = "summary-v1"
    summary_prompt_digest: str = "deterministic"
    model_artifact_digest: str = "none"
    model_profile_digest: str = "none"
    tokenizer_digest: str = "conservative-v1"
    chat_template_digest: str = "none"


@dataclass(frozen=True, slots=True)
class CandidateObservationEntry:
    origin_kind: str
    origin_source_id: str
    evidence_anchor_digest: str
    task_id: str | None = None
    pass_id: str | None = None


@dataclass(frozen=True, slots=True)
class CandidateLocationEntry:
    path: str
    start_line: int
    end_line: int
    evidence_role: str
    description: str
    content_digest: str
    symbol_id: str | None = None
    symbol_name: str | None = None


@dataclass(frozen=True, slots=True)
class CandidateEntry:
    candidate_id: str
    stable_key: str
    identity_strength: str
    family_id: str
    title: str
    cwe: tuple[str, ...]
    source_boundary_kind: str | None
    control_kind: str | None
    sink_kind: str | None
    instance_discriminator: str
    attacker_input: str
    broken_control: str | None
    impact: str
    evidence_summary: str
    first_pass: int | None = None
    status: str = "accepted"


@dataclass(frozen=True, slots=True)
class CandidateWriteResult:
    candidate_id: str
    is_new_candidate: bool
    is_new_observation: bool


@dataclass(frozen=True, slots=True)
class ValidationEntry:
    disposition: str
    confidence: float
    rationale: str
    counterevidence: tuple[str, ...] = ()
    missing_evidence: tuple[str, ...] = ()
    model_call_id: str | None = None


@dataclass(frozen=True, slots=True)
class AttackPathEntry:
    decision: str
    reachability: str
    dataflow: tuple[str, ...]
    severity: str
    rationale: str
    change_conditions: tuple[str, ...] = ()
    model_call_id: str | None = None


@dataclass(frozen=True, slots=True)
class StoredCandidate:
    candidate: CandidateEntry
    observations: tuple[CandidateObservationEntry, ...]
    locations: tuple[CandidateLocationEntry, ...]
    validation: ValidationEntry | None
    attack_path: AttackPathEntry | None


@dataclass(frozen=True, slots=True)
class FindingProjectionEntry:
    finding_id: str
    fingerprint: str
    rule_id: str
    identity_anchor: str
    instance_discriminator: str
    occurrence_id: str
    candidate_id: str
    title: str
    summary: str
    severity: str
    confidence: float


@dataclass(frozen=True, slots=True)
class FindingRecord:
    finding_id: str
    fingerprint: str
    rule_id: str
    identity_anchor: str
    instance_discriminator: str
    first_seen_at: float
    last_seen_at: float


@dataclass(frozen=True, slots=True)
class FindingOccurrenceRecord:
    occurrence_id: str
    finding_id: str
    scan_id: str
    candidate_id: str
    provisional: bool
    title: str
    summary: str
    severity: str
    confidence: float


@dataclass(frozen=True, slots=True)
class ControlProfileEntry:
    profile_id: str
    applicable: bool
    source_kind: str
    evidence_reference: str
    evidence_digest: str


@dataclass(frozen=True, slots=True)
class ControlObservationLocationEntry:
    path: str
    start_line: int
    end_line: int
    role: str
    digest: str
    symbol_id: str | None = None


@dataclass(frozen=True, slots=True)
class ControlObservationEntry:
    observation_id: str
    control_id: str | None
    kind: str
    accepted: bool
    rejection_reason: str | None
    rationale: str
    locations: tuple[ControlObservationLocationEntry, ...]
    evidence_digest: str
    task_id: str
    candidate_id: str | None = None


@dataclass(frozen=True, slots=True)
class ControlAssessmentEntry:
    control_id: str
    disposition: str
    observation_ids: tuple[str, ...]
    candidate_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class ScanPassRecord:
    pass_id: str
    scan_id: str
    pass_index: int
    focus: str
    input_size: int
    candidates_before: int
    candidates_after: int
    new_candidates: int
    prompt_digest: str | None
    status: str
    error_code: str | None
    started_at: float | None
    completed_at: float | None


@dataclass(frozen=True, slots=True)
class ModelCallEntry:
    call_id: str
    phase: ScanPhase
    schema_name: str
    provider: str
    model: str
    context_window: int
    working_context: int
    estimated_input_tokens: int
    request_count: int
    measured_input_tokens: int
    measured_output_tokens: int
    usage_unavailable_count: int
    usage_available: bool
    input_tokens: int | None
    output_tokens: int | None
    request_digest: str
    status: str
    pass_index: int | None = None
    candidate_id: str | None = None
    duration_seconds: float | None = None
    finish_reason: str | None = None
    schema_attempts: int = 1
    response_digest: str | None = None
    error_code: str | None = None


class AgentTaskStatus(StrEnum):
    STARTING = "starting"
    RUNNING = "running"
    SUBMISSION_STAGED = "submission_staged"
    COMPLETION_RECEIVED = "completion_received"
    PROMOTED = "promoted"
    ABANDONED = "abandoned"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentSubmissionStatus(StrEnum):
    STAGED = "staged"
    COMPLETION_RECEIVED = "completion_received"
    PROMOTED = "promoted"
    ABANDONED = "abandoned"


_AGENT_TASK_PHASES: Final = frozenset(
    {
        ScanPhase.THREAT_MODEL,
        ScanPhase.DISCOVERY,
        ScanPhase.VALIDATION,
        ScanPhase.ATTACK_PATH,
    }
)


@dataclass(frozen=True, slots=True)
class AgentTaskEntry:
    task_id: str
    phase: ScanPhase
    backend: str
    protocol: str
    agent_name: str
    agent_version: str
    request_digest: str
    schema_name: str
    schema_digest: str
    prompt_digest: str
    parent_task_id: str | None = None


@dataclass(frozen=True, slots=True)
class AgentTaskRecord:
    task_id: str
    scan_id: str
    phase: ScanPhase
    backend: str
    protocol: str
    agent_name: str
    agent_version: str
    request_digest: str
    schema_name: str
    schema_digest: str
    prompt_digest: str
    lease_id: str
    lease_generation: int
    parent_task_id: str | None
    status: AgentTaskStatus
    created_at: str
    started_at: str | None
    completed_at: str | None
    exited_at: str | None
    exit_code: int | None
    input_tokens: int | None
    output_tokens: int | None
    usage_available: bool
    error_code: str | None
    error_message: str | None


@dataclass(frozen=True, slots=True)
class AgentSubmissionEntry:
    submission_id: str
    canonicalization_version: str
    payload_digest: str
    artifact_digest: str
    host_path: str


@dataclass(frozen=True, slots=True)
class AgentSubmissionRecord:
    submission_id: str
    task_id: str
    scan_id: str
    canonicalization_version: str
    payload_digest: str
    artifact_digest: str
    host_path: str
    status: AgentSubmissionStatus
    staged_at: str
    completion_received_at: str | None
    promoted_at: str | None
    abandoned_at: str | None


_MIGRATION_1_BASE: tuple[str, ...] = (
    """
    CREATE TABLE security_targets (
        target_id TEXT PRIMARY KEY,
        canonical_path TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        git_remote TEXT,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE scans (
        scan_id TEXT PRIMARY KEY,
        target_id TEXT NOT NULL REFERENCES security_targets(target_id),
        mode TEXT NOT NULL CHECK (mode IN ('standard', 'deep')),
        status TEXT NOT NULL CHECK (status IN
          ('queued','running','completed','completed_partial','failed','cancelled','interrupted')),
        phase TEXT NOT NULL CHECK (phase IN
          ('queued','preflight','inventory','semantic_chunks','semgrep','threat_model',
           'discovery','canonicalization','validation','attack_path','coverage','contracts',
           'reports','finalization')),
        scope TEXT NOT NULL DEFAULT '.',
        revision TEXT,
        snapshot_digest TEXT,
        output_dir TEXT NOT NULL,
        recipe_json TEXT NOT NULL,
        model_profile TEXT,
        context_window INTEGER,
        working_context INTEGER,
        resource_budget_json TEXT NOT NULL,
        terminal_reason TEXT,
        error_code TEXT,
        priority INTEGER NOT NULL DEFAULT 0,
        requested_by TEXT,
        submission_session_id TEXT,
        executor_id TEXT,
        lease_id TEXT,
        lease_generation INTEGER NOT NULL DEFAULT 0 CHECK (lease_generation >= 0),
        lease_expires_at REAL,
        heartbeat_at REAL,
        queued_at REAL NOT NULL,
        started_at REAL,
        completed_at REAL,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    "CREATE INDEX scans_queue_idx ON scans(status, queued_at, scan_id)",
    "CREATE INDEX scans_target_status_idx ON scans(target_id, status)",
    "CREATE UNIQUE INDEX scans_active_lease_idx ON scans(lease_id) WHERE status='running'",
    """
    CREATE TABLE scan_progress (
        scan_id TEXT PRIMARY KEY REFERENCES scans(scan_id) ON DELETE CASCADE,
        files_total INTEGER NOT NULL DEFAULT 0,
        files_reviewed INTEGER NOT NULL DEFAULT 0,
        chunks_total INTEGER NOT NULL DEFAULT 0,
        candidates_total INTEGER NOT NULL DEFAULT 0,
        validations_total INTEGER NOT NULL DEFAULT 0,
        findings_total INTEGER NOT NULL DEFAULT 0,
        current_pass INTEGER NOT NULL DEFAULT 0,
        no_new_streak INTEGER NOT NULL DEFAULT 0,
        model_calls INTEGER NOT NULL DEFAULT 0,
        agent_tasks INTEGER NOT NULL DEFAULT 0,
        measured_input_tokens INTEGER NOT NULL DEFAULT 0,
        input_usage_unavailable_calls INTEGER NOT NULL DEFAULT 0,
        wall_clock_seconds REAL NOT NULL DEFAULT 0,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE scan_events (
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        seq INTEGER NOT NULL CHECK (seq > 0),
        event_type TEXT NOT NULL,
        phase TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at REAL NOT NULL,
        is_terminal INTEGER NOT NULL DEFAULT 0 CHECK (is_terminal IN (0,1)),
        PRIMARY KEY (scan_id, seq)
    )
    """,
    "CREATE UNIQUE INDEX scan_one_terminal_event ON scan_events(scan_id) WHERE is_terminal=1",
    """
    CREATE TABLE scan_control_requests (
        request_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        kind TEXT NOT NULL CHECK (kind='cancel'),
        reason TEXT NOT NULL,
        requested_by TEXT,
        idempotency_key TEXT NOT NULL,
        requested_at REAL NOT NULL,
        acknowledged_at REAL,
        outcome TEXT,
        UNIQUE(scan_id, kind, idempotency_key)
    )
    """,
    """
    CREATE TABLE scan_files (
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        path TEXT NOT NULL,
        digest TEXT,
        language TEXT,
        size_bytes INTEGER NOT NULL,
        token_estimate INTEGER NOT NULL,
        disposition TEXT NOT NULL,
        machine_reason TEXT,
        last_attempt_phase TEXT,
        review_batch TEXT,
        PRIMARY KEY(scan_id, path)
    )
    """,
    """
    CREATE TABLE file_chunks (
        chunk_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        path TEXT NOT NULL,
        symbol_id TEXT,
        symbol_name TEXT,
        symbol_kind TEXT,
        start_line INTEGER,
        end_line INTEGER,
        content_digest TEXT NOT NULL,
        token_count INTEGER NOT NULL,
        summary TEXT,
        risk_tags_json TEXT NOT NULL DEFAULT '[]',
        cache_key_digest TEXT,
        chunker_version TEXT NOT NULL,
        summary_schema_version TEXT NOT NULL,
        summary_prompt_digest TEXT NOT NULL,
        model_artifact_digest TEXT NOT NULL,
        model_profile_digest TEXT NOT NULL,
        tokenizer_digest TEXT NOT NULL,
        chat_template_digest TEXT NOT NULL,
        PRIMARY KEY(scan_id,chunk_id),
        FOREIGN KEY(scan_id,path) REFERENCES scan_files(scan_id,path) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE scan_passes (
        pass_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        pass_index INTEGER NOT NULL,
        focus TEXT NOT NULL,
        input_size INTEGER NOT NULL DEFAULT 0,
        candidates_before INTEGER NOT NULL DEFAULT 0,
        candidates_after INTEGER NOT NULL DEFAULT 0,
        new_candidates INTEGER NOT NULL DEFAULT 0,
        prompt_digest TEXT,
        status TEXT NOT NULL,
        error_code TEXT,
        started_at REAL,
        completed_at REAL,
        UNIQUE(scan_id, pass_index)
    )
    """,
    """
    CREATE TABLE candidates (
        candidate_id TEXT NOT NULL,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        stable_key TEXT NOT NULL,
        identity_strength TEXT NOT NULL CHECK(identity_strength IN ('strong','weak')),
        family_id TEXT NOT NULL,
        title TEXT NOT NULL,
        cwe_json TEXT NOT NULL DEFAULT '[]',
        source_boundary_kind TEXT,
        control_kind TEXT,
        sink_kind TEXT,
        instance_discriminator TEXT NOT NULL,
        attacker_input TEXT NOT NULL,
        broken_control TEXT,
        impact TEXT,
        evidence_summary TEXT,
        first_pass INTEGER,
        status TEXT NOT NULL,
        PRIMARY KEY(scan_id,candidate_id),
        UNIQUE(scan_id, stable_key)
    )
    """,
    """
    CREATE TABLE candidate_observations (
        observation_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        candidate_id TEXT NOT NULL,
        origin_kind TEXT NOT NULL,
        origin_source_id TEXT NOT NULL,
        task_id TEXT,
        pass_id TEXT,
        evidence_anchor_digest TEXT NOT NULL,
        created_at REAL NOT NULL,
        PRIMARY KEY(scan_id,observation_id),
        FOREIGN KEY(scan_id,candidate_id)
          REFERENCES candidates(scan_id,candidate_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE candidate_locations (
        location_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        candidate_id TEXT NOT NULL,
        path TEXT NOT NULL,
        start_line INTEGER,
        end_line INTEGER,
        evidence_role TEXT NOT NULL,
        description TEXT NOT NULL,
        content_digest TEXT NOT NULL,
        symbol_id TEXT,
        symbol_name TEXT,
        PRIMARY KEY(scan_id,location_id),
        FOREIGN KEY(scan_id,candidate_id)
          REFERENCES candidates(scan_id,candidate_id) ON DELETE CASCADE,
        FOREIGN KEY(scan_id,path)
          REFERENCES scan_files(scan_id,path) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE candidate_validations (
        validation_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        candidate_id TEXT NOT NULL,
        disposition TEXT NOT NULL,
        confidence REAL,
        rationale TEXT,
        counterevidence_json TEXT NOT NULL DEFAULT '[]',
        missing_evidence_json TEXT NOT NULL DEFAULT '[]',
        model_call_id TEXT,
        created_at REAL NOT NULL,
        PRIMARY KEY(scan_id,validation_id),
        UNIQUE(scan_id,candidate_id),
        FOREIGN KEY(scan_id,candidate_id)
          REFERENCES candidates(scan_id,candidate_id) ON DELETE CASCADE,
        FOREIGN KEY(scan_id,model_call_id)
          REFERENCES model_calls(scan_id,call_id)
    )
    """,
    """
    CREATE TABLE candidate_attack_paths (
        attack_path_id TEXT NOT NULL,
        scan_id TEXT NOT NULL,
        candidate_id TEXT NOT NULL,
        decision TEXT NOT NULL,
        reachability TEXT,
        dataflow_json TEXT NOT NULL DEFAULT '[]',
        severity TEXT,
        rationale TEXT,
        change_conditions_json TEXT NOT NULL DEFAULT '[]',
        model_call_id TEXT,
        created_at REAL NOT NULL,
        PRIMARY KEY(scan_id,attack_path_id),
        UNIQUE(scan_id,candidate_id),
        FOREIGN KEY(scan_id,candidate_id)
          REFERENCES candidates(scan_id,candidate_id) ON DELETE CASCADE,
        FOREIGN KEY(scan_id,model_call_id)
          REFERENCES model_calls(scan_id,call_id)
    )
    """,
    """
    CREATE TABLE findings (
        finding_id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL UNIQUE,
        rule_id TEXT NOT NULL,
        identity_anchor TEXT NOT NULL,
        instance_discriminator TEXT NOT NULL,
        first_seen_at REAL NOT NULL,
        last_seen_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE finding_occurrences (
        occurrence_id TEXT PRIMARY KEY,
        finding_id TEXT REFERENCES findings(finding_id),
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        candidate_id TEXT NOT NULL,
        provisional INTEGER NOT NULL DEFAULT 0 CHECK(provisional IN (0,1)),
        title TEXT NOT NULL,
        summary TEXT,
        severity TEXT,
        confidence REAL,
        UNIQUE(scan_id,candidate_id),
        FOREIGN KEY(scan_id,candidate_id) REFERENCES candidates(scan_id,candidate_id)
    )
    """,
    """
    CREATE TABLE coverage_surfaces (
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        taxonomy_id TEXT NOT NULL,
        label TEXT NOT NULL,
        is_baseline INTEGER NOT NULL DEFAULT 1 CHECK(is_baseline IN (0,1)),
        disposition TEXT,
        candidate_refs_json TEXT NOT NULL DEFAULT '[]',
        reason TEXT,
        evidence_json TEXT NOT NULL DEFAULT '[]',
        PRIMARY KEY(scan_id,taxonomy_id)
    )
    """,
    """
    CREATE TABLE scan_artifacts (
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        artifact_kind TEXT NOT NULL,
        generation INTEGER NOT NULL,
        relative_path TEXT NOT NULL,
        media_type TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        sealed INTEGER NOT NULL CHECK(sealed IN (0,1)),
        created_at REAL NOT NULL,
        PRIMARY KEY(scan_id,artifact_kind)
    )
    """,
    """
    CREATE TRIGGER scan_artifact_insert_guard
    BEFORE INSERT ON scan_artifacts
    WHEN NOT EXISTS(
      SELECT 1 FROM scans
      WHERE scan_id=NEW.scan_id AND status='running'
        AND phase='finalization'
        AND lease_generation=NEW.generation
        AND NOT EXISTS(
          SELECT 1 FROM scan_control_requests
          WHERE scan_id=NEW.scan_id AND kind='cancel'
        )
    )
    BEGIN
      SELECT RAISE(ABORT, 'sealed artifact requires an active uncancelled fence');
    END
    """,
    """
    CREATE TRIGGER sealed_artifact_no_update
    BEFORE UPDATE ON scan_artifacts WHEN OLD.sealed=1
    BEGIN
      SELECT RAISE(ABORT, 'sealed artifacts are immutable');
    END
    """,
    """
    CREATE TRIGGER sealed_artifact_no_delete
    BEFORE DELETE ON scan_artifacts WHEN OLD.sealed=1
    BEGIN
      SELECT RAISE(ABORT, 'sealed artifacts are immutable');
    END
    """,
    """
    CREATE TRIGGER scan_contract_terminal_guard
    BEFORE UPDATE OF status ON scans
    WHEN NEW.status IN ('completed','completed_partial') AND (
      (SELECT COUNT(*) FROM scan_artifacts
       WHERE scan_id=NEW.scan_id AND sealed=1) <> 5
      OR (SELECT COUNT(*) FROM coverage_surfaces
          WHERE scan_id=NEW.scan_id AND is_baseline=1) <> 13
      OR EXISTS(SELECT 1 FROM coverage_surfaces
                WHERE scan_id=NEW.scan_id AND is_baseline=1 AND disposition IS NULL)
      OR (NEW.status='completed' AND EXISTS(
           SELECT 1 FROM coverage_surfaces
           WHERE scan_id=NEW.scan_id AND is_baseline=1 AND disposition='needs_follow_up'
         ))
      OR EXISTS(
           SELECT 1 FROM scan_files
           WHERE scan_id=NEW.scan_id AND disposition='pending'
         )
      OR EXISTS(
           SELECT 1 FROM scan_files
           WHERE scan_id=NEW.scan_id AND disposition IN ('failed','not_reviewed')
             AND (machine_reason IS NULL OR last_attempt_phase IS NULL)
         )
      OR (NEW.status='completed' AND EXISTS(
           SELECT 1 FROM scan_files
           WHERE scan_id=NEW.scan_id AND disposition IN ('failed','not_reviewed')
         ))
      OR EXISTS(
           SELECT 1 FROM candidates AS candidate
           LEFT JOIN candidate_validations AS validation
             ON validation.scan_id=candidate.scan_id
            AND validation.candidate_id=candidate.candidate_id
           WHERE candidate.scan_id=NEW.scan_id AND validation.candidate_id IS NULL
         )
      OR EXISTS(
           SELECT 1 FROM candidate_validations AS validation
           LEFT JOIN candidate_attack_paths AS attack_path
             ON attack_path.scan_id=validation.scan_id
            AND attack_path.candidate_id=validation.candidate_id
           WHERE validation.scan_id=NEW.scan_id
             AND validation.disposition='reportable'
             AND attack_path.candidate_id IS NULL
         )
      OR (NEW.status='completed_partial'
          AND TRIM(COALESCE(NEW.terminal_reason,''))='')
    )
    BEGIN
      SELECT RAISE(ABORT, 'contract terminal state invariants are not satisfied');
    END
    """,
    """
    CREATE TRIGGER scan_no_contract_terminal_guard
    BEFORE UPDATE OF status ON scans
    WHEN NEW.status IN ('failed','cancelled','interrupted') AND EXISTS(
      SELECT 1 FROM scan_artifacts WHERE scan_id=NEW.scan_id AND sealed=1
    )
    BEGIN
      SELECT RAISE(ABORT, 'contract-free terminal state cannot retain sealed artifacts');
    END
    """,
    """
    CREATE TRIGGER terminal_scan_status_immutable
    BEFORE UPDATE OF status ON scans
    WHEN OLD.status IN ('completed','completed_partial','failed','cancelled','interrupted')
      AND NEW.status<>OLD.status
    BEGIN
      SELECT RAISE(ABORT, 'terminal scan status is immutable');
    END
    """,
    """
    CREATE TABLE model_calls (
        call_id TEXT NOT NULL,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        phase TEXT NOT NULL,
        schema_name TEXT NOT NULL,
        pass_index INTEGER,
        candidate_id TEXT,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        context_window INTEGER NOT NULL,
        working_context INTEGER NOT NULL,
        estimated_input_tokens INTEGER NOT NULL,
        input_tokens INTEGER,
        output_tokens INTEGER,
        usage_available INTEGER NOT NULL CHECK(usage_available IN (0,1)),
        duration_seconds REAL,
        finish_reason TEXT,
        schema_attempts INTEGER NOT NULL DEFAULT 1,
        request_digest TEXT NOT NULL,
        response_digest TEXT,
        status TEXT NOT NULL,
        error_code TEXT,
        created_at REAL NOT NULL,
        PRIMARY KEY(scan_id,call_id),
        CHECK((usage_available=0 AND input_tokens IS NULL AND output_tokens IS NULL)
              OR usage_available=1)
    )
    """,
)

_TERMINAL_IMMUTABLE_LEDGER_TABLES: Final = (
    "scan_progress",
    "scan_files",
    "file_chunks",
    "scan_passes",
    "candidates",
    "candidate_observations",
    "candidate_locations",
    "candidate_validations",
    "candidate_attack_paths",
    "finding_occurrences",
    "coverage_surfaces",
    "model_calls",
)

_MIGRATION_1: tuple[str, ...] = (
    *_MIGRATION_1_BASE,
    *(
        f"""
    CREATE TRIGGER terminal_{table}_no_{action.lower()}
    BEFORE {action} ON {table}
    WHEN EXISTS(
      SELECT 1 FROM scans
      WHERE scan_id={row_alias}.scan_id
        AND status IN ('completed','completed_partial','failed','cancelled','interrupted')
    )
    BEGIN
      SELECT RAISE(ABORT, 'terminal scan ledger is immutable');
    END
    """
        for table in _TERMINAL_IMMUTABLE_LEDGER_TABLES
        for action, row_alias in (
            ("INSERT", "NEW"),
            ("UPDATE", "OLD"),
            ("DELETE", "OLD"),
        )
    ),
)

# The agent task and submission ledgers intentionally stay out of
# _TERMINAL_IMMUTABLE_LEDGER_TABLES: staged submissions must remain
# abandonable after the owning scan reaches a terminal state.
_MIGRATION_2: tuple[str, ...] = (
    """
    CREATE TABLE agent_tasks (
        task_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        phase TEXT NOT NULL,
        backend TEXT NOT NULL,
        protocol TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        agent_version TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        schema_name TEXT NOT NULL,
        schema_digest TEXT NOT NULL,
        prompt_digest TEXT NOT NULL,
        lease_id TEXT NOT NULL,
        lease_generation INTEGER NOT NULL,
        parent_task_id TEXT REFERENCES agent_tasks(task_id),
        status TEXT NOT NULL CHECK (status IN
          ('starting','running','submission_staged','completion_received',
           'promoted','abandoned','failed','cancelled')),
        created_at TEXT NOT NULL,
        started_at TEXT,
        completed_at TEXT,
        exited_at TEXT,
        exit_code INTEGER,
        input_tokens INTEGER,
        output_tokens INTEGER,
        usage_available INTEGER NOT NULL DEFAULT 0 CHECK(usage_available IN (0,1)),
        error_code TEXT,
        error_message TEXT,
        CHECK((usage_available=0 AND input_tokens IS NULL AND output_tokens IS NULL)
              OR usage_available=1)
    )
    """,
    "CREATE INDEX agent_tasks_scan_idx ON agent_tasks(scan_id, status)",
    """
    CREATE TABLE agent_submissions (
        submission_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL UNIQUE REFERENCES agent_tasks(task_id) ON DELETE CASCADE,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        canonicalization_version TEXT NOT NULL,
        payload_digest TEXT NOT NULL,
        artifact_digest TEXT NOT NULL,
        host_path TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN
          ('staged','completion_received','promoted','abandoned')),
        staged_at TEXT NOT NULL,
        completion_received_at TEXT,
        promoted_at TEXT,
        abandoned_at TEXT
    )
    """,
    "CREATE INDEX agent_submissions_scan_idx ON agent_submissions(scan_id, status)",
)

_MIGRATION_3: tuple[str, ...] = (
    "ALTER TABLE scan_progress ADD COLUMN consecutive_errors INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE scan_progress ADD COLUMN current_focus TEXT",
    "ALTER TABLE scan_progress ADD COLUMN deep_stop_reason TEXT",
    "CREATE INDEX scan_passes_scan_idx ON scan_passes(scan_id, pass_index)",
    """
    CREATE TRIGGER scan_contract_inventory_guard
    BEFORE UPDATE OF status ON scans
    WHEN NEW.status IN ('completed','completed_partial') AND NEW.snapshot_digest IS NULL
    BEGIN
      SELECT RAISE(ABORT, 'formal contract requires a recorded inventory snapshot');
    END
    """,
)

_MIGRATION_4: tuple[str, ...] = (
    "ALTER TABLE scans ADD COLUMN executor_affinity_digest TEXT",
    """
    CREATE INDEX scans_affinity_queue_idx
    ON scans(status, executor_affinity_digest, queued_at, scan_id)
    """,
    """
    INSERT INTO scan_events(
      scan_id,seq,event_type,phase,payload_json,created_at,is_terminal
    )
    SELECT legacy.scan_id,
      (SELECT COALESCE(MAX(existing.seq),0)+1
       FROM scan_events AS existing WHERE existing.scan_id=legacy.scan_id),
      'scan.executor_affinity_unavailable',legacy.phase,
      '{"reason":"executor_affinity_unavailable"}',legacy.updated_at,0
    FROM scans AS legacy
    WHERE legacy.status IN ('queued','running')
      AND legacy.executor_affinity_digest IS NULL
    """,
)

_MIGRATION_5: tuple[str, ...] = (
    """
    ALTER TABLE scan_progress
    ADD COLUMN findings_projected INTEGER NOT NULL DEFAULT 0
      CHECK(findings_projected IN (0,1))
    """,
    """
    CREATE INDEX finding_occurrences_scan_finding_idx
    ON finding_occurrences(scan_id,finding_id,provisional)
    """,
    """
    CREATE TRIGGER finding_canonical_identity_immutable
    BEFORE UPDATE OF finding_id,fingerprint,rule_id,identity_anchor,instance_discriminator
    ON findings
    BEGIN
      SELECT RAISE(ABORT, 'canonical finding identity is immutable');
    END
    """,
    """
    CREATE TRIGGER finding_seen_window_monotonic
    BEFORE UPDATE OF first_seen_at,last_seen_at ON findings
    WHEN NEW.first_seen_at>OLD.first_seen_at
      OR NEW.last_seen_at<OLD.last_seen_at
      OR NEW.first_seen_at>NEW.last_seen_at
    BEGIN
      SELECT RAISE(ABORT, 'finding seen window must expand monotonically');
    END
    """,
    """
    CREATE TRIGGER scan_contract_finding_projection_guard
    BEFORE UPDATE OF status ON scans
    WHEN NEW.status IN ('completed','completed_partial') AND (
      COALESCE((SELECT findings_projected FROM scan_progress
                WHERE scan_id=NEW.scan_id),0) <> 1
      OR (SELECT findings_total FROM scan_progress
          WHERE scan_id=NEW.scan_id) <>
         (SELECT COUNT(*) FROM finding_occurrences
          WHERE scan_id=NEW.scan_id)
      OR EXISTS(
           SELECT 1 FROM finding_occurrences
           WHERE scan_id=NEW.scan_id AND provisional<>0
         )
      OR EXISTS(
           SELECT 1
           FROM candidates AS candidate
           JOIN candidate_validations AS validation
             ON validation.scan_id=candidate.scan_id
            AND validation.candidate_id=candidate.candidate_id
           JOIN candidate_attack_paths AS attack_path
             ON attack_path.scan_id=candidate.scan_id
            AND attack_path.candidate_id=candidate.candidate_id
           LEFT JOIN finding_occurrences AS occurrence
             ON occurrence.scan_id=candidate.scan_id
            AND occurrence.candidate_id=candidate.candidate_id
           WHERE candidate.scan_id=NEW.scan_id
             AND validation.disposition='reportable'
             AND attack_path.decision='reportable'
             AND occurrence.occurrence_id IS NULL
         )
      OR EXISTS(
           SELECT 1
           FROM finding_occurrences AS occurrence
           LEFT JOIN candidates AS candidate
             ON candidate.scan_id=occurrence.scan_id
            AND candidate.candidate_id=occurrence.candidate_id
           LEFT JOIN candidate_validations AS validation
             ON validation.scan_id=occurrence.scan_id
            AND validation.candidate_id=occurrence.candidate_id
           LEFT JOIN candidate_attack_paths AS attack_path
             ON attack_path.scan_id=occurrence.scan_id
            AND attack_path.candidate_id=occurrence.candidate_id
           LEFT JOIN findings AS finding
             ON finding.finding_id=occurrence.finding_id
           WHERE occurrence.scan_id=NEW.scan_id AND (
             candidate.candidate_id IS NULL
             OR validation.disposition IS NOT 'reportable'
             OR attack_path.decision IS NOT 'reportable'
             OR finding.finding_id IS NULL
             OR LENGTH(finding.fingerprint)<>75
             OR finding.finding_id IS NOT
                ('finding_' || SUBSTR(finding.fingerprint,12,24))
             OR finding.rule_id IS NOT candidate.family_id
             OR finding.identity_anchor IS NOT candidate.stable_key
             OR finding.instance_discriminator IS NOT candidate.instance_discriminator
             OR occurrence.title IS NOT candidate.title
             OR occurrence.summary IS NOT candidate.impact
             OR occurrence.severity IS NOT attack_path.severity
             OR occurrence.confidence IS NOT validation.confidence
           )
         )
    )
    BEGIN
      SELECT RAISE(ABORT, 'finding projection invariants are not satisfied');
    END
    """,
)

_MIGRATION_6: tuple[str, ...] = (
    """
    ALTER TABLE model_calls
    ADD COLUMN request_count INTEGER NOT NULL DEFAULT 1
      CHECK(request_count >= 0)
    """,
    """
    ALTER TABLE model_calls
    ADD COLUMN measured_input_tokens INTEGER NOT NULL DEFAULT 0
      CHECK(measured_input_tokens >= 0)
    """,
    """
    ALTER TABLE model_calls
    ADD COLUMN measured_output_tokens INTEGER NOT NULL DEFAULT 0
      CHECK(measured_output_tokens >= 0)
    """,
    """
    ALTER TABLE model_calls
    ADD COLUMN usage_unavailable_count INTEGER NOT NULL DEFAULT 0
      CHECK(usage_unavailable_count >= 0 AND usage_unavailable_count <= request_count)
    """,
    """
    UPDATE model_calls
    SET request_count=schema_attempts,
        measured_input_tokens=COALESCE(input_tokens,0),
        measured_output_tokens=COALESCE(output_tokens,0),
        usage_unavailable_count=
          CASE WHEN usage_available=1 THEN 0 ELSE schema_attempts END
    """,
    """
    UPDATE scan_progress
    SET model_calls=COALESCE(
          (SELECT SUM(model_call.request_count)
           FROM model_calls AS model_call
           WHERE model_call.scan_id=scan_progress.scan_id),0),
        measured_input_tokens=COALESCE(
          (SELECT SUM(model_call.measured_input_tokens)
           FROM model_calls AS model_call
           WHERE model_call.scan_id=scan_progress.scan_id),0),
        input_usage_unavailable_calls=COALESCE(
          (SELECT SUM(model_call.usage_unavailable_count)
           FROM model_calls AS model_call
           WHERE model_call.scan_id=scan_progress.scan_id),0)
    """,
)

_MIGRATION_7_CONTROL_TABLES: tuple[str, ...] = (
    """
    CREATE TABLE scan_control_profiles (
      scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
      profile_id TEXT NOT NULL,
      applicable INTEGER NOT NULL CHECK (applicable IN (0,1)),
      source_kind TEXT NOT NULL,
      evidence_reference TEXT NOT NULL,
      evidence_digest TEXT NOT NULL,
      PRIMARY KEY (scan_id, profile_id)
    )
    """,
    """
    CREATE TABLE control_observations (
      scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
      observation_id TEXT NOT NULL,
      control_id TEXT,
      kind TEXT NOT NULL CHECK (kind IN ('positive','violation','insufficient')),
      accepted INTEGER NOT NULL CHECK (accepted IN (0,1)),
      rejection_reason TEXT,
      rationale TEXT NOT NULL,
      locations_json TEXT NOT NULL,
      evidence_digest TEXT NOT NULL,
      task_id TEXT NOT NULL,
      candidate_id TEXT,
      created_at REAL NOT NULL,
      PRIMARY KEY (scan_id, observation_id),
      FOREIGN KEY(scan_id,candidate_id)
        REFERENCES candidates(scan_id,candidate_id),
      CHECK((accepted=1 AND control_id IS NOT NULL AND rejection_reason IS NULL)
            OR (accepted=0 AND control_id IS NULL AND rejection_reason IS NOT NULL))
    )
    """,
    """
    CREATE TABLE scan_control_assessments (
      scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
      control_id TEXT NOT NULL,
      disposition TEXT NOT NULL CHECK (disposition IN
        ('met','violated','not_applicable','needs_follow_up','not_assessed')),
      observation_ids_json TEXT NOT NULL,
      candidate_ids_json TEXT NOT NULL,
      finding_ids_json TEXT NOT NULL,
      reason TEXT NOT NULL,
      PRIMARY KEY (scan_id, control_id)
    )
    """,
    """
    ALTER TABLE scan_progress
    ADD COLUMN controls_total INTEGER NOT NULL DEFAULT 0
      CHECK(controls_total >= 0)
    """,
    """
    ALTER TABLE scan_progress
    ADD COLUMN controls_assessed INTEGER NOT NULL DEFAULT 0
      CHECK(controls_assessed >= 0)
    """,
    """
    ALTER TABLE scan_progress
    ADD COLUMN controls_violated INTEGER NOT NULL DEFAULT 0
      CHECK(controls_violated >= 0)
    """,
    """
    ALTER TABLE scan_progress
    ADD COLUMN controls_follow_up INTEGER NOT NULL DEFAULT 0
      CHECK(controls_follow_up >= 0)
    """,
    """
    ALTER TABLE scan_progress
    ADD COLUMN control_projection_recorded INTEGER NOT NULL DEFAULT 0
      CHECK(control_projection_recorded IN (0,1))
    """,
    """
    UPDATE scan_progress
    SET controls_total=COALESCE(controls_total,0),
        controls_assessed=COALESCE(controls_assessed,0),
        controls_violated=COALESCE(controls_violated,0),
        controls_follow_up=COALESCE(controls_follow_up,0),
        control_projection_recorded=COALESCE(control_projection_recorded,0)
    """,
)

_MIGRATION_7: tuple[str, ...] = (
    *_MIGRATION_7_CONTROL_TABLES,
    *(
        f"""
    CREATE TRIGGER terminal_{table}_no_{action.lower()}
    BEFORE {action} ON {table}
    WHEN EXISTS(
      SELECT 1 FROM scans
      WHERE scan_id={row_alias}.scan_id
        AND status IN ('completed','completed_partial','failed','cancelled','interrupted')
    )
    BEGIN
      SELECT RAISE(ABORT, 'terminal scan ledger is immutable');
    END
    """
        for table in (
            "scan_control_profiles",
            "control_observations",
            "scan_control_assessments",
        )
        for action, row_alias in (
            ("INSERT", "NEW"),
            ("UPDATE", "OLD"),
            ("DELETE", "OLD"),
        )
    ),
    f"""
    CREATE TRIGGER scan_contract_control_projection_guard
    BEFORE UPDATE OF status ON scans
    WHEN NEW.status IN ('completed','completed_partial')
      AND json_type(NEW.recipe_json,'$.resources.controlCatalog') IS NOT NULL
      AND (
        COALESCE((SELECT control_projection_recorded FROM scan_progress
                  WHERE scan_id=NEW.scan_id),0) <> 1
        OR (SELECT COUNT(*) FROM scan_control_profiles
            WHERE scan_id=NEW.scan_id) <> 8
        OR EXISTS(
             SELECT 1 FROM scan_control_profiles
             WHERE scan_id=NEW.scan_id AND profile_id NOT IN
               ('access-control','browser-session','data-privacy','file-exchange',
                'high-risk-transaction','mobile-client','transport-security','web-api')
           )
        OR (SELECT COUNT(*) FROM scan_control_assessments
            WHERE scan_id=NEW.scan_id) <> 110
        OR (SELECT controls_total FROM scan_progress WHERE scan_id=NEW.scan_id)
           <> (SELECT COUNT(*) FROM scan_control_assessments
               WHERE scan_id=NEW.scan_id)
        OR (NEW.status='completed' AND EXISTS(
             SELECT 1 FROM scan_control_assessments
             WHERE scan_id=NEW.scan_id AND disposition='needs_follow_up'
               AND control_id NOT IN ({_FROZEN_MANUAL_CONTROL_SQL})
           ))
      )
    BEGIN
      SELECT RAISE(ABORT, 'control projection invariants are not satisfied');
    END
    """,
)

_MIGRATION_8: tuple[str, ...] = (
    "DROP TRIGGER scan_contract_terminal_guard",
    """
    CREATE TRIGGER scan_contract_terminal_guard
    BEFORE UPDATE OF status ON scans
    WHEN NEW.status IN ('completed','completed_partial') AND (
      (SELECT COUNT(*) FROM scan_artifacts
       WHERE scan_id=NEW.scan_id AND sealed=1) <>
        CASE WHEN json_type(NEW.recipe_json,'$.resources.controlCatalog') IS NOT NULL
             THEN 6 ELSE 5 END
      OR (SELECT COUNT(*) FROM coverage_surfaces
          WHERE scan_id=NEW.scan_id AND is_baseline=1) <> 13
      OR EXISTS(SELECT 1 FROM coverage_surfaces
                WHERE scan_id=NEW.scan_id AND is_baseline=1 AND disposition IS NULL)
      OR (NEW.status='completed' AND EXISTS(
           SELECT 1 FROM coverage_surfaces
           WHERE scan_id=NEW.scan_id AND is_baseline=1 AND disposition='needs_follow_up'
         ))
      OR EXISTS(
           SELECT 1 FROM scan_files
           WHERE scan_id=NEW.scan_id AND disposition='pending'
         )
      OR EXISTS(
           SELECT 1 FROM scan_files
           WHERE scan_id=NEW.scan_id AND disposition IN ('failed','not_reviewed')
             AND (machine_reason IS NULL OR last_attempt_phase IS NULL)
         )
      OR (NEW.status='completed' AND EXISTS(
           SELECT 1 FROM scan_files
           WHERE scan_id=NEW.scan_id AND disposition IN ('failed','not_reviewed')
         ))
      OR EXISTS(
           SELECT 1 FROM candidates AS candidate
           LEFT JOIN candidate_validations AS validation
             ON validation.scan_id=candidate.scan_id
            AND validation.candidate_id=candidate.candidate_id
           WHERE candidate.scan_id=NEW.scan_id AND validation.candidate_id IS NULL
         )
      OR EXISTS(
           SELECT 1 FROM candidate_validations AS validation
           LEFT JOIN candidate_attack_paths AS attack_path
             ON attack_path.scan_id=validation.scan_id
            AND attack_path.candidate_id=validation.candidate_id
           WHERE validation.scan_id=NEW.scan_id
             AND validation.disposition='reportable'
             AND attack_path.candidate_id IS NULL
         )
      OR (NEW.status='completed_partial'
          AND TRIM(COALESCE(NEW.terminal_reason,''))='')
    )
    BEGIN
      SELECT RAISE(ABORT, 'contract terminal state invariants are not satisfied');
    END
    """,
)

_MIGRATIONS: Final = (
    ("m1-active-ledger", _MIGRATION_1),
    ("m2-agent-ledger", _MIGRATION_2),
    ("m3-deep-and-public-mcp", _MIGRATION_3),
    ("m4-executor-affinity", _MIGRATION_4),
    ("m5-authoritative-findings", _MIGRATION_5),
    ("m6-authoritative-model-usage", _MIGRATION_6),
    ("m7-authoritative-control-coverage", _MIGRATION_7),
    ("m8-marker-aware-control-artifacts", _MIGRATION_8),
)


class SQLiteScanRepository:
    """SQLite-backed scan ledger with lease-generation fencing."""

    def __init__(self, database_path: str | Path, *, busy_timeout_ms: int = 5_000) -> None:
        self.database_path = Path(database_path)
        if busy_timeout_ms <= 0:
            raise ValueError("busy_timeout_ms must be positive")
        self.busy_timeout_ms = busy_timeout_ms

    def initialize(self, *, now: float = 0.0) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    checksum TEXT NOT NULL,
                    applied_at REAL NOT NULL
                )
                """
            )
            connection.execute("BEGIN IMMEDIATE")
            for version, (name, statements) in enumerate(_MIGRATIONS, start=1):
                row = connection.execute(
                    "SELECT checksum FROM schema_migrations WHERE version=?",
                    (version,),
                ).fetchone()
                checksum = sha256_text("\n".join(statements))
                if row is None:
                    for statement in statements:
                        connection.execute(statement)
                    connection.execute(
                        """
                        INSERT INTO schema_migrations(version,name,checksum,applied_at)
                        VALUES(?,?,?,?)
                        """,
                        (version, name, checksum, now),
                    )
                elif row["checksum"] != checksum:
                    raise RepositoryError("migration checksum mismatch")
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def submit(
        self,
        *,
        scan_id: str,
        target_id: str,
        target_path: str,
        output_dir: str,
        executor_affinity_digest: str,
        now: float,
        display_name: str | None = None,
        mode: str = "standard",
        scope: str = ".",
        recipe: Mapping[str, Any] | None = None,
        resource_budget: Mapping[str, Any] | None = None,
        priority: int = 0,
        requested_by: str | None = None,
        submission_session_id: str | None = None,
    ) -> ScanRecord:
        if mode not in {"standard", "deep"}:
            raise ValueError("mode must be standard or deep")
        _require_identifier("scan_id", scan_id)
        _require_identifier("target_id", target_id)
        executor_affinity_digest = require_sha256(executor_affinity_digest)
        with self._transaction() as connection:
            existing_target = connection.execute(
                "SELECT canonical_path FROM security_targets WHERE target_id=?",
                (target_id,),
            ).fetchone()
            if existing_target is not None and existing_target["canonical_path"] != target_path:
                raise RepositoryError("target ID cannot be rebound to a different path")
            connection.execute(
                """
                INSERT INTO security_targets(
                  target_id,canonical_path,display_name,created_at,updated_at
                ) VALUES(?,?,?,?,?)
                ON CONFLICT(target_id) DO UPDATE SET
                  display_name=excluded.display_name,
                  updated_at=excluded.updated_at
                """,
                (target_id, target_path, display_name or target_id, now, now),
            )
            connection.execute(
                """
                INSERT INTO scans(
                  scan_id,target_id,mode,status,phase,scope,output_dir,recipe_json,
                  resource_budget_json,executor_affinity_digest,priority,
                  requested_by,submission_session_id,
                  queued_at,created_at,updated_at
                ) VALUES(?,?,?,'queued','queued',?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id,
                    target_id,
                    mode,
                    scope,
                    output_dir,
                    _json(recipe or {}),
                    _json(resource_budget or {}),
                    executor_affinity_digest,
                    priority,
                    requested_by,
                    submission_session_id,
                    now,
                    now,
                    now,
                ),
            )
            connection.execute(
                "INSERT INTO scan_progress(scan_id,updated_at) VALUES(?,?)",
                (scan_id, now),
            )
            connection.executemany(
                """
                INSERT INTO coverage_surfaces(scan_id,taxonomy_id,label,is_baseline)
                VALUES(?,?,?,1)
                """,
                ((scan_id, surface.value, surface.value) for surface in BASELINE_RISK_SURFACES),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="scan.queued",
                phase=ScanPhase.QUEUED,
                payload={},
                now=now,
            )
        return self.get_scan(scan_id)

    def get_scan(self, scan_id: str) -> ScanRecord:
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError(scan_id)
        return _scan_record(row)

    def get_scan_context(self, scan_id: str) -> ScanContext:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT scans.scan_id,scans.target_id,targets.canonical_path AS target_path,
                  scans.output_dir,scans.mode,scans.scope,scans.recipe_json,
                  scans.resource_budget_json,scans.executor_affinity_digest
                FROM scans
                JOIN security_targets AS targets ON targets.target_id=scans.target_id
                WHERE scans.scan_id=?
                """,
                (scan_id,),
            ).fetchone()
        if row is None:
            raise KeyError(scan_id)
        recipe = json.loads(row["recipe_json"])
        resource_budget = json.loads(row["resource_budget_json"])
        if not isinstance(recipe, dict) or not isinstance(resource_budget, dict):
            raise RepositoryError("persisted scan context is not a JSON object")
        return ScanContext(
            scan_id=row["scan_id"],
            target_id=row["target_id"],
            target_path=row["target_path"],
            output_dir=row["output_dir"],
            mode=row["mode"],
            scope=row["scope"],
            recipe=recipe,
            resource_budget=resource_budget,
            executor_affinity_digest=row["executor_affinity_digest"],
        )

    def schema_version(self) -> int:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT MAX(version) AS version FROM schema_migrations"
            ).fetchone()
        return int(row["version"] or 0)

    def record_control_profiles(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        entries: Sequence[ControlProfileEntry],
        now: float,
    ) -> bool:
        """Persist one host-owned applicability snapshot under its active fence."""

        normalized = tuple(
            sorted(
                (_control_profile_entry(item) for item in entries),
                key=lambda item: item.profile_id,
            )
        )
        if len({item.profile_id for item in normalized}) != len(normalized):
            raise ValueError("control profile IDs must be unique")
        if {item.profile_id for item in normalized} != set(CONTROL_PROFILES):
            raise ValueError("control profile snapshot must contain every frozen profile")
        with self._transaction(durable=True) as connection:
            phase = self._control_holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.THREAT_MODEL, ScanPhase.DISCOVERY),
            )
            if phase is None:
                return False
            existing = self._control_profiles_locked(connection, scan_id)
            if existing:
                if existing != normalized:
                    raise RepositoryError("control profiles have a conflicting retry")
                return True
            connection.executemany(
                """
                INSERT INTO scan_control_profiles(
                  scan_id,profile_id,applicable,source_kind,evidence_reference,evidence_digest
                ) VALUES(?,?,?,?,?,?)
                """,
                (
                    (
                        scan_id,
                        item.profile_id,
                        int(item.applicable),
                        item.source_kind,
                        item.evidence_reference,
                        item.evidence_digest,
                    )
                    for item in normalized
                ),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="control.profiles_recorded",
                phase=phase,
                payload={"profilesTotal": len(normalized)},
                now=now,
            )
            return True

    def control_profiles(self, scan_id: str) -> tuple[ControlProfileEntry, ...]:
        with self._connection() as connection:
            return self._control_profiles_locked(connection, scan_id)

    def record_control_observations(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        entries: Sequence[ControlObservationEntry],
        now: float,
    ) -> bool:
        """Persist one sanitized observation set without raw model material."""

        normalized = tuple(
            sorted(
                (_control_observation_entry(item) for item in entries),
                key=lambda item: item.observation_id,
            )
        )
        if len({item.observation_id for item in normalized}) != len(normalized):
            raise ValueError("control observation IDs must be unique")
        with self._transaction(durable=True) as connection:
            phase = self._control_holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(
                    ScanPhase.SEMGREP,
                    ScanPhase.DISCOVERY,
                    ScanPhase.CANONICALIZATION,
                ),
            )
            if phase is None:
                return False
            existing = self._control_observations_locked(connection, scan_id)
            marker = connection.execute(
                """
                SELECT 1 FROM scan_events
                WHERE scan_id=? AND event_type='control.observations_recorded' LIMIT 1
                """,
                (scan_id,),
            ).fetchone()
            if marker is not None:
                if existing != normalized:
                    raise RepositoryError("control observations have a conflicting retry")
                return True
            if existing:
                raise RepositoryError(
                    "control observation rows exist without an accepted snapshot"
                )
            for item in normalized:
                if item.accepted:
                    self._verify_control_observation_locations_locked(
                        connection, scan_id=scan_id, entry=item
                    )
                    if item.candidate_id is not None:
                        candidate = connection.execute(
                            """
                            SELECT 1 FROM candidates
                            WHERE scan_id=? AND candidate_id=?
                            """,
                            (scan_id, item.candidate_id),
                        ).fetchone()
                        if candidate is None:
                            raise RepositoryError(
                                "control observation references an unknown Candidate"
                            )
            connection.executemany(
                """
                INSERT INTO control_observations(
                  scan_id,observation_id,control_id,kind,accepted,rejection_reason,
                  rationale,locations_json,evidence_digest,task_id,candidate_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    (
                        scan_id,
                        item.observation_id,
                        item.control_id,
                        item.kind,
                        int(item.accepted),
                        item.rejection_reason,
                        item.rationale,
                        _json(
                            tuple(
                                _control_location_mapping(location)
                                for location in item.locations
                            )
                        ),
                        item.evidence_digest,
                        item.task_id,
                        item.candidate_id,
                        now,
                    )
                    for item in normalized
                ),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="control.observations_recorded",
                phase=phase,
                payload={
                    "accepted": sum(item.accepted for item in normalized),
                    "rejected": sum(not item.accepted for item in normalized),
                },
                now=now,
            )
            return True

    def control_observations(self, scan_id: str) -> tuple[ControlObservationEntry, ...]:
        with self._connection() as connection:
            return self._control_observations_locked(connection, scan_id)

    def record_control_assessments(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        entries: Sequence[ControlAssessmentEntry],
        automatic_complete: bool,
        now: float,
    ) -> bool:
        """Persist the exact host-projected Control ID set in one transaction."""

        if type(automatic_complete) is not bool:
            raise TypeError("automatic_complete must be boolean")
        normalized = tuple(
            sorted(
                (_control_assessment_entry(item) for item in entries),
                key=lambda item: item.control_id,
            )
        )
        if len({item.control_id for item in normalized}) != len(normalized):
            raise ValueError("control assessment IDs must be unique")
        expected_complete = not any(
            item.disposition == "needs_follow_up"
            and item.control_id not in _frozen_manual_control_ids()
            for item in normalized
        )
        if automatic_complete != expected_complete:
            raise ValueError("automatic_complete disagrees with projected assessments")
        with self._transaction(durable=True) as connection:
            phase = self._control_holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.COVERAGE, ScanPhase.FINALIZATION),
            )
            if phase is None:
                return False
            if self._scan_has_control_catalog_locked(
                connection, scan_id=scan_id
            ) and {item.control_id for item in normalized} != _frozen_control_ids():
                raise RepositoryError(
                    "control assessment projection must contain the exact frozen catalog"
                )
            existing = self._control_assessments_locked(connection, scan_id)
            progress = connection.execute(
                """
                SELECT control_projection_recorded FROM scan_progress WHERE scan_id=?
                """,
                (scan_id,),
            ).fetchone()
            if progress is None:
                raise RepositoryError("scan has no progress ledger")
            if bool(progress["control_projection_recorded"]):
                if existing != normalized:
                    raise RepositoryError("control assessments have a conflicting retry")
                return True
            if existing:
                raise RepositoryError(
                    "control assessment rows exist without an accepted projection"
                )
            self._verify_control_assessment_references_locked(
                connection, scan_id=scan_id, entries=normalized
            )
            connection.executemany(
                """
                INSERT INTO scan_control_assessments(
                  scan_id,control_id,disposition,observation_ids_json,
                  candidate_ids_json,finding_ids_json,reason
                ) VALUES(?,?,?,?,?,?,?)
                """,
                (
                    (
                        scan_id,
                        item.control_id,
                        item.disposition,
                        _json(item.observation_ids),
                        _json(item.candidate_ids),
                        _json(item.finding_ids),
                        item.reason,
                    )
                    for item in normalized
                ),
            )
            assessed = sum(item.disposition != "not_assessed" for item in normalized)
            violated = sum(item.disposition == "violated" for item in normalized)
            follow_up = sum(
                item.disposition == "needs_follow_up" for item in normalized
            )
            connection.execute(
                """
                UPDATE scan_progress SET
                  controls_total=?,controls_assessed=?,controls_violated=?,
                  controls_follow_up=?,control_projection_recorded=1,updated_at=?
                WHERE scan_id=?
                """,
                (len(normalized), assessed, violated, follow_up, now, scan_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="control.assessments_recorded",
                phase=phase,
                payload={
                    "controlsTotal": len(normalized),
                    "controlsAssessed": assessed,
                    "controlsViolated": violated,
                    "controlsFollowUp": follow_up,
                    "automaticComplete": automatic_complete,
                },
                now=now,
            )
            return True

    def control_assessments(self, scan_id: str) -> tuple[ControlAssessmentEntry, ...]:
        with self._connection() as connection:
            return self._control_assessments_locked(connection, scan_id)

    def record_inventory(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        snapshot_digest: str,
        revision: str | None,
        files: Sequence[InventoryFileEntry],
        now: float,
    ) -> bool:
        """Persist one deterministic inventory under the active inventory-phase fence.

        An exact retry is accepted without appending a second event. Once a snapshot
        has been accepted, a different snapshot or file payload is a ledger conflict.
        """

        snapshot_digest = require_sha256(snapshot_digest)
        revision = _optional_text("revision", revision)
        normalized = tuple(_inventory_file_entry(item) for item in files)
        if len({item.path for item in normalized}) != len(normalized):
            raise ValueError("inventory paths must be unique")
        normalized = tuple(sorted(normalized, key=lambda item: item.path))
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.INVENTORY,),
            )
            if phase is None:
                return False
            scan = connection.execute(
                "SELECT snapshot_digest,revision FROM scans WHERE scan_id=?",
                (scan_id,),
            ).fetchone()
            assert scan is not None
            existing = self._inventory_files_locked(connection, scan_id)
            if scan["snapshot_digest"] is not None:
                if (
                    scan["snapshot_digest"] != snapshot_digest
                    or scan["revision"] != revision
                    or existing != normalized
                ):
                    raise RepositoryError("inventory conflicts with the accepted snapshot")
                return True
            if existing:
                raise RepositoryError("inventory rows exist without an accepted snapshot")
            connection.execute(
                """
                UPDATE scans SET snapshot_digest=?,revision=?,updated_at=?
                WHERE scan_id=?
                """,
                (snapshot_digest, revision, now, scan_id),
            )
            connection.executemany(
                """
                INSERT INTO scan_files(
                  scan_id,path,digest,language,size_bytes,token_estimate,disposition,
                  machine_reason,last_attempt_phase,review_batch
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    (
                        scan_id,
                        item.path,
                        item.digest,
                        item.language,
                        item.size_bytes,
                        item.token_estimate,
                        item.disposition,
                        item.machine_reason,
                        (
                            None
                            if item.last_attempt_phase is None
                            else item.last_attempt_phase.value
                        ),
                        item.review_batch,
                    )
                    for item in normalized
                ),
            )
            connection.execute(
                """
                UPDATE scan_progress SET files_total=?,files_reviewed=?,updated_at=?
                WHERE scan_id=?
                """,
                (
                    len(normalized),
                    sum(item.disposition == "reviewed" for item in normalized),
                    now,
                    scan_id,
                ),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="inventory.recorded",
                phase=phase,
                payload={"filesTotal": len(normalized), "snapshotDigest": snapshot_digest},
                now=now,
            )
            return True

    def inventory_files(self, scan_id: str) -> tuple[InventoryFileEntry, ...]:
        with self._connection() as connection:
            return self._inventory_files_locked(connection, scan_id)

    def record_file_dispositions(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        files: Sequence[FileDispositionEntry],
        now: float,
    ) -> bool:
        """Close every inventory row before formal contract finalization."""

        normalized = tuple(_file_disposition_entry(item) for item in files)
        if len({item.path for item in normalized}) != len(normalized):
            raise ValueError("file disposition paths must be unique")
        normalized = tuple(sorted(normalized, key=lambda item: item.path))
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.COVERAGE,),
            )
            if phase is None:
                return False
            inventory = self._inventory_files_locked(connection, scan_id)
            if {item.path for item in inventory} != {item.path for item in normalized}:
                raise RepositoryError("file dispositions must close the exact inventory")
            marker = connection.execute(
                """
                SELECT 1 FROM scan_events
                WHERE scan_id=? AND event_type='inventory.closed' LIMIT 1
                """,
                (scan_id,),
            ).fetchone()
            existing = tuple(
                FileDispositionEntry(
                    item.path,
                    item.disposition,
                    item.machine_reason,
                    item.last_attempt_phase,
                    item.review_batch,
                )
                for item in inventory
            )
            if marker is not None:
                if existing != normalized:
                    raise RepositoryError("file dispositions conflict with accepted coverage")
                return True
            connection.executemany(
                """
                UPDATE scan_files SET disposition=?,machine_reason=?,
                  last_attempt_phase=?,review_batch=?
                WHERE scan_id=? AND path=?
                """,
                (
                    (
                        item.disposition,
                        item.machine_reason,
                        (
                            None
                            if item.last_attempt_phase is None
                            else item.last_attempt_phase.value
                        ),
                        item.review_batch,
                        scan_id,
                        item.path,
                    )
                    for item in normalized
                ),
            )
            connection.execute(
                """
                UPDATE scan_progress SET files_reviewed=?,updated_at=? WHERE scan_id=?
                """,
                (
                    sum(item.disposition == "reviewed" for item in normalized),
                    now,
                    scan_id,
                ),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="inventory.closed",
                phase=phase,
                payload={
                    "filesTotal": len(normalized),
                    "filesReviewed": sum(item.disposition == "reviewed" for item in normalized),
                },
                now=now,
            )
            return True

    def record_chunks(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        chunks: Sequence[ChunkEntry],
        now: float,
    ) -> bool:
        """Persist the complete semantic chunk index for a scan exactly once."""

        normalized = tuple(_chunk_entry(item) for item in chunks)
        if len({item.chunk_id for item in normalized}) != len(normalized):
            raise ValueError("chunk IDs must be unique within a scan")
        normalized = tuple(sorted(normalized, key=lambda item: item.chunk_id))
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.SEMANTIC_CHUNKS,),
            )
            if phase is None:
                return False
            existing = self._file_chunks_locked(connection, scan_id)
            marker = connection.execute(
                """
                SELECT 1 FROM scan_events
                WHERE scan_id=? AND event_type='chunks.recorded' LIMIT 1
                """,
                (scan_id,),
            ).fetchone()
            if marker is not None:
                if existing != normalized:
                    raise RepositoryError("chunks conflict with the accepted chunk index")
                return True
            if existing:
                raise RepositoryError("chunk rows exist without an accepted chunk index")
            reviewable_paths = {
                str(row["path"])
                for row in connection.execute(
                    """
                    SELECT path FROM scan_files
                    WHERE scan_id=? AND disposition IN ('pending','reviewed')
                    """,
                    (scan_id,),
                ).fetchall()
            }
            missing = sorted({item.path for item in normalized} - reviewable_paths)
            if missing:
                raise RepositoryError(
                    f"chunks reference files outside the reviewable inventory: {missing[0]}"
                )
            uncovered = sorted(reviewable_paths - {item.path for item in normalized})
            if uncovered:
                raise RepositoryError(
                    f"reviewable inventory file has no semantic chunk: {uncovered[0]}"
                )
            connection.executemany(
                """
                INSERT INTO file_chunks(
                  scan_id,chunk_id,path,symbol_id,symbol_name,symbol_kind,start_line,
                  end_line,content_digest,token_count,summary,risk_tags_json,
                  cache_key_digest,chunker_version,summary_schema_version,
                  summary_prompt_digest,model_artifact_digest,model_profile_digest,
                  tokenizer_digest,chat_template_digest
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    (
                        scan_id,
                        item.chunk_id,
                        item.path,
                        item.symbol_id,
                        item.symbol_name,
                        item.symbol_kind,
                        item.start_line,
                        item.end_line,
                        item.content_digest,
                        item.token_count,
                        item.summary,
                        _json(item.risk_tags),
                        item.cache_key_digest,
                        item.chunker_version,
                        item.summary_schema_version,
                        item.summary_prompt_digest,
                        item.model_artifact_digest,
                        item.model_profile_digest,
                        item.tokenizer_digest,
                        item.chat_template_digest,
                    )
                    for item in normalized
                ),
            )
            connection.execute(
                "UPDATE scan_progress SET chunks_total=?,updated_at=? WHERE scan_id=?",
                (len(normalized), now, scan_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="chunks.recorded",
                phase=phase,
                payload={"chunksTotal": len(normalized)},
                now=now,
            )
            return True

    def file_chunks(self, scan_id: str) -> tuple[ChunkEntry, ...]:
        with self._connection() as connection:
            return self._file_chunks_locked(connection, scan_id)

    def begin_scan_pass(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        pass_id: str,
        pass_index: int,
        focus: str,
        input_size: int,
        prompt_digest: str | None,
        now: float,
    ) -> ScanPassRecord | None:
        """Begin one contiguous, serial Deep discovery pass under the holder fence."""

        _require_identifier("pass_id", pass_id)
        _require_positive_integer("pass_index", pass_index)
        focus = _required_text("scan pass focus", focus)
        _require_nonnegative_integer("scan pass input_size", input_size)
        prompt_digest = None if prompt_digest is None else require_sha256(prompt_digest)
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.DISCOVERY,),
            )
            if phase is None:
                return None
            scan = connection.execute(
                "SELECT mode FROM scans WHERE scan_id=?", (scan_id,)
            ).fetchone()
            if scan is None or scan["mode"] != "deep":
                raise RepositoryError("scan passes are only valid for Deep scans")
            existing = connection.execute(
                "SELECT * FROM scan_passes WHERE pass_id=?", (pass_id,)
            ).fetchone()
            if existing is not None:
                record = _scan_pass_from_row(existing)
                if (
                    record.scan_id != scan_id
                    or record.pass_index != pass_index
                    or record.focus != focus
                    or record.input_size != input_size
                    or record.prompt_digest != prompt_digest
                ):
                    raise RepositoryError("scan pass replay conflicts with accepted input")
                return record
            open_pass = connection.execute(
                "SELECT pass_id FROM scan_passes WHERE scan_id=? AND status='running'",
                (scan_id,),
            ).fetchone()
            if open_pass is not None:
                raise RepositoryError("another Deep scan pass is already running")
            last = connection.execute(
                "SELECT MAX(pass_index) AS value FROM scan_passes WHERE scan_id=?",
                (scan_id,),
            ).fetchone()
            expected = int(last["value"] or 0) + 1
            if pass_index != expected:
                raise RepositoryError("Deep scan pass indexes must be contiguous")
            candidates_before = int(
                connection.execute(
                    "SELECT COUNT(*) FROM candidates WHERE scan_id=?", (scan_id,)
                ).fetchone()[0]
            )
            connection.execute(
                """
                INSERT INTO scan_passes(
                  pass_id,scan_id,pass_index,focus,input_size,candidates_before,
                  candidates_after,new_candidates,prompt_digest,status,error_code,
                  started_at,completed_at
                ) VALUES(?,?,?,?,?,?,?,0,?,'running',NULL,?,NULL)
                """,
                (
                    pass_id,
                    scan_id,
                    pass_index,
                    focus,
                    input_size,
                    candidates_before,
                    candidates_before,
                    prompt_digest,
                    now,
                ),
            )
            connection.execute(
                """
                UPDATE scan_progress
                SET current_pass=?,current_focus=?,updated_at=? WHERE scan_id=?
                """,
                (pass_index, focus, now, scan_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="scan.pass_started",
                phase=phase,
                payload={"passId": pass_id, "passIndex": pass_index, "focus": focus},
                now=now,
            )
            row = connection.execute(
                "SELECT * FROM scan_passes WHERE pass_id=?", (pass_id,)
            ).fetchone()
            assert row is not None
            return _scan_pass_from_row(row)

    def complete_scan_pass(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        pass_id: str,
        now: float,
        stop_reason: str | None = None,
    ) -> ScanPassRecord | None:
        stop_reason = _optional_text("deep stop reason", stop_reason)
        return self._finish_scan_pass(
            scan_id=scan_id,
            lease_id=lease_id,
            generation=generation,
            pass_id=pass_id,
            status="completed",
            error_code=None,
            increment_errors=False,
            update_no_new=True,
            deep_stop_reason=stop_reason,
            now=now,
        )

    def fail_scan_pass(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        pass_id: str,
        error_code: str,
        now: float,
        stop_reason: str | None = None,
        count_error: bool = True,
    ) -> ScanPassRecord | None:
        error_code = _required_text("scan pass error_code", error_code)
        stop_reason = _optional_text("deep stop reason", stop_reason)
        if not isinstance(count_error, bool):
            raise ValueError("scan pass count_error must be a boolean")
        return self._finish_scan_pass(
            scan_id=scan_id,
            lease_id=lease_id,
            generation=generation,
            pass_id=pass_id,
            status="failed",
            error_code=error_code,
            increment_errors=count_error,
            update_no_new=False,
            deep_stop_reason=stop_reason,
            now=now,
        )

    def stop_scan_pass(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        pass_id: str,
        reason: str,
        now: float,
    ) -> ScanPassRecord | None:
        reason = _required_text("scan pass stop reason", reason)
        return self._finish_scan_pass(
            scan_id=scan_id,
            lease_id=lease_id,
            generation=generation,
            pass_id=pass_id,
            status="budget_stopped",
            error_code=reason,
            increment_errors=False,
            update_no_new=False,
            deep_stop_reason=reason,
            now=now,
        )

    def scan_passes(self, scan_id: str) -> tuple[ScanPassRecord, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM scan_passes WHERE scan_id=? ORDER BY pass_index",
                (scan_id,),
            ).fetchall()
        return tuple(_scan_pass_from_row(row) for row in rows)

    def _finish_scan_pass(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        pass_id: str,
        status: str,
        error_code: str | None,
        increment_errors: bool,
        update_no_new: bool,
        deep_stop_reason: str | None,
        now: float,
    ) -> ScanPassRecord | None:
        _require_identifier("pass_id", pass_id)
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.DISCOVERY,),
            )
            if phase is None:
                return None
            row = connection.execute(
                "SELECT * FROM scan_passes WHERE pass_id=? AND scan_id=?",
                (pass_id, scan_id),
            ).fetchone()
            if row is None:
                raise RepositoryError("Deep scan pass is unknown")
            existing = _scan_pass_from_row(row)
            if existing.status != "running":
                if existing.status == status and existing.error_code == error_code:
                    return existing
                raise RepositoryError("Deep scan pass already has a conflicting terminal result")
            candidates_after = int(
                connection.execute(
                    "SELECT COUNT(*) FROM candidates WHERE scan_id=?", (scan_id,)
                ).fetchone()[0]
            )
            if candidates_after < existing.candidates_before:
                raise RepositoryError("candidate ledger shrank during a Deep scan pass")
            new_candidates = candidates_after - existing.candidates_before
            connection.execute(
                """
                UPDATE scan_passes
                SET candidates_after=?,new_candidates=?,status=?,error_code=?,completed_at=?
                WHERE pass_id=? AND scan_id=? AND status='running'
                """,
                (
                    candidates_after,
                    new_candidates,
                    status,
                    error_code,
                    now,
                    pass_id,
                    scan_id,
                ),
            )
            if update_no_new:
                connection.execute(
                    """
                    UPDATE scan_progress SET
                      no_new_streak=CASE WHEN ?>0 THEN 0 ELSE no_new_streak+1 END,
                      consecutive_errors=0,
                      deep_stop_reason=COALESCE(?,deep_stop_reason),updated_at=?
                    WHERE scan_id=?
                    """,
                    (new_candidates, deep_stop_reason, now, scan_id),
                )
            elif increment_errors:
                connection.execute(
                    """
                    UPDATE scan_progress SET consecutive_errors=consecutive_errors+1,
                      deep_stop_reason=COALESCE(?,deep_stop_reason),updated_at=?
                    WHERE scan_id=?
                    """,
                    (deep_stop_reason, now, scan_id),
                )
            else:
                connection.execute(
                    """
                    UPDATE scan_progress SET deep_stop_reason=?,updated_at=? WHERE scan_id=?
                    """,
                    (deep_stop_reason, now, scan_id),
                )
            event_type = {
                "completed": "scan.pass_completed",
                "failed": "scan.pass_failed",
                "budget_stopped": "scan.pass_stopped",
            }[status]
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type=event_type,
                phase=phase,
                payload={
                    "passId": pass_id,
                    "passIndex": existing.pass_index,
                    "focus": existing.focus,
                    "newCandidates": new_candidates,
                    "errorCode": error_code,
                    "stopReason": deep_stop_reason,
                },
                now=now,
            )
            updated = connection.execute(
                "SELECT * FROM scan_passes WHERE pass_id=?", (pass_id,)
            ).fetchone()
            assert updated is not None
            return _scan_pass_from_row(updated)

    def record_candidate(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        candidate: CandidateEntry,
        observation: CandidateObservationEntry,
        locations: Sequence[CandidateLocationEntry],
        now: float,
    ) -> CandidateWriteResult | None:
        """Merge one host-canonicalized candidate and its provenance into the ledger.

        The accepted stable key owns the canonical candidate payload. Later observations
        with the same key add provenance and evidence locations but cannot replace the
        first accepted semantic text.
        """

        candidate = _candidate_entry(candidate)
        observation = _candidate_observation_entry(observation)
        normalized_locations = tuple(_candidate_location_entry(item) for item in locations)
        if not normalized_locations:
            raise ValueError("candidate requires at least one evidence location")
        if len(set(normalized_locations)) != len(normalized_locations):
            raise ValueError("candidate locations must be unique")
        normalized_locations = tuple(
            sorted(
                normalized_locations,
                key=lambda item: (
                    item.path,
                    item.start_line,
                    item.end_line,
                    item.evidence_role,
                    item.content_digest,
                ),
            )
        )
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(
                    ScanPhase.SEMGREP,
                    ScanPhase.DISCOVERY,
                    ScanPhase.CANONICALIZATION,
                ),
            )
            if phase is None:
                return None
            self._validate_candidate_locations_locked(
                connection,
                scan_id=scan_id,
                identity_strength=candidate.identity_strength,
                locations=normalized_locations,
            )
            by_id = connection.execute(
                """
                SELECT stable_key FROM candidates WHERE scan_id=? AND candidate_id=?
                """,
                (scan_id, candidate.candidate_id),
            ).fetchone()
            if by_id is not None and by_id["stable_key"] != candidate.stable_key:
                raise RepositoryError("candidate ID is already bound to another stable key")
            by_key = connection.execute(
                "SELECT * FROM candidates WHERE scan_id=? AND stable_key=?",
                (scan_id, candidate.stable_key),
            ).fetchone()
            is_new_candidate = by_key is None
            accepted_candidate_id = (
                candidate.candidate_id if by_key is None else str(by_key["candidate_id"])
            )
            if by_key is None:
                connection.execute(
                    """
                    INSERT INTO candidates(
                      scan_id,candidate_id,stable_key,identity_strength,family_id,title,
                      cwe_json,source_boundary_kind,control_kind,sink_kind,
                      instance_discriminator,attacker_input,broken_control,impact,
                      evidence_summary,first_pass,status
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        scan_id,
                        candidate.candidate_id,
                        candidate.stable_key,
                        candidate.identity_strength,
                        candidate.family_id,
                        candidate.title,
                        _json(candidate.cwe),
                        candidate.source_boundary_kind,
                        candidate.control_kind,
                        candidate.sink_kind,
                        candidate.instance_discriminator,
                        candidate.attacker_input,
                        candidate.broken_control,
                        candidate.impact,
                        candidate.evidence_summary,
                        candidate.first_pass,
                        candidate.status,
                    ),
                )
            observation_id = digest_components(
                "candidate-observation-v1",
                accepted_candidate_id,
                observation.origin_kind,
                observation.origin_source_id,
                observation.evidence_anchor_digest,
                observation.task_id or "",
                observation.pass_id or "",
            )
            is_new_observation = (
                connection.execute(
                    """
                    INSERT OR IGNORE INTO candidate_observations(
                      scan_id,observation_id,candidate_id,origin_kind,origin_source_id,
                      task_id,pass_id,evidence_anchor_digest,created_at
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        scan_id,
                        observation_id,
                        accepted_candidate_id,
                        observation.origin_kind,
                        observation.origin_source_id,
                        observation.task_id,
                        observation.pass_id,
                        observation.evidence_anchor_digest,
                        now,
                    ),
                ).rowcount
                == 1
            )
            for item in normalized_locations:
                location_id = digest_components(
                    "candidate-location-v1",
                    accepted_candidate_id,
                    item.path,
                    str(item.start_line),
                    str(item.end_line),
                    item.evidence_role,
                    item.content_digest,
                    item.symbol_id or "",
                )
                connection.execute(
                    """
                    INSERT OR IGNORE INTO candidate_locations(
                      scan_id,location_id,candidate_id,path,start_line,end_line,
                      evidence_role,description,content_digest,symbol_id,symbol_name
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        scan_id,
                        location_id,
                        accepted_candidate_id,
                        item.path,
                        item.start_line,
                        item.end_line,
                        item.evidence_role,
                        item.description,
                        item.content_digest,
                        item.symbol_id,
                        item.symbol_name,
                    ),
                )
            connection.execute(
                """
                UPDATE scan_progress SET
                  candidates_total=(SELECT COUNT(*) FROM candidates WHERE scan_id=?),
                  updated_at=?
                WHERE scan_id=?
                """,
                (scan_id, now, scan_id),
            )
            if is_new_candidate or is_new_observation:
                self._append_event(
                    connection,
                    scan_id=scan_id,
                    event_type="candidate.recorded",
                    phase=phase,
                    payload={
                        "candidateId": accepted_candidate_id,
                        "newCandidate": is_new_candidate,
                        "newObservation": is_new_observation,
                    },
                    now=now,
                )
            return CandidateWriteResult(
                accepted_candidate_id,
                is_new_candidate,
                is_new_observation,
            )

    def record_validation(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        candidate_id: str,
        validation: ValidationEntry,
        now: float,
    ) -> bool:
        validation = _validation_entry(validation)
        _require_identifier("candidate_id", candidate_id)
        allowed_phases = (
            (ScanPhase.VALIDATION, ScanPhase.ATTACK_PATH, ScanPhase.COVERAGE)
            if validation.disposition == "deferred"
            else (ScanPhase.VALIDATION,)
        )
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=allowed_phases,
            )
            if phase is None:
                return False
            candidate = connection.execute(
                "SELECT 1 FROM candidates WHERE scan_id=? AND candidate_id=?",
                (scan_id, candidate_id),
            ).fetchone()
            if candidate is None:
                raise RepositoryError("validation references an unknown scan candidate")
            self._require_model_call_locked(
                connection, scan_id=scan_id, model_call_id=validation.model_call_id
            )
            existing = connection.execute(
                """
                SELECT * FROM candidate_validations WHERE scan_id=? AND candidate_id=?
                """,
                (scan_id, candidate_id),
            ).fetchone()
            if existing is not None:
                if _validation_from_row(existing) != validation:
                    raise RepositoryError("candidate already has a conflicting validation")
                return True
            validation_id = digest_components("candidate-validation-v1", candidate_id)
            connection.execute(
                """
                INSERT INTO candidate_validations(
                  scan_id,validation_id,candidate_id,disposition,confidence,rationale,
                  counterevidence_json,missing_evidence_json,model_call_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id,
                    validation_id,
                    candidate_id,
                    validation.disposition,
                    validation.confidence,
                    validation.rationale,
                    _json(validation.counterevidence),
                    _json(validation.missing_evidence),
                    validation.model_call_id,
                    now,
                ),
            )
            connection.execute(
                "UPDATE candidates SET status=? WHERE scan_id=? AND candidate_id=?",
                (validation.disposition, scan_id, candidate_id),
            )
            connection.execute(
                """
                UPDATE scan_progress SET
                  validations_total=(
                    SELECT COUNT(*) FROM candidate_validations WHERE scan_id=?
                  ),updated_at=?
                WHERE scan_id=?
                """,
                (scan_id, now, scan_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="candidate.validated",
                phase=phase,
                payload={"candidateId": candidate_id, "disposition": validation.disposition},
                now=now,
            )
            return True

    def defer_incomplete_candidate(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        candidate_id: str,
        reason: str,
        now: float,
    ) -> bool:
        """Monotonically finalize a reportable candidate whose attack path is incomplete.

        This is deliberately narrower than validation replacement: it permits only
        ``reportable -> deferred``, only before an attack path exists, and retains the
        original model-call provenance and validation evidence.
        """

        _require_identifier("candidate_id", candidate_id)
        reason = _required_text("candidate deferral reason", reason)
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(
                    ScanPhase.VALIDATION,
                    ScanPhase.ATTACK_PATH,
                    ScanPhase.COVERAGE,
                ),
            )
            if phase is None:
                return False
            validation = connection.execute(
                """
                SELECT * FROM candidate_validations WHERE scan_id=? AND candidate_id=?
                """,
                (scan_id, candidate_id),
            ).fetchone()
            if validation is None:
                raise RepositoryError("candidate has no validation to defer")
            existing_event = self._candidate_deferral_event_locked(
                connection, scan_id=scan_id, candidate_id=candidate_id
            )
            if validation["disposition"] == "deferred":
                if existing_event is not None and existing_event.get("reason") == reason:
                    return True
                raise RepositoryError("candidate is already deferred by another decision")
            if validation["disposition"] != "reportable":
                raise RepositoryError("only a reportable validation can be deferred")
            attack_path = connection.execute(
                """
                SELECT 1 FROM candidate_attack_paths WHERE scan_id=? AND candidate_id=?
                """,
                (scan_id, candidate_id),
            ).fetchone()
            if attack_path is not None:
                raise RepositoryError(
                    "candidate with an attack path cannot be deferred as incomplete"
                )
            current = _validation_from_row(validation)
            missing_evidence = current.missing_evidence
            if reason not in missing_evidence:
                missing_evidence = (*missing_evidence, reason)
            rationale = f"{current.rationale}; deferred: {reason}"
            connection.execute(
                """
                UPDATE candidate_validations SET disposition='deferred',rationale=?,
                  missing_evidence_json=?
                WHERE scan_id=? AND candidate_id=? AND disposition='reportable'
                """,
                (rationale, _json(missing_evidence), scan_id, candidate_id),
            )
            connection.execute(
                "UPDATE candidates SET status='deferred' WHERE scan_id=? AND candidate_id=?",
                (scan_id, candidate_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="candidate.deferred",
                phase=phase,
                payload={
                    "candidateId": candidate_id,
                    "from": "reportable",
                    "reason": reason,
                    "modelCallId": current.model_call_id,
                },
                now=now,
            )
            return True

    def record_attack_path(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        candidate_id: str,
        attack_path: AttackPathEntry,
        now: float,
    ) -> bool:
        attack_path = _attack_path_entry(attack_path)
        _require_identifier("candidate_id", candidate_id)
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.ATTACK_PATH,),
            )
            if phase is None:
                return False
            validation = connection.execute(
                """
                SELECT disposition FROM candidate_validations
                WHERE scan_id=? AND candidate_id=?
                """,
                (scan_id, candidate_id),
            ).fetchone()
            if validation is None:
                raise RepositoryError("attack path cannot precede validation")
            if validation["disposition"] != "reportable":
                raise RepositoryError("only a reportable validation accepts an attack path")
            self._require_model_call_locked(
                connection, scan_id=scan_id, model_call_id=attack_path.model_call_id
            )
            existing = connection.execute(
                """
                SELECT * FROM candidate_attack_paths WHERE scan_id=? AND candidate_id=?
                """,
                (scan_id, candidate_id),
            ).fetchone()
            if existing is not None:
                if _attack_path_from_row(existing) != attack_path:
                    raise RepositoryError("candidate already has a conflicting attack path")
                return True
            attack_path_id = digest_components("candidate-attack-path-v1", candidate_id)
            connection.execute(
                """
                INSERT INTO candidate_attack_paths(
                  scan_id,attack_path_id,candidate_id,decision,reachability,
                  dataflow_json,severity,rationale,change_conditions_json,
                  model_call_id,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id,
                    attack_path_id,
                    candidate_id,
                    attack_path.decision,
                    attack_path.reachability,
                    _json(attack_path.dataflow),
                    attack_path.severity,
                    attack_path.rationale,
                    _json(attack_path.change_conditions),
                    attack_path.model_call_id,
                    now,
                ),
            )
            connection.execute(
                "UPDATE candidates SET status=? WHERE scan_id=? AND candidate_id=?",
                (attack_path.decision, scan_id, candidate_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="candidate.attack_path_recorded",
                phase=phase,
                payload={"candidateId": candidate_id, "decision": attack_path.decision},
                now=now,
            )
            return True

    def candidate_snapshots(self, scan_id: str) -> tuple[StoredCandidate, ...]:
        with self._connection() as connection:
            candidate_rows = connection.execute(
                "SELECT * FROM candidates WHERE scan_id=? ORDER BY candidate_id",
                (scan_id,),
            ).fetchall()
            observation_rows = connection.execute(
                """
                SELECT * FROM candidate_observations
                WHERE scan_id=? ORDER BY candidate_id,observation_id
                """,
                (scan_id,),
            ).fetchall()
            location_rows = connection.execute(
                """
                SELECT * FROM candidate_locations
                WHERE scan_id=?
                ORDER BY candidate_id,path,start_line,end_line,evidence_role,location_id
                """,
                (scan_id,),
            ).fetchall()
            validation_rows = connection.execute(
                "SELECT * FROM candidate_validations WHERE scan_id=?",
                (scan_id,),
            ).fetchall()
            attack_rows = connection.execute(
                "SELECT * FROM candidate_attack_paths WHERE scan_id=?",
                (scan_id,),
            ).fetchall()
        observations: dict[str, list[CandidateObservationEntry]] = {}
        for row in observation_rows:
            observations.setdefault(str(row["candidate_id"]), []).append(_observation_from_row(row))
        locations: dict[str, list[CandidateLocationEntry]] = {}
        for row in location_rows:
            locations.setdefault(str(row["candidate_id"]), []).append(_location_from_row(row))
        validations = {
            str(row["candidate_id"]): _validation_from_row(row) for row in validation_rows
        }
        attack_paths = {str(row["candidate_id"]): _attack_path_from_row(row) for row in attack_rows}
        return tuple(
            StoredCandidate(
                candidate=_candidate_from_row(row),
                observations=tuple(observations.get(str(row["candidate_id"]), ())),
                locations=tuple(locations.get(str(row["candidate_id"]), ())),
                validation=validations.get(str(row["candidate_id"])),
                attack_path=attack_paths.get(str(row["candidate_id"])),
            )
            for row in candidate_rows
        )

    def project_findings(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        findings: Sequence[FindingProjectionEntry],
        now: float,
    ) -> bool:
        """Stage the exact host-canonical finding set under the finalization fence.

        Occurrences remain provisional until ``seal`` commits the artifact set and
        terminal status in the same transaction. A cancel that wins that race can
        therefore leave auditable rows, but can never publish them as findings.
        """

        projected = _finding_projection_entries(findings, scan_id=scan_id)
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase.FINALIZATION,),
            )
            if phase is None:
                return False
            progress = connection.execute(
                "SELECT findings_projected FROM scan_progress WHERE scan_id=?",
                (scan_id,),
            ).fetchone()
            if progress is None:
                raise RepositoryError("scan has no progress ledger")
            existing = self._finding_projections_locked(connection, scan_id=scan_id)
            if bool(progress["findings_projected"]):
                if existing != projected:
                    raise RepositoryError("scan already has a conflicting finding projection")
                return True
            if existing:
                raise RepositoryError("uncommitted finding occurrences already exist")

            expected = self._expected_finding_projections_locked(
                connection, scan_id=scan_id
            )
            if projected != expected:
                raise RepositoryError(
                    "finding projection does not match the canonical reportable candidate set"
                )

            for item in projected:
                global_row = connection.execute(
                    """
                    SELECT * FROM findings WHERE finding_id=? OR fingerprint=?
                    """,
                    (item.finding_id, item.fingerprint),
                ).fetchone()
                if global_row is None:
                    connection.execute(
                        """
                        INSERT INTO findings(
                          finding_id,fingerprint,rule_id,identity_anchor,
                          instance_discriminator,first_seen_at,last_seen_at
                        ) VALUES(?,?,?,?,?,?,?)
                        """,
                        (
                            item.finding_id,
                            item.fingerprint,
                            item.rule_id,
                            item.identity_anchor,
                            item.instance_discriminator,
                            now,
                            now,
                        ),
                    )
                else:
                    persisted = _finding_record_from_row(global_row)
                    if (
                        persisted.finding_id != item.finding_id
                        or persisted.fingerprint != item.fingerprint
                        or persisted.rule_id != item.rule_id
                        or persisted.identity_anchor != item.identity_anchor
                        or persisted.instance_discriminator
                        != item.instance_discriminator
                    ):
                        raise RepositoryError(
                            "finding fingerprint already has conflicting canonical identity"
                        )
                    connection.execute(
                        """
                        UPDATE findings
                        SET first_seen_at=MIN(first_seen_at,?),
                            last_seen_at=MAX(last_seen_at,?)
                        WHERE finding_id=?
                        """,
                        (now, now, item.finding_id),
                    )
                connection.execute(
                    """
                    INSERT INTO finding_occurrences(
                      occurrence_id,finding_id,scan_id,candidate_id,provisional,
                      title,summary,severity,confidence
                    ) VALUES(?,?,?,?,1,?,?,?,?)
                    """,
                    (
                        item.occurrence_id,
                        item.finding_id,
                        scan_id,
                        item.candidate_id,
                        item.title,
                        item.summary,
                        item.severity,
                        item.confidence,
                    ),
                )
            connection.execute(
                """
                UPDATE scan_progress
                SET findings_total=?,findings_projected=1,updated_at=?
                WHERE scan_id=?
                """,
                (len(projected), now, scan_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="findings.projected",
                phase=phase,
                payload={"findingsTotal": len(projected), "provisional": True},
                now=now,
            )
            return True

    def finding_record(self, finding_id: str) -> FindingRecord:
        _require_identifier("finding_id", finding_id)
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
        if row is None:
            raise KeyError(finding_id)
        return _finding_record_from_row(row)

    def finding_occurrences(self, scan_id: str) -> tuple[FindingOccurrenceRecord, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM finding_occurrences
                WHERE scan_id=? ORDER BY candidate_id,occurrence_id
                """,
                (scan_id,),
            ).fetchall()
        return tuple(_finding_occurrence_from_row(row) for row in rows)

    @staticmethod
    def _finding_projections_locked(
        connection: sqlite3.Connection, *, scan_id: str
    ) -> tuple[FindingProjectionEntry, ...]:
        rows = connection.execute(
            """
            SELECT occurrence.occurrence_id,occurrence.candidate_id,
              occurrence.title,occurrence.summary,occurrence.severity,
              occurrence.confidence,finding.finding_id,finding.fingerprint,
              finding.rule_id,finding.identity_anchor,finding.instance_discriminator
            FROM finding_occurrences AS occurrence
            JOIN findings AS finding ON finding.finding_id=occurrence.finding_id
            WHERE occurrence.scan_id=?
            ORDER BY occurrence.candidate_id,occurrence.occurrence_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(_finding_projection_from_row(row) for row in rows)

    @staticmethod
    def _expected_finding_projections_locked(
        connection: sqlite3.Connection, *, scan_id: str
    ) -> tuple[FindingProjectionEntry, ...]:
        incomplete = connection.execute(
            """
            SELECT candidate.candidate_id
            FROM candidates AS candidate
            JOIN candidate_validations AS validation
              ON validation.scan_id=candidate.scan_id
             AND validation.candidate_id=candidate.candidate_id
            LEFT JOIN candidate_attack_paths AS attack_path
              ON attack_path.scan_id=candidate.scan_id
             AND attack_path.candidate_id=candidate.candidate_id
            WHERE candidate.scan_id=? AND validation.disposition='reportable'
              AND attack_path.candidate_id IS NULL
            LIMIT 1
            """,
            (scan_id,),
        ).fetchone()
        if incomplete is not None:
            raise RepositoryError("reportable candidate has no complete attack path")
        rows = connection.execute(
            """
            SELECT candidate.*,validation.confidence,
              attack_path.severity,attack_path.decision
            FROM candidates AS candidate
            JOIN candidate_validations AS validation
              ON validation.scan_id=candidate.scan_id
             AND validation.candidate_id=candidate.candidate_id
            JOIN candidate_attack_paths AS attack_path
              ON attack_path.scan_id=candidate.scan_id
             AND attack_path.candidate_id=candidate.candidate_id
            WHERE candidate.scan_id=?
              AND validation.disposition='reportable'
              AND attack_path.decision='reportable'
            ORDER BY candidate.candidate_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(
            _canonical_projection_from_candidate_row(
                connection, scan_id=scan_id, row=row
            )
            for row in rows
        )

    def record_model_call(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        entry: ModelCallEntry,
        now: float,
    ) -> bool:
        """Record model-call metadata without persisting prompt or response text."""

        entry = _model_call_entry(entry)
        with self._transaction(durable=True) as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(entry.phase,),
            )
            if phase is None:
                return False
            if entry.candidate_id is not None:
                candidate = connection.execute(
                    "SELECT 1 FROM candidates WHERE scan_id=? AND candidate_id=?",
                    (scan_id, entry.candidate_id),
                ).fetchone()
                if candidate is None:
                    raise RepositoryError("model call references an unknown scan candidate")
            existing = connection.execute(
                "SELECT * FROM model_calls WHERE scan_id=? AND call_id=?",
                (scan_id, entry.call_id),
            ).fetchone()
            if existing is not None:
                if _model_call_from_row(existing) != entry:
                    raise RepositoryError("model call ID already has a conflicting payload")
                return True
            connection.execute(
                """
                INSERT INTO model_calls(
                  scan_id,call_id,phase,schema_name,pass_index,candidate_id,provider,
                  model,context_window,working_context,estimated_input_tokens,
                  request_count,measured_input_tokens,measured_output_tokens,
                  usage_unavailable_count,
                  input_tokens,output_tokens,usage_available,duration_seconds,
                  finish_reason,schema_attempts,request_digest,response_digest,status,
                  error_code,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id,
                    entry.call_id,
                    entry.phase.value,
                    entry.schema_name,
                    entry.pass_index,
                    entry.candidate_id,
                    entry.provider,
                    entry.model,
                    entry.context_window,
                    entry.working_context,
                    entry.estimated_input_tokens,
                    entry.request_count,
                    entry.measured_input_tokens,
                    entry.measured_output_tokens,
                    entry.usage_unavailable_count,
                    entry.input_tokens,
                    entry.output_tokens,
                    int(entry.usage_available),
                    entry.duration_seconds,
                    entry.finish_reason,
                    entry.schema_attempts,
                    entry.request_digest,
                    entry.response_digest,
                    entry.status,
                    entry.error_code,
                    now,
                ),
            )
            connection.execute(
                """
                UPDATE scan_progress SET
                  model_calls=model_calls+?,
                  measured_input_tokens=measured_input_tokens+?,
                  input_usage_unavailable_calls=input_usage_unavailable_calls+?,
                  updated_at=?
                WHERE scan_id=?
                """,
                (
                    entry.request_count,
                    entry.measured_input_tokens,
                    entry.usage_unavailable_count,
                    now,
                    scan_id,
                ),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="model.call_recorded",
                phase=phase,
                payload={
                    "callId": entry.call_id,
                    "status": entry.status,
                    "usageAvailable": entry.usage_available,
                    "requestCount": entry.request_count,
                },
                now=now,
            )
            return True

    def model_calls(self, scan_id: str) -> tuple[ModelCallEntry, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM model_calls WHERE scan_id=? ORDER BY created_at,call_id",
                (scan_id,),
            ).fetchall()
        return tuple(_model_call_from_row(row) for row in rows)

    def scan_progress(self, scan_id: str) -> Mapping[str, int | float | str | None]:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM scan_progress WHERE scan_id=?", (scan_id,)
            ).fetchone()
        if row is None:
            raise KeyError(scan_id)
        integer_fields = (
            "files_total",
            "files_reviewed",
            "chunks_total",
            "candidates_total",
            "validations_total",
            "findings_total",
            "findings_projected",
            "controls_total",
            "controls_assessed",
            "controls_violated",
            "controls_follow_up",
            "control_projection_recorded",
            "current_pass",
            "no_new_streak",
            "consecutive_errors",
            "model_calls",
            "agent_tasks",
            "measured_input_tokens",
            "input_usage_unavailable_calls",
        )
        return {
            **{key: int(row[key]) for key in integer_fields},
            "wall_clock_seconds": float(row["wall_clock_seconds"]),
            "current_focus": row["current_focus"],
            "deep_stop_reason": row["deep_stop_reason"],
        }

    def begin_agent_task(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        task: AgentTaskEntry,
        now: float,
    ) -> bool:
        """Insert a starting agent task under the holder fence for its phase.

        An exact replay of an already-recorded task is accepted; the same task
        ID carrying a different payload is a ledger conflict.
        """

        task = _agent_task_entry(task)
        with self._transaction() as connection:
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(task.phase,),
            )
            if phase is None:
                return False
            if task.parent_task_id is not None:
                parent = connection.execute(
                    "SELECT scan_id FROM agent_tasks WHERE task_id=?",
                    (task.parent_task_id,),
                ).fetchone()
                if parent is None or parent["scan_id"] != scan_id:
                    raise RepositoryError("agent task parent is unknown to this scan")
            existing = connection.execute(
                "SELECT * FROM agent_tasks WHERE task_id=?",
                (task.task_id,),
            ).fetchone()
            if existing is not None:
                record = _agent_task_from_row(existing)
                if (
                    record.scan_id != scan_id
                    or _agent_task_identity(record) != task
                    or record.lease_id != lease_id
                    or record.lease_generation != generation
                ):
                    raise RepositoryError("agent task ID already has a conflicting payload")
                return True
            connection.execute(
                """
                INSERT INTO agent_tasks(
                  task_id,scan_id,phase,backend,protocol,agent_name,agent_version,
                  request_digest,schema_name,schema_digest,prompt_digest,lease_id,
                  lease_generation,parent_task_id,status,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    task.task_id,
                    scan_id,
                    task.phase.value,
                    task.backend,
                    task.protocol,
                    task.agent_name,
                    task.agent_version,
                    task.request_digest,
                    task.schema_name,
                    task.schema_digest,
                    task.prompt_digest,
                    lease_id,
                    generation,
                    task.parent_task_id,
                    AgentTaskStatus.STARTING.value,
                    _iso_timestamp(now),
                ),
            )
            connection.execute(
                """
                UPDATE scan_progress SET agent_tasks=agent_tasks+1,updated_at=?
                WHERE scan_id=?
                """,
                (now, scan_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="agent.task_started",
                phase=phase,
                payload={
                    "taskId": task.task_id,
                    "backend": task.backend,
                    "protocol": task.protocol,
                    "parentTaskId": task.parent_task_id,
                },
                now=now,
            )
            return True

    def mark_agent_task_running(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        task_id: str,
        now: float,
    ) -> bool:
        """Advance a starting task to running under the holder fence."""

        _require_identifier("task_id", task_id)
        with self._transaction() as connection:
            task = self._agent_task_locked(connection, scan_id=scan_id, task_id=task_id)
            if task is None:
                raise RepositoryError("unknown agent task for this scan")
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase(task["phase"]),),
            )
            if phase is None:
                return False
            status = AgentTaskStatus(task["status"])
            if status is AgentTaskStatus.RUNNING:
                return True
            if status is not AgentTaskStatus.STARTING:
                raise RepositoryError("agent task cannot restart from its current status")
            connection.execute(
                "UPDATE agent_tasks SET status=?,started_at=? WHERE task_id=? AND status=?",
                (
                    AgentTaskStatus.RUNNING.value,
                    _iso_timestamp(now),
                    task_id,
                    AgentTaskStatus.STARTING.value,
                ),
            )
            return True

    def stage_agent_submission(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        task_id: str,
        submission: AgentSubmissionEntry,
        now: float,
    ) -> AgentSubmissionRecord | None:
        """Atomically stage an accepted submission in one durable transaction.

        A retry carrying the same canonical payload digest replays the
        originally accepted submission; a different payload for the same task
        is a conflict because the first accepted payload wins.
        """

        submission = _agent_submission_entry(submission)
        _require_identifier("task_id", task_id)
        with self._transaction(durable=True) as connection:
            task = self._agent_task_locked(connection, scan_id=scan_id, task_id=task_id)
            if task is None:
                raise RepositoryError("unknown agent task for this scan")
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase(task["phase"]),),
            )
            if phase is None:
                return None
            existing = connection.execute(
                "SELECT * FROM agent_submissions WHERE task_id=?",
                (task_id,),
            ).fetchone()
            if existing is not None:
                record = _agent_submission_from_row(existing)
                if record.payload_digest != submission.payload_digest:
                    raise RepositoryError(
                        "agent task already accepted a different submission payload"
                    )
                return record
            conflicting_id = connection.execute(
                "SELECT 1 FROM agent_submissions WHERE submission_id=?",
                (submission.submission_id,),
            ).fetchone()
            if conflicting_id is not None:
                raise RepositoryError("submission ID already belongs to another task")
            if AgentTaskStatus(task["status"]) is not AgentTaskStatus.RUNNING:
                raise RepositoryError("agent task is not running")
            connection.execute(
                """
                INSERT INTO agent_submissions(
                  submission_id,task_id,scan_id,canonicalization_version,
                  payload_digest,artifact_digest,host_path,status,staged_at
                ) VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (
                    submission.submission_id,
                    task_id,
                    scan_id,
                    submission.canonicalization_version,
                    submission.payload_digest,
                    submission.artifact_digest,
                    submission.host_path,
                    AgentSubmissionStatus.STAGED.value,
                    _iso_timestamp(now),
                ),
            )
            connection.execute(
                "UPDATE agent_tasks SET status=? WHERE task_id=? AND status=?",
                (
                    AgentTaskStatus.SUBMISSION_STAGED.value,
                    task_id,
                    AgentTaskStatus.RUNNING.value,
                ),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="agent.submission_staged",
                phase=phase,
                payload={
                    "taskId": task_id,
                    "submissionId": submission.submission_id,
                    "payloadDigest": submission.payload_digest,
                },
                now=now,
            )
            stored = connection.execute(
                "SELECT * FROM agent_submissions WHERE submission_id=?",
                (submission.submission_id,),
            ).fetchone()
            assert stored is not None
            return _agent_submission_from_row(stored)

    def record_agent_completion(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        task_id: str,
        submission_id: str,
        payload_digest: str,
        input_tokens: int | None,
        output_tokens: int | None,
        now: float,
    ) -> bool:
        """Confirm a staged submission from the agent's completion event.

        The completion must reference the staged submission ID and payload
        digest; a mismatch is a protocol error, not a stale fence.
        """

        _require_identifier("task_id", task_id)
        _require_identifier("submission_id", submission_id)
        payload_digest = require_sha256(payload_digest)
        usage_available = input_tokens is not None or output_tokens is not None
        if usage_available:
            if input_tokens is None or output_tokens is None:
                raise ValueError("usage requires both input and output token counts")
            _require_nonnegative_integer("input_tokens", input_tokens)
            _require_nonnegative_integer("output_tokens", output_tokens)
        with self._transaction() as connection:
            task = self._agent_task_locked(connection, scan_id=scan_id, task_id=task_id)
            if task is None:
                raise RepositoryError("unknown agent task for this scan")
            phase = self._holder_phase(
                connection,
                scan_id=scan_id,
                lease_id=lease_id,
                generation=generation,
                now=now,
                allowed_phases=(ScanPhase(task["phase"]),),
            )
            if phase is None:
                return False
            submission = connection.execute(
                "SELECT * FROM agent_submissions WHERE task_id=?",
                (task_id,),
            ).fetchone()
            if submission is None or submission["submission_id"] != submission_id:
                raise RepositoryError("agent completion references an unknown submission")
            if submission["payload_digest"] != payload_digest:
                raise RepositoryError("agent completion digest does not match the staged payload")
            submission_status = AgentSubmissionStatus(submission["status"])
            if submission_status is AgentSubmissionStatus.COMPLETION_RECEIVED:
                if task["input_tokens"] != input_tokens or task["output_tokens"] != output_tokens:
                    raise RepositoryError("conflicting agent completion usage")
                return True
            if submission_status is not AgentSubmissionStatus.STAGED:
                raise RepositoryError("agent submission cannot accept a completion")
            if AgentTaskStatus(task["status"]) is not AgentTaskStatus.SUBMISSION_STAGED:
                raise RepositoryError("agent task is not awaiting a completion")
            timestamp = _iso_timestamp(now)
            connection.execute(
                """
                UPDATE agent_submissions SET status=?,completion_received_at=?
                WHERE submission_id=? AND status=?
                """,
                (
                    AgentSubmissionStatus.COMPLETION_RECEIVED.value,
                    timestamp,
                    submission_id,
                    AgentSubmissionStatus.STAGED.value,
                ),
            )
            connection.execute(
                """
                UPDATE agent_tasks SET status=?,completed_at=?,input_tokens=?,
                  output_tokens=?,usage_available=?
                WHERE task_id=? AND status=?
                """,
                (
                    AgentTaskStatus.COMPLETION_RECEIVED.value,
                    timestamp,
                    input_tokens,
                    output_tokens,
                    int(usage_available),
                    task_id,
                    AgentTaskStatus.SUBMISSION_STAGED.value,
                ),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="agent.completion_received",
                phase=phase,
                payload={
                    "taskId": task_id,
                    "submissionId": submission_id,
                    "usageAvailable": usage_available,
                },
                now=now,
            )
            return True

    def promote_agent_submission(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        task_id: str,
        submission_id: str,
        payload_digest: str,
        now: float,
    ) -> bool:
        """Promote a verified staged submission in one durable fenced transaction.

        A late or stale promotion affects zero rows: the submission is then
        marked abandoned so it can never enter the phase ledger.
        """

        _require_identifier("task_id", task_id)
        _require_identifier("submission_id", submission_id)
        payload_digest = require_sha256(payload_digest)
        with self._transaction(durable=True) as connection:
            task = self._agent_task_locked(connection, scan_id=scan_id, task_id=task_id)
            submission = connection.execute(
                "SELECT * FROM agent_submissions WHERE submission_id=?",
                (submission_id,),
            ).fetchone()
            if (
                submission is not None
                and submission["scan_id"] == scan_id
                and submission["task_id"] == task_id
                and submission["payload_digest"] == payload_digest
                and submission["status"] == AgentSubmissionStatus.PROMOTED.value
            ):
                return True
            timestamp = _iso_timestamp(now)
            changed = connection.execute(
                """
                UPDATE agent_submissions SET status=?,promoted_at=?
                WHERE submission_id=? AND task_id=? AND scan_id=?
                  AND status IN ('staged','completion_received')
                  AND payload_digest=?
                  AND EXISTS(
                    SELECT 1 FROM scans
                    WHERE scan_id=? AND status='running' AND lease_id=?
                      AND lease_generation=? AND lease_expires_at>?
                  )
                  AND NOT EXISTS(
                    SELECT 1 FROM scan_control_requests
                    WHERE scan_id=? AND kind='cancel'
                  )
                """,
                (
                    AgentSubmissionStatus.PROMOTED.value,
                    timestamp,
                    submission_id,
                    task_id,
                    scan_id,
                    payload_digest,
                    scan_id,
                    lease_id,
                    generation,
                    now,
                    scan_id,
                ),
            ).rowcount
            if changed == 1:
                connection.execute(
                    "UPDATE agent_tasks SET status=? WHERE task_id=?",
                    (AgentTaskStatus.PROMOTED.value, task_id),
                )
                assert task is not None
                self._append_event(
                    connection,
                    scan_id=scan_id,
                    event_type="agent.submission_promoted",
                    phase=ScanPhase(task["phase"]),
                    payload={"taskId": task_id, "submissionId": submission_id},
                    now=now,
                )
                return True
            abandoned = connection.execute(
                """
                UPDATE agent_submissions SET status=?,abandoned_at=?
                WHERE submission_id=? AND task_id=? AND scan_id=?
                  AND status IN ('staged','completion_received')
                """,
                (
                    AgentSubmissionStatus.ABANDONED.value,
                    timestamp,
                    submission_id,
                    task_id,
                    scan_id,
                ),
            ).rowcount
            if abandoned == 1 and task is not None:
                connection.execute(
                    """
                    UPDATE agent_tasks SET status=?
                    WHERE task_id=? AND status IN ('submission_staged','completion_received')
                    """,
                    (AgentTaskStatus.ABANDONED.value, task_id),
                )
                self._append_event_if_nonterminal_locked(
                    connection,
                    scan_id=scan_id,
                    event_type="agent.submission_abandoned",
                    phase=ScanPhase(task["phase"]),
                    payload={"taskId": task_id, "submissionId": submission_id},
                    now=now,
                )
            return False

    def abandon_agent_submissions(
        self,
        *,
        scan_id: str,
        task_id: str | None = None,
        now: float,
    ) -> int:
        """Mark every still-pending submission as abandoned and return the count.

        The cleanup is deliberately unfenced: it must also run after the scan
        reached a terminal state, where no lease fence is valid anymore.
        """

        _require_identifier("scan_id", scan_id)
        if task_id is not None:
            _require_identifier("task_id", task_id)
        with self._transaction() as connection:
            scan = connection.execute(
                "SELECT phase FROM scans WHERE scan_id=?", (scan_id,)
            ).fetchone()
            if scan is None:
                raise KeyError(scan_id)
            if task_id is None:
                pending = connection.execute(
                    """
                    SELECT submission_id,task_id FROM agent_submissions
                    WHERE scan_id=? AND status IN ('staged','completion_received')
                    ORDER BY submission_id
                    """,
                    (scan_id,),
                ).fetchall()
            else:
                pending = connection.execute(
                    """
                    SELECT submission_id,task_id FROM agent_submissions
                    WHERE scan_id=? AND task_id=? AND status IN ('staged','completion_received')
                    ORDER BY submission_id
                    """,
                    (scan_id, task_id),
                ).fetchall()
            timestamp = _iso_timestamp(now)
            for row in pending:
                connection.execute(
                    """
                    UPDATE agent_submissions SET status=?,abandoned_at=?
                    WHERE submission_id=? AND status IN ('staged','completion_received')
                    """,
                    (AgentSubmissionStatus.ABANDONED.value, timestamp, row["submission_id"]),
                )
                connection.execute(
                    """
                    UPDATE agent_tasks SET status=?
                    WHERE task_id=? AND status IN ('submission_staged','completion_received')
                    """,
                    (AgentTaskStatus.ABANDONED.value, row["task_id"]),
                )
                self._append_event_if_nonterminal_locked(
                    connection,
                    scan_id=scan_id,
                    event_type="agent.submission_abandoned",
                    phase=ScanPhase(scan["phase"]),
                    payload={"taskId": row["task_id"], "submissionId": row["submission_id"]},
                    now=now,
                )
            return len(pending)

    def count_unabandoned_staged_submissions(self, scan_id: str) -> int:
        """Count submissions that are accepted but neither promoted nor abandoned."""

        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS count FROM agent_submissions
                WHERE scan_id=? AND status IN ('staged','completion_received')
                """,
                (scan_id,),
            ).fetchone()
        return int(row["count"])

    def mark_agent_task_exited(
        self,
        *,
        scan_id: str,
        task_id: str,
        exit_code: int,
        now: float,
    ) -> bool:
        """Record the observed process exit; unfenced late diagnostics."""

        _require_identifier("scan_id", scan_id)
        _require_identifier("task_id", task_id)
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            raise TypeError("exit_code must be an integer")
        with self._transaction() as connection:
            task = self._agent_task_locked(connection, scan_id=scan_id, task_id=task_id)
            if task is None:
                return False
            if task["exited_at"] is not None:
                if int(task["exit_code"]) != exit_code:
                    raise RepositoryError("agent task already exited with a different code")
                return True
            connection.execute(
                "UPDATE agent_tasks SET exited_at=?,exit_code=? WHERE task_id=?",
                (_iso_timestamp(now), exit_code, task_id),
            )
            return True

    def mark_agent_task_failed(
        self,
        *,
        scan_id: str,
        task_id: str,
        error_code: str,
        error_message: str,
        now: float,
    ) -> bool:
        """Record a terminal task failure and abandon its pending submission.

        Unfenced so failure diagnostics are not lost when the lease is gone.
        """

        _require_identifier("scan_id", scan_id)
        _require_identifier("task_id", task_id)
        error_code = _required_text("agent error_code", error_code)
        error_message = _required_text("agent error_message", error_message)
        with self._transaction() as connection:
            task = self._agent_task_locked(connection, scan_id=scan_id, task_id=task_id)
            if task is None:
                return False
            status = AgentTaskStatus(task["status"])
            if status is AgentTaskStatus.PROMOTED:
                raise RepositoryError("a promoted agent task cannot fail")
            if status is AgentTaskStatus.FAILED:
                if task["error_code"] != error_code:
                    raise RepositoryError("agent task already failed with a different error")
                return True
            timestamp = _iso_timestamp(now)
            connection.execute(
                """
                UPDATE agent_tasks SET status=?,error_code=?,error_message=?
                WHERE task_id=?
                """,
                (AgentTaskStatus.FAILED.value, error_code, error_message, task_id),
            )
            abandoned = connection.execute(
                """
                UPDATE agent_submissions SET status=?,abandoned_at=?
                WHERE task_id=? AND status IN ('staged','completion_received')
                """,
                (AgentSubmissionStatus.ABANDONED.value, timestamp, task_id),
            ).rowcount
            phase = ScanPhase(task["phase"])
            if abandoned == 1:
                self._append_event_if_nonterminal_locked(
                    connection,
                    scan_id=scan_id,
                    event_type="agent.submission_abandoned",
                    phase=phase,
                    payload={"taskId": task_id, "reason": error_code},
                    now=now,
                )
            self._append_event_if_nonterminal_locked(
                connection,
                scan_id=scan_id,
                event_type="agent.task_failed",
                phase=phase,
                payload={"taskId": task_id, "errorCode": error_code},
                now=now,
            )
            return True

    def agent_task(self, task_id: str) -> AgentTaskRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM agent_tasks WHERE task_id=?", (task_id,)
            ).fetchone()
        if row is None:
            raise KeyError(task_id)
        return _agent_task_from_row(row)

    def agent_submission(self, submission_id: str) -> AgentSubmissionRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM agent_submissions WHERE submission_id=?",
                (submission_id,),
            ).fetchone()
        if row is None:
            raise KeyError(submission_id)
        return _agent_submission_from_row(row)

    def agent_submissions(self, scan_id: str) -> tuple[AgentSubmissionRecord, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM agent_submissions WHERE scan_id=? ORDER BY submission_id",
                (scan_id,),
            ).fetchall()
        return tuple(_agent_submission_from_row(row) for row in rows)

    def claim_next(
        self,
        *,
        executor_id: str,
        executor_affinity_digest: str,
        lease_id: str,
        now: float,
        lease_ttl_seconds: float,
        global_limit: int = 1,
        per_target_limit: int = 1,
    ) -> Lease | None:
        _require_identifier("executor_id", executor_id)
        executor_affinity_digest = require_sha256(executor_affinity_digest)
        _require_identifier("lease_id", lease_id)
        _require_positive("lease_ttl_seconds", lease_ttl_seconds)
        _require_positive_integer("global_limit", global_limit)
        _require_positive_integer("per_target_limit", per_target_limit)
        with self._transaction(durable=True) as connection:
            self._reap_expired_locked(connection, now=now)
            running = connection.execute(
                "SELECT COUNT(*) AS count FROM scans WHERE status='running'"
            ).fetchone()["count"]
            if int(running) >= global_limit:
                return None
            row = connection.execute(
                """
                SELECT queued.scan_id,queued.target_id,queued.lease_generation
                FROM scans AS queued
                WHERE queued.status='queued'
                  AND queued.executor_affinity_digest=?
                  AND (
                    SELECT COUNT(*) FROM scans AS active
                    WHERE active.status='running' AND active.target_id=queued.target_id
                  ) < ?
                ORDER BY queued.queued_at ASC, queued.scan_id ASC
                LIMIT 1
                """,
                (executor_affinity_digest, per_target_limit),
            ).fetchone()
            if row is None:
                return None
            generation = int(row["lease_generation"]) + 1
            expires_at = now + lease_ttl_seconds
            changed = connection.execute(
                """
                UPDATE scans SET
                  status='running',phase='preflight',executor_id=?,lease_id=?,
                  lease_generation=?,lease_expires_at=?,heartbeat_at=?,started_at=?,updated_at=?
                WHERE scan_id=? AND status='queued' AND lease_generation=?
                  AND executor_affinity_digest=?
                """,
                (
                    executor_id,
                    lease_id,
                    generation,
                    expires_at,
                    now,
                    now,
                    now,
                    row["scan_id"],
                    row["lease_generation"],
                    executor_affinity_digest,
                ),
            ).rowcount
            if changed != 1:
                return None
            self._append_event(
                connection,
                scan_id=row["scan_id"],
                event_type="scan.started",
                phase=ScanPhase.PREFLIGHT,
                payload={"executorId": executor_id, "leaseGeneration": generation},
                now=now,
            )
            return Lease(
                scan_id=row["scan_id"],
                target_id=row["target_id"],
                executor_id=executor_id,
                lease_id=lease_id,
                generation=generation,
                expires_at=expires_at,
            )

    def heartbeat(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        now: float,
        lease_ttl_seconds: float,
    ) -> bool:
        _require_positive("lease_ttl_seconds", lease_ttl_seconds)
        with self._transaction() as connection:
            changed = connection.execute(
                """
                UPDATE scans SET heartbeat_at=?,lease_expires_at=?,updated_at=?
                WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
                  AND lease_expires_at>?
                """,
                (
                    now,
                    now + lease_ttl_seconds,
                    now,
                    scan_id,
                    lease_id,
                    generation,
                    now,
                ),
            ).rowcount
        return changed == 1

    def promote_phase(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        expected_phase: ScanPhase,
        requested_phase: ScanPhase,
        now: float,
    ) -> bool:
        expected_phase = ScanPhase(expected_phase)
        requested_phase = ScanPhase(requested_phase)
        require_phase_transition(expected_phase, requested_phase)
        with self._transaction(durable=True) as connection:
            changed = connection.execute(
                """
                UPDATE scans SET phase=?,updated_at=?
                WHERE scan_id=? AND status='running' AND lease_id=?
                  AND lease_generation=? AND phase=? AND lease_expires_at>?
                """,
                (
                    requested_phase.value,
                    now,
                    scan_id,
                    lease_id,
                    generation,
                    expected_phase.value,
                    now,
                ),
            ).rowcount
            if changed == 1:
                self._append_event(
                    connection,
                    scan_id=scan_id,
                    event_type="scan.phase",
                    phase=requested_phase,
                    payload={"from": expected_phase.value, "to": requested_phase.value},
                    now=now,
                )
        return changed == 1

    def append_fenced_event(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        event_type: str,
        payload: Mapping[str, Any],
        now: float,
    ) -> bool:
        if not event_type.strip():
            raise ValueError("event_type must not be empty")
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT phase FROM scans
                WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
                  AND lease_expires_at>?
                """,
                (scan_id, lease_id, generation, now),
            ).fetchone()
            if row is None:
                return False
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type=event_type,
                phase=ScanPhase(row["phase"]),
                payload=payload,
                now=now,
            )
            return True

    def events_page(
        self,
        scan_id: str,
        *,
        after_seq: int = 0,
        limit: int = 256,
    ) -> tuple[ScanEvent, ...]:
        _require_nonnegative_integer("after_seq", after_seq)
        _require_positive_integer("limit", limit)
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM scan_events WHERE scan_id=? AND seq>?
                ORDER BY seq ASC LIMIT ?
                """,
                (scan_id, after_seq, limit),
            ).fetchall()
        return tuple(
            ScanEvent(
                scan_id=row["scan_id"],
                seq=int(row["seq"]),
                event_type=row["event_type"],
                phase=ScanPhase(row["phase"]),
                payload=json.loads(row["payload_json"]),
                created_at=float(row["created_at"]),
                is_terminal=bool(row["is_terminal"]),
            )
            for row in rows
        )

    def event_page(
        self,
        scan_id: str,
        *,
        after_seq: int = 0,
        limit: int = 256,
    ) -> ScanEventPage:
        """Read one bounded event page and its global watermark atomically."""

        _require_nonnegative_integer("after_seq", after_seq)
        _require_positive_integer("limit", limit)
        with self._connection() as connection:
            connection.execute("BEGIN")
            scan = connection.execute(
                "SELECT status FROM scans WHERE scan_id=?",
                (scan_id,),
            ).fetchone()
            if scan is None:
                raise KeyError(scan_id)
            rows = connection.execute(
                """
                SELECT * FROM scan_events WHERE scan_id=? AND seq>?
                ORDER BY seq ASC LIMIT ?
                """,
                (scan_id, after_seq, limit),
            ).fetchall()
            watermark = connection.execute(
                "SELECT COALESCE(MAX(seq),0) AS latest_seq FROM scan_events WHERE scan_id=?",
                (scan_id,),
            ).fetchone()
        events = tuple(
            ScanEvent(
                scan_id=row["scan_id"],
                seq=int(row["seq"]),
                event_type=row["event_type"],
                phase=ScanPhase(row["phase"]),
                payload=json.loads(row["payload_json"]),
                created_at=float(row["created_at"]),
                is_terminal=bool(row["is_terminal"]),
            )
            for row in rows
        )
        global_latest_seq = int(watermark["latest_seq"])
        consumed_seq = events[-1].seq if events else after_seq
        return ScanEventPage(
            scan_id=scan_id,
            status=ScanStatus(scan["status"]),
            events=events,
            global_latest_seq=global_latest_seq,
            has_more=global_latest_seq > consumed_seq,
        )

    def events_since(self, scan_id: str, *, after_seq: int = 0) -> tuple[ScanEvent, ...]:
        _require_nonnegative_integer("after_seq", after_seq)
        with self._connection() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM scan_events WHERE scan_id=? AND seq>?",
                (scan_id, after_seq),
            ).fetchone()
        count = int(row["count"])
        if count == 0:
            return ()
        return self.events_page(scan_id, after_seq=after_seq, limit=count)

    def request_cancel(
        self,
        *,
        scan_id: str,
        idempotency_key: str,
        reason: str,
        now: float,
        requested_by: str | None = None,
    ) -> CancelOutcome:
        _require_identifier("idempotency_key", idempotency_key)
        if not reason.strip():
            raise ValueError("cancel reason must not be empty")
        with self._transaction(durable=True) as connection:
            duplicate = connection.execute(
                """
                SELECT 1 FROM scan_control_requests
                WHERE scan_id=? AND kind='cancel' AND idempotency_key=?
                """,
                (scan_id, idempotency_key),
            ).fetchone()
            if duplicate is not None:
                return CancelOutcome.ALREADY_REQUESTED
            scan = connection.execute(
                "SELECT status,phase FROM scans WHERE scan_id=?", (scan_id,)
            ).fetchone()
            if scan is None:
                raise KeyError(scan_id)
            status = ScanStatus(scan["status"])
            if status.is_terminal:
                return CancelOutcome.ALREADY_TERMINAL
            existing = connection.execute(
                """
                SELECT 1 FROM scan_control_requests
                WHERE scan_id=? AND kind='cancel' LIMIT 1
                """,
                (scan_id,),
            ).fetchone()
            if existing is not None:
                return CancelOutcome.ALREADY_REQUESTED
            request_id = f"cancel-{uuid.uuid4().hex}"
            outcome = (
                CancelOutcome.CANCELLED_QUEUED
                if status is ScanStatus.QUEUED
                else CancelOutcome.ACCEPTED_RUNNING
            )
            acknowledged_at = now if status is ScanStatus.QUEUED else None
            connection.execute(
                """
                INSERT INTO scan_control_requests(
                  request_id,scan_id,kind,reason,requested_by,idempotency_key,
                  requested_at,acknowledged_at,outcome
                ) VALUES(?,?,'cancel',?,?,?,?,?,?)
                """,
                (
                    request_id,
                    scan_id,
                    reason,
                    requested_by,
                    idempotency_key,
                    now,
                    acknowledged_at,
                    outcome.value,
                ),
            )
            if status is ScanStatus.QUEUED:
                changed = connection.execute(
                    """
                    UPDATE scans SET status='cancelled',terminal_reason='user_cancelled',
                      completed_at=?,updated_at=?
                    WHERE scan_id=? AND status='queued'
                    """,
                    (now, now, scan_id),
                ).rowcount
                if changed != 1:
                    raise RepositoryError("queued cancel lost its transactional compare-and-swap")
                self._append_event(
                    connection,
                    scan_id=scan_id,
                    event_type="scan.cancelled",
                    phase=ScanPhase(scan["phase"]),
                    payload={"reason": reason},
                    now=now,
                    terminal=True,
                )
            return outcome

    def pending_cancel(self, scan_id: str) -> bool:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT 1 FROM scan_control_requests
                WHERE scan_id=? AND kind='cancel' AND acknowledged_at IS NULL
                LIMIT 1
                """,
                (scan_id,),
            ).fetchone()
        return row is not None

    def acknowledge_cancel(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        now: float,
    ) -> bool:
        with self._transaction(durable=True) as connection:
            scan = connection.execute(
                """
                SELECT phase FROM scans
                WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
                  AND lease_expires_at>?
                """,
                (scan_id, lease_id, generation, now),
            ).fetchone()
            cancel = connection.execute(
                """
                SELECT 1 FROM scan_control_requests
                WHERE scan_id=? AND kind='cancel' AND acknowledged_at IS NULL LIMIT 1
                """,
                (scan_id,),
            ).fetchone()
            if scan is None or cancel is None:
                return False
            self._close_running_scan_pass_locked(
                connection,
                scan_id=scan_id,
                error_code="MODEL_CANCELLED",
                terminal_reason="user_cancelled",
                now=now,
            )
            changed = connection.execute(
                """
                UPDATE scans SET status='cancelled',terminal_reason='user_cancelled',
                  completed_at=?,updated_at=?
                WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
                  AND lease_expires_at>?
                """,
                (now, now, scan_id, lease_id, generation, now),
            ).rowcount
            if changed != 1:
                return False
            connection.execute(
                """
                UPDATE scan_control_requests
                SET acknowledged_at=?,outcome='cancelled_running'
                WHERE scan_id=? AND kind='cancel' AND acknowledged_at IS NULL
                """,
                (now, scan_id),
            )
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type="scan.cancelled",
                phase=ScanPhase(scan["phase"]),
                payload={"reason": "user_cancelled"},
                now=now,
                terminal=True,
            )
            return True

    def reap_expired(self, *, now: float) -> tuple[ReapedScan, ...]:
        with self._transaction(durable=True) as connection:
            return self._reap_expired_locked(connection, now=now)

    def interrupt_session_owned_queued(
        self,
        *,
        submission_session_id: str,
        terminal_reason: str,
        now: float,
    ) -> tuple[str, ...]:
        """Interrupt only unclaimed scans owned by one terminating session."""

        _require_identifier("submission_session_id", submission_session_id)
        terminal_reason = _required_text("terminal_reason", terminal_reason)
        with self._transaction(durable=True) as connection:
            rows = connection.execute(
                """
                SELECT scan_id,phase FROM scans
                WHERE status='queued' AND submission_session_id=?
                ORDER BY queued_at,scan_id
                """,
                (submission_session_id,),
            ).fetchall()
            interrupted: list[str] = []
            for row in rows:
                changed = connection.execute(
                    """
                    UPDATE scans SET status='interrupted',terminal_reason=?,
                      completed_at=?,updated_at=?
                    WHERE scan_id=? AND status='queued' AND submission_session_id=?
                    """,
                    (
                        terminal_reason,
                        now,
                        now,
                        row["scan_id"],
                        submission_session_id,
                    ),
                ).rowcount
                if changed != 1:
                    continue
                self._append_event(
                    connection,
                    scan_id=str(row["scan_id"]),
                    event_type="scan.interrupted",
                    phase=ScanPhase(row["phase"]),
                    payload={"terminalReason": terminal_reason},
                    now=now,
                    terminal=True,
                )
                interrupted.append(str(row["scan_id"]))
        return tuple(interrupted)

    def finish_without_contract(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        status: ScanStatus,
        terminal_reason: str,
        now: float,
        error_code: str | None = None,
    ) -> bool:
        status = ScanStatus(status)
        if status not in {ScanStatus.FAILED, ScanStatus.INTERRUPTED}:
            raise ValueError("contract-free holder finish must be failed or interrupted")
        if not terminal_reason.strip():
            raise ValueError("terminal_reason must not be empty")
        with self._transaction(durable=True) as connection:
            scan = connection.execute(
                """
                SELECT phase FROM scans
                WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
                  AND lease_expires_at>?
                  AND NOT EXISTS(
                    SELECT 1 FROM scan_control_requests
                    WHERE scan_id=? AND kind='cancel'
                  )
                """,
                (scan_id, lease_id, generation, now, scan_id),
            ).fetchone()
            if scan is None:
                return False
            self._close_running_scan_pass_locked(
                connection,
                scan_id=scan_id,
                error_code=error_code or terminal_reason,
                terminal_reason=terminal_reason,
                now=now,
            )
            changed = connection.execute(
                """
                UPDATE scans SET status=?,terminal_reason=?,error_code=?,completed_at=?,updated_at=?
                WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
                  AND lease_expires_at>?
                  AND NOT EXISTS(
                    SELECT 1 FROM scan_control_requests
                    WHERE scan_id=? AND kind='cancel'
                  )
                """,
                (
                    status.value,
                    terminal_reason,
                    error_code,
                    now,
                    now,
                    scan_id,
                    lease_id,
                    generation,
                    now,
                    scan_id,
                ),
            ).rowcount
            if changed != 1:
                return False
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type=f"scan.{status.value}",
                phase=ScanPhase(scan["phase"]),
                payload={"terminalReason": terminal_reason, "errorCode": error_code},
                now=now,
                terminal=True,
            )
            return True

    def set_coverage_surface(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        taxonomy_id: str,
        disposition: str,
        now: float,
        reason: str | None = None,
        candidate_refs: Sequence[str] = (),
        evidence: Sequence[Mapping[str, Any]] = (),
    ) -> bool:
        if taxonomy_id not in {surface.value for surface in BASELINE_RISK_SURFACES}:
            raise ValueError("unknown baseline coverage surface")
        if disposition not in {
            "reviewed",
            "reported",
            "rejected",
            "not_applicable",
            "needs_follow_up",
        }:
            raise ValueError("unknown coverage disposition")
        if disposition == "reported" and not candidate_refs:
            raise ValueError("reported coverage requires candidate references")
        if disposition == "needs_follow_up" and not (reason and reason.strip()):
            raise ValueError("needs_follow_up coverage requires a reason")
        if disposition == "not_applicable" and not any(
            item.get("kind") in {"deterministic_detector", "repository_evidence"}
            and item.get("hostVerified") is True
            for item in evidence
        ):
            raise ValueError("not_applicable requires host-verified deterministic evidence")
        with self._transaction() as connection:
            changed = connection.execute(
                """
                UPDATE coverage_surfaces
                SET disposition=?,reason=?,candidate_refs_json=?,evidence_json=?
                WHERE scan_id=? AND taxonomy_id=? AND EXISTS(
                  SELECT 1 FROM scans
                  WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
                    AND lease_expires_at>?
                )
                """,
                (
                    disposition,
                    reason,
                    _json(candidate_refs),
                    _json(evidence),
                    scan_id,
                    taxonomy_id,
                    scan_id,
                    lease_id,
                    generation,
                    now,
                ),
            ).rowcount
            if changed == 1:
                connection.execute(
                    "UPDATE scans SET updated_at=? WHERE scan_id=?",
                    (now, scan_id),
                )
        return changed == 1

    def seal(
        self,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        status: ScanStatus,
        artifacts: Sequence[ArtifactToSeal],
        coverage_complete: bool,
        now: float,
        terminal_reason: str | None = None,
    ) -> bool:
        status = ScanStatus(status)
        if not isinstance(coverage_complete, bool):
            raise TypeError("coverage_complete must be boolean")
        if status not in {ScanStatus.COMPLETED, ScanStatus.COMPLETED_PARTIAL}:
            raise ValueError("seal status must be completed or completed_partial")
        if status is ScanStatus.COMPLETED and not coverage_complete:
            raise ValueError("completed seal requires complete coverage")
        if status is ScanStatus.COMPLETED_PARTIAL and coverage_complete:
            raise ValueError("partial seal cannot claim complete coverage")
        if status is ScanStatus.COMPLETED_PARTIAL and not (
            terminal_reason and terminal_reason.strip()
        ):
            raise ValueError("partial seal requires a terminal reason")
        kinds = [artifact.kind for artifact in artifacts]
        if len(kinds) != len(set(kinds)):
            raise ValueError("seal requires exactly one complete canonical artifact set")
        with self._transaction(durable=True) as connection:
            recipe_row = connection.execute(
                "SELECT recipe_json FROM scans WHERE scan_id=?", (scan_id,)
            ).fetchone()
            expected_artifact_kinds = REQUIRED_ARTIFACT_KINDS
            if recipe_row is not None:
                recipe = json.loads(recipe_row["recipe_json"])
                if not isinstance(recipe, dict):
                    raise RepositoryError("persisted scan recipe is not an object")
                resources = recipe.get("resources")
                if isinstance(resources, dict) and "controlCatalog" in resources:
                    expected_artifact_kinds = CONTROL_REQUIRED_ARTIFACT_KINDS
            if set(kinds) != expected_artifact_kinds:
                raise ValueError("seal requires exactly one complete canonical artifact set")
            scan = connection.execute(
                """
                SELECT phase FROM scans
                WHERE scan_id=? AND status='running' AND phase='finalization'
                  AND lease_id=? AND lease_generation=? AND lease_expires_at>?
                """,
                (scan_id, lease_id, generation, now),
            ).fetchone()
            if scan is None:
                return False
            cancel = connection.execute(
                "SELECT 1 FROM scan_control_requests WHERE scan_id=? AND kind='cancel' LIMIT 1",
                (scan_id,),
            ).fetchone()
            if cancel is not None:
                return False
            coverage = connection.execute(
                """
                SELECT COUNT(*) AS total,
                  SUM(CASE WHEN disposition IS NULL THEN 1 ELSE 0 END) AS open_count,
                  SUM(CASE WHEN disposition='needs_follow_up' THEN 1 ELSE 0 END) AS follow_up
                FROM coverage_surfaces WHERE scan_id=? AND is_baseline=1
                """,
                (scan_id,),
            ).fetchone()
            if int(coverage["total"]) != len(BASELINE_RISK_SURFACES):
                return False
            if int(coverage["open_count"] or 0) != 0:
                return False
            if coverage_complete and int(coverage["follow_up"] or 0) != 0:
                return False
            connection.execute(
                """
                UPDATE finding_occurrences SET provisional=0
                WHERE scan_id=? AND provisional=1
                """,
                (scan_id,),
            )
            connection.executemany(
                """
                INSERT INTO scan_artifacts(
                  scan_id,artifact_kind,generation,relative_path,media_type,sha256,sealed,created_at
                ) VALUES(?,?,?,?,?,?,1,?)
                """,
                (
                    (
                        scan_id,
                        artifact.kind,
                        generation,
                        artifact.relative_path,
                        artifact.media_type,
                        artifact.sha256,
                        now,
                    )
                    for artifact in artifacts
                ),
            )
            changed = connection.execute(
                """
                UPDATE scans SET status=?,terminal_reason=?,completed_at=?,updated_at=?
                WHERE scan_id=? AND status='running' AND phase='finalization'
                  AND lease_id=? AND lease_generation=?
                  AND lease_expires_at>?
                  AND NOT EXISTS(
                    SELECT 1 FROM scan_control_requests
                    WHERE scan_id=? AND kind='cancel'
                  )
                """,
                (
                    status.value,
                    terminal_reason,
                    now,
                    now,
                    scan_id,
                    lease_id,
                    generation,
                    now,
                    scan_id,
                ),
            ).rowcount
            if changed != 1:
                raise RepositoryError("seal compare-and-swap failed inside locked transaction")
            self._append_event(
                connection,
                scan_id=scan_id,
                event_type=f"scan.{status.value}",
                phase=ScanPhase.FINALIZATION,
                payload={"terminalReason": terminal_reason},
                now=now,
                terminal=True,
            )
            return True

    def artifacts(self, scan_id: str) -> tuple[ArtifactToSeal, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT artifact_kind,relative_path,media_type,sha256
                FROM scan_artifacts WHERE scan_id=? AND sealed=1
                ORDER BY artifact_kind
                """,
                (scan_id,),
            ).fetchall()
        return tuple(
            ArtifactToSeal(
                row["artifact_kind"],
                row["relative_path"],
                row["media_type"],
                row["sha256"],
            )
            for row in rows
        )

    def connection_pragmas(self, *, durable: bool = False) -> Mapping[str, int | str]:
        with self._connection(durable=durable) as connection:
            return {
                "foreign_keys": int(connection.execute("PRAGMA foreign_keys").fetchone()[0]),
                "journal_mode": str(connection.execute("PRAGMA journal_mode").fetchone()[0]),
                "synchronous": int(connection.execute("PRAGMA synchronous").fetchone()[0]),
                "busy_timeout": int(connection.execute("PRAGMA busy_timeout").fetchone()[0]),
            }

    @staticmethod
    def _holder_phase(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        now: float,
        allowed_phases: Sequence[ScanPhase],
    ) -> ScanPhase | None:
        placeholders = ",".join("?" for _phase in allowed_phases)
        row = connection.execute(
            f"""
            SELECT phase FROM scans
            WHERE scan_id=? AND status='running' AND lease_id=? AND lease_generation=?
              AND lease_expires_at>?
              AND phase IN ({placeholders})
              AND NOT EXISTS(
                SELECT 1 FROM scan_control_requests
                WHERE scan_id=? AND kind='cancel'
              )
            """,
            (
                scan_id,
                lease_id,
                generation,
                now,
                *(phase.value for phase in allowed_phases),
                scan_id,
            ),
        ).fetchone()
        return None if row is None else ScanPhase(row["phase"])

    @staticmethod
    def _control_holder_phase(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        lease_id: str,
        generation: int,
        now: float,
        allowed_phases: Sequence[ScanPhase],
    ) -> ScanPhase | None:
        row = connection.execute(
            "SELECT status FROM scans WHERE scan_id=?", (scan_id,)
        ).fetchone()
        if row is not None and ScanStatus(row["status"]).is_terminal:
            raise RepositoryError("terminal scan control ledger is immutable")
        return SQLiteScanRepository._holder_phase(
            connection,
            scan_id=scan_id,
            lease_id=lease_id,
            generation=generation,
            now=now,
            allowed_phases=allowed_phases,
        )

    @staticmethod
    def _agent_task_locked(
        connection: sqlite3.Connection, *, scan_id: str, task_id: str
    ) -> sqlite3.Row | None:
        row: sqlite3.Row | None = connection.execute(
            "SELECT * FROM agent_tasks WHERE task_id=? AND scan_id=?",
            (task_id, scan_id),
        ).fetchone()
        return row

    @staticmethod
    def _inventory_files_locked(
        connection: sqlite3.Connection, scan_id: str
    ) -> tuple[InventoryFileEntry, ...]:
        rows = connection.execute(
            "SELECT * FROM scan_files WHERE scan_id=? ORDER BY path", (scan_id,)
        ).fetchall()
        return tuple(_inventory_file_from_row(row) for row in rows)

    @staticmethod
    def _control_profiles_locked(
        connection: sqlite3.Connection, scan_id: str
    ) -> tuple[ControlProfileEntry, ...]:
        rows = connection.execute(
            """
            SELECT * FROM scan_control_profiles
            WHERE scan_id=? ORDER BY profile_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(_control_profile_from_row(row) for row in rows)

    @staticmethod
    def _control_observations_locked(
        connection: sqlite3.Connection, scan_id: str
    ) -> tuple[ControlObservationEntry, ...]:
        rows = connection.execute(
            """
            SELECT * FROM control_observations
            WHERE scan_id=? ORDER BY observation_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(_control_observation_from_row(row) for row in rows)

    @staticmethod
    def _control_assessments_locked(
        connection: sqlite3.Connection, scan_id: str
    ) -> tuple[ControlAssessmentEntry, ...]:
        rows = connection.execute(
            """
            SELECT * FROM scan_control_assessments
            WHERE scan_id=? ORDER BY control_id
            """,
            (scan_id,),
        ).fetchall()
        return tuple(_control_assessment_from_row(row) for row in rows)

    @staticmethod
    def _scan_has_control_catalog_locked(
        connection: sqlite3.Connection, *, scan_id: str
    ) -> bool:
        row = connection.execute(
            "SELECT recipe_json FROM scans WHERE scan_id=?", (scan_id,)
        ).fetchone()
        if row is None:
            raise RepositoryError("control projection references an unknown scan")
        recipe = json.loads(row["recipe_json"])
        if not isinstance(recipe, dict):
            raise RepositoryError("persisted scan recipe is not an object")
        resources = recipe.get("resources")
        return isinstance(resources, dict) and "controlCatalog" in resources

    @staticmethod
    def _verify_control_assessment_references_locked(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        entries: Sequence[ControlAssessmentEntry],
    ) -> None:
        observation_links = {
            str(row["observation_id"]): (
                str(row["control_id"]),
                None if row["candidate_id"] is None else str(row["candidate_id"]),
            )
            for row in connection.execute(
                """
                SELECT observation_id,control_id,candidate_id FROM control_observations
                WHERE scan_id=? AND accepted=1
                """,
                (scan_id,),
            ).fetchall()
        }
        candidate_ids = {
            str(row["candidate_id"])
            for row in connection.execute(
                "SELECT candidate_id FROM candidates WHERE scan_id=?", (scan_id,)
            ).fetchall()
        }
        finding_links = {
            str(row["finding_id"]): str(row["candidate_id"])
            for row in connection.execute(
                """
                SELECT finding_id,candidate_id FROM finding_occurrences
                WHERE scan_id=? AND finding_id IS NOT NULL
                """,
                (scan_id,),
            ).fetchall()
        }
        progress = connection.execute(
            "SELECT findings_projected FROM scan_progress WHERE scan_id=?", (scan_id,)
        ).fetchone()
        findings_projected = progress is not None and bool(progress["findings_projected"])
        if not findings_projected:
            raise RepositoryError(
                "control assessments require an explicit canonical projection"
            )
        for entry in entries:
            if any(
                observation_links.get(observation_id, (None, None))[0]
                != entry.control_id
                for observation_id in entry.observation_ids
            ):
                raise RepositoryError(
                    "control assessment references an unknown or rejected observation"
                )
            expected_candidate_ids = tuple(
                sorted(
                    {
                        candidate_id
                        for observation_id in entry.observation_ids
                        if (
                            candidate_id := observation_links[observation_id][1]
                        )
                        is not None
                    }
                )
            )
            if entry.candidate_ids != expected_candidate_ids:
                raise RepositoryError(
                    "control assessment must use the exact observation-linked Candidate set"
                )
            linked_candidates = set(expected_candidate_ids)
            if not linked_candidates <= candidate_ids:
                raise RepositoryError("control assessment references an unknown Candidate")
            # Finding occurrences are deliberately provisional until seal.  At this
            # pre-seal write boundary, findings_projected=1 is the canonicality marker;
            # v5's terminal guard requires seal to promote every occurrence to
            # non-provisional in the same transaction as terminal status.
            expected_finding_ids = tuple(
                sorted(
                    finding_id
                    for finding_id, candidate_id in finding_links.items()
                    if candidate_id in linked_candidates
                )
            )
            if entry.finding_ids != expected_finding_ids:
                raise RepositoryError(
                    "control assessment must use the exact projected Finding set"
                )

    @staticmethod
    def _verify_control_observation_locations_locked(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        entry: ControlObservationEntry,
    ) -> None:
        for location in entry.locations:
            row = connection.execute(
                """
                SELECT file.digest AS file_digest,chunk.content_digest AS chunk_digest,
                       chunk.symbol_id AS chunk_symbol_id
                FROM scan_files AS file
                JOIN file_chunks AS chunk
                  ON chunk.scan_id=file.scan_id AND chunk.path=file.path
                WHERE file.scan_id=? AND file.path=?
                  AND chunk.start_line<=? AND chunk.end_line>=?
                  AND (file.digest=? OR chunk.content_digest=?)
                  AND (? IS NULL OR chunk.symbol_id=?)
                LIMIT 1
                """,
                (
                    scan_id,
                    location.path,
                    location.start_line,
                    location.end_line,
                    location.digest,
                    location.digest,
                    location.symbol_id,
                    location.symbol_id,
                ),
            ).fetchone()
            if row is None:
                raise RepositoryError(
                    "control observation location is outside canonical inventory evidence"
                )

    @staticmethod
    def _file_chunks_locked(connection: sqlite3.Connection, scan_id: str) -> tuple[ChunkEntry, ...]:
        rows = connection.execute(
            "SELECT * FROM file_chunks WHERE scan_id=? ORDER BY chunk_id", (scan_id,)
        ).fetchall()
        return tuple(_chunk_from_row(row) for row in rows)

    @staticmethod
    def _validate_candidate_locations_locked(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        identity_strength: str,
        locations: Sequence[CandidateLocationEntry],
    ) -> None:
        resolved_symbol = False
        for item in locations:
            inventory = connection.execute(
                """
                SELECT digest,disposition FROM scan_files WHERE scan_id=? AND path=?
                """,
                (scan_id, item.path),
            ).fetchone()
            if (
                inventory is None
                or inventory["digest"] is None
                or inventory["disposition"] not in {"pending", "reviewed"}
            ):
                raise RepositoryError(
                    f"candidate evidence is outside the reviewable inventory: {item.path}"
                )
            covering_chunk = connection.execute(
                """
                SELECT 1 FROM file_chunks
                WHERE scan_id=? AND path=? AND start_line<=? AND end_line>=?
                LIMIT 1
                """,
                (scan_id, item.path, item.start_line, item.end_line),
            ).fetchone()
            if covering_chunk is None:
                raise RepositoryError(
                    f"candidate evidence is outside the semantic chunk index: {item.path}"
                )
            if item.symbol_id is not None:
                symbol = connection.execute(
                    """
                    SELECT 1 FROM file_chunks
                    WHERE scan_id=? AND path=? AND symbol_id=? LIMIT 1
                    """,
                    (scan_id, item.path, item.symbol_id),
                ).fetchone()
                if symbol is None:
                    raise RepositoryError("candidate references an unresolved symbol")
                resolved_symbol = True
        if identity_strength == "strong" and not resolved_symbol:
            raise RepositoryError("strong candidate requires a host-resolved symbol")

    @staticmethod
    def _require_model_call_locked(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        model_call_id: str | None,
    ) -> None:
        if model_call_id is None:
            return
        row = connection.execute(
            "SELECT 1 FROM model_calls WHERE scan_id=? AND call_id=?",
            (scan_id, model_call_id),
        ).fetchone()
        if row is None:
            raise RepositoryError("candidate result references an unknown scan model call")

    @staticmethod
    def _candidate_deferral_event_locked(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        candidate_id: str,
    ) -> Mapping[str, Any] | None:
        rows = connection.execute(
            """
            SELECT payload_json FROM scan_events
            WHERE scan_id=? AND event_type='candidate.deferred'
            ORDER BY seq DESC
            """,
            (scan_id,),
        ).fetchall()
        for row in rows:
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                raise RepositoryError("persisted candidate deferral event is not an object")
            if payload.get("candidateId") == candidate_id:
                return payload
        return None

    def _reap_expired_locked(
        self, connection: sqlite3.Connection, *, now: float
    ) -> tuple[ReapedScan, ...]:
        expired = connection.execute(
            """
            SELECT scan_id,phase,lease_id,lease_generation FROM scans
            WHERE status='running' AND lease_expires_at<=?
            ORDER BY scan_id
            """,
            (now,),
        ).fetchall()
        reaped: list[ReapedScan] = []
        for row in expired:
            cancel = connection.execute(
                "SELECT 1 FROM scan_control_requests WHERE scan_id=? AND kind='cancel' LIMIT 1",
                (row["scan_id"],),
            ).fetchone()
            status = ScanStatus.CANCELLED if cancel is not None else ScanStatus.INTERRUPTED
            reason = "user_cancelled" if cancel is not None else "lease_expired"
            self._close_running_scan_pass_locked(
                connection,
                scan_id=str(row["scan_id"]),
                error_code=("MODEL_CANCELLED" if cancel is not None else "LEASE_EXPIRED"),
                terminal_reason=reason,
                now=now,
            )
            changed = connection.execute(
                """
                UPDATE scans SET status=?,terminal_reason=?,completed_at=?,updated_at=?
                WHERE scan_id=? AND status='running' AND lease_id=?
                  AND lease_generation=? AND lease_expires_at<=?
                """,
                (
                    status.value,
                    reason,
                    now,
                    now,
                    row["scan_id"],
                    row["lease_id"],
                    row["lease_generation"],
                    now,
                ),
            ).rowcount
            if changed != 1:
                continue
            if cancel is not None:
                connection.execute(
                    """
                    UPDATE scan_control_requests SET acknowledged_at=?,outcome='cancelled_reaped'
                    WHERE scan_id=? AND kind='cancel' AND acknowledged_at IS NULL
                    """,
                    (now, row["scan_id"]),
                )
            self._append_event(
                connection,
                scan_id=row["scan_id"],
                event_type=f"scan.{status.value}",
                phase=ScanPhase(row["phase"]),
                payload={"reason": reason},
                now=now,
                terminal=True,
            )
            reaped.append(ReapedScan(row["scan_id"], status))
        return tuple(reaped)

    def _close_running_scan_pass_locked(
        self,
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        error_code: str,
        terminal_reason: str,
        now: float,
    ) -> bool:
        """Close an in-flight Deep pass before its scan becomes immutable.

        Control requests intentionally fence the normal pass-ledger API, and
        lease expiry cannot use it at all.  Terminal transitions therefore own
        this small transaction-local repair step so a terminal scan can never
        retain a logically running pass.
        """

        error_code = _required_text("scan pass terminal error_code", error_code)
        terminal_reason = _required_text("terminal_reason", terminal_reason)
        rows = connection.execute(
            "SELECT * FROM scan_passes WHERE scan_id=? AND status='running'",
            (scan_id,),
        ).fetchall()
        if not rows:
            return False
        if len(rows) != 1:
            raise RepositoryError("scan has more than one running Deep pass")
        existing = _scan_pass_from_row(rows[0])
        candidates_after = int(
            connection.execute(
                "SELECT COUNT(*) FROM candidates WHERE scan_id=?", (scan_id,)
            ).fetchone()[0]
        )
        if candidates_after < existing.candidates_before:
            raise RepositoryError("candidate ledger shrank during a Deep scan pass")
        new_candidates = candidates_after - existing.candidates_before
        changed = connection.execute(
            """
            UPDATE scan_passes
            SET candidates_after=?,new_candidates=?,status='failed',error_code=?,
              completed_at=?
            WHERE pass_id=? AND scan_id=? AND status='running'
            """,
            (
                candidates_after,
                new_candidates,
                error_code,
                now,
                existing.pass_id,
                scan_id,
            ),
        ).rowcount
        if changed != 1:
            raise RepositoryError("running Deep pass terminalization lost its transaction fence")
        connection.execute(
            """
            UPDATE scan_progress
            SET consecutive_errors=consecutive_errors+1,updated_at=?
            WHERE scan_id=?
            """,
            (now, scan_id),
        )
        self._append_event(
            connection,
            scan_id=scan_id,
            event_type="scan.pass_failed",
            phase=ScanPhase.DISCOVERY,
            payload={
                "passId": existing.pass_id,
                "passIndex": existing.pass_index,
                "focus": existing.focus,
                "newCandidates": new_candidates,
                "errorCode": error_code,
                "stopReason": None,
                "terminalReason": terminal_reason,
            },
            now=now,
        )
        return True

    @contextmanager
    def _connection(self, *, durable: bool = False) -> Iterator[sqlite3.Connection]:
        connection = self._connect(durable=durable)
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def _transaction(self, *, durable: bool = False) -> Iterator[sqlite3.Connection]:
        with self._connection(durable=durable) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except Exception:
                connection.rollback()
                raise
            else:
                connection.commit()

    def _connect(self, *, durable: bool = False) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.database_path,
            timeout=self.busy_timeout_ms / 1_000,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        connection.execute(f"PRAGMA synchronous={'FULL' if durable else 'NORMAL'}")
        return connection

    @staticmethod
    def _append_event_if_nonterminal_locked(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        event_type: str,
        phase: ScanPhase,
        payload: Mapping[str, Any],
        now: float,
    ) -> int | None:
        row = connection.execute(
            "SELECT status FROM scans WHERE scan_id=?", (scan_id,)
        ).fetchone()
        if row is None:
            raise RepositoryError("event references an unknown scan")
        if ScanStatus(row["status"]).is_terminal:
            return None
        return SQLiteScanRepository._append_event(
            connection,
            scan_id=scan_id,
            event_type=event_type,
            phase=phase,
            payload=payload,
            now=now,
        )

    @staticmethod
    def _append_event(
        connection: sqlite3.Connection,
        *,
        scan_id: str,
        event_type: str,
        phase: ScanPhase,
        payload: Mapping[str, Any],
        now: float,
        terminal: bool = False,
    ) -> int:
        row = connection.execute(
            "SELECT COALESCE(MAX(seq),0)+1 AS next_seq FROM scan_events WHERE scan_id=?",
            (scan_id,),
        ).fetchone()
        seq = int(row["next_seq"])
        connection.execute(
            """
            INSERT INTO scan_events(
              scan_id,seq,event_type,phase,payload_json,created_at,is_terminal
            ) VALUES(?,?,?,?,?,?,?)
            """,
            (scan_id, seq, event_type, phase.value, _json(payload), now, int(terminal)),
        )
        return seq


def _scan_record(row: sqlite3.Row) -> ScanRecord:
    return ScanRecord(
        scan_id=str(row["scan_id"]),
        target_id=str(row["target_id"]),
        status=ScanStatus(row["status"]),
        phase=ScanPhase(row["phase"]),
        lease_id=row["lease_id"],
        lease_generation=int(row["lease_generation"]),
        executor_id=row["executor_id"],
        lease_expires_at=row["lease_expires_at"],
        terminal_reason=row["terminal_reason"],
        requested_by=row["requested_by"],
        submission_session_id=row["submission_session_id"],
        executor_affinity_digest=row["executor_affinity_digest"],
    )


def _inventory_file_entry(item: InventoryFileEntry) -> InventoryFileEntry:
    path = canonical_relative_path(item.path)
    digest = None if item.digest is None else require_sha256(item.digest)
    language = _required_text("inventory language", item.language)
    _require_nonnegative_integer("size_bytes", item.size_bytes)
    _require_nonnegative_integer("token_estimate", item.token_estimate)
    if item.disposition not in {
        "pending",
        "reviewed",
        "excluded",
        "unsupported",
        "failed",
        "not_reviewed",
    }:
        raise ValueError("unknown inventory disposition")
    if item.disposition in {"pending", "reviewed"} and digest is None:
        raise ValueError(f"{item.disposition} inventory file requires a digest")
    reason = _optional_text("machine_reason", item.machine_reason)
    if item.disposition in {"excluded", "unsupported", "failed", "not_reviewed"} and (
        reason is None
    ):
        raise ValueError(f"{item.disposition} inventory file requires a machine reason")
    phase = None if item.last_attempt_phase is None else ScanPhase(item.last_attempt_phase)
    if item.disposition == "not_reviewed" and phase is None:
        raise ValueError("not_reviewed inventory file requires last_attempt_phase")
    review_batch = _optional_identifier("review_batch", item.review_batch)
    return InventoryFileEntry(
        path,
        digest,
        language,
        item.size_bytes,
        item.token_estimate,
        item.disposition,
        reason,
        phase,
        review_batch,
    )


def _inventory_file_from_row(row: sqlite3.Row) -> InventoryFileEntry:
    return InventoryFileEntry(
        path=str(row["path"]),
        digest=row["digest"],
        language=str(row["language"]),
        size_bytes=int(row["size_bytes"]),
        token_estimate=int(row["token_estimate"]),
        disposition=str(row["disposition"]),
        machine_reason=row["machine_reason"],
        last_attempt_phase=(
            None if row["last_attempt_phase"] is None else ScanPhase(row["last_attempt_phase"])
        ),
        review_batch=row["review_batch"],
    )


def _file_disposition_entry(item: FileDispositionEntry) -> FileDispositionEntry:
    path = canonical_relative_path(item.path)
    if item.disposition not in {
        "reviewed",
        "excluded",
        "unsupported",
        "failed",
        "not_reviewed",
    }:
        raise ValueError("file disposition must be terminal")
    reason = _optional_text("machine_reason", item.machine_reason)
    phase = None if item.last_attempt_phase is None else ScanPhase(item.last_attempt_phase)
    if item.disposition in {"excluded", "unsupported", "failed", "not_reviewed"} and (
        reason is None
    ):
        raise ValueError(f"{item.disposition} file disposition requires a machine reason")
    if item.disposition in {"failed", "not_reviewed"} and phase is None:
        raise ValueError(f"{item.disposition} file disposition requires last_attempt_phase")
    review_batch = _optional_identifier("review_batch", item.review_batch)
    return FileDispositionEntry(path, item.disposition, reason, phase, review_batch)


def _chunk_entry(item: ChunkEntry) -> ChunkEntry:
    _require_identifier("chunk_id", item.chunk_id)
    path = canonical_relative_path(item.path)
    symbol_id = _optional_identifier("symbol_id", item.symbol_id)
    symbol_name = _optional_text("symbol_name", item.symbol_name)
    if (symbol_id is None) != (symbol_name is None):
        raise ValueError("chunk symbol_id and symbol_name must be supplied together")
    symbol_kind = _required_text("symbol_kind", item.symbol_kind)
    _require_positive_integer("start_line", item.start_line)
    _require_positive_integer("end_line", item.end_line)
    if item.end_line < item.start_line:
        raise ValueError("chunk end_line must not precede start_line")
    content_digest = require_sha256(item.content_digest)
    _require_nonnegative_integer("token_count", item.token_count)
    summary = _required_text("chunk summary", item.summary)
    risk_tags = _canonical_text_tuple("risk_tags", item.risk_tags, sorted_unique=True)
    cache_key_digest = require_sha256(item.cache_key_digest)
    components = (
        _required_text("chunker_version", item.chunker_version),
        _required_text("summary_schema_version", item.summary_schema_version),
        _required_text("summary_prompt_digest", item.summary_prompt_digest),
        _required_text("model_artifact_digest", item.model_artifact_digest),
        _required_text("model_profile_digest", item.model_profile_digest),
        _required_text("tokenizer_digest", item.tokenizer_digest),
        _required_text("chat_template_digest", item.chat_template_digest),
    )
    expected_cache_key = sha256_text("\0".join((content_digest, *components)))
    if cache_key_digest != expected_cache_key:
        raise ValueError("chunk cache key does not match its versioned components")
    return ChunkEntry(
        item.chunk_id,
        path,
        symbol_id,
        symbol_name,
        symbol_kind,
        item.start_line,
        item.end_line,
        content_digest,
        item.token_count,
        summary,
        risk_tags,
        cache_key_digest,
        *components,
    )


def _chunk_from_row(row: sqlite3.Row) -> ChunkEntry:
    return ChunkEntry(
        chunk_id=str(row["chunk_id"]),
        path=str(row["path"]),
        symbol_id=row["symbol_id"],
        symbol_name=row["symbol_name"],
        symbol_kind=str(row["symbol_kind"]),
        start_line=int(row["start_line"]),
        end_line=int(row["end_line"]),
        content_digest=str(row["content_digest"]),
        token_count=int(row["token_count"]),
        summary=str(row["summary"]),
        risk_tags=_text_tuple_from_json(row["risk_tags_json"]),
        cache_key_digest=str(row["cache_key_digest"]),
        chunker_version=str(row["chunker_version"]),
        summary_schema_version=str(row["summary_schema_version"]),
        summary_prompt_digest=str(row["summary_prompt_digest"]),
        model_artifact_digest=str(row["model_artifact_digest"]),
        model_profile_digest=str(row["model_profile_digest"]),
        tokenizer_digest=str(row["tokenizer_digest"]),
        chat_template_digest=str(row["chat_template_digest"]),
    )


def _candidate_entry(item: CandidateEntry) -> CandidateEntry:
    _require_identifier("candidate_id", item.candidate_id)
    stable_key = _required_text("candidate stable_key", item.stable_key)
    if item.identity_strength not in {"strong", "weak"}:
        raise ValueError("candidate identity_strength must be strong or weak")
    expected_prefix = "identity-v1:" if item.identity_strength == "strong" else "identity-weak-v1:"
    if not stable_key.startswith(expected_prefix):
        raise ValueError("candidate stable key does not match its identity strength")
    family_id = _required_text("candidate family_id", item.family_id)
    title = _required_text("candidate title", item.title)
    cwe = _canonical_text_tuple("candidate cwe", item.cwe, sorted_unique=True)
    if any(not value.startswith("CWE-") or not value[4:].isdigit() for value in cwe):
        raise ValueError("candidate CWE values must use CWE-N identifiers")
    source = _optional_text("source_boundary_kind", item.source_boundary_kind)
    control = _optional_text("control_kind", item.control_kind)
    sink = _optional_text("sink_kind", item.sink_kind)
    if item.identity_strength == "strong" and any(
        value is None or value == "unknown" for value in (source, control, sink)
    ):
        raise ValueError("strong candidate requires resolved identity taxonomies")
    instance = _required_text("instance_discriminator", item.instance_discriminator)
    attacker_input = _required_text("attacker_input", item.attacker_input)
    broken_control = _optional_text("broken_control", item.broken_control)
    impact = _required_text("candidate impact", item.impact)
    evidence_summary = _required_text("candidate evidence_summary", item.evidence_summary)
    if item.first_pass is not None:
        _require_nonnegative_integer("first_pass", item.first_pass)
    if item.status not in {
        "accepted",
        "reportable",
        "suppressed",
        "not_applicable",
        "deferred",
        "ignore",
    }:
        raise ValueError("unknown candidate status")
    return CandidateEntry(
        item.candidate_id,
        stable_key,
        item.identity_strength,
        family_id,
        title,
        cwe,
        source,
        control,
        sink,
        instance,
        attacker_input,
        broken_control,
        impact,
        evidence_summary,
        item.first_pass,
        item.status,
    )


def _candidate_from_row(row: sqlite3.Row) -> CandidateEntry:
    return CandidateEntry(
        candidate_id=str(row["candidate_id"]),
        stable_key=str(row["stable_key"]),
        identity_strength=str(row["identity_strength"]),
        family_id=str(row["family_id"]),
        title=str(row["title"]),
        cwe=_text_tuple_from_json(row["cwe_json"]),
        source_boundary_kind=row["source_boundary_kind"],
        control_kind=row["control_kind"],
        sink_kind=row["sink_kind"],
        instance_discriminator=str(row["instance_discriminator"]),
        attacker_input=str(row["attacker_input"]),
        broken_control=row["broken_control"],
        impact=str(row["impact"]),
        evidence_summary=str(row["evidence_summary"]),
        first_pass=(None if row["first_pass"] is None else int(row["first_pass"])),
        status=str(row["status"]),
    )


def _finding_projection_entries(
    values: Sequence[FindingProjectionEntry], *, scan_id: str
) -> tuple[FindingProjectionEntry, ...]:
    normalized = tuple(
        sorted(
            (_finding_projection_entry(item, scan_id=scan_id) for item in values),
            key=lambda item: (item.candidate_id, item.occurrence_id),
        )
    )
    unique_fields = (
        "candidate_id",
        "occurrence_id",
        "finding_id",
        "fingerprint",
    )
    for field in unique_fields:
        field_values = [getattr(item, field) for item in normalized]
        if len(field_values) != len(set(field_values)):
            raise ValueError(f"finding projection has duplicate {field}")
    return normalized


def _finding_projection_entry(
    item: FindingProjectionEntry, *, scan_id: str
) -> FindingProjectionEntry:
    if not isinstance(item, FindingProjectionEntry):
        raise TypeError("findings must contain FindingProjectionEntry values")
    fingerprint = _prefixed_digest("finding fingerprint", item.fingerprint, "finding-v1")
    finding_id = _required_text("finding_id", item.finding_id)
    expected_finding_id = f"finding_{fingerprint.rsplit(':', 1)[-1][:24]}"
    if finding_id != expected_finding_id:
        raise ValueError("finding_id does not match its fingerprint")
    identity_anchor = _prefixed_digest(
        "finding identity_anchor", item.identity_anchor, "identity-v1"
    )
    candidate_id = _required_text("finding candidate_id", item.candidate_id)
    _require_identifier("finding candidate_id", candidate_id)
    occurrence_id = _required_text("finding occurrence_id", item.occurrence_id)
    expected_occurrence_id = (
        "occurrence_"
        f"{digest_components('occurrence-v1', scan_id, candidate_id)[:24]}"
    )
    if occurrence_id != expected_occurrence_id:
        raise ValueError("occurrence_id does not match its scan candidate")
    severity = _required_text("finding severity", item.severity)
    if severity not in {"low", "medium", "high", "critical"}:
        raise ValueError("unknown finding severity")
    if isinstance(item.confidence, bool) or not isinstance(item.confidence, (int, float)):
        raise ValueError("finding confidence must be a finite number")
    confidence = float(item.confidence)
    if not math.isfinite(confidence) or not 0 <= confidence <= 1:
        raise ValueError("finding confidence must be in [0, 1]")
    return FindingProjectionEntry(
        finding_id,
        fingerprint,
        _required_text("finding rule_id", item.rule_id),
        identity_anchor,
        _required_text("finding instance_discriminator", item.instance_discriminator),
        occurrence_id,
        candidate_id,
        _required_text("finding title", item.title),
        _required_text("finding summary", item.summary),
        severity,
        confidence,
    )


def _canonical_projection_from_candidate_row(
    connection: sqlite3.Connection, *, scan_id: str, row: sqlite3.Row
) -> FindingProjectionEntry:
    candidate_id = str(row["candidate_id"])
    if row["identity_strength"] != "strong":
        raise RepositoryError("reportable finding requires a strong candidate identity")
    symbols = connection.execute(
        """
        SELECT DISTINCT symbol_id FROM candidate_locations
        WHERE scan_id=? AND candidate_id=? AND symbol_id IS NOT NULL
        ORDER BY symbol_id
        """,
        (scan_id, candidate_id),
    ).fetchall()
    identities: list[StrongCandidateIdentity] = []
    for symbol in symbols:
        try:
            identity = StrongCandidateIdentity(
                str(row["family_id"]),
                str(symbol["symbol_id"]),
                str(row["source_boundary_kind"]),
                str(row["control_kind"]),
                str(row["sink_kind"]),
                str(row["instance_discriminator"]),
            )
        except DomainError:
            continue
        if identity.stable_key == row["stable_key"]:
            identities.append(identity)
    fingerprints = {finding_fingerprint(identity) for identity in identities}
    if len(fingerprints) != 1:
        raise RepositoryError(
            "strong candidate identity cannot be reconstructed from host-resolved evidence"
        )
    fingerprint = fingerprints.pop()
    return FindingProjectionEntry(
        finding_id=f"finding_{fingerprint.rsplit(':', 1)[-1][:24]}",
        fingerprint=fingerprint,
        rule_id=str(row["family_id"]),
        identity_anchor=str(row["stable_key"]),
        instance_discriminator=str(row["instance_discriminator"]),
        occurrence_id=(
            "occurrence_"
            f"{digest_components('occurrence-v1', scan_id, candidate_id)[:24]}"
        ),
        candidate_id=candidate_id,
        title=str(row["title"]),
        summary=str(row["impact"]),
        severity=str(row["severity"]),
        confidence=float(row["confidence"]),
    )


def _finding_projection_from_row(row: sqlite3.Row) -> FindingProjectionEntry:
    return FindingProjectionEntry(
        finding_id=str(row["finding_id"]),
        fingerprint=str(row["fingerprint"]),
        rule_id=str(row["rule_id"]),
        identity_anchor=str(row["identity_anchor"]),
        instance_discriminator=str(row["instance_discriminator"]),
        occurrence_id=str(row["occurrence_id"]),
        candidate_id=str(row["candidate_id"]),
        title=str(row["title"]),
        summary=str(row["summary"]),
        severity=str(row["severity"]),
        confidence=float(row["confidence"]),
    )


def _finding_record_from_row(row: sqlite3.Row) -> FindingRecord:
    return FindingRecord(
        finding_id=str(row["finding_id"]),
        fingerprint=str(row["fingerprint"]),
        rule_id=str(row["rule_id"]),
        identity_anchor=str(row["identity_anchor"]),
        instance_discriminator=str(row["instance_discriminator"]),
        first_seen_at=float(row["first_seen_at"]),
        last_seen_at=float(row["last_seen_at"]),
    )


def _finding_occurrence_from_row(row: sqlite3.Row) -> FindingOccurrenceRecord:
    return FindingOccurrenceRecord(
        occurrence_id=str(row["occurrence_id"]),
        finding_id=str(row["finding_id"]),
        scan_id=str(row["scan_id"]),
        candidate_id=str(row["candidate_id"]),
        provisional=bool(row["provisional"]),
        title=str(row["title"]),
        summary=str(row["summary"]),
        severity=str(row["severity"]),
        confidence=float(row["confidence"]),
    )


def _control_profile_entry(item: ControlProfileEntry) -> ControlProfileEntry:
    if item.profile_id not in CONTROL_PROFILES:
        raise ValueError("unknown control profile ID")
    if type(item.applicable) is not bool:
        raise TypeError("control profile applicable must be boolean")
    if item.source_kind not in {
        "operator_enabled",
        "operator_disabled",
        "deterministic_signal",
        "model_advisory",
        "not_detected",
    }:
        raise ValueError("unknown control profile source kind")
    evidence_reference = _bounded_text(
        "control profile evidence_reference", item.evidence_reference, maximum=1024
    )
    evidence_digest = require_sha256(item.evidence_digest)
    return ControlProfileEntry(
        item.profile_id,
        item.applicable,
        item.source_kind,
        evidence_reference,
        evidence_digest,
    )


def _control_profile_from_row(row: sqlite3.Row) -> ControlProfileEntry:
    return ControlProfileEntry(
        profile_id=str(row["profile_id"]),
        applicable=bool(row["applicable"]),
        source_kind=str(row["source_kind"]),
        evidence_reference=str(row["evidence_reference"]),
        evidence_digest=str(row["evidence_digest"]),
    )


def _control_location_mapping(item: ControlObservationLocationEntry) -> dict[str, Any]:
    return {
        "path": item.path,
        "startLine": item.start_line,
        "endLine": item.end_line,
        "role": item.role,
        "digest": item.digest,
        "symbolId": item.symbol_id,
    }


def _control_observation_location_entry(
    item: ControlObservationLocationEntry,
) -> ControlObservationLocationEntry:
    path = canonical_relative_path(item.path)
    _require_positive_integer("control observation start_line", item.start_line)
    _require_positive_integer("control observation end_line", item.end_line)
    if item.end_line < item.start_line:
        raise ValueError("control observation end_line must not precede start_line")
    if item.role not in _CONTROL_OBSERVATION_ROLES:
        raise ValueError("unknown control observation role")
    digest = require_sha256(item.digest)
    symbol_id = _optional_identifier("control observation symbol_id", item.symbol_id)
    return ControlObservationLocationEntry(
        path,
        item.start_line,
        item.end_line,
        item.role,
        digest,
        symbol_id,
    )


def _control_observation_entry(item: ControlObservationEntry) -> ControlObservationEntry:
    _require_identifier("control observation_id", item.observation_id)
    if type(item.accepted) is not bool:
        raise TypeError("control observation accepted must be boolean")
    if item.kind not in {"positive", "violation", "insufficient"}:
        raise ValueError("unknown control observation kind")
    task_id = _bounded_text("control observation task_id", item.task_id, maximum=256)
    _require_identifier("control observation task_id", task_id)
    evidence_digest = require_sha256(item.evidence_digest)
    candidate_id = _optional_identifier(
        "control observation candidate_id", item.candidate_id
    )
    locations = tuple(
        sorted(
            (_control_observation_location_entry(location) for location in item.locations),
            key=lambda location: (
                location.path,
                location.start_line,
                location.end_line,
                location.role,
                location.digest,
                location.symbol_id or "",
            ),
        )
    )
    if len(set(locations)) != len(locations):
        raise ValueError("control observation locations must be unique")
    if item.accepted:
        if item.control_id not in _frozen_control_ids():
            raise ValueError("accepted observation has an unknown Control ID")
        if item.rejection_reason is not None:
            raise ValueError("accepted observation cannot have a rejection reason")
        if _CONTROL_OBSERVATION_ID_PATTERN.fullmatch(item.observation_id) is None:
            raise ValueError("accepted observation has an invalid observation ID")
        rationale = _bounded_text(
            "control observation rationale", item.rationale, maximum=2000
        )
        if item.kind != "insufficient" and not locations:
            raise ValueError("positive and violation observations require evidence")
        expected_digest = canonical_sha256(
            [_control_location_mapping(location) for location in locations]
        )
        if evidence_digest != expected_digest:
            raise ValueError("control observation evidence digest mismatch")
        control_id = item.control_id
        rejection_reason = None
    else:
        if item.control_id is not None:
            raise ValueError("rejected observation cannot retain a supplied Control ID")
        if item.candidate_id is not None or locations:
            raise ValueError("rejected observation cannot retain evidence or Candidate data")
        if item.kind != "insufficient":
            raise ValueError("rejected observation kind must use the audit sentinel")
        if _CONTROL_REJECTION_ID_PATTERN.fullmatch(item.observation_id) is None:
            raise ValueError("rejected observation has an invalid audit ID")
        if (
            item.rejection_reason is None
            or _CONTROL_REJECTION_REASON_PATTERN.fullmatch(item.rejection_reason) is None
        ):
            raise ValueError("rejected observation requires a canonical reason code")
        if item.rationale != "rejected_model_observation":
            raise ValueError("rejected observation rationale must be redacted")
        rationale = item.rationale
        control_id = None
        rejection_reason = item.rejection_reason
    return ControlObservationEntry(
        item.observation_id,
        control_id,
        item.kind,
        item.accepted,
        rejection_reason,
        rationale,
        locations,
        evidence_digest,
        task_id,
        candidate_id,
    )


def _control_observation_from_row(row: sqlite3.Row) -> ControlObservationEntry:
    decoded = json.loads(row["locations_json"])
    if not isinstance(decoded, list):
        raise RepositoryError("persisted control locations are not an array")
    locations: list[ControlObservationLocationEntry] = []
    for value in decoded:
        if not isinstance(value, dict) or set(value) != {
            "path",
            "startLine",
            "endLine",
            "role",
            "digest",
            "symbolId",
        }:
            raise RepositoryError("persisted control location is invalid")
        locations.append(
            ControlObservationLocationEntry(
                path=str(value["path"]),
                start_line=int(value["startLine"]),
                end_line=int(value["endLine"]),
                role=str(value["role"]),
                digest=str(value["digest"]),
                symbol_id=(None if value["symbolId"] is None else str(value["symbolId"])),
            )
        )
    return ControlObservationEntry(
        observation_id=str(row["observation_id"]),
        control_id=(None if row["control_id"] is None else str(row["control_id"])),
        kind=str(row["kind"]),
        accepted=bool(row["accepted"]),
        rejection_reason=(
            None if row["rejection_reason"] is None else str(row["rejection_reason"])
        ),
        rationale=str(row["rationale"]),
        locations=tuple(locations),
        evidence_digest=str(row["evidence_digest"]),
        task_id=str(row["task_id"]),
        candidate_id=(None if row["candidate_id"] is None else str(row["candidate_id"])),
    )


@cache
def _frozen_control_ids() -> frozenset[str]:
    raw = json.loads(
        resource_files("code_security.resources")
        .joinpath("controls", "security-controls-v1.json")
        .read_text(encoding="utf-8")
    )
    if not isinstance(raw, dict):
        raise RepositoryError("bundled control catalog is not an object")
    catalog = ControlCatalog.from_mapping(raw)
    result = frozenset(catalog.by_id)
    if len(result) != _FROZEN_CONTROL_COUNT:
        raise RepositoryError("bundled control catalog count changed without a migration")
    return result


@cache
def _frozen_manual_control_ids() -> frozenset[str]:
    raw = json.loads(
        resource_files("code_security.resources")
        .joinpath("controls", "security-controls-v1.json")
        .read_text(encoding="utf-8")
    )
    if not isinstance(raw, dict):
        raise RepositoryError("bundled control catalog is not an object")
    catalog = ControlCatalog.from_mapping(raw)
    result = frozenset(
        item.control_id
        for item in catalog.controls
        if item.assessment_mode is ControlAssessmentMode.MANUAL_EVIDENCE
    )
    if result != frozenset(_FROZEN_MANUAL_CONTROL_IDS):
        raise RepositoryError("manual control set changed without a migration")
    return result


def _control_assessment_entry(item: ControlAssessmentEntry) -> ControlAssessmentEntry:
    if item.control_id not in _frozen_control_ids():
        raise ValueError("control assessment has an unknown Control ID")
    if item.disposition not in {
        "met",
        "violated",
        "not_applicable",
        "needs_follow_up",
        "not_assessed",
    }:
        raise ValueError("unknown control assessment disposition")
    if (
        item.disposition == "not_assessed"
        and item.control_id not in _frozen_manual_control_ids()
    ):
        raise ValueError("not_assessed is restricted to manual evidence controls")
    references: dict[str, tuple[str, ...]] = {}
    for name, values in (
        ("observation_ids", item.observation_ids),
        ("candidate_ids", item.candidate_ids),
        ("finding_ids", item.finding_ids),
    ):
        normalized = _canonical_text_tuple(name, values, sorted_unique=True)
        for value in normalized:
            _require_identifier(name, value)
            if len(value) > 256:
                raise ValueError(f"{name} identifier exceeds 256 characters")
        references[name] = normalized
    reason = _bounded_text("control assessment reason", item.reason, maximum=2000)
    has_findings = bool(references["finding_ids"])
    if (item.disposition == "violated") != has_findings:
        raise ValueError(
            "violated disposition must exactly match non-empty Finding references"
        )
    return ControlAssessmentEntry(
        item.control_id,
        item.disposition,
        references["observation_ids"],
        references["candidate_ids"],
        references["finding_ids"],
        reason,
    )


def _control_assessment_from_row(row: sqlite3.Row) -> ControlAssessmentEntry:
    return ControlAssessmentEntry(
        control_id=str(row["control_id"]),
        disposition=str(row["disposition"]),
        observation_ids=_text_tuple_from_json(row["observation_ids_json"]),
        candidate_ids=_text_tuple_from_json(row["candidate_ids_json"]),
        finding_ids=_text_tuple_from_json(row["finding_ids_json"]),
        reason=str(row["reason"]),
    )


def _prefixed_digest(name: str, value: str, prefix: str) -> str:
    normalized = _required_text(name, value)
    actual_prefix, separator, digest = normalized.partition(":")
    if separator != ":" or actual_prefix != prefix:
        raise ValueError(f"{name} must use the {prefix} prefix")
    require_sha256(digest)
    return normalized


def _scan_pass_from_row(row: sqlite3.Row) -> ScanPassRecord:
    return ScanPassRecord(
        pass_id=str(row["pass_id"]),
        scan_id=str(row["scan_id"]),
        pass_index=int(row["pass_index"]),
        focus=str(row["focus"]),
        input_size=int(row["input_size"]),
        candidates_before=int(row["candidates_before"]),
        candidates_after=int(row["candidates_after"]),
        new_candidates=int(row["new_candidates"]),
        prompt_digest=row["prompt_digest"],
        status=str(row["status"]),
        error_code=row["error_code"],
        started_at=(None if row["started_at"] is None else float(row["started_at"])),
        completed_at=(None if row["completed_at"] is None else float(row["completed_at"])),
    )


def _candidate_observation_entry(
    item: CandidateObservationEntry,
) -> CandidateObservationEntry:
    if item.origin_kind not in {"semgrep", "structured_model", "local_agent"}:
        raise ValueError("unknown candidate observation origin")
    origin_source_id = _required_text("origin_source_id", item.origin_source_id)
    evidence_anchor_digest = require_sha256(item.evidence_anchor_digest)
    task_id = _optional_identifier("task_id", item.task_id)
    pass_id = _optional_identifier("pass_id", item.pass_id)
    return CandidateObservationEntry(
        item.origin_kind,
        origin_source_id,
        evidence_anchor_digest,
        task_id,
        pass_id,
    )


def _observation_from_row(row: sqlite3.Row) -> CandidateObservationEntry:
    return CandidateObservationEntry(
        origin_kind=str(row["origin_kind"]),
        origin_source_id=str(row["origin_source_id"]),
        evidence_anchor_digest=str(row["evidence_anchor_digest"]),
        task_id=row["task_id"],
        pass_id=row["pass_id"],
    )


def _candidate_location_entry(item: CandidateLocationEntry) -> CandidateLocationEntry:
    path = canonical_relative_path(item.path)
    _require_positive_integer("candidate location start_line", item.start_line)
    _require_positive_integer("candidate location end_line", item.end_line)
    if item.end_line < item.start_line:
        raise ValueError("candidate location end_line must not precede start_line")
    if item.evidence_role not in {"entrypoint", "source", "root_control", "sink", "evidence"}:
        raise ValueError("unknown candidate evidence role")
    description = _required_text("candidate location description", item.description)
    digest = require_sha256(item.content_digest)
    symbol_id = _optional_identifier("candidate location symbol_id", item.symbol_id)
    symbol_name = _optional_text("candidate location symbol_name", item.symbol_name)
    return CandidateLocationEntry(
        path,
        item.start_line,
        item.end_line,
        item.evidence_role,
        description,
        digest,
        symbol_id,
        symbol_name,
    )


def _location_from_row(row: sqlite3.Row) -> CandidateLocationEntry:
    return CandidateLocationEntry(
        path=str(row["path"]),
        start_line=int(row["start_line"]),
        end_line=int(row["end_line"]),
        evidence_role=str(row["evidence_role"]),
        description=str(row["description"]),
        content_digest=str(row["content_digest"]),
        symbol_id=row["symbol_id"],
        symbol_name=row["symbol_name"],
    )


def _validation_entry(item: ValidationEntry) -> ValidationEntry:
    if item.disposition not in {"reportable", "suppressed", "not_applicable", "deferred"}:
        raise ValueError("unknown validation disposition")
    if isinstance(item.confidence, bool) or not math.isfinite(item.confidence):
        raise ValueError("validation confidence must be finite")
    if not 0 <= item.confidence <= 1:
        raise ValueError("validation confidence must be in [0, 1]")
    rationale = _required_text("validation rationale", item.rationale)
    counterevidence = _canonical_text_tuple("counterevidence", item.counterevidence)
    missing_evidence = _canonical_text_tuple("missing_evidence", item.missing_evidence)
    model_call_id = _optional_identifier("model_call_id", item.model_call_id)
    return ValidationEntry(
        item.disposition,
        float(item.confidence),
        rationale,
        counterevidence,
        missing_evidence,
        model_call_id,
    )


def _validation_from_row(row: sqlite3.Row) -> ValidationEntry:
    return ValidationEntry(
        disposition=str(row["disposition"]),
        confidence=float(row["confidence"]),
        rationale=str(row["rationale"]),
        counterevidence=_text_tuple_from_json(row["counterevidence_json"]),
        missing_evidence=_text_tuple_from_json(row["missing_evidence_json"]),
        model_call_id=row["model_call_id"],
    )


def _attack_path_entry(item: AttackPathEntry) -> AttackPathEntry:
    if item.decision not in {"reportable", "ignore", "deferred"}:
        raise ValueError("unknown attack-path decision")
    if item.reachability not in {"reachable", "conditional", "unreachable", "unknown"}:
        raise ValueError("unknown attack-path reachability")
    dataflow = _canonical_text_tuple("attack-path dataflow", item.dataflow)
    if not dataflow:
        raise ValueError("attack path requires at least one dataflow step")
    if item.severity not in {"low", "medium", "high", "critical"}:
        raise ValueError("unknown attack-path severity")
    rationale = _required_text("attack-path rationale", item.rationale)
    changes = _canonical_text_tuple("attack-path change_conditions", item.change_conditions)
    model_call_id = _optional_identifier("model_call_id", item.model_call_id)
    return AttackPathEntry(
        item.decision,
        item.reachability,
        dataflow,
        item.severity,
        rationale,
        changes,
        model_call_id,
    )


def _attack_path_from_row(row: sqlite3.Row) -> AttackPathEntry:
    return AttackPathEntry(
        decision=str(row["decision"]),
        reachability=str(row["reachability"]),
        dataflow=_text_tuple_from_json(row["dataflow_json"]),
        severity=str(row["severity"]),
        rationale=str(row["rationale"]),
        change_conditions=_text_tuple_from_json(row["change_conditions_json"]),
        model_call_id=row["model_call_id"],
    )


def _model_call_entry(item: ModelCallEntry) -> ModelCallEntry:
    _require_identifier("call_id", item.call_id)
    phase = ScanPhase(item.phase)
    if phase is ScanPhase.QUEUED:
        raise ValueError("model calls cannot run in the queued phase")
    schema_name = _required_text("model schema_name", item.schema_name)
    provider = _required_text("model provider", item.provider)
    model = _required_text("model", item.model)
    _require_positive_integer("context_window", item.context_window)
    _require_positive_integer("working_context", item.working_context)
    if item.working_context > item.context_window:
        raise ValueError("working_context cannot exceed context_window")
    _require_nonnegative_integer("estimated_input_tokens", item.estimated_input_tokens)
    _require_nonnegative_integer("request_count", item.request_count)
    _require_nonnegative_integer("measured_input_tokens", item.measured_input_tokens)
    _require_nonnegative_integer("measured_output_tokens", item.measured_output_tokens)
    _require_nonnegative_integer(
        "usage_unavailable_count", item.usage_unavailable_count
    )
    if item.usage_unavailable_count > item.request_count:
        raise ValueError("usage_unavailable_count cannot exceed request_count")
    if item.request_count == 0 and (
        item.measured_input_tokens != 0
        or item.measured_output_tokens != 0
        or item.usage_unavailable_count != 0
    ):
        raise ValueError("a zero-request model call cannot report request usage")
    if not isinstance(item.usage_available, bool):
        raise TypeError("usage_available must be boolean")
    if item.usage_available:
        if item.request_count == 0 or item.usage_unavailable_count != 0:
            raise ValueError("available usage requires every actual request to report usage")
        if item.input_tokens is None or item.output_tokens is None:
            raise ValueError("available usage requires input and output token counts")
        _require_nonnegative_integer("input_tokens", item.input_tokens)
        _require_nonnegative_integer("output_tokens", item.output_tokens)
        if (
            item.input_tokens != item.measured_input_tokens
            or item.output_tokens != item.measured_output_tokens
        ):
            raise ValueError("available usage totals must match measured request totals")
    elif item.input_tokens is not None or item.output_tokens is not None:
        raise ValueError("unavailable usage must not be reported as zero")
    elif item.request_count > 0 and item.usage_unavailable_count == 0:
        raise ValueError("all measured requests must use the available aggregate form")
    request_digest = require_sha256(item.request_digest)
    response_digest = None if item.response_digest is None else require_sha256(item.response_digest)
    if item.status not in {
        "completed",
        "schema_invalid",
        "truncated",
        "failed",
        "cancelled",
    }:
        raise ValueError("unknown model call status")
    if item.status == "completed" and response_digest is None:
        raise ValueError("completed model call requires a response digest")
    if item.pass_index is not None:
        _require_nonnegative_integer("pass_index", item.pass_index)
    candidate_id = _optional_identifier("candidate_id", item.candidate_id)
    if item.duration_seconds is not None and (
        isinstance(item.duration_seconds, bool)
        or not math.isfinite(item.duration_seconds)
        or item.duration_seconds < 0
    ):
        raise ValueError("duration_seconds must be finite and non-negative")
    finish_reason = _optional_text("finish_reason", item.finish_reason)
    _require_positive_integer("schema_attempts", item.schema_attempts)
    error_code = _optional_identifier("error_code", item.error_code)
    if item.status == "completed" and error_code is not None:
        raise ValueError("completed model call cannot have an error code")
    if item.status != "completed" and error_code is None:
        raise ValueError("non-completed model call requires an error code")
    return ModelCallEntry(
        call_id=item.call_id,
        phase=phase,
        schema_name=schema_name,
        provider=provider,
        model=model,
        context_window=item.context_window,
        working_context=item.working_context,
        estimated_input_tokens=item.estimated_input_tokens,
        request_count=item.request_count,
        measured_input_tokens=item.measured_input_tokens,
        measured_output_tokens=item.measured_output_tokens,
        usage_unavailable_count=item.usage_unavailable_count,
        usage_available=item.usage_available,
        input_tokens=item.input_tokens,
        output_tokens=item.output_tokens,
        request_digest=request_digest,
        status=item.status,
        pass_index=item.pass_index,
        candidate_id=candidate_id,
        duration_seconds=item.duration_seconds,
        finish_reason=finish_reason,
        schema_attempts=item.schema_attempts,
        response_digest=response_digest,
        error_code=error_code,
    )


def _model_call_from_row(row: sqlite3.Row) -> ModelCallEntry:
    return ModelCallEntry(
        call_id=str(row["call_id"]),
        phase=ScanPhase(row["phase"]),
        schema_name=str(row["schema_name"]),
        provider=str(row["provider"]),
        model=str(row["model"]),
        context_window=int(row["context_window"]),
        working_context=int(row["working_context"]),
        estimated_input_tokens=int(row["estimated_input_tokens"]),
        request_count=int(row["request_count"]),
        measured_input_tokens=int(row["measured_input_tokens"]),
        measured_output_tokens=int(row["measured_output_tokens"]),
        usage_unavailable_count=int(row["usage_unavailable_count"]),
        usage_available=bool(row["usage_available"]),
        input_tokens=(None if row["input_tokens"] is None else int(row["input_tokens"])),
        output_tokens=(None if row["output_tokens"] is None else int(row["output_tokens"])),
        request_digest=str(row["request_digest"]),
        status=str(row["status"]),
        pass_index=(None if row["pass_index"] is None else int(row["pass_index"])),
        candidate_id=row["candidate_id"],
        duration_seconds=(
            None if row["duration_seconds"] is None else float(row["duration_seconds"])
        ),
        finish_reason=row["finish_reason"],
        schema_attempts=int(row["schema_attempts"]),
        response_digest=row["response_digest"],
        error_code=row["error_code"],
    )


def _text_tuple_from_json(value: str) -> tuple[str, ...]:
    decoded = json.loads(value)
    if not isinstance(decoded, list) or any(not isinstance(item, str) for item in decoded):
        raise RepositoryError("persisted ledger JSON is not an array of strings")
    return tuple(decoded)


def _iso_timestamp(now: float) -> str:
    return datetime.fromtimestamp(now, tz=UTC).isoformat()


def _agent_task_entry(item: AgentTaskEntry) -> AgentTaskEntry:
    _require_identifier("task_id", item.task_id)
    phase = ScanPhase(item.phase)
    if phase not in _AGENT_TASK_PHASES:
        raise ValueError("agent tasks must run in a model execution phase")
    backend = _required_text("agent backend", item.backend)
    protocol = _required_text("agent protocol", item.protocol)
    agent_name = _required_text("agent name", item.agent_name)
    agent_version = _required_text("agent version", item.agent_version)
    request_digest = require_sha256(item.request_digest)
    schema_name = _required_text("agent schema_name", item.schema_name)
    schema_digest = require_sha256(item.schema_digest)
    prompt_digest = require_sha256(item.prompt_digest)
    parent_task_id = _optional_identifier("parent_task_id", item.parent_task_id)
    return AgentTaskEntry(
        item.task_id,
        phase,
        backend,
        protocol,
        agent_name,
        agent_version,
        request_digest,
        schema_name,
        schema_digest,
        prompt_digest,
        parent_task_id,
    )


def _agent_task_identity(record: AgentTaskRecord) -> AgentTaskEntry:
    return AgentTaskEntry(
        task_id=record.task_id,
        phase=record.phase,
        backend=record.backend,
        protocol=record.protocol,
        agent_name=record.agent_name,
        agent_version=record.agent_version,
        request_digest=record.request_digest,
        schema_name=record.schema_name,
        schema_digest=record.schema_digest,
        prompt_digest=record.prompt_digest,
        parent_task_id=record.parent_task_id,
    )


def _agent_task_from_row(row: sqlite3.Row) -> AgentTaskRecord:
    return AgentTaskRecord(
        task_id=str(row["task_id"]),
        scan_id=str(row["scan_id"]),
        phase=ScanPhase(row["phase"]),
        backend=str(row["backend"]),
        protocol=str(row["protocol"]),
        agent_name=str(row["agent_name"]),
        agent_version=str(row["agent_version"]),
        request_digest=str(row["request_digest"]),
        schema_name=str(row["schema_name"]),
        schema_digest=str(row["schema_digest"]),
        prompt_digest=str(row["prompt_digest"]),
        lease_id=str(row["lease_id"]),
        lease_generation=int(row["lease_generation"]),
        parent_task_id=row["parent_task_id"],
        status=AgentTaskStatus(row["status"]),
        created_at=str(row["created_at"]),
        started_at=row["started_at"],
        completed_at=row["completed_at"],
        exited_at=row["exited_at"],
        exit_code=(None if row["exit_code"] is None else int(row["exit_code"])),
        input_tokens=(None if row["input_tokens"] is None else int(row["input_tokens"])),
        output_tokens=(None if row["output_tokens"] is None else int(row["output_tokens"])),
        usage_available=bool(row["usage_available"]),
        error_code=row["error_code"],
        error_message=row["error_message"],
    )


def _agent_submission_entry(item: AgentSubmissionEntry) -> AgentSubmissionEntry:
    _require_identifier("submission_id", item.submission_id)
    canonicalization_version = _required_text(
        "canonicalization_version", item.canonicalization_version
    )
    payload_digest = require_sha256(item.payload_digest)
    artifact_digest = require_sha256(item.artifact_digest)
    host_path = canonical_relative_path(item.host_path)
    return AgentSubmissionEntry(
        item.submission_id,
        canonicalization_version,
        payload_digest,
        artifact_digest,
        host_path,
    )


def _agent_submission_from_row(row: sqlite3.Row) -> AgentSubmissionRecord:
    return AgentSubmissionRecord(
        submission_id=str(row["submission_id"]),
        task_id=str(row["task_id"]),
        scan_id=str(row["scan_id"]),
        canonicalization_version=str(row["canonicalization_version"]),
        payload_digest=str(row["payload_digest"]),
        artifact_digest=str(row["artifact_digest"]),
        host_path=str(row["host_path"]),
        status=AgentSubmissionStatus(row["status"]),
        staged_at=str(row["staged_at"]),
        completion_received_at=row["completion_received_at"],
        promoted_at=row["promoted_at"],
        abandoned_at=row["abandoned_at"],
    )


def _canonical_text_tuple(
    name: str, value: Sequence[str], *, sorted_unique: bool = False
) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)):
        raise TypeError(f"{name} must be a sequence of text values")
    normalized = tuple(_required_text(name, item) for item in value)
    if len(set(normalized)) != len(normalized):
        raise ValueError(f"{name} values must be unique")
    if sorted_unique and normalized != tuple(sorted(normalized)):
        raise ValueError(f"{name} values must be in canonical sorted order")
    return normalized


def _required_text(name: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be non-empty text")
    return value.strip()


def _bounded_text(name: str, value: str, *, maximum: int) -> str:
    normalized = _required_text(name, value)
    if len(normalized) > maximum:
        raise ValueError(f"{name} exceeds {maximum} characters")
    return normalized


def _optional_text(name: str, value: str | None) -> str | None:
    return None if value is None else _required_text(name, value)


def _optional_identifier(name: str, value: str | None) -> str | None:
    if value is None:
        return None
    _require_identifier(name, value)
    return value


def _json(value: Mapping[str, Any] | Sequence[Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _require_identifier(name: str, value: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or any(character.isspace() or ord(character) < 32 for character in value)
    ):
        raise ValueError(f"{name} must be a non-empty opaque identifier")


def _require_positive(name: str, value: float) -> None:
    if isinstance(value, bool) or value <= 0:
        raise ValueError(f"{name} must be positive")


def _require_positive_integer(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")


def _require_nonnegative_integer(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
