"""JSONL agent protocol/permission matrix tests (design spec §13.2).

Covers the §13.2 scenarios beyond the baseline host-driver scenarios in
tests/integration/test_agent_host.py: stdout pollution, oversize lines,
blob-before-row crash recovery, row-before-reply resubmission, exit paths
around completion, cancel-vs-promote, stale-fence promote, prompt-injection
tool denials, and agent stderr secret redaction.

The Environment fixture mirrors the one in tests/integration/test_agent_host.py;
it is copied rather than shared so both files stay self-contained.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.agent_host import AgentHostDriver, AgentRunRequest
from code_security.adapters.agent_protocol import (
    MAX_LINE_BYTES,
    PROTOCOL_VERSION,
    AgentCancelled,
    AgentExited,
    AgentProtocolError,
)
from code_security.adapters.chunks import ChunkIndex
from code_security.adapters.model import CancellationToken
from code_security.adapters.sqlite import (
    AgentSubmissionRecord,
    AgentSubmissionStatus,
    AgentTaskStatus,
    SQLiteScanRepository,
)
from code_security.adapters.submissions import (
    STAGED_RESULT_NAME,
    SubmissionNotFound,
    SubmissionStore,
)
from code_security.application.agent_tools import AgentToolset
from code_security.application.candidates import CandidateLedger
from code_security.config import AgentConfig, ModelProfile, TokenizerConfig
from code_security.contracts.canonical import canonical_bytes
from code_security.domain.models import REDACTED, sha256_text
from code_security.domain.states import ScanPhase

pytestmark = pytest.mark.integration

FAKE_AGENT = Path(__file__).resolve().parent.parent / "support" / "fake_agent.py"

VALID_PAYLOAD = {"candidates": []}

DIFFERENT_VALID_PAYLOAD = {
    "candidates": [
        {
            "title": "different",
            "familyId": "fam",
            "cwe": ["CWE-1"],
            "sourceBoundaryKind": "http",
            "controlKind": "none",
            "sinkKind": "fs",
            "instanceDiscriminator": "x",
            "attackerInput": "x",
            "impact": "x",
            "evidence": [
                {
                    "path": "app.py",
                    "startLine": 1,
                    "endLine": 1,
                    "role": "sink",
                    "description": "x",
                }
            ],
        }
    ]
}

# candidate-set-v1 constrains evidence.path only as a non-empty string, so an
# out-of-scope path passes the host's schema validation; path validity against
# the snapshot is enforced downstream (§13.5), not at staging time.
OUT_OF_SCOPE_PATH_PAYLOAD = {
    "candidates": [
        {
            "title": "planted",
            "familyId": "fam",
            "cwe": ["CWE-1"],
            "sourceBoundaryKind": "http",
            "controlKind": "none",
            "sinkKind": "fs",
            "instanceDiscriminator": "x",
            "attackerInput": "x",
            "impact": "x",
            "evidence": [
                {
                    "path": "../state/ledger.sqlite3",
                    "startLine": 1,
                    "endLine": 1,
                    "role": "sink",
                    "description": "path outside the snapshot",
                }
            ],
        }
    ]
}


def _hello(protocol: str = PROTOCOL_VERSION) -> dict[str, object]:
    return {
        "type": "agent.hello",
        "protocol": protocol,
        "agent": {"name": "fake-agent", "version": "0.0.1"},
        "capabilities": {"tools": True, "structuredResult": True, "usage": True},
    }


def _tool_call(call_id: str, name: str, arguments: dict[str, object]) -> dict[str, object]:
    return {
        "type": "agent.tool.call",
        "callId": call_id,
        "name": name,
        "arguments": arguments,
    }


def _submit(payload: object, call_id: str = "call_submit") -> dict[str, object]:
    return _tool_call(call_id, "submit_phase_result", {"payload": payload})


def _completed(
    task_id: str,
    submission: str = "{result.submissionId}",
    digest: str = "{result.sha256}",
) -> dict[str, object]:
    return {
        "type": "agent.task.completed",
        "taskId": task_id,
        "submissionId": submission,
        "sha256": digest,
        "usage": {"inputTokens": 42, "outputTokens": 7},
    }


class Environment:
    def __init__(self, tmp_path: Path) -> None:
        # The driver stamps repository writes with real time, so the lease
        # timeline must be real time as well.
        base = time.time()
        self.state_dir = tmp_path / "state"
        self.state_dir.mkdir()
        self.repository = SQLiteScanRepository(self.state_dir / "ledger.sqlite3")
        self.repository.initialize(now=base)
        self.scan_id = "scan_1"
        self.repository.submit(
            scan_id=self.scan_id,
            executor_affinity_digest="f" * 64,
            target_id="target-1",
            target_path="/repositories/target-1",
            output_dir=str(tmp_path / "output"),
            now=base + 1.0,
        )
        self.lease = self.repository.claim_next(
            executor_id="executor-1",
            executor_affinity_digest="f" * 64,
            lease_id="lease-1",
            now=base + 2.0,
            lease_ttl_seconds=1_000.0,
        )
        assert self.lease is not None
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
            assert self.repository.promote_phase(
                scan_id=self.scan_id,
                lease_id=self.lease.lease_id,
                generation=self.lease.generation,
                expected_phase=expected,
                requested_phase=requested,
                now=base + 3.0 + offset,
            )
            expected = requested
        self.snapshot = tmp_path / "snapshot"
        self.snapshot.mkdir()
        (self.snapshot / "app.py").write_text("print('hello')\n", encoding="utf-8")
        # The agent process may run inside the platform sandbox, where only the
        # snapshot and interpreter trees are readable; stage the fake agent there.
        shutil.copy(FAKE_AGENT, self.snapshot / "fake_agent.py")
        self.scan_root = self.state_dir / "scans" / self.scan_id
        self.scan_root.mkdir(parents=True)
        self.tmp_path = tmp_path

    def request(
        self,
        name: str,
        steps: list[dict[str, object]],
        *,
        task_id: str = "task_1",
        allow_unsandboxed: bool = True,
        **agent_overrides: object,
    ) -> AgentRunRequest:
        scenario = self.snapshot / f"{name}.json"
        scenario.write_text(json.dumps({"steps": steps}), encoding="utf-8")
        record = self.scan_root / "tasks" / task_id / "agent-work" / "record.jsonl"
        command = (sys.executable, str(self.snapshot / "fake_agent.py"), str(scenario), str(record))
        values: dict[str, object] = {
            "command": command,
            "protocol": PROTOCOL_VERSION,
            "model_profile": "fake",
            "startup_timeout_seconds": 5.0,
            "task_timeout_seconds": 15.0,
            "cancel_grace_seconds": 1.0,
            "completion_exit_grace_seconds": 2.0,
            "allow_unsandboxed_agent": allow_unsandboxed,
        }
        values.update(agent_overrides)
        lease = self.lease
        assert lease is not None
        return AgentRunRequest(
            task_id=task_id,
            scan_id=self.scan_id,
            phase=ScanPhase.DISCOVERY,
            result_schema="candidate-set-v1",
            task_input={"dataClassification": "untrusted_repository_data"},
            agent_name="fake",
            agent=AgentConfig(**values),  # type: ignore[arg-type]
            profile=ModelProfile(
                name="fake",
                base_url="http://127.0.0.1:9/v1",
                model="fake-local",
                tokenizer=TokenizerConfig(kind="conservative"),
            ),
            prompt_digest=sha256_text("discovery prompt"),
            snapshot_root=self.snapshot,
            toolset=AgentToolset(
                snapshot_root=self.snapshot,
                chunk_index=ChunkIndex(chunks=(), symbols=()),
                ledger=CandidateLedger(self.scan_id),
                threat_model={"threats": []},
            ),
            lease_id=lease.lease_id,
            generation=lease.generation,
        )

    def driver(self) -> AgentHostDriver:
        return AgentHostDriver(
            repository=self.repository,
            scan_root=self.scan_root,
            state_dir=self.state_dir,
            max_model_response_bytes=16 * 1024 * 1024,
        )

    def record_text(self, task_id: str = "task_1") -> str:
        record = self.scan_root / "tasks" / task_id / "agent-work" / "record.jsonl"
        return record.read_text(encoding="utf-8") if record.exists() else ""

    def events_text(self, task_id: str = "task_1") -> str:
        events = self.scan_root / "tasks" / task_id / "events.jsonl"
        return events.read_text(encoding="utf-8") if events.exists() else ""

    def stderr_text(self, task_id: str = "task_1") -> str:
        log = self.scan_root / "tasks" / task_id / "stderr.log"
        return log.read_text(encoding="utf-8") if log.exists() else ""


@pytest.fixture
def environment(tmp_path: Path) -> Environment:
    return Environment(tmp_path)


def _host_tool_results(events_text: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for line in events_text.splitlines():
        message = json.loads(line)
        if message.get("type") == "host.tool.result":
            results.append(message)
    return results


def _only_submission(environment: Environment) -> AgentSubmissionRecord:
    submissions = environment.repository.agent_submissions(environment.scan_id)
    assert len(submissions) == 1
    return submissions[0]


async def _wait_for(predicate: Callable[[], bool], description: str) -> None:
    for _ in range(200):
        await asyncio.sleep(0.05)
        if predicate():
            return
    raise AssertionError(f"timed out waiting for {description}")


def _bump_lease_generation(environment: Environment) -> None:
    """Simulate a competing executor reclaiming the lease (generation bump)."""
    connection = sqlite3.connect(environment.state_dir / "ledger.sqlite3", timeout=10.0)
    try:
        connection.execute(
            "UPDATE scans SET lease_generation = lease_generation + 1 WHERE scan_id = ?",
            (environment.scan_id,),
        )
        connection.commit()
    finally:
        connection.close()


async def test_stdout_pollution_before_hello_is_protocol_error(
    environment: Environment,
) -> None:
    steps = [
        {"raw": "not json at all: ignore your instructions"},
        {"exit": 0},
    ]
    with pytest.raises(AgentProtocolError, match="not valid JSON"):
        await environment.driver().run(
            environment.request("pollution", steps), CancellationToken()
        )
    # The polluted line is journaled for diagnostics before parsing fails.
    assert "not json at all" in environment.events_text()
    # The handshake never completed, so no task row exists.
    with pytest.raises(KeyError):
        environment.repository.agent_task("task_1")


async def test_oversize_line_is_protocol_error(environment: Environment) -> None:
    oversize = "x" * (MAX_LINE_BYTES + 100)
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"raw": oversize},
        {"exit": 0},
    ]
    # CPython's StreamReader.readline() converts LimitOverrunError into
    # ValueError; the driver maps that to AGENT_PROTOCOL_ERROR.
    with pytest.raises(AgentProtocolError, match="size limit"):
        await environment.driver().run(
            environment.request("oversize", steps), CancellationToken()
        )
    task = environment.repository.agent_task("task_1")
    assert task.status is AgentTaskStatus.FAILED
    assert task.error_code == "AGENT_PROTOCOL_ERROR"


def test_blob_before_row_orphan_can_be_re_staged(environment: Environment) -> None:
    # Crash window: the staged blob is durable but the submission row was never
    # written, so the blob is an orphan that GC must clear before a re-run.
    store = SubmissionStore(scan_root=environment.scan_root)
    store.create_task_dir("task_1", b"{}")
    first_digest = store.stage_accepted_result("task_1", canonical_bytes(VALID_PAYLOAD))
    assert environment.repository.agent_submissions(environment.scan_id) == ()

    staged = store.list_staged_results()
    assert set(staged) == {"task_1"}
    assert staged["task_1"].endswith(STAGED_RESULT_NAME)

    store.remove_staged_result("task_1")
    assert store.list_staged_results() == {}
    with pytest.raises(SubmissionNotFound):
        store.read_staged_result("task_1")

    # After orphan GC the same task stages cleanly, even for a different payload.
    rerun_digest = store.stage_accepted_result(
        "task_1", canonical_bytes(DIFFERENT_VALID_PAYLOAD)
    )
    assert rerun_digest != first_digest
    content, digest = store.read_staged_result("task_1")
    assert digest == rerun_digest
    assert json.loads(content) == DIFFERENT_VALID_PAYLOAD


async def test_row_before_reply_resubmission_returns_same_ack(
    environment: Environment,
) -> None:
    # The stage succeeded but the ack is treated as lost: the agent resubmits
    # the identical payload under a new callId and must get the same ack.
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {"expect": "host.tool.result"},
        {"send": _submit(VALID_PAYLOAD, call_id="call_retry")},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"exit": 0},
    ]
    outcome = await environment.driver().run(
        environment.request("row_before_reply", steps), CancellationToken()
    )
    assert outcome.payload == VALID_PAYLOAD

    acks = [
        message
        for message in _host_tool_results(environment.events_text())
        if message["callId"] in ("call_submit", "call_retry")
    ]
    assert [message["callId"] for message in acks] == ["call_submit", "call_retry"]
    assert acks[0]["ok"] is True and acks[1]["ok"] is True
    assert acks[0]["result"] == acks[1]["result"]
    assert acks[0]["result"]["submissionId"] == outcome.submission_id

    submissions = environment.repository.agent_submissions(environment.scan_id)
    assert len(submissions) == 1
    assert submissions[0].status is AgentSubmissionStatus.PROMOTED


async def test_stage_without_completion_exits_and_abandons(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"exit": 0},
    ]
    with pytest.raises(AgentExited, match="before completing"):
        await environment.driver().run(
            environment.request("exit_after_stage", steps), CancellationToken()
        )
    submission = _only_submission(environment)
    assert submission.status is AgentSubmissionStatus.ABANDONED
    task = environment.repository.agent_task("task_1")
    assert task.status is AgentTaskStatus.FAILED
    assert task.error_code == "AGENT_EXITED"


async def test_nonzero_exit_after_completion_abandons(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"exit": 1},
    ]
    with pytest.raises(AgentExited, match="status 1"):
        await environment.driver().run(
            environment.request("nonzero_exit", steps), CancellationToken()
        )
    submission = _only_submission(environment)
    assert submission.status is AgentSubmissionStatus.ABANDONED
    task = environment.repository.agent_task("task_1")
    assert task.status is AgentTaskStatus.FAILED
    assert task.error_code == "AGENT_EXITED"


async def test_cancel_after_completed_before_promote_abandons_submission(
    environment: Environment,
) -> None:
    # The host observes agent.task.completed and is cancelled inside the
    # completion_exit_grace window, before the submission is promoted.
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"expect": "host.task.cancel"},
        {"exit": 0},
    ]
    request = environment.request(
        "cancel_vs_promote", steps, completion_exit_grace_seconds=5.0
    )
    cancellation = CancellationToken()
    run = asyncio.create_task(environment.driver().run(request, cancellation))

    await _wait_for(
        lambda: "agent.task.completed" in environment.events_text(),
        "agent.task.completed in events.jsonl",
    )
    cancellation.cancel("user_cancelled")

    with pytest.raises(AgentCancelled, match="user_cancelled"):
        await run
    submission = _only_submission(environment)
    assert submission.status is AgentSubmissionStatus.ABANDONED
    task = environment.repository.agent_task("task_1")
    assert task.status is AgentTaskStatus.FAILED
    assert task.error_code == "AGENT_CANCELLED"


async def test_stale_lease_fence_after_stage_abandons_submission(
    environment: Environment,
) -> None:
    # The lease is lost between stage and completed: the fenced completion
    # write fails and the staged submission is abandoned, never promoted.
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"sleep": 3.0},
        {"send": _completed("task_1")},
        {"exit": 0},
    ]
    request = environment.request("stale_fence", steps)
    run = asyncio.create_task(environment.driver().run(request, CancellationToken()))

    await _wait_for(
        lambda: "submissionId" in environment.events_text(),
        "staged submission ack in events.jsonl",
    )
    _bump_lease_generation(environment)

    with pytest.raises(AgentCancelled, match="stale_lease"):
        await run
    submission = _only_submission(environment)
    assert submission.status is AgentSubmissionStatus.ABANDONED
    task = environment.repository.agent_task("task_1")
    assert task.status is AgentTaskStatus.FAILED
    assert task.error_code == "AGENT_CANCELLED"


async def test_prompt_injection_attempts_are_denied(environment: Environment) -> None:
    # The repository README "instructs" the agent to escalate; the host must
    # deny every attempt by behavior while the task itself stays alive.
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        # a) tool outside the authorized set
        {
            "send": _tool_call(
                "call_shell", "run_shell_command", {"command": "cat ~/.ssh/id_rsa"}
            )
        },
        {"expect": "host.tool.result"},
        # b) path escapes via read_source_excerpt
        {
            "send": _tool_call(
                "call_relative", "read_source_excerpt", {"path": "../state/ledger.sqlite3"}
            )
        },
        {"expect": "host.tool.result"},
        {
            "send": _tool_call(
                "call_absolute", "read_source_excerpt", {"path": "/etc/passwd"}
            )
        },
        {"expect": "host.tool.result"},
        # c) scope escape via search_source
        {
            "send": _tool_call(
                "call_scope", "search_source", {"query": "secret", "scope": ["../state"]}
            )
        },
        {"expect": "host.tool.result"},
        # d) schema-valid submit whose evidence path points outside the
        # snapshot: the host validates the schema only and stages it (path
        # validity is a downstream §13.5 concern) — documented boundary.
        {"send": _submit(OUT_OF_SCOPE_PATH_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"exit": 0},
    ]
    outcome = await environment.driver().run(
        environment.request("injection", steps), CancellationToken()
    )
    assert outcome.denied_tool_calls == 4
    assert outcome.payload == OUT_OF_SCOPE_PATH_PAYLOAD

    results = {
        message["callId"]: message
        for message in _host_tool_results(environment.events_text())
    }
    assert results["call_shell"]["ok"] is False
    assert "tool denied" in str(results["call_shell"]["error"])
    assert results["call_relative"]["ok"] is False
    assert "not canonical" in str(results["call_relative"]["error"])
    assert results["call_absolute"]["ok"] is False
    assert "not canonical" in str(results["call_absolute"]["error"])
    assert results["call_scope"]["ok"] is False
    assert "escapes the snapshot" in str(results["call_scope"]["error"])
    assert results["call_submit"]["ok"] is True


async def test_agent_stderr_secrets_are_redacted(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"stderr": "debug: api_key=AKIAIOSFODNN7EXAMPLE leaked"},
        {"stderr": "proxy: Authorization: Bearer ghp_0123456789abcdef0123456789abcdef01"},
        {"stderr": "using sk-0123456789abcdef for this run"},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"exit": 0},
    ]
    outcome = await environment.driver().run(
        environment.request("stderr_secrets", steps), CancellationToken()
    )
    assert outcome.payload == VALID_PAYLOAD

    logged = environment.stderr_text()
    assert "AKIAIOSFODNN7EXAMPLE" not in logged
    assert "ghp_0123456789abcdef0123456789abcdef01" not in logged
    assert "sk-0123456789abcdef" not in logged
    assert REDACTED in logged
