"""Integration tests for the JSONL agent host driver (design spec §5.2-§5.5)."""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
import time
from pathlib import Path

import pytest

from code_security.adapters.agent_host import AgentHostDriver, AgentRunRequest
from code_security.adapters.agent_protocol import (
    PROTOCOL_VERSION,
    AgentCancelled,
    AgentExited,
    AgentHandshakeTimeout,
    AgentProtocolError,
    AgentResultMissing,
)
from code_security.adapters.agent_sandbox import (
    AgentSandboxUnavailable,
    SandboxSpec,
    select_sandbox,
)
from code_security.adapters.chunks import ChunkIndex
from code_security.adapters.model import CancellationToken
from code_security.adapters.sqlite import (
    AgentSubmissionStatus,
    AgentTaskStatus,
    SQLiteScanRepository,
)
from code_security.application.agent_tools import AgentToolset
from code_security.application.candidates import CandidateLedger
from code_security.config import AgentConfig, ModelProfile, TokenizerConfig
from code_security.domain.models import sha256_text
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


def _happy_steps() -> list[dict[str, object]]:
    return [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _tool_call("call_1", "get_threat_model", {})},
        {"expect": "host.tool.result"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"exit": 0},
    ]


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
            target_id="target-1",
            target_path="/repositories/target-1",
            output_dir=str(tmp_path / "output"),
            now=base + 1.0,
        )
        self.lease = self.repository.claim_next(
            executor_id="executor-1",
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
        )

    def record_text(self, task_id: str = "task_1") -> str:
        record = self.scan_root / "tasks" / task_id / "agent-work" / "record.jsonl"
        return record.read_text(encoding="utf-8") if record.exists() else ""


@pytest.fixture
def environment(tmp_path: Path) -> Environment:
    return Environment(tmp_path)


async def test_happy_path_promotes_submission(environment: Environment) -> None:
    request = environment.request("happy", _happy_steps())
    outcome = await environment.driver().run(request, CancellationToken())

    assert outcome.payload == VALID_PAYLOAD
    assert outcome.usage.available is True
    assert outcome.usage.input_tokens == 42
    assert outcome.usage.output_tokens == 7
    assert outcome.denied_tool_calls == 0
    assert outcome.schema_rejections == 0

    task = environment.repository.agent_task("task_1")
    assert task is not None
    assert task.status is AgentTaskStatus.PROMOTED
    assert task.exit_code == 0
    submission = environment.repository.agent_submission(outcome.submission_id)
    assert submission is not None
    assert submission.status is AgentSubmissionStatus.PROMOTED

    task_dir = environment.scan_root / "tasks" / "task_1"
    assert (task_dir / "request.json").is_file()
    assert (task_dir / "host" / "accepted-result.json").is_file()
    events = (task_dir / "events.jsonl").read_text(encoding="utf-8")
    assert "host.task.start" in events
    assert "agent.task.completed" in events
    record = environment.record_text()
    assert "host.task.start" in record
    assert "host.tool.result" in record


async def test_incompatible_protocol_version(environment: Environment) -> None:
    steps = [{"send": _hello("code-security-agent-jsonl/v0")}, {"exit": 0}]
    with pytest.raises(AgentProtocolError, match="incompatible agent protocol"):
        await environment.driver().run(
            environment.request("version", steps), CancellationToken()
        )


async def test_handshake_timeout(environment: Environment) -> None:
    steps = [{"sleep": 5}, {"send": _hello()}]
    request = environment.request("slow", steps, startup_timeout_seconds=0.3)
    with pytest.raises(AgentHandshakeTimeout):
        await environment.driver().run(request, CancellationToken())


async def test_agent_exits_before_completion(environment: Environment) -> None:
    steps = [{"send": _hello()}, {"expect": "host.task.start"}, {"exit": 1}]
    with pytest.raises(AgentExited):
        await environment.driver().run(
            environment.request("early", steps), CancellationToken()
        )


async def test_completion_without_submission(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _completed("task_1", "submission_bogus", "0" * 64)},
        {"exit": 0},
    ]
    with pytest.raises(AgentResultMissing):
        await environment.driver().run(
            environment.request("missing", steps), CancellationToken()
        )


async def test_completion_digest_mismatch(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {"expect": "host.tool.result", "capture": ["result.submissionId"]},
        {"send": _completed("task_1", "{result.submissionId}", "0" * 64)},
        {"exit": 0},
    ]
    with pytest.raises(AgentProtocolError, match="does not match"):
        await environment.driver().run(
            environment.request("mismatch", steps), CancellationToken()
        )


async def test_output_after_completion(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"send": {"type": "agent.progress", "message": "late"}},
        {"exit": 0},
    ]
    with pytest.raises(AgentProtocolError, match="after task completion"):
        await environment.driver().run(
            environment.request("trailing", steps), CancellationToken()
        )


async def test_schema_rejection_then_correction(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit({"candidates": "nope"}, call_id="call_bad")},
        {"expect": "host.tool.result"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"exit": 0},
    ]
    outcome = await environment.driver().run(
        environment.request("retry", steps), CancellationToken()
    )
    assert outcome.schema_rejections == 1
    assert outcome.payload == VALID_PAYLOAD


async def test_conflicting_resubmission_rejected(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {"expect": "host.tool.result"},
        {"send": _submit(DIFFERENT_VALID_PAYLOAD, call_id="call_2")},
        {"exit": 0},
    ]
    with pytest.raises(AgentProtocolError, match="conflicting submission"):
        await environment.driver().run(
            environment.request("conflict", steps), CancellationToken()
        )


async def test_idempotent_resubmission_same_payload(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _submit(VALID_PAYLOAD, call_id="call_retry")},
        {"expect": "host.tool.result"},
        {"send": _completed("task_1")},
        {"exit": 0},
    ]
    outcome = await environment.driver().run(
        environment.request("idempotent", steps), CancellationToken()
    )
    assert outcome.payload == VALID_PAYLOAD


async def test_duplicate_call_id_rejected(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _tool_call("call_1", "get_threat_model", {})},
        {"expect": "host.tool.result"},
        {"send": _tool_call("call_1", "get_threat_model", {})},
        {"exit": 0},
    ]
    with pytest.raises(AgentProtocolError, match="duplicate call id"):
        await environment.driver().run(
            environment.request("dup", steps), CancellationToken()
        )


async def test_unknown_tool_is_denied_and_task_continues(
    environment: Environment,
) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"send": _tool_call("call_evil", "delete_everything", {})},
        {"expect": "host.tool.result"},
        {"send": _submit(VALID_PAYLOAD)},
        {
            "expect": "host.tool.result",
            "capture": ["result.submissionId", "result.sha256"],
        },
        {"send": _completed("task_1")},
        {"exit": 0},
    ]
    outcome = await environment.driver().run(
        environment.request("denied", steps), CancellationToken()
    )
    assert outcome.denied_tool_calls == 1
    assert outcome.payload == VALID_PAYLOAD


async def test_cancellation_during_task(environment: Environment) -> None:
    steps = [
        {"send": _hello()},
        {"expect": "host.task.start"},
        {"expect": "host.task.cancel"},
        {"exit": 0},
    ]
    request = environment.request("cancel", steps)
    cancellation = CancellationToken()
    run = asyncio.create_task(environment.driver().run(request, cancellation))

    for _ in range(200):
        await asyncio.sleep(0.05)
        if "host.task.start" in environment.record_text():
            break
    else:  # pragma: no cover - defensive
        raise AssertionError("agent never received host.task.start")
    cancellation.cancel("user_cancelled")

    with pytest.raises(AgentCancelled, match="user_cancelled"):
        await run
    task = environment.repository.agent_task("task_1")
    assert task is not None
    assert task.error_code == "AGENT_CANCELLED"


async def test_seatbelt_sandboxed_happy_path(environment: Environment) -> None:
    probe_work = environment.tmp_path / "probe-work"
    probe_work.mkdir()
    spec = SandboxSpec(
        snapshot_root=environment.snapshot,
        agent_work=probe_work,
        state_dir=environment.state_dir,
        model_endpoint=("127.0.0.1", 9),
    )
    try:
        select_sandbox(spec, allow_unsandboxed=False)
    except AgentSandboxUnavailable as exc:
        pytest.skip(f"platform sandbox unavailable: {exc}")

    request = environment.request("sandboxed", _happy_steps(), allow_unsandboxed=False)
    outcome = await environment.driver().run(request, CancellationToken())
    assert outcome.payload == VALID_PAYLOAD
    assert environment.record_text()
