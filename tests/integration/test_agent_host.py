"""Integration tests for the JSONL agent host driver (design spec §5.2-§5.5)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import sys
import time
from dataclasses import replace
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
from code_security.adapters.model import (
    CancellationToken,
    ConservativeTokenCounter,
    ModelBackendError,
    ModelContextExceeded,
)
from code_security.adapters.sqlite import (
    AgentSubmissionStatus,
    AgentTaskStatus,
    SQLiteScanRepository,
)
from code_security.application.agent_tools import AgentToolset
from code_security.application.candidates import CandidateLedger
from code_security.application.model_budget import BudgetScopeRegistry, ResourceBudgetObserver
from code_security.config import AgentConfig, ModelProfile, TokenizerConfig
from code_security.domain import ResourceBudget, ResourceTracker
from code_security.domain.budget import ResourceCapacityRequest
from code_security.domain.errors import BudgetExceeded
from code_security.domain.models import sha256_text
from code_security.domain.states import ScanPhase
from tests.support.fake_openai import ScriptedResponse, chat_response, fake_openai_server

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
        profile: ModelProfile | None = None,
        model_call_observer: object | None = None,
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
            profile=profile
            or ModelProfile(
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
            model_call_observer=model_call_observer,  # type: ignore[arg-type]
            token_counter=ConservativeTokenCounter(),
        )

    def driver(self, *, max_model_response_bytes: int = 16 * 1024 * 1024) -> AgentHostDriver:
        return AgentHostDriver(
            repository=self.repository,
            scan_root=self.scan_root,
            state_dir=self.state_dir,
            max_model_response_bytes=max_model_response_bytes,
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


async def test_host_injects_model_response_limit_into_agent_environment(
    environment: Environment,
) -> None:
    script = environment.snapshot / "response_limit_probe.py"
    script.write_text(
        """
import json
import os
import sys

def send(value):
    sys.stdout.write(json.dumps(value, separators=(\",\", \":\")) + \"\\n\")
    sys.stdout.flush()

send({
    \"type\": \"agent.hello\",
    \"protocol\": \"code-security-agent-jsonl/v1\",
    \"agent\": {\"name\": \"env-probe\", \"version\": \"1\"},
    \"capabilities\": {\"tools\": True, \"structuredResult\": True},
})
start = json.loads(sys.stdin.readline())
send({
    \"type\": \"agent.progress\",
    \"message\": \"max-response=\" + os.environ[\"CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES\"],
})
send({
    \"type\": \"agent.tool.call\",
    \"callId\": \"submit\",
    \"name\": \"submit_phase_result\",
    \"arguments\": {\"payload\": {\"candidates\": []}},
})
ack = json.loads(sys.stdin.readline())
send({
    \"type\": \"agent.task.completed\",
    \"taskId\": start[\"taskId\"],
    \"submissionId\": ack[\"result\"][\"submissionId\"],
    \"sha256\": ack[\"result\"][\"sha256\"],
})
""".lstrip(),
        encoding="utf-8",
    )
    request = environment.request(
        "response_limit_probe",
        [],
        command=(sys.executable, str(script)),
    )

    outcome = await environment.driver(max_model_response_bytes=2_048).run(
        request,
        CancellationToken(),
    )

    assert outcome.payload == VALID_PAYLOAD
    events = (environment.scan_root / "tasks" / "task_1" / "events.jsonl").read_text(
        encoding="utf-8"
    )
    assert "max-response=2048" in events


def _write_http_agent(
    environment: Environment,
    name: str,
    call_count: int,
    *,
    authorization: str = "proxy",
    requested_model: str | None = None,
    requested_max_tokens: int = 64,
    tolerate_http_error: bool = False,
) -> Path:
    script = environment.snapshot / f"{name}.py"
    model_expression = (
        repr(requested_model)
        if requested_model is not None
        else 'os.environ["CODE_SECURITY_AGENT_MODEL"]'
    )
    authorization_expression = (
        repr("Bearer deliberately-wrong")
        if authorization == "wrong"
        else '("Bearer " + os.environ[os.environ["CODE_SECURITY_AGENT_API_KEY_ENV"]])'
    )
    script.write_text(
        f"""
import json
import os
import sys
import urllib.error
import urllib.request

def send(value):
    sys.stdout.write(json.dumps(value, separators=(\",\", \":\")) + \"\\n\")
    sys.stdout.flush()

send({{
    \"type\": \"agent.hello\",
    \"protocol\": \"code-security-agent-jsonl/v1\",
    \"agent\": {{\"name\": \"http-agent\", \"version\": \"1\"}},
    \"capabilities\": {{\"tools\": True, \"structuredResult\": True}},
}})
start = json.loads(sys.stdin.readline())
for index in range({call_count}):
    payload = json.dumps({{
        \"model\": {model_expression},
        \"messages\": [
            {{\"role\": \"system\", \"content\": \"policy\"}},
            {{\"role\": \"user\", \"content\": \"request-%d\" % index}},
        ],
        \"max_tokens\": {requested_max_tokens},
    }}, separators=(\",\", \":\")).encode(\"utf-8\")
    request = urllib.request.Request(
        os.environ[\"CODE_SECURITY_AGENT_BASE_URL\"] + \"/chat/completions\",
        data=payload,
        headers={{
            \"content-type\": \"application/json\",
            \"authorization\": {authorization_expression},
        }},
        method=\"POST\",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            response.read()
    except urllib.error.HTTPError:
        if not {tolerate_http_error!r}:
            raise
send({{
    \"type\": \"agent.tool.call\",
    \"callId\": \"submit\",
    \"name\": \"submit_phase_result\",
    \"arguments\": {{\"payload\": {{\"candidates\": []}}}},
}})
ack = json.loads(sys.stdin.readline())
send({{
    \"type\": \"agent.task.completed\",
    \"taskId\": start[\"taskId\"],
    \"submissionId\": ack[\"result\"][\"submissionId\"],
    \"sha256\": ack[\"result\"][\"sha256\"],
}})
""".lstrip(),
        encoding="utf-8",
    )
    return script


class _RecordingModelObserver:
    def __init__(self) -> None:
        self.started_estimates: list[int] = []
        self.finished_usage: list[tuple[int | None, int | None, bool]] = []
        self.abandoned_count = 0

    def started(self, estimated_input_tokens: int) -> object:
        self.started_estimates.append(estimated_input_tokens)
        return len(self.started_estimates)

    def finished(self, reservation: object, usage: object) -> None:
        del reservation
        self.finished_usage.append(
            (usage.input_tokens, usage.output_tokens, usage.available)  # type: ignore[attr-defined]
        )

    def abandoned(self, reservation: object) -> None:
        del reservation
        self.abandoned_count += 1


async def test_model_proxy_accounts_each_agent_http_call(
    environment: Environment,
) -> None:
    observer = _RecordingModelObserver()
    script = _write_http_agent(environment, "two_model_calls", 2)
    responses = [
        ScriptedResponse(
            200,
            chat_response(
                '{"action":"tool"}',
                usage={"prompt_tokens": 11, "completion_tokens": 2},
            ),
        ),
        ScriptedResponse(
            200,
            chat_response(
                '{"action":"submit"}',
                usage={"prompt_tokens": 17, "completion_tokens": 3},
            ),
        ),
    ]
    with fake_openai_server(responses) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            "two_model_calls",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=observer,
        )
        outcome = await environment.driver().run(request, CancellationToken())

    assert outcome.payload == VALID_PAYLOAD
    assert outcome.request_count == 2
    assert outcome.measured_input_tokens == 28
    assert outcome.measured_output_tokens == 5
    assert outcome.usage_unavailable_count == 0
    assert len(server.requests) == 2
    assert len(observer.started_estimates) == 2
    assert all(estimate > 0 for estimate in observer.started_estimates)
    assert observer.finished_usage == [(11, 2, True), (17, 3, True)]
    assert observer.abandoned_count == 0


async def test_model_proxy_stops_before_forwarding_call_over_scan_budget(
    environment: Environment,
) -> None:
    tracker = ResourceTracker(
        ResourceBudget(
            max_wall_clock_seconds=60,
            max_model_calls=1,
            max_agent_tasks=10,
            max_total_input_tokens=1_000_000,
        )
    )
    script = _write_http_agent(environment, "budgeted_model_calls", 2)
    responses = [
        ScriptedResponse(
            200,
            chat_response(
                '{"action":"tool"}',
                usage={"prompt_tokens": 11, "completion_tokens": 2},
            ),
        )
    ]
    with fake_openai_server(responses) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            "budgeted_model_calls",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=ResourceBudgetObserver(tracker),
        )
        with pytest.raises(BudgetExceeded):
            await environment.driver().run(request, CancellationToken())

    assert len(server.requests) == 1
    usage = tracker.snapshot()
    assert usage.model_calls == 1
    assert usage.pending_model_calls == 0


async def test_model_proxy_stops_before_forwarding_call_over_per_task_cap(
    environment: Environment,
) -> None:
    observer = _RecordingModelObserver()
    script = _write_http_agent(environment, "per_task_capped_model_calls", 2)
    responses = [
        ScriptedResponse(
            200,
            chat_response(
                '{"action":"tool"}',
                usage={"prompt_tokens": 11, "completion_tokens": 2},
            ),
        )
    ]
    with fake_openai_server(responses) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            "per_task_capped_model_calls",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=observer,
            max_model_calls_per_task=1,
        )
        with pytest.raises(BudgetExceeded) as exhausted:
            await environment.driver().run(request, CancellationToken())

    assert exhausted.value.dimensions == ("model_calls",)
    assert len(server.requests) == 1
    assert len(observer.started_estimates) == 1


async def test_reference_agent_uses_tool_then_submit_for_finality_task(
    environment: Environment,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable = Path(__file__).resolve().parents[2] / ".venv/bin/code-security-agent-jsonl"
    if not executable.is_file():
        pytest.skip("reference Agent console entry point is not installed")
    # Editable-source tests run outside an installed wheel. Force the explicit
    # allow-unsandboxed fallback so the real entry point can import its package.
    monkeypatch.setattr(
        "code_security.adapters.agent_sandbox.platform.system",
        lambda: "TestWithoutPlatformSandbox",
    )
    lease = environment.lease
    assert lease is not None
    now = time.time()
    assert environment.repository.promote_phase(
        scan_id=environment.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.DISCOVERY,
        requested_phase=ScanPhase.CANONICALIZATION,
        now=now,
    )
    assert environment.repository.promote_phase(
        scan_id=environment.scan_id,
        lease_id=lease.lease_id,
        generation=lease.generation,
        expected_phase=ScanPhase.CANONICALIZATION,
        requested_phase=ScanPhase.VALIDATION,
        now=now + 1,
    )
    candidate_id = "candidate-finality-1"
    responses = [
        ScriptedResponse(
            200,
            chat_response(
                json.dumps(
                    {
                        "action": "tool",
                        "name": "list_review_items",
                        "arguments": {},
                    }
                ),
                usage={"prompt_tokens": 11, "completion_tokens": 2},
            ),
        ),
        ScriptedResponse(
            200,
            chat_response(
                json.dumps(
                    {
                        "action": "submit",
                        "payload": {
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
                    }
                ),
                usage={"prompt_tokens": 17, "completion_tokens": 3},
            ),
        ),
    ]
    tracker = ResourceTracker(ResourceBudget(60, 2, 1, 200_000))
    scopes = BudgetScopeRegistry(tracker)
    scopes.reserve(
        "controls-and-finality",
        ResourceCapacityRequest(
            model_calls=2,
            agent_tasks=0,
            estimated_input_tokens=200_000,
        ),
    )
    with fake_openai_server(responses) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        base_request = environment.request(
            "reference_finality",
            [],
            command=(str(executable),),
            profile=profile,
            model_call_observer=scopes.observer_for("controls-and-finality"),
            max_model_calls_per_task=8,
        )
        request = replace(
            base_request,
            phase=ScanPhase.VALIDATION,
            result_schema="validation-set-v1",
            task_input={
                "dataClassification": "untrusted_repository_data",
                "candidates": [{"candidateId": candidate_id}],
            },
        )
        outcome = await environment.driver().run(request, CancellationToken())

    scopes.release("controls-and-finality")

    assert outcome.payload["validations"][0]["candidateId"] == candidate_id
    assert outcome.request_count == 2
    assert len(server.requests) == 2
    assert tracker.snapshot().model_calls == 2


async def test_model_proxy_forwards_upstream_error_with_unavailable_accounting(
    environment: Environment,
) -> None:
    observer = _RecordingModelObserver()
    script = _write_http_agent(
        environment,
        "upstream_error",
        1,
        tolerate_http_error=True,
    )
    with fake_openai_server(
        [ScriptedResponse(503, {"error": "provider unavailable"})]
    ) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            "upstream_error",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=observer,
        )
        outcome = await environment.driver().run(request, CancellationToken())

    assert outcome.request_count == 1
    assert outcome.measured_input_tokens == 0
    assert outcome.measured_output_tokens == 0
    assert outcome.usage_unavailable_count == 1
    assert len(server.requests) == 1
    assert len(observer.started_estimates) == 1
    assert observer.finished_usage == []
    assert observer.abandoned_count == 1


async def test_model_proxy_rejects_oversized_request_before_forwarding(
    environment: Environment,
) -> None:
    observer = _RecordingModelObserver()
    script = _write_http_agent(
        environment,
        "oversized_request",
        1,
        tolerate_http_error=True,
    )
    with fake_openai_server([]) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            "oversized_request",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=observer,
        )
        with pytest.raises(ModelContextExceeded, match="max_response_bytes"):
            await environment.driver(max_model_response_bytes=64).run(
                request,
                CancellationToken(),
            )

    assert server.requests == []
    assert observer.started_estimates == []


async def test_model_proxy_bounds_upstream_response_without_leaking_body(
    environment: Environment,
) -> None:
    observer = _RecordingModelObserver()
    script = _write_http_agent(environment, "oversized_upstream_response", 1)
    secret = "provider-secret-body-" + ("x" * 1_024)
    with fake_openai_server([ScriptedResponse(200, secret.encode())]) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            "oversized_upstream_response",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=observer,
        )
        with pytest.raises(ModelBackendError) as captured:
            await environment.driver(max_model_response_bytes=512).run(
                request,
                CancellationToken(),
            )

    assert "exceeded max_response_bytes" in str(captured.value)
    assert secret not in str(captured.value)
    assert len(server.requests) == 1
    assert len(observer.started_estimates) == 1
    assert observer.finished_usage == []
    assert observer.abandoned_count == 1


async def test_model_proxy_rejects_full_request_context_before_forwarding(
    environment: Environment,
) -> None:
    script = _write_http_agent(environment, "oversized_context", 1)
    with fake_openai_server([]) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            working_context=65,
            max_output_tokens=64,
        )
        request = environment.request(
            "oversized_context",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
        )
        with pytest.raises(ModelContextExceeded):
            await environment.driver().run(request, CancellationToken())

    assert server.requests == []


async def test_model_proxy_rejects_wrong_bearer_without_counting_or_forwarding(
    environment: Environment,
) -> None:
    observer = _RecordingModelObserver()
    script = _write_http_agent(
        environment,
        "wrong_proxy_bearer",
        1,
        authorization="wrong",
        tolerate_http_error=True,
    )
    with fake_openai_server([]) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            "wrong_proxy_bearer",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=observer,
        )
        outcome = await environment.driver().run(request, CancellationToken())

    assert outcome.payload == VALID_PAYLOAD
    assert outcome.request_count == 0
    assert outcome.measured_input_tokens == 0
    assert outcome.measured_output_tokens == 0
    assert outcome.usage_unavailable_count == 0
    assert server.requests == []
    assert observer.started_estimates == []


@pytest.mark.parametrize(
    ("requested_model", "requested_max_tokens"),
    [("different-model", 64), (None, 65)],
)
async def test_model_proxy_rejects_execution_profile_tampering_before_forwarding(
    environment: Environment,
    requested_model: str | None,
    requested_max_tokens: int,
) -> None:
    observer = _RecordingModelObserver()
    script = _write_http_agent(
        environment,
        f"tampered_profile_{requested_max_tokens}",
        1,
        requested_model=requested_model,
        requested_max_tokens=requested_max_tokens,
    )
    with fake_openai_server([]) as server:
        profile = ModelProfile(
            name="proxy-model",
            base_url=server.base_url,
            model="proxy-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            max_output_tokens=64,
        )
        request = environment.request(
            f"tampered_profile_{requested_max_tokens}",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
            model_call_observer=observer,
        )
        with pytest.raises(ModelBackendError, match="fixed execution profile"):
            await environment.driver().run(request, CancellationToken())

    assert server.requests == []
    assert observer.started_estimates == []


async def test_agent_environment_cannot_read_real_provider_secret(
    environment: Environment,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_secret = "real-provider-secret-must-stay-host-side"
    monkeypatch.setenv("REAL_MODEL_SECRET", real_secret)
    script = environment.snapshot / "provider_secret_probe.py"
    script.write_text(
        """
import json
import os
import sys

def send(value):
    sys.stdout.write(json.dumps(value, separators=(\",\", \":\")) + \"\\n\")
    sys.stdout.flush()

send({
    \"type\": \"agent.hello\",
    \"protocol\": \"code-security-agent-jsonl/v1\",
    \"agent\": {\"name\": \"secret-probe\", \"version\": \"1\"},
    \"capabilities\": {\"tools\": True, \"structuredResult\": True},
})
start = json.loads(sys.stdin.readline())
proxy_key_name = os.environ[\"CODE_SECURITY_AGENT_API_KEY_ENV\"]
send({
    \"type\": \"agent.progress\",
    \"message\": (
        \"real-secret-visible=\" + str(\"REAL_MODEL_SECRET\" in os.environ)
        + \";proxy-token-present=\" + str(bool(os.environ.get(proxy_key_name)))
    ),
})
send({
    \"type\": \"agent.tool.call\",
    \"callId\": \"submit\",
    \"name\": \"submit_phase_result\",
    \"arguments\": {\"payload\": {\"candidates\": []}},
})
ack = json.loads(sys.stdin.readline())
send({
    \"type\": \"agent.task.completed\",
    \"taskId\": start[\"taskId\"],
    \"submissionId\": ack[\"result\"][\"submissionId\"],
    \"sha256\": ack[\"result\"][\"sha256\"],
})
""".lstrip(),
        encoding="utf-8",
    )
    profile = ModelProfile(
        name="secret-model",
        base_url="http://127.0.0.1:9/v1",
        model="secret-model",
        tokenizer=TokenizerConfig(kind="conservative"),
        api_key_env="REAL_MODEL_SECRET",
    )
    request = environment.request(
        "provider_secret_probe",
        [],
        command=(sys.executable, str(script)),
        profile=profile,
    )

    outcome = await environment.driver().run(request, CancellationToken())

    assert outcome.request_count == 0
    events = (environment.scan_root / "tasks" / "task_1" / "events.jsonl").read_text(
        encoding="utf-8"
    )
    assert "real-secret-visible=False;proxy-token-present=True" in events
    assert real_secret not in events


async def test_model_proxy_replaces_incoming_bearer_with_provider_credential(
    environment: Environment,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider_secret = "host-only-provider-credential"
    monkeypatch.setenv("REAL_MODEL_SECRET", provider_secret)
    script = _write_http_agent(environment, "credential_relay", 1)
    with fake_openai_server(
        [
            ScriptedResponse(
                200,
                chat_response(
                    '{"action":"submit"}',
                    usage={"prompt_tokens": 1, "completion_tokens": 1},
                ),
            )
        ]
    ) as server:
        profile = ModelProfile(
            name="secret-model",
            base_url=server.base_url,
            model="secret-model",
            tokenizer=TokenizerConfig(kind="conservative"),
            api_key_env="REAL_MODEL_SECRET",
            max_output_tokens=64,
        )
        request = environment.request(
            "credential_relay",
            [],
            command=(sys.executable, str(script)),
            profile=profile,
        )
        outcome = await environment.driver().run(request, CancellationToken())

    assert outcome.request_count == 1
    assert server.request_headers[0]["authorization"] == f"Bearer {provider_secret}"


def _write_process_tree_agent(environment: Environment, name: str, mode: str) -> Path:
    script = environment.snapshot / f"{name}.py"
    script.write_text(
        f"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

def send(value):
    sys.stdout.write(json.dumps(value, separators=(\",\", \":\")) + \"\\n\")
    sys.stdout.flush()

send({{
    \"type\": \"agent.hello\",
    \"protocol\": \"code-security-agent-jsonl/v1\",
    \"agent\": {{\"name\": \"tree-agent\", \"version\": \"1\"}},
    \"capabilities\": {{\"tools\": True, \"structuredResult\": True}},
}})
sys.stdin.readline()
ready = Path(os.environ[\"HOME\"]).joinpath(\"child.ready\")
child = subprocess.Popen([
    sys.executable,
    \"-c\",
    (
        \"import pathlib,signal,sys,time; \"
        \"signal.signal(signal.SIGTERM, signal.SIG_IGN); \"
        \"pathlib.Path(sys.argv[1]).write_text('ready', encoding='utf-8'); \"
        \"time.sleep(60)\"
    ),
    str(ready),
])
for _ in range(500):
    if ready.is_file():
        break
    time.sleep(0.01)
else:
    raise RuntimeError(\"child did not become ready\")
Path(os.environ[\"HOME\"]).joinpath(\"child.pid\").write_text(str(child.pid), encoding=\"utf-8\")
if {mode!r} == \"parent_exit\":
    raise SystemExit(7)
while True:
    time.sleep(1)
""".lstrip(),
        encoding="utf-8",
    )
    return script


def _process_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def _wait_for_child_pid(environment: Environment) -> int:
    path = environment.scan_root / "tasks" / "task_1" / "agent-work" / "child.pid"
    for _ in range(200):
        if path.is_file():
            return int(path.read_text(encoding="utf-8"))
        await asyncio.sleep(0.01)
    raise AssertionError("agent child PID was not recorded")


async def _assert_process_gone(pid: int) -> None:
    for _ in range(200):
        if not _process_exists(pid):
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"agent descendant process {pid} survived host cleanup")


@pytest.mark.skipif(os.name != "posix", reason="POSIX process-group contract")
async def test_parent_exit_with_inherited_pipe_kills_descendant_group(
    environment: Environment,
) -> None:
    script = _write_process_tree_agent(environment, "parent_exit_tree", "parent_exit")
    request = environment.request(
        "parent_exit_tree",
        [],
        command=(sys.executable, str(script)),
        task_timeout_seconds=10.0,
    )
    child_pid: int | None = None
    run = asyncio.create_task(environment.driver().run(request, CancellationToken()))
    try:
        child_pid = await _wait_for_child_pid(environment)
        with pytest.raises(AgentExited, match="agent process exited with status 7"):
            await asyncio.wait_for(run, timeout=5.0)
        await _assert_process_gone(child_pid)
    finally:
        if child_pid is not None and _process_exists(child_pid):
            os.kill(child_pid, signal.SIGKILL)


@pytest.mark.skipif(os.name != "posix", reason="POSIX process-group contract")
async def test_cancellation_kills_descendant_that_ignores_sigterm(
    environment: Environment,
) -> None:
    script = _write_process_tree_agent(environment, "cancel_tree", "wait")
    request = environment.request(
        "cancel_tree",
        [],
        command=(sys.executable, str(script)),
        cancel_grace_seconds=0.05,
    )
    cancellation = CancellationToken()
    child_pid: int | None = None
    run = asyncio.create_task(environment.driver().run(request, cancellation))
    try:
        child_pid = await _wait_for_child_pid(environment)
        cancellation.cancel("tree_cancelled")
        with pytest.raises(AgentCancelled, match="tree_cancelled"):
            await asyncio.wait_for(run, timeout=5.0)
        await _assert_process_gone(child_pid)
    finally:
        if child_pid is not None and _process_exists(child_pid):
            os.kill(child_pid, signal.SIGKILL)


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
