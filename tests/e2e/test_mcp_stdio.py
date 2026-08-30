from __future__ import annotations

import asyncio
import json
import os
import selectors
import subprocess
import sys
import time
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters, stdio_client

from code_security.adapters.inventory import resolve_target_identity
from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.domain import ScanStatus

pytestmark = pytest.mark.e2e


def _config(tmp_path: Path, allowed_root: Path) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(
        f'''\
state_dir = "{tmp_path / "state"}"
selected_model = "local"

[models.local]
base_url = "http://127.0.0.1:9/v1"
model = "test-local"
context_window = 131072
working_context = 65536
max_output_tokens = 16384
structured_output = "json_schema"
reasoning_mode = "disabled"
reasoning_request = {{ chat_template_kwargs = {{ enable_thinking = false }} }}
tokenizer = {{ type = "conservative", chars_per_token = 3.0, safety_margin = 0.25 }}

[scheduler]
max_active_scans = 1
max_model_requests = 1
per_target_limit = 1
lease_seconds = 30
heartbeat_seconds = 5
poll_seconds = 0.01

[semgrep]
command = ["definitely-missing-semgrep"]
expected_version = "1.170.0"
required = true

[mcp]
allowed_repository_roots = ["{allowed_root}"]
max_wait_timeout_ms = 30000
event_page_limit = 8
''',
        encoding="utf-8",
    )
    return path


def _occupy_global_slot(repository: SQLiteScanRepository, target: Path) -> None:
    identity = resolve_target_identity(target)
    now = time.time()
    repository.submit(
        scan_id="external-running",
        executor_affinity_digest="f" * 64,
        target_id=identity.target_id,
        target_path=str(identity.root),
        output_dir=str(repository.database_path.parent / "external-running"),
        recipe={},
        resource_budget={},
        requested_by="other",
        submission_session_id="other-session",
        now=now,
    )
    assert (
        repository.claim_next(
            executor_id="other-executor",
            executor_affinity_digest="f" * 64,
            lease_id="other-lease",
            now=now,
            lease_ttl_seconds=300,
        )
        is not None
    )


def _send(process: subprocess.Popen[str], message: dict[str, object]) -> None:
    assert process.stdin is not None
    process.stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
    process.stdin.flush()


def _receive(process: subprocess.Popen[str]) -> dict[str, object]:
    assert process.stdout is not None
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(timeout=5):
            raise AssertionError("timed out waiting for MCP wire response")
    line = process.stdout.readline()
    assert line
    value = json.loads(line)
    assert isinstance(value, dict)
    return value


@pytest.mark.asyncio
async def test_official_stdio_session_supports_concurrent_wait_cancel_and_eof_cleanup(
    tmp_path: Path,
) -> None:
    allowed = tmp_path / "allowed"
    target = allowed / "repo"
    target.mkdir(parents=True)
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")
    config = _config(tmp_path, allowed)
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _occupy_global_slot(repository, target)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "code_security", "--config", str(config), "mcp"],
        env=environment,
        cwd=Path(__file__).resolve().parents[2],
    )
    interrupted_scan_id = ""
    with (tmp_path / "mcp.stderr").open("w+", encoding="utf-8") as errlog:
        async with stdio_client(parameters, errlog=errlog) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=5) as session:
                await session.initialize()
                listed = await session.list_tools()
                assert [tool.name for tool in listed.tools] == [
                    "security_scan_start",
                    "security_scan_status",
                    "security_scan_wait",
                    "security_scan_cancel",
                    "security_scan_result",
                    "security_finding_get",
                ]
                started = await session.call_tool(
                    "security_scan_start", {"repository": str(target)}
                )
                scan_id = str(started.structured_content["scanId"])
                waiting = asyncio.create_task(
                    session.call_tool(
                        "security_scan_wait",
                        {"scanId": scan_id, "afterSeq": 1, "timeoutMs": 5_000},
                        read_timeout_seconds=6,
                    )
                )
                await asyncio.sleep(0.05)
                cancelled = await session.call_tool(
                    "security_scan_cancel",
                    {"scanId": scan_id, "idempotencyKey": "cancel-once"},
                )
                waited = await waiting
                assert cancelled.structured_content["cancelOutcome"] == "cancelled_queued"
                assert waited.structured_content["terminal"]
                assert waited.structured_content["hasMore"] is False
                assert waited.structured_content["events"][-1]["type"] == "scan.cancelled"

                pending = await session.call_tool(
                    "security_scan_start", {"repository": str(target)}
                )
                interrupted_scan_id = str(pending.structured_content["scanId"])

    assert repository.get_scan(interrupted_scan_id).status is ScanStatus.INTERRUPTED
    assert repository.get_scan("external-running").status is ScanStatus.RUNNING


@pytest.mark.skipif(os.name != "posix", reason="SIGTERM lifecycle is POSIX-specific")
def test_sigterm_interrupts_session_owned_queue_and_emits_only_json_wire(
    tmp_path: Path,
) -> None:
    allowed = tmp_path / "allowed"
    target = allowed / "repo"
    target.mkdir(parents=True)
    config = _config(tmp_path, allowed)
    repository = SQLiteScanRepository(tmp_path / "state" / "ledger.sqlite3")
    repository.initialize(now=time.time())
    _occupy_global_slot(repository, target)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    process = subprocess.Popen(
        [sys.executable, "-m", "code_security", "--config", str(config), "mcp"],
        cwd=Path(__file__).resolve().parents[2],
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                },
            },
        )
        initialized = _receive(process)
        assert initialized["id"] == 1
        _send(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "security_scan_start",
                    "arguments": {"repository": str(target)},
                },
            },
        )
        started = _receive(process)
        assert started["id"] == 2
        result = started["result"]
        assert isinstance(result, dict)
        structured = result["structuredContent"]
        assert isinstance(structured, dict)
        scan_id = str(structured["scanId"])

        process.terminate()
        stdout, _stderr = process.communicate(timeout=5)

        assert process.returncode == 0
        assert all(isinstance(json.loads(line), dict) for line in stdout.splitlines())
        assert repository.get_scan(scan_id).status is ScanStatus.INTERRUPTED
        assert repository.get_scan("external-running").status is ScanStatus.RUNNING
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)
