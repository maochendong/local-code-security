from __future__ import annotations

import json
import stat
import sys
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tests.support.fake_openai import chat_response

_ENVELOPE_MARKER = "INPUT_ENVELOPE_JSON:\n"


class DeepModelServer:
    """Small dynamic OpenAI-compatible boundary fake for full scan tests."""

    def __init__(
        self,
        *,
        finding: bool = True,
        severity: str = "high",
        prompt_tokens: int = 1,
        block_schema: str | None = None,
        transient_failures: Mapping[str, int] | None = None,
    ) -> None:
        self.finding = finding
        self.severity = severity
        self.prompt_tokens = prompt_tokens
        self.block_schema = block_schema
        self.transient_failures = dict(transient_failures or {})
        self.requests: list[dict[str, Any]] = []
        self.schema_names: list[str] = []
        self.entered = threading.Event()
        self.release = threading.Event()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                if self.path != "/v1/chat/completions":
                    self.send_error(404)
                    return
                length = int(self.headers.get("content-length", "0"))
                request = json.loads(self.rfile.read(length))
                schema_name = str(request["response_format"]["json_schema"]["name"])
                owner.requests.append(request)
                owner.schema_names.append(schema_name)
                remaining_failures = owner.transient_failures.get(schema_name, 0)
                if remaining_failures > 0:
                    owner.transient_failures[schema_name] = remaining_failures - 1
                    content = b'{"error":"transient"}'
                    self.send_response(503)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(content)))
                    self.end_headers()
                    self.wfile.write(content)
                    return
                if owner.block_schema == schema_name:
                    owner.entered.set()
                    owner.release.wait(timeout=15)
                payload = owner._payload(schema_name, request)
                content = json.dumps(
                    chat_response(
                        json.dumps(payload, separators=(",", ":")),
                        usage={
                            "prompt_tokens": owner.prompt_tokens,
                            "completion_tokens": 1,
                        },
                    )
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(content)))
                self.end_headers()
                try:
                    self.wfile.write(content)
                except BrokenPipeError:
                    return

            def log_message(self, _format: str, *_args: object) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/v1"

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self.release.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _payload(self, schema_name: str, request: Mapping[str, Any]) -> Mapping[str, Any]:
        if schema_name == "threat_model_v1":
            return {
                "summary": "HTTP service with a database query",
                "entrypoints": [
                    {
                        "path": "app.py",
                        "symbol": "query",
                        "description": "query endpoint",
                    }
                ],
                "assets": ["database"],
                "trustBoundaries": ["HTTP"],
                "applicableSurfaces": ["injection"],
            }
        if schema_name == "candidate_set_v1":
            return {"candidates": [self._candidate()] if self.finding else []}
        packet = _request_packet(request)
        candidate_ids = [str(item["candidateId"]) for item in packet["candidates"]]
        if schema_name == "validation_set_v1":
            return {
                "validations": [
                    {
                        "candidateId": candidate_id,
                        "disposition": "reportable",
                        "confidence": 0.95,
                        "rationale": "HTTP input reaches SQL execution",
                        "counterevidence": [],
                        "missingEvidence": [],
                    }
                    for candidate_id in candidate_ids
                ]
            }
        if schema_name == "attack_path_set_v1":
            return {
                "attackPaths": [
                    {
                        "candidateId": candidate_id,
                        "decision": "reportable",
                        "reachability": "reachable",
                        "dataflow": ["HTTP query", "SQL execute"],
                        "severity": self.severity,
                        "rationale": "direct unauthenticated flow",
                        "changeConditions": [],
                    }
                    for candidate_id in candidate_ids
                ]
            }
        raise AssertionError(f"unexpected structured schema: {schema_name}")

    @staticmethod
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
            "brokenControl": "query text is concatenated",
            "impact": "database compromise",
            "evidence": [
                {
                    "path": "app.py",
                    "startLine": 1,
                    "endLine": 2,
                    "role": "sink",
                    "symbol": "query",
                    "description": "untrusted value reaches SQL execution",
                }
            ],
        }


@contextmanager
def deep_model_server(**kwargs: Any) -> Iterator[DeepModelServer]:
    try:
        server = DeepModelServer(**kwargs)
    except PermissionError:
        pytest.skip("sandbox forbids binding a loopback test socket")
    server.start()
    try:
        yield server
    finally:
        server.close()


@dataclass(frozen=True, slots=True)
class FakeSemgrepAssets:
    executable: Path
    rules: Path
    invocation_log: Path


def write_fake_semgrep(tmp_path: Path) -> FakeSemgrepAssets:
    executable = tmp_path / "fake-semgrep"
    rules = tmp_path / "semgrep-rules.yml"
    invocation_log = tmp_path / "semgrep-invocations.jsonl"
    rules.write_text("rules: []\n", encoding="utf-8")
    executable.write_text(
        "#!" + sys.executable + "\n"
        "import json, pathlib, sys\n"
        f"log = pathlib.Path({str(invocation_log)!r})\n"
        "with log.open('a', encoding='utf-8') as stream:\n"
        "    stream.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    print('1.99.0')\n"
        "else:\n"
        "    print(json.dumps({'version':'1.99.0','results':[],'errors':[]}))\n",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
    return FakeSemgrepAssets(executable, rules, invocation_log)


def write_config(
    tmp_path: Path,
    *,
    base_url: str,
    semgrep: FakeSemgrepAssets,
    standard_model_calls: int = 16,
    standard_input_tokens: int = 1_000_000,
    deep_model_calls: int = 32,
    deep_input_tokens: int = 2_000_000,
    max_file_bytes: int = 2 * 1024 * 1024,
    max_candidates_per_scan: int = 25,
) -> Path:
    state_dir = tmp_path / "state"
    config = tmp_path / "config.toml"
    config.write_text(
        f"""
state_dir = {json.dumps(str(state_dir))}
selected_model = "local"

[models.local]
base_url = {json.dumps(base_url)}
model = "test-local"
context_window = 131072
working_context = 65536
max_output_tokens = 16384
structured_output = "json_schema"
reasoning_mode = "disabled"
reasoning_request = {{ chat_template_kwargs = {{ enable_thinking = false }} }}
max_schema_retries = 0
tokenizer = {{ type = "conservative", chars_per_token = 3.0, safety_margin = 0.25 }}

[scheduler]
max_active_scans = 1
max_model_requests = 1
per_target_limit = 1
lease_seconds = 30
heartbeat_seconds = 1
poll_seconds = 0.01

[limits.standard]
max_wall_clock_seconds = 3600
max_model_calls = {standard_model_calls}
max_agent_tasks = 16
max_total_input_tokens = {standard_input_tokens}

[limits.deep]
max_wall_clock_seconds = 3600
max_model_calls = {deep_model_calls}
max_agent_tasks = 32
max_total_input_tokens = {deep_input_tokens}

[security]
max_file_bytes = {max_file_bytes}
max_candidates_per_scan = {max_candidates_per_scan}

[deep_scan]
stop_after_no_new = 3
max_discovery_passes = 7
stop_after_consecutive_errors = 2

[semgrep]
command = [{json.dumps(str(semgrep.executable))}]
expected_version = "1.99.0"
required = true
rules_path = {json.dumps(str(semgrep.rules))}
timeout_seconds = 30
max_output_bytes = 1048576
""",
        encoding="utf-8",
    )
    return config


def write_target(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text(
        "def query(value):\n    return db.execute('SELECT ' + value)\n",
        encoding="utf-8",
    )
    return target


def semgrep_invocations(assets: FakeSemgrepAssets) -> list[list[str]]:
    return [
        json.loads(line)
        for line in assets.invocation_log.read_text(encoding="utf-8").splitlines()
    ]


def _request_packet(request: Mapping[str, Any]) -> Mapping[str, Any]:
    messages = request.get("messages")
    if not isinstance(messages, list):
        raise AssertionError("model request lacks messages")
    for message in reversed(messages):
        if not isinstance(message, Mapping):
            continue
        content = message.get("content")
        if not isinstance(content, str) or _ENVELOPE_MARKER not in content:
            continue
        value = json.loads(content.split(_ENVELOPE_MARKER, 1)[1])
        if not isinstance(value, Mapping):
            break
        return value
    raise AssertionError("model request lacks a structured input envelope")
