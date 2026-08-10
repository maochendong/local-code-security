from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.e2e


def _config(tmp_path: Path) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
state_dir = "{tmp_path / 'state'}"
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

[semgrep]
command = ["definitely-missing-semgrep"]
expected_version = "1.170.0"
required = true
""",
        encoding="utf-8",
    )
    return path


def _run(config: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    return subprocess.run(
        [sys.executable, "-m", "code_security", "--config", str(config), *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
        timeout=20,
    )


def test_foreground_cli_returns_partial_and_cross_process_show_reads_sealed_refs(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path)
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")

    scan = _run(config, "scan", str(target))

    assert scan.returncode == 2
    lines = [json.loads(line) for line in scan.stdout.splitlines()]
    scan_id = lines[0]["scanId"]
    assert lines[0]["status"] == "queued"
    assert lines[1]["status"] == "completed_partial"
    assert lines[1]["terminalReason"] == "SEMGREP_UNAVAILABLE"
    assert len(lines[1]["artifacts"]) == 5

    status = _run(config, "scans", "status", scan_id)
    shown = _run(config, "scans", "show", scan_id)
    assert status.returncode == 0
    assert json.loads(status.stdout)["status"] == "completed_partial"
    assert shown.returncode == 0
    assert len(json.loads(shown.stdout)["artifacts"]) == 5


@pytest.mark.parametrize("arguments", [("mcp",), ("scan", ".", "--mode", "deep")])
def test_m1_unavailable_surfaces_use_stable_error_and_exit_two(
    tmp_path: Path, arguments: tuple[str, ...]
) -> None:
    result = _run(_config(tmp_path), *arguments)

    assert result.returncode == 2
    assert json.loads(result.stderr)["error"]["code"] == "FEATURE_NOT_AVAILABLE"
