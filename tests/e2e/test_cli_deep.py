from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.support.deep_harness import (
    deep_model_server,
    write_config,
    write_fake_semgrep,
    write_target,
)

pytestmark = pytest.mark.e2e


def _environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    environment["NO_PROXY"] = "127.0.0.1,localhost,::1"
    return environment


def _run(config: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "code_security", "--config", str(config), *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=_environment(),
        timeout=60,
    )


def _stdout_values(result: subprocess.CompletedProcess[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in result.stdout.splitlines()]


def _manifest(tmp_path: Path, values: list[dict[str, Any]]) -> dict[str, Any]:
    reference = next(
        item for item in values[-1]["artifacts"] if item["kind"] == "manifest"
    )
    return json.loads(
        (
            tmp_path
            / "state"
            / "scans"
            / values[0]["scanId"]
            / reference["path"]
        ).read_text(encoding="utf-8")
    )


def test_deep_cli_completed_uses_deep_limits_and_seals_manifest(tmp_path: Path) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False) as server:
        config = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            standard_model_calls=1,
            deep_model_calls=8,
        )

        result = _run(config, "scan", str(target), "--mode", "deep")

    assert result.returncode == 0
    values = _stdout_values(result)
    assert [item["status"] for item in values] == ["queued", "completed"]
    manifest = _manifest(tmp_path, values)
    assert manifest["mode"] == "deep"
    assert manifest["recipe"]["discovery"]["stopReason"] == "saturated"
    assert len(manifest["recipe"]["discovery"]["passes"]) == 7
    assert server.schema_names == [
        "threat_model_v1",
        *("candidate_set_v1" for _ in range(7)),
    ]


def test_deep_cli_finding_threshold_returns_exit_one(tmp_path: Path) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=True, severity="high") as server:
        config = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            deep_model_calls=10,
        )

        result = _run(
            config,
            "scan",
            str(target),
            "--mode",
            "deep",
            "--fail-on-severity",
            "high",
        )

    assert result.returncode == 1
    values = _stdout_values(result)
    assert values[-1]["status"] == "completed"
    assert _manifest(tmp_path, values)["mode"] == "deep"


def test_deep_cli_budget_stop_returns_partial_exit_two(tmp_path: Path) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False) as server:
        config = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            deep_model_calls=2,
        )

        result = _run(config, "scan", str(target), "--mode", "deep")

    assert result.returncode == 2
    values = _stdout_values(result)
    assert values[-1]["status"] == "completed_partial"
    assert values[-1]["terminalReason"] == "deep_discovery_budget_exhausted"
    discovery = _manifest(tmp_path, values)["recipe"]["discovery"]
    assert discovery["stopReason"] == "budget_exhausted"
    assert [item["status"] for item in discovery["passes"]] == [
        "completed",
        "budget_stopped",
    ]


def test_standard_cli_entry_remains_one_discovery_pass(tmp_path: Path) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False) as server:
        config = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            standard_model_calls=2,
            deep_model_calls=1,
        )

        result = _run(config, "scan", str(target))

    assert result.returncode == 0
    values = _stdout_values(result)
    manifest = _manifest(tmp_path, values)
    assert manifest["mode"] == "standard"
    assert len(manifest["recipe"]["discovery"]["passes"]) == 1
    assert server.schema_names == ["threat_model_v1", "candidate_set_v1"]


@pytest.mark.skipif(sys.platform == "win32", reason="SIGINT process semantics are POSIX-only")
def test_deep_cli_sigint_returns_cancel_exit_130(tmp_path: Path) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False, block_schema="threat_model_v1") as server:
        config = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            deep_model_calls=8,
        )
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "code_security",
                "--config",
                str(config),
                "scan",
                str(target),
                "--mode",
                "deep",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_environment(),
        )
        try:
            assert server.entered.wait(timeout=10)
            process.send_signal(signal.SIGINT)
            stdout, stderr = process.communicate(timeout=20)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    assert process.returncode == 130
    queued = json.loads(stdout.splitlines()[0])
    assert queued["status"] == "queued"
    assert json.loads(stderr.splitlines()[-1])["error"]["code"] == "USER_CANCELLED"
    status = _run(config, "scans", "status", queued["scanId"])
    assert status.returncode == 0
    assert json.loads(status.stdout)["status"] == "cancelled"
