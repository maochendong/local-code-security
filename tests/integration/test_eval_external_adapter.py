from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from code_security.evaluation.external_adapter import (
    ExternalAdapterConfig,
    ExternalAdapterProtocolError,
    ExternalJsonAdapter,
)

pytestmark = pytest.mark.integration


def _adapter_script(
    path: Path,
    *,
    extra_line: bool = False,
    stderr_bytes: int = 0,
    sleep_seconds: float = 0,
    spawn_child: bool = False,
) -> None:
    path.write_text(
        "\n".join(
            (
                "import json, os, subprocess, sys, time",
                "request = json.loads(sys.stdin.readline())",
                "assert sys.stdin.read() == ''",
                "assert 'gold' not in json.dumps(request['task']).lower()",
                "assert os.environ.get('PATH')",
                "assert os.environ.get('EVAL_ALLOWED_MARKER') == 'visible'",
                "assert 'EVAL_SECRET_MARKER' not in os.environ",
                f"sys.stderr.write('x' * {stderr_bytes})",
                "sys.stderr.flush()",
                (
                    "subprocess.Popen([sys.executable, '-c', "
                    "'import time; time.sleep(10)'])"
                    if spawn_child
                    else ""
                ),
                f"time.sleep({sleep_seconds!r})",
                "response = {",
                "  'protocolVersion': 'code-security-eval-adapter/v1',",
                "  'type': 'eval.result',",
                "  'requestId': request['requestId'],",
                "  'status': 'completed',",
                "  'predictions': {'schemaVersion': 'prediction-v1'},",
                "  'candidateSet': None,",
                "  'policy': None,",
                "  'telemetry': {",
                "    'schemaAttempts': 1,",
                "    'firstSchemaSuccess': True,",
                "    'truncated': False,",
                "  },",
                "}",
                "sys.stdout.write(json.dumps(response) + '\\n')",
                "sys.stdout.flush()",
                "sys.stdout.write('extra\\n')" if extra_line else "",
            )
        ),
        encoding="utf-8",
    )


def _config(tmp_path: Path, script: Path, **changes: object) -> ExternalAdapterConfig:
    value: dict[str, object] = {
        "schemaVersion": "eval-external-adapter-config-v1",
        "command": [sys.executable, str(script)],
        "cwd": ".",
        "envAllowlist": ["EVAL_ALLOWED_MARKER"],
        "timeoutSeconds": 5,
        "maxResponseBytes": 65_536,
        "maxStderrBytes": 1_024,
    }
    value.update(changes)
    return ExternalAdapterConfig.from_mapping(value, base_dir=tmp_path)


def _invoke(adapter: ExternalJsonAdapter) -> object:
    return adapter.invoke(
        kind="core",
        run={
            "bundleKind": "candidate",
            "benchmarkProtocolId": "a" * 64,
            "track": "model-capability-core",
            "mode": "core",
            "phase": "discovery",
            "backend": "structured-model",
            "protocolInputs": {"gold": "b" * 64},
            "runtime": {"adapter": "test"},
        },
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )


def test_external_adapter_uses_command_array_safe_cwd_and_allowlisted_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")
    monkeypatch.setenv("EVAL_SECRET_MARKER", "must-not-leak")

    response = _invoke(ExternalJsonAdapter(_config(tmp_path, script)))

    assert response.status == "completed"
    assert response.predictions == {"schemaVersion": "prediction-v1"}
    assert response.telemetry.status == "completed"


@pytest.mark.parametrize(
    ("script_options", "config_options", "message"),
    (
        ({"extra_line": True}, {}, "exactly one"),
        ({"stderr_bytes": 2_000}, {"maxStderrBytes": 128}, "stderr"),
    ),
)
def test_external_adapter_rejects_extra_stdout_lines_and_bounded_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script_options: dict[str, object],
    config_options: dict[str, object],
    message: str,
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script, **script_options)  # type: ignore[arg-type]
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    with pytest.raises(ExternalAdapterProtocolError, match=message):
        _invoke(ExternalJsonAdapter(_config(tmp_path, script, **config_options)))


def test_external_adapter_config_cannot_embed_environment_secret_values(
    tmp_path: Path,
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)

    with pytest.raises(ExternalAdapterProtocolError, match="unknown fields"):
        ExternalAdapterConfig.from_mapping(
            {
                "schemaVersion": "eval-external-adapter-config-v1",
                "command": [sys.executable, str(script)],
                "cwd": ".",
                "envAllowlist": [],
                "env": {"API_KEY": "secret"},
                "timeoutSeconds": 5,
                "maxResponseBytes": 65_536,
                "maxStderrBytes": 1_024,
            },
            base_dir=tmp_path,
        )


def test_external_adapter_config_rejects_symlink_in_relative_cwd(
    tmp_path: Path,
) -> None:
    real = tmp_path / "real"
    work = real / "work"
    work.mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)

    with pytest.raises(ExternalAdapterProtocolError, match="symlink"):
        ExternalAdapterConfig.from_mapping(
            {
                "schemaVersion": "eval-external-adapter-config-v1",
                "command": [sys.executable, "adapter.py"],
                "cwd": "link/work",
                "envAllowlist": [],
                "timeoutSeconds": 5,
                "maxResponseBytes": 65_536,
                "maxStderrBytes": 1_024,
            },
            base_dir=tmp_path,
        )


def test_external_adapter_kills_immediately_when_stderr_overflows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script, stderr_bytes=2_000, sleep_seconds=2)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    started = time.monotonic()
    with pytest.raises(ExternalAdapterProtocolError, match="stderr"):
        _invoke(
            ExternalJsonAdapter(
                _config(tmp_path, script, maxStderrBytes=128, timeoutSeconds=5)
            )
        )

    assert time.monotonic() - started < 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process-group contract")
def test_external_adapter_timeout_kills_descendants_inheriting_pipes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script, sleep_seconds=10, spawn_child=True)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    started = time.monotonic()
    with pytest.raises(TimeoutError, match="timed out"):
        _invoke(
            ExternalJsonAdapter(
                _config(tmp_path, script, timeoutSeconds=0.2)
            )
        )

    assert time.monotonic() - started < 2


def test_external_adapter_timeout_applies_while_adapter_refuses_to_read_stdin(
    tmp_path: Path,
) -> None:
    script = tmp_path / "adapter.py"
    script.write_text("import time\ntime.sleep(2)\n", encoding="utf-8")
    adapter = ExternalJsonAdapter(
        _config(
            tmp_path,
            script,
            envAllowlist=[],
            timeoutSeconds=0.2,
            maxResponseBytes=65_536,
        )
    )

    started = time.monotonic()
    with pytest.raises(TimeoutError, match="timed out"):
        adapter.invoke(
            kind="core",
            run={"benchmarkProtocolId": "a" * 64},
            task={"packet": {"evidence": "x" * 2_000_000}},
            trial={"trialId": "trial-1", "seed": 101},
        )

    assert time.monotonic() - started < 1


def test_external_adapter_request_id_binds_full_protocol_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")
    adapter = ExternalJsonAdapter(_config(tmp_path, script))
    base_run = {
        "bundleKind": "candidate",
        "benchmarkProtocolId": "a" * 64,
        "track": "model-capability-core",
        "mode": "core",
        "phase": "discovery",
        "backend": "structured-model",
        "protocolInputs": {"gold": "b" * 64},
        "runtime": {"adapter": "test"},
    }

    first = adapter.invoke(
        kind="core",
        run=base_run,
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )
    second = adapter.invoke(
        kind="core",
        run={**base_run, "benchmarkProtocolId": "c" * 64},
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )

    assert first.request_id != second.request_id
