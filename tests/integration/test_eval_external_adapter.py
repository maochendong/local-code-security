from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation import external_adapter as external_adapter_module
from code_security.evaluation.control_suite import (
    load_bundled_control_qualification_suite,
)
from code_security.evaluation.external_adapter import (
    ExternalAdapterConfig,
    ExternalAdapterProtocolError,
    ExternalCoreExecutor,
    ExternalExecutionTranscript,
    ExternalJsonAdapter,
    ExternalScannerExecutor,
)
from code_security.evaluation.protocol import EvalProfile
from code_security.evaluation.run_inputs import (
    EvalRunInputError,
    load_external_adapter_config,
)
from code_security.evaluation.runner import (
    EvalRunSpec,
    EvalTrialSpec,
    ScannerTask,
    fixture_tree_digest,
)
from tests.integration.test_eval_runner_fake import _packet_set

pytestmark = pytest.mark.integration


def _adapter_script(
    path: Path,
    *,
    capture_path: Path | None = None,
    extra_line: bool = False,
    stderr_bytes: int = 0,
    sleep_seconds: float = 0,
    spawn_child: bool = False,
    detached_child_marker: Path | None = None,
    escaped_child_pid: Path | None = None,
) -> None:
    path.write_text(
        "\n".join(
            (
                "import json, os, subprocess, sys, time",
                "request = json.loads(sys.stdin.readline())",
                "assert sys.stdin.read() == ''",
                (
                    f"json.dump(request, open({str(capture_path)!r}, 'w', encoding='utf-8'))"
                    if capture_path is not None
                    else ""
                ),
                "assert 'gold' not in json.dumps(request['task']).lower()",
                "assert os.environ.get('PATH')",
                "assert os.environ.get('EVAL_ALLOWED_MARKER') == 'visible'",
                "assert 'EVAL_SECRET_MARKER' not in os.environ",
                f"sys.stderr.write('x' * {stderr_bytes})",
                "sys.stderr.flush()",
                (
                    "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'])"
                    if spawn_child
                    else ""
                ),
                (
                    "subprocess.Popen([sys.executable, '-c', "
                    '"import time, pathlib; time.sleep(0.4); '
                    f"pathlib.Path({str(detached_child_marker)!r}).write_text('escaped')\""
                    "], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, "
                    "stderr=subprocess.DEVNULL)"
                    if detached_child_marker is not None
                    else ""
                ),
                (
                    "child = subprocess.Popen([sys.executable, '-c', "
                    "'import time; time.sleep(10)'], preexec_fn=os.setsid); "
                    f"open({str(escaped_child_pid)!r}, 'w').write(str(child.pid))"
                    if escaped_child_pid is not None
                    else ""
                ),
                f"time.sleep({sleep_seconds!r})",
                "response = {",
                "  'protocolVersion': 'code-security-eval-adapter/v2',",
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
        "schemaVersion": "eval-external-adapter-config-v2",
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
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        run={
            "bundleKind": "candidate",
            "benchmarkProtocolId": "a" * 64,
            "track": "model-capability-core",
            "mode": "core",
            "phase": "discovery",
            "backend": "structured-model",
            "protocolInputs": {"corpus": "b" * 64},
            "runtime": {"adapter": "test"},
        },
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )


@pytest.mark.parametrize("interrupt", (KeyboardInterrupt, SystemExit))
def test_base_exception_after_popen_reaps_child_before_propagating(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    interrupt: type[BaseException],
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script, sleep_seconds=10)
    real_popen = subprocess.Popen
    processes: list[subprocess.Popen[bytes]] = []

    def interrupting_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        process = real_popen(*args, **kwargs)  # type: ignore[arg-type]
        processes.append(process)
        real_wait = process.wait
        interrupted = False

        def interrupt_once(*wait_args: object, **wait_kwargs: object) -> int:
            nonlocal interrupted
            if not interrupted:
                interrupted = True
                raise interrupt
            return real_wait(*wait_args, **wait_kwargs)  # type: ignore[arg-type]

        process.wait = interrupt_once  # type: ignore[method-assign]
        return process

    monkeypatch.setattr(external_adapter_module.subprocess, "Popen", interrupting_popen)
    adapter = ExternalJsonAdapter(_config(tmp_path, script))

    with pytest.raises(interrupt):
        _invoke(adapter)

    assert len(processes) == 1
    process = processes[0]
    try:
        assert process.poll() is not None
        with pytest.raises(ProcessLookupError):
            os.kill(process.pid, 0)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)


def _scanner_spec() -> EvalRunSpec:
    digest = "a" * 64
    profile = EvalProfile.from_mapping(
        {
            "schemaVersion": "eval-profile-v1",
            "track": "scanner-e2e",
            "mode": "scanner",
            "phase": "full",
            "backend": "scan-engine",
            "modelProfile": {
                "provider": "local",
                "modelId": "test",
                "artifactRevision": "revision-1",
                "artifactDigest": digest,
                "quantization": "none",
                "serverVersion": "test-1",
                "tokenizerDigest": digest,
                "chatTemplateDigest": digest,
            },
            "protocolInputs": {
                "corpus": digest,
                "gold": digest,
                "scorer": digest,
                "taskPackets": digest,
                "prompt": digest,
                "schema": digest,
                "taxonomy": digest,
                "analyzer": {"mode": "frozen", "version": "1", "digest": digest},
                "adapter": digest,
                "agent": None,
                "toolset": None,
                "budget": digest,
                "decoding": digest,
            },
        }
    )
    return EvalRunSpec(
        profile=profile,
        bundle_kind="candidate",
        budget_tier=None,
        decoding={"temperature": 0},
        budgets={"workingContext": 65_536},
        trials=(
            EvalTrialSpec("trial-1", 101),
            EvalTrialSpec("trial-2", 202),
            EvalTrialSpec("trial-3", 303),
        ),
        runtime={"adapter": "test"},
    )


def test_external_adapter_uses_command_array_safe_cwd_and_allowlisted_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")
    monkeypatch.setenv("EVAL_SECRET_MARKER", "must-not-leak")

    adapter = ExternalJsonAdapter(_config(tmp_path, script))
    response = _invoke(adapter)

    assert response.status == "completed"
    assert response.predictions == {"schemaVersion": "prediction-v1"}
    assert response.telemetry.status == "completed"
    assert adapter.evaluation_provenance == "external_diagnostic"


def test_external_request_binds_host_target_schema_and_opaque_task_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "request.json"
    script = tmp_path / "adapter.py"
    _adapter_script(script, capture_path=capture)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    response = ExternalJsonAdapter(_config(tmp_path, script)).invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        run={
            "bundleKind": "candidate",
            "benchmarkProtocolId": "a" * 64,
            "track": "model-capability-core",
            "mode": "core",
            "phase": "discovery",
            "backend": "structured-model",
            "protocolInputs": {"corpus": "b" * 64},
            "runtime": {"adapter": "test"},
        },
        task={"kind": "capability", "payload": {"evidence": "untrusted"}},
        trial={"trialId": "trial-1", "seed": 101},
    )

    request = json.loads(capture.read_text(encoding="utf-8"))
    assert request["evaluationTarget"] == "vulnerability-assessment"
    assert request["resultSchemaVersion"] == "prediction-v1"
    assert len(request["taskId"]) == 64
    assert set(request["taskId"]) <= set("0123456789abcdef")
    assert "fixture" not in json.dumps(request["task"]).lower()
    request_id = request.pop("requestId")
    assert request_id == hashlib.sha256(canonical_bytes(request)).hexdigest()
    assert response.request_id == request_id


def test_external_request_is_a_strict_private_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "request.json"
    script = tmp_path / "adapter.py"
    _adapter_script(script, capture_path=capture)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    _invoke(ExternalJsonAdapter(_config(tmp_path, script)))

    request = json.loads(capture.read_text(encoding="utf-8"))
    assert set(request) == {
        "protocolVersion",
        "type",
        "kind",
        "evaluationTarget",
        "resultSchemaVersion",
        "runHandle",
        "taskId",
        "anchorId",
        "generation",
        "task",
        "requestId",
    }
    assert request["protocolVersion"] == "code-security-eval-adapter/v2"
    serialized = json.dumps(request, sort_keys=True)
    for stable in ("a" * 64, "b" * 64, "benchmarkProtocolId", "trialId"):
        assert stable not in serialized
    for handle in ("runHandle", "taskId", "anchorId"):
        assert len(request[handle]) == 64
        assert set(request[handle]) <= set("0123456789abcdef")


@pytest.mark.parametrize("forbidden_key", ("gold", "metrics", "thresholds"))
def test_external_request_rejects_host_authority_material(
    tmp_path: Path,
    forbidden_key: str,
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)
    adapter = ExternalJsonAdapter(_config(tmp_path, script, envAllowlist=[]))

    with pytest.raises(ExternalAdapterProtocolError, match="authority material"):
        adapter.invoke(
            kind="core",
            evaluation_target="vulnerability-assessment",
            result_schema_version="prediction-v1",
            run={"protocolInputs": {forbidden_key: "b" * 64}},
            task={"kind": "capability", "payload": {"evidence": "untrusted"}},
            trial={"trialId": "trial-1", "seed": 101},
        )


def test_scanner_executor_uses_opaque_read_only_staging_and_host_binds_result(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "horizontal-authorization-vulnerable"
    repository.mkdir()
    (repository / "app.py").write_text("print('untrusted')\n", encoding="utf-8")
    fixture_digest = fixture_tree_digest(repository)
    capture = tmp_path / "scanner-request.json"
    script = tmp_path / "scanner-adapter.py"
    script.write_text(
        "\n".join(
            (
                "import json, pathlib, stat, sys",
                "request = json.loads(sys.stdin.readline())",
                "repository = pathlib.Path(request['task']['repository'])",
                "capture = {",
                "  'request': request,",
                "  'repositoryName': repository.name,",
                "  'repositoryMode': stat.S_IMODE(repository.stat().st_mode),",
                "  'fileMode': stat.S_IMODE((repository / 'app.py').stat().st_mode),",
                "  'content': (repository / 'app.py').read_text(encoding='utf-8'),",
                "}",
                f"json.dump(capture, open({str(capture)!r}, 'w', encoding='utf-8'))",
                "response = {",
                "  'protocolVersion': 'code-security-eval-adapter/v2',",
                "  'type': 'eval.result',",
                "  'requestId': request['requestId'],",
                "  'status': 'completed',",
                "  'predictions': {",
                "    'schemaVersion': 'control-prediction-v1',",
                "    'fixtureId': 'adapter-invented-identity',",
                "    'fixtureDigest': '0' * 64,",
                "    'status': 'completed',",
                "    'assessments': [],",
                "  },",
                "  'candidateSet': None,",
                "  'policy': None,",
                "  'telemetry': {",
                "    'schemaAttempts': 1,",
                "    'firstSchemaSuccess': True,",
                "    'truncated': False,",
                "  },",
                "}",
                "sys.stdout.write(json.dumps(response) + '\\n')",
            )
        ),
        encoding="utf-8",
    )
    task = ScannerTask(
        fixture_id="horizontal-authorization-vulnerable",
        fixture_digest=fixture_digest,
        repository=repository,
        cluster_id="authorization-vulnerable",
    )
    executor = ExternalScannerExecutor(
        ExternalJsonAdapter(_config(tmp_path, script, envAllowlist=[])),
        _scanner_spec(),
        control_task_keys=frozenset({(task.fixture_id, task.fixture_digest)}),
    )

    execution = executor.execute(task, trial=EvalTrialSpec("trial-1", 101))

    recorded = json.loads(capture.read_text(encoding="utf-8"))
    request = recorded["request"]
    serialized_task = json.dumps(request["task"])
    assert request["evaluationTarget"] == "control-assessment"
    assert request["resultSchemaVersion"] == "control-prediction-v1"
    assert len(request["taskId"]) == 64
    assert set(request["taskId"]) <= set("0123456789abcdef")
    assert "horizontal-authorization-vulnerable" not in serialized_task
    assert "authorization-vulnerable" not in serialized_task
    assert fixture_digest not in serialized_task
    assert recorded["repositoryName"] == "repository"
    assert recorded["repositoryMode"] == 0o555
    assert recorded["fileMode"] == 0o444
    assert recorded["content"] == "print('untrusted')\n"
    staged_repository = Path(request["task"]["repository"])
    assert repository.name not in str(staged_repository)
    assert not staged_repository.exists()
    assert execution.predictions is not None
    assert execution.predictions["fixtureId"] == task.fixture_id
    assert execution.predictions["fixtureDigest"] == fixture_digest


def test_scanner_executor_rejects_mutated_staging_and_preserves_source(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "source-fixture"
    repository.mkdir()
    source = repository / "app.py"
    source.write_text("print('original')\n", encoding="utf-8")
    fixture_digest = fixture_tree_digest(repository)
    staged_path_file = tmp_path / "staged-path.txt"
    script = tmp_path / "mutating-adapter.py"
    script.write_text(
        "\n".join(
            (
                "import json, os, pathlib, sys",
                "request = json.loads(sys.stdin.readline())",
                "repository = pathlib.Path(request['task']['repository'])",
                f"pathlib.Path({str(staged_path_file)!r}).write_text(str(repository))",
                "target = repository / 'app.py'",
                "target.chmod(0o644)",
                "target.write_text(\"print('mutated')\\n\", encoding='utf-8')",
                "response = {",
                "  'protocolVersion': 'code-security-eval-adapter/v2',",
                "  'type': 'eval.result',",
                "  'requestId': request['requestId'],",
                "  'status': 'completed',",
                "  'predictions': {",
                "    'schemaVersion': 'prediction-v1',",
                "    'fixtureId': 'invented',",
                "    'fixtureDigest': '0' * 64,",
                "    'scanStatus': 'completed',",
                "    'predictions': [],",
                "  },",
                "  'candidateSet': None,",
                "  'policy': None,",
                "  'telemetry': {",
                "    'schemaAttempts': 1,",
                "    'firstSchemaSuccess': True,",
                "    'truncated': False,",
                "  },",
                "}",
                "sys.stdout.write(json.dumps(response) + '\\n')",
            )
        ),
        encoding="utf-8",
    )
    task = ScannerTask(
        fixture_id="source-fixture",
        fixture_digest=fixture_digest,
        repository=repository,
        cluster_id="source-cluster",
    )
    executor = ExternalScannerExecutor(
        ExternalJsonAdapter(_config(tmp_path, script, envAllowlist=[])),
        _scanner_spec(),
    )

    with pytest.raises(ExternalAdapterProtocolError, match="changed during execution"):
        executor.execute(task, trial=EvalTrialSpec("trial-1", 101))

    staged_repository = Path(staged_path_file.read_text(encoding="utf-8"))
    assert not staged_repository.exists()
    assert source.read_text(encoding="utf-8") == "print('original')\n"
    assert fixture_tree_digest(repository) == fixture_digest


@pytest.mark.parametrize(
    ("script_options", "config_options"),
    (
        ({"extra_line": True}, {}),
        ({"stderr_bytes": 2_000}, {"maxStderrBytes": 128}),
    ),
)
def test_external_adapter_rejects_extra_stdout_lines_and_bounded_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script_options: dict[str, object],
    config_options: dict[str, object],
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script, **script_options)  # type: ignore[arg-type]
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    response = _invoke(ExternalJsonAdapter(_config(tmp_path, script, **config_options)))

    assert response.status in {"failed", "schema_error", "truncated"}
    assert response.predictions is None
    assert response.cleanup_status == "complete"


def test_external_adapter_config_cannot_embed_environment_secret_values(
    tmp_path: Path,
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)

    with pytest.raises(ExternalAdapterProtocolError, match="unknown fields"):
        ExternalAdapterConfig.from_mapping(
            {
                "schemaVersion": "eval-external-adapter-config-v2",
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


def test_external_adapter_config_v2_rejects_self_reported_provenance(
    tmp_path: Path,
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)
    value: dict[str, object] = {
        "schemaVersion": "eval-external-adapter-config-v2",
        "command": [sys.executable, str(script)],
        "cwd": ".",
        "envAllowlist": [],
        "timeoutSeconds": 5,
        "maxResponseBytes": 65_536,
        "maxStderrBytes": 1_024,
    }
    value["evaluationProvenance"] = "external_execution"

    with pytest.raises(ExternalAdapterProtocolError, match="unknown fields"):
        ExternalAdapterConfig.from_mapping(value, base_dir=tmp_path)


def test_external_adapter_run_input_rejects_legacy_or_self_authorizing_config(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "adapter.json"
    config_path.write_text(
        json.dumps(
            {
                "schemaVersion": "eval-external-adapter-config-v1",
                "command": [sys.executable, "adapter.py"],
                "cwd": ".",
                "envAllowlist": [],
                "timeoutSeconds": 5,
                "maxResponseBytes": 65_536,
                "maxStderrBytes": 1_024,
                "evaluationProvenance": "external_execution",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(EvalRunInputError, match="external adapter config is invalid"):
        load_external_adapter_config(config_path)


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
                "schemaVersion": "eval-external-adapter-config-v2",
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
    response = _invoke(
        ExternalJsonAdapter(_config(tmp_path, script, maxStderrBytes=128, timeoutSeconds=5))
    )

    assert time.monotonic() - started < 1
    assert response.status == "truncated"
    assert response.cleanup_status == "complete"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process-group contract")
def test_external_adapter_timeout_kills_descendants_inheriting_pipes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script, sleep_seconds=10, spawn_child=True)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    started = time.monotonic()
    adapter = ExternalJsonAdapter(_config(tmp_path, script, timeoutSeconds=0.2))
    response = _invoke(adapter)
    record = adapter.finalize(
        response,
        task_binding={"fixtureId": "fixture-1"},
        normalized_result={"predictions": None},
    )

    assert time.monotonic() - started < 2
    assert response.status == "timed_out"
    assert response.cleanup_status == "complete"
    assert record.cleanup_status == "complete"
    assert adapter.transcript.records == (record,)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process-group contract")
def test_external_adapter_reaps_descendants_after_clean_parent_exit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "escaped-child.txt"
    script = tmp_path / "adapter.py"
    _adapter_script(script, detached_child_marker=marker)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")

    _invoke(ExternalJsonAdapter(_config(tmp_path, script)))
    time.sleep(0.7)

    assert not marker.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX escaped-session contract")
def test_external_adapter_records_uncertain_when_descendant_escapes_process_group(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pid_path = tmp_path / "escaped.pid"
    script = tmp_path / "adapter.py"
    _adapter_script(script, escaped_child_pid=pid_path)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")
    adapter = ExternalJsonAdapter(_config(tmp_path, script))

    try:
        response = _invoke(adapter)
        record = adapter.finalize(
            response,
            task_binding={"fixtureId": "fixture-1"},
            normalized_result={"predictions": response.predictions},
        )
        assert response.cleanup_status == "uncertain"
        assert record.cleanup_status == "uncertain"
    finally:
        if pid_path.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid_path.read_text(encoding="utf-8")), signal.SIGKILL)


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
    response = adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        run={"benchmarkProtocolId": "a" * 64},
        task={"packet": {"payload": {"evidence": "x" * 2_000_000}}},
        trial={"trialId": "trial-1", "seed": 101},
    )

    assert time.monotonic() - started < 1
    assert response.status == "timed_out"
    assert response.cleanup_status == "complete"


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
        "protocolInputs": {"corpus": "b" * 64},
        "runtime": {"adapter": "test"},
    }

    first = adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        run=base_run,
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )
    second = adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        run={**base_run, "benchmarkProtocolId": "c" * 64},
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )

    assert first.request_id != second.request_id


def test_external_adapter_generates_fresh_unlinkable_task_id_for_every_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "request.json"
    script = tmp_path / "adapter.py"
    _adapter_script(script, capture_path=capture)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")
    adapter = ExternalJsonAdapter(_config(tmp_path, script))
    suite = load_bundled_control_qualification_suite()
    stable_digests = {
        "1" * 64,
        "2" * 64,
        "3" * 64,
        "4" * 64,
        suite.suite_digest,
        suite.corpus_digest,
        suite.gold_digest,
        suite.scorer_digest,
        suite.packet_policy_digest,
        suite.trusted_packet_set_digest,
        *(fixture.tree_digest for fixture in suite.fixtures),
        *(packet.packet_digest for packet in suite.trusted_packets),
    }
    run = {
        "benchmarkProtocolId": "1" * 64,
        "protocolInputs": {"controlSuite": "2" * 64},
    }
    task = {"packet": {"packetDigest": "3" * 64, "payload": {"text": "x"}}}
    trial = {"trialId": "trial-1", "seed": 101}

    first = adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        run=run,
        task=task,
        trial=trial,
    )
    second = adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        run=run,
        task=task,
        trial=trial,
    )

    assert first.task_id != second.task_id
    assert first.request_id != second.request_id
    for task_id in (first.task_id, second.task_id):
        assert len(task_id) == 64
        assert set(task_id) <= set("0123456789abcdef")
        assert all(task_id not in digest and digest not in task_id for digest in stable_digests)
    assert len(first.response_digest) == 64


def test_capability_executor_replaces_every_stable_identity_with_fresh_host_bindings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")
    capture = tmp_path / "request.json"
    script = tmp_path / "adapter.py"
    _adapter_script(script, capture_path=capture)
    packet = _packet_set().packets[0]
    executor = ExternalCoreExecutor(
        ExternalJsonAdapter(_config(tmp_path, script)),
        _scanner_spec(),
    )
    stable_values = {
        packet.packet_id,
        packet.digest,
        packet.fixture_id,
        packet.fixture_digest,
        packet.cluster_id,
        packet.payload["evidenceAnchor"]["sha256"],
    }

    executor.execute(packet, trial=EvalTrialSpec("trial-1", 101))
    first = json.loads(capture.read_text(encoding="utf-8"))
    executor.execute(packet, trial=EvalTrialSpec("trial-1", 101))
    second = json.loads(capture.read_text(encoding="utf-8"))

    first_packet = first["task"]
    second_packet = second["task"]
    assert set(first_packet["payload"]["evidenceAnchor"]) == {
        "anchorId",
        "byteLength",
        "byteOffset",
    }
    assert (
        first_packet["payload"]["evidenceAnchor"]["anchorId"]
        != second_packet["payload"]["evidenceAnchor"]["anchorId"]
    )
    assert first["taskId"] != second["taskId"]
    assert "run" not in first
    assert "trial" not in first
    serialized = json.dumps(first, sort_keys=True)
    assert {value for value in stable_values if value in serialized} == set()


def test_scanner_executor_finalizes_digest_only_strict_transcript(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = tmp_path / "secret-fixture-name"
    repository.mkdir()
    (repository / "app.py").write_text("TOP-SECRET-REPOSITORY-TEXT\n", encoding="utf-8")
    fixture_digest = fixture_tree_digest(repository)
    script = tmp_path / "scanner-adapter.py"
    _adapter_script(script)
    monkeypatch.setenv("EVAL_ALLOWED_MARKER", "visible")
    adapter = ExternalJsonAdapter(_config(tmp_path, script))
    task = ScannerTask(
        fixture_id="opaque-host-fixture",
        fixture_digest=fixture_digest,
        repository=repository,
        cluster_id="host-cluster",
    )
    executor = ExternalScannerExecutor(adapter, _scanner_spec())

    execution = executor.execute(task, trial=EvalTrialSpec("trial-1", 101))

    document = executor.transcript.to_mapping()
    assert document["schemaVersion"] == "external-execution-transcript-v2"
    records = document["records"]
    assert isinstance(records, list) and len(records) == 1
    record = records[0]
    assert set(record) == {
        "taskId",
        "kind",
        "evaluationTarget",
        "requestDigest",
        "responseDigest",
        "normalizedResultDigest",
        "trialDigest",
        "taskBindingDigest",
        "status",
        "telemetryDigest",
        "cleanupStatus",
    }
    assert record["requestDigest"] == execution.request_digest
    assert record["status"] == "completed"
    assert all(
        len(record[field]) == 64
        for field in (
            "requestDigest",
            "responseDigest",
            "normalizedResultDigest",
            "trialDigest",
            "taskBindingDigest",
            "telemetryDigest",
        )
    )
    serialized = json.dumps(document)
    for forbidden in (
        "TOP-SECRET-REPOSITORY-TEXT",
        "secret-fixture-name",
        "opaque-host-fixture",
        fixture_digest,
    ):
        assert forbidden not in serialized
    assert ExternalExecutionTranscript.from_mapping(document).to_mapping() == document


def test_external_execution_transcript_rejects_unknown_fields_and_is_bounded() -> None:
    record = {
        "taskId": "a" * 64,
        "kind": "core",
        "evaluationTarget": "vulnerability-assessment",
        "requestDigest": "b" * 64,
        "responseDigest": "c" * 64,
        "normalizedResultDigest": "d" * 64,
        "trialDigest": "e" * 64,
        "taskBindingDigest": "f" * 64,
        "status": "completed",
        "telemetryDigest": "0" * 64,
    }

    with pytest.raises(ExternalAdapterProtocolError, match="unknown fields"):
        ExternalExecutionTranscript.from_mapping(
            {
                "schemaVersion": "external-execution-transcript-v1",
                "records": [{**record, "rawResponse": "secret"}],
            }
        )
    with pytest.raises(ExternalAdapterProtocolError, match="too many records"):
        ExternalExecutionTranscript.from_mapping(
            {
                "schemaVersion": "external-execution-transcript-v1",
                "records": [record] * 4_097,
            }
        )
