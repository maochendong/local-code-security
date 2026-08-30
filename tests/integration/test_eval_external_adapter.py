from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import pytest

from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation.external_adapter import (
    ExternalAdapterConfig,
    ExternalAdapterProtocolError,
    ExternalJsonAdapter,
    ExternalScannerExecutor,
)
from code_security.evaluation.protocol import EvalProfile
from code_security.evaluation.runner import (
    EvalRunSpec,
    EvalTrialSpec,
    ScannerTask,
    fixture_tree_digest,
)

pytestmark = pytest.mark.integration


def _adapter_script(
    path: Path,
    *,
    capture_path: Path | None = None,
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
        "evaluationProvenance": "conformance",
    }
    value.update(changes)
    return ExternalAdapterConfig.from_mapping(value, base_dir=tmp_path)


def _invoke(adapter: ExternalJsonAdapter) -> object:
    return adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        task_id="eval-task-0123456789abcdef0123456789abcdef",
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

    response = _invoke(ExternalJsonAdapter(_config(tmp_path, script)))

    assert response.status == "completed"
    assert response.predictions == {"schemaVersion": "prediction-v1"}
    assert response.telemetry.status == "completed"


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
        task_id="eval-task-0123456789abcdef0123456789abcdef",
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
    assert request["taskId"] == "eval-task-0123456789abcdef0123456789abcdef"
    assert "fixture" not in json.dumps(request["task"]).lower()
    request_id = request.pop("requestId")
    assert request_id == hashlib.sha256(canonical_bytes(request)).hexdigest()
    assert response.request_id == request_id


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
            task_id="eval-task-0123456789abcdef0123456789abcdef",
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
                "  'protocolVersion': 'code-security-eval-adapter/v1',",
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
    assert request["taskId"].startswith("eval-task-")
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
                "  'protocolVersion': 'code-security-eval-adapter/v1',",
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
                "evaluationProvenance": "conformance",
            },
            base_dir=tmp_path,
        )


@pytest.mark.parametrize("provenance", (None, "self-asserted-real"))
def test_external_adapter_config_requires_explicit_frozen_provenance(
    tmp_path: Path,
    provenance: str | None,
) -> None:
    script = tmp_path / "adapter.py"
    _adapter_script(script)
    value: dict[str, object] = {
        "schemaVersion": "eval-external-adapter-config-v1",
        "command": [sys.executable, str(script)],
        "cwd": ".",
        "envAllowlist": [],
        "timeoutSeconds": 5,
        "maxResponseBytes": 65_536,
        "maxStderrBytes": 1_024,
    }
    if provenance is not None:
        value["evaluationProvenance"] = provenance

    with pytest.raises(
        ExternalAdapterProtocolError, match="evaluationProvenance"
    ):
        ExternalAdapterConfig.from_mapping(value, base_dir=tmp_path)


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
                "evaluationProvenance": "conformance",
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
            evaluation_target="vulnerability-assessment",
            result_schema_version="prediction-v1",
            task_id="eval-task-0123456789abcdef0123456789abcdef",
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
        "protocolInputs": {"corpus": "b" * 64},
        "runtime": {"adapter": "test"},
    }

    first = adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        task_id="eval-task-0123456789abcdef0123456789abcdef",
        run=base_run,
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )
    second = adapter.invoke(
        kind="core",
        evaluation_target="vulnerability-assessment",
        result_schema_version="prediction-v1",
        task_id="eval-task-0123456789abcdef0123456789abcdef",
        run={**base_run, "benchmarkProtocolId": "c" * 64},
        task={"packet": {"payload": {"evidence": "untrusted"}}},
        trial={"trialId": "trial-1", "seed": 101},
    )

    assert first.request_id != second.request_id
