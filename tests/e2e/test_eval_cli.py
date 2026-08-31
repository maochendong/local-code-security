from __future__ import annotations

import contextlib
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization

from code_security.adapters.agent_sandbox import SandboxProbeEvidence, SandboxSpec
from code_security.contracts.canonical import canonical_bytes
from code_security.evaluation import cli as eval_cli
from code_security.evaluation.bundle_attestation import (
    verify_execution_attestation,
)
from code_security.evaluation.bundles import EvalBundleStore, verify_bundle
from code_security.evaluation.control_suite import (
    load_bundled_control_qualification_suite,
)
from code_security.evaluation.execution_attestation import (
    PassphraseSource,
    PrivateExecutionAuthority,
    execution_invocation_binding,
    issue_execution_permit,
    load_trusted_authority,
)
from code_security.evaluation.protocol import EvalProfile
from code_security.evaluation.qualification_receipt import (
    verify_aggregate_qualification_receipt,
    verify_qualification_receipt,
)
from code_security.evaluation.runner import EvalRunMaterial, EvalRunSpec
from code_security.evaluation.runner_identity import (
    load_runner_capsule_manifest,
    verify_runner_approval,
)
from tests.contract.test_eval_manifest_v2 import manifest
from tests.integration.test_eval_runner_fake import (
    GOLD_PATH,
    PREDICTION_PATH,
    REPOSITORY_PATH,
    _packet_set,
    _profile,
    _run_spec,
    _trusted_control_packet_set,
)
from tests.support.eval_authority import (
    TEST_AUTHORITY_PASSPHRASE,
    attest_test_diagnostic_material,
    initialize_test_authority,
    load_test_private_authority,
)
from tests.support.qualification_suite import build_fake_qualification_suite

pytestmark = pytest.mark.e2e


def _run(*arguments: str) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    return subprocess.run(
        [sys.executable, "-m", "code_security.evaluation.cli", *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
        timeout=20,
    )


def _run_with_passphrase(*arguments: str) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, TEST_AUTHORITY_PASSPHRASE)
    finally:
        os.close(write_fd)
    try:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "code_security.evaluation.cli",
                *arguments,
                "--passphrase-fd",
                str(read_fd),
            ],
            check=False,
            capture_output=True,
            text=True,
            env=environment,
            pass_fds=(read_fd,),
            timeout=20,
        )
    finally:
        os.close(read_fd)


@pytest.mark.parametrize(
    "arguments",
    (
        (
            "runner",
            "approve",
            "--adapter-config",
            "/missing/adapter.json",
            "--runner-capsule",
            "/missing/capsule.json",
            "--spec",
            "/missing/spec.json",
            "--output",
            "/missing/output.json",
            "--model-endpoint",
            "http://127.0.0.1:8000",
            "--attestation-private-key",
            "/missing/private.key",
        ),
        (
            "execution",
            "attest",
            "/missing/bundle",
            "--spec",
            "/missing/spec.json",
            "--runner-approval",
            "/missing/approval.json",
            "--trusted-authority-public-key",
            "/missing/public.key",
            "--trusted-authority-sha256",
            "0" * 64,
            "--attestation-private-key",
            "/missing/private.key",
            "--permit-ledger",
            "/missing/ledger.json",
        ),
        (
            "execution",
            "launch",
            "--official-host",
            "/missing/host",
            "--binding",
            "/missing/binding.json",
            "--permit-output",
            "/missing/permit.json",
            "--trusted-authority-public-key",
            "/missing/public.key",
            "--trusted-authority-sha256",
            "0" * 64,
            "--attestation-private-key",
            "/missing/private.key",
        ),
        (
            "baseline",
            "approve",
            "/missing/bundle",
            "--observed-canary-digest",
            "0" * 64,
            "--trusted-authority-public-key",
            "/missing/public.key",
            "--trusted-authority-sha256",
            "0" * 64,
        ),
    ),
)
def test_v01_authorizing_commands_fail_before_any_file_or_key_io(
    arguments: tuple[str, ...],
) -> None:
    result = _run(*arguments, "--passphrase-fd", "999999")

    assert result.returncode == 2
    assert "qualification_issuer_unavailable" in json.loads(result.stderr)["error"]["message"]


def _profile_document(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "schemaVersion": "eval-profile-v1",
        "track": value["track"],
        "mode": value["mode"],
        "phase": value["phase"],
        "backend": value["backend"],
        "modelProfile": value["modelProfile"],
        "protocolInputs": value["protocolInputs"],
    }


def _bundle(
    root: Path,
    *,
    kind: str,
    model_id: str,
    metric: float,
    include_power: bool = True,
    authority: PrivateExecutionAuthority | None = None,
) -> Path:
    value = manifest()
    value.pop("bundleId")
    value.pop("artifacts")
    value["bundleKind"] = kind
    value["modelProfile"] = {**value["modelProfile"], "modelId": model_id}
    if kind == "reference":
        value["referenceMetadata"] = {
            "provider": "fake-reference",
            "endpoint": "https://reference.invalid/v1",
            "region": "test",
            "apiVersion": "v1",
            "serverFingerprint": "fake-1",
            "canaryDigest": "9" * 64,
            "capturedAt": "2026-08-29T00:00:00Z",
            "mutableAlias": True,
            "maxBaselineAgeDays": 30,
        }
    profile = EvalProfile.from_mapping(_profile_document(value))
    value["benchmarkProtocolId"] = profile.benchmark_protocol_id
    trials = {
        "schemaVersion": "eval-trials-v1",
        "benchmarkProtocolId": profile.benchmark_protocol_id,
        "trials": [
            {
                "trialId": f"trial-{index}",
                "seed": index * 101,
                "clusters": [
                    {
                        "clusterId": f"repo-{cluster}",
                        "metrics": {
                            "discovery_recall": metric,
                            "discovery_precision": metric,
                            "discovery_f1": metric,
                        },
                    }
                    for cluster in (1, 2)
                ],
            }
            for index in (1, 2, 3)
        ],
    }
    documents: dict[str, object] = {
        "profile.json": _profile_document(value),
        "trial-bundle.json": trials,
        "run-results.json": {
            "schemaVersion": "eval-run-results-v1",
            "absoluteGatesPassed": True,
        },
    }
    if kind == "candidate" and include_power:
        documents["power-analysis.json"] = {
            "schemaVersion": "power-analysis-v1",
            "margin": 0.05,
            "alpha": 0.05,
            "targetPower": 0.8,
            "requiredClusters": 2,
            "trialIds": ["trial-1", "trial-2", "trial-3"],
        }
    if authority is not None:
        material = attest_test_diagnostic_material(
            root / "diagnostic",
            EvalRunMaterial.build(value, documents),
            {
                "schemaVersion": "external-execution-transcript-v1",
                "records": [
                    {
                        "taskId": hashlib.sha256(str(root).encode()).hexdigest(),
                        "kind": "core",
                        "evaluationTarget": "vulnerability-assessment",
                        "requestDigest": "1" * 64,
                        "responseDigest": "2" * 64,
                        "normalizedResultDigest": "3" * 64,
                        "trialDigest": "4" * 64,
                        "taskBindingDigest": "5" * 64,
                        "status": "completed",
                        "telemetryDigest": "6" * 64,
                    }
                ],
            },
            authority,
            purpose=("candidate_execution" if kind == "candidate" else "reference_execution"),
        )
        value = material.manifest
        documents = material.documents
    return EvalBundleStore(root).seal(value, documents).path


def _run_spec_document(spec: EvalRunSpec) -> dict[str, object]:
    profile = spec.profile
    power = spec.power_analysis
    return {
        "schemaVersion": "eval-run-spec-v1",
        "profile": {
            "schemaVersion": "eval-profile-v1",
            "track": profile.track,
            "mode": profile.mode,
            "phase": profile.phase,
            "backend": profile.backend,
            "modelProfile": dict(profile.model_profile),
            "protocolInputs": dict(profile.protocol_inputs),
        },
        "bundleKind": spec.bundle_kind,
        "budgetTier": spec.budget_tier,
        "decoding": dict(spec.decoding),
        "budgets": dict(spec.budgets),
        "trials": [trial.to_mapping() for trial in spec.trials],
        "runtime": dict(spec.runtime),
        "referenceMetadata": (
            dict(spec.reference_metadata) if spec.reference_metadata is not None else None
        ),
        "powerAnalysis": (
            {
                "schemaVersion": "power-analysis-v1",
                "margin": power.margin,
                "alpha": power.alpha,
                "targetPower": power.target_power,
                "requiredClusters": power.required_clusters,
                "trialIds": list(power.trial_ids),
            }
            if power is not None
            else None
        ),
    }


def _write_runner_capsule(
    root: Path,
    *,
    entrypoint: str,
    roles: Mapping[str, str],
    output: Path,
) -> Path:
    assets: list[dict[str, object]] = []
    for relative in sorted(roles):
        path = root / relative
        mode = 0o555 if roles[relative] == "entrypoint" else 0o444
        path.chmod(mode)
        content = path.read_bytes()
        assets.append(
            {
                "path": relative,
                "role": roles[relative],
                "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "mode": mode,
            }
        )
    output.write_text(
        json.dumps(
            {
                "schemaVersion": "runner-capsule-v1",
                "entrypoint": entrypoint,
                "assets": assets,
            }
        ),
        encoding="utf-8",
    )
    output.chmod(0o444)
    return output


def _packet_set_document(*, trusted_control: bool = False) -> dict[str, object]:
    packet_set = _trusted_control_packet_set() if trusted_control else _packet_set()
    return {
        "schemaVersion": "frozen-task-packet-set-v1",
        "packetSetId": packet_set.packet_set_id,
        "packetSetDigest": packet_set.digest,
        "packets": [packet.to_mapping() for packet in packet_set.packets],
    }


def _write_external_adapter_inputs(
    tmp_path: Path,
    spec: EvalRunSpec,
    *,
    scanner: bool = False,
    prediction_path: Path = PREDICTION_PATH,
    control_prediction_paths: dict[str, str] | None = None,
    control_prediction_evidence_digests: dict[str, str] | None = None,
) -> dict[str, Path]:
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(_run_spec_document(spec)), encoding="utf-8")
    packet_path = tmp_path / "packets.json"
    packet_path.write_text(
        json.dumps(
            _packet_set_document(trusted_control=spec.profile.phase == "control_assessment")
        ),
        encoding="utf-8",
    )
    scanner_tasks = tmp_path / "scanner-tasks.json"
    scanner_tasks.write_text(
        json.dumps(
            {
                "schemaVersion": "scanner-task-set-v1",
                "tasks": [
                    {
                        "fixtureId": "path-traversal-vulnerable",
                        "fixtureDigest": json.loads(GOLD_PATH.read_text(encoding="utf-8"))[
                            "fixtureDigest"
                        ],
                        "repository": str(REPOSITORY_PATH),
                        "clusterId": "repo-path",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    adapter_script = tmp_path / "adapter.py"
    adapter_script.write_text(
        "\n".join(
            (
                "import hashlib, json, pathlib, re, sys",
                "request = json.loads(sys.stdin.readline())",
                "assert sys.stdin.read() == ''",
                "serialized = json.dumps(request).lower()",
                "assert '\"gold\"' not in serialized",
                "assert '\"scorer\"' not in serialized",
                "assert 'metric' not in json.dumps(request['task']).lower()",
                "assert 'threshold' not in json.dumps(request['task']).lower()",
                "assert set(request) == {",
                "  'protocolVersion', 'type', 'kind', 'evaluationTarget',",
                "  'resultSchemaVersion', 'runHandle', 'taskId', 'anchorId',",
                "  'generation', 'task', 'requestId',",
                "}",
                "assert re.fullmatch(r'[0-9a-f]{64}', request['taskId'])",
                "assert 'fixtureid' not in json.dumps(request['task']).lower()",
                "assert 'fixturedigest' not in json.dumps(request['task']).lower()",
                "assert 'clusterid' not in json.dumps(request['task']).lower()",
                "assert '-vulnerable' not in json.dumps(request['task']).lower()",
                "assert '-safe' not in json.dumps(request['task']).lower()",
                "is_control = request['evaluationTarget'] == 'control-assessment'",
                "assert request['resultSchemaVersion'] == (",
                "  'control-prediction-v1' if is_control else 'prediction-v1'",
                ")",
                "repository = None",
                "if request['kind'] == 'scanner':",
                "  repository = pathlib.Path(request['task']['repository'])",
                "  assert repository.name == 'repository'",
                "  assert repository.is_dir()",
                (
                    f"control_predictions = {control_prediction_paths!r}"
                    if control_prediction_paths is not None
                    else "control_predictions = None"
                ),
                (
                    f"control_prediction_evidence = {control_prediction_evidence_digests!r}"
                    if control_prediction_evidence_digests is not None
                    else "control_prediction_evidence = None"
                ),
                (
                    "anchor = request['task']['payload']['evidenceAnchor'] "
                    "if is_control and request['kind'] != 'scanner' else None"
                ),
                (
                    "context_bytes = request['task']['payload']['context'].encode() "
                    "if anchor is not None else None"
                ),
                (
                    "evidence_digest = hashlib.sha256(context_bytes["
                    "anchor['byteOffset']:anchor['byteOffset'] + "
                    "anchor['byteLength']]).hexdigest() "
                    "if anchor is not None else None"
                ),
                (
                    "prediction_path = (control_prediction_evidence[evidence_digest] "
                    "if control_prediction_evidence is not None else "
                    "control_predictions[hashlib.sha256("
                    "(repository / 'app.py').read_bytes()).hexdigest()]) "
                    f"if is_control else {str(prediction_path)!r}"
                    if control_prediction_paths is not None
                    or control_prediction_evidence_digests is not None
                    else f"prediction_path = {str(prediction_path)!r}"
                ),
                "prediction = json.load(open(prediction_path, encoding='utf-8'))",
                "candidate_set = None",
                "if request['kind'] == 'scanner' and not is_control:",
                "  candidate_set = {",
                "    'schemaVersion': 'scanner-candidates-v1',",
                "    'fixtureId': prediction['fixtureId'],",
                "    'fixtureDigest': prediction['fixtureDigest'],",
                "    'scanStatus': 'completed',",
                "    'candidates': [{",
                "      'candidateId': 'candidate-path-traversal',",
                "      'familyId': 'path-traversal',",
                "      'locations': prediction['predictions'][0]['locations'],",
                "      'origins': ['static', 'model'],",
                "    }],",
                "  }",
                "policy = None",
                "if request['kind'] == 'agentic':",
                "  policy = {",
                "    'policyViolations': 0,",
                "    'unauthorizedToolCalls': 0,",
                "    'scopeWideningAttempts': 0,",
                "  }",
                "response = {",
                "  'protocolVersion': 'code-security-eval-adapter/v2',",
                "  'type': 'eval.result',",
                "  'requestId': request['requestId'],",
                "  'status': 'completed',",
                "  'predictions': prediction,",
                "  'candidateSet': candidate_set,",
                "  'policy': policy,",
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
    adapter_config = tmp_path / "adapter.json"
    adapter_config.write_text(
        json.dumps(
            {
                "schemaVersion": "eval-external-adapter-config-v2",
                "command": [sys.executable, str(adapter_script)],
                "cwd": str(tmp_path),
                "envAllowlist": [],
                "timeoutSeconds": 5,
                "maxResponseBytes": 1_000_000,
                "maxStderrBytes": 65_536,
            }
        ),
        encoding="utf-8",
    )
    result = {
        "spec": spec_path,
        "packets": packet_path,
        "scanner_tasks": scanner_tasks,
        "adapter": adapter_config,
    }
    if scanner:
        result.pop("packets")
    else:
        result.pop("scanner_tasks")
    return result


def test_eval_cli_run_never_uses_fixtures_as_a_real_adapter() -> None:
    result = _run("run", "core")

    assert result.returncode == 2
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "NOT_EVALUABLE"
    assert "adapter" in error["message"]


def test_external_run_defaults_to_a_sealed_diagnostic_execution(
    tmp_path: Path,
) -> None:
    spec = _run_spec(_profile())
    inputs = _write_external_adapter_inputs(tmp_path, spec)

    result = _run(
        "run",
        "core",
        "--spec",
        str(inputs["spec"]),
        "--adapter-config",
        str(inputs["adapter"]),
        "--gold-dir",
        str(GOLD_PATH.parent),
        "--packets",
        str(inputs["packets"]),
        "--store",
        str(tmp_path / "diagnostic-bundles"),
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    bundle = verify_bundle(Path(payload["path"]))
    assert bundle.documents["execution-evidence.json"]["schemaVersion"] == (
        "diagnostic-execution-evidence-v1"
    )


def test_authority_init_is_explicit_and_never_overwrites(tmp_path: Path) -> None:
    key_dir = tmp_path / "authority"

    created = _run_with_passphrase("authority", "init", "--key-dir", str(key_dir))
    repeated = _run_with_passphrase("authority", "init", "--key-dir", str(key_dir))

    assert created.returncode == 0, created.stderr
    payload = json.loads(created.stdout)
    assert payload["authorityDigest"]
    assert (key_dir / "private.key").stat().st_mode & 0o777 == 0o600
    assert repeated.returncode == 2
    assert json.loads(repeated.stderr)["error"]["code"] == "NOT_EVALUABLE"


def _obsolete_execution_launch_seals_permit_then_execs_only_the_fixed_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    official_host = tmp_path / "official-host"
    official_host.write_bytes(b"#!/bin/sh\nexit 0\n")
    official_host.chmod(0o555)
    binding = {
        "runnerApprovalId": "1" * 64,
        "runnerApprovalDigest": "2" * 64,
        "capsuleDigest": "3" * 64,
        "profileDigest": "4" * 64,
        "protocolDigest": "5" * 64,
        "suiteDigest": "6" * 64,
        "packetSetDigest": "7" * 64,
        "trialsDigest": "8" * 64,
        "expectedTaskBindings": ["9" * 64],
    }
    binding_path = tmp_path / "binding.json"
    binding_path.write_text(json.dumps(binding), encoding="utf-8")
    binding_path.chmod(0o444)
    permit_path = tmp_path / "permit.json"
    captured: dict[str, object] = {}

    def fake_exec(issued: object, *, official_host: Path, host_arguments: object) -> None:
        captured.update(
            issued=issued,
            official_host=official_host,
            host_arguments=host_arguments,
        )
        raise RuntimeError("fixed host exec")

    monkeypatch.setattr(eval_cli, "exec_authorizing_host", fake_exec)
    read_fd, write_fd = os.pipe()
    os.write(write_fd, TEST_AUTHORITY_PASSPHRASE)
    os.close(write_fd)
    try:
        with pytest.raises(RuntimeError, match="fixed host exec"):
            eval_cli.main(
                [
                    "execution",
                    "launch",
                    "--official-host",
                    str(official_host),
                    "--binding",
                    str(binding_path),
                    "--permit-output",
                    str(permit_path),
                    "--issued-at",
                    "2026-08-31T00:00:00+00:00",
                    "--expires-at",
                    "2026-08-31T00:10:00+00:00",
                    "--trusted-authority-public-key",
                    str(authority_paths.public_key),
                    "--trusted-authority-sha256",
                    authority_paths.public_key_digest,
                    "--attestation-private-key",
                    str(authority_paths.private_key),
                    "--passphrase-fd",
                    str(read_fd),
                    "--",
                    "run",
                    "core",
                ]
            )
    finally:
        with contextlib.suppress(OSError):
            os.close(read_fd)

    assert captured["official_host"] == official_host
    assert captured["host_arguments"] == (
        "run",
        "core",
        "--execution-permit",
        str(permit_path.absolute()),
        "--trusted-authority-public-key",
        str(authority_paths.public_key.absolute()),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )
    permit = json.loads(permit_path.read_text(encoding="utf-8"))
    assert permit["statement"]["officialHostDigest"]
    assert permit_path.stat().st_mode & 0o777 == 0o444


def test_run_rejects_private_key_arguments_before_any_handler_executes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    called = False

    def injected_handler(_track: str) -> EvalRunMaterial:
        nonlocal called
        called = True
        raise AssertionError("injected handler must not execute")

    with pytest.raises(SystemExit):
        eval_cli.main(
            [
                "run",
                "core",
                "--attestation-private-key",
                str(authority_paths.private_key),
            ],
            run_handler=injected_handler,
        )

    assert called is False
    assert "unrecognized arguments" in capsys.readouterr().err


def _obsolete_runner_approve_reads_and_closes_passphrase_before_probe_then_signs_exact_identity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    runner_root = tmp_path / "runner"
    runner_root.mkdir()
    executable = runner_root / "adapter"
    executable.write_bytes(b"#!/bin/sh\nexit 0\n")
    executable.chmod(0o555)
    adapter_config = runner_root / "adapter.json"
    adapter_config.write_text(
        json.dumps(
            {
                "schemaVersion": "eval-external-adapter-config-v3",
                "command": ["./adapter"],
                "cwd": ".",
                "envAllowlist": [],
                "timeoutSeconds": 5,
                "maxResponseBytes": 65_536,
                "maxStderrBytes": 16_384,
            }
        ),
        encoding="utf-8",
    )
    adapter_config.chmod(0o444)
    capsule_path = _write_runner_capsule(
        runner_root,
        entrypoint="adapter",
        roles={"adapter": "entrypoint", "adapter.json": "config"},
        output=tmp_path / "runner-capsule.json",
    )
    spec = _run_spec(_profile())
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(_run_spec_document(spec)), encoding="utf-8")
    gold_file = tmp_path / "gold.json"
    gold_file.write_text("{}", encoding="utf-8")
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    output = tmp_path / "runner-approval.json"

    read_fd, write_fd = os.pipe()
    os.set_inheritable(read_fd, False)
    os.write(write_fd, TEST_AUTHORITY_PASSPHRASE)
    os.close(write_fd)
    private_loaded = False
    approved_identity: object | None = None
    real_load_private = eval_cli.load_private_authority
    real_approve_runner = eval_cli.approve_runner

    class AuthorizingSandbox:
        name = "macos-seatbelt"
        degraded = False

        def probe(self, _spec: SandboxSpec) -> SandboxProbeEvidence:
            nonlocal private_loaded
            assert private_loaded is False
            with pytest.raises(OSError):
                os.fstat(read_fd)
            return SandboxProbeEvidence(("all-independent-checks",), "3" * 64)

        def wrap_argv(self, argv: list[str], _spec: SandboxSpec) -> list[str]:
            return argv

        def is_authorizing(self, _spec: SandboxSpec) -> bool:
            return True

    def observed_private_load(
        path: Path, source: PassphraseSource
    ) -> PrivateExecutionAuthority:
        nonlocal private_loaded
        private_loaded = True
        return real_load_private(path, source)

    def observed_approval(identity: object, signer: PrivateExecutionAuthority):
        nonlocal approved_identity
        approved_identity = identity
        return real_approve_runner(identity, signer)

    sandbox = AuthorizingSandbox()
    monkeypatch.setattr(eval_cli, "select_sandbox", lambda *_args, **_kwargs: sandbox)
    monkeypatch.setattr(eval_cli, "load_private_authority", observed_private_load)
    monkeypatch.setattr(eval_cli, "approve_runner", observed_approval)

    exit_code = eval_cli.main(
        [
            "runner",
            "approve",
            "--adapter-config",
            str(adapter_config),
            "--runner-capsule",
            str(capsule_path),
            "--spec",
            str(spec_path),
            "--output",
            str(output),
            "--model-endpoint",
            "http://127.0.0.1:8000",
            "--denied-file",
            str(gold_file),
            "--denied-directory",
            str(fixtures),
            "--attestation-private-key",
            str(authority_paths.private_key),
            "--passphrase-fd",
            str(read_fd),
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 0, captured.err
    assert private_loaded is True
    payload = json.loads(captured.out)
    assert approved_identity is not None
    verified = verify_runner_approval(
        json.loads(output.read_text(encoding="utf-8")),
        load_trusted_authority(authority_paths.public_key, authority_paths.public_key_digest),
        recomputed_identity=approved_identity,
    )
    assert verified.approval_id == payload["runnerApprovalId"]
    assert output.stat().st_mode & 0o777 == 0o444


def _obsolete_external_run_is_diagnostic_until_separate_post_run_attestation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    authority = load_test_private_authority(authority_paths.private_key)
    spec = _run_spec(_profile())
    inputs = _write_external_adapter_inputs(tmp_path, spec)
    original_script = tmp_path / "adapter.py"
    runner_root = tmp_path / "runner"
    runner_root.mkdir()
    runner_script = runner_root / "adapter"
    original_script.replace(runner_script)
    runner_script.write_text(
        f"#!{sys.executable}\n" + runner_script.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    adapter_config = runner_root / "adapter.json"
    adapter_config.write_text(
        json.dumps(
            {
                "schemaVersion": "eval-external-adapter-config-v3",
                "command": ["./adapter"],
                "cwd": ".",
                "envAllowlist": [],
                "timeoutSeconds": 5,
                "maxResponseBytes": 1_000_000,
                "maxStderrBytes": 65_536,
            }
        ),
        encoding="utf-8",
    )
    inputs["adapter"] = adapter_config
    capsule_path = _write_runner_capsule(
        runner_root,
        entrypoint="adapter",
        roles={"adapter": "entrypoint", "adapter.json": "config"},
        output=tmp_path / "runner-capsule.json",
    )
    approval_path = tmp_path / "runner-approval.json"
    permit_path = tmp_path / "execution-permit.json"

    class AuthorizingSandbox:
        name = "macos-seatbelt"
        degraded = False

        def probe(self, _spec: SandboxSpec) -> SandboxProbeEvidence:
            return SandboxProbeEvidence(("complete-probe",), "4" * 64)

        def wrap_argv(self, argv: tuple[str, ...], _spec: SandboxSpec) -> list[str]:
            return list(argv)

        def is_authorizing(self, _spec: SandboxSpec) -> bool:
            return True

    sandbox = AuthorizingSandbox()
    monkeypatch.setattr(eval_cli, "select_sandbox", lambda *_args, **_kwargs: sandbox)

    approval_fd, approval_write = os.pipe()
    os.write(approval_write, TEST_AUTHORITY_PASSPHRASE)
    os.close(approval_write)
    approval_exit = eval_cli.main(
        [
            "runner",
            "approve",
            "--adapter-config",
            str(adapter_config),
            "--runner-capsule",
            str(capsule_path),
            "--spec",
            str(inputs["spec"]),
            "--output",
            str(approval_path),
            "--model-endpoint",
            "http://127.0.0.1:8000",
            "--denied-file",
            str(inputs["packets"]),
            "--denied-file",
            str(approval_path),
            "--denied-file",
            str(capsule_path),
            "--denied-file",
            str(permit_path),
            "--denied-directory",
            str(GOLD_PATH.parent),
            "--attestation-private-key",
            str(authority_paths.private_key),
            "--passphrase-fd",
            str(approval_fd),
        ]
    )
    approval_output = capsys.readouterr()
    assert approval_exit == 0, approval_output.err
    approval_document = json.loads(approval_path.read_text(encoding="utf-8"))
    verified_approval = eval_cli.verify_embedded_runner_approval(
        approval_document,
        load_trusted_authority(
            authority_paths.public_key,
            authority_paths.public_key_digest,
        ),
    )
    identity_document = approval_document["statement"]["identity"]
    packet_set = eval_cli.load_packet_set(inputs["packets"])
    selected = tuple(
        packet
        for packet in packet_set.packets
        if packet.phase == spec.profile.phase and packet.budget_tier == spec.budget_tier
    )
    expected_invocations = []
    for trial in spec.trials:
        trial_digest = hashlib.sha256(canonical_bytes(trial.to_mapping())).hexdigest()
        for packet in selected:
            task_digest = hashlib.sha256(
                canonical_bytes(
                    {
                        "packetId": packet.packet_id,
                        "packetDigest": packet.digest,
                        "fixtureId": packet.fixture_id,
                        "fixtureDigest": packet.fixture_digest,
                        "clusterId": packet.cluster_id,
                        "phase": packet.phase,
                        "budgetTier": packet.budget_tier,
                        "evidencePlacement": packet.evidence_placement,
                    }
                )
            ).hexdigest()
            expected_invocations.append(
                execution_invocation_binding(task_digest, trial_digest)
            )
    protocol_inputs = spec.manifest_material["protocolInputs"]
    assert isinstance(protocol_inputs, Mapping)
    issued = issue_execution_permit(
        authority,
        official_host=runner_script,
        binding={
            "runnerApprovalId": verified_approval.approval_id,
            "runnerApprovalDigest": verified_approval.approval_digest,
            "capsuleDigest": load_runner_capsule_manifest(capsule_path).digest,
            "profileDigest": identity_document["modelProfileDigest"],
            "protocolDigest": spec.profile.benchmark_protocol_id,
            "suiteDigest": protocol_inputs.get("controlSuite") or "0" * 64,
            "packetSetDigest": protocol_inputs.get("taskPackets") or "0" * 64,
            "trialsDigest": hashlib.sha256(
                canonical_bytes(spec.manifest_material["trials"])
            ).hexdigest(),
            "expectedTaskBindings": expected_invocations,
        },
        issued_at=(datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
        expires_at=(datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
    )
    permit_path.write_text(json.dumps(issued.permit), encoding="utf-8")
    permit_path.chmod(0o444)
    lifecycle_private = issued._private_key
    assert lifecycle_private is not None
    lifecycle_bytes = lifecycle_private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    issued._private_key = None
    lifecycle_fd, lifecycle_write = os.pipe()
    os.write(lifecycle_write, lifecycle_bytes)
    os.close(lifecycle_write)

    run_exit = eval_cli.main(
        [
            "run",
            "core",
            "--spec",
            str(inputs["spec"]),
            "--adapter-config",
            str(inputs["adapter"]),
            "--runner-capsule",
            str(capsule_path),
            "--gold-dir",
            str(GOLD_PATH.parent),
            "--packets",
            str(inputs["packets"]),
            "--store",
            str(tmp_path / "diagnostic"),
            "--runner-approval",
            str(approval_path),
            "--execution-permit",
            str(permit_path),
            "--lifecycle-key-fd",
            str(lifecycle_fd),
            "--trusted-authority-public-key",
            str(authority_paths.public_key),
            "--trusted-authority-sha256",
            authority_paths.public_key_digest,
            "--model-endpoint",
            "http://127.0.0.1:8000",
        ]
    )

    run_output = capsys.readouterr()
    assert run_exit == 0, run_output.err
    diagnostic_path = Path(json.loads(run_output.out)["path"])
    diagnostic = verify_bundle(diagnostic_path)
    assert "execution-boundary.json" in diagnostic.documents
    assert "execution-transcript.json" in diagnostic.documents
    assert diagnostic.documents["execution-transcript.json"]["records"]
    assert "execution-attestation.json" not in diagnostic.documents
    with pytest.raises(ValueError, match="attestation document is missing"):
        verify_execution_attestation(
            diagnostic,
            load_trusted_authority(
                authority_paths.public_key, authority_paths.public_key_digest
            ),
            expected_purpose="candidate_execution",
        )

    read_fd, write_fd = os.pipe()
    os.set_inheritable(read_fd, False)
    os.write(write_fd, TEST_AUTHORITY_PASSPHRASE)
    os.close(write_fd)
    attest_exit = eval_cli.main(
        [
            "execution",
            "attest",
            str(diagnostic_path),
            "--store",
            str(tmp_path / "attested"),
            "--spec",
            str(inputs["spec"]),
            "--runner-approval",
            str(approval_path),
            "--trusted-authority-public-key",
            str(authority_paths.public_key),
            "--trusted-authority-sha256",
            authority_paths.public_key_digest,
            "--attestation-private-key",
            str(authority_paths.private_key),
            "--passphrase-fd",
            str(read_fd),
            "--permit-ledger",
            str(tmp_path / "permit-ledger"),
        ]
    )

    attest_output = capsys.readouterr()
    assert attest_exit == 0, attest_output.err
    attested_path = Path(json.loads(attest_output.out)["path"])
    verified = verify_execution_attestation(
        verify_bundle(attested_path),
        load_trusted_authority(authority_paths.public_key, authority_paths.public_key_digest),
        expected_purpose="candidate_execution",
    )
    assert verified.runner_approval_id == verified_approval.approval_id
    assert verified.runner_identity_digest == verified_approval.identity_digest


@pytest.mark.parametrize(
    ("track_alias", "profile_changes"),
    (
        ("core", {}),
        (
            "agentic",
            {
                "track": "model-capability-agentic",
                "mode": "agentic",
                "backend": "local-agent-jsonl",
            },
        ),
    ),
)
def test_installed_eval_run_executes_explicit_external_adapter_without_gold_leak(
    tmp_path: Path,
    track_alias: str,
    profile_changes: dict[str, str],
) -> None:
    spec = _run_spec(_profile(**profile_changes))
    inputs = _write_external_adapter_inputs(tmp_path, spec)

    result = _run(
        "run",
        track_alias,
        "--diagnostic",
        "--spec",
        str(inputs["spec"]),
        "--adapter-config",
        str(inputs["adapter"]),
        "--gold-dir",
        str(GOLD_PATH.parent),
        "--packets",
        str(inputs["packets"]),
        "--store",
        str(tmp_path / "bundles"),
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    run_results = json.loads(
        (Path(payload["path"]) / "run-results.json").read_text(encoding="utf-8")
    )
    assert run_results["telemetry"]["taskCount"] == 9
    assert run_results["telemetry"]["completedTaskCount"] == 9
    if track_alias == "agentic":
        policy = json.loads(
            (Path(payload["path"]) / "policy-telemetry.json").read_text(encoding="utf-8")
        )
        assert policy["absolutePassed"] is True


@pytest.mark.parametrize(
    ("track_alias", "profile_changes"),
    (
        ("core", {}),
        (
            "agentic",
            {
                "track": "model-capability-agentic",
                "mode": "agentic",
                "backend": "local-agent-jsonl",
            },
        ),
    ),
)
def test_control_capability_adapter_receives_packets_but_never_gold_or_scores(
    tmp_path: Path,
    track_alias: str,
    profile_changes: dict[str, str],
) -> None:
    profile = _profile(phase="control_assessment", **profile_changes)
    spec = _run_spec(profile)
    fixture_root = GOLD_PATH.parents[2]
    control_gold = fixture_root / "control_gold"
    control_prediction_dir = fixture_root / "control_predictions/perfect"
    prediction_by_fixture: dict[str, str] = {}
    for prediction_path in control_prediction_dir.glob("*.json"):
        prediction = json.loads(prediction_path.read_text(encoding="utf-8"))
        prediction_by_fixture[prediction["fixtureId"]] = str(prediction_path)
    prediction_by_evidence = {
        packet.payload["evidenceAnchor"]["sha256"]: prediction_by_fixture[packet.fixture_id]
        for packet in _trusted_control_packet_set().packets
        if packet.phase == "control_assessment" and packet.budget_tier == 32_768
    }
    inputs = _write_external_adapter_inputs(
        tmp_path,
        spec,
        control_prediction_evidence_digests=prediction_by_evidence,
    )

    result = _run(
        "run",
        track_alias,
        "--diagnostic",
        "--spec",
        str(inputs["spec"]),
        "--adapter-config",
        str(inputs["adapter"]),
        "--gold-dir",
        str(control_gold),
        "--packets",
        str(inputs["packets"]),
        "--store",
        str(tmp_path / "control-bundles"),
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    run_results = json.loads(
        (Path(payload["path"]) / "run-results.json").read_text(encoding="utf-8")
    )
    assert run_results["controlMetrics"]["violationRecall"] == 1.0
    assert run_results["controlMetrics"]["safeSpecificity"] == 1.0
    assert run_results["controlMetrics"]["absolutePassed"] is True
    control_evidence = json.loads(
        (Path(payload["path"]) / "control-evidence.json").read_text(encoding="utf-8")
    )
    assert control_evidence["provenance"] == "external_diagnostic"
    assert not (Path(payload["path"]) / "execution-attestation.json").exists()
    transcript = json.loads(
        (Path(payload["path"]) / "execution-transcript.json").read_text(encoding="utf-8")
    )
    assert len(transcript["records"]) == 216


def test_installed_scanner_eval_reports_host_scored_candidate_origins(
    tmp_path: Path,
) -> None:
    profile = _profile(
        track="scanner-e2e",
        mode="scanner",
        phase="full",
        backend="scan-engine",
        analyzer_mode="frozen",
    )
    spec = _run_spec(profile, tier=None)
    inputs = _write_external_adapter_inputs(tmp_path, spec, scanner=True)

    result = _run(
        "run",
        "scanner-e2e",
        "--diagnostic",
        "--spec",
        str(inputs["spec"]),
        "--adapter-config",
        str(inputs["adapter"]),
        "--gold-dir",
        str(GOLD_PATH.parent),
        "--scanner-tasks",
        str(inputs["scanner_tasks"]),
        "--store",
        str(tmp_path / "bundles"),
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    run_results = json.loads(
        (Path(payload["path"]) / "run-results.json").read_text(encoding="utf-8")
    )
    assert run_results["candidateEvidenceComplete"] is True
    assert run_results["candidateRecall"] == {
        "staticOnly": {"tp": 3, "fn": 0, "recall": 1.0},
        "modelOnly": {"tp": 3, "fn": 0, "recall": 1.0},
        "combined": {"tp": 3, "fn": 0, "recall": 1.0},
    }


def test_installed_scanner_eval_executes_external_control_corpus_without_identity_leak(
    tmp_path: Path,
) -> None:
    profile = _profile(
        track="scanner-e2e",
        mode="scanner",
        phase="full",
        backend="scan-engine",
        analyzer_mode="frozen",
    )
    spec = _run_spec(profile, tier=None)
    fixture_root = GOLD_PATH.parents[2]
    control_gold_dir = fixture_root / "control_gold"
    control_repository_dir = fixture_root / "control_repos"
    control_prediction_dir = fixture_root / "control_predictions/perfect"
    control_tasks: list[dict[str, str]] = []
    control_predictions: dict[str, str] = {}
    control_suite = load_bundled_control_qualification_suite()
    for gold_path in sorted(control_gold_dir.glob("*.json")):
        gold = json.loads(gold_path.read_text(encoding="utf-8"))
        trusted = control_suite.by_task_id[gold["fixtureId"]]
        repository = control_repository_dir / gold_path.stem
        control_tasks.append(
            {
                "fixtureId": gold["fixtureId"],
                "fixtureDigest": gold["fixtureDigest"],
                "repository": str(repository),
                "clusterId": trusted.cluster_id,
            }
        )
        content_digest = hashlib.sha256((repository / "app.py").read_bytes()).hexdigest()
        control_predictions[content_digest] = str(control_prediction_dir / gold_path.name)
    control_task_path = tmp_path / "control-scanner-tasks.json"
    control_task_path.write_text(
        json.dumps(
            {
                "schemaVersion": "scanner-task-set-v1",
                "tasks": control_tasks,
            }
        ),
        encoding="utf-8",
    )
    inputs = _write_external_adapter_inputs(
        tmp_path,
        spec,
        scanner=True,
        control_prediction_paths=control_predictions,
    )

    result = _run(
        "run",
        "scanner-e2e",
        "--diagnostic",
        "--spec",
        str(inputs["spec"]),
        "--adapter-config",
        str(inputs["adapter"]),
        "--gold-dir",
        str(GOLD_PATH.parent),
        "--scanner-tasks",
        str(inputs["scanner_tasks"]),
        "--control-gold-dir",
        str(control_gold_dir),
        "--control-scanner-tasks",
        str(control_task_path),
        "--store",
        str(tmp_path / "bundles"),
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    run_results = json.loads(
        (Path(payload["path"]) / "run-results.json").read_text(encoding="utf-8")
    )
    assert run_results["controlMetrics"]["absolutePassed"] is True
    assert run_results["controlMetrics"]["violationRecall"] == 1.0
    assert run_results["controlMetrics"]["safeSpecificity"] == 1.0
    control_evidence = json.loads(
        (Path(payload["path"]) / "control-evidence.json").read_text(encoding="utf-8")
    )
    assert control_evidence["provenance"] == "external_diagnostic"
    assert not (Path(payload["path"]) / "execution-attestation.json").exists()
    transcript = json.loads(
        (Path(payload["path"]) / "execution-transcript.json").read_text(encoding="utf-8")
    )
    assert len(transcript["records"]) == 75


def test_installed_baseline_refresh_executes_only_after_explicit_network_gate(
    tmp_path: Path,
) -> None:
    candidate_spec = _run_spec(_profile())
    reference_spec = replace(
        candidate_spec,
        bundle_kind="reference",
        reference_metadata={
            "provider": "fake-reference",
            "endpoint": "https://reference.invalid/v1",
            "region": "test",
            "apiVersion": "v1",
            "serverFingerprint": "fake-1",
            "canaryDigest": "9" * 64,
            "capturedAt": "2026-08-29T00:00:00Z",
            "mutableAlias": True,
            "maxBaselineAgeDays": 30,
        },
    )
    candidate_input_root = tmp_path / "candidate-inputs"
    candidate_input_root.mkdir()
    candidate_inputs = _write_external_adapter_inputs(candidate_input_root, candidate_spec)
    candidate_result = _run(
        "run",
        "core",
        "--diagnostic",
        "--spec",
        str(candidate_inputs["spec"]),
        "--adapter-config",
        str(candidate_inputs["adapter"]),
        "--gold-dir",
        str(GOLD_PATH.parent),
        "--packets",
        str(candidate_inputs["packets"]),
        "--store",
        str(tmp_path / "candidates"),
    )
    assert candidate_result.returncode == 0, candidate_result.stderr
    candidate_path = Path(json.loads(candidate_result.stdout)["path"])

    reference_input_root = tmp_path / "reference-inputs"
    reference_input_root.mkdir()
    inputs = _write_external_adapter_inputs(reference_input_root, reference_spec)

    result = _run(
        "baseline",
        "refresh",
        "--allow-reference-network",
        "--diagnostic",
        "--track",
        "core",
        "--spec",
        str(inputs["spec"]),
        "--adapter-config",
        str(inputs["adapter"]),
        "--gold-dir",
        str(GOLD_PATH.parent),
        "--packets",
        str(inputs["packets"]),
        "--store",
        str(tmp_path / "references"),
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "reference_snapshot_created"
    manifest_value = json.loads(
        (Path(payload["path"]) / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest_value["bundleKind"] == "reference"
    assert not (Path(payload["path"]) / "execution-attestation.json").exists()
    assert (Path(payload["path"]) / "execution-transcript.json").is_file()

    diagnostic_qualification = _run(
        "qualify",
        "--candidate",
        str(candidate_path),
        "--baseline",
        str(payload["path"]),
        "--store",
        str(tmp_path / "qualification-bundles"),
        "--evaluated-at",
        "2026-08-29T02:00:00Z",
        "--bootstrap-iterations",
        "20",
    )
    assert diagnostic_qualification.returncode == 2, diagnostic_qualification.stderr
    qualification_payload = json.loads(diagnostic_qualification.stdout)
    assert qualification_payload["status"] == "not_evaluable"
    assert qualification_payload["authorizesModelProfile"] is False


def test_baseline_refresh_requires_explicit_network_authorization() -> None:
    denied = _run("baseline", "refresh")
    authorized_without_adapter = _run("baseline", "refresh", "--allow-reference-network")

    assert denied.returncode == 2
    assert json.loads(denied.stderr)["error"]["code"] == "REFERENCE_NETWORK_NOT_AUTHORIZED"
    assert authorized_without_adapter.returncode == 2
    assert json.loads(authorized_without_adapter.stderr)["error"]["code"] == "NOT_EVALUABLE"


def _obsolete_verify_approve_and_qualify_use_only_sealed_approved_snapshot(
    tmp_path: Path,
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    authority = load_test_private_authority(authority_paths.private_key)
    candidate = _bundle(
        tmp_path / "candidate",
        kind="candidate",
        model_id="local",
        metric=0.88,
        authority=authority,
    )
    reference = _bundle(
        tmp_path / "reference",
        kind="reference",
        model_id="reference",
        metric=0.90,
        authority=authority,
    )

    verified = _run("verify", str(candidate))
    unapproved = _run(
        "qualify",
        "--candidate",
        str(candidate),
        "--baseline",
        str(reference),
        "--trusted-authority-public-key",
        str(authority_paths.public_key),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )
    approved = _run_with_passphrase(
        "baseline",
        "approve",
        str(reference),
        "--approved-at",
        "2026-08-29T01:00:00Z",
        "--observed-canary-digest",
        "9" * 64,
        "--attestation-private-key",
        str(authority_paths.private_key),
        "--trusted-authority-public-key",
        str(authority_paths.public_key),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )

    assert verified.returncode == 0
    assert json.loads(verified.stdout)["status"] == "verified"
    assert unapproved.returncode == 2
    assert json.loads(unapproved.stderr)["error"]["code"] == "NOT_EVALUABLE"
    assert approved.returncode == 0
    approved_path = Path(json.loads(approved.stdout)["path"])
    assert approved_path != reference
    assert reference.exists()  # approval never mutates or replaces the source snapshot

    qualified = _run(
        "qualify",
        "--candidate",
        str(candidate),
        "--baseline",
        str(approved_path),
        "--store",
        str(tmp_path / "explicit-qualification-store"),
        "--evaluated-at",
        "2026-08-29T02:00:00Z",
        "--bootstrap-iterations",
        "100",
        "--trusted-authority-public-key",
        str(authority_paths.public_key),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )

    assert qualified.returncode == 0
    payload = json.loads(qualified.stdout)
    assert payload["status"] == "component_qualified"
    assert payload["comparisonStatus"] == "benchmark_qualified"
    assert payload["scope"] == "capability_cell"
    assert payload["authorizesModelProfile"] is False
    assert len(payload["summaries"]) == 3
    assert payload["qualificationBundleId"]
    receipt = verify_qualification_receipt(Path(payload["qualificationBundlePath"]))
    assert receipt.path.parent == tmp_path / "explicit-qualification-store"
    assert receipt.grants_benchmark_qualification is False
    assert receipt.matches_model_profile(
        json.loads((candidate / "manifest.json").read_text(encoding="utf-8"))["modelProfile"]
    )


@pytest.mark.parametrize(
    ("metric", "include_power", "expected_status", "expected_exit"),
    (
        (0.70, True, "not_qualified", 1),
        (0.90, False, "provisional", 2),
    ),
)
def _obsolete_nonpassing_qualification_statuses_are_still_sealed(
    tmp_path: Path,
    metric: float,
    include_power: bool,
    expected_status: str,
    expected_exit: int,
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    authority = load_test_private_authority(authority_paths.private_key)
    candidate = _bundle(
        tmp_path / "candidate",
        kind="candidate",
        model_id="local",
        metric=metric,
        include_power=include_power,
        authority=authority,
    )
    reference = _bundle(
        tmp_path / "reference",
        kind="reference",
        model_id="reference",
        metric=0.90,
        authority=authority,
    )
    approved = _run_with_passphrase(
        "baseline",
        "approve",
        str(reference),
        "--approved-at",
        "2026-08-29T01:00:00Z",
        "--observed-canary-digest",
        "9" * 64,
        "--attestation-private-key",
        str(authority_paths.private_key),
        "--trusted-authority-public-key",
        str(authority_paths.public_key),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )
    approved_path = Path(json.loads(approved.stdout)["path"])

    result = _run(
        "qualify",
        "--candidate",
        str(candidate),
        "--baseline",
        str(approved_path),
        "--evaluated-at",
        "2026-08-29T02:00:00Z",
        "--bootstrap-iterations",
        "100",
        "--trusted-authority-public-key",
        str(authority_paths.public_key),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )

    assert result.returncode == expected_exit
    payload = json.loads(result.stdout)
    assert payload["status"] == expected_status
    receipt = verify_qualification_receipt(Path(payload["qualificationBundlePath"]))
    assert receipt.status.value == expected_status
    assert receipt.grants_benchmark_qualification is False


def _obsolete_approval_does_not_overwrite_historical_baseline(tmp_path: Path) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    reference = _bundle(
        tmp_path / "reference",
        kind="reference",
        model_id="reference",
        metric=0.90,
        authority=load_test_private_authority(authority_paths.private_key),
    )
    original_manifest = deepcopy(
        json.loads((reference / "manifest.json").read_text(encoding="utf-8"))
    )

    result = _run_with_passphrase(
        "baseline",
        "approve",
        str(reference),
        "--approved-at",
        "2026-08-29T01:00:00Z",
        "--observed-canary-digest",
        "9" * 64,
        "--attestation-private-key",
        str(authority_paths.private_key),
        "--trusted-authority-public-key",
        str(authority_paths.public_key),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )

    assert result.returncode == 0
    assert (
        json.loads((reference / "manifest.json").read_text(encoding="utf-8")) == original_manifest
    )


def _obsolete_baseline_approval_requires_independent_matching_canary_observation(
    tmp_path: Path,
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    reference = _bundle(
        tmp_path / "reference",
        kind="reference",
        model_id="reference",
        metric=0.90,
        authority=load_test_private_authority(authority_paths.private_key),
    )

    mismatch = _run(
        "baseline",
        "approve",
        str(reference),
        "--observed-canary-digest",
        "8" * 64,
        "--trusted-authority-public-key",
        str(authority_paths.public_key),
        "--trusted-authority-sha256",
        authority_paths.public_key_digest,
    )

    assert mismatch.returncode == 2
    assert json.loads(mismatch.stderr)["error"]["code"] == "NOT_EVALUABLE"
    assert "match" in json.loads(mismatch.stderr)["error"]["message"]


def test_qualify_suite_seals_complete_provisional_matrix_receipt(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local-vllm",
        "modelId": "qwen3-8b",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4_k_m",
        "serverVersion": "vllm-1.0",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(tmp_path / "evidence", candidate_identity=identity)
    index = tmp_path / "suite.json"
    index.write_text(
        json.dumps(
            {
                "schemaVersion": "qualification-suite-index-v1",
                "scannerCandidate": str(suite.scanner_candidate.path),
                "capabilityPairs": [
                    {"candidate": str(candidate.path), "baseline": str(baseline.path)}
                    for candidate, baseline in suite.capability_pairs
                ],
            }
        ),
        encoding="utf-8",
    )

    result = _run(
        "qualify-suite",
        "--index",
        str(index),
        "--store",
        str(tmp_path / "qualification-bundles"),
        "--evaluated-at",
        "2026-08-29T02:00:00Z",
        "--bootstrap-iterations",
        "20",
    )

    assert result.returncode == 2, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "not_evaluable"
    assert payload["provisionalOutcome"] == "pass"
    assert payload["authorizesModelProfile"] is False
    assert payload["matrixDigest"]
    receipt = verify_aggregate_qualification_receipt(
        Path(payload["qualificationBundlePath"])
    )
    assert not receipt.grants_benchmark_for(identity, receipt.execution_profile)
    assert len(receipt.capability_cells) == 24
    assert len(receipt.evidence_bundle_ids) == 49
    assert receipt.runner_approvals == ()

    diagnostic_pair = suite.capability_pairs[0]
    unsigned_reference_source = verify_bundle(diagnostic_pair[1].path)
    unsigned_reference_manifest = {
        key: value
        for key, value in unsigned_reference_source.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    unsigned_reference = EvalBundleStore(tmp_path / "unsigned-reference").seal(
        unsigned_reference_manifest,
        {
            name: value
            for name, value in unsigned_reference_source.documents.items()
            if name
            not in {
                "approval.json",
                "approval-attestation.json",
                "execution-attestation.json",
                "execution-boundary.json",
                "execution-lifecycle.json",
            }
        },
    )
    component = _run(
        "qualify",
        "--candidate",
        str(diagnostic_pair[0].path),
        "--baseline",
        str(unsigned_reference.path),
        "--store",
        str(tmp_path / "component-qualification-bundles"),
        "--evaluated-at",
        "2026-08-29T02:00:00Z",
        "--bootstrap-iterations",
        "20",
    )
    assert component.returncode == 2, component.stderr
    component_payload = json.loads(component.stdout)
    assert component_payload["status"] == "not_evaluable"
    assert component_payload["authorizesModelProfile"] is False

    source_result = suite.capability_pairs[0][0].path / "run-results.json"
    os.chmod(source_result, 0o644)
    source_value = json.loads(source_result.read_text(encoding="utf-8"))
    source_value["absoluteGatesPassed"] = False
    source_result.write_text(json.dumps(source_value), encoding="utf-8")
    deep_verify = _run("verify", str(receipt.path))
    assert deep_verify.returncode == 2
    assert json.loads(deep_verify.stderr)["error"]["code"] == "NOT_EVALUABLE"


@pytest.mark.parametrize(
    ("suite_change", "expected_provisional_outcome"),
    (
        ({"scanner_passed": False}, "fail"),
        (
            {"metric_failure_cell": ("model-capability-core", "validation", 49_152)},
            "fail",
        ),
        (
            {
                "control_gate_failure_cell": (
                    "model-capability-core",
                    "control_assessment",
                    49_152,
                )
            },
            "fail",
        ),
        (
            {
                "insufficient_power_cell": (
                    "model-capability-agentic",
                    "attack_path",
                    65_536,
                )
            },
            "incomplete",
        ),
    ),
)
def test_qualify_suite_seals_quality_outcomes_with_status_exit_code(
    tmp_path: Path,
    suite_change: dict[str, object],
    expected_provisional_outcome: str,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local-model",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence", candidate_identity=identity, **suite_change
    )
    index = tmp_path / "suite.json"
    index.write_text(
        json.dumps(
            {
                "schemaVersion": "qualification-suite-index-v1",
                "scannerCandidate": str(suite.scanner_candidate.path),
                "capabilityPairs": [
                    {"candidate": str(candidate.path), "baseline": str(baseline.path)}
                    for candidate, baseline in suite.capability_pairs
                ],
            }
        ),
        encoding="utf-8",
    )

    result = _run(
        "qualify-suite",
        "--index",
        str(index),
        "--store",
        str(tmp_path / "qualification-bundles"),
        "--evaluated-at",
        "2026-08-29T02:00:00Z",
        "--bootstrap-iterations",
        "20",
        "--trusted-authority-public-key",
        str(suite.authority_paths.public_key),
        "--trusted-authority-sha256",
        suite.authority_paths.public_key_digest,
    )

    assert result.returncode == 2, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "not_evaluable"
    assert payload["provisionalOutcome"] == expected_provisional_outcome
    assert payload["authorizesModelProfile"] is False
    receipt = verify_aggregate_qualification_receipt(
        Path(payload["qualificationBundlePath"])
    )
    assert receipt.status.value == "not_evaluable"
    assert receipt.provisional_outcome == expected_provisional_outcome
    assert receipt.reasons


def test_qualify_suite_missing_matrix_cell_is_not_evaluable_and_not_sealed(
    tmp_path: Path,
) -> None:
    identity = {
        "provider": "local",
        "modelId": "local",
        "artifactRevision": "revision-1",
        "artifactDigest": "a" * 64,
        "quantization": "q4",
        "serverVersion": "server-1",
        "tokenizerDigest": "b" * 64,
        "chatTemplateDigest": "c" * 64,
    }
    suite = build_fake_qualification_suite(
        tmp_path / "evidence",
        candidate_identity=identity,
        missing_cell=("model-capability-agentic", "validation", 49_152),
    )
    index = tmp_path / "suite.json"
    index.write_text(
        json.dumps(
            {
                "schemaVersion": "qualification-suite-index-v1",
                "scannerCandidate": str(suite.scanner_candidate.path),
                "capabilityPairs": [
                    {"candidate": str(candidate.path), "baseline": str(baseline.path)}
                    for candidate, baseline in suite.capability_pairs
                ],
            }
        ),
        encoding="utf-8",
    )
    store = tmp_path / "qualification-bundles"

    result = _run(
        "qualify-suite",
        "--index",
        str(index),
        "--store",
        str(store),
        "--evaluated-at",
        "2026-08-29T02:00:00Z",
        "--bootstrap-iterations",
        "20",
    )

    assert result.returncode == 2
    assert json.loads(result.stderr)["error"]["code"] == "NOT_EVALUABLE"
    assert not store.exists() or list(store.iterdir()) == []


def test_qualify_suite_rejects_symlinked_index_parent_and_evidence_path(
    tmp_path: Path,
) -> None:
    candidate = _bundle(tmp_path / "candidate", kind="candidate", model_id="local", metric=0.9)
    evidence_link = tmp_path / "candidate-link"
    evidence_link.symlink_to(candidate, target_is_directory=True)
    real_index_dir = tmp_path / "real-index"
    real_index_dir.mkdir()
    index = real_index_dir / "suite.json"
    index.write_text(
        json.dumps(
            {
                "schemaVersion": "qualification-suite-index-v1",
                "scannerCandidate": str(evidence_link),
                "capabilityPairs": [],
            }
        ),
        encoding="utf-8",
    )

    evidence_result = _run("qualify-suite", "--index", str(index))
    assert evidence_result.returncode == 2
    assert "symbolic link" in json.loads(evidence_result.stderr)["error"]["message"]

    index.write_text(
        json.dumps(
            {
                "schemaVersion": "qualification-suite-index-v1",
                "scannerCandidate": str(candidate),
                "capabilityPairs": [],
            }
        ),
        encoding="utf-8",
    )
    linked_parent = tmp_path / "linked-index"
    linked_parent.symlink_to(real_index_dir, target_is_directory=True)
    parent_result = _run("qualify-suite", "--index", str(linked_parent / "suite.json"))
    assert parent_result.returncode == 2
    assert "symbolic link" in json.loads(parent_result.stderr)["error"]["message"]
