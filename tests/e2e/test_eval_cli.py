from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.agent_sandbox import SandboxProbeEvidence, SandboxSpec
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
    load_trusted_authority,
)
from code_security.evaluation.protocol import EvalProfile
from code_security.evaluation.qualification_receipt import (
    verify_aggregate_qualification_receipt,
    verify_qualification_receipt,
)
from code_security.evaluation.runner import EvalRunMaterial, EvalRunSpec
from code_security.evaluation.runner_identity import (
    SandboxProof,
    approve_runner,
    compute_runner_identity,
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
                "assert request['run']['bundleKind'] in ('candidate', 'reference')",
                "assert len(request['run']['benchmarkProtocolId']) == 64",
                "assert isinstance(request['run']['protocolInputs'], dict)",
                "assert isinstance(request['run']['runtime'], dict)",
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
                    "anchor = request['task']['packet']['payload']['evidenceAnchor'] "
                    "if is_control and request['kind'] != 'scanner' else None"
                ),
                (
                    "context_bytes = request['task']['packet']['payload']['context'].encode() "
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
                "  'protocolVersion': 'code-security-eval-adapter/v1',",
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


def test_runner_approve_reads_and_closes_passphrase_before_probe_then_signs_exact_identity(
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
    runner_root.chmod(0o555)
    adapter_config = tmp_path / "adapter.json"
    adapter_config.write_text(
        json.dumps(
            {
                "schemaVersion": "eval-external-adapter-config-v2",
                "command": [str(executable)],
                "cwd": str(runner_root),
                "envAllowlist": [],
                "timeoutSeconds": 5,
                "maxResponseBytes": 65_536,
                "maxStderrBytes": 16_384,
            }
        ),
        encoding="utf-8",
    )
    adapter_config.chmod(0o444)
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
    real_load_private = eval_cli.load_private_authority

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

    sandbox = AuthorizingSandbox()
    monkeypatch.setattr(eval_cli, "select_sandbox", lambda *_args, **_kwargs: sandbox)
    monkeypatch.setattr(eval_cli, "load_private_authority", observed_private_load)

    exit_code = eval_cli.main(
        [
            "runner",
            "approve",
            "--adapter-config",
            str(adapter_config),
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
    proof = SandboxProof(
        backend="macos-seatbelt",
        profile_digest=eval_cli.sandbox_policy_digest(
            sandbox,
            SandboxSpec(
                snapshot_root=runner_root,
                agent_work=tmp_path / "ignored-work",
                state_dir=tmp_path / "ignored-state",
                model_endpoint=("127.0.0.1", 8000),
                denied_read_files=(
                    authority_paths.private_key,
                    authority_paths.public_key,
                    gold_file,
                ),
                denied_list_directories=(authority_paths.key_dir, fixtures),
                require_parent_process_denial=True,
                authorizing_evaluation=True,
            ),
        ),
        probe_version_digest=eval_cli.SANDBOX_PROBE_VERSION_DIGEST,
        authorizing=True,
    )
    identity = compute_runner_identity(
        adapter_config,
        model_profile=spec.profile.model_profile,
        execution_profile=eval_cli._runner_execution_profile(spec),
        sandbox_proof=proof,
    )
    verified = verify_runner_approval(
        json.loads(output.read_text(encoding="utf-8")),
        load_trusted_authority(authority_paths.public_key, authority_paths.public_key_digest),
        recomputed_identity=identity,
    )
    assert verified.approval_id == payload["runnerApprovalId"]
    assert output.stat().st_mode & 0o777 == 0o444


def test_external_run_is_diagnostic_until_separate_post_run_attestation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authority_paths = initialize_test_authority(tmp_path / "authority")
    authority = load_test_private_authority(authority_paths.private_key)
    spec = _run_spec(_profile())
    inputs = _write_external_adapter_inputs(tmp_path, spec)
    original_config = json.loads(inputs["adapter"].read_text(encoding="utf-8"))
    original_script = tmp_path / "adapter.py"
    runner_root = tmp_path / "runner"
    runner_root.mkdir()
    runner_script = runner_root / "adapter.py"
    original_script.replace(runner_script)
    runner_script.write_text(
        f"#!{sys.executable}\n" + runner_script.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    runner_script.chmod(0o555)
    runner_root.chmod(0o555)
    original_config["command"] = [str(runner_script)]
    original_config["cwd"] = str(runner_root)
    inputs["adapter"].write_text(json.dumps(original_config), encoding="utf-8")
    inputs["adapter"].chmod(0o444)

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
    denied_files = (
        authority_paths.private_key,
        authority_paths.public_key,
        inputs["packets"],
    )
    denied_directories = (authority_paths.key_dir, GOLD_PATH.parent)
    policy_spec = SandboxSpec(
        snapshot_root=runner_root,
        agent_work=tmp_path / "ignored-work",
        state_dir=tmp_path / "ignored-state",
        model_endpoint=("127.0.0.1", 8000),
        denied_read_files=denied_files,
        denied_list_directories=denied_directories,
        require_parent_process_denial=True,
        authorizing_evaluation=True,
    )
    proof = SandboxProof(
        backend="macos-seatbelt",
        profile_digest=eval_cli.sandbox_policy_digest(sandbox, policy_spec),
        probe_version_digest=eval_cli.SANDBOX_PROBE_VERSION_DIGEST,
        authorizing=True,
    )
    identity = compute_runner_identity(
        inputs["adapter"],
        model_profile=spec.profile.model_profile,
        execution_profile=eval_cli._runner_execution_profile(spec),
        sandbox_proof=proof,
    )
    approval = approve_runner(identity, authority)
    approval_path = tmp_path / "runner-approval.json"
    approval_path.write_text(json.dumps(approval.to_mapping()), encoding="utf-8")
    approval_path.chmod(0o444)
    monkeypatch.setattr(eval_cli, "select_sandbox", lambda *_args, **_kwargs: sandbox)

    run_exit = eval_cli.main(
        [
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
            str(tmp_path / "diagnostic"),
            "--runner-approval",
            str(approval_path),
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
            "--adapter-config",
            str(inputs["adapter"]),
            "--spec",
            str(inputs["spec"]),
            "--runner-approval",
            str(approval_path),
            "--model-endpoint",
            "http://127.0.0.1:8000",
            "--denied-file",
            str(inputs["packets"]),
            "--denied-directory",
            str(GOLD_PATH.parent),
            "--trusted-authority-public-key",
            str(authority_paths.public_key),
            "--trusted-authority-sha256",
            authority_paths.public_key_digest,
            "--attestation-private-key",
            str(authority_paths.private_key),
            "--passphrase-fd",
            str(read_fd),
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
    assert verified.runner_approval_id == approval.approval_id
    assert verified.runner_identity_digest == identity.digest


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
    assert control_evidence["provenance"] == "conformance"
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
    assert control_evidence["provenance"] == "conformance"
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
    inputs = _write_external_adapter_inputs(tmp_path, reference_spec)

    result = _run(
        "baseline",
        "refresh",
        "--allow-reference-network",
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


def test_baseline_refresh_requires_explicit_network_authorization() -> None:
    denied = _run("baseline", "refresh")
    authorized_without_adapter = _run("baseline", "refresh", "--allow-reference-network")

    assert denied.returncode == 2
    assert json.loads(denied.stderr)["error"]["code"] == "REFERENCE_NETWORK_NOT_AUTHORIZED"
    assert authorized_without_adapter.returncode == 2
    assert json.loads(authorized_without_adapter.stderr)["error"]["code"] == "NOT_EVALUABLE"


def test_verify_approve_and_qualify_use_only_sealed_approved_snapshot(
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
def test_nonpassing_qualification_statuses_are_still_sealed(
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


def test_approval_does_not_overwrite_historical_baseline(tmp_path: Path) -> None:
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
    )

    assert result.returncode == 0
    assert (
        json.loads((reference / "manifest.json").read_text(encoding="utf-8")) == original_manifest
    )


def test_baseline_approval_requires_independent_matching_canary_observation(
    tmp_path: Path,
) -> None:
    reference = _bundle(tmp_path / "reference", kind="reference", model_id="reference", metric=0.90)

    mismatch = _run(
        "baseline",
        "approve",
        str(reference),
        "--observed-canary-digest",
        "8" * 64,
    )

    assert mismatch.returncode == 2
    assert json.loads(mismatch.stderr)["error"]["code"] == "NOT_EVALUABLE"
    assert "match" in json.loads(mismatch.stderr)["error"]["message"]


def test_qualify_suite_seals_complete_authorizing_matrix_receipt(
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
        "--trusted-authority-public-key",
        str(suite.authority_paths.public_key),
        "--trusted-authority-sha256",
        suite.authority_paths.public_key_digest,
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "benchmark_qualified"
    assert payload["authorizesModelProfile"] is True
    assert payload["matrixDigest"]
    receipt = verify_aggregate_qualification_receipt(
        Path(payload["qualificationBundlePath"]),
        trusted_authority=suite.trusted_authority,
    )
    assert receipt.grants_benchmark_for(identity, receipt.execution_profile)
    assert len(receipt.capability_cells) == 24
    assert len(receipt.evidence_bundle_ids) == 49
    assert len(receipt.runner_approvals) == 49

    source_result = suite.capability_pairs[0][0].path / "run-results.json"
    os.chmod(source_result, 0o644)
    source_value = json.loads(source_result.read_text(encoding="utf-8"))
    source_value["absoluteGatesPassed"] = False
    source_result.write_text(json.dumps(source_value), encoding="utf-8")
    deep_verify = _run("verify", str(receipt.path))
    assert deep_verify.returncode == 2
    assert json.loads(deep_verify.stderr)["error"]["code"] == "NOT_EVALUABLE"


@pytest.mark.parametrize(
    ("suite_change", "expected_status", "expected_exit"),
    (
        ({"scanner_passed": False}, "not_qualified", 1),
        (
            {"metric_failure_cell": ("model-capability-core", "validation", 49_152)},
            "not_qualified",
            1,
        ),
        (
            {
                "control_gate_failure_cell": (
                    "model-capability-core",
                    "control_assessment",
                    49_152,
                )
            },
            "not_qualified",
            1,
        ),
        (
            {
                "insufficient_power_cell": (
                    "model-capability-agentic",
                    "attack_path",
                    65_536,
                )
            },
            "provisional",
            2,
        ),
    ),
)
def test_qualify_suite_seals_quality_outcomes_with_status_exit_code(
    tmp_path: Path,
    suite_change: dict[str, object],
    expected_status: str,
    expected_exit: int,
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

    assert result.returncode == expected_exit, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == expected_status
    assert payload["authorizesModelProfile"] is False
    receipt = verify_aggregate_qualification_receipt(
        Path(payload["qualificationBundlePath"]),
        trusted_authority=suite.trusted_authority,
    )
    assert receipt.status.value == expected_status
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
