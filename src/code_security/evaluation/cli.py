from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, cast
from urllib.parse import urlparse

from code_security.adapters.agent_sandbox import (
    SANDBOX_PROBE_VERSION_DIGEST,
    AgentSandboxError,
    SandboxSpec,
    sandbox_policy_digest,
    select_sandbox,
)
from code_security.contracts.canonical import canonical_bytes

from .bundle_attestation import (
    EXECUTION_BOUNDARY_DOCUMENT,
    EXECUTION_LIFECYCLE_DOCUMENT,
    EXECUTION_TRANSCRIPT_DOCUMENT,
    ExecutionPurpose,
    attest_execution_bundle,
    attest_reference_approval,
    prepare_execution_attestation,
    verify_execution_attestation,
)
from .bundles import EvalBundleError, EvalBundleStore, VerifiedEvalBundle, verify_bundle
from .control_scorer import ControlGoldFixture
from .execution_attestation import (
    ExecutionPermitLedger,
    PassphraseSource,
    TrustedExecutionAuthority,
    consume_lifecycle_key_fd,
    exec_authorizing_host,
    initialize_authority,
    issue_execution_permit,
    load_execution_permit,
    load_private_authority,
    load_trusted_authority,
)
from .external_adapter import (
    ExternalAgenticExecutor,
    ExternalCoreExecutor,
    ExternalExecutionTranscript,
    ExternalJsonAdapter,
    ExternalSandboxBoundary,
    ExternalScannerExecutor,
)
from .protocol import (
    EvalProfile,
    EvalProtocolError,
    PowerAnalysis,
    QualificationStatus,
    TrialBundle,
)
from .qualification import BaselineState, qualify_profile
from .qualification_receipt import (
    AggregateQualificationEvidence,
    seal_aggregate_qualification_receipt,
    seal_qualification_receipt,
    verify_aggregate_qualification_receipt,
    verify_qualification_receipt,
)
from .run_inputs import (
    load_external_adapter_config,
    load_gold_directory,
    load_packet_set,
    load_run_spec,
    load_scanner_tasks,
)
from .runner import EvalRunMaterial, EvalRunner, EvalRunSpec
from .runner_identity import (
    SandboxProof,
    approve_runner,
    compute_runner_identity,
    load_runner_approval,
    load_runner_capsule_manifest,
    materialize_runner_capsule,
    verify_embedded_runner_approval,
    verify_runner_approval,
)
from .scorer import GoldFixture

APPROVAL_SCHEMA_VERSION: Final = "eval-baseline-approval-v1"
_RUN_IDENTITIES: Final = {
    "scanner-e2e": "scanner-e2e",
    "core": "model-capability-core",
    "agentic": "model-capability-agentic",
}

RunHandler = Callable[[str], EvalRunMaterial]
ReferenceRefreshHandler = Callable[[], EvalRunMaterial]


class EvalCliError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="code-security-eval")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="execute a real evaluation adapter")
    run.add_argument("track", choices=tuple(_RUN_IDENTITIES))
    run.add_argument("--store", type=Path, default=Path("eval-bundles"))
    _add_external_execution_arguments(run)

    verify = commands.add_parser("verify", help="verify a sealed evaluation bundle")
    verify.add_argument("bundle", type=Path)
    _add_trusted_authority_arguments(verify, required=False)

    qualify = commands.add_parser(
        "qualify", help="qualify a candidate against an approved baseline snapshot"
    )
    qualify.add_argument("--candidate", type=Path, required=True)
    qualify.add_argument("--baseline", type=Path, required=True)
    qualify.add_argument("--store", type=Path)
    qualify.add_argument("--evaluated-at")
    qualify.add_argument("--bootstrap-iterations", type=int, default=10_000)
    _add_trusted_authority_arguments(qualify, required=False)

    qualify_suite = commands.add_parser(
        "qualify-suite",
        help="seal the complete Scanner/Core/Agentic qualification matrix",
    )
    qualify_suite.add_argument("--index", type=Path, required=True)
    qualify_suite.add_argument("--store", type=Path)
    qualify_suite.add_argument("--evaluated-at")
    qualify_suite.add_argument("--bootstrap-iterations", type=int, default=10_000)
    _add_trusted_authority_arguments(qualify_suite, required=False)

    baseline = commands.add_parser("baseline", help="manage reference baselines")
    baseline_commands = baseline.add_subparsers(dest="baseline_command", required=True)
    refresh = baseline_commands.add_parser(
        "refresh", help="call the configured real reference adapter"
    )
    refresh.add_argument("--allow-reference-network", action="store_true")
    refresh.add_argument("--store", type=Path, default=Path("eval-bundles"))
    refresh.add_argument("--track", choices=("core", "agentic"))
    _add_external_execution_arguments(refresh)

    approve = baseline_commands.add_parser(
        "approve", help="create an immutable approved copy of a reference snapshot"
    )
    approve.add_argument("bundle", type=Path)
    approve.add_argument("--store", type=Path)
    approve.add_argument("--approved-at")
    approve.add_argument("--approved-by", default="manual-review")
    approve.add_argument("--observed-canary-digest", required=True)
    approve.add_argument("--attestation-private-key", type=Path)
    approve.add_argument("--passphrase-fd", type=int)
    _add_trusted_authority_arguments(approve, required=True)

    authority = commands.add_parser("authority", help="manage local evaluation trust")
    authority_commands = authority.add_subparsers(dest="authority_command", required=True)
    authority_init = authority_commands.add_parser(
        "init", help="create a local Ed25519 qualification authority"
    )
    authority_init.add_argument("--key-dir", type=Path, required=True)
    authority_init.add_argument("--passphrase-fd", type=int)

    runner = commands.add_parser("runner", help="manage approved evaluation runners")
    runner_commands = runner.add_subparsers(dest="runner_command", required=True)
    runner_approve = runner_commands.add_parser(
        "approve", help="probe and approve one immutable evaluation runner"
    )
    runner_approve.add_argument("--adapter-config", type=Path, required=True)
    runner_approve.add_argument("--runner-capsule", type=Path, required=True)
    runner_approve.add_argument("--spec", type=Path, required=True)
    runner_approve.add_argument("--output", type=Path, required=True)
    runner_approve.add_argument("--model-endpoint", required=True)
    runner_approve.add_argument("--denied-file", type=Path, action="append", default=[])
    runner_approve.add_argument(
        "--denied-directory", type=Path, action="append", default=[]
    )
    runner_approve.add_argument("--attestation-private-key", type=Path, required=True)
    runner_approve.add_argument("--passphrase-fd", type=int)

    execution = commands.add_parser("execution", help="attest completed evaluation runs")
    execution_commands = execution.add_subparsers(
        dest="execution_command", required=True
    )
    execution_attest = execution_commands.add_parser(
        "attest", help="sign one sealed diagnostic execution"
    )
    execution_attest.add_argument("bundle", type=Path)
    execution_attest.add_argument("--store", type=Path)
    execution_attest.add_argument("--spec", type=Path, required=True)
    execution_attest.add_argument("--runner-approval", type=Path, required=True)
    execution_attest.add_argument(
        "--trusted-authority-public-key", type=Path, required=True
    )
    execution_attest.add_argument("--trusted-authority-sha256", required=True)
    execution_attest.add_argument("--attestation-private-key", type=Path, required=True)
    execution_attest.add_argument("--passphrase-fd", type=int)
    execution_attest.add_argument("--permit-ledger", type=Path, required=True)
    execution_launch = execution_commands.add_parser(
        "launch", help="issue one execution permit and replace this signer with the fixed host"
    )
    execution_launch.add_argument("--official-host", type=Path, required=True)
    execution_launch.add_argument("--binding", type=Path, required=True)
    execution_launch.add_argument("--permit-output", type=Path, required=True)
    execution_launch.add_argument("--issued-at")
    execution_launch.add_argument("--expires-at")
    execution_launch.add_argument(
        "--trusted-authority-public-key", type=Path, required=True
    )
    execution_launch.add_argument("--trusted-authority-sha256", required=True)
    execution_launch.add_argument("--attestation-private-key", type=Path, required=True)
    execution_launch.add_argument("--passphrase-fd", type=int)
    execution_launch.add_argument("host_arguments", nargs=argparse.REMAINDER)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    run_handler: RunHandler | None = None,
    reference_refresh_handler: ReferenceRefreshHandler | None = None,
) -> int:
    parser = build_parser()
    arguments = parser.parse_args(list(argv) if argv is not None else None)
    try:
        _prepare_cli_passphrase(arguments)
        if arguments.command == "run":
            return _run(arguments, run_handler)
        if arguments.command == "authority":
            return _authority_init(arguments)
        if arguments.command == "runner":
            return _runner_approve(arguments)
        if arguments.command == "execution":
            if arguments.execution_command == "launch":
                return _launch_execution(arguments)
            return _attest_execution(arguments)
        if arguments.command == "verify":
            verified = verify_bundle(arguments.bundle)
            trusted_authority = _optional_trusted_authority(arguments)
            verified_bundle_id = verified.bundle_id
            verified_path = verified.path
            if verified.manifest.get("bundleKind") == "qualification":
                if "aggregate-qualification.json" in verified.documents:
                    receipt = verify_aggregate_qualification_receipt(
                        arguments.bundle,
                        trusted_authority=trusted_authority,
                    )
                    verified_bundle_id = receipt.bundle_id
                    verified_path = receipt.path
                elif "qualification.json" in verified.documents:
                    component = verify_qualification_receipt(arguments.bundle)
                    verified_bundle_id = component.bundle_id
                    verified_path = component.path
            elif trusted_authority is not None:
                bundle_kind = verified.manifest.get("bundleKind")
                if bundle_kind == "candidate":
                    verify_execution_attestation(
                        verified,
                        trusted_authority,
                        expected_purpose="candidate_execution",
                    )
                elif bundle_kind == "reference":
                    verify_execution_attestation(
                        verified,
                        trusted_authority,
                        expected_purpose=(
                            "reference_approval"
                            if "approval.json" in verified.documents
                            else "reference_execution"
                        ),
                    )
            _write_json(
                {
                    "status": "verified",
                    "bundleId": verified_bundle_id,
                    "path": str(verified_path),
                }
            )
            return 0
        if arguments.command == "qualify":
            return _qualify(arguments)
        if arguments.command == "qualify-suite":
            return _qualify_suite(arguments)
        if arguments.baseline_command == "refresh":
            return _refresh(arguments, reference_refresh_handler)
        return _approve(arguments)
    except EvalCliError as exc:
        _write_error(exc.code, exc.message)
        return 2
    except (AgentSandboxError, EvalBundleError, EvalProtocolError, OSError, ValueError) as exc:
        _write_error("NOT_EVALUABLE", str(exc))
        return 2


def _run(arguments: argparse.Namespace, handler: RunHandler | None) -> int:
    transcript: ExternalExecutionTranscript | None = None
    boundary: Mapping[str, object] | None = None
    lifecycle: Mapping[str, object] | None = None
    if handler is not None:
        material = handler(arguments.track)
    else:
        material, transcript, boundary, lifecycle = _execute_external(
            arguments, arguments.track, expected_kind="candidate"
        )
    expected_track = _RUN_IDENTITIES[arguments.track]
    manifest = material.manifest
    if manifest.get("bundleKind") != "candidate" or manifest.get("track") != expected_track:
        raise EvalCliError(
            "NOT_EVALUABLE", "evaluation adapter returned the wrong track or bundle kind"
        )
    material = _attach_external_transcript(material, transcript, boundary, lifecycle)
    reference = EvalBundleStore(arguments.store).seal(
        manifest,
        material.documents,
    )
    _write_json(
        {
            "status": "completed",
            "bundleId": reference.bundle_id,
            "path": str(reference.path),
        }
    )
    return 0


def _refresh(
    arguments: argparse.Namespace,
    handler: ReferenceRefreshHandler | None,
) -> int:
    if not arguments.allow_reference_network:
        raise EvalCliError(
            "REFERENCE_NETWORK_NOT_AUTHORIZED",
            "baseline refresh requires --allow-reference-network",
        )
    if handler is not None:
        material = handler()
        transcript = None
        boundary = None
        lifecycle = None
    else:
        if arguments.track is None:
            raise EvalCliError(
                "NOT_EVALUABLE",
                "reference network was authorized but no real reference adapter/config "
                "or track is available",
            )
        material, transcript, boundary, lifecycle = _execute_external(
            arguments,
            arguments.track,
            expected_kind="reference",
        )
    manifest = material.manifest
    if manifest.get("bundleKind") != "reference":
        raise EvalCliError("NOT_EVALUABLE", "reference adapter did not return a reference bundle")
    material = _attach_external_transcript(material, transcript, boundary, lifecycle)
    reference = EvalBundleStore(arguments.store).seal(
        manifest,
        material.documents,
    )
    _write_json(
        {
            "status": "reference_snapshot_created",
            "approved": False,
            "bundleId": reference.bundle_id,
            "path": str(reference.path),
        }
    )
    return 0


def _approve(arguments: argparse.Namespace) -> int:
    source = verify_bundle(arguments.bundle)
    if source.manifest.get("bundleKind") != "reference":
        raise EvalCliError("NOT_EVALUABLE", "only a reference bundle can be approved")
    if "approval.json" in source.documents:
        raise EvalCliError("NOT_EVALUABLE", "reference bundle is already an approved copy")
    reference = source.manifest.get("referenceMetadata")
    if not isinstance(reference, Mapping):
        raise EvalCliError("NOT_EVALUABLE", "reference metadata is missing")
    captured_canary = reference.get("canaryDigest")
    if not isinstance(captured_canary, str):
        raise EvalCliError("NOT_EVALUABLE", "reference canary digest is missing")
    observed_canary = arguments.observed_canary_digest
    _require_digest(observed_canary, "observed canary digest")
    if observed_canary != captured_canary:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "independently observed canary digest must match the captured snapshot",
        )
    approved_at = _parse_datetime(
        arguments.approved_at or datetime.now(UTC).isoformat(), "approved-at"
    )
    approved_by = arguments.approved_by
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise EvalCliError("NOT_EVALUABLE", "approved-by must be non-empty text")

    approval = {
        "schemaVersion": APPROVAL_SCHEMA_VERSION,
        "approved": True,
        "sourceBundleId": source.bundle_id,
        "approvedAt": approved_at.isoformat(),
        "approvedBy": approved_by.strip(),
        "observedCanaryDigest": observed_canary,
    }
    if arguments.attestation_private_key is None:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "reference approval requires the local attestation private key",
        )
    trusted = _required_trusted_authority(arguments)
    verify_execution_attestation(
        source,
        trusted,
        expected_purpose="reference_execution",
    )
    private_key = arguments.attestation_private_key.expanduser().absolute()
    expected_private_key = arguments.trusted_authority_public_key.parent / "private.key"
    if private_key != expected_private_key.expanduser().absolute():
        raise EvalCliError(
            "NOT_EVALUABLE", "signing key is not the configured installation authority"
        )
    authority = load_private_authority(
        private_key,
        _cli_passphrase_source(arguments),
    )
    approved_material = attest_reference_approval(source, approval, authority)
    store = arguments.store or source.path.parent
    approved = EvalBundleStore(store).seal(approved_material.manifest, approved_material.documents)
    _write_json(
        {
            "status": "approved",
            "sourceBundleId": source.bundle_id,
            "bundleId": approved.bundle_id,
            "path": str(approved.path),
        }
    )
    return 0


def _add_external_execution_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--diagnostic",
        action="store_true",
        help="run without authorizing execution evidence",
    )
    parser.add_argument("--spec", type=Path)
    parser.add_argument("--adapter-config", type=Path)
    parser.add_argument("--gold-dir", type=Path)
    parser.add_argument("--packets", type=Path)
    parser.add_argument("--scanner-tasks", type=Path)
    parser.add_argument("--control-gold-dir", type=Path)
    parser.add_argument("--control-scanner-tasks", type=Path)
    parser.add_argument("--runner-approval", type=Path)
    parser.add_argument("--runner-capsule", type=Path)
    parser.add_argument("--execution-permit", type=Path)
    parser.add_argument("--lifecycle-key-fd", type=int)
    parser.add_argument("--trusted-authority-public-key", type=Path)
    parser.add_argument("--trusted-authority-sha256")
    parser.add_argument("--model-endpoint")
    parser.add_argument("--denied-file", type=Path, action="append", default=[])
    parser.add_argument("--denied-directory", type=Path, action="append", default=[])


def _add_trusted_authority_arguments(parser: argparse.ArgumentParser, *, required: bool) -> None:
    parser.add_argument("--trusted-authority-public-key", type=Path, required=required)
    parser.add_argument("--trusted-authority-sha256", required=required)


def _execute_external(
    arguments: argparse.Namespace,
    track_alias: str,
    *,
    expected_kind: str,
) -> tuple[
    EvalRunMaterial,
    ExternalExecutionTranscript,
    Mapping[str, object] | None,
    Mapping[str, object] | None,
]:
    missing = [
        name for name in ("spec", "adapter_config", "gold_dir") if getattr(arguments, name) is None
    ]
    if missing:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "no real evaluation adapter/config is available; missing "
            f"{', '.join('--' + name.replace('_', '-') for name in missing)}; "
            "fixture predictions cannot be used as execution results",
        )
    spec = load_run_spec(arguments.spec)
    if spec.bundle_kind != expected_kind:
        raise EvalCliError(
            "NOT_EVALUABLE",
            f"evaluation run spec bundleKind must be {expected_kind}",
        )
    expected_track = _RUN_IDENTITIES[track_alias]
    if spec.profile.track != expected_track:
        raise EvalCliError("NOT_EVALUABLE", "evaluation run spec track does not match the command")
    gold = load_gold_directory(arguments.gold_dir, phase=spec.profile.phase)
    with _external_adapter(arguments, spec) as adapter:
        if track_alias == "scanner-e2e":
            if arguments.scanner_tasks is None or arguments.packets is not None:
                raise EvalCliError(
                    "NOT_EVALUABLE",
                    "scanner-e2e requires --scanner-tasks and forbids --packets",
                )
            has_control_gold = arguments.control_gold_dir is not None
            has_control_tasks = arguments.control_scanner_tasks is not None
            if has_control_gold != has_control_tasks:
                raise EvalCliError(
                    "NOT_EVALUABLE",
                    "scanner-e2e control corpus requires both --control-gold-dir "
                    "and --control-scanner-tasks",
                )
            control_gold = (
                None
                if arguments.control_gold_dir is None
                else load_gold_directory(
                    arguments.control_gold_dir,
                    phase="control_assessment",
                )
            )
            control_tasks = (
                ()
                if arguments.control_scanner_tasks is None
                else load_scanner_tasks(arguments.control_scanner_tasks)
            )
            scanner_tasks = load_scanner_tasks(arguments.scanner_tasks)
            material = EvalRunner(
                scanner_executor=ExternalScannerExecutor(
                    adapter,
                    spec,
                    control_task_keys=frozenset(
                        (task.fixture_id, task.fixture_digest) for task in control_tasks
                    ),
                )
            ).run_scanner(
                spec,
                scanner_tasks,
                cast(Mapping[str, GoldFixture], gold),
                control_tasks=control_tasks,
                control_gold=cast(Mapping[str, ControlGoldFixture] | None, control_gold),
            )
        else:
            if (
                arguments.packets is None
                or arguments.scanner_tasks is not None
                or arguments.control_gold_dir is not None
                or arguments.control_scanner_tasks is not None
            ):
                raise EvalCliError(
                    "NOT_EVALUABLE",
                    f"{track_alias} requires --packets and forbids --scanner-tasks",
                )
            packets = load_packet_set(arguments.packets)
            if track_alias == "core":
                material = EvalRunner(
                    core_executor=ExternalCoreExecutor(adapter, spec)
                ).run_core(spec, packets, gold)
            else:
                material = EvalRunner(
                    agentic_executor=ExternalAgenticExecutor(adapter, spec)
                ).run_agentic(spec, packets, gold)
        transcript = adapter.transcript
        boundary = adapter.boundary_evidence
        lifecycle = adapter.lifecycle_evidence
    return material, transcript, boundary, lifecycle


@contextmanager
def _external_adapter(
    arguments: argparse.Namespace,
    spec: EvalRunSpec,
) -> Iterator[ExternalJsonAdapter]:
    original_config = load_external_adapter_config(arguments.adapter_config)
    boundary_values = (
        arguments.runner_approval,
        arguments.runner_capsule,
        arguments.execution_permit,
        arguments.lifecycle_key_fd,
        arguments.trusted_authority_public_key,
        arguments.trusted_authority_sha256,
        arguments.model_endpoint,
    )
    if all(value is None for value in boundary_values):
        if not arguments.diagnostic:
            raise EvalCliError(
                "NOT_EVALUABLE",
                "external execution requires explicit --diagnostic or the complete "
                "authorizing execution boundary",
            )
        yield ExternalJsonAdapter(original_config)
        return
    if arguments.diagnostic:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "--diagnostic cannot be combined with authorizing execution inputs",
        )
    if any(value is None for value in boundary_values):
        raise EvalCliError(
            "NOT_EVALUABLE",
            "authorizing execution requires capsule, permit, lifecycle fd, runner approval, "
            "trusted authority, and model endpoint",
        )
    trusted = load_trusted_authority(
        arguments.trusted_authority_public_key,
        arguments.trusted_authority_sha256,
    )
    approval = load_runner_approval(arguments.runner_approval)
    permit = load_execution_permit(arguments.execution_permit)
    lifecycle_signer = consume_lifecycle_key_fd(
        arguments.lifecycle_key_fd,
        permit,
        trusted,
    )
    arguments.lifecycle_key_fd = None
    capsule_manifest = load_runner_capsule_manifest(arguments.runner_capsule)
    denied_files, denied_directories = _execution_denied_paths(arguments)
    with tempfile.TemporaryDirectory(prefix="cse-evaluation-") as temporary:
        temporary_root = Path(temporary).resolve()
        staged_runner = temporary_root / "runner"
        work = temporary_root / "work"
        state = temporary_root / "state"
        try:
            config_relative = arguments.adapter_config.expanduser().absolute().relative_to(
                original_config.cwd.expanduser().absolute()
            )
        except ValueError as exc:
            raise EvalCliError(
                "NOT_EVALUABLE", "authorizing Adapter config must be inside the capsule source"
            ) from exc
        capsule = materialize_runner_capsule(
            capsule_manifest,
            original_config.cwd,
            staged_runner,
            denied_roots=(*denied_files, *denied_directories),
        )
        staged_config_path = staged_runner / config_relative
        staged_config = load_external_adapter_config(staged_config_path)
        if staged_config.cwd != staged_runner:
            raise EvalCliError(
                "NOT_EVALUABLE", "authorizing Adapter config cwd must be the capsule root"
            )
        if (staged_runner / staged_config.command[0]) != capsule.entrypoint:
            raise EvalCliError(
                "NOT_EVALUABLE", "authorizing Adapter command is not the capsule entrypoint"
            )
        work.mkdir()
        state.mkdir()
        sandbox_spec = SandboxSpec(
            snapshot_root=staged_runner,
            agent_work=work,
            state_dir=state,
            model_endpoint=_model_endpoint(arguments.model_endpoint),
            denied_read_files=denied_files,
            denied_list_directories=denied_directories,
            require_parent_process_denial=True,
            authorizing_evaluation=True,
        )
        sandbox = select_sandbox(sandbox_spec, allow_unsandboxed=False)
        probe = sandbox.probe(sandbox_spec)
        if probe is None or not sandbox.is_authorizing(sandbox_spec):
            raise EvalCliError(
                "NOT_EVALUABLE", "external runner sandbox is diagnostic only"
            )
        proof = SandboxProof(
            backend=sandbox.name,
            profile_digest=sandbox_policy_digest(sandbox, sandbox_spec),
            probe_version_digest=SANDBOX_PROBE_VERSION_DIGEST,
            authorizing=True,
        )
        identity = compute_runner_identity(
            staged_config_path,
            model_profile=spec.profile.model_profile,
            execution_profile=_runner_execution_profile(spec),
            sandbox_proof=proof,
            capsule_digest=capsule.digest,
        )
        verified = verify_runner_approval(
            approval,
            trusted,
            recomputed_identity=identity,
        )
        permit_binding = lifecycle_signer.binding
        if (
            permit_binding.get("runnerApprovalId") != verified.approval_id
            or permit_binding.get("runnerApprovalDigest") != verified.approval_digest
            or permit_binding.get("capsuleDigest") != capsule.digest
            or permit_binding.get("profileDigest") != identity.model_profile_digest
            or permit_binding.get("protocolDigest")
            != spec.manifest_material["benchmarkProtocolId"]
        ):
            raise EvalCliError(
                "NOT_EVALUABLE", "execution permit does not match the staged execution"
            )
        boundary = ExternalSandboxBoundary(
            sandbox,
            sandbox_spec,
            probe,
            verified.approval_id,
            verified.approval_digest,
            verified.identity_digest,
            verified.authority_digest,
            capsule.digest,
            capsule.verify,
        )
        yield ExternalJsonAdapter(
            staged_config,
            sandbox_boundary=boundary,
            lifecycle_signer=lifecycle_signer,
        )


def _execution_denied_paths(
    arguments: argparse.Namespace,
) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    public_key = arguments.trusted_authority_public_key.expanduser().absolute()
    authority_dir = public_key.parent
    private_key = authority_dir / "private.key"
    file_inputs = (
        arguments.packets,
        arguments.scanner_tasks,
        arguments.control_scanner_tasks,
        arguments.runner_approval,
        arguments.runner_capsule,
        arguments.execution_permit,
    )
    directory_inputs = (arguments.gold_dir, arguments.control_gold_dir)
    denied_files = tuple(
        dict.fromkeys(
            (
                private_key,
                public_key,
                *(
                    Path(path).expanduser().absolute()
                    for path in file_inputs
                    if path is not None
                ),
                *(Path(path).expanduser().absolute() for path in arguments.denied_file),
            )
        )
    )
    denied_directories = tuple(
        dict.fromkeys(
            (
                authority_dir,
                *_packaged_evaluation_trust_roots(),
                *(
                    Path(path).expanduser().absolute()
                    for path in directory_inputs
                    if path is not None
                ),
                *(
                    Path(path).expanduser().absolute()
                    for path in arguments.denied_directory
                ),
            )
        )
    )
    return denied_files, denied_directories


def _qualify(arguments: argparse.Namespace) -> int:
    candidate = verify_bundle(arguments.candidate)
    baseline = verify_bundle(arguments.baseline)
    if candidate.manifest.get("bundleKind") != "candidate":
        raise EvalCliError("NOT_EVALUABLE", "candidate bundle kind is not candidate")
    if baseline.manifest.get("bundleKind") != "reference":
        raise EvalCliError("NOT_EVALUABLE", "baseline bundle kind is not reference")
    trusted_authority = _required_trusted_authority(arguments)
    verify_execution_attestation(
        candidate, trusted_authority, expected_purpose="candidate_execution"
    )
    verify_execution_attestation(baseline, trusted_authority, expected_purpose="reference_approval")
    raw_approval = baseline.documents.get("approval.json")
    if raw_approval is None:
        approval: Mapping[str, Any] | None = None
    elif isinstance(raw_approval, Mapping):
        approval = cast(Mapping[str, Any], raw_approval)
        _validate_approval(approval)
    else:
        raise EvalCliError("NOT_EVALUABLE", "baseline approval document is malformed")

    candidate_profile = _profile(candidate)
    reference_profile = _profile(baseline)
    candidate_trials = _trials(candidate)
    reference_trials = _trials(baseline)
    power = _optional_power(candidate)
    run_results = _document(candidate, "run-results.json")
    absolute_gates = run_results.get("absoluteGatesPassed")
    if not isinstance(absolute_gates, bool):
        raise EvalCliError("NOT_EVALUABLE", "candidate run is missing its absolute gate result")
    reference_metadata = baseline.manifest.get("referenceMetadata")
    if not isinstance(reference_metadata, Mapping):
        raise EvalCliError("NOT_EVALUABLE", "baseline reference metadata is missing")
    captured_at = _parse_datetime(reference_metadata.get("capturedAt"), "capturedAt")
    sealed_canary = _require_digest(reference_metadata.get("canaryDigest"), "sealed canary digest")
    observed_canary = (
        sealed_canary
        if approval is None
        else _require_digest(approval.get("observedCanaryDigest"), "observed canary digest")
    )
    mutable_alias = reference_metadata.get("mutableAlias")
    if not isinstance(mutable_alias, bool):
        raise EvalCliError("NOT_EVALUABLE", "reference mutableAlias is invalid")
    raw_max_age = reference_metadata.get("maxBaselineAgeDays")
    if raw_max_age is not None and (
        isinstance(raw_max_age, bool) or not isinstance(raw_max_age, int)
    ):
        raise EvalCliError("NOT_EVALUABLE", "reference maxBaselineAgeDays is invalid")

    evaluated_at = _parse_datetime(
        arguments.evaluated_at or datetime.now(UTC).isoformat(), "evaluated-at"
    )
    assessment = qualify_profile(
        candidate_profile,
        reference_profile,
        candidate_trials,
        reference_trials,
        power_analysis=power,
        absolute_gates_passed=absolute_gates,
        baseline=BaselineState(
            bundle_id=baseline.bundle_id,
            benchmark_protocol_id=str(baseline.manifest["benchmarkProtocolId"]),
            approved=approval is not None,
            captured_at=captured_at,
            mutable_alias=mutable_alias,
            max_baseline_age_days=cast(int | None, raw_max_age),
            sealed_canary_digest=sealed_canary,
            observed_canary_digest=observed_canary,
        ),
        evaluated_at=evaluated_at,
        bootstrap_iterations=arguments.bootstrap_iterations,
    )
    receipt = seal_qualification_receipt(
        EvalBundleStore(arguments.store or _default_qualification_store(candidate)),
        candidate=candidate,
        baseline=baseline,
        assessment=assessment,
        evaluated_at=evaluated_at,
    )
    assessment_mapping = assessment.to_mapping()
    payload = {
        **assessment_mapping,
        "status": (
            "component_qualified"
            if assessment.status is QualificationStatus.BENCHMARK_QUALIFIED
            else assessment.status.value
        ),
        "comparisonStatus": assessment.status.value,
        "scope": "capability_cell",
        "authorizesModelProfile": False,
        "candidateBundleId": candidate.bundle_id,
        "baselineBundleId": baseline.bundle_id,
        "qualificationBundleId": receipt.bundle_id,
        "qualificationBundlePath": str(receipt.path),
    }
    _write_json(payload)
    if assessment.status is QualificationStatus.BENCHMARK_QUALIFIED:
        return 0
    if assessment.status is QualificationStatus.NOT_QUALIFIED:
        return 1
    return 2


def _default_qualification_store(candidate: VerifiedEvalBundle) -> Path:
    return candidate.path.parent.parent / "qualification-bundles"


def _qualify_suite(arguments: argparse.Namespace) -> int:
    index_path = _resolve_without_symlinks(arguments.index, "qualification suite index")
    if not index_path.is_file():
        raise EvalCliError("NOT_EVALUABLE", "qualification suite index is missing or unsafe")
    try:
        raw_index = json.loads(index_path.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise EvalCliError(
            "NOT_EVALUABLE", f"qualification suite index is not valid JSON: {exc}"
        ) from exc
    if not isinstance(raw_index, Mapping):
        raise EvalCliError("NOT_EVALUABLE", "qualification suite index must be an object")
    index = cast(Mapping[str, Any], raw_index)
    if set(index) != {"schemaVersion", "scannerCandidate", "capabilityPairs"}:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "qualification suite index must contain exactly schemaVersion, "
            "scannerCandidate, and capabilityPairs",
        )
    if index.get("schemaVersion") != "qualification-suite-index-v1":
        raise EvalCliError(
            "NOT_EVALUABLE", "qualification suite index schemaVersion is unsupported"
        )
    scanner = verify_bundle(
        _index_bundle_path(index.get("scannerCandidate"), index_path, "scannerCandidate")
    )
    raw_pairs = index.get("capabilityPairs")
    if not isinstance(raw_pairs, list):
        raise EvalCliError("NOT_EVALUABLE", "qualification suite capabilityPairs must be an array")
    pairs: list[tuple[VerifiedEvalBundle, VerifiedEvalBundle]] = []
    for item_index, raw_pair in enumerate(raw_pairs):
        if not isinstance(raw_pair, Mapping) or set(raw_pair) != {
            "candidate",
            "baseline",
        }:
            raise EvalCliError(
                "NOT_EVALUABLE",
                f"qualification suite capabilityPairs[{item_index}] is malformed",
            )
        pair = cast(Mapping[str, Any], raw_pair)
        candidate = verify_bundle(
            _index_bundle_path(
                pair.get("candidate"), index_path, f"capabilityPairs[{item_index}].candidate"
            )
        )
        baseline = verify_bundle(
            _index_bundle_path(
                pair.get("baseline"), index_path, f"capabilityPairs[{item_index}].baseline"
            )
        )
        pairs.append((candidate, baseline))
    evaluated_at = _parse_datetime(
        arguments.evaluated_at or datetime.now(UTC).isoformat(), "evaluated-at"
    )
    store = arguments.store or index_path.parent / "qualification-bundles"
    receipt = seal_aggregate_qualification_receipt(
        EvalBundleStore(store),
        evidence=AggregateQualificationEvidence(scanner, tuple(pairs)),
        evaluated_at=evaluated_at,
        trusted_authority=_required_trusted_authority(arguments),
        bootstrap_iterations=arguments.bootstrap_iterations,
    )
    _write_json(
        {
            "status": receipt.status.value,
            "authorizesModelProfile": receipt.grants_benchmark_qualification,
            "qualificationBundleId": receipt.bundle_id,
            "qualificationBundlePath": str(receipt.path),
            "candidateModelProfileDigest": receipt.candidate_model_profile_digest,
            "matrixDigest": receipt.matrix_digest,
            "evidenceBundleIds": list(receipt.evidence_bundle_ids),
        }
    )
    if receipt.status is QualificationStatus.BENCHMARK_QUALIFIED:
        return 0
    if receipt.status is QualificationStatus.NOT_QUALIFIED:
        return 1
    return 2


def _index_bundle_path(value: object, index_path: Path, context: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise EvalCliError("NOT_EVALUABLE", f"{context} must be a non-empty path")
    raw = Path(value)
    candidate = raw if raw.is_absolute() else index_path.parent / raw
    return _resolve_without_symlinks(candidate, context)


def _resolve_without_symlinks(path: Path, context: str) -> Path:
    absolute = path.expanduser().absolute()
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        if current.is_symlink():
            raise EvalCliError("NOT_EVALUABLE", f"{context} traverses a symbolic link")
    return absolute.resolve()


def _profile(bundle: VerifiedEvalBundle) -> EvalProfile:
    value = _document(bundle, "profile.json")
    profile = EvalProfile.from_mapping(value)
    manifest = bundle.manifest
    for field, actual in (
        ("track", profile.track),
        ("mode", profile.mode),
        ("phase", profile.phase),
        ("backend", profile.backend),
        ("benchmarkProtocolId", profile.benchmark_protocol_id),
    ):
        if manifest.get(field) != actual:
            raise EvalCliError(
                "NOT_EVALUABLE", f"profile document does not match manifest field {field}"
            )
    return profile


def _trials(bundle: VerifiedEvalBundle) -> TrialBundle:
    return TrialBundle.from_mapping(_document(bundle, "trial-bundle.json"))


def _optional_power(bundle: VerifiedEvalBundle) -> PowerAnalysis | None:
    value = bundle.documents.get("power-analysis.json")
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise EvalCliError("NOT_EVALUABLE", "power-analysis.json must be an object")
    return PowerAnalysis.from_mapping(value)


def _document(bundle: VerifiedEvalBundle, path: str) -> Mapping[str, Any]:
    value = bundle.documents.get(path)
    if not isinstance(value, Mapping):
        raise EvalCliError("NOT_EVALUABLE", f"sealed bundle is missing {path}")
    return cast(Mapping[str, Any], value)


def _validate_approval(value: Mapping[str, Any]) -> None:
    expected = {
        "schemaVersion",
        "approved",
        "sourceBundleId",
        "approvedAt",
        "approvedBy",
        "observedCanaryDigest",
    }
    if set(value) != expected or value.get("schemaVersion") != APPROVAL_SCHEMA_VERSION:
        raise EvalCliError("NOT_EVALUABLE", "baseline approval document is malformed")
    _require_digest(value.get("sourceBundleId"), "approval source bundle ID")
    _require_digest(value.get("observedCanaryDigest"), "observed canary digest")
    _parse_datetime(value.get("approvedAt"), "approval timestamp")
    approved_by = value.get("approvedBy")
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise EvalCliError("NOT_EVALUABLE", "baseline approver is missing")


def _parse_datetime(value: object, context: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise EvalCliError("NOT_EVALUABLE", f"{context} must be an RFC 3339 datetime")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvalCliError("NOT_EVALUABLE", f"{context} must be an RFC 3339 datetime") from exc
    if parsed.tzinfo is None:
        raise EvalCliError("NOT_EVALUABLE", f"{context} must include a timezone")
    return parsed


def _require_digest(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise EvalCliError("NOT_EVALUABLE", f"{context} must be a sha256 digest")
    return value


def _authority_init(arguments: argparse.Namespace) -> int:
    paths = initialize_authority(
        arguments.key_dir,
        _cli_passphrase_source(arguments),
    )
    _write_json(
        {
            "status": "initialized",
            "keyDir": str(paths.key_dir),
            "privateKey": str(paths.private_key),
            "publicKey": str(paths.public_key),
            "authorityDigest": paths.public_key_digest,
        }
    )
    return 0


def _runner_approve(arguments: argparse.Namespace) -> int:
    spec = load_run_spec(arguments.spec)
    adapter_config = load_external_adapter_config(arguments.adapter_config)
    capsule_manifest = load_runner_capsule_manifest(arguments.runner_capsule)
    endpoint = _model_endpoint(arguments.model_endpoint)
    private_key = arguments.attestation_private_key.expanduser().absolute()
    public_key = private_key.parent / "public.key"
    denied_files = tuple(
        dict.fromkeys(
            (
                private_key,
                public_key,
                *(Path(path).expanduser().absolute() for path in arguments.denied_file),
            )
        )
    )
    denied_directories = tuple(
        dict.fromkeys(
            (
                private_key.parent,
                *_packaged_evaluation_trust_roots(),
                *(Path(path).expanduser().absolute() for path in arguments.denied_directory),
            )
        )
    )
    if not arguments.denied_file or not arguments.denied_directory:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "runner approval requires explicit authority and gold/fixture denied paths",
    )
    with tempfile.TemporaryDirectory(prefix="cse-runner-approval-") as temporary:
        temporary_root = Path(temporary).resolve()
        staged_runner = temporary_root / "runner"
        work = temporary_root / "work"
        state = temporary_root / "state"
        work.mkdir()
        state.mkdir()
        try:
            config_relative = arguments.adapter_config.expanduser().absolute().relative_to(
                adapter_config.cwd.expanduser().absolute()
            )
        except ValueError as exc:
            raise EvalCliError(
                "NOT_EVALUABLE", "runner Adapter config must be inside the capsule source"
            ) from exc
        capsule = materialize_runner_capsule(
            capsule_manifest,
            adapter_config.cwd,
            staged_runner,
            denied_roots=(*denied_files, *denied_directories),
        )
        staged_config_path = staged_runner / config_relative
        staged_config = load_external_adapter_config(staged_config_path)
        if (
            staged_config.cwd != staged_runner
            or (staged_runner / staged_config.command[0]) != capsule.entrypoint
        ):
            raise EvalCliError(
                "NOT_EVALUABLE", "runner Adapter config does not target its staged capsule"
            )
        sandbox_spec = SandboxSpec(
            snapshot_root=staged_runner,
            agent_work=work,
            state_dir=state,
            model_endpoint=endpoint,
            denied_read_files=denied_files,
            denied_list_directories=denied_directories,
            require_parent_process_denial=True,
            authorizing_evaluation=True,
        )
        sandbox = select_sandbox(sandbox_spec, allow_unsandboxed=False)
        probe_evidence = sandbox.probe(sandbox_spec)
        if probe_evidence is None or not sandbox.is_authorizing(sandbox_spec):
            raise EvalCliError(
                "NOT_EVALUABLE",
                "runner sandbox is diagnostic and cannot be approved",
            )
        sandbox_proof = SandboxProof(
            backend=sandbox.name,
            profile_digest=sandbox_policy_digest(sandbox, sandbox_spec),
            probe_version_digest=SANDBOX_PROBE_VERSION_DIGEST,
            authorizing=True,
        )
        identity = compute_runner_identity(
            staged_config_path,
            model_profile=spec.profile.model_profile,
            execution_profile=_runner_execution_profile(spec),
            sandbox_proof=sandbox_proof,
            capsule_digest=capsule.digest,
        )
    authority = load_private_authority(
        private_key,
        _cli_passphrase_source(arguments),
    )
    approval = approve_runner(identity, authority)
    output = arguments.output.expanduser().absolute()
    _write_new_readonly_json(output, approval.to_mapping())
    _write_json(
        {
            "status": "runner_approved",
            "runnerApprovalId": approval.approval_id,
            "runnerApprovalDigest": approval.approval_digest,
            "runnerIdentityDigest": identity.digest,
            "authorityDigest": authority.public_key_digest,
            "path": str(output),
        }
    )
    return 0


def _packaged_evaluation_trust_roots() -> tuple[Path, ...]:
    """Host-only resources that an authorizing Adapter may never read or stage."""

    packaged = Path(__file__).resolve().parents[1] / "resources" / "evaluation"
    return (packaged,)


def _attest_execution(arguments: argparse.Namespace) -> int:
    source = verify_bundle(arguments.bundle)
    if source.manifest.get("bundleKind") not in {"candidate", "reference"}:
        raise EvalCliError(
            "NOT_EVALUABLE", "only candidate or reference executions can be attested"
        )
    if "execution-attestation.json" in source.documents:
        raise EvalCliError("NOT_EVALUABLE", "execution bundle is already attested")
    spec = load_run_spec(arguments.spec)
    expected_manifest = spec.manifest_material
    source_manifest = {
        key: value
        for key, value in source.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    if canonical_bytes(source_manifest) != canonical_bytes(expected_manifest):
        raise EvalCliError(
            "NOT_EVALUABLE", "diagnostic execution does not match the supplied run spec"
        )
    trusted = load_trusted_authority(
        arguments.trusted_authority_public_key,
        arguments.trusted_authority_sha256,
    )
    approval = load_runner_approval(arguments.runner_approval)
    boundary = _diagnostic_boundary(source)
    if boundary["authorityDigest"] != trusted.public_key_digest:
        raise EvalCliError(
            "NOT_EVALUABLE", "diagnostic execution authority does not match installation trust"
        )
    verified_approval = verify_embedded_runner_approval(approval, trusted)
    if any(
        boundary[key] != expected
        for key, expected in (
            ("runnerApprovalId", verified_approval.approval_id),
            ("runnerApprovalDigest", verified_approval.approval_digest),
            ("runnerIdentityDigest", verified_approval.identity_digest),
        )
    ):
        raise EvalCliError(
            "NOT_EVALUABLE", "diagnostic execution runner approval does not match"
        )
    ledger = (
        ExecutionPermitLedger.load(arguments.permit_ledger)
        if arguments.permit_ledger.exists()
        else ExecutionPermitLedger.create(arguments.permit_ledger)
    )
    purpose: ExecutionPurpose = (
        "candidate_execution"
        if source.manifest.get("bundleKind") == "candidate"
        else "reference_execution"
    )
    prepared = prepare_execution_attestation(
        source,
        trusted,
        verified_approval,
        approval,
        ledger,
        purpose=purpose,
    )
    private_key = arguments.attestation_private_key.expanduser().absolute()
    expected_private_key = arguments.trusted_authority_public_key.parent / "private.key"
    if private_key != expected_private_key.expanduser().absolute():
        raise EvalCliError(
            "NOT_EVALUABLE", "signing key is not the configured installation authority"
        )
    authority = load_private_authority(
        private_key,
        _cli_passphrase_source(arguments),
    )
    attested_material = attest_execution_bundle(
        source,
        authority,
        verified_approval,
        approval,
        purpose=purpose,
        prepared=prepared,
    )
    attested = EvalBundleStore(arguments.store or source.path.parent).seal(
        attested_material.manifest,
        attested_material.documents,
    )
    _write_json(
        {
            "status": "execution_attested",
            "sourceBundleId": source.bundle_id,
            "bundleId": attested.bundle_id,
            "path": str(attested.path),
            "runnerApprovalId": verified_approval.approval_id,
            "authorityDigest": verified_approval.authority_digest,
        }
    )
    return 0


def _launch_execution(arguments: argparse.Namespace) -> int:
    """Issue one permit, then erase the signer process by execing the fixed host."""

    trusted = load_trusted_authority(
        arguments.trusted_authority_public_key,
        arguments.trusted_authority_sha256,
    )
    private_key = arguments.attestation_private_key.expanduser().absolute()
    public_key = arguments.trusted_authority_public_key.expanduser().absolute()
    if private_key != public_key.parent / "private.key":
        raise EvalCliError(
            "NOT_EVALUABLE", "signing key is not the configured installation authority"
        )
    binding = _read_readonly_json_object(arguments.binding, "execution permit binding")
    issued_at = _parse_datetime(
        arguments.issued_at or datetime.now(UTC).isoformat(), "issued-at"
    )
    expires_at = _parse_datetime(
        arguments.expires_at or (issued_at + timedelta(minutes=30)).isoformat(),
        "expires-at",
    )
    authority = load_private_authority(
        private_key,
        _cli_passphrase_source(arguments),
    )
    if authority.public_key_digest != trusted.public_key_digest:
        raise EvalCliError(
            "NOT_EVALUABLE", "signing key does not match the installation trust anchor"
        )
    issued = issue_execution_permit(
        authority,
        official_host=arguments.official_host,
        binding=binding,
        issued_at=issued_at.isoformat(),
        expires_at=expires_at.isoformat(),
    )
    # The permit is public.  Seal it before the signer process is replaced so
    # the fixed host can load exactly the authority-signed envelope.
    permit_output = arguments.permit_output.expanduser().absolute()
    _write_new_readonly_json(permit_output, issued.permit)
    host_arguments = tuple(arguments.host_arguments)
    if host_arguments[:1] == ("--",):
        host_arguments = host_arguments[1:]
    reserved = {
        "--execution-permit",
        "--lifecycle-fd",
        "--trusted-authority-public-key",
        "--trusted-authority-sha256",
    }
    if not host_arguments or any(argument in reserved for argument in host_arguments):
        raise EvalCliError(
            "NOT_EVALUABLE", "official host arguments are missing or override trusted inputs"
        )
    complete_arguments = (
        *host_arguments,
        "--execution-permit",
        str(permit_output),
        "--trusted-authority-public-key",
        str(public_key),
        "--trusted-authority-sha256",
        trusted.public_key_digest,
    )
    del authority
    exec_authorizing_host(
        issued,
        official_host=arguments.official_host,
        host_arguments=complete_arguments,
    )
    raise EvalCliError("NOT_EVALUABLE", "official evaluation host unexpectedly returned")


def _diagnostic_boundary(bundle: VerifiedEvalBundle) -> Mapping[str, str]:
    raw = bundle.documents.get(EXECUTION_BOUNDARY_DOCUMENT)
    expected = {
        "schemaVersion",
        "authorizing",
        "sandboxBackend",
        "sandboxProfileDigest",
        "sandboxProbeVersionDigest",
        "sandboxProofDigest",
        "runnerApprovalId",
        "runnerApprovalDigest",
        "runnerIdentityDigest",
        "capsuleDigest",
        "authorityDigest",
        "processIsolation",
    }
    if not isinstance(raw, Mapping) or set(raw) != expected:
        raise EvalCliError("NOT_EVALUABLE", "diagnostic execution boundary is malformed")
    if (
        raw.get("schemaVersion") != "external-execution-boundary-v2"
        or raw.get("authorizing") is not True
        or raw.get("sandboxBackend") != "macos-seatbelt"
        or raw.get("processIsolation") != "macos-single-process-v1"
    ):
        raise EvalCliError("NOT_EVALUABLE", "diagnostic execution boundary is not authorizing")
    for key in (
        "sandboxProfileDigest",
        "sandboxProbeVersionDigest",
        "sandboxProofDigest",
        "runnerApprovalId",
        "runnerApprovalDigest",
        "runnerIdentityDigest",
        "capsuleDigest",
        "authorityDigest",
    ):
        _require_digest(raw.get(key), f"diagnostic execution {key}")
    return cast(Mapping[str, str], raw)


def _runner_execution_profile(spec: Any) -> dict[str, object]:
    return {
        "bundleKind": spec.bundle_kind,
        "track": spec.profile.track,
        "mode": spec.profile.mode,
        "phase": spec.profile.phase,
        "backend": spec.profile.backend,
        "budgetTier": spec.budget_tier,
        "decoding": dict(spec.decoding),
        "budgets": dict(spec.budgets),
        "runtime": dict(spec.runtime),
    }


def _model_endpoint(value: object) -> tuple[str, int]:
    if not isinstance(value, str) or not value:
        raise EvalCliError("NOT_EVALUABLE", "model endpoint must be a URL")
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise EvalCliError("NOT_EVALUABLE", "model endpoint must be an HTTP(S) URL")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise EvalCliError("NOT_EVALUABLE", "model endpoint port is invalid") from exc
    if parsed.hostname not in {"127.0.0.1", "::1"}:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "authorizing model endpoint must use a literal loopback address",
        )
    return parsed.hostname, port


def _write_new_readonly_json(path: Path, value: object) -> None:
    content = canonical_bytes(value) + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o444)
    except OSError as exc:
        raise EvalCliError(
            "NOT_EVALUABLE", "runner approval output already exists or is unsafe"
        ) from exc
    try:
        os.fchmod(descriptor, 0o444)
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise EvalCliError("NOT_EVALUABLE", "runner approval output write failed")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_readonly_json_object(path: Path, context: str) -> Mapping[str, Any]:
    absolute = Path(path).expanduser().absolute()
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(absolute, flags)
    except OSError as exc:
        raise EvalCliError("NOT_EVALUABLE", f"{context} is missing or unsafe") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_mode & 0o222
            or not 0 < opened.st_size <= 1024 * 1024
        ):
            raise EvalCliError("NOT_EVALUABLE", f"{context} must be a read-only unique file")
        chunks = bytearray()
        while len(chunks) <= 1024 * 1024:
            chunk = os.read(descriptor, 64 * 1024)
            if not chunk:
                break
            chunks.extend(chunk)
        after = os.fstat(descriptor)
        if len(chunks) > 1024 * 1024 or (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
            opened.st_mtime_ns,
            opened.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise EvalCliError("NOT_EVALUABLE", f"{context} changed while read")
    finally:
        os.close(descriptor)
    try:
        value = json.loads(chunks.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise EvalCliError("NOT_EVALUABLE", f"{context} is not valid JSON") from exc
    if not isinstance(value, Mapping):
        raise EvalCliError("NOT_EVALUABLE", f"{context} must be an object")
    return cast(Mapping[str, Any], value)


def _prepare_cli_passphrase(arguments: argparse.Namespace) -> None:
    if not hasattr(arguments, "passphrase_fd"):
        return
    descriptor = arguments.passphrase_fd
    if (
        descriptor is None
        and hasattr(arguments, "attestation_private_key")
        and arguments.attestation_private_key is None
    ):
        return
    if descriptor is None:
        source = PassphraseSource.from_tty()
    else:
        _secure_passphrase_fd(descriptor)
        try:
            source = PassphraseSource.from_fd(descriptor)
        finally:
            os.close(descriptor)
    arguments.passphrase_source = source.prepare()
    arguments.passphrase_fd = None


def _cli_passphrase_source(arguments: argparse.Namespace) -> PassphraseSource:
    source = getattr(arguments, "passphrase_source", None)
    if not isinstance(source, PassphraseSource):
        raise EvalCliError("NOT_EVALUABLE", "a protected passphrase source is required")
    arguments.passphrase_source = None
    return source


def _secure_passphrase_fd(descriptor: int) -> None:
    if isinstance(descriptor, bool) or not isinstance(descriptor, int) or descriptor <= 2:
        raise EvalCliError(
            "NOT_EVALUABLE",
            "passphrase fd must be an open numeric descriptor other than stdin",
        )
    try:
        os.fstat(descriptor)
        os.set_inheritable(descriptor, False)
        if os.get_inheritable(descriptor):
            raise EvalCliError("NOT_EVALUABLE", "passphrase fd must have FD_CLOEXEC")
    except OSError as exc:
        raise EvalCliError("NOT_EVALUABLE", "passphrase fd is not open") from exc


def _required_trusted_authority(
    arguments: argparse.Namespace,
) -> TrustedExecutionAuthority:
    public_key = arguments.trusted_authority_public_key
    digest = arguments.trusted_authority_sha256
    if public_key is None or digest is None:
        raise EvalCliError("NOT_EVALUABLE", "trusted qualification authority is required")
    return load_trusted_authority(public_key, digest)


def _optional_trusted_authority(
    arguments: argparse.Namespace,
) -> TrustedExecutionAuthority | None:
    public_key = arguments.trusted_authority_public_key
    digest = arguments.trusted_authority_sha256
    if (public_key is None) != (digest is None):
        raise EvalCliError(
            "NOT_EVALUABLE",
            "trusted authority public key and sha256 must be supplied together",
        )
    return None if public_key is None else load_trusted_authority(public_key, digest)


def _attach_external_transcript(
    material: EvalRunMaterial,
    transcript: ExternalExecutionTranscript | None,
    boundary: Mapping[str, object] | None,
    lifecycle: Mapping[str, object] | None,
) -> EvalRunMaterial:
    if transcript is None:
        return material
    transcript_mapping = transcript.to_mapping()
    documents = dict(material.documents)
    documents[EXECUTION_TRANSCRIPT_DOCUMENT] = transcript_mapping
    if boundary is not None:
        documents[EXECUTION_BOUNDARY_DOCUMENT] = dict(boundary)
    if lifecycle is not None:
        documents[EXECUTION_LIFECYCLE_DOCUMENT] = dict(lifecycle)
    return EvalRunMaterial.build(material.manifest, documents)


def _write_json(value: object) -> None:
    sys.stdout.write(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()


def _write_error(code: str, message: str, *, details: object | None = None) -> None:
    error: dict[str, object] = {"code": code, "message": message}
    if details is not None:
        error["details"] = details
    sys.stderr.write(json.dumps({"error": error}, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stderr.flush()


if __name__ == "__main__":
    raise SystemExit(main())
