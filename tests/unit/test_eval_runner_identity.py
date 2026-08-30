from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from code_security.evaluation.runner_identity import (
    RunnerCapsuleManifest,
    RunnerIdentityError,
    SandboxProof,
    approve_runner,
    compute_runner_identity,
    materialize_runner_capsule,
    verify_runner_approval,
)
from tests.support.eval_authority import (
    initialize_test_authority,
    load_test_private_authority,
)


def _runner_files(tmp_path: Path) -> tuple[Path, Path]:
    runner = tmp_path / "runner"
    runner.mkdir()
    executable = runner / "adapter"
    executable.write_bytes(b"#!/bin/sh\nexit 0\n")
    executable.chmod(0o555)
    runner.chmod(0o555)
    config = tmp_path / "adapter.json"
    config.write_text(
        json.dumps(
            {
                "schemaVersion": "eval-external-adapter-config-v2",
                "command": [str(executable), "--jsonl"],
                "cwd": str(runner),
                "envAllowlist": ["MODEL_API_KEY"],
                "timeoutSeconds": 30,
                "maxResponseBytes": 65536,
                "maxStderrBytes": 16384,
            }
        ),
        encoding="utf-8",
    )
    config.chmod(0o444)
    return config, executable


def _sandbox_proof() -> SandboxProof:
    return SandboxProof(
        backend="macos-seatbelt",
        profile_digest="1" * 64,
        probe_version_digest="2" * 64,
        authorizing=True,
    )


def test_runner_capsule_materializes_and_verifies_only_the_approved_snapshot(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    executable = source / "adapter"
    executable.write_bytes(b"#!/bin/sh\nexit 0\n")
    executable.chmod(0o555)
    ignored = source / "control-gold.json"
    ignored.write_text('{"expectedAssessments": []}', encoding="utf-8")
    payload = executable.read_bytes()
    manifest = RunnerCapsuleManifest.from_mapping(
        {
            "schemaVersion": "runner-capsule-v1",
            "entrypoint": "adapter",
            "assets": [
                {
                    "path": "adapter",
                    "role": "entrypoint",
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "mode": 0o555,
                }
            ],
        }
    )

    capsule = materialize_runner_capsule(manifest, source, tmp_path / "stage")
    original_digest = capsule.verify()

    assert capsule.entrypoint == tmp_path / "stage" / "adapter"
    assert original_digest == capsule.digest
    assert not (tmp_path / "stage" / ignored.name).exists()
    executable.chmod(0o755)
    executable.write_bytes(b"#!/bin/sh\nexit 99\n")
    assert capsule.verify() == original_digest

    capsule.entrypoint.chmod(0o755)
    capsule.entrypoint.write_bytes(b"#!/bin/sh\nexit 7\n")
    capsule.entrypoint.chmod(0o555)
    with pytest.raises(RunnerIdentityError, match=r"capsule.*changed"):
        capsule.verify()


def test_authority_approves_only_the_exact_recomputed_runner_identity(
    tmp_path: Path,
) -> None:
    config, executable = _runner_files(tmp_path)
    identity = compute_runner_identity(
        config,
        model_profile={"modelId": "deepseek-v4-flash", "contextWindow": 131072},
        execution_profile={"track": "model-capability-core", "role": "candidate"},
        sandbox_proof=_sandbox_proof(),
        capsule_digest="f" * 64,
    )
    paths = initialize_test_authority(tmp_path / "authority")
    private = load_test_private_authority(paths.private_key)

    approval = approve_runner(identity, private)
    verified = verify_runner_approval(
        approval.to_mapping(),
        private.trusted_authority(),
        recomputed_identity=identity,
    )

    assert verified.approval_id == approval.approval_id
    assert verified.approval_digest == approval.approval_digest
    assert approval.identity_digest == identity.digest
    assert identity.executable_sha256
    assert identity.adapter_tree_digest
    assert identity.adapter_config_digest
    assert str(executable) not in json.dumps(approval.to_mapping(), sort_keys=True)


def test_runner_approval_rejects_binary_mutation_and_another_authority(
    tmp_path: Path,
) -> None:
    config, executable = _runner_files(tmp_path)
    original = compute_runner_identity(
        config,
        model_profile={"modelId": "deepseek-v4-flash"},
        execution_profile={"track": "model-capability-core", "role": "candidate"},
        sandbox_proof=_sandbox_proof(),
        capsule_digest="f" * 64,
    )
    first = initialize_test_authority(tmp_path / "first-authority")
    first_private = load_test_private_authority(first.private_key)
    approval = approve_runner(original, first_private)

    executable.chmod(0o755)
    executable.write_bytes(b"#!/bin/sh\nexit 1\n")
    executable.chmod(0o555)
    changed = compute_runner_identity(
        config,
        model_profile={"modelId": "deepseek-v4-flash"},
        execution_profile={"track": "model-capability-core", "role": "candidate"},
        sandbox_proof=_sandbox_proof(),
        capsule_digest="f" * 64,
    )
    with pytest.raises(RunnerIdentityError, match="recomputed identity"):
        verify_runner_approval(
            approval.to_mapping(),
            first_private.trusted_authority(),
            recomputed_identity=changed,
        )

    second = initialize_test_authority(tmp_path / "second-authority")
    with pytest.raises(RunnerIdentityError, match=r"authority|signature"):
        verify_runner_approval(
            approval.to_mapping(),
            load_test_private_authority(second.private_key).trusted_authority(),
            recomputed_identity=original,
        )


@pytest.mark.parametrize("unsafe_kind", ["symlink", "hardlink"])
def test_runner_identity_rejects_linked_adapter_tree_entries(
    tmp_path: Path,
    unsafe_kind: str,
) -> None:
    config, executable = _runner_files(tmp_path)
    runner = executable.parent
    if unsafe_kind == "hardlink":
        os.link(executable, tmp_path / "second-link")
    else:
        runner.chmod(0o755)
        (runner / "linked").symlink_to(executable)
        runner.chmod(0o555)

    with pytest.raises(RunnerIdentityError, match=r"symbolic link|unique regular file"):
        compute_runner_identity(
            config,
            model_profile={"modelId": "deepseek-v4-flash"},
            execution_profile={"track": "model-capability-core", "role": "candidate"},
            sandbox_proof=_sandbox_proof(),
            capsule_digest="f" * 64,
        )


def test_diagnostic_runner_cannot_be_approved(tmp_path: Path) -> None:
    config, _ = _runner_files(tmp_path)
    identity = compute_runner_identity(
        config,
        model_profile={"modelId": "deepseek-v4-flash"},
        execution_profile={"track": "model-capability-core", "role": "candidate"},
        sandbox_proof=SandboxProof(
            backend="diagnostic",
            profile_digest="1" * 64,
            probe_version_digest="2" * 64,
            authorizing=False,
        ),
    )
    authority = initialize_test_authority(tmp_path / "authority")

    with pytest.raises(RunnerIdentityError, match="diagnostic"):
        approve_runner(identity, load_test_private_authority(authority.private_key))


def test_candidate_and_reference_runner_identities_may_differ_under_one_authority(
    tmp_path: Path,
) -> None:
    config, _ = _runner_files(tmp_path)
    authority_paths = initialize_test_authority(tmp_path / "authority")
    authority = load_test_private_authority(authority_paths.private_key)
    identities = [
        compute_runner_identity(
            config,
            model_profile={"modelId": "deepseek-v4-flash"},
            execution_profile={"track": "model-capability-core", "role": role},
            sandbox_proof=_sandbox_proof(),
            capsule_digest="f" * 64,
        )
        for role in ("candidate", "reference")
    ]

    approvals = [approve_runner(identity, authority) for identity in identities]

    assert identities[0].digest != identities[1].digest
    assert approvals[0].approval_id != approvals[1].approval_id
    for approval, identity in zip(approvals, identities, strict=True):
        verified = verify_runner_approval(
            approval.to_mapping(),
            authority.trusted_authority(),
            recomputed_identity=identity,
        )
        assert verified.authority_digest == authority.public_key_digest
