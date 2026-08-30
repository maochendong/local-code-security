from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
from base64 import b64encode
from pathlib import Path

import pytest

from code_security.evaluation.execution_attestation import (
    AuthorityPaths,
    ExecutionAttestationError,
    PassphraseSource,
    PrivateExecutionAuthority,
    consume_lifecycle_key_fd,
    exec_authorizing_host,
    execution_invocation_binding,
    initialize_authority,
    issue_execution_permit,
    launch_authorizing_host,
    load_private_authority,
    load_trusted_authority,
    verify_execution_lifecycle,
)

_TEST_PASSPHRASE = b"correct horse battery staple"


def _passphrase_source(value: bytes = _TEST_PASSPHRASE) -> PassphraseSource:
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, value)
    finally:
        os.close(write_fd)
    assert not os.get_inheritable(read_fd)
    source = PassphraseSource.from_fd(read_fd)
    os.close(read_fd)
    return source


def _initialize(key_dir: Path) -> AuthorityPaths:
    return initialize_authority(key_dir, _passphrase_source())


def _load_private(path: Path) -> PrivateExecutionAuthority:
    return load_private_authority(path, _passphrase_source())


def test_initialize_authority_creates_encrypted_key_files_without_overwrite(
    tmp_path: Path,
) -> None:
    key_dir = tmp_path / "qualification-authority"

    paths = initialize_authority(key_dir, _passphrase_source())

    private_bytes = paths.private_key.read_bytes()
    public_bytes = paths.public_key.read_bytes()
    assert paths.key_dir == key_dir
    assert paths.private_key == key_dir / "private.key"
    assert paths.public_key == key_dir / "public.key"
    assert paths.public_key_digest == hashlib.sha256(public_bytes).hexdigest()
    assert len(private_bytes) > 32
    assert private_bytes != public_bytes
    assert _TEST_PASSPHRASE not in private_bytes
    assert len(public_bytes) == 32
    assert stat.S_IMODE(key_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(paths.private_key.stat().st_mode) == 0o600
    assert stat.S_IMODE(paths.public_key.stat().st_mode) == 0o444

    with pytest.raises(ExecutionAttestationError, match="already exists"):
        initialize_authority(key_dir, _passphrase_source())

    assert paths.private_key.read_bytes() == private_bytes
    assert paths.public_key.read_bytes() == public_bytes


def test_authority_loaders_require_the_pinned_public_key_digest(tmp_path: Path) -> None:
    paths = _initialize(tmp_path / "authority")

    private = _load_private(paths.private_key)
    trusted = load_trusted_authority(paths.public_key, paths.public_key_digest)

    assert private.public_key_digest == paths.public_key_digest
    assert trusted.public_key_digest == paths.public_key_digest
    with pytest.raises(ExecutionAttestationError, match="digest mismatch"):
        load_trusted_authority(paths.public_key, "0" * 64)


def test_authority_signs_and_verifies_only_the_canonical_statement(tmp_path: Path) -> None:
    paths = _initialize(tmp_path / "authority")
    private_bytes = paths.private_key.read_bytes()
    private = _load_private(paths.private_key)
    trusted = load_trusted_authority(paths.public_key, paths.public_key_digest)
    statement: dict[str, object] = {
        "schemaVersion": "execution-attestation-v2",
        "purpose": "candidate_execution",
        "authorityDigest": paths.public_key_digest,
        "runnerVersion": "0.1.0",
        "coveredDocuments": {"manifest.json": "a" * 64},
    }

    signed = private.sign_statement(statement)

    assert trusted.verify_statement(signed) == statement
    serialized = json.dumps(signed, sort_keys=True)
    assert private_bytes.hex() not in serialized
    assert private_bytes.hex().upper() not in serialized
    assert b64encode(private_bytes).decode("ascii") not in serialized

    tampered = dict(signed)
    tampered["runnerVersion"] = "0.1.1"
    with pytest.raises(ExecutionAttestationError, match="signature verification failed"):
        trusted.verify_statement(tampered)


@pytest.mark.parametrize("unsafe_kind", ["symlink", "hardlink", "wrong-size"])
def test_trusted_authority_rejects_unsafe_public_key_files(
    tmp_path: Path,
    unsafe_kind: str,
) -> None:
    paths = _initialize(tmp_path / "authority")
    unsafe_path = tmp_path / f"{unsafe_kind}.key"
    if unsafe_kind == "symlink":
        unsafe_path.symlink_to(paths.public_key)
    elif unsafe_kind == "hardlink":
        os.link(paths.public_key, unsafe_path)
    else:
        unsafe_path.write_bytes(b"x" * 33)
        unsafe_path.chmod(0o444)

    with pytest.raises(ExecutionAttestationError, match=r"unsafe|one link|32 bytes"):
        load_trusted_authority(unsafe_path, paths.public_key_digest)


@pytest.mark.parametrize(
    ("loader", "key_name", "wrong_mode"),
    [
        ("private", "private.key", 0o644),
        ("public", "public.key", 0o644),
    ],
)
def test_authority_loaders_reject_wrong_permissions(
    tmp_path: Path,
    loader: str,
    key_name: str,
    wrong_mode: int,
) -> None:
    paths = _initialize(tmp_path / "authority")
    key_path = paths.key_dir / key_name
    key_path.chmod(wrong_mode)

    with pytest.raises(ExecutionAttestationError, match="permissions"):
        if loader == "private":
            load_private_authority(key_path, _passphrase_source())
        else:
            load_trusted_authority(key_path, paths.public_key_digest)


def test_statement_signature_envelope_is_strict_and_authority_pinned(tmp_path: Path) -> None:
    first = _initialize(tmp_path / "first")
    second = _initialize(tmp_path / "second")
    signer = _load_private(first.private_key)
    first_trust = load_trusted_authority(first.public_key, first.public_key_digest)
    second_trust = load_trusted_authority(second.public_key, second.public_key_digest)
    statement = {
        "schemaVersion": "execution-attestation-v2",
        "purpose": "reference_execution",
        "authorityDigest": first.public_key_digest,
        "runnerVersion": "0.1.0",
    }
    signed = signer.sign_statement(statement)

    malformed = dict(signed)
    signature = dict(malformed["signature"])  # type: ignore[arg-type]
    signature["publicKey"] = first.public_key.read_bytes().hex()
    malformed["signature"] = signature
    with pytest.raises(ExecutionAttestationError, match="signature is malformed"):
        first_trust.verify_statement(malformed)
    with pytest.raises(ExecutionAttestationError, match="authority digest mismatch"):
        second_trust.verify_statement(signed)


def test_authority_creation_and_loading_reject_symlinked_parent_directory(
    tmp_path: Path,
) -> None:
    real_parent = tmp_path / "real"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked"
    linked_parent.symlink_to(real_parent, target_is_directory=True)

    with pytest.raises(ExecutionAttestationError, match="symlink"):
        initialize_authority(linked_parent / "new-authority", _passphrase_source())

    paths = _initialize(real_parent / "authority")
    with pytest.raises(ExecutionAttestationError, match="symlink"):
        load_trusted_authority(
            linked_parent / "authority" / "public.key",
            paths.public_key_digest,
        )


@pytest.mark.parametrize("descriptor", [-1, 0, 1, 2, True, "3"])
def test_passphrase_fd_must_be_an_open_numeric_cloexec_non_stdio_descriptor(
    descriptor: object,
) -> None:
    with pytest.raises(ExecutionAttestationError, match="numeric descriptor"):
        PassphraseSource.from_fd(descriptor)  # type: ignore[arg-type]

    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    os.close(write_fd)
    with pytest.raises(ExecutionAttestationError, match="not open"):
        PassphraseSource.from_fd(read_fd)

    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, True)
        with pytest.raises(ExecutionAttestationError, match="FD_CLOEXEC"):
            PassphraseSource.from_fd(read_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_interactive_passphrase_source_rejects_non_tty_stdin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("plaintext must not be read\n"))

    with pytest.raises(ExecutionAttestationError, match="real TTY"):
        PassphraseSource.from_tty()


def test_private_authority_requires_the_correct_passphrase(tmp_path: Path) -> None:
    paths = _initialize(tmp_path / "authority")

    with pytest.raises(ExecutionAttestationError, match="passphrase is incorrect"):
        load_private_authority(paths.private_key, _passphrase_source(b"wrong passphrase"))

    with pytest.raises(ExecutionAttestationError, match="protected passphrase source"):
        load_private_authority(paths.private_key, _TEST_PASSPHRASE)  # type: ignore[arg-type]


def test_one_shot_permit_authenticates_every_expected_invocation(
    tmp_path: Path,
) -> None:
    paths = _initialize(tmp_path / "authority")
    private = _load_private(paths.private_key)
    host = tmp_path / "code-security-host"
    host.write_bytes(b"fixed official evaluation host")
    host.chmod(0o555)
    task_bindings = ("1" * 64, "1" * 64)
    trial_digests = ("2" * 64, "a" * 64)
    invocation_bindings = tuple(
        execution_invocation_binding(task_binding, trial_digest)
        for task_binding, trial_digest in zip(task_bindings, trial_digests, strict=True)
    )
    issued = issue_execution_permit(
        private,
        official_host=host,
        binding={
            "runnerApprovalId": "3" * 64,
            "runnerApprovalDigest": "4" * 64,
            "capsuleDigest": "5" * 64,
            "profileDigest": "6" * 64,
            "protocolDigest": "7" * 64,
            "suiteDigest": "8" * 64,
            "packetSetDigest": "9" * 64,
            "trialsDigest": "a" * 64,
            "expectedTaskBindings": list(invocation_bindings),
        },
        issued_at="2026-08-31T00:00:00+00:00",
        expires_at="2026-08-31T00:10:00+00:00",
    )
    for sequence, task_binding in enumerate(task_bindings):
        issued.record(
            sequence=sequence,
            task_id=f"{sequence + 11:064x}",
            anchor_id=f"{sequence + 21:064x}",
            task_binding_digest=task_binding,
            trial_digest=trial_digests[sequence],
            request_digest=f"{sequence + 31:064x}",
            response_digest=f"{sequence + 41:064x}",
            normalized_result_digest=f"{sequence + 51:064x}",
            telemetry_digest=f"{sequence + 61:064x}",
            stage_before_digest="5" * 64,
            stage_after_digest="5" * 64,
            sandbox_proof_digest="b" * 64,
            process_start_digest=f"{sequence + 71:064x}",
            process_exit_digest=f"{sequence + 81:064x}",
            status="completed",
        )
    lifecycle = issued.finish(final_stage_digest="5" * 64)

    verified = verify_execution_lifecycle(
        lifecycle,
        private.trusted_authority(),
        expected_binding={
            "runnerApprovalId": "3" * 64,
            "runnerApprovalDigest": "4" * 64,
            "capsuleDigest": "5" * 64,
            "profileDigest": "6" * 64,
            "protocolDigest": "7" * 64,
            "suiteDigest": "8" * 64,
            "packetSetDigest": "9" * 64,
            "trialsDigest": "a" * 64,
            "expectedTaskBindings": list(invocation_bindings),
        },
        verified_at="2026-08-31T00:05:00+00:00",
    )

    assert verified.permit_id == issued.permit_id
    assert verified.record_count == 2
    tampered = json.loads(json.dumps(lifecycle))
    tampered["records"][0]["status"] = "failed"
    with pytest.raises(ExecutionAttestationError, match=r"lifecycle|signature"):
        verify_execution_lifecycle(
            tampered,
            private.trusted_authority(),
            expected_binding=issued.binding,
            verified_at="2026-08-31T00:05:00+00:00",
        )


def test_permit_launcher_transfers_key_only_to_the_fixed_verified_host(
    tmp_path: Path,
) -> None:
    paths = _initialize(tmp_path / "authority")
    private = _load_private(paths.private_key)
    host = tmp_path / "official-host"
    result_path = tmp_path / "host-result.json"
    permit_path = tmp_path / "permit.json"
    host.write_text(
        "\n".join(
            (
                f"#!{sys.executable}",
                "import json, os, sys",
                "from code_security.evaluation.execution_attestation import (",
                "  consume_lifecycle_key_fd, load_trusted_authority",
                ")",
                "fd = int(sys.argv[sys.argv.index('--lifecycle-fd') + 1])",
                "permit = json.load(open(sys.argv[2], encoding='utf-8'))",
                "trusted = load_trusted_authority(sys.argv[3], sys.argv[4])",
                "session = consume_lifecycle_key_fd(fd, permit, trusted)",
                "try:",
                "  os.fstat(fd)",
                "  closed = False",
                "except OSError:",
                "  closed = True",
                "json.dump({'closed': closed, 'permitId': session.permit_id}, "
                "open(sys.argv[1], 'w', encoding='utf-8'))",
            )
        ),
        encoding="utf-8",
    )
    host.chmod(0o555)
    issued = issue_execution_permit(
        private,
        official_host=host,
        binding={
            "runnerApprovalId": "1" * 64,
            "runnerApprovalDigest": "2" * 64,
            "capsuleDigest": "3" * 64,
            "profileDigest": "4" * 64,
            "protocolDigest": "5" * 64,
            "suiteDigest": "6" * 64,
            "packetSetDigest": "7" * 64,
            "trialsDigest": "8" * 64,
            "expectedTaskBindings": ["9" * 64],
        },
        issued_at="2026-08-31T00:00:00+00:00",
        expires_at="2026-08-31T00:10:00+00:00",
    )
    permit_path.write_text(json.dumps(issued.permit), encoding="utf-8")

    completed = launch_authorizing_host(
        issued,
        official_host=host,
        host_arguments=(
            str(result_path),
            str(permit_path),
            str(paths.public_key),
            paths.public_key_digest,
        ),
    )

    assert completed.returncode == 0
    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert result == {"closed": True, "permitId": issued.permit_id}
    with pytest.raises(ExecutionAttestationError, match="transferred"):
        issued.record(
            sequence=0,
            task_id="a" * 64,
            anchor_id="b" * 64,
            task_binding_digest="9" * 64,
            trial_digest="8" * 64,
            request_digest="c" * 64,
            response_digest="d" * 64,
            normalized_result_digest="e" * 64,
            telemetry_digest="f" * 64,
            stage_before_digest="3" * 64,
            stage_after_digest="3" * 64,
            sandbox_proof_digest="a" * 64,
            process_start_digest="b" * 64,
            process_exit_digest="c" * 64,
            status="completed",
        )


def test_exec_launcher_replaces_signer_with_fixed_host_and_one_lifecycle_fd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = _initialize(tmp_path / "authority")
    private = _load_private(paths.private_key)
    host = tmp_path / "official-host"
    host.write_bytes(b"#!/bin/sh\nexit 0\n")
    host.chmod(0o555)
    issued = issue_execution_permit(
        private,
        official_host=host,
        binding={
            "runnerApprovalId": "1" * 64,
            "runnerApprovalDigest": "2" * 64,
            "capsuleDigest": "3" * 64,
            "profileDigest": "4" * 64,
            "protocolDigest": "5" * 64,
            "suiteDigest": "6" * 64,
            "packetSetDigest": "7" * 64,
            "trialsDigest": "8" * 64,
            "expectedTaskBindings": ["9" * 64],
        },
        issued_at="2026-08-31T00:00:00+00:00",
        expires_at="2026-08-31T00:10:00+00:00",
    )
    captured: dict[str, object] = {}

    def fake_execve(program: str, argv: list[str], environment: dict[str, str]) -> None:
        captured.update(program=program, argv=argv, environment=environment)
        descriptor = int(argv[argv.index("--lifecycle-fd") + 1])
        assert os.get_inheritable(descriptor) is True
        session = consume_lifecycle_key_fd(
            descriptor,
            issued.permit,
            load_trusted_authority(paths.public_key, paths.public_key_digest),
        )
        assert session.permit_id == issued.permit_id
        raise RuntimeError("exec replaced for test")

    monkeypatch.setattr(os, "execve", fake_execve)

    with pytest.raises(RuntimeError, match="exec replaced"):
        exec_authorizing_host(
            issued,
            official_host=host,
            host_arguments=("run", "core"),
        )

    assert captured["program"] == str(host.absolute())
    assert captured["argv"][:3] == [str(host.absolute()), "run", "core"]
    assert captured["environment"] == {"LC_ALL": "C", "PATH": os.defpath}
    with pytest.raises(ExecutionAttestationError, match="transferred"):
        issued.finish(final_stage_digest="3" * 64)
