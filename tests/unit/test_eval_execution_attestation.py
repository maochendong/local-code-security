from __future__ import annotations

import hashlib
import io
import json
import os
import stat
from base64 import b64encode
from pathlib import Path

import pytest

from code_security.evaluation.execution_attestation import (
    AuthorityPaths,
    ExecutionAttestationError,
    PassphraseSource,
    PrivateExecutionAuthority,
    initialize_authority,
    load_private_authority,
    load_trusted_authority,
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
        "schemaVersion": "execution-attestation-v1",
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
        "schemaVersion": "execution-attestation-v1",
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
