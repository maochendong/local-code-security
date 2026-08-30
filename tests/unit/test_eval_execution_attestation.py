from __future__ import annotations

import hashlib
import json
import os
import stat
from base64 import b64encode
from pathlib import Path

import pytest

from code_security.evaluation.execution_attestation import (
    ExecutionAttestationError,
    initialize_authority,
    load_private_authority,
    load_trusted_authority,
)


def test_initialize_authority_creates_exact_raw_key_files_without_overwrite(
    tmp_path: Path,
) -> None:
    key_dir = tmp_path / "qualification-authority"

    paths = initialize_authority(key_dir)

    private_bytes = paths.private_key.read_bytes()
    public_bytes = paths.public_key.read_bytes()
    assert paths.key_dir == key_dir
    assert paths.private_key == key_dir / "private.key"
    assert paths.public_key == key_dir / "public.key"
    assert paths.public_key_digest == hashlib.sha256(public_bytes).hexdigest()
    assert len(private_bytes) == 32
    assert len(public_bytes) == 32
    assert stat.S_IMODE(key_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(paths.private_key.stat().st_mode) == 0o600
    assert stat.S_IMODE(paths.public_key.stat().st_mode) == 0o444

    with pytest.raises(ExecutionAttestationError, match="already exists"):
        initialize_authority(key_dir)

    assert paths.private_key.read_bytes() == private_bytes
    assert paths.public_key.read_bytes() == public_bytes


def test_authority_loaders_require_the_pinned_public_key_digest(tmp_path: Path) -> None:
    paths = initialize_authority(tmp_path / "authority")

    private = load_private_authority(paths.private_key)
    trusted = load_trusted_authority(paths.public_key, paths.public_key_digest)

    assert private.public_key_digest == paths.public_key_digest
    assert trusted.public_key_digest == paths.public_key_digest
    with pytest.raises(ExecutionAttestationError, match="digest mismatch"):
        load_trusted_authority(paths.public_key, "0" * 64)


def test_authority_signs_and_verifies_only_the_canonical_statement(tmp_path: Path) -> None:
    paths = initialize_authority(tmp_path / "authority")
    private_bytes = paths.private_key.read_bytes()
    private = load_private_authority(paths.private_key)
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
    paths = initialize_authority(tmp_path / "authority")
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
    paths = initialize_authority(tmp_path / "authority")
    key_path = paths.key_dir / key_name
    key_path.chmod(wrong_mode)

    with pytest.raises(ExecutionAttestationError, match="permissions"):
        if loader == "private":
            load_private_authority(key_path)
        else:
            load_trusted_authority(key_path, paths.public_key_digest)


def test_statement_signature_envelope_is_strict_and_authority_pinned(tmp_path: Path) -> None:
    first = initialize_authority(tmp_path / "first")
    second = initialize_authority(tmp_path / "second")
    signer = load_private_authority(first.private_key)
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
        initialize_authority(linked_parent / "new-authority")

    paths = initialize_authority(real_parent / "authority")
    with pytest.raises(ExecutionAttestationError, match="symlink"):
        load_trusted_authority(
            linked_parent / "authority" / "public.key",
            paths.public_key_digest,
        )
