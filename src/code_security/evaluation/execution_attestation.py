from __future__ import annotations

import hashlib
import hmac
import os
import re
import stat
import sys
from base64 import b64decode, b64encode
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from getpass import getpass
from pathlib import Path
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

_PRIVATE_KEY_NAME: Final = "private.key"
_PUBLIC_KEY_NAME: Final = "public.key"
_RAW_KEY_BYTES: Final = 32
_SIGNATURE_BYTES: Final = 64
_MAX_ENCRYPTED_PRIVATE_KEY_BYTES: Final = 4_096
_MAX_PASSPHRASE_BYTES: Final = 1_024
_SHA256: Final = re.compile(r"[0-9a-f]{64}\Z")
_SCHEMA_BY_PURPOSE: Final = {
    "candidate_execution": "execution-attestation-v1",
    "reference_execution": "execution-attestation-v1",
    "reference_approval": "execution-attestation-v1",
    "runner_approval": "runner-approval-v1",
}


class ExecutionAttestationError(ValueError):
    """An execution-attestation authority or statement is unsafe or invalid."""


@dataclass(slots=True)
class PassphraseSource:
    """A one-shot passphrase source that never stores plaintext in argv or env."""

    _descriptor: int | None = field(default=None, repr=False)
    _interactive: bool = field(default=False, repr=False)
    _prepared: bytearray | None = field(default=None, repr=False)
    _consumed: bool = field(default=False, init=False, repr=False)

    @classmethod
    def from_fd(cls, descriptor: int) -> PassphraseSource:
        """Duplicate one already-open, close-on-exec, non-stdin descriptor."""

        if isinstance(descriptor, bool) or not isinstance(descriptor, int) or descriptor <= 2:
            raise ExecutionAttestationError(
                "passphrase fd must be an already-open numeric descriptor other than stdin"
            )
        try:
            os.fstat(descriptor)
            inheritable = os.get_inheritable(descriptor)
        except OSError as exc:
            raise ExecutionAttestationError("passphrase fd is not open") from exc
        if inheritable:
            raise ExecutionAttestationError("passphrase fd must have FD_CLOEXEC")
        try:
            duplicate = os.dup(descriptor)
            os.set_inheritable(duplicate, False)
        except OSError as exc:
            raise ExecutionAttestationError("passphrase fd could not be secured") from exc
        return cls(_descriptor=duplicate)

    @classmethod
    def from_tty(cls) -> PassphraseSource:
        """Select interactive getpass only when stdin and /dev/tty are real TTYs."""

        if not sys.stdin.isatty():
            raise ExecutionAttestationError("interactive passphrase input requires a real TTY")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open("/dev/tty", flags)
        except OSError as exc:
            raise ExecutionAttestationError(
                "interactive passphrase input requires a controlling TTY"
            ) from exc
        try:
            if not os.isatty(descriptor):
                raise ExecutionAttestationError(
                    "interactive passphrase input requires a controlling TTY"
                )
        finally:
            os.close(descriptor)
        return cls(_interactive=True)

    def consume(self) -> bytearray:
        """Read the passphrase once and return a mutable buffer for prompt clearing."""

        if self._consumed:
            raise ExecutionAttestationError("passphrase source has already been consumed")
        self._consumed = True
        prepared = self._prepared
        self._prepared = None
        if prepared is not None:
            return prepared
        return self._read_source()

    def prepare(self) -> PassphraseSource:
        """Read and close the source before any untrusted subprocess is started."""

        if self._consumed:
            raise ExecutionAttestationError("passphrase source has already been consumed")
        if self._prepared is None:
            self._prepared = self._read_source()
        return self

    def _read_source(self) -> bytearray:
        if self._interactive:
            value = getpass("Qualification authority passphrase: ").encode("utf-8")
            secret = bytearray(value)
            self._interactive = False
        else:
            descriptor = self._descriptor
            self._descriptor = None
            if descriptor is None:
                raise ExecutionAttestationError("passphrase source is unavailable")
            secret = bytearray()
            try:
                while len(secret) <= _MAX_PASSPHRASE_BYTES:
                    chunk = os.read(
                        descriptor,
                        _MAX_PASSPHRASE_BYTES + 1 - len(secret),
                    )
                    if not chunk:
                        break
                    secret.extend(chunk)
            except OSError as exc:
                raise ExecutionAttestationError("passphrase fd could not be read") from exc
            finally:
                os.close(descriptor)
        if not secret:
            raise ExecutionAttestationError("qualification authority passphrase must not be empty")
        if len(secret) > _MAX_PASSPHRASE_BYTES or b"\x00" in secret:
            _clear_secret(secret)
            raise ExecutionAttestationError("qualification authority passphrase is invalid")
        return secret


@dataclass(frozen=True, slots=True)
class AuthorityPaths:
    key_dir: Path
    private_key: Path
    public_key: Path
    public_key_digest: str


@dataclass(frozen=True, slots=True)
class PrivateExecutionAuthority:
    """A signing authority whose raw private key is intentionally not exposed."""

    _private_key: Ed25519PrivateKey = field(repr=False, compare=False)
    public_key_digest: str

    def sign_statement(self, statement: Mapping[str, Any]) -> dict[str, object]:
        return sign_execution_statement(statement, self)

    def trusted_authority(self) -> TrustedExecutionAuthority:
        """Return the verification-only view of this same local authority."""

        return TrustedExecutionAuthority(
            self._private_key.public_key(),
            self.public_key_digest,
        )


@dataclass(frozen=True, slots=True)
class TrustedExecutionAuthority:
    """A caller-pinned verification authority."""

    _public_key: Ed25519PublicKey = field(repr=False, compare=False)
    public_key_digest: str

    def verify_statement(self, statement: Mapping[str, Any]) -> dict[str, object]:
        return verify_execution_statement(statement, self)


def initialize_authority(
    key_dir: Path,
    passphrase_source: PassphraseSource,
) -> AuthorityPaths:
    """Create a new installation-scoped Ed25519 authority without overwriting."""

    if not isinstance(passphrase_source, PassphraseSource):
        raise ExecutionAttestationError("a protected passphrase source is required")
    directory = Path(key_dir)
    _reject_symlink_components(directory.parent, "authority key directory")
    created = False
    descriptor = -1
    try:
        os.mkdir(directory, 0o700)
        created = True
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(directory, flags)
        metadata = os.fstat(descriptor)
        if not stat.S_ISDIR(metadata.st_mode):
            raise ExecutionAttestationError("authority key directory must be a real directory")
        os.fchmod(descriptor, 0o700)

        private_key = Ed25519PrivateKey.generate()
        passphrase = passphrase_source.consume()
        try:
            private_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(bytes(passphrase)),
            )
        finally:
            _clear_secret(passphrase)
        public_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        _write_key(
            descriptor,
            _PRIVATE_KEY_NAME,
            private_bytes,
            0o600,
            exact_size=None,
        )
        _write_key(descriptor, _PUBLIC_KEY_NAME, public_bytes, 0o444)
        os.fsync(descriptor)
    except FileExistsError as exc:
        raise ExecutionAttestationError("authority key directory already exists") from exc
    except OSError as exc:
        if created:
            _remove_incomplete_authority(directory)
        raise ExecutionAttestationError(
            "authority key directory could not be created safely"
        ) from exc
    except BaseException:
        if created:
            _remove_incomplete_authority(directory)
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    return AuthorityPaths(
        key_dir=directory,
        private_key=directory / _PRIVATE_KEY_NAME,
        public_key=directory / _PUBLIC_KEY_NAME,
        public_key_digest=hashlib.sha256(public_bytes).hexdigest(),
    )


def load_private_authority(
    path: Path,
    passphrase_source: PassphraseSource,
) -> PrivateExecutionAuthority:
    """Load one encrypted Ed25519 key through a pinned safe descriptor."""

    if not isinstance(passphrase_source, PassphraseSource):
        raise ExecutionAttestationError("a protected passphrase source is required")
    private_bytes = _read_encrypted_private_key(Path(path))
    passphrase = passphrase_source.consume()
    try:
        loaded = serialization.load_der_private_key(
            private_bytes,
            password=bytes(passphrase),
        )
    except (TypeError, ValueError) as exc:
        raise ExecutionAttestationError(
            "private authority key is malformed or the passphrase is incorrect"
        ) from exc
    finally:
        _clear_secret(passphrase)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ExecutionAttestationError("private authority key is not Ed25519")
    private_key = loaded
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return PrivateExecutionAuthority(
        _private_key=private_key,
        public_key_digest=hashlib.sha256(public_bytes).hexdigest(),
    )


def load_trusted_authority(
    path: Path,
    expected_digest: str,
) -> TrustedExecutionAuthority:
    """Load a raw public Ed25519 key and require its installation pin."""

    if not isinstance(expected_digest, str) or _SHA256.fullmatch(expected_digest) is None:
        raise ExecutionAttestationError(
            "trusted authority digest must be 64 lowercase hexadecimal characters"
        )
    public_bytes = _read_key(Path(path), "trusted authority public key", 0o444)
    actual_digest = hashlib.sha256(public_bytes).hexdigest()
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise ExecutionAttestationError("trusted authority public key digest mismatch")
    try:
        public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
    except ValueError as exc:
        raise ExecutionAttestationError("trusted authority public key is malformed") from exc
    return TrustedExecutionAuthority(
        _public_key=public_key,
        public_key_digest=actual_digest,
    )


def sign_execution_statement(
    statement: Mapping[str, Any],
    authority: PrivateExecutionAuthority,
) -> dict[str, object]:
    """Sign canonical RFC 8785 bytes without embedding private or public key material."""

    unsigned = _unsigned_statement(statement, authority.public_key_digest)
    signature = authority._private_key.sign(_canonical_statement(unsigned))
    return {
        **unsigned,
        "signature": {
            "algorithm": "Ed25519",
            "value": b64encode(signature).decode("ascii"),
        },
    }


def verify_execution_statement(
    statement: Mapping[str, Any],
    authority: TrustedExecutionAuthority,
) -> dict[str, object]:
    """Verify a strict signed statement against the caller-supplied authority."""

    if not isinstance(statement, Mapping):
        raise ExecutionAttestationError("signed execution statement must be an object")
    signature_value = statement.get("signature")
    if not isinstance(signature_value, Mapping) or set(signature_value) != {
        "algorithm",
        "value",
    }:
        raise ExecutionAttestationError("execution statement signature is malformed")
    if signature_value.get("algorithm") != "Ed25519":
        raise ExecutionAttestationError("execution statement signature algorithm is unsupported")
    encoded_signature = signature_value.get("value")
    if not isinstance(encoded_signature, str):
        raise ExecutionAttestationError("execution statement signature is malformed")
    try:
        signature = b64decode(encoded_signature, validate=True)
    except (ValueError, TypeError) as exc:
        raise ExecutionAttestationError("execution statement signature is malformed") from exc
    if (
        len(signature) != _SIGNATURE_BYTES
        or b64encode(signature).decode("ascii") != encoded_signature
    ):
        raise ExecutionAttestationError("execution statement signature is malformed")
    unsigned_input = {key: value for key, value in statement.items() if key != "signature"}
    unsigned = _unsigned_statement(unsigned_input, authority.public_key_digest)
    try:
        authority._public_key.verify(signature, _canonical_statement(unsigned))
    except InvalidSignature as exc:
        raise ExecutionAttestationError(
            "execution statement signature verification failed"
        ) from exc
    return unsigned


def _unsigned_statement(
    statement: Mapping[str, Any],
    authority_digest: str,
) -> dict[str, object]:
    if not isinstance(statement, Mapping):
        raise ExecutionAttestationError("execution statement must be an object")
    if "signature" in statement:
        raise ExecutionAttestationError("unsigned execution statement must not contain a signature")
    if not all(isinstance(key, str) for key in statement):
        raise ExecutionAttestationError("execution statement keys must be strings")
    unsigned: dict[str, object] = dict(statement)
    purpose = unsigned.get("purpose")
    if purpose not in _SCHEMA_BY_PURPOSE:
        raise ExecutionAttestationError("execution statement purpose is unsupported")
    if unsigned.get("schemaVersion") != _SCHEMA_BY_PURPOSE[purpose]:
        raise ExecutionAttestationError("execution statement schemaVersion is unsupported")
    if unsigned.get("authorityDigest") != authority_digest:
        raise ExecutionAttestationError("execution statement authority digest mismatch")
    runner_version = unsigned.get("runnerVersion")
    if not isinstance(runner_version, str) or not runner_version.strip():
        raise ExecutionAttestationError("execution statement runnerVersion is required")
    _canonical_statement(unsigned)
    return unsigned


def _canonical_statement(statement: Mapping[str, object]) -> bytes:
    try:
        return canonical_bytes(statement)
    except CanonicalizationError as exc:
        raise ExecutionAttestationError(
            f"execution statement is not canonicalizable: {exc}"
        ) from exc


def _write_key(
    directory_descriptor: int,
    name: str,
    content: bytes,
    mode: int,
    *,
    exact_size: int | None = _RAW_KEY_BYTES,
) -> None:
    if (
        (exact_size is not None and len(content) != exact_size)
        or (exact_size is None and not 0 < len(content) <= _MAX_ENCRYPTED_PRIVATE_KEY_BYTES)
    ):
        raise ExecutionAttestationError("generated authority key has an invalid size")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(name, flags, mode, dir_fd=directory_descriptor)
    try:
        os.fchmod(descriptor, mode)
        written = 0
        while written < len(content):
            written += os.write(descriptor, content[written:])
        os.fsync(descriptor)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or (exact_size is not None and metadata.st_size != exact_size)
            or (
                exact_size is None
                and not 0 < metadata.st_size <= _MAX_ENCRYPTED_PRIVATE_KEY_BYTES
            )
            or stat.S_IMODE(metadata.st_mode) != mode
        ):
            raise ExecutionAttestationError("generated authority key is unsafe")
    finally:
        os.close(descriptor)


def _read_key(path: Path, context: str, expected_mode: int) -> bytes:
    return _read_bounded_key(
        path,
        context,
        expected_mode,
        exact_size=_RAW_KEY_BYTES,
        maximum_size=_RAW_KEY_BYTES,
    )


def _read_encrypted_private_key(path: Path) -> bytes:
    return _read_bounded_key(
        path,
        "private authority key",
        0o600,
        exact_size=None,
        maximum_size=_MAX_ENCRYPTED_PRIVATE_KEY_BYTES,
    )


def _read_bounded_key(
    path: Path,
    context: str,
    expected_mode: int,
    *,
    exact_size: int | None,
    maximum_size: int,
) -> bytes:
    _reject_symlink_components(path.parent, context)
    try:
        path_metadata = os.lstat(path)
    except OSError as exc:
        raise ExecutionAttestationError(f"{context} is missing or unsafe") from exc
    if stat.S_ISLNK(path_metadata.st_mode):
        raise ExecutionAttestationError(f"{context} is missing or unsafe")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ExecutionAttestationError(f"{context} is missing or unsafe") from exc
    try:
        metadata = os.fstat(descriptor)
        if (path_metadata.st_dev, path_metadata.st_ino) != (
            metadata.st_dev,
            metadata.st_ino,
        ):
            raise ExecutionAttestationError(f"{context} changed before it was read")
        if not stat.S_ISREG(metadata.st_mode):
            raise ExecutionAttestationError(f"{context} must be a regular file")
        if metadata.st_nlink != 1:
            raise ExecutionAttestationError(f"{context} must have exactly one link")
        if exact_size is not None and metadata.st_size != exact_size:
            raise ExecutionAttestationError(f"{context} must contain exactly 32 bytes")
        if exact_size is None and not 0 < metadata.st_size <= maximum_size:
            raise ExecutionAttestationError(f"{context} has an unsafe size")
        if stat.S_IMODE(metadata.st_mode) != expected_mode:
            raise ExecutionAttestationError(f"{context} permissions must be {expected_mode:04o}")
        initial_identity = _file_identity(metadata)
        content = bytearray()
        while len(content) <= maximum_size:
            chunk = os.read(descriptor, maximum_size + 1 - len(content))
            if not chunk:
                break
            content.extend(chunk)
        final_metadata = os.fstat(descriptor)
        if (
            _file_identity(final_metadata) != initial_identity
            or (exact_size is not None and len(content) != exact_size)
            or (exact_size is None and not 0 < len(content) <= maximum_size)
        ):
            raise ExecutionAttestationError(f"{context} changed while it was read")
        return bytes(content)
    finally:
        os.close(descriptor)


def _file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _remove_incomplete_authority(directory: Path) -> None:
    for name in (_PRIVATE_KEY_NAME, _PUBLIC_KEY_NAME):
        with suppress(OSError):
            (directory / name).unlink()
    with suppress(OSError):
        directory.rmdir()


def _clear_secret(secret: bytearray) -> None:
    for index in range(len(secret)):
        secret[index] = 0


def _reject_symlink_components(path: Path, context: str) -> None:
    absolute = path.expanduser().absolute()
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise ExecutionAttestationError(f"{context} parent path is missing or unsafe") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise ExecutionAttestationError(f"{context} parent path contains a symlink")
