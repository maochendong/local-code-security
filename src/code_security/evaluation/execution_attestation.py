from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
from base64 import b64decode, b64encode
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime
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
    "candidate_execution": "execution-attestation-v2",
    "reference_execution": "execution-attestation-v2",
    "reference_approval": "execution-attestation-v2",
    "runner_approval": "runner-approval-v2",
    "execution_permit": "execution-permit-v1",
}
_PERMIT_BINDING_KEYS: Final = {
    "runnerApprovalId",
    "runnerApprovalDigest",
    "capsuleDigest",
    "profileDigest",
    "protocolDigest",
    "suiteDigest",
    "packetSetDigest",
    "trialsDigest",
    "expectedTaskBindings",
}
_LIFECYCLE_STATUSES: Final = {
    "completed",
    "timed_out",
    "schema_error",
    "truncated",
    "failed",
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
class PrivateExecutionAuthority:  # pragma: no cover - v0.1 authoring disabled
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


@dataclass(frozen=True, slots=True)
class VerifiedExecutionLifecycle:
    permit_id: str
    authority_digest: str
    host_digest: str
    record_count: int
    final_stage_digest: str


@dataclass(frozen=True, slots=True)
class ExecutionPermitLedger:  # pragma: no cover - v0.1 authoring disabled
    root: Path

    @classmethod
    def create(cls, root: Path) -> ExecutionPermitLedger:
        absolute = Path(root).expanduser().absolute()
        _reject_symlink_components(absolute.parent, "execution permit ledger")
        try:
            os.mkdir(absolute, 0o700)
        except OSError as exc:
            raise ExecutionAttestationError("execution permit ledger could not be created") from exc
        return cls(absolute)

    @classmethod
    def load(cls, root: Path) -> ExecutionPermitLedger:
        absolute = Path(root).expanduser().absolute()
        _reject_symlink_components(absolute, "execution permit ledger")
        metadata = absolute.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o700:
            raise ExecutionAttestationError("execution permit ledger is unsafe")
        return cls(absolute)

    def consume(self, permit_id: str) -> None:
        identifier = _digest(permit_id, "execution permit ledger ID")
        descriptor = os.open(
            self.root,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
            flags |= getattr(os, "O_NOFOLLOW", 0)
            try:
                consumed = os.open(identifier, flags, 0o400, dir_fd=descriptor)
            except FileExistsError as exc:
                raise ExecutionAttestationError(
                    "execution permit has already been consumed"
                ) from exc
            try:
                os.write(consumed, (identifier + "\n").encode("ascii"))
                os.fsync(consumed)
                os.fchmod(consumed, 0o400)
            finally:
                os.close(consumed)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


@dataclass(slots=True)
class IssuedExecutionPermit:  # pragma: no cover - v0.1 authoring disabled
    """One in-memory lifecycle signer delegated by an installation permit."""

    permit: Mapping[str, Any]
    _binding: Mapping[str, Any]
    _private_key: Ed25519PrivateKey | None = field(repr=False)
    _records: list[dict[str, object]] = field(default_factory=list, repr=False)
    _finished: bool = field(default=False, repr=False)

    @property
    def permit_id(self) -> str:
        value = self.permit.get("permitId")
        assert isinstance(value, str)
        return value

    @property
    def binding(self) -> dict[str, object]:
        return dict(self._binding)

    def record(
        self,
        *,
        sequence: int,
        task_id: str,
        anchor_id: str,
        task_binding_digest: str,
        trial_digest: str,
        request_digest: str,
        response_digest: str,
        normalized_result_digest: str,
        telemetry_digest: str,
        stage_before_digest: str,
        stage_after_digest: str,
        sandbox_proof_digest: str,
        process_start_digest: str,
        process_exit_digest: str,
        status: str,
    ) -> Mapping[str, object]:
        if self._finished:
            raise ExecutionAttestationError("execution lifecycle is already finished")
        if self._private_key is None:
            raise ExecutionAttestationError(
                "execution lifecycle key has been transferred to the official host"
            )
        expected = self._binding["expectedTaskBindings"]
        assert isinstance(expected, list)
        if sequence != len(self._records) or sequence >= len(expected):
            raise ExecutionAttestationError("execution lifecycle sequence is invalid")
        invocation_binding = execution_invocation_binding(
            task_binding_digest,
            trial_digest,
        )
        if invocation_binding != expected[sequence]:
            raise ExecutionAttestationError("execution lifecycle task binding is invalid")
        if status not in _LIFECYCLE_STATUSES:
            raise ExecutionAttestationError("execution lifecycle status is invalid")
        material: dict[str, object] = {
            "schemaVersion": "execution-lifecycle-record-v1",
            "permitId": self.permit_id,
            "sequence": sequence,
            "taskId": _digest(task_id, "execution lifecycle task ID"),
            "anchorId": _digest(anchor_id, "execution lifecycle anchor ID"),
            "taskBindingDigest": _digest(task_binding_digest, "execution lifecycle task binding"),
            "trialDigest": _digest(trial_digest, "execution lifecycle trial"),
            "invocationBindingDigest": invocation_binding,
            "requestDigest": _digest(request_digest, "execution lifecycle request"),
            "responseDigest": _digest(response_digest, "execution lifecycle response"),
            "normalizedResultDigest": _digest(
                normalized_result_digest, "execution lifecycle normalized result"
            ),
            "telemetryDigest": _digest(telemetry_digest, "execution lifecycle telemetry"),
            "stageBeforeDigest": _digest(stage_before_digest, "execution lifecycle stage before"),
            "stageAfterDigest": _digest(stage_after_digest, "execution lifecycle stage after"),
            "sandboxProofDigest": _digest(
                sandbox_proof_digest, "execution lifecycle sandbox proof"
            ),
            "processStartDigest": _digest(
                process_start_digest, "execution lifecycle process start"
            ),
            "processExitDigest": _digest(process_exit_digest, "execution lifecycle process exit"),
            "status": status,
        }
        signed = _sign_lifecycle(material, self._private_key)
        self._records.append(signed)
        return dict(signed)

    def finish(self, *, final_stage_digest: str) -> dict[str, object]:
        if self._finished:
            raise ExecutionAttestationError("execution lifecycle is already finished")
        if self._private_key is None:
            raise ExecutionAttestationError(
                "execution lifecycle key has been transferred to the official host"
            )
        expected = self._binding["expectedTaskBindings"]
        assert isinstance(expected, list)
        if len(self._records) != len(expected):
            raise ExecutionAttestationError(
                "execution lifecycle does not cover every expected task"
            )
        receipt = _sign_lifecycle(
            {
                "schemaVersion": "execution-lifecycle-receipt-v1",
                "permitId": self.permit_id,
                "recordCount": len(self._records),
                "recordsDigest": _json_digest(self._records, "execution lifecycle records"),
                "expectedTaskBindings": list(expected),
                "finalStageDigest": _digest(final_stage_digest, "execution lifecycle final stage"),
                "unfinishedCalls": 0,
                "cleanup": "single-process-reaped-v1",
            },
            self._private_key,
        )
        self._finished = True
        return {
            "schemaVersion": "execution-lifecycle-v1",
            "permit": dict(self.permit),
            "records": [dict(record) for record in self._records],
            "receipt": receipt,
        }


# The following launch/delegation functions are retained only to inspect old
# artifacts.  Every v0.1 CLI entrypoint that could call them is rejected before
# passphrase or file I/O; lifecycle verification remains covered below.
def launch_authorizing_host(  # pragma: no cover - v0.1 authoring disabled
    issued: IssuedExecutionPermit,
    *,
    official_host: Path,
    host_arguments: Sequence[str] = (),
    timeout_seconds: float = 60.0,
) -> subprocess.CompletedProcess[bytes]:
    """Transfer a lifecycle key only to the fixed host bound by its permit."""

    if issued._private_key is None or issued._finished:
        raise ExecutionAttestationError("execution lifecycle key was already transferred")
    if any(
        not isinstance(argument, str) or "\x00" in argument or argument == "--lifecycle-fd"
        for argument in host_arguments
    ):
        raise ExecutionAttestationError("official host arguments are invalid")
    statement = issued.permit.get("statement")
    if not isinstance(statement, Mapping):
        raise ExecutionAttestationError("execution permit statement is malformed")
    host_digest, host_size = _official_host_identity(official_host)
    if (
        statement.get("officialHostDigest") != host_digest
        or statement.get("officialHostSize") != host_size
    ):
        raise ExecutionAttestationError("official evaluation host does not match permit")
    private_bytes = bytearray(
        issued._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    issued._private_key = None
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
        written = 0
        while written < len(private_bytes):
            written += os.write(write_fd, private_bytes[written:])
        os.close(write_fd)
        write_fd = -1
        command = [
            str(Path(official_host).expanduser().absolute()),
            *host_arguments,
            "--lifecycle-fd",
            str(read_fd),
        ]
        return subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            close_fds=True,
            pass_fds=(read_fd,),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ExecutionAttestationError("official evaluation host launch failed") from exc
    finally:
        _clear_secret(private_bytes)
        with suppress(OSError):
            os.close(read_fd)
        if write_fd >= 0:
            with suppress(OSError):
                os.close(write_fd)


def exec_authorizing_host(  # pragma: no cover - v0.1 authoring disabled
    issued: IssuedExecutionPermit,
    *,
    official_host: Path,
    host_arguments: Sequence[str] = (),
) -> None:
    """Replace the permit-signing process with the fixed digest-bound host.

    This is the production launcher.  Unlike the subprocess convenience seam,
    a successful call cannot leave the qualification authority process alive
    while the external Adapter runs.
    """

    if issued._private_key is None or issued._finished:
        raise ExecutionAttestationError("execution lifecycle key was already transferred")
    if any(
        not isinstance(argument, str) or "\x00" in argument or argument == "--lifecycle-fd"
        for argument in host_arguments
    ):
        raise ExecutionAttestationError("official host arguments are invalid")
    statement = issued.permit.get("statement")
    if not isinstance(statement, Mapping):
        raise ExecutionAttestationError("execution permit statement is malformed")
    absolute_host = Path(official_host).expanduser().absolute()
    host_digest, host_size = _official_host_identity(absolute_host)
    if (
        statement.get("officialHostDigest") != host_digest
        or statement.get("officialHostSize") != host_size
    ):
        raise ExecutionAttestationError("official evaluation host does not match permit")
    private_bytes = bytearray(
        issued._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    issued._private_key = None
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
        written = 0
        while written < len(private_bytes):
            written += os.write(write_fd, private_bytes[written:])
        os.close(write_fd)
        write_fd = -1
        # The descriptor is inheritable only for the single fixed exec below.
        # The official host immediately restores CLOEXEC and closes it while reading.
        os.set_inheritable(read_fd, True)
        command = [
            str(absolute_host),
            *host_arguments,
            "--lifecycle-fd",
            str(read_fd),
        ]
        os.execve(
            str(absolute_host),
            command,
            {"LC_ALL": "C", "PATH": os.defpath},
        )
        raise ExecutionAttestationError("official evaluation host exec unexpectedly returned")
    except OSError as exc:
        raise ExecutionAttestationError("official evaluation host exec failed") from exc
    finally:
        _clear_secret(private_bytes)
        with suppress(OSError):
            os.set_inheritable(read_fd, False)
        with suppress(OSError):
            os.close(read_fd)
        if write_fd >= 0:
            with suppress(OSError):
                os.close(write_fd)


def consume_lifecycle_key_fd(  # pragma: no cover - v0.1 authoring disabled
    descriptor: int,
    permit: Mapping[str, Any],
    authority: TrustedExecutionAuthority,
) -> IssuedExecutionPermit:
    """Official-host entry seam: read, close, and verify one delegated key FD."""

    if isinstance(descriptor, bool) or not isinstance(descriptor, int) or descriptor <= 2:
        raise ExecutionAttestationError("lifecycle key fd must be an open numeric descriptor")
    try:
        os.fstat(descriptor)
        os.set_inheritable(descriptor, False)
    except OSError as exc:
        raise ExecutionAttestationError("lifecycle key fd is not open") from exc
    secret = bytearray()
    try:
        while len(secret) <= _RAW_KEY_BYTES:
            chunk = os.read(descriptor, _RAW_KEY_BYTES + 1 - len(secret))
            if not chunk:
                break
            secret.extend(chunk)
    finally:
        os.close(descriptor)
    if len(secret) != _RAW_KEY_BYTES:
        _clear_secret(secret)
        raise ExecutionAttestationError("lifecycle key fd has an invalid size")
    raw_statement = permit.get("statement")
    if not isinstance(raw_statement, Mapping):
        _clear_secret(secret)
        raise ExecutionAttestationError("execution permit statement is malformed")
    verified = authority.verify_statement(raw_statement)
    binding = _permit_binding(verified.get("binding"))
    try:
        private = Ed25519PrivateKey.from_private_bytes(bytes(secret))
    finally:
        _clear_secret(secret)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if verified.get("lifecyclePublicKeyDigest") != hashlib.sha256(public).hexdigest():
        raise ExecutionAttestationError("lifecycle key does not match execution permit")
    return IssuedExecutionPermit(dict(permit), binding, private)


def load_execution_permit(path: Path) -> Mapping[str, Any]:
    content = _read_bounded_key(
        Path(path).expanduser().absolute(),
        "execution permit",
        0o444,
        exact_size=None,
        maximum_size=1024 * 1024,
    )
    try:
        value = json.loads(content.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise ExecutionAttestationError("execution permit is not valid UTF-8 JSON") from exc
    if not isinstance(value, Mapping):
        raise ExecutionAttestationError("execution permit must be an object")
    return value


def issue_execution_permit(  # pragma: no cover - v0.1 authoring disabled
    authority: PrivateExecutionAuthority,
    *,
    official_host: Path,
    binding: Mapping[str, Any],
    issued_at: str,
    expires_at: str,
) -> IssuedExecutionPermit:
    """Delegate one exact run to a fresh ephemeral lifecycle key."""

    normalized_binding = _permit_binding(binding)
    issued = _timestamp(issued_at, "execution permit issuedAt")
    expires = _timestamp(expires_at, "execution permit expiresAt")
    if expires <= issued:
        raise ExecutionAttestationError("execution permit expiry must follow issuance")
    host_digest, host_size = _official_host_identity(official_host)
    lifecycle_private = Ed25519PrivateKey.generate()
    lifecycle_public = lifecycle_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    unsigned: dict[str, object] = {
        "schemaVersion": "execution-permit-v1",
        "purpose": "execution_permit",
        "authorityDigest": authority.public_key_digest,
        "runnerVersion": "code-security-eval-authorizing-host/v2",
        "officialHostDigest": host_digest,
        "officialHostSize": host_size,
        "binding": normalized_binding,
        "issuedAt": issued_at,
        "expiresAt": expires_at,
        "lifecyclePublicKey": b64encode(lifecycle_public).decode("ascii"),
        "lifecyclePublicKeyDigest": hashlib.sha256(lifecycle_public).hexdigest(),
        "nonce": os.urandom(32).hex(),
    }
    permit_id = _json_digest(unsigned, "execution permit ID")
    signed = authority.sign_statement(unsigned)
    permit = {
        "schemaVersion": "execution-permit-envelope-v1",
        "permitId": permit_id,
        "statement": signed,
    }
    return IssuedExecutionPermit(permit, normalized_binding, lifecycle_private)


def execution_invocation_binding(task_binding_digest: str, trial_digest: str) -> str:
    """Bind one stable task identity to one exact trial invocation."""

    return _json_digest(
        {
            "taskBindingDigest": _digest(task_binding_digest, "execution invocation task binding"),
            "trialDigest": _digest(trial_digest, "execution invocation trial"),
        },
        "execution invocation binding",
    )


def verify_execution_lifecycle(
    value: Mapping[str, Any],
    authority: TrustedExecutionAuthority,
    *,
    expected_binding: Mapping[str, Any],
    verified_at: str,
) -> VerifiedExecutionLifecycle:
    """Verify an authority permit and every ephemeral ordered lifecycle signature."""

    if (
        set(value) != {"schemaVersion", "permit", "records", "receipt"}
        or value.get("schemaVersion") != "execution-lifecycle-v1"
    ):
        raise ExecutionAttestationError("execution lifecycle is malformed")
    raw_permit = value.get("permit")
    if (
        not isinstance(raw_permit, Mapping)
        or set(raw_permit)
        != {
            "schemaVersion",
            "permitId",
            "statement",
        }
        or raw_permit.get("schemaVersion") != "execution-permit-envelope-v1"
    ):
        raise ExecutionAttestationError("execution lifecycle permit is malformed")
    permit_id = _digest(raw_permit.get("permitId"), "execution lifecycle permit ID")
    statement = raw_permit.get("statement")
    if not isinstance(statement, Mapping):
        raise ExecutionAttestationError("execution lifecycle permit statement is malformed")
    verified = authority.verify_statement(statement)
    unsigned = {key: item for key, item in statement.items() if key != "signature"}
    if not hmac.compare_digest(permit_id, _json_digest(unsigned, "execution permit ID")):
        raise ExecutionAttestationError("execution lifecycle permit ID mismatch")
    binding = _permit_binding(verified.get("binding"))
    if canonical_bytes(binding) != canonical_bytes(_permit_binding(expected_binding)):
        raise ExecutionAttestationError("execution lifecycle permit binding mismatch")
    checked_at = _timestamp(verified_at, "execution lifecycle verification time")
    issued = _timestamp(verified.get("issuedAt"), "execution permit issuedAt")
    expires = _timestamp(verified.get("expiresAt"), "execution permit expiresAt")
    if not issued <= checked_at <= expires:
        raise ExecutionAttestationError("execution lifecycle permit is expired or not active")
    lifecycle_public = _lifecycle_public_key(verified)
    raw_records = value.get("records")
    if not isinstance(raw_records, list):
        raise ExecutionAttestationError("execution lifecycle records are malformed")
    expected_tasks = binding["expectedTaskBindings"]
    assert isinstance(expected_tasks, list)
    if len(raw_records) != len(expected_tasks):
        raise ExecutionAttestationError("execution lifecycle task denominator mismatch")
    records: list[Mapping[str, Any]] = []
    for sequence, raw_record in enumerate(raw_records):
        if not isinstance(raw_record, Mapping):
            raise ExecutionAttestationError("execution lifecycle record is malformed")
        record = _verify_lifecycle_signature(raw_record, lifecycle_public)
        if (
            record.get("schemaVersion") != "execution-lifecycle-record-v1"
            or record.get("permitId") != permit_id
            or record.get("sequence") != sequence
            or record.get("invocationBindingDigest") != expected_tasks[sequence]
            or record.get("invocationBindingDigest")
            != execution_invocation_binding(
                _digest(record.get("taskBindingDigest"), "execution lifecycle task binding"),
                _digest(record.get("trialDigest"), "execution lifecycle trial"),
            )
            or record.get("stageBeforeDigest") != binding["capsuleDigest"]
            or record.get("stageAfterDigest") != binding["capsuleDigest"]
            or record.get("status") not in _LIFECYCLE_STATUSES
        ):
            raise ExecutionAttestationError("execution lifecycle record binding mismatch")
        records.append(raw_record)
    raw_receipt = value.get("receipt")
    if not isinstance(raw_receipt, Mapping):
        raise ExecutionAttestationError("execution lifecycle receipt is malformed")
    receipt = _verify_lifecycle_signature(raw_receipt, lifecycle_public)
    if (
        receipt.get("schemaVersion") != "execution-lifecycle-receipt-v1"
        or receipt.get("permitId") != permit_id
        or receipt.get("recordCount") != len(records)
        or receipt.get("recordsDigest") != _json_digest(records, "execution lifecycle records")
        or receipt.get("expectedTaskBindings") != expected_tasks
        or receipt.get("unfinishedCalls") != 0
        or receipt.get("cleanup") != "single-process-reaped-v1"
        or receipt.get("finalStageDigest") != binding["capsuleDigest"]
    ):
        raise ExecutionAttestationError("execution lifecycle receipt binding mismatch")
    return VerifiedExecutionLifecycle(
        permit_id,
        authority.public_key_digest,
        _digest(verified.get("officialHostDigest"), "execution lifecycle host"),
        len(records),
        _digest(receipt.get("finalStageDigest"), "execution lifecycle final stage"),
    )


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


def load_private_authority(  # pragma: no cover - v0.1 authoring disabled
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


def sign_execution_statement(  # pragma: no cover - v0.1 authoring disabled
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


def _permit_binding(value: object) -> dict[str, object]:
    if not isinstance(value, Mapping) or set(value) != _PERMIT_BINDING_KEYS:
        raise ExecutionAttestationError("execution permit binding is malformed")
    normalized: dict[str, object] = {}
    for key in sorted(_PERMIT_BINDING_KEYS - {"expectedTaskBindings"}):
        normalized[key] = _digest(value.get(key), f"execution permit {key}")
    tasks = value.get("expectedTaskBindings")
    if not isinstance(tasks, Sequence) or isinstance(tasks, (str, bytes)) or not tasks:
        raise ExecutionAttestationError("execution permit expected tasks are malformed")
    normalized_tasks = [_digest(item, "execution permit expected task binding") for item in tasks]
    if len(normalized_tasks) != len(set(normalized_tasks)):
        raise ExecutionAttestationError("execution permit expected tasks contain duplicates")
    normalized["expectedTaskBindings"] = normalized_tasks
    return normalized


def _timestamp(value: object, context: str) -> datetime:
    if not isinstance(value, str):
        raise ExecutionAttestationError(f"{context} is malformed")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ExecutionAttestationError(f"{context} is malformed") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ExecutionAttestationError(f"{context} must include a timezone")
    return parsed


def _digest(value: object, context: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ExecutionAttestationError(f"{context} must be a lowercase sha256")
    return value


def _json_digest(value: object, context: str) -> str:
    try:
        return hashlib.sha256(canonical_bytes(value)).hexdigest()
    except CanonicalizationError as exc:
        raise ExecutionAttestationError(f"{context} is not canonicalizable") from exc


def _official_host_identity(path: Path) -> tuple[str, int]:
    absolute = Path(path).expanduser().absolute()
    _reject_symlink_components(absolute.parent, "official evaluation host")
    try:
        before = absolute.lstat()
    except OSError as exc:
        raise ExecutionAttestationError("official evaluation host is missing or unsafe") from exc
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(absolute, flags)
    except OSError as exc:
        raise ExecutionAttestationError("official evaluation host is missing or unsafe") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            or not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_mode & 0o222
            or not opened.st_mode & 0o111
            or not 0 < opened.st_size <= 64 * 1024 * 1024
        ):
            raise ExecutionAttestationError(
                "official evaluation host must be a read-only unique executable"
            )
        identity = _file_identity(opened)
        content = bytearray()
        while len(content) <= 64 * 1024 * 1024:
            chunk = os.read(descriptor, 64 * 1024)
            if not chunk:
                break
            content.extend(chunk)
        if len(content) > 64 * 1024 * 1024 or _file_identity(os.fstat(descriptor)) != identity:
            raise ExecutionAttestationError("official evaluation host changed while read")
        return hashlib.sha256(content).hexdigest(), len(content)
    finally:
        os.close(descriptor)


def _sign_lifecycle(
    material: Mapping[str, object],
    private_key: Ed25519PrivateKey,
) -> dict[str, object]:
    canonical = _canonical_statement_bytes(material, "execution lifecycle")
    return {
        **material,
        "signature": {
            "algorithm": "Ed25519",
            "value": b64encode(private_key.sign(canonical)).decode("ascii"),
        },
    }


def _verify_lifecycle_signature(
    value: Mapping[str, Any],
    public_key: Ed25519PublicKey,
) -> dict[str, object]:
    raw_signature = value.get("signature")
    if (
        not isinstance(raw_signature, Mapping)
        or set(raw_signature)
        != {
            "algorithm",
            "value",
        }
        or raw_signature.get("algorithm") != "Ed25519"
    ):
        raise ExecutionAttestationError("execution lifecycle signature is malformed")
    encoded = raw_signature.get("value")
    if not isinstance(encoded, str):
        raise ExecutionAttestationError("execution lifecycle signature is malformed")
    try:
        signature = b64decode(encoded, validate=True)
    except (TypeError, ValueError) as exc:
        raise ExecutionAttestationError("execution lifecycle signature is malformed") from exc
    if len(signature) != _SIGNATURE_BYTES:
        raise ExecutionAttestationError("execution lifecycle signature is malformed")
    unsigned = {key: item for key, item in value.items() if key != "signature"}
    try:
        public_key.verify(
            signature,
            _canonical_statement_bytes(unsigned, "execution lifecycle"),
        )
    except InvalidSignature as exc:
        raise ExecutionAttestationError(
            "execution lifecycle signature verification failed"
        ) from exc
    return unsigned


def _lifecycle_public_key(permit: Mapping[str, object]) -> Ed25519PublicKey:
    encoded = permit.get("lifecyclePublicKey")
    if not isinstance(encoded, str):
        raise ExecutionAttestationError("execution lifecycle public key is malformed")
    try:
        content = b64decode(encoded, validate=True)
    except (TypeError, ValueError) as exc:
        raise ExecutionAttestationError("execution lifecycle public key is malformed") from exc
    if (
        len(content) != _RAW_KEY_BYTES
        or permit.get("lifecyclePublicKeyDigest") != hashlib.sha256(content).hexdigest()
    ):
        raise ExecutionAttestationError("execution lifecycle public key digest mismatch")
    try:
        return Ed25519PublicKey.from_public_bytes(content)
    except ValueError as exc:
        raise ExecutionAttestationError("execution lifecycle public key is malformed") from exc


def _canonical_statement_bytes(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise ExecutionAttestationError(f"{context} is not canonicalizable") from exc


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
    if (exact_size is not None and len(content) != exact_size) or (
        exact_size is None and not 0 < len(content) <= _MAX_ENCRYPTED_PRIVATE_KEY_BYTES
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
            or (exact_size is None and not 0 < metadata.st_size <= _MAX_ENCRYPTED_PRIVATE_KEY_BYTES)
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
