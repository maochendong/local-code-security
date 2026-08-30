from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from code_security.adapters.artifacts import ArtifactRef, ArtifactStore
from code_security.adapters.sqlite import RepositoryError, ScanRecord, SQLiteScanRepository
from code_security.application.bootstrap import (
    build_in_process_executor,
    build_public_mcp_runtime,
)
from code_security.application.queries import ScanQueryError, ScanQueryService
from code_security.application.service import ScanSubmissionService
from code_security.config import AppConfig, ConfigError, load_config
from code_security.contracts.registry import SchemaRegistry
from code_security.domain import (
    DomainError,
    ScanStatus,
    Severity,
    exit_code_for,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="code-security")
    parser.add_argument("--config", type=Path, help="TOML configuration file")
    parser.add_argument("--version", action="version", version="code-security 0.1.0")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="run a foreground repository scan")
    scan.add_argument("repository", type=Path)
    scan.add_argument("--mode", choices=("standard", "deep"), default="standard")
    scan.add_argument("--output-dir", type=Path)
    scan.add_argument(
        "--fail-on-severity",
        choices=tuple(item.value for item in Severity),
    )

    scans = commands.add_parser("scans", help="inspect or cancel scans")
    scan_commands = scans.add_subparsers(dest="scans_command", required=True)
    for name in ("status", "show"):
        subcommand = scan_commands.add_parser(name)
        subcommand.add_argument("scan_id")
    cancel = scan_commands.add_parser("cancel")
    cancel.add_argument("scan_id")
    cancel.add_argument("--reason", default="user_cancelled")
    cancel.add_argument("--idempotency-key")

    commands.add_parser("mcp", help="start the public MCP stdio server")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(list(argv) if argv is not None else None)
    try:
        config = load_config(arguments.config)
        if arguments.command == "mcp":
            repository = _repository(config)
            asyncio.run(build_public_mcp_runtime(config, repository).run_stdio())
            return 0
        if arguments.command == "scan":
            repository = _repository(config)
            return asyncio.run(_run_scan(arguments, config, repository))
        repository = _repository(config)
        return _run_scans(arguments, config, repository)
    except KeyboardInterrupt:
        _write_error("USER_CANCELLED", "scan interrupted by user")
        return 130
    except DomainError as exc:
        _write_error(exc.code.value, exc.message, details=dict(exc.details))
        return 2
    except ScanQueryError as exc:
        _write_error(exc.code, exc.message, details=dict(exc.details))
        return 2
    except (ConfigError, RepositoryError, OSError, ValueError) as exc:
        _write_error(type(exc).__name__, str(exc))
        return 2


async def _run_scan(
    arguments: argparse.Namespace,
    config: AppConfig,
    repository: SQLiteScanRepository,
) -> int:
    executor = build_in_process_executor(config, repository)
    service = ScanSubmissionService(config, repository, executor)
    threshold = Severity(arguments.fail_on_severity) if arguments.fail_on_severity else None
    handle = service.submit(
        arguments.repository,
        mode=arguments.mode,
        fail_on_severity=threshold,
        output_dir=arguments.output_dir,
    )
    _write_json({"scanId": handle.scan_id, "status": "queued"})
    record = await handle.wait()
    _write_json(_record_payload(record, repository, include_artifacts=True))
    severities = _finding_severities(repository, record.scan_id)
    return int(exit_code_for(record.status, severities, threshold))


def _run_scans(
    arguments: argparse.Namespace,
    config: AppConfig,
    repository: SQLiteScanRepository,
) -> int:
    if arguments.scans_command == "cancel":
        outcome = repository.request_cancel(
            scan_id=arguments.scan_id,
            idempotency_key=(arguments.idempotency_key or f"cli-cancel-{uuid.uuid4().hex}"),
            reason=arguments.reason,
            requested_by="cli",
            now=time.time(),
        )
        _write_json({"scanId": arguments.scan_id, "cancelOutcome": outcome.value})
        return 0
    queries = ScanQueryService(
        repository,
        event_limit=config.mcp.event_page_limit,
        max_artifact_bytes=config.security.max_response_bytes,
    )
    if arguments.scans_command == "status":
        _write_json(queries.status(arguments.scan_id))
    else:
        _write_json(queries.result(arguments.scan_id))
    return 0


def _repository(config: AppConfig) -> SQLiteScanRepository:
    repository = SQLiteScanRepository(config.state_dir / "ledger.sqlite3")
    repository.initialize(now=time.time())
    return repository


def _record_payload(
    record: ScanRecord,
    repository: SQLiteScanRepository,
    *,
    include_artifacts: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "scanId": record.scan_id,
        "targetId": record.target_id,
        "status": record.status.value,
        "phase": record.phase.value,
        "terminalReason": record.terminal_reason,
        "leaseGeneration": record.lease_generation,
    }
    if include_artifacts:
        payload["artifacts"] = [
            {
                "kind": artifact.kind,
                "path": artifact.relative_path,
                "mediaType": artifact.media_type,
                "sha256": artifact.sha256,
            }
            for artifact in repository.artifacts(record.scan_id)
        ]
    return payload


def _finding_severities(repository: SQLiteScanRepository, scan_id: str) -> tuple[Severity, ...]:
    record = repository.get_scan(scan_id)
    if record.status not in {ScanStatus.COMPLETED, ScanStatus.COMPLETED_PARTIAL}:
        return ()
    reference = next(
        (item for item in repository.artifacts(scan_id) if item.kind == "findings"),
        None,
    )
    if reference is None:
        return ()
    context = repository.get_scan_context(scan_id)
    output_root = Path(context.output_dir)
    candidate = output_root / reference.relative_path
    size = candidate.lstat().st_size
    artifact = ArtifactRef(
        "findings.json",
        reference.relative_path,
        reference.media_type,
        reference.sha256,
        size,
    )
    store = ArtifactStore(
        repository_root=Path(context.target_path),
        scan_root=output_root,
    )
    path = store.path_for(artifact)
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != reference.sha256:
        raise RepositoryError("sealed findings artifact digest mismatch")
    payload = json.loads(content)
    SchemaRegistry().validate("findings-v1", payload)
    return tuple(Severity(item["severity"]) for item in payload["findings"])


def _write_json(value: Any) -> None:
    sys.stdout.write(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()


def _write_error(code: str, message: str, *, details: Any = None) -> None:
    value: dict[str, Any] = {"error": {"code": code, "message": message}}
    if details:
        value["error"]["details"] = details
    sys.stderr.write(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stderr.flush()
