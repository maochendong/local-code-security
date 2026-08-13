"""Host-side read-only toolset for JSONL agent subprocesses (design spec §5.3).

A model-driven local agent subprocess requests tools over the JSONL protocol;
the host executes them against scan-time read-only state: the source snapshot,
the semantic chunk index, the candidate ledger, and (only after the threat
model phase) the threat-model packet. Every result is a JSON-serializable
mapping with camelCase keys.

Error policy:

- names outside ``READ_TOOL_NAMES`` and any path that is not a canonical
  repository-relative path contained in the snapshot raise ``AgentToolDenied``
  so the host can answer ``ok=false`` and audit the attempt;
- malformed argument types or values raise ``AgentProtocolError``;
- ordinary "not found" outcomes return ``{"error": ...}`` mappings so the
  protocol exchange continues.

Repository file content is untrusted data: it is returned verbatim and never
influences host-side permission decisions.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from code_security.adapters.agent_protocol import (
    READ_TOOL_NAMES,
    AgentProtocolError,
    AgentToolDenied,
)
from code_security.adapters.chunks import ChunkIndex, SourceChunk
from code_security.adapters.safefs import read_regular_file, require_no_symlink_components
from code_security.application.candidates import (
    CandidateLedger,
    CandidateRecord,
    ValidationDisposition,
)
from code_security.domain import canonical_relative_path
from code_security.domain.errors import DomainError

MAX_CONTENT_BYTES = 64 * 1024
MAX_REVIEW_ITEMS = 200
MAX_SEARCH_MATCHES = 100
MAX_MATCH_LINE_CHARS = 200
MAX_CANDIDATE_ITEMS = 500

_LOCATION_PRIORITY = {"sink": 0, "root_control": 1, "source": 2, "entrypoint": 3, "evidence": 4}


@dataclass
class AgentPhaseContext:
    """Late-bound scan state shared between the engine and agent backends.

    The engine populates the fields as the serial phases complete; agent
    backends read them when a phase task starts, because the snapshot, chunk
    index, ledger, and threat model only exist once earlier phases have run.
    """

    snapshot_root: Path | None = None
    chunk_index: ChunkIndex | None = None
    ledger: CandidateLedger | None = None
    threat_model: Mapping[str, Any] | None = None


class AgentToolset:
    """Read-only tools for one agent task over scan-owned state."""

    def __init__(
        self,
        snapshot_root: Path,
        chunk_index: ChunkIndex,
        ledger: CandidateLedger,
        threat_model: Mapping[str, Any] | None = None,
    ) -> None:
        self._snapshot_root = snapshot_root.expanduser().resolve()
        self._chunk_index = chunk_index
        self._ledger = ledger
        self._threat_model = threat_model
        chunks_by_path: dict[str, list[SourceChunk]] = {}
        for chunk in chunk_index.chunks:
            chunks_by_path.setdefault(chunk.path, []).append(chunk)
        self._chunks_by_path = chunks_by_path
        self._handlers: dict[str, Callable[[Mapping[str, Any]], Mapping[str, Any]]] = {
            "list_review_items": self._list_review_items,
            "read_source_excerpt": self._read_source_excerpt,
            "search_source": self._search_source,
            "get_symbol_context": self._get_symbol_context,
            "get_file_summary": self._get_file_summary,
            "get_threat_model": self._get_threat_model,
            "get_existing_candidates": self._get_existing_candidates,
        }

    def execute(self, name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        """Dispatch one read-only tool call; see the module docstring for errors."""
        if name not in READ_TOOL_NAMES:
            raise AgentToolDenied(f"tool is not available to agents: {name!r}")
        if not isinstance(arguments, Mapping):
            raise AgentProtocolError(f"{name}: arguments must be a JSON object")
        return self._handlers[name](arguments)

    def _list_review_items(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        tool = "list_review_items"
        _check_keys(arguments, tool=tool, required=set(), allowed={"pathPrefix"})
        prefix = self._optional_prefix(arguments.get("pathPrefix"), tool)
        selected = [
            chunk
            for chunk in sorted(
                self._chunk_index.chunks,
                key=lambda item: (item.path, item.start_line, item.chunk_id),
            )
            if _matches_prefix(chunk.path, prefix)
        ]
        items = [_review_item(chunk) for chunk in selected[:MAX_REVIEW_ITEMS]]
        return {"items": items, "total": len(selected), "truncated": len(selected) > len(items)}

    def _read_source_excerpt(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        tool = "read_source_excerpt"
        _check_keys(
            arguments, tool=tool, required={"path"}, allowed={"path", "startLine", "endLine"}
        )
        relative = self._agent_path(arguments, tool)
        if relative not in self._chunks_by_path:
            return {"error": f"path is not part of the review inventory: {relative}"}
        start = _optional_int(arguments, "startLine", tool)
        end = _optional_int(arguments, "endLine", tool)
        lines = self._read_snapshot_text(relative).splitlines(keepends=True) or [""]
        total = len(lines)
        first = min(max(start if start is not None else 1, 1), total)
        last = min(max(end if end is not None else total, 1), total)
        content = "".join(lines[first - 1 : last]) if last >= first else ""
        capped, truncated = _cap_content(content)
        return {
            "path": relative,
            "startLine": first,
            "endLine": last,
            "content": capped,
            "truncated": truncated,
        }

    def _search_source(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        tool = "search_source"
        _check_keys(arguments, tool=tool, required={"query"}, allowed={"query", "scope"})
        query = arguments["query"]
        if not isinstance(query, str) or not query:
            raise AgentProtocolError(f"{tool}: argument 'query' must be a non-empty string")
        prefixes: list[str] = []
        scope = arguments.get("scope")
        if scope is not None:
            if not isinstance(scope, list):
                raise AgentProtocolError(f"{tool}: argument 'scope' must be an array of strings")
            prefixes = [self._prefix(item, tool) for item in scope]
        matches: list[dict[str, Any]] = []
        truncated = False
        for path in sorted(self._chunks_by_path):
            if prefixes and not any(_matches_prefix(path, prefix) for prefix in prefixes):
                continue
            lines = self._read_snapshot_text(path).splitlines()
            for line_number, line in enumerate(lines, start=1):
                if query not in line:
                    continue
                if len(matches) >= MAX_SEARCH_MATCHES:
                    truncated = True
                    break
                matches.append({"path": path, "line": line_number, "text": _clip(line)})
            if truncated:
                break
        return {"matches": matches, "truncated": truncated}

    def _get_symbol_context(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        tool = "get_symbol_context"
        _check_keys(
            arguments, tool=tool, required={"path"}, allowed={"path", "symbol", "line"}
        )
        relative = self._agent_path(arguments, tool)
        symbol = arguments.get("symbol")
        if symbol is not None and (not isinstance(symbol, str) or not symbol):
            raise AgentProtocolError(f"{tool}: argument 'symbol' must be a non-empty string")
        line = _optional_int(arguments, "line", tool)
        if symbol is None and line is None:
            raise AgentProtocolError(f"{tool}: one of 'symbol' or 'line' is required")
        chunks = self._chunks_by_path.get(relative)
        if not chunks:
            return {"error": f"path is not part of the review inventory: {relative}"}
        selected = [chunk for chunk in chunks if _chunk_selected(chunk, symbol, line)]
        if not selected:
            return {"error": f"no chunk matches the requested context: {relative}"}
        lines = self._read_snapshot_text(relative).splitlines(keepends=True)
        contexts: list[dict[str, Any]] = []
        for chunk in selected:
            content = "".join(lines[chunk.start_line - 1 : chunk.end_line])
            capped, truncated = _cap_content(content)
            contexts.append(
                {
                    "chunkId": chunk.chunk_id,
                    "kind": chunk.kind,
                    "symbol": chunk.symbol,
                    "symbolId": chunk.symbol_id,
                    "lineRange": _line_range(chunk.start_line, chunk.end_line),
                    "digest": chunk.digest,
                    "tokenEstimate": chunk.estimated_tokens,
                    "summary": chunk.summary,
                    "riskTags": list(chunk.risk_tags),
                    "content": capped,
                    "truncated": truncated,
                }
            )
        return {"path": relative, "chunks": contexts}

    def _get_file_summary(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        tool = "get_file_summary"
        _check_keys(arguments, tool=tool, required={"path"}, allowed={"path"})
        relative = self._agent_path(arguments, tool)
        chunks = self._chunks_by_path.get(relative)
        if not chunks:
            return {"error": f"path is not part of the review inventory: {relative}"}
        entries: list[dict[str, Any]] = [
            {
                "chunkId": chunk.chunk_id,
                "kind": chunk.kind,
                "symbol": chunk.symbol,
                "symbolId": chunk.symbol_id,
                "lineRange": _line_range(chunk.start_line, chunk.end_line),
                "digest": chunk.digest,
                "tokenEstimate": chunk.estimated_tokens,
                "summary": chunk.summary,
                "riskTags": list(chunk.risk_tags),
            }
            for chunk in chunks
        ]
        if len(chunks) == 1 and chunks[0].kind == "file":
            # The whole file is one file-level chunk, so its content adds no
            # exposure beyond read_source_excerpt; include it for convenience.
            capped, truncated = _cap_content(self._read_snapshot_text(relative))
            entries[0]["content"] = capped
            entries[0]["truncated"] = truncated
        return {
            "path": relative,
            "chunkCount": len(chunks),
            "tokenEstimate": sum(chunk.estimated_tokens for chunk in chunks),
            "riskTags": sorted({tag for chunk in chunks for tag in chunk.risk_tags}),
            "chunks": entries,
        }

    def _get_threat_model(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        tool = "get_threat_model"
        _check_keys(arguments, tool=tool, required=set(), allowed=set())
        if self._threat_model is None:
            return {"error": "threat model is not available in the current phase"}
        return dict(self._threat_model)

    def _get_existing_candidates(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        tool = "get_existing_candidates"
        _check_keys(arguments, tool=tool, required=set(), allowed=set())
        records = self._ledger.candidates
        items = [_candidate_summary(record) for record in records[:MAX_CANDIDATE_ITEMS]]
        return {
            "candidates": items,
            "total": len(records),
            "truncated": len(records) > len(items),
        }

    def _agent_path(self, arguments: Mapping[str, Any], tool: str) -> str:
        """Validate an agent-supplied file path and return its canonical form.

        Anything that is not a canonical repository-relative POSIX path, or
        that traverses a symlink component inside the snapshot, is an
        authorization failure (``AgentToolDenied``), never a soft error.
        """
        raw = arguments["path"]
        if not isinstance(raw, str) or not raw:
            raise AgentProtocolError(f"{tool}: argument 'path' must be a non-empty string")
        try:
            relative = canonical_relative_path(raw)
        except (DomainError, TypeError) as exc:
            raise AgentToolDenied(f"{tool}: path is not canonical: {raw!r}") from exc
        require_no_symlink_components(
            self._snapshot_root / relative, self._snapshot_root, AgentToolDenied
        )
        return relative

    def _read_snapshot_text(self, relative: str) -> str:
        candidate = self._snapshot_root / relative
        require_no_symlink_components(candidate, self._snapshot_root, AgentToolDenied)
        data = read_regular_file(candidate, AgentToolDenied)
        return data.decode("utf-8", errors="replace")

    def _prefix(self, value: Any, tool: str) -> str:
        if not isinstance(value, str):
            raise AgentProtocolError(f"{tool}: path prefixes must be strings")
        return _clean_prefix(value, tool)

    def _optional_prefix(self, value: Any, tool: str) -> str:
        if value is None:
            return ""
        return self._prefix(value, tool)


def _check_keys(
    arguments: Mapping[str, Any], *, tool: str, required: set[str], allowed: set[str]
) -> None:
    missing = sorted(key for key in required if key not in arguments)
    if missing:
        raise AgentProtocolError(f"{tool}: missing argument(s): {', '.join(missing)}")
    extra = sorted(key for key in arguments if key not in allowed)
    if extra:
        raise AgentProtocolError(f"{tool}: unexpected argument(s): {', '.join(extra)}")


def _optional_int(arguments: Mapping[str, Any], key: str, tool: str) -> int | None:
    value: Any = arguments.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise AgentProtocolError(f"{tool}: argument {key!r} must be an integer")
    result: int = value
    return result


def _clean_prefix(raw: str, tool: str) -> str:
    """Validate a repository-relative path prefix, rejecting traversal spellings."""

    value = raw.removesuffix("/")
    if value == "":
        return ""
    denied = (
        "\x00" in value
        or "\\" in value
        or value.startswith("/")
        or (len(value) > 1 and value[1] == ":" and value[0].isalpha())
        or any(part in {"", ".", ".."} for part in value.split("/"))
    )
    if denied:
        raise AgentToolDenied(f"{tool}: path prefix escapes the snapshot: {raw!r}")
    return value


def _matches_prefix(path: str, prefix: str) -> bool:
    return prefix == "" or path == prefix or path.startswith(prefix + "/")


def _line_range(start: int, end: int) -> dict[str, int]:
    return {"startLine": start, "endLine": end}


def _review_item(chunk: SourceChunk) -> dict[str, Any]:
    return {
        "path": chunk.path,
        "kind": chunk.kind,
        "symbol": chunk.symbol,
        "lineRange": _line_range(chunk.start_line, chunk.end_line),
        "digest": chunk.digest,
        "tokenEstimate": chunk.estimated_tokens,
        "riskTags": list(chunk.risk_tags),
    }


def _chunk_selected(chunk: SourceChunk, symbol: str | None, line: int | None) -> bool:
    if symbol is not None and symbol not in (chunk.symbol, chunk.symbol_id):
        return False
    return line is None or chunk.start_line <= line <= chunk.end_line


def _cap_content(text: str) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= MAX_CONTENT_BYTES:
        return text, False
    cut = encoded[:MAX_CONTENT_BYTES].decode("utf-8", errors="ignore")
    return f"{cut}\n[content truncated at {MAX_CONTENT_BYTES} bytes]", True


def _clip(line: str) -> str:
    if len(line) <= MAX_MATCH_LINE_CHARS:
        return line
    return f"{line[:MAX_MATCH_LINE_CHARS]}..."


def _candidate_summary(record: CandidateRecord) -> dict[str, Any]:
    primary = min(
        record.locations,
        key=lambda item: (
            _LOCATION_PRIORITY.get(item.role, len(_LOCATION_PRIORITY)),
            item.path,
            item.start_line,
        ),
    )
    return {
        "candidateId": record.candidate_id,
        "path": primary.path,
        "lineRange": _line_range(primary.start_line, primary.end_line),
        "family": record.family_id,
        "severity": record.attack_path.severity if record.attack_path is not None else None,
        "status": _candidate_status(record),
        "provenance": [
            {
                "origin": observation.origin_kind.value,
                "sourceId": observation.origin_source_id,
                "taskId": observation.task_id,
                "passId": observation.pass_id,
            }
            for observation in record.observations
        ],
    }


def _candidate_status(record: CandidateRecord) -> str:
    if record.validation is None:
        return "pending"
    if record.validation.disposition is not ValidationDisposition.REPORTABLE:
        return record.validation.disposition.value
    if record.attack_path is None:
        return "validated"
    return record.attack_path.decision.value
