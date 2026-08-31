from __future__ import annotations

import ast
import hashlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from code_security.adapters.inventory import Inventory, InventoryFile, estimate_tokens, sha256_bytes
from code_security.domain.identity import canonical_symbol_id


class ChunkError(RuntimeError):
    """Raised when semantic evidence cannot fit a safe request batch."""


@dataclass(frozen=True)
class Symbol:
    symbol_id: str
    path: str
    qualified_name: str
    kind: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class SourceChunk:
    chunk_id: str
    path: str
    symbol_id: str | None
    symbol: str | None
    kind: str
    start_line: int
    end_line: int
    digest: str
    estimated_tokens: int
    summary: str
    risk_tags: tuple[str, ...]
    cache_key: str


@dataclass(frozen=True)
class ReviewBatch:
    batch_id: str
    chunks: tuple[SourceChunk, ...]
    estimated_tokens: int

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(sorted({chunk.path for chunk in self.chunks}))


@dataclass(frozen=True)
class ChunkIndex:
    chunks: tuple[SourceChunk, ...]
    symbols: tuple[Symbol, ...]

    def symbols_by_path(self) -> Mapping[str, tuple[Symbol, ...]]:
        result: dict[str, list[Symbol]] = {}
        for symbol in self.symbols:
            result.setdefault(symbol.path, []).append(symbol)
        return {key: tuple(value) for key, value in result.items()}


def build_chunk_index(
    snapshot_root: Path,
    inventory: Inventory,
    *,
    chunker_version: str = "chunker-v1",
    summary_schema_version: str = "summary-v1",
    summary_prompt_digest: str = "deterministic",
    model_artifact_digest: str = "none",
    model_profile_digest: str = "none",
    tokenizer_digest: str = "conservative-v1",
    chat_template_digest: str = "none",
    cancel_probe: Callable[[], None] | None = None,
) -> ChunkIndex:
    chunks: list[SourceChunk] = []
    symbols: list[Symbol] = []
    _probe_cancel(cancel_probe)
    for item in inventory.reviewable_files:
        _probe_cancel(cancel_probe)
        path = snapshot_root / item.path
        text = path.read_text(encoding="utf-8", errors="replace")
        if item.language == "python":
            file_chunks, file_symbols = _python_chunks(item, text)
        else:
            file_chunks, file_symbols = _file_chunks(item, text)
        symbols.extend(file_symbols)
        for source in file_chunks:
            cache_material = "\0".join(
                [
                    source.digest,
                    chunker_version,
                    summary_schema_version,
                    summary_prompt_digest,
                    model_artifact_digest,
                    model_profile_digest,
                    tokenizer_digest,
                    chat_template_digest,
                ]
            ).encode()
            chunks.append(
                SourceChunk(
                    **{**source.__dict__, "cache_key": hashlib.sha256(cache_material).hexdigest()}
                )
            )
        _probe_cancel(cancel_probe)
    return ChunkIndex(tuple(chunks), tuple(symbols))


def pack_review_batches(
    chunks: Iterable[SourceChunk],
    *,
    evidence_token_budget: int = 30 * 1024,
    cancel_probe: Callable[[], None] | None = None,
) -> tuple[ReviewBatch, ...]:
    if evidence_token_budget <= 0:
        raise ChunkError("evidence_token_budget must be positive")
    batches: list[ReviewBatch] = []
    current: list[SourceChunk] = []
    current_tokens = 0
    for chunk in chunks:
        _probe_cancel(cancel_probe)
        if chunk.estimated_tokens > evidence_token_budget:
            raise ChunkError(f"semantic chunk exceeds evidence budget: {chunk.path}:{chunk.symbol}")
        if current and current_tokens + chunk.estimated_tokens > evidence_token_budget:
            batches.append(_make_batch(len(batches), current, current_tokens))
            current = []
            current_tokens = 0
        current.append(chunk)
        current_tokens += chunk.estimated_tokens
    if current:
        batches.append(_make_batch(len(batches), current, current_tokens))
    return tuple(batches)


def _probe_cancel(cancel_probe: Callable[[], None] | None) -> None:
    if cancel_probe is not None:
        cancel_probe()


def chunk_content(snapshot_root: Path, chunk: SourceChunk) -> str:
    lines = (
        (snapshot_root / chunk.path)
        .read_text(encoding="utf-8", errors="replace")
        .splitlines(keepends=True)
    )
    return "".join(lines[chunk.start_line - 1 : chunk.end_line])


def _python_chunks(item: InventoryFile, text: str) -> tuple[list[SourceChunk], list[Symbol]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return _file_chunks(item, text)
    lines = text.splitlines(keepends=True)
    nodes: list[tuple[str, ast.AST]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            nodes.append((node.name, node))
    if not nodes:
        return _file_chunks(item, text)

    chunks: list[SourceChunk] = []
    symbols: list[Symbol] = []
    cursor = 1
    for name, ast_node in nodes:
        start = int(getattr(ast_node, "lineno", cursor))
        end = int(getattr(ast_node, "end_lineno", start))
        if start > cursor:
            chunks.append(_source_chunk(item, lines, cursor, start - 1, None, None, "module"))
        kind = "class" if isinstance(ast_node, ast.ClassDef) else "function"
        symbol_id = _symbol_id(item.path, kind, name)
        symbols.append(Symbol(symbol_id, item.path, name, kind, start, end))
        chunks.append(_source_chunk(item, lines, start, end, symbol_id, name, kind))
        cursor = end + 1
    if cursor <= len(lines):
        chunks.append(_source_chunk(item, lines, cursor, len(lines), None, None, "module"))
    return [chunk for chunk in chunks if chunk.end_line >= chunk.start_line], symbols


def _file_chunks(item: InventoryFile, text: str) -> tuple[list[SourceChunk], list[Symbol]]:
    lines = text.splitlines(keepends=True)
    end = max(1, len(lines))
    return [_source_chunk(item, lines or [""], 1, end, None, None, "file")], []


def _source_chunk(
    item: InventoryFile,
    lines: list[str],
    start: int,
    end: int,
    symbol_id: str | None,
    symbol: str | None,
    kind: str,
) -> SourceChunk:
    content = "".join(lines[start - 1 : end])
    digest = sha256_bytes(content.encode("utf-8"))
    risks = _risk_tags(content)
    summary = (
        f"{kind} {symbol or item.path}; lines {start}-{end}; risks={','.join(risks) or 'none'}"
    )
    material = f"chunk-v1\0{item.path}\0{start}\0{end}\0{digest}".encode()
    return SourceChunk(
        chunk_id=f"chunk_{hashlib.sha256(material).hexdigest()[:24]}",
        path=item.path,
        symbol_id=symbol_id,
        symbol=symbol,
        kind=kind,
        start_line=start,
        end_line=end,
        digest=digest,
        estimated_tokens=estimate_tokens(content),
        summary=summary,
        risk_tags=risks,
        cache_key="",
    )


def _risk_tags(content: str) -> tuple[str, ...]:
    lowered = content.lower()
    patterns = {
        "archive": ("extractall", "zipfile", "tarfile"),
        "command": ("subprocess", "os.system", "shell=true"),
        "filesystem": ("open(", "pathlib", "send_file"),
        "network": ("requests.", "httpx.", "urlopen("),
        "secrets": ("password", "secret", "api_key", "token"),
        "sql": ("execute(", "select ", "insert ", "update "),
    }
    return tuple(
        sorted(tag for tag, needles in patterns.items() if any(n in lowered for n in needles))
    )


def _symbol_id(path: str, kind: str, qualified_name: str) -> str:
    return canonical_symbol_id(path, kind, qualified_name)


def _make_batch(index: int, chunks: list[SourceChunk], tokens: int) -> ReviewBatch:
    digest = hashlib.sha256("\0".join(chunk.chunk_id for chunk in chunks).encode()).hexdigest()
    return ReviewBatch(f"batch_{index:04d}_{digest[:12]}", tuple(chunks), tokens)
