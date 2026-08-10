from __future__ import annotations

from pathlib import Path

import pytest

from code_security.adapters.chunks import build_chunk_index, chunk_content, pack_review_batches
from code_security.adapters.inventory import (
    InventoryError,
    build_inventory,
    create_readonly_snapshot,
    ensure_path_outside_repository,
    normalize_relative_path,
    remove_snapshot,
    verify_inventory,
)


def test_inventory_is_deterministic_and_excludes_binary_and_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def run(value):\n    return open(value).read()\n", encoding="utf-8"
    )
    (repo / "blob.bin").write_bytes(b"a\0b")
    (repo / "link.py").symlink_to(repo / "app.py")

    first = build_inventory(repo)
    second = build_inventory(repo)
    assert first.snapshot_digest == second.snapshot_digest
    by_path = {item.path: item for item in first.files}
    assert by_path["app.py"].disposition == "pending"
    assert by_path["blob.bin"].reason == "binary"
    assert by_path["link.py"].reason == "symlink"


def test_snapshot_detects_source_change(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    state = tmp_path / "state"
    repo.mkdir()
    (repo / "app.py").write_text("print('one')\n", encoding="utf-8")
    inventory = build_inventory(repo)
    (repo / "app.py").write_text("print('two')\n", encoding="utf-8")
    assert not verify_inventory(inventory)
    with pytest.raises(InventoryError, match="changed"):
        create_readonly_snapshot(inventory, state / "snapshot")


def test_python_chunks_preserve_function_boundaries(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    snapshot = tmp_path / "snapshot"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import os\n\ndef run(command):\n    return os.system(command)\n\nclass Guard:\n    pass\n",
        encoding="utf-8",
    )
    inventory = build_inventory(repo)
    create_readonly_snapshot(inventory, snapshot)
    try:
        index = build_chunk_index(snapshot, inventory)
        names = {symbol.qualified_name for symbol in index.symbols}
        assert names == {"run", "Guard"}
        function = next(chunk for chunk in index.chunks if chunk.symbol == "run")
        assert "os.system" in chunk_content(snapshot, function)
        assert "command" in function.risk_tags
        assert all(chunk.cache_key for chunk in index.chunks)
        batches = pack_review_batches(index.chunks, evidence_token_budget=1000)
        assert batches
    finally:
        remove_snapshot(snapshot)


@pytest.mark.parametrize("value", ["../secret", "/absolute", "a\\b", "./x"])
def test_normalize_relative_path_rejects_unsafe_values(value: str) -> None:
    with pytest.raises(InventoryError):
        normalize_relative_path(value)


def test_output_must_be_outside_repository(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(InventoryError):
        ensure_path_outside_repository(repo, repo / ".scan")
