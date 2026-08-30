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


def test_snapshot_rejects_parent_directory_replaced_by_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    state = tmp_path / "state"
    outside = tmp_path / "outside"
    source_directory = repo / "package"
    source_directory.mkdir(parents=True)
    outside.mkdir()
    content = "print('same bytes do not make an escaping path safe')\n"
    (source_directory / "app.py").write_text(content, encoding="utf-8")
    (outside / "app.py").write_text(content, encoding="utf-8")
    inventory = build_inventory(repo)

    source_directory.rename(repo / "package-original")
    (repo / "package").symlink_to(outside, target_is_directory=True)

    assert not verify_inventory(inventory)
    with pytest.raises(InventoryError, match="path became unsafe"):
        create_readonly_snapshot(inventory, state / "snapshot")


def test_inventory_does_not_follow_parent_directory_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "secret.py").write_text("SECRET = 'must-not-be-read'\n", encoding="utf-8")
    (repo / "escape").symlink_to(outside, target_is_directory=True)

    # Git can report a path whose parent is changed after index enumeration.
    # Exercise the same path directly through a tiny fake git executable result
    # by replacing the walker input at the module boundary.
    from code_security.adapters import inventory as inventory_module

    original = inventory_module._git_paths
    inventory_module._git_paths = lambda _root: ("escape/secret.py",)
    try:
        inventory = build_inventory(repo)
    finally:
        inventory_module._git_paths = original

    item = inventory.files[0]
    assert item.path == "escape/secret.py"
    assert item.digest is None
    assert item.disposition == "failed"
    assert item.reason == "unsafe_repository_path"


def test_inventory_rejects_hard_link_to_file_outside_repository(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside.py"
    repo.mkdir()
    outside.write_text("SECRET = 'must-not-enter-the-snapshot'\n", encoding="utf-8")
    (repo / "linked.py").hardlink_to(outside)

    inventory = build_inventory(repo)

    item = inventory.files[0]
    assert item.path == "linked.py"
    assert item.digest is None
    assert item.disposition == "failed"
    assert item.reason == "unsafe_repository_path"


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


def test_repository_preparation_operations_honor_cooperative_cancel_probe(
    tmp_path: Path,
) -> None:
    class PreparationCancelled(RuntimeError):
        pass

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "first.py").write_text("print('first')\n", encoding="utf-8")
    (repo / "second.py").write_text("print('second')\n", encoding="utf-8")

    def cancel_on_second_probe():  # type: ignore[no-untyped-def]
        calls = 0

        def probe() -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise PreparationCancelled("cancelled during repository preparation")

        return probe

    with pytest.raises(PreparationCancelled):
        build_inventory(repo, cancel_probe=cancel_on_second_probe())

    inventory = build_inventory(repo)
    cancelled_snapshot = tmp_path / "cancelled-snapshot"
    with pytest.raises(PreparationCancelled):
        create_readonly_snapshot(
            inventory,
            cancelled_snapshot,
            cancel_probe=cancel_on_second_probe(),
        )
    remove_snapshot(cancelled_snapshot)

    snapshot = tmp_path / "snapshot"
    create_readonly_snapshot(inventory, snapshot)
    try:
        with pytest.raises(PreparationCancelled):
            build_chunk_index(
                snapshot,
                inventory,
                cancel_probe=cancel_on_second_probe(),
            )
    finally:
        remove_snapshot(snapshot)
