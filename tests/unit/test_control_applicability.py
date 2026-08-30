from __future__ import annotations

from pathlib import Path

from code_security.adapters.chunks import ChunkIndex, SourceChunk
from code_security.adapters.inventory import Inventory, InventoryFile
from code_security.application.control_catalog import (
    load_bundled_control_catalog,
    resolve_control_applicability,
)
from code_security.config import ControlConfig
from code_security.contracts.resources import ResourceRegistry

_DIGEST = "a" * 64


def _inventory(*paths: str) -> Inventory:
    return Inventory(
        root=Path("/repo"),
        target_id="target-test",
        revision=None,
        snapshot_digest="b" * 64,
        files=tuple(
            InventoryFile(path, _DIGEST, "python", 100, 25) for path in paths
        ),
    )


def _chunks(*values: tuple[str, str, tuple[str, ...]]) -> ChunkIndex:
    chunks = tuple(
        SourceChunk(
            chunk_id=f"chunk-{index}",
            path=path,
            symbol_id=None,
            symbol=symbol,
            kind="file",
            start_line=1,
            end_line=5,
            digest=_DIGEST,
            estimated_tokens=25,
            summary=summary,
            risk_tags=tags,
            cache_key="c" * 64,
        )
        for index, (path, summary, tags) in enumerate(values)
        for symbol in (None,)
    )
    return ChunkIndex(chunks=chunks, symbols=())


def test_explicit_disable_beats_detected_profile() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())
    inventory = _inventory("requirements.txt", "src/app.py")
    chunks = _chunks(
        ("src/app.py", "module imports flask and declares @app.route", ("network",)),
    )

    snapshot = resolve_control_applicability(
        catalog,
        inventory,
        chunks,
        ControlConfig(disabled_profiles=("web-api",)),
    )

    decision = snapshot.by_profile["web-api"]
    assert decision.applicable is False
    assert decision.source == "operator_disabled"
    assert decision.may_prove_not_applicable is True


def test_model_proposal_can_only_add_review_scope() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())

    snapshot = resolve_control_applicability(
        catalog,
        _inventory("README.md"),
        _chunks(("README.md", "documentation only", ())),
        ControlConfig(),
        model_profile_ids=("browser-session",),
    )

    decision = snapshot.by_profile["browser-session"]
    assert decision.applicable is True
    assert decision.source == "model_advisory"
    assert decision.may_prove_not_applicable is False


def test_operator_enable_precedes_detection_and_records_digest() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())
    snapshot = resolve_control_applicability(
        catalog,
        _inventory("README.md"),
        _chunks(("README.md", "documentation only", ())),
        ControlConfig(enabled_profiles=("file-exchange",)),
    )

    decision = snapshot.by_profile["file-exchange"]
    assert decision.applicable is True
    assert decision.source == "operator_enabled"
    assert len(decision.evidence_digest) == 64
    assert snapshot.catalog_digest == catalog.digest
    assert tuple(snapshot.by_profile) == tuple(sorted(snapshot.by_profile))


def test_deterministic_signals_enable_relevant_profiles_without_model_authority() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())
    snapshot = resolve_control_applicability(
        catalog,
        _inventory("package.json", "src/routes/upload.ts"),
        _chunks(
            (
                "src/routes/upload.ts",
                "express route uses multer upload and cookie session",
                ("filesystem", "network", "secrets"),
            ),
        ),
        ControlConfig(),
    )

    for profile in ("web-api", "browser-session", "file-exchange"):
        assert snapshot.by_profile[profile].applicable is True
        assert snapshot.by_profile[profile].source == "deterministic_signal"
        assert snapshot.by_profile[profile].may_prove_not_applicable is True
