from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from code_security.evaluation.bundles import (
    EvalBundleAlreadyExists,
    EvalBundleError,
    EvalBundleStore,
    verify_bundle,
)
from tests.contract.test_eval_manifest_v2 import manifest


def _core_manifest() -> dict[str, object]:
    value = manifest()
    value.pop("bundleId")
    value.pop("artifacts")
    return value


def test_bundle_is_content_addressed_sealed_and_verifiable(tmp_path: Path) -> None:
    store = EvalBundleStore(tmp_path / "bundles")

    reference = store.seal(
        _core_manifest(),
        {
            "trials.json": {"schemaVersion": "eval-trials-v1", "trials": []},
            "scores/summary.json": {"status": "not_evaluable"},
        },
    )
    verified = verify_bundle(reference.path)

    assert reference.bundle_id == reference.path.name
    assert verified.bundle_id == reference.bundle_id
    assert verified.manifest["bundleId"] == reference.bundle_id
    assert set(verified.documents) == {"trials.json", "scores/summary.json"}
    assert all(not path.is_symlink() for path in reference.path.rglob("*"))

    with pytest.raises(EvalBundleAlreadyExists):
        store.seal(
            _core_manifest(),
            {
                "trials.json": {"schemaVersion": "eval-trials-v1", "trials": []},
                "scores/summary.json": {"status": "not_evaluable"},
            },
        )


def test_bundle_verifier_detects_document_and_manifest_tampering(tmp_path: Path) -> None:
    reference = EvalBundleStore(tmp_path / "bundles").seal(
        _core_manifest(), {"trials.json": {"trials": [1, 2, 3]}}
    )
    document = reference.path / "trials.json"
    os.chmod(document, 0o644)
    document.write_text('{"trials":[]}', encoding="utf-8")

    with pytest.raises(EvalBundleError, match=r"digest|size"):
        verify_bundle(reference.path)

    second = EvalBundleStore(tmp_path / "other").seal(
        _core_manifest(), {"trials.json": {"trials": [1, 2, 3]}}
    )
    manifest_path = second.path / "manifest.json"
    os.chmod(manifest_path, 0o644)
    content = manifest_path.read_text(encoding="utf-8").replace(
        '"hardware":"test-host"', '"hardware":"tampered"'
    )
    manifest_path.write_text(content, encoding="utf-8")

    with pytest.raises(EvalBundleError, match="bundleId"):
        verify_bundle(second.path)


def test_bundle_verifier_rejects_hardlinked_artifact(tmp_path: Path) -> None:
    reference = EvalBundleStore(tmp_path / "bundles").seal(
        _core_manifest(), {"trials.json": {"trials": [1, 2, 3]}}
    )
    os.link(reference.path / "trials.json", tmp_path / "artifact-alias.json")

    with pytest.raises(EvalBundleError, match="hard link"):
        verify_bundle(reference.path)


def test_bundle_verifier_rejects_hardlinked_manifest(tmp_path: Path) -> None:
    reference = EvalBundleStore(tmp_path / "bundles").seal(
        _core_manifest(), {"trials.json": {"trials": [1, 2, 3]}}
    )
    os.link(reference.path / "manifest.json", tmp_path / "manifest-alias.json")

    with pytest.raises(EvalBundleError, match="hard link"):
        verify_bundle(reference.path)


def test_bundle_verifier_rejects_oversized_artifact_before_decoding(
    tmp_path: Path,
) -> None:
    reference = EvalBundleStore(tmp_path / "bundles").seal(
        _core_manifest(), {"trials.json": {"trials": [1, 2, 3]}}
    )
    artifact = reference.path / "trials.json"
    os.chmod(artifact, 0o644)
    with artifact.open("r+b") as stream:
        stream.truncate(64 * 1024 * 1024 + 1)

    with pytest.raises(EvalBundleError, match="safety limit"):
        verify_bundle(reference.path)


@pytest.mark.parametrize(
    "documents",
    (
        {"raw-response.json": {"value": "provider payload"}},
        {"result.json": {"rawResponse": "provider payload"}},
        {"result.json": {"credentials": "top-secret"}},
    ),
)
def test_bundle_rejects_raw_provider_payloads_and_secret_fields(
    tmp_path: Path, documents: dict[str, object]
) -> None:
    with pytest.raises(EvalBundleError, match=r"raw|secret|credential"):
        EvalBundleStore(tmp_path / "bundles").seal(_core_manifest(), documents)


def test_bundle_verifier_rejects_unlisted_files(tmp_path: Path) -> None:
    reference = EvalBundleStore(tmp_path / "bundles").seal(
        _core_manifest(), {"trials.json": {"trials": []}}
    )
    os.chmod(reference.path, 0o755)
    (reference.path / "extra.json").write_text("{}", encoding="utf-8")

    with pytest.raises(EvalBundleError, match="unexpected"):
        verify_bundle(reference.path)


def test_bundle_rejects_symlink_root_and_noncanonical_artifact_paths(
    tmp_path: Path,
) -> None:
    real_root = tmp_path / "real"
    real_root.mkdir()
    linked_root = tmp_path / "linked"
    linked_root.symlink_to(real_root, target_is_directory=True)

    with pytest.raises(EvalBundleError, match="real directory"):
        EvalBundleStore(linked_root).seal(
            _core_manifest(), {"trials.json": {"trials": []}}
        )
    with pytest.raises(EvalBundleError, match="canonical"):
        EvalBundleStore(tmp_path / "bundles").seal(
            _core_manifest(), {"nested//trials.json": {"trials": []}}
        )

    real_parent = tmp_path / "real-parent"
    sealed = EvalBundleStore(real_parent).seal(
        _core_manifest(), {"trials.json": {"trials": []}}
    )
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(real_parent, target_is_directory=True)
    with pytest.raises(EvalBundleError, match="symbolic link"):
        verify_bundle(linked_parent / sealed.bundle_id)


def test_bundle_enforces_manifest_datetime_format(tmp_path: Path) -> None:
    value = _core_manifest()
    runtime = value["runtime"]
    assert isinstance(runtime, dict)
    runtime["capturedAt"] = "not-a-date"

    with pytest.raises(EvalBundleError, match="capturedAt"):
        EvalBundleStore(tmp_path / "bundles").seal(
            value, {"trials.json": {"trials": []}}
        )


def test_bundle_rejects_sensitive_manifest_fields_on_seal_and_verify(
    tmp_path: Path,
) -> None:
    unsafe = _core_manifest()
    unsafe["apiKey"] = "must-not-be-sealed"
    with pytest.raises(EvalBundleError, match=r"secret|credential"):
        EvalBundleStore(tmp_path / "unsafe").seal(
            unsafe, {"trials.json": {"trials": []}}
        )

    sealed = EvalBundleStore(tmp_path / "safe").seal(
        _core_manifest(), {"trials.json": {"trials": []}}
    )
    manifest_path = sealed.path / "manifest.json"
    os.chmod(manifest_path, 0o644)
    value = json.loads(manifest_path.read_text(encoding="utf-8"))
    value["apiKey"] = "must-not-be-verified"
    manifest_path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvalBundleError, match=r"secret|credential"):
        verify_bundle(sealed.path)


def test_reference_endpoint_cannot_embed_userinfo_on_seal_or_verify(
    tmp_path: Path,
) -> None:
    unsafe = _core_manifest()
    unsafe["bundleKind"] = "reference"
    unsafe["referenceMetadata"] = {
        "provider": "reference",
        "endpoint": "https://user:token@reference.invalid/v1",
        "region": "test",
        "apiVersion": "v1",
        "serverFingerprint": "reference-v1",
        "canaryDigest": "9" * 64,
        "capturedAt": "2026-08-29T00:00:00Z",
        "mutableAlias": True,
        "maxBaselineAgeDays": 30,
    }
    with pytest.raises(EvalBundleError, match=r"credentials|userinfo"):
        EvalBundleStore(tmp_path / "unsafe-reference").seal(
            unsafe, {"trials.json": {"trials": []}}
        )

    safe = _core_manifest()
    safe["bundleKind"] = "reference"
    safe["referenceMetadata"] = {
        **unsafe["referenceMetadata"],
        "endpoint": "https://reference.invalid/v1",
    }
    sealed = EvalBundleStore(tmp_path / "safe-reference").seal(
        safe, {"trials.json": {"trials": []}}
    )
    manifest_path = sealed.path / "manifest.json"
    os.chmod(manifest_path, 0o644)
    value = json.loads(manifest_path.read_text(encoding="utf-8"))
    value["referenceMetadata"]["endpoint"] = (
        "https://user:token@reference.invalid/v1"
    )
    manifest_path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvalBundleError, match=r"credentials|userinfo"):
        verify_bundle(sealed.path)
