from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

SCHEMA_PATH = (
    Path(__file__).parents[2]
    / "src/code_security/resources/schemas/eval-manifest-v2.schema.json"
)


def manifest(*, track: str = "model-capability-core") -> dict[str, Any]:
    if track == "scanner-e2e":
        mode, phase, backend, tier, analyzer = (
            "scanner",
            "full",
            "scan-engine",
            None,
            {"mode": "frozen", "version": "1.170.0", "digest": "1" * 64},
        )
    elif track == "model-capability-agentic":
        mode, phase, backend, tier, analyzer = (
            "agentic",
            "discovery",
            "local-agent-jsonl",
            65_536,
            {"mode": "disabled", "version": None, "digest": None},
        )
    else:
        mode, phase, backend, tier, analyzer = (
            "core",
            "discovery",
            "structured-model",
            32_768,
            {"mode": "disabled", "version": None, "digest": None},
        )
    return {
        "schemaVersion": "eval-manifest-v2",
        "bundleId": "a" * 64,
        "bundleKind": "candidate",
        "benchmarkProtocolId": "b" * 64,
        "track": track,
        "mode": mode,
        "phase": phase,
        "backend": backend,
        "budgetTier": tier,
        "modelProfile": {
            "provider": "local",
            "modelId": "qwen3-8b",
            "artifactRevision": "revision-1",
            "artifactDigest": "c" * 64,
            "quantization": "q4_k_m",
            "serverVersion": "vllm-1",
            "tokenizerDigest": "d" * 64,
            "chatTemplateDigest": "e" * 64,
        },
        "protocolInputs": {
            "corpus": "f" * 64,
            "gold": "0" * 64,
            "scorer": "1" * 64,
            "taskPackets": "2" * 64,
            "prompt": "3" * 64,
            "schema": "4" * 64,
            "taxonomy": "5" * 64,
            "analyzer": analyzer,
            "adapter": "6" * 64,
            "agent": "7" * 64 if mode == "agentic" else None,
            "toolset": "8" * 64 if mode == "agentic" else None,
            "budget": "9" * 64,
            "decoding": "a" * 64,
        },
        "decoding": {
            "temperature": 0.0,
            "topP": 1.0,
            "reasoningMode": "disabled",
            "reasoningRequest": {
                "chat_template_kwargs": {"enable_thinking": False}
            },
            "structuredOutput": "json_schema",
            "maxSchemaRetries": 2,
            "tokenizerKind": "file",
        },
        "budgets": {
            "contextWindow": 131_072,
            "workingContext": tier or 65_536,
            "reservedCompletion": 16_384,
            "maxOutputTokens": 16_384,
            "maxCalls": 128,
            "maxWallClockSeconds": 14_400,
            "maxVisibleEvidenceBytes": 1_000_000,
        },
        "trials": [
            {"trialId": "trial-1", "seed": 101},
            {"trialId": "trial-2", "seed": 202},
            {"trialId": "trial-3", "seed": 303},
        ],
        "runtime": {
            "pythonVersion": "3.12.0",
            "platform": "darwin-arm64",
            "hardware": "test-host",
            "capturedAt": "2026-08-29T00:00:00Z",
        },
        "referenceMetadata": None,
        "artifacts": [
            {
                "path": "trials.json",
                "mediaType": "application/json",
                "sha256": "f" * 64,
                "size": 42,
            }
        ],
    }


def _validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@pytest.mark.parametrize(
    "track",
    ("scanner-e2e", "model-capability-core", "model-capability-agentic"),
)
def test_manifest_v2_accepts_only_complete_legal_track_documents(track: str) -> None:
    assert list(_validator().iter_errors(manifest(track=track))) == []


@pytest.mark.parametrize(
    "track", ("model-capability-core", "model-capability-agentic")
)
def test_manifest_v2_accepts_control_assessment_capability_phase(track: str) -> None:
    value = manifest(track=track)
    value["phase"] = "control_assessment"

    assert list(_validator().iter_errors(value)) == []


def test_manifest_v2_accepts_additive_control_trust_bindings() -> None:
    value = manifest(track="model-capability-core")
    value["protocolInputs"] = {
        **value["protocolInputs"],
        "controlSuite": "1" * 64,
        "packetPolicy": "2" * 64,
    }

    assert list(_validator().iter_errors(value)) == []


def test_manifest_v2_rejects_illegal_track_mode_backend_combination() -> None:
    value = manifest()
    value["backend"] = "local-agent-jsonl"

    errors = list(_validator().iter_errors(value))

    assert errors


def test_manifest_v2_forces_semgrep_off_for_capability_tracks() -> None:
    value = manifest()
    value["protocolInputs"]["analyzer"] = {
        "mode": "frozen",
        "version": "1.170.0",
        "digest": "1" * 64,
    }

    assert list(_validator().iter_errors(value))


def test_manifest_v2_is_strict_at_top_level_and_nested_objects() -> None:
    top = manifest()
    top["unexpected"] = True
    nested = deepcopy(manifest())
    nested["modelProfile"]["apiKey"] = "must-not-be-stored"

    assert list(_validator().iter_errors(top))
    assert list(_validator().iter_errors(nested))


def test_reference_manifest_records_unavailable_remote_model_fields_explicitly() -> None:
    value = manifest()
    value["bundleKind"] = "reference"
    value["modelProfile"]["artifactDigest"] = "unavailable"
    value["modelProfile"]["tokenizerDigest"] = "unavailable"
    value["modelProfile"]["chatTemplateDigest"] = "unavailable"
    value["referenceMetadata"] = {
        "provider": "reference-provider",
        "endpoint": "https://reference.invalid/v1",
        "region": "unavailable",
        "apiVersion": "v1",
        "serverFingerprint": "unavailable",
        "canaryDigest": "9" * 64,
        "capturedAt": "2026-08-29T00:00:00Z",
        "mutableAlias": True,
        "maxBaselineAgeDays": 30,
    }

    assert list(_validator().iter_errors(value)) == []
