from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.sqlite import SQLiteScanRepository
from code_security.application.bootstrap import build_in_process_executor
from code_security.application.coordinator import ConcurrencyPolicy, ScanCoordinator
from code_security.application.service import ScanSubmissionService
from code_security.config import AppConfig, ResourceLimits, load_config
from code_security.domain import FIXED_DEEP_FOCUSES, ScanPhase, ScanStatus
from tests.support.deep_harness import (
    deep_model_server,
    semgrep_invocations,
    write_config,
    write_fake_semgrep,
    write_target,
)

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def _bypass_env_proxy_for_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost,::1")


async def _run_scan(
    config_path: Path,
    target: Path,
    *,
    mode: str,
) -> tuple[AppConfig, SQLiteScanRepository, str]:
    config = load_config(config_path)
    repository = SQLiteScanRepository(config.state_dir / "ledger.sqlite3")
    repository.initialize(now=time.time())
    executor = build_in_process_executor(config, repository)
    service = ScanSubmissionService(config, repository, executor)
    handle = service.submit(target, mode=mode)
    await handle.wait()
    return config, repository, handle.scan_id


def _manifest(repository: SQLiteScanRepository, scan_id: str) -> dict[str, Any]:
    context = repository.get_scan_context(scan_id)
    reference = next(item for item in repository.artifacts(scan_id) if item.kind == "manifest")
    return json.loads(
        (Path(context.output_dir) / reference.relative_path).read_text(encoding="utf-8")
    )


@pytest.mark.asyncio
async def test_bootstrap_runs_the_complete_deep_recipe_with_independent_limits(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=True) as server:
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            # If bootstrap accidentally selects Standard limits, the reserved
            # worst-case control/finality capacity cannot be established.
            standard_model_calls=1,
            standard_input_tokens=1,
            deep_model_calls=128,
            deep_input_tokens=8_000_000,
        )

        config, repository, scan_id = await _run_scan(config_path, target, mode="deep")

    record = repository.get_scan(scan_id)
    assert record.status is ScanStatus.COMPLETED
    context = repository.get_scan_context(scan_id)
    assert context.mode == "deep"
    assert context.resource_budget == {
        "maxAgentTasks": config.deep_limits.max_agent_tasks,
        "maxModelCalls": 128,
        "maxTotalInputTokens": 8_000_000,
        "maxWallClockSeconds": config.deep_limits.max_wall_clock_seconds,
    }
    assert server.schema_names == [
        "threat_model_v1",
        *("candidate_set_v1" for _ in range(7)),
        "validation_set_v1",
        "attack_path_set_v1",
    ]
    assert semgrep_invocations(semgrep)[0] == ["--version"]
    assert sum(values[:1] == ["scan"] for values in semgrep_invocations(semgrep)) == 1

    passes = repository.scan_passes(scan_id)
    assert [item.focus for item in passes] == [item.focus_id for item in FIXED_DEEP_FOCUSES]
    assert [item.new_candidates for item in passes] == [1, 0, 0, 0, 0, 0, 0]
    assert [item.status for item in passes] == ["completed"] * 7
    progress = repository.scan_progress(scan_id)
    assert progress["current_pass"] == 7
    assert progress["no_new_streak"] == 6
    assert progress["consecutive_errors"] == 0
    assert progress["deep_stop_reason"] == "saturated"

    events = repository.events_since(scan_id)
    phase_events = [item.payload["to"] for item in events if item.event_type == "scan.phase"]
    for phase in (
        ScanPhase.INVENTORY,
        ScanPhase.SEMANTIC_CHUNKS,
        ScanPhase.SEMGREP,
        ScanPhase.THREAT_MODEL,
    ):
        assert phase_events.count(phase.value) == 1
    assert sum(item.event_type == "scan.started" for item in events) == 1
    started_passes = [item for item in events if item.event_type == "scan.pass_started"]
    completed_passes = [item for item in events if item.event_type == "scan.pass_completed"]
    assert [item.payload["passId"] for item in started_passes] == [item.pass_id for item in passes]
    assert [item.payload["newCandidates"] for item in completed_passes] == [
        item.new_candidates for item in passes
    ]
    assert completed_passes[-1].payload["stopReason"] == progress["deep_stop_reason"]

    manifest = _manifest(repository, scan_id)
    discovery = manifest["recipe"]["discovery"]
    assert manifest["mode"] == "deep"
    assert discovery["stopReason"] == "saturated"
    assert discovery["newCandidates"] == 1
    assert [item["passId"] for item in discovery["passes"]] == [item.pass_id for item in passes]
    assert [item["newCandidates"] for item in discovery["passes"]] == [
        item.new_candidates for item in passes
    ]
    assert [item.phase.value for item in repository.model_calls(scan_id)] == [
        "threat_model",
        *("discovery" for _ in range(7)),
        "validation",
        "attack_path",
    ]


@pytest.mark.asyncio
async def test_deep_model_call_budget_stops_before_a_third_model_request(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False) as server:
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            standard_model_calls=16,
            deep_model_calls=2,
        )

        _, repository, scan_id = await _run_scan(config_path, target, mode="deep")

    assert repository.get_scan(scan_id).status is ScanStatus.COMPLETED_PARTIAL
    # Applicability is known after threat modeling.  The host cannot reserve
    # Validation/Attack capacity, so generic Deep discovery never starts.
    assert server.schema_names == ["threat_model_v1"]
    audits = repository.model_calls(scan_id)
    assert sum(item.status == "completed" for item in audits) == 1
    assert repository.scan_passes(scan_id) == ()
    recipe = _manifest(repository, scan_id)["recipe"]
    assert recipe["discovery"] is None
    budget = recipe["controlBudgetReservation"]
    assert budget["dimensions"] == ["model_calls"]
    assert budget["usage"]["modelCalls"] == {"used": 1, "limit": 2}


@pytest.mark.asyncio
async def test_deep_candidate_cap_fails_current_pass_and_seals_accepted_prefix(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=True) as server:
        original_payload = server._payload

        def payload(schema_name: str, request: Mapping[str, Any]) -> Mapping[str, Any]:
            value = original_payload(schema_name, request)
            if schema_name != "candidate_set_v1":
                return value
            first = dict(value["candidates"][0])  # type: ignore[index]
            return {
                "candidates": [
                    first,
                    {**first, "instanceDiscriminator": "second-candidate"},
                ]
            }

        server._payload = payload  # type: ignore[method-assign]
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            deep_model_calls=128,
            deep_input_tokens=8_000_000,
            max_candidates_per_scan=1,
        )

        _, repository, scan_id = await _run_scan(config_path, target, mode="deep")

    record = repository.get_scan(scan_id)
    assert record.status is ScanStatus.COMPLETED_PARTIAL
    assert record.terminal_reason == "candidate_limit_reached"
    assert len(repository.candidate_snapshots(scan_id)) == 1
    passes = repository.scan_passes(scan_id)
    assert len(passes) == 1
    assert passes[0].status == "failed"
    assert passes[0].error_code == "candidate_limit_reached"
    progress = repository.scan_progress(scan_id)
    assert progress["consecutive_errors"] == 0
    assert progress["deep_stop_reason"] == "candidate_limit_reached"
    assert server.schema_names == ["threat_model_v1", "candidate_set_v1"]
    assert len(repository.artifacts(scan_id)) == 6


@pytest.mark.asyncio
async def test_deep_input_token_budget_stops_before_discovery_network_io(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False, prompt_tokens=1_999_999) as server:
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            deep_model_calls=32,
            deep_input_tokens=2_000_000,
        )

        _, repository, scan_id = await _run_scan(config_path, target, mode="deep")

    assert repository.get_scan(scan_id).status is ScanStatus.COMPLETED_PARTIAL
    assert server.schema_names == ["threat_model_v1"]
    audits = repository.model_calls(scan_id)
    assert sum(item.status == "completed" for item in audits) == 1
    assert repository.scan_passes(scan_id) == ()
    recipe = _manifest(repository, scan_id)["recipe"]
    assert recipe["discovery"] is None
    budget = recipe["controlBudgetReservation"]
    assert budget["dimensions"] == ["total_input_tokens"]
    assert budget["usage"]["totalInputTokens"]["used"] == 1_999_999
    assert budget["usage"]["totalInputTokens"]["limit"] == 2_000_000
    assert budget["usage"]["totalInputTokens"]["usageAvailable"] is True


@pytest.mark.asyncio
async def test_bootstrap_standard_entry_remains_a_single_discovery_pass(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=True) as server:
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            standard_model_calls=64,
            standard_input_tokens=4_000_000,
            deep_model_calls=32,
        )

        _, repository, scan_id = await _run_scan(config_path, target, mode="standard")

    assert repository.get_scan(scan_id).status is ScanStatus.COMPLETED
    assert server.schema_names == [
        "threat_model_v1",
        "candidate_set_v1",
        "validation_set_v1",
        "attack_path_set_v1",
    ]
    assert repository.scan_passes(scan_id) == ()
    assert _manifest(repository, scan_id)["mode"] == "standard"


@pytest.mark.asyncio
async def test_bootstrap_applies_the_configured_inventory_file_size_limit(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False) as server:
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            max_file_bytes=8,
        )

        _, repository, scan_id = await _run_scan(
            config_path,
            target,
            mode="standard",
        )

    record = repository.get_scan(scan_id)
    assert record.status is ScanStatus.COMPLETED
    coverage_reference = next(
        item for item in repository.artifacts(scan_id) if item.kind == "coverage"
    )
    context = repository.get_scan_context(scan_id)
    coverage = json.loads(
        (Path(context.output_dir) / coverage_reference.relative_path).read_text(encoding="utf-8")
    )
    assert coverage["files"] == [
        {
            "path": "app.py",
            "digest": None,
            "disposition": "unsupported",
            "reason": "file_too_large",
        }
    ]
    assert server.schema_names == ["threat_model_v1"]


@pytest.mark.asyncio
async def test_bootstrap_fails_closed_when_target_identity_drifts_after_submission(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)
    subprocess.run(
        ["git", "config", "remote.origin.url", "https://example.test/one.git"],
        cwd=target,
        check=True,
    )
    with deep_model_server(finding=False) as server:
        config = load_config(write_config(tmp_path, base_url=server.base_url, semgrep=semgrep))
        repository = SQLiteScanRepository(config.state_dir / "ledger.sqlite3")
        repository.initialize(now=time.time())
        executor = build_in_process_executor(config, repository)
        handle = ScanSubmissionService(config, repository, executor).submit(
            target,
            mode="standard",
        )
        submitted_target_id = repository.get_scan(handle.scan_id).target_id
        subprocess.run(
            ["git", "config", "remote.origin.url", "https://example.test/two.git"],
            cwd=target,
            check=True,
        )

        record = await handle.wait()

    assert record.status is ScanStatus.FAILED
    assert record.terminal_reason == "TargetIdentityMismatch"
    assert repository.get_scan(handle.scan_id).target_id == submitted_target_id
    assert repository.artifacts(handle.scan_id) == ()
    assert server.schema_names == []


@pytest.mark.asyncio
async def test_cross_process_takeover_uses_the_submitted_budget_not_current_limits(
    tmp_path: Path,
) -> None:
    semgrep = write_fake_semgrep(tmp_path)
    target = write_target(tmp_path)
    with deep_model_server(finding=False) as server:
        config_path = write_config(
            tmp_path,
            base_url=server.base_url,
            semgrep=semgrep,
            deep_model_calls=2,
            deep_input_tokens=2_000_000,
        )
        submitted_config = load_config(config_path)
        repository = SQLiteScanRepository(submitted_config.state_dir / "ledger.sqlite3")
        repository.initialize(now=time.time())
        submitting_executor = build_in_process_executor(submitted_config, repository)
        handle = ScanSubmissionService(
            submitted_config,
            repository,
            submitting_executor,
        ).submit(target, mode="deep")

        claimant_config = replace(
            submitted_config,
            deep_limits=ResourceLimits(
                max_wall_clock_seconds=86_400,
                max_model_calls=32,
                max_agent_tasks=32,
                max_total_input_tokens=2_000_000,
            ),
        )
        claimant_executor = build_in_process_executor(claimant_config, repository)
        assert (
            claimant_executor.executor_affinity_digest
            == submitting_executor.executor_affinity_digest
        )
        record = await ScanCoordinator(
            repository,
            claimant_executor,
            policy=ConcurrencyPolicy(1, 1, 30, 1, 0.01),
        ).run_until_terminal(handle.scan_id)

    assert record.status is ScanStatus.COMPLETED_PARTIAL
    assert server.schema_names == ["threat_model_v1"]
    assert repository.get_scan_context(handle.scan_id).resource_budget["maxModelCalls"] == 2
