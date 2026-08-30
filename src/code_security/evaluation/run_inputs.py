from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, cast

from .control_scorer import ControlEvalDataError, ControlGoldFixture
from .external_adapter import ExternalAdapterConfig, ExternalAdapterProtocolError
from .protocol import EvalProfile, EvalProtocolError, PowerAnalysis
from .runner import EvalRunnerError, EvalRunSpec, EvalTrialSpec, ScannerTask
from .scorer import EvalDataError, GoldFixture
from .task_packets import FrozenTaskPacketError, FrozenTaskPacketSet

RUN_SPEC_SCHEMA_VERSION: Final = "eval-run-spec-v1"
SCANNER_TASK_SET_SCHEMA_VERSION: Final = "scanner-task-set-v1"


class EvalRunInputError(ValueError):
    """Frozen external evaluation inputs are missing, unsafe, or malformed."""


def load_run_spec(path: Path) -> EvalRunSpec:
    value = _json_object(path, "evaluation run spec")
    _strict_keys(
        value,
        {
            "schemaVersion",
            "profile",
            "bundleKind",
            "budgetTier",
            "decoding",
            "budgets",
            "trials",
            "runtime",
            "referenceMetadata",
            "powerAnalysis",
        },
        "evaluation run spec",
    )
    if value.get("schemaVersion") != RUN_SPEC_SCHEMA_VERSION:
        raise EvalRunInputError("evaluation run spec schemaVersion is unsupported")
    try:
        profile = EvalProfile.from_mapping(_mapping(value.get("profile"), "profile"))
        bundle_kind = _text(value.get("bundleKind"), "bundleKind")
        raw_tier = value.get("budgetTier")
        if raw_tier is not None and (
            isinstance(raw_tier, bool) or not isinstance(raw_tier, int)
        ):
            raise EvalRunInputError("budgetTier must be an integer or null")
        raw_trials = value.get("trials")
        if not isinstance(raw_trials, list):
            raise EvalRunInputError("trials must be an array")
        trials = tuple(_trial(item, index) for index, item in enumerate(raw_trials))
        raw_reference = value.get("referenceMetadata")
        reference = (
            None
            if raw_reference is None
            else _mapping(raw_reference, "referenceMetadata")
        )
        raw_power = value.get("powerAnalysis")
        power = (
            None
            if raw_power is None
            else PowerAnalysis.from_mapping(_mapping(raw_power, "powerAnalysis"))
        )
        return EvalRunSpec(
            profile=profile,
            bundle_kind=bundle_kind,
            budget_tier=cast(int | None, raw_tier),
            decoding=_mapping(value.get("decoding"), "decoding"),
            budgets=_mapping(value.get("budgets"), "budgets"),
            trials=trials,
            runtime=_mapping(value.get("runtime"), "runtime"),
            reference_metadata=reference,
            power_analysis=power,
        )
    except (EvalProtocolError, EvalRunnerError) as exc:
        raise EvalRunInputError(f"evaluation run spec is invalid: {exc}") from exc


def load_packet_set(path: Path) -> FrozenTaskPacketSet:
    try:
        return FrozenTaskPacketSet.from_mapping(
            _json_object(path, "frozen task packet set")
        )
    except FrozenTaskPacketError as exc:
        raise EvalRunInputError(f"frozen task packet set is invalid: {exc}") from exc


def load_gold_directory(
    path: Path,
    *,
    phase: str = "full",
) -> dict[str, GoldFixture | ControlGoldFixture]:
    root = path.expanduser().resolve()
    if path.is_symlink() or not root.is_dir():
        raise EvalRunInputError("gold directory must be a real directory")
    control_phase = phase == "control_assessment"
    gold: dict[str, GoldFixture | ControlGoldFixture] = {}
    pattern = "*.json" if control_phase else "gold.json"
    for candidate in sorted(root.rglob(pattern)):
        if candidate.is_symlink() or not candidate.is_file():
            raise EvalRunInputError("gold directory contains an unsafe gold.json")
        try:
            mapping = _json_object(candidate, "gold fixture")
            fixture = (
                ControlGoldFixture.from_mapping(mapping)
                if control_phase
                else GoldFixture.from_mapping(mapping)
            )
        except (ControlEvalDataError, EvalDataError) as exc:
            raise EvalRunInputError(f"gold fixture is invalid: {exc}") from exc
        if fixture.fixture_id in gold:
            raise EvalRunInputError(
                f"gold directory contains duplicate fixture {fixture.fixture_id!r}"
            )
        gold[fixture.fixture_id] = fixture
    if not gold:
        expected = "control gold JSON files" if control_phase else "gold.json files"
        raise EvalRunInputError(f"gold directory does not contain any {expected}")
    return gold


def load_scanner_tasks(path: Path) -> tuple[ScannerTask, ...]:
    value = _json_object(path, "scanner task set")
    _strict_keys(value, {"schemaVersion", "tasks"}, "scanner task set")
    if value.get("schemaVersion") != SCANNER_TASK_SET_SCHEMA_VERSION:
        raise EvalRunInputError("scanner task set schemaVersion is unsupported")
    raw_tasks = value.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise EvalRunInputError("scanner task set tasks must be a non-empty array")
    base = path.expanduser().resolve().parent
    tasks: list[ScannerTask] = []
    try:
        for index, raw_task in enumerate(raw_tasks):
            context = f"scanner tasks[{index}]"
            task = _mapping(raw_task, context)
            _strict_keys(
                task,
                {"fixtureId", "fixtureDigest", "repository", "clusterId"},
                context,
            )
            raw_repository = _text(task.get("repository"), f"{context}.repository")
            repository_value = Path(raw_repository).expanduser()
            repository = (
                repository_value
                if repository_value.is_absolute()
                else base / repository_value
            )
            tasks.append(
                ScannerTask(
                    fixture_id=_text(task.get("fixtureId"), f"{context}.fixtureId"),
                    fixture_digest=_text(
                        task.get("fixtureDigest"), f"{context}.fixtureDigest"
                    ),
                    repository=repository,
                    cluster_id=_text(task.get("clusterId"), f"{context}.clusterId"),
                )
            )
    except EvalRunnerError as exc:
        raise EvalRunInputError(f"scanner task set is invalid: {exc}") from exc
    return tuple(tasks)


def load_external_adapter_config(path: Path) -> ExternalAdapterConfig:
    try:
        return ExternalAdapterConfig.from_mapping(
            _json_object(path, "external adapter config"),
            base_dir=path.expanduser().resolve().parent,
        )
    except ExternalAdapterProtocolError as exc:
        raise EvalRunInputError(f"external adapter config is invalid: {exc}") from exc


def _json_object(path: Path, context: str) -> Mapping[str, Any]:
    resolved = path.expanduser().resolve()
    if path.is_symlink() or not resolved.is_file():
        raise EvalRunInputError(f"{context} must be a real JSON file")
    try:
        raw = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EvalRunInputError(f"cannot decode {context}: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise EvalRunInputError(f"{context} must contain an object")
    return cast(Mapping[str, Any], raw)


def _trial(value: object, index: int) -> EvalTrialSpec:
    context = f"trials[{index}]"
    mapping = _mapping(value, context)
    _strict_keys(mapping, {"trialId", "seed"}, context)
    seed = mapping.get("seed")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise EvalRunInputError(f"{context}.seed must be an integer")
    return EvalTrialSpec(_text(mapping.get("trialId"), f"{context}.trialId"), seed)


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EvalRunInputError(f"{context} must be an object")
    return cast(Mapping[str, Any], value)


def _strict_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    actual = {str(key) for key in value}
    if actual != expected:
        raise EvalRunInputError(
            f"{context} has invalid fields: expected={sorted(expected)}, "
            f"actual={sorted(actual)}"
        )


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvalRunInputError(f"{context} must be non-empty text")
    return value.strip()
