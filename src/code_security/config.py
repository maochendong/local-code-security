from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse


class ConfigError(ValueError):
    """Raised when a configuration cannot safely be used."""


TokenizerKind = Literal["file", "endpoint", "conservative"]
StructuredOutputKind = Literal["json_schema", "json_object", "grammar"]
QualificationStatus = Literal["experimental", "compatible", "benchmark_qualified"]
_MODEL_REQUEST_FIELDS = frozenset(
    {
        "model",
        "messages",
        "temperature",
        "max_tokens",
        "max_completion_tokens",
        "stream",
        "response_format",
        "guided_json",
    }
)


def _default_reasoning_request() -> dict[str, Any]:
    """Return an explicit, profile-owned request to disable model thinking."""

    return {"chat_template_kwargs": {"enable_thinking": False}}


@dataclass(frozen=True)
class TokenizerConfig:
    kind: TokenizerKind
    path: Path | None = None
    sha256: str | None = None
    url: str | None = None
    model: str | None = None
    api_key_env: str | None = None
    chars_per_token: float = 3.0
    safety_margin: float = 0.25
    fallback: Literal["conservative"] | None = None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> TokenizerConfig:
        kind = str(value.get("type", ""))
        if kind not in {"file", "endpoint", "conservative"}:
            raise ConfigError("tokenizer.type must be file, endpoint, or conservative")
        config = cls(
            kind=kind,  # type: ignore[arg-type]
            path=Path(str(value["path"])).expanduser() if value.get("path") else None,
            sha256=str(value["sha256"]) if value.get("sha256") else None,
            url=str(value["url"]) if value.get("url") else None,
            model=str(value["model"]) if value.get("model") else None,
            api_key_env=str(value["api_key_env"]) if value.get("api_key_env") else None,
            chars_per_token=float(value.get("chars_per_token", 3.0)),
            safety_margin=float(value.get("safety_margin", 0.25)),
            fallback=value.get("fallback"),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if self.kind == "file":
            if self.path is None or not self.sha256:
                raise ConfigError("file tokenizer requires path and sha256")
            if len(self.sha256) != 64:
                raise ConfigError("tokenizer sha256 must be a 64-character hex digest")
        elif self.kind == "endpoint":
            if not self.url or not self.model:
                raise ConfigError("endpoint tokenizer requires url and model")
            _validate_http_url(self.url, "tokenizer.url")
        else:
            if self.chars_per_token <= 0:
                raise ConfigError("chars_per_token must be positive")
            if not 0 <= self.safety_margin < 1:
                raise ConfigError("safety_margin must be in [0, 1)")
        if self.fallback not in {None, "conservative"}:
            raise ConfigError("tokenizer fallback may only be conservative")


@dataclass(frozen=True)
class ModelProfile:
    name: str
    base_url: str
    model: str
    tokenizer: TokenizerConfig
    api_key_env: str | None = None
    context_window: int = 131_072
    working_context: int = 65_536
    max_output_tokens: int = 16_384
    structured_output: StructuredOutputKind = "json_schema"
    reasoning_mode: Literal["disabled", "enabled"] = "disabled"
    reasoning_request: Mapping[str, Any] = field(default_factory=_default_reasoning_request)
    max_schema_retries: int = 2
    qualification: QualificationStatus = "experimental"
    artifact_digest: str | None = None
    chat_template_digest: str | None = None

    @classmethod
    def from_mapping(cls, name: str, value: Mapping[str, Any]) -> ModelProfile:
        tokenizer_value = value.get("tokenizer")
        if not isinstance(tokenizer_value, Mapping):
            raise ConfigError(f"models.{name}.tokenizer must be an explicit table")
        reasoning_value = value.get("reasoning_request", _default_reasoning_request())
        if not isinstance(reasoning_value, Mapping):
            raise ConfigError(f"models.{name}.reasoning_request must be a table")
        profile = cls(
            name=name,
            base_url=str(value.get("base_url", "")),
            model=str(value.get("model", "")),
            api_key_env=(str(value["api_key_env"]) if value.get("api_key_env") else None),
            context_window=int(value.get("context_window", 131_072)),
            working_context=int(value.get("working_context", 65_536)),
            max_output_tokens=int(value.get("max_output_tokens", 16_384)),
            tokenizer=TokenizerConfig.from_mapping(tokenizer_value),
            structured_output=str(value.get("structured_output", "json_schema")),  # type: ignore[arg-type]
            reasoning_mode=str(value.get("reasoning_mode", "disabled")),  # type: ignore[arg-type]
            reasoning_request=dict(reasoning_value),
            max_schema_retries=int(value.get("max_schema_retries", 2)),
            qualification=str(value.get("qualification", "experimental")),  # type: ignore[arg-type]
            artifact_digest=(
                str(value["artifact_digest"]) if value.get("artifact_digest") else None
            ),
            chat_template_digest=(
                str(value["chat_template_digest"])
                if value.get("chat_template_digest")
                else None
            ),
        )
        profile.validate()
        return profile

    def validate(self) -> None:
        _validate_http_url(self.base_url, f"models.{self.name}.base_url")
        if not self.model:
            raise ConfigError(f"models.{self.name}.model is required")
        if not (0 < self.max_output_tokens <= self.working_context <= self.context_window):
            raise ConfigError(
                f"models.{self.name} requires max_output_tokens <= working_context "
                "<= context_window"
            )
        if self.max_output_tokens < 16_384:
            raise ConfigError(f"models.{self.name}.max_output_tokens must be at least 16384")
        if self.structured_output not in {"json_schema", "json_object", "grammar"}:
            raise ConfigError(f"models.{self.name}.structured_output is invalid")
        if self.reasoning_mode not in {"disabled", "enabled"}:
            raise ConfigError(f"models.{self.name}.reasoning_mode is invalid")
        if self.reasoning_mode == "disabled" and not self.reasoning_request:
            raise ConfigError(
                f"models.{self.name}.reasoning_request must explicitly disable thinking"
            )
        reasoning_keys = set(self.reasoning_request)
        if any(not isinstance(key, str) for key in reasoning_keys):
            raise ConfigError(f"models.{self.name}.reasoning_request keys must be text")
        if reserved := reasoning_keys & _MODEL_REQUEST_FIELDS:
            raise ConfigError(
                f"models.{self.name}.reasoning_request cannot override request fields: "
                f"{sorted(reserved)}"
            )
        if not 0 <= self.max_schema_retries <= 2:
            raise ConfigError(f"models.{self.name}.max_schema_retries must be between 0 and 2")
        if self.qualification not in {"experimental", "compatible", "benchmark_qualified"}:
            raise ConfigError(f"models.{self.name}.qualification is invalid")

    def public_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["tokenizer"]["path"] = (
            str(self.tokenizer.path) if self.tokenizer.path is not None else None
        )
        return result


@dataclass(frozen=True)
class SchedulerConfig:
    max_active_scans: int = 1
    max_model_requests: int = 1
    per_target_limit: int = 1
    lease_seconds: int = 30
    heartbeat_seconds: int = 5
    poll_seconds: float = 0.1


@dataclass(frozen=True)
class ResourceLimits:
    max_wall_clock_seconds: int = 14_400
    max_model_calls: int = 128
    max_agent_tasks: int = 64
    max_total_input_tokens: int = 4_000_000


@dataclass(frozen=True)
class SemgrepConfig:
    command: tuple[str, ...] = ("semgrep",)
    expected_version: str = "1.170.0"
    required: bool = True
    rules_path: Path | None = None
    timeout_seconds: int = 600
    max_output_bytes: int = 32 * 1024 * 1024


@dataclass(frozen=True)
class SecurityConfig:
    max_file_bytes: int = 2 * 1024 * 1024
    max_response_bytes: int = 16 * 1024 * 1024
    allowed_tokenizer_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")


@dataclass(frozen=True)
class AgentConfig:
    command: tuple[str, ...]
    protocol: str
    model_profile: str
    startup_timeout_seconds: float = 10
    task_timeout_seconds: float = 1800
    cancel_grace_seconds: float = 5
    completion_exit_grace_seconds: float = 2
    session_mode: str = "per_task"
    allow_unsandboxed_agent: bool = False

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> AgentConfig:
        command_value = value.get("command", ())
        if not isinstance(command_value, (list, tuple)):
            raise ConfigError("agent command must be an array of executable arguments")
        config = cls(
            command=tuple(str(part) for part in command_value),
            protocol=str(value.get("protocol", "")),
            model_profile=str(value.get("model_profile", "")),
            startup_timeout_seconds=float(value.get("startup_timeout_seconds", 10)),
            task_timeout_seconds=float(value.get("task_timeout_seconds", 1800)),
            cancel_grace_seconds=float(value.get("cancel_grace_seconds", 5)),
            completion_exit_grace_seconds=float(
                value.get("completion_exit_grace_seconds", 2)
            ),
            session_mode=str(value.get("session_mode", "per_task")),
            allow_unsandboxed_agent=bool(value.get("allow_unsandboxed_agent", False)),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if not self.command or any(
            not isinstance(part, str) or not part for part in self.command
        ):
            raise ConfigError(
                "agent command must be a non-empty array of non-empty strings"
            )
        if self.protocol != "code-security-agent-jsonl/v1":
            raise ConfigError(
                "agent protocol must be exactly code-security-agent-jsonl/v1"
            )
        if not self.model_profile:
            raise ConfigError("agent model_profile is required")
        if self.session_mode != "per_task":
            raise ConfigError("agent session_mode must be per_task")
        timeouts = (
            self.startup_timeout_seconds,
            self.task_timeout_seconds,
            self.cancel_grace_seconds,
            self.completion_exit_grace_seconds,
        )
        if any(timeout <= 0 for timeout in timeouts):
            raise ConfigError("agent timeouts and grace periods must be positive")


_EXECUTION_PHASES = ("threat_model", "discovery", "validation", "attack_path")


@dataclass(frozen=True)
class ExecutionConfig:
    threat_model: str | None = None
    discovery: str | None = None
    validation: str | None = None
    attack_path: str | None = None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ExecutionConfig:
        config = cls(
            threat_model=(
                str(value["threat_model"]) if value.get("threat_model") else None
            ),
            discovery=(str(value["discovery"]) if value.get("discovery") else None),
            validation=(str(value["validation"]) if value.get("validation") else None),
            attack_path=(
                str(value["attack_path"]) if value.get("attack_path") else None
            ),
        )
        config.validate()
        return config

    def validate(self) -> None:
        for phase in _EXECUTION_PHASES:
            backend = self.backend_for(phase)
            if backend is not None:
                _parse_execution_backend(backend, f"execution.{phase}")

    def backend_for(self, phase: str) -> str | None:
        """Return the configured backend for a phase; None means the selected model."""
        backends = {
            "threat_model": self.threat_model,
            "discovery": self.discovery,
            "validation": self.validation,
            "attack_path": self.attack_path,
        }
        try:
            return backends[phase]
        except KeyError as exc:
            raise ConfigError(f"unknown execution phase: {phase}") from exc


@dataclass(frozen=True)
class AppConfig:
    state_dir: Path
    selected_model: str
    models: Mapping[str, ModelProfile]
    agents: Mapping[str, AgentConfig] = field(default_factory=dict)
    execution: ExecutionConfig = field(default_factory=ExecutionConfig)
    scheduler: SchedulerConfig = field(default_factory=SchedulerConfig)
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    semgrep: SemgrepConfig = field(default_factory=SemgrepConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)

    @property
    def model(self) -> ModelProfile:
        try:
            return self.models[self.selected_model]
        except KeyError as exc:
            raise ConfigError(
                f"selected model profile does not exist: {self.selected_model}"
            ) from exc

    def public_recipe(self) -> dict[str, Any]:
        return {
            "selectedModel": self.selected_model,
            "model": self.model.public_dict(),
            "agents": {
                name: {
                    "protocol": agent.protocol,
                    "model_profile": agent.model_profile,
                    "session_mode": agent.session_mode,
                    "allow_unsandboxed_agent": agent.allow_unsandboxed_agent,
                    "command": list(agent.command),
                }
                for name, agent in self.agents.items()
            },
            "execution": {
                phase: self.execution.backend_for(phase) for phase in _EXECUTION_PHASES
            },
            "scheduler": asdict(self.scheduler),
            "limits": asdict(self.limits),
            "semgrep": {
                "command": list(self.semgrep.command),
                "expectedVersion": self.semgrep.expected_version,
                "required": self.semgrep.required,
                "rulesPath": str(self.semgrep.rules_path) if self.semgrep.rules_path else None,
                "timeoutSeconds": self.semgrep.timeout_seconds,
            },
        }


def default_state_dir() -> Path:
    if value := os.environ.get("CODE_SECURITY_STATE_DIR"):
        return Path(value).expanduser().resolve()
    if value := os.environ.get("XDG_STATE_HOME"):
        return (Path(value).expanduser() / "code-security").resolve()
    return (Path.home() / ".local" / "state" / "code-security").resolve()


def default_config() -> AppConfig:
    profile = ModelProfile(
        name="local",
        base_url=os.environ.get("CODE_SECURITY_MODEL_BASE_URL", "http://127.0.0.1:8000/v1"),
        model=os.environ.get("CODE_SECURITY_MODEL", "local-model"),
        api_key_env="LOCAL_MODEL_API_KEY",
        tokenizer=TokenizerConfig(kind="conservative"),
        qualification="experimental",
    )
    profile.validate()
    return AppConfig(
        state_dir=default_state_dir(),
        selected_model="local",
        models={"local": profile},
    )


def load_config(path: Path | None) -> AppConfig:
    if path is None:
        return default_config()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot load config {path}: {exc}") from exc
    models_raw = raw.get("models")
    if not isinstance(models_raw, Mapping) or not models_raw:
        raise ConfigError("config must define at least one [models.NAME] table")
    models = {
        str(name): ModelProfile.from_mapping(str(name), value)
        for name, value in models_raw.items()
        if isinstance(value, Mapping)
    }
    selected_model = str(raw.get("selected_model", next(iter(models))))
    state_dir = Path(str(raw.get("state_dir", default_state_dir()))).expanduser().resolve()

    agents = {
        str(name): AgentConfig.from_mapping(value)
        for name, value in _mapping(raw.get("agents")).items()
        if isinstance(value, Mapping)
    }

    scheduler_raw = _mapping(raw.get("scheduler"))
    limits_raw = _mapping(_mapping(raw.get("limits")).get("standard", raw.get("limits")))
    semgrep_raw = _mapping(raw.get("semgrep"))
    security_raw = _mapping(raw.get("security"))

    config = AppConfig(
        state_dir=state_dir,
        selected_model=selected_model,
        models=models,
        agents=agents,
        execution=ExecutionConfig.from_mapping(_mapping(raw.get("execution"))),
        scheduler=SchedulerConfig(
            max_active_scans=int(scheduler_raw.get("max_active_scans", 1)),
            max_model_requests=int(scheduler_raw.get("max_model_requests", 1)),
            per_target_limit=int(scheduler_raw.get("per_target_limit", 1)),
            lease_seconds=int(scheduler_raw.get("lease_seconds", 30)),
            heartbeat_seconds=int(scheduler_raw.get("heartbeat_seconds", 5)),
            poll_seconds=float(scheduler_raw.get("poll_seconds", 0.1)),
        ),
        limits=ResourceLimits(
            max_wall_clock_seconds=int(limits_raw.get("max_wall_clock_seconds", 14_400)),
            max_model_calls=int(limits_raw.get("max_model_calls", 128)),
            max_agent_tasks=int(limits_raw.get("max_agent_tasks", 64)),
            max_total_input_tokens=int(limits_raw.get("max_total_input_tokens", 4_000_000)),
        ),
        semgrep=SemgrepConfig(
            command=tuple(str(part) for part in semgrep_raw.get("command", ["semgrep"])),
            expected_version=str(semgrep_raw.get("expected_version", "1.170.0")),
            required=bool(semgrep_raw.get("required", True)),
            rules_path=(
                Path(str(semgrep_raw["rules_path"])).expanduser().resolve()
                if semgrep_raw.get("rules_path")
                else None
            ),
            timeout_seconds=int(semgrep_raw.get("timeout_seconds", 600)),
            max_output_bytes=int(semgrep_raw.get("max_output_bytes", 32 * 1024 * 1024)),
        ),
        security=SecurityConfig(
            max_file_bytes=int(security_raw.get("max_file_bytes", 2 * 1024 * 1024)),
            max_response_bytes=int(
                security_raw.get("max_response_bytes", 16 * 1024 * 1024)
            ),
            allowed_tokenizer_hosts=tuple(
                str(host)
                for host in security_raw.get(
                    "allowed_tokenizer_hosts", ["127.0.0.1", "localhost", "::1"]
                )
            ),
        ),
    )
    _validate_app_config(config)
    return config


def _parse_execution_backend(value: str, label: str) -> tuple[str, str]:
    kind, _, name = value.partition(":")
    if kind not in {"model", "agent"} or not name:
        raise ConfigError(f"{label} must be model:<name> or agent:<name>")
    return kind, name


def _validate_app_config(config: AppConfig) -> None:
    _ = config.model
    if config.scheduler.max_active_scans < 1 or config.scheduler.per_target_limit < 1:
        raise ConfigError("scheduler concurrency limits must be positive")
    if config.scheduler.max_model_requests != 1:
        raise ConfigError("M1 requires scheduler.max_model_requests = 1")
    if config.scheduler.per_target_limit > config.scheduler.max_active_scans:
        raise ConfigError("per_target_limit cannot exceed max_active_scans")
    for value in asdict(config.limits).values():
        if value <= 0:
            raise ConfigError("resource limits must be positive")
    if len(config.semgrep.command) != 1 or not config.semgrep.command[0]:
        raise ConfigError("semgrep.command must contain exactly one executable")
    if not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?",
        config.semgrep.expected_version,
    ):
        raise ConfigError("semgrep.expected_version must be an exact semantic version")
    if config.semgrep.timeout_seconds <= 0 or config.semgrep.max_output_bytes <= 0:
        raise ConfigError("Semgrep limits must be positive")
    if config.security.max_file_bytes <= 0 or config.security.max_response_bytes <= 0:
        raise ConfigError("security size limits must be positive")
    for agent_name, agent in config.agents.items():
        agent.validate()
        if agent.model_profile not in config.models:
            raise ConfigError(
                f"agents.{agent_name}.model_profile does not exist: "
                f"{agent.model_profile}"
            )
    for phase in _EXECUTION_PHASES:
        backend = config.execution.backend_for(phase)
        if backend is None:
            continue
        kind, name = _parse_execution_backend(backend, f"execution.{phase}")
        if kind == "model" and name not in config.models:
            raise ConfigError(
                f"execution.{phase} references unknown model profile: {name}"
            )
        if kind == "agent" and name not in config.agents:
            raise ConfigError(f"execution.{phase} references unknown agent: {name}")
    if config.model.tokenizer.kind == "endpoint":
        host = (urlparse(config.model.tokenizer.url or "").hostname or "").lower()
        allowed = {item.lower() for item in config.security.allowed_tokenizer_hosts}
        if host not in allowed:
            raise ConfigError(f"tokenizer endpoint host is not allowed: {host}")


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _validate_http_url(value: str, label: str) -> None:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{label} must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise ConfigError(f"{label} must not contain credentials")
