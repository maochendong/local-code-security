from __future__ import annotations

import hashlib
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlparse

from code_security.domain.controls import CONTROL_PROFILES
from code_security.domain.deep import DeepScanPolicy

if TYPE_CHECKING:
    from code_security.evaluation.execution_attestation import TrustedExecutionAuthority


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
class QualificationAuthorityConfig:
    public_key: Path
    sha256: str

    @classmethod
    def from_mapping(
        cls,
        value: Mapping[str, Any],
        *,
        base_dir: Path,
    ) -> QualificationAuthorityConfig:
        if set(value) != {"public_key", "sha256"}:
            raise ConfigError("qualification_authority must contain exactly public_key and sha256")
        public_key = value.get("public_key")
        sha256 = value.get("sha256")
        if not isinstance(public_key, str) or not public_key.strip():
            raise ConfigError("qualification_authority.public_key is required")
        if not isinstance(sha256, str) or re.fullmatch(r"[0-9a-f]{64}", sha256) is None:
            raise ConfigError("qualification_authority.sha256 must be a lowercase sha256 digest")
        return cls(
            _resolve_config_path(public_key, base_dir=base_dir),
            sha256,
        )

    def trusted_authority(self) -> TrustedExecutionAuthority:
        from code_security.evaluation.execution_attestation import (
            ExecutionAttestationError,
            load_trusted_authority,
        )

        try:
            return load_trusted_authority(self.public_key, self.sha256)
        except ExecutionAttestationError as exc:
            raise ConfigError(f"qualification authority is invalid: {exc}") from exc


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
    def from_mapping(
        cls,
        value: Mapping[str, Any],
        *,
        base_dir: Path | None = None,
    ) -> TokenizerConfig:
        kind = str(value.get("type", ""))
        if kind not in {"file", "endpoint", "conservative"}:
            raise ConfigError("tokenizer.type must be file, endpoint, or conservative")
        config = cls(
            kind=kind,  # type: ignore[arg-type]
            path=(
                _resolve_config_path(str(value["path"]), base_dir=base_dir)
                if value.get("path")
                else None
            ),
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
    provider: str | None = None
    artifact_revision: str | None = None
    artifact_digest: str | None = None
    quantization: str | None = None
    server_version: str | None = None
    tokenizer_digest: str | None = None
    chat_template_digest: str | None = None
    qualification_bundle: Path | None = None

    @classmethod
    def from_mapping(
        cls,
        name: str,
        value: Mapping[str, Any],
        *,
        base_dir: Path | None = None,
    ) -> ModelProfile:
        forbidden_authority_fields = {
            "qualification_authority",
            "qualification_public_key",
            "qualification_authority_sha256",
        }
        if forbidden_authority_fields & set(value):
            raise ConfigError(f"models.{name} cannot select a qualification authority")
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
            tokenizer=TokenizerConfig.from_mapping(tokenizer_value, base_dir=base_dir),
            structured_output=str(value.get("structured_output", "json_schema")),  # type: ignore[arg-type]
            reasoning_mode=str(value.get("reasoning_mode", "disabled")),  # type: ignore[arg-type]
            reasoning_request=dict(reasoning_value),
            max_schema_retries=int(value.get("max_schema_retries", 2)),
            qualification=str(value.get("qualification", "experimental")),  # type: ignore[arg-type]
            provider=(str(value["provider"]) if value.get("provider") else None),
            artifact_revision=(
                str(value["artifact_revision"]) if value.get("artifact_revision") else None
            ),
            artifact_digest=(
                str(value["artifact_digest"]) if value.get("artifact_digest") else None
            ),
            quantization=(str(value["quantization"]) if value.get("quantization") else None),
            server_version=(str(value["server_version"]) if value.get("server_version") else None),
            tokenizer_digest=(
                str(value["tokenizer_digest"]) if value.get("tokenizer_digest") else None
            ),
            chat_template_digest=(
                str(value["chat_template_digest"]) if value.get("chat_template_digest") else None
            ),
            qualification_bundle=(
                _resolve_config_path(str(value["qualification_bundle"]), base_dir=base_dir)
                if value.get("qualification_bundle")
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
        if self.qualification == "benchmark_qualified":
            self.evaluation_identity()
            if self.qualification_bundle is None:
                raise ConfigError(
                    f"models.{self.name}.qualification_bundle is required for benchmark_qualified"
                )
            if not self.qualification_bundle.exists():
                raise ConfigError(
                    f"models.{self.name}.qualification_bundle does not exist: "
                    f"{self.qualification_bundle}"
                )
            self.evaluation_execution_profile()
        elif self.qualification_bundle is not None:
            raise ConfigError(
                f"models.{self.name}.qualification_bundle is only valid with benchmark_qualified"
            )

    def evaluation_identity(self) -> dict[str, str]:
        prefix = f"models.{self.name}"
        return {
            "provider": _available_identity_text(self.provider, f"{prefix}.provider"),
            "modelId": _available_identity_text(self.model, f"{prefix}.model"),
            "artifactRevision": _available_identity_text(
                self.artifact_revision, f"{prefix}.artifact_revision"
            ),
            "artifactDigest": _lowercase_digest(self.artifact_digest, f"{prefix}.artifact_digest"),
            "quantization": _available_identity_text(self.quantization, f"{prefix}.quantization"),
            "serverVersion": _available_identity_text(
                self.server_version, f"{prefix}.server_version"
            ),
            "tokenizerDigest": _lowercase_digest(
                self.tokenizer_digest, f"{prefix}.tokenizer_digest"
            ),
            "chatTemplateDigest": _lowercase_digest(
                self.chat_template_digest, f"{prefix}.chat_template_digest"
            ),
        }

    def evaluation_execution_profile(self) -> dict[str, Any]:
        prefix = f"models.{self.name}"
        tokenizer = self.tokenizer
        if tokenizer.kind != "file" or tokenizer.path is None:
            raise ConfigError(
                f"{prefix}.tokenizer must be a local file tokenizer for benchmark_qualified"
            )
        if tokenizer.path.is_symlink() or not tokenizer.path.is_file():
            raise ConfigError(f"{prefix}.tokenizer.path must be a real local tokenizer file")
        configured_digest = _lowercase_digest(tokenizer.sha256, f"{prefix}.tokenizer.sha256")
        identity_digest = _lowercase_digest(self.tokenizer_digest, f"{prefix}.tokenizer_digest")
        actual_digest = _file_sha256(tokenizer.path)
        if actual_digest != configured_digest or actual_digest != identity_digest:
            raise ConfigError(
                f"{prefix}.tokenizer file digest must match tokenizer.sha256 and tokenizer_digest"
            )
        return {
            "schemaVersion": "model-execution-profile-v1",
            "contextWindow": self.context_window,
            "workingContext": self.working_context,
            "maxOutputTokens": self.max_output_tokens,
            "temperature": 0.0,
            "topP": 1.0,
            "structuredOutput": self.structured_output,
            "reasoningMode": self.reasoning_mode,
            "reasoningRequest": dict(self.reasoning_request),
            "maxSchemaRetries": self.max_schema_retries,
            "tokenizer": {"kind": tokenizer.kind, "digest": actual_digest},
        }

    def public_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["tokenizer"]["path"] = (
            str(self.tokenizer.path) if self.tokenizer.path is not None else None
        )
        result["qualification_bundle"] = (
            str(self.qualification_bundle) if self.qualification_bundle is not None else None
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

    @classmethod
    def deep_defaults(cls) -> ResourceLimits:
        return cls(
            max_wall_clock_seconds=86_400,
            max_model_calls=512,
            max_agent_tasks=256,
            max_total_input_tokens=16_000_000,
        )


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
    max_candidates_per_scan: int = 25
    allowed_tokenizer_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")


@dataclass(frozen=True)
class ControlConfig:
    enabled_profiles: tuple[str, ...] = ()
    disabled_profiles: tuple[str, ...] = ()
    max_controls_per_pack: int = 12
    max_candidate_proposals_per_pack: int = 10

    def __post_init__(self) -> None:
        object.__setattr__(self, "enabled_profiles", tuple(sorted(self.enabled_profiles)))
        object.__setattr__(self, "disabled_profiles", tuple(sorted(self.disabled_profiles)))
        self.validate()

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ControlConfig:
        enabled = value.get("enabled_profiles", ())
        disabled = value.get("disabled_profiles", ())
        if not isinstance(enabled, (list, tuple)) or isinstance(enabled, (str, bytes)):
            raise ConfigError("controls.enabled_profiles must be an array")
        if not isinstance(disabled, (list, tuple)) or isinstance(disabled, (str, bytes)):
            raise ConfigError("controls.disabled_profiles must be an array")
        return cls(
            enabled_profiles=tuple(str(item) for item in enabled),
            disabled_profiles=tuple(str(item) for item in disabled),
            max_controls_per_pack=value.get("max_controls_per_pack", 12),
            max_candidate_proposals_per_pack=value.get("max_candidate_proposals_per_pack", 10),
        )

    def validate(self) -> None:
        for label, values in (
            ("enabled", self.enabled_profiles),
            ("disabled", self.disabled_profiles),
        ):
            if len(values) != len(set(values)):
                raise ConfigError(f"controls.{label}_profiles must be unique")
            unknown = sorted(set(values) - set(CONTROL_PROFILES))
            if unknown:
                raise ConfigError(f"controls.{label}_profiles contains unknown profile: {unknown}")
        if set(self.enabled_profiles) & set(self.disabled_profiles):
            raise ConfigError("control profiles cannot be both enabled and disabled")
        if type(self.max_controls_per_pack) is not int or not 8 <= self.max_controls_per_pack <= 12:
            raise ConfigError("controls.max_controls_per_pack must be between 8 and 12")
        if (
            type(self.max_candidate_proposals_per_pack) is not int
            or not 1 <= self.max_candidate_proposals_per_pack <= 20
        ):
            raise ConfigError("controls.max_candidate_proposals_per_pack must be between 1 and 20")

    def public_dict(self) -> dict[str, Any]:
        return {
            "enabledProfiles": list(self.enabled_profiles),
            "disabledProfiles": list(self.disabled_profiles),
            "maxControlsPerPack": self.max_controls_per_pack,
            "maxCandidateProposalsPerPack": self.max_candidate_proposals_per_pack,
        }


@dataclass(frozen=True)
class McpConfig:
    allowed_repository_roots: tuple[Path, ...] = ()
    max_wait_timeout_ms: int = 30_000
    event_page_limit: int = 256

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "allowed_repository_roots",
            tuple(path.expanduser().resolve() for path in self.allowed_repository_roots),
        )

    def validate(self) -> None:
        if (
            isinstance(self.max_wait_timeout_ms, bool)
            or not 0 <= self.max_wait_timeout_ms <= 30_000
        ):
            raise ConfigError("mcp.max_wait_timeout_ms must be between 0 and 30000")
        if isinstance(self.event_page_limit, bool) or self.event_page_limit < 1:
            raise ConfigError("mcp.event_page_limit must be positive")


@dataclass(frozen=True)
class AgentConfig:
    command: tuple[str, ...]
    protocol: str
    model_profile: str
    startup_timeout_seconds: float = 10
    task_timeout_seconds: float = 1800
    cancel_grace_seconds: float = 5
    completion_exit_grace_seconds: float = 2
    max_model_calls_per_task: int = 8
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
            completion_exit_grace_seconds=float(value.get("completion_exit_grace_seconds", 2)),
            max_model_calls_per_task=int(value.get("max_model_calls_per_task", 8)),
            session_mode=str(value.get("session_mode", "per_task")),
            allow_unsandboxed_agent=bool(value.get("allow_unsandboxed_agent", False)),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if not self.command or any(not isinstance(part, str) or not part for part in self.command):
            raise ConfigError("agent command must be a non-empty array of non-empty strings")
        if self.protocol != "code-security-agent-jsonl/v1":
            raise ConfigError("agent protocol must be exactly code-security-agent-jsonl/v1")
        if not self.model_profile:
            raise ConfigError("agent model_profile is required")
        if self.session_mode != "per_task":
            raise ConfigError("agent session_mode must be per_task")
        if (
            isinstance(self.max_model_calls_per_task, bool)
            or not 1 <= self.max_model_calls_per_task <= 64
        ):
            raise ConfigError("agent max_model_calls_per_task must be between 1 and 64")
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
            threat_model=(str(value["threat_model"]) if value.get("threat_model") else None),
            discovery=(str(value["discovery"]) if value.get("discovery") else None),
            validation=(str(value["validation"]) if value.get("validation") else None),
            attack_path=(str(value["attack_path"]) if value.get("attack_path") else None),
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
    qualification_authority: QualificationAuthorityConfig | None = None
    agents: Mapping[str, AgentConfig] = field(default_factory=dict)
    execution: ExecutionConfig = field(default_factory=ExecutionConfig)
    scheduler: SchedulerConfig = field(default_factory=SchedulerConfig)
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    deep_limits: ResourceLimits = field(default_factory=ResourceLimits.deep_defaults)
    deep_scan: DeepScanPolicy = field(default_factory=DeepScanPolicy)
    semgrep: SemgrepConfig = field(default_factory=SemgrepConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    controls: ControlConfig = field(default_factory=ControlConfig)
    mcp: McpConfig = field(default_factory=McpConfig)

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
            "models": {name: self.models[name].public_dict() for name in sorted(self.models)},
            "qualificationAuthority": (
                None
                if self.qualification_authority is None
                else {
                    "publicKey": str(self.qualification_authority.public_key),
                    "sha256": self.qualification_authority.sha256,
                }
            ),
            "agents": {
                name: {
                    **asdict(agent),
                    "command": list(agent.command),
                }
                for name, agent in sorted(self.agents.items())
            },
            "execution": {phase: self.execution.backend_for(phase) for phase in _EXECUTION_PHASES},
            "scheduler": asdict(self.scheduler),
            "limits": {
                "standard": asdict(self.limits),
                "deep": asdict(self.deep_limits),
            },
            "deepScan": asdict(self.deep_scan),
            "semgrep": {
                "command": list(self.semgrep.command),
                "expectedVersion": self.semgrep.expected_version,
                "required": self.semgrep.required,
                "rulesPath": str(self.semgrep.rules_path) if self.semgrep.rules_path else None,
                "timeoutSeconds": self.semgrep.timeout_seconds,
                "maxOutputBytes": self.semgrep.max_output_bytes,
            },
            "security": {
                "maxFileBytes": self.security.max_file_bytes,
                "maxResponseBytes": self.security.max_response_bytes,
                "maxCandidatesPerScan": self.security.max_candidates_per_scan,
                "allowedTokenizerHosts": list(self.security.allowed_tokenizer_hosts),
            },
            "controls": self.controls.public_dict(),
        }

    def executor_capability_recipe(self) -> dict[str, Any]:
        """Return only configuration that can change scan execution semantics.

        Resource limits and scheduler policy are deliberately absent: limits are
        persisted per scan and coordinators may use different scheduling policy
        without changing the analysis recipe they can execute.
        """

        phase_backends: dict[str, Any] = {}
        for phase in _EXECUTION_PHASES:
            configured = self.execution.backend_for(phase)
            backend = configured or f"model:{self.selected_model}"
            kind, name = _parse_execution_backend(backend, f"execution.{phase}")
            if kind == "model":
                phase_backends[phase] = {
                    "kind": kind,
                    "name": name,
                    "profile": self.models[name].public_dict(),
                }
                continue
            agent = self.agents[name]
            phase_backends[phase] = {
                "kind": kind,
                "name": name,
                "agent": {
                    **asdict(agent),
                    "command": list(agent.command),
                },
                "profile": self.models[agent.model_profile].public_dict(),
            }

        return {
            "defaultModel": self.model.public_dict(),
            "phaseBackends": phase_backends,
            "deepScan": asdict(self.deep_scan),
            "semgrep": {
                "command": list(self.semgrep.command),
                "expectedVersion": self.semgrep.expected_version,
                "required": self.semgrep.required,
                "timeoutSeconds": self.semgrep.timeout_seconds,
                "maxOutputBytes": self.semgrep.max_output_bytes,
            },
            "security": {
                **asdict(self.security),
                "allowed_tokenizer_hosts": list(self.security.allowed_tokenizer_hosts),
            },
            "controls": self.controls.public_dict(),
        }

    def limits_for(self, mode: str) -> ResourceLimits:
        if mode == "standard":
            return self.limits
        if mode == "deep":
            return self.deep_limits
        raise ConfigError("scan mode must be standard or deep")

    def validate(self) -> None:
        _validate_app_config(self)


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
    config = AppConfig(
        state_dir=default_state_dir(),
        selected_model="local",
        models={"local": profile},
    )
    config.validate()
    return config


def load_config(path: Path | None) -> AppConfig:
    if path is None:
        return default_config()
    config_path = path.expanduser().resolve()
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot load config {config_path}: {exc}") from exc
    models_raw = raw.get("models")
    if not isinstance(models_raw, Mapping) or not models_raw:
        raise ConfigError("config must define at least one [models.NAME] table")
    raw_authority = raw.get("qualification_authority")
    if raw_authority is not None and not isinstance(raw_authority, Mapping):
        raise ConfigError("qualification_authority must be a table")
    qualification_authority = (
        None
        if raw_authority is None
        else QualificationAuthorityConfig.from_mapping(raw_authority, base_dir=config_path.parent)
    )
    models = {
        str(name): ModelProfile.from_mapping(str(name), value, base_dir=config_path.parent)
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
    all_limits_raw = _mapping(raw.get("limits"))
    limits_raw = _mapping(all_limits_raw.get("standard", raw.get("limits")))
    deep_limits_raw = _mapping(all_limits_raw.get("deep"))
    deep_scan_raw = _mapping(raw.get("deep_scan"))
    semgrep_raw = _mapping(raw.get("semgrep"))
    security_raw = _mapping(raw.get("security"))
    controls_raw = _mapping(raw.get("controls"))
    mcp_raw = _mapping(raw.get("mcp"))
    allowed_roots_raw = mcp_raw.get("allowed_repository_roots", ())
    if not isinstance(allowed_roots_raw, (list, tuple)):
        raise ConfigError("mcp.allowed_repository_roots must be an array")

    try:
        deep_scan = DeepScanPolicy(
            stop_after_no_new=deep_scan_raw.get("stop_after_no_new", 3),
            max_discovery_passes=deep_scan_raw.get("max_discovery_passes", 12),
            stop_after_consecutive_errors=deep_scan_raw.get("stop_after_consecutive_errors", 2),
        )
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"invalid deep_scan policy: {exc}") from exc

    config = AppConfig(
        state_dir=state_dir,
        selected_model=selected_model,
        models=models,
        qualification_authority=qualification_authority,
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
        deep_limits=ResourceLimits(
            max_wall_clock_seconds=int(deep_limits_raw.get("max_wall_clock_seconds", 86_400)),
            max_model_calls=int(deep_limits_raw.get("max_model_calls", 512)),
            max_agent_tasks=int(deep_limits_raw.get("max_agent_tasks", 256)),
            max_total_input_tokens=int(deep_limits_raw.get("max_total_input_tokens", 16_000_000)),
        ),
        deep_scan=deep_scan,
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
            max_response_bytes=int(security_raw.get("max_response_bytes", 16 * 1024 * 1024)),
            max_candidates_per_scan=int(security_raw.get("max_candidates_per_scan", 25)),
            allowed_tokenizer_hosts=tuple(
                str(host)
                for host in security_raw.get(
                    "allowed_tokenizer_hosts", ["127.0.0.1", "localhost", "::1"]
                )
            ),
        ),
        controls=ControlConfig.from_mapping(controls_raw),
        mcp=McpConfig(
            allowed_repository_roots=tuple(Path(str(root)) for root in allowed_roots_raw),
            max_wait_timeout_ms=int(mcp_raw.get("max_wait_timeout_ms", 30_000)),
            event_page_limit=int(mcp_raw.get("event_page_limit", 256)),
        ),
    )
    config.validate()
    return config


def _parse_execution_backend(value: str, label: str) -> tuple[str, str]:
    kind, _, name = value.partition(":")
    if kind not in {"model", "agent"} or not name:
        raise ConfigError(f"{label} must be model:<name> or agent:<name>")
    return kind, name


def _validate_app_config(config: AppConfig) -> None:
    _ = config.model
    qualified_models = [
        profile
        for profile in config.models.values()
        if profile.qualification == "benchmark_qualified"
    ]
    if qualified_models and config.qualification_authority is None:
        raise ConfigError("[qualification_authority] is required for benchmark_qualified models")
    if config.qualification_authority is not None:
        trusted_authority = config.qualification_authority.trusted_authority()
        for profile in qualified_models:
            _validate_model_qualification(profile, trusted_authority)
    config.controls.validate()
    config.mcp.validate()
    if config.scheduler.max_active_scans < 1 or config.scheduler.per_target_limit < 1:
        raise ConfigError("scheduler concurrency limits must be positive")
    if config.scheduler.max_model_requests != 1:
        raise ConfigError("v0.1 requires scheduler.max_model_requests = 1")
    if config.scheduler.per_target_limit > config.scheduler.max_active_scans:
        raise ConfigError("per_target_limit cannot exceed max_active_scans")
    for mode in ("standard", "deep"):
        if any(value <= 0 for value in asdict(config.limits_for(mode)).values()):
            raise ConfigError(f"{mode} resource limits must be positive")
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
    if (
        isinstance(config.security.max_candidates_per_scan, bool)
        or not 1 <= config.security.max_candidates_per_scan <= 100
    ):
        raise ConfigError("security.max_candidates_per_scan must be between 1 and 100")
    for agent_name, agent in config.agents.items():
        agent.validate()
        if agent.model_profile not in config.models:
            raise ConfigError(
                f"agents.{agent_name}.model_profile does not exist: {agent.model_profile}"
            )
    for phase in _EXECUTION_PHASES:
        backend = config.execution.backend_for(phase)
        if backend is None:
            continue
        kind, name = _parse_execution_backend(backend, f"execution.{phase}")
        if kind == "model" and name not in config.models:
            raise ConfigError(f"execution.{phase} references unknown model profile: {name}")
        if kind == "agent" and name not in config.agents:
            raise ConfigError(f"execution.{phase} references unknown agent: {name}")
    allowed = {item.lower() for item in config.security.allowed_tokenizer_hosts}
    for model_name, profile in config.models.items():
        if profile.tokenizer.kind != "endpoint":
            continue
        host = (urlparse(profile.tokenizer.url or "").hostname or "").lower()
        if host not in allowed:
            raise ConfigError(f"models.{model_name}.tokenizer endpoint host is not allowed: {host}")


def _validate_model_qualification(
    profile: ModelProfile, trusted_authority: TrustedExecutionAuthority
) -> None:
    assert profile.qualification_bundle is not None
    try:
        from code_security.evaluation.bundles import EvalBundleError
        from code_security.evaluation.qualification_receipt import (
            QualificationReceiptError,
            verify_aggregate_qualification_receipt,
        )

        receipt = verify_aggregate_qualification_receipt(
            profile.qualification_bundle,
            trusted_authority=trusted_authority,
        )
    except (EvalBundleError, QualificationReceiptError, OSError) as exc:
        raise ConfigError(
            f"models.{profile.name}.qualification_bundle is not a valid "
            f"sealed qualification receipt: {exc}"
        ) from exc
    if not receipt.grants_benchmark_for(
        profile.evaluation_identity(), profile.evaluation_execution_profile()
    ):
        raise ConfigError(
            f"models.{profile.name}.qualification_bundle does not grant "
            "benchmark qualification for this exact model identity, execution "
            "profile, and installation authority"
        )


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _validate_http_url(value: str, label: str) -> None:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{label} must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise ConfigError(f"{label} must not contain credentials")


def _resolve_config_path(value: str, *, base_dir: Path | None) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = (base_dir or Path.cwd()) / path
    return path.absolute()


def _available_identity_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value.lower() == "unavailable":
        raise ConfigError(f"{label} must be an available non-empty exact identity")
    return value


def _lowercase_digest(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ConfigError(f"{label} must be an available lowercase sha256 digest")
    return value


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError as exc:
        raise ConfigError(f"cannot read tokenizer file {path}: {exc}") from exc
    return digest.hexdigest()
