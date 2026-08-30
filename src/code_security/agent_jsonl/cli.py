"""CLI entry point: environment-only configuration for the reference agent.

The host injects configuration through a minimal environment (design spec
§5.4); the process takes no command-line arguments. A missing required
variable or an invalid numeric value is a configuration error diagnosed on
stderr with exit code 2. The API key is read indirectly through the variable
named by ``CODE_SECURITY_AGENT_API_KEY_ENV`` and is never written to any
output.
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Mapping, Sequence

from code_security.agent_jsonl.loop import EXIT_CONFIG, AgentSettings, diag, run

ENV_BASE_URL = "CODE_SECURITY_AGENT_BASE_URL"
ENV_MODEL = "CODE_SECURITY_AGENT_MODEL"
ENV_API_KEY_ENV = "CODE_SECURITY_AGENT_API_KEY_ENV"
ENV_WORKING_CONTEXT = "CODE_SECURITY_AGENT_WORKING_CONTEXT"
ENV_MAX_OUTPUT_TOKENS = "CODE_SECURITY_AGENT_MAX_OUTPUT_TOKENS"
ENV_CONTEXT_WINDOW = "CODE_SECURITY_AGENT_CONTEXT_WINDOW"
ENV_REQUEST_TIMEOUT = "CODE_SECURITY_AGENT_REQUEST_TIMEOUT"
ENV_MAX_RESPONSE_BYTES = "CODE_SECURITY_AGENT_MAX_RESPONSE_BYTES"

DEFAULT_WORKING_CONTEXT = 65536
DEFAULT_MAX_OUTPUT_TOKENS = 16384
DEFAULT_CONTEXT_WINDOW = 131072
DEFAULT_REQUEST_TIMEOUT = 300.0
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024


def build_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="code-security-agent-jsonl",
        description="Run the code-security JSONL reference agent.",
    )


def main(argv: Sequence[str] | None = None) -> int:
    # The JSONL protocol remains environment-configured. Parse only the standard
    # help option here, while preserving the historical behavior of ignoring
    # non-protocol command-line arguments.
    build_parser().parse_known_args(list(argv) if argv is not None else None)
    try:
        settings = settings_from_env(os.environ)
    except ValueError as exc:
        diag(f"configuration error: {exc}")
        return EXIT_CONFIG
    return run(settings)


def settings_from_env(env: Mapping[str, str]) -> AgentSettings:
    base_url = env.get(ENV_BASE_URL, "").strip()
    if not base_url:
        raise ValueError(f"{ENV_BASE_URL} is required")
    model = env.get(ENV_MODEL, "").strip()
    if not model:
        raise ValueError(f"{ENV_MODEL} is required")
    api_key: str | None = None
    key_variable = env.get(ENV_API_KEY_ENV, "").strip()
    if key_variable:
        # Only the variable name travels with the task; the key itself stays
        # in the agent's private environment and is absent when unset.
        api_key = env.get(key_variable) or None
    return AgentSettings(
        base_url=base_url,
        model=model,
        api_key=api_key,
        working_context=_int_env(env, ENV_WORKING_CONTEXT, DEFAULT_WORKING_CONTEXT),
        max_output_tokens=_int_env(env, ENV_MAX_OUTPUT_TOKENS, DEFAULT_MAX_OUTPUT_TOKENS),
        context_window=_int_env(env, ENV_CONTEXT_WINDOW, DEFAULT_CONTEXT_WINDOW),
        request_timeout=_float_env(env, ENV_REQUEST_TIMEOUT, DEFAULT_REQUEST_TIMEOUT),
        max_response_bytes=_int_env(
            env,
            ENV_MAX_RESPONSE_BYTES,
            DEFAULT_MAX_RESPONSE_BYTES,
        ),
    )


def _int_env(env: Mapping[str, str], name: str, default: int) -> int:
    text = env.get(name, "").strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError:
        raise ValueError(f"{name} must be an integer") from None
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


def _float_env(env: Mapping[str, str], name: str, default: float) -> float:
    text = env.get(name, "").strip()
    if not text:
        return default
    try:
        value = float(text)
    except ValueError:
        raise ValueError(f"{name} must be a number") from None
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value
