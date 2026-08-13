"""Scripted fake JSONL agent used by host-driver and protocol tests (§13.2).

Runs as a standalone subprocess::

    python fake_agent.py scenario.json [record.jsonl]

The scenario is ``{"steps": [...]}``; each step is one of:

- ``{"send": {...}}`` — write one JSONL protocol line. Strings of the form
  ``"{result.submissionId}"`` are substituted with previously captured values.
- ``{"raw": "..."}`` — write one verbatim stdout line (protocol pollution).
- ``{"stderr": "..."}`` — write one verbatim stderr line (redaction tests).
- ``{"expect": "host.task.start", "capture": ["result.submissionId"]}`` — read
  one stdin line, record it, assert its ``type``, optionally capture dotted
  fields for later substitution.
- ``{"sleep": seconds}`` — block (handshake/timeout tests).
- ``{"exit": code}`` — terminate with the given exit code.

Exit codes: 0 clean, 12 host closed stdin, 13 unexpected host message type,
14 malformed scenario. Received host messages are appended to the record file
when a record path is given.
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any

EXIT_STDIN_CLOSED = 12
EXIT_UNEXPECTED_MESSAGE = 13
EXIT_BAD_SCENARIO = 14


def _substitute(value: Any, captured: dict[str, Any]) -> Any:
    if isinstance(value, str) and value.startswith("{") and value.endswith("}"):
        key = value[1:-1]
        return captured.get(key, value)
    if isinstance(value, dict):
        return {key: _substitute(item, captured) for key, item in value.items()}
    if isinstance(value, list):
        return [_substitute(item, captured) for item in value]
    return value


def _record(record_path: str | None, message: dict[str, Any]) -> None:
    if record_path is None:
        return
    with open(record_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(message) + "\n")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        return EXIT_BAD_SCENARIO
    with open(argv[1], encoding="utf-8") as handle:
        scenario = json.load(handle)
    record_path = argv[2] if len(argv) > 2 else None
    captured: dict[str, Any] = {}
    for step in scenario.get("steps", []):
        if "sleep" in step:
            time.sleep(float(step["sleep"]))
            continue
        if "exit" in step:
            return int(step["exit"])
        if "raw" in step:
            sys.stdout.write(str(step["raw"]) + "\n")
            sys.stdout.flush()
            continue
        if "stderr" in step:
            sys.stderr.write(str(step["stderr"]) + "\n")
            sys.stderr.flush()
            continue
        if "send" in step:
            payload = _substitute(step["send"], captured)
            sys.stdout.write(json.dumps(payload) + "\n")
            sys.stdout.flush()
            continue
        if "expect" in step:
            line = sys.stdin.readline()
            if not line:
                return EXIT_STDIN_CLOSED
            message = json.loads(line)
            _record(record_path, message)
            if message.get("type") != step["expect"]:
                return EXIT_UNEXPECTED_MESSAGE
            for key in step.get("capture", []):
                value: Any = message
                for part in key.split("."):
                    value = value[part]
                captured[key] = value
            continue
        return EXIT_BAD_SCENARIO
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
