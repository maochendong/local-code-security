from __future__ import annotations

import pytest

from code_security.cli import build_parser
from code_security.contracts.registry import SchemaRegistry
from code_security.domain import ScanPhase, ScanStatus, Severity
from code_security.mcp.contracts import public_tool_definitions


def _tool(name: str):  # type: ignore[no-untyped-def]
    return next(tool for tool in public_tool_definitions() if tool.name == name)


def test_cli_mcp_and_sealed_manifest_freeze_the_same_modes_and_severities() -> None:
    parser = build_parser()
    start = _tool("security_scan_start").input_schema
    manifest = SchemaRegistry().schema("scan-manifest-v1")

    modes = ["standard", "deep"]
    severities = [severity.value for severity in Severity]
    for mode in modes:
        assert parser.parse_args(["scan", ".", "--mode", mode]).mode == mode
    assert list(start["properties"]["mode"]["enum"]) == modes
    assert list(manifest["properties"]["mode"]["enum"]) == modes
    for severity in severities:
        parsed = parser.parse_args(["scan", ".", "--fail-on-severity", severity])
        assert parsed.fail_on_severity == severity
    assert list(start["properties"]["failOnSeverity"]["enum"]) == severities


def test_public_status_and_result_schemas_match_the_terminal_fsm() -> None:
    status = _tool("security_scan_status").output_schema
    wait = _tool("security_scan_wait").output_schema
    result = _tool("security_scan_result").output_schema
    manifest = SchemaRegistry().schema("scan-manifest-v1")

    all_statuses = [item.value for item in ScanStatus]
    formal_statuses = [ScanStatus.COMPLETED.value, ScanStatus.COMPLETED_PARTIAL.value]
    phases = [item.value for item in ScanPhase]
    assert list(status["properties"]["status"]["enum"]) == all_statuses
    assert list(wait["properties"]["status"]["enum"]) == all_statuses
    assert list(status["properties"]["phase"]["enum"]) == phases
    assert list(wait["properties"]["events"]["items"]["properties"]["phase"]["enum"]) == phases
    assert list(result["properties"]["status"]["enum"]) == formal_statuses
    assert list(manifest["properties"]["scanStatus"]["enum"]) == formal_statuses


@pytest.mark.parametrize("tool", public_tool_definitions())
def test_public_tool_contracts_are_closed_at_every_host_owned_object(tool) -> None:  # type: ignore[no-untyped-def]
    assert tool.input_schema["additionalProperties"] is False
    assert tool.output_schema["additionalProperties"] is False
