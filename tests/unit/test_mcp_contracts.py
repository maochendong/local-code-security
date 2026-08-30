from __future__ import annotations

import pytest

from code_security.mcp.contracts import (
    PublicToolContractError,
    public_tool_definitions,
    validate_tool_input,
    validate_tool_output,
)

EXPECTED_TOOLS = (
    "security_scan_start",
    "security_scan_status",
    "security_scan_wait",
    "security_scan_cancel",
    "security_scan_result",
    "security_finding_get",
)


def test_public_tool_definitions_freeze_six_strict_contracts() -> None:
    definitions = public_tool_definitions()

    assert tuple(item.name for item in definitions) == EXPECTED_TOOLS
    assert all(item.input_schema["type"] == "object" for item in definitions)
    assert all(item.input_schema["additionalProperties"] is False for item in definitions)
    assert all(item.output_schema["type"] == "object" for item in definitions)
    assert all(item.output_schema["additionalProperties"] is False for item in definitions)


def test_wait_contract_exposes_the_bounded_page_continuation_flag() -> None:
    wait = next(item for item in public_tool_definitions() if item.name == "security_scan_wait")

    assert wait.output_schema["properties"]["hasMore"] == {"type": "boolean"}
    assert "hasMore" in wait.output_schema["required"]


def test_status_and_wait_contracts_require_control_progress() -> None:
    definitions = {item.name: item for item in public_tool_definitions()}
    status_progress = definitions["security_scan_status"].output_schema["properties"][
        "progress"
    ]
    wait_progress = definitions["security_scan_wait"].output_schema["properties"][
        "progress"
    ]

    expected = {
        "controlsTotal",
        "controlsAssessed",
        "controlsViolated",
        "controlsFollowUp",
    }
    assert expected <= set(status_progress["properties"])
    assert expected <= set(status_progress["required"])
    assert wait_progress == status_progress


def test_public_tool_input_validation_rejects_extra_fields_and_wrong_types() -> None:
    with pytest.raises(PublicToolContractError, match="additional properties"):
        validate_tool_input(
            "security_scan_start",
            {"repository": "/repo", "outputDir": "/tmp/escape"},
        )
    with pytest.raises(PublicToolContractError, match="must be an object"):
        validate_tool_input("security_scan_status", ["scan-1"])
    with pytest.raises(PublicToolContractError, match="afterSeq"):
        validate_tool_input(
            "security_scan_wait",
            {"scanId": "scan-1", "afterSeq": -1},
        )


def test_public_tool_output_validation_is_strict() -> None:
    validate_tool_output(
        "security_scan_start",
        {"scanId": "scan-1", "status": "queued"},
    )

    with pytest.raises(PublicToolContractError, match="status"):
        validate_tool_output("security_scan_start", {"scanId": "scan-1"})
    with pytest.raises(PublicToolContractError, match="additional properties"):
        validate_tool_output(
            "security_scan_start",
            {"scanId": "scan-1", "status": "queued", "internal": True},
        )


def test_scan_result_contract_accepts_only_legacy_five_or_control_six_artifacts() -> None:
    def result_with(count: int) -> dict[str, object]:
        return {
            "scanId": "scan-1",
            "status": "completed",
            "partial": False,
            "terminalReason": None,
            "artifacts": [
                {
                    "kind": f"kind-{index}",
                    "path": f"generations/g/artifact-{index}.json",
                    "mediaType": "application/json",
                    "sha256": f"{index:x}" * 64,
                }
                for index in range(count)
            ],
        }

    validate_tool_output("security_scan_result", result_with(5))
    validate_tool_output("security_scan_result", result_with(6))

    for count in (4, 7):
        with pytest.raises(PublicToolContractError, match="artifacts"):
            validate_tool_output("security_scan_result", result_with(count))


def test_unknown_tool_has_a_stable_contract_error() -> None:
    with pytest.raises(PublicToolContractError, match="unknown public MCP tool"):
        validate_tool_input("security_scan_delete", {})
