from __future__ import annotations

from typing import Any

from mcp import types
from mcp.server import Server, ServerRequestContext

from code_security.mcp.contracts import (
    PublicErrorCode,
    PublicToolContractError,
    PublicToolResult,
    public_tool_definitions,
)
from code_security.mcp.tools import PublicMcpTools


def create_public_mcp_server(tools: PublicMcpTools) -> Server[Any]:
    """Adapt the transport-independent facade to the official low-level SDK."""

    async def list_tools(
        _context: ServerRequestContext[Any],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=contract.name,
                    description=contract.description,
                    input_schema=dict(contract.input_schema),
                    output_schema=dict(contract.output_schema),
                )
                for contract in public_tool_definitions()
            ]
        )

    async def call_tool(
        _context: ServerRequestContext[Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        try:
            result = await tools.call(params.name, params.arguments or {})
        except PublicToolContractError:
            result = PublicToolResult(
                {
                    "error": {
                        "code": PublicErrorCode.INVALID_ARGUMENT.value,
                        "message": "unknown public MCP tool",
                    }
                },
                is_error=True,
            )
        return types.CallToolResult(
            content=[types.TextContent(text=result.text)],
            structured_content=dict(result.structured_content),
            is_error=result.is_error,
        )

    return Server(
        "code-security",
        version="0.1.0",
        title="Local Code Security",
        description="Auditable local code-security scans over stdio MCP.",
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )
