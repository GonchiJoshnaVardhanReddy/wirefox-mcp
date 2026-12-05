"""Tests for enhanced McpClientManager allowlist, size caps and header fingerprints."""

from __future__ import annotations

from typing import Any

import pytest

from wirefox.core.errors import McpClientError, UnsupportedOperationError
from wirefox.mcp_clients import McpClientManager, McpTransportConfig
from wirefox.mcp_clients.client import McpConnection, McpTool


def test_mcp_transport_config_fingerprint_and_secret_redaction() -> None:
    cfg_a = McpTransportConfig(
        name="caido",
        transport="streamable-http",
        url="http://127.0.0.1:8080/mcp",
        headers={"Authorization": "Bearer secret-1"},
    )
    cfg_b = McpTransportConfig(
        name="caido",
        transport="streamable-http",
        url="http://127.0.0.1:8080/mcp",
        headers={"Authorization": "Bearer secret-2"},
    )
    assert cfg_a.fingerprint() != cfg_b.fingerprint()
    assert "secret-1" not in repr(cfg_a)


def test_mcp_connection_enforces_response_limit() -> None:
    cfg = McpTransportConfig(
        name="limited",
        transport="stdio",
        command="dummy",
        max_response_bytes=32,
    )
    conn = McpConnection(cfg)
    with pytest.raises(McpClientError, match="exceeded limit"):
        conn._enforce_response_limit("big_tool", {"data": "x" * 100})


async def test_mcp_client_manager_call_allowed_tool_blocks_disallowed() -> None:
    cfg = McpTransportConfig(name="caido", transport="stdio", command="dummy")
    manager = McpClientManager()

    class _FakeConn:
        is_ready = True
        config = cfg
        tools = {
            "safe_read": McpTool(
                name="safe_read",
                description="Read",
                input_schema={"type": "object"},
                output_schema=None,
                schema_valid=True,
                name_valid=True,
            ),
            "bad_schema": McpTool(
                name="bad_schema",
                description="Bad",
                input_schema={"type": "string"},
                output_schema=None,
                schema_valid=False,
                name_valid=True,
            ),
        }

        async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, *, timeout=None) -> Any:
            return {"called": name, "arguments": arguments or {}}

        async def close(self) -> None:
            return None

    async def fake_connection(c: McpTransportConfig, *, refresh: bool = False) -> Any:
        return _FakeConn()

    manager.connection = fake_connection  # type: ignore[method-assign]

    res = await manager.call_allowed_tool(cfg, ["safe_read", "bad_schema"], "safe_read", {"q": "1"})
    assert res == {"called": "safe_read", "arguments": {"q": "1"}}

    with pytest.raises(UnsupportedOperationError, match="allowlist"):
        await manager.call_allowed_tool(cfg, ["safe_read"], "mutate_something", {})

    with pytest.raises(McpClientError, match="schema/name validation"):
        await manager.call_allowed_tool(cfg, ["safe_read", "bad_schema"], "bad_schema", {})
