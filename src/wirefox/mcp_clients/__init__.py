"""Outbound MCP client support for local integration endpoints.

The public surface is intentionally small: a transport description, one
long-lived :class:`McpConnection` per remote server, and a manager that owns
their lifecycle. Remote metadata is data, never policy.
"""

from wirefox.mcp_clients.client import (
    McpClientManager,
    McpConnection,
    McpServerMetadata,
    McpTool,
    McpTransportConfig,
)

__all__ = [
    "McpClientManager",
    "McpConnection",
    "McpServerMetadata",
    "McpTool",
    "McpTransportConfig",
]
