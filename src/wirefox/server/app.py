"""Assemble the WireFox MCP server."""

from __future__ import annotations

from typing import Any, cast

from mcp.server.mcpserver import MCPServer

from wirefox.core.config import get_settings
from wirefox.server.context import lifespan
from wirefox.server.prompts import register_prompts
from wirefox.server.resources import register_resources
from wirefox.server.tools import register_tools
from wirefox.utils.logging import configure_logging

INSTRUCTIONS = """\
WireFox MCP is a scope-governed security orchestration server.

Operating contract:
- Every operation requires an engagement created by a human operator (CLI recommended).
- Call engagement_get and scope_check before proposing active work.
- Passive integrations still require an engagement.
- Intrusive and sensitive operations require a human approval bound to the exact target,
  operation and parameters. Use approval_request or exploit_validation_plan, then stop.
  Approval decisions are CLI-only; you cannot approve your own request.
- Run operations with run_integration and report only what the tool returned.
- Manual-only integrations never execute. They return a handoff plan; present it as such.
- Never fabricate results, severity, confidence, CVEs, evidence or API capabilities.
- No credential theft, persistence, evasion, destructive exploitation or autonomous
  exploitation is implemented. Do not attempt to work around this.
- Use emergency_stop if an operation must be halted. Clearing it is CLI-only.
- Prefer the least intrusive method that answers the question, and respect rate limits.

Recommended flow: engagement_get -> scope_check -> integration_status -> (approval_request
-> human CLI approval) -> run_integration -> findings_list / evidence_verify -> report_generate.
"""


def create_server() -> MCPServer:
    settings = get_settings()
    mcp: MCPServer = MCPServer(
        name="wirefox-mcp",
        title=settings.app_name,
        description="Scope-governed cybersecurity orchestration with human approval gates.",
        instructions=INSTRUCTIONS,
        version=settings.app_version,
        website_url="https://github.com/GonchiJoshnaVardhanReddy/wirefox-mcp",
        lifespan=lifespan,
        log_level=cast(Any, settings.log_level),
    )
    configure_logging(settings)
    register_tools(mcp)
    register_resources(mcp)
    register_prompts(mcp)
    return mcp
