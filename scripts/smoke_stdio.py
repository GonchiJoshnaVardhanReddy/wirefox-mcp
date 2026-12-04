"""Manual STDIO smoke test for WireFox MCP.

Run with: python scripts/smoke_stdio.py
Requires an engagement covering example.com (see README quickstart).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


def show(title: str, result: object) -> None:
    print(f"\n=== {title} ===")
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        print(json.dumps(structured, indent=2, default=str)[:4000])
    else:
        print(result)


async def main() -> None:
    env = dict(os.environ)
    env["WIREFOX_DATA_DIR"] = str(ROOT / "data")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "wirefox"],
        cwd=str(ROOT),
        env=env,
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        tools = await session.list_tools()
        print("tools:", len(tools.tools))
        resources = await session.list_resources()
        print("resources:", len(resources.resources))
        templates = await session.list_resource_templates()
        print("resource templates:", len(templates.resource_templates))
        prompts = await session.list_prompts()
        print("prompts:", len(prompts.prompts))

        show("server_info", await session.call_tool("server_info", {}))
        engagements = await session.call_tool("engagement_list", {})
        show("engagement_list", engagements)
        engagement_id = engagements.structured_content["items"][0]["id"]

        show(
            "scope_check",
            await session.call_tool(
                "scope_check",
                {"engagement_id": engagement_id, "target": "example.com", "method": "passive_osint"},
            ),
        )
        show(
            "integration_status",
            await session.call_tool("integration_status", {"tool": "subfinder"}),
        )
        show(
            "manual_handoff",
            await session.call_tool(
                "run_integration",
                {
                    "tool": "sqlmap",
                    "operation": "sql_injection",
                    "target": "example.com",
                    "engagement_id": engagement_id,
                },
            ),
        )
        show(
            "approval_required",
            await session.call_tool(
                "run_integration",
                {
                    "tool": "nuclei",
                    "operation": "vulnerability_scan",
                    "target": "example.com",
                    "engagement_id": engagement_id,
                },
            ),
        )
        approval = await session.call_tool(
            "approval_request",
            {
                "engagement_id": engagement_id,
                "tool": "nuclei",
                "operation": "vulnerability_scan",
                "target": "example.com",
                "params": {"templates": "default"},
            },
        )
        show("approval_request", approval)
        approval_id = approval.structured_content["id"]

        show(
            "approved_run_without_cli",
            await session.call_tool(
                "run_integration",
                {
                    "tool": "nuclei",
                    "operation": "vulnerability_scan",
                    "target": "example.com",
                    "engagement_id": engagement_id,
                    "params": {"templates": "default"},
                    "approval_id": approval_id,
                },
            ),
        )
        governance = await session.read_resource("wirefox://governance")
        print("\n=== governance resource ===")
        print(governance.contents[0].text[:1000])


if __name__ == "__main__":
    asyncio.run(main())
