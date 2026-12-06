"""Read-only MCP resources for governance, catalogue and engagement context."""

from __future__ import annotations

import json
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ResourceNotFoundError

from wirefox.core.engagement import engagement_summary
from wirefox.core.standards import standards_catalog
from wirefox.server.context import AppContext, app_context, current_context

OPERATING_RULES = """# WireFox operating rules

1. Every operation must belong to an active engagement that covers the exact target.
2. Passive OSINT still requires an engagement; it is not a loophole.
3. Active operations re-resolve the target and must remain inside authorized ranges.
4. Intrusive and sensitive operations require a human approval bound to the target,
   operation and full parameter set. Approvals are single-use and expire.
5. WireFox never approves its own requests. Approval decisions happen in the operator CLI.
6. Manual-only integrations are never executed. They return a handoff plan instead.
7. No credential theft, persistence, evasion, destructive exploitation or autonomous
   exploitation is implemented. Those capabilities are deliberately absent.
8. Results are observations. Confidence and severity are only reported when the source
   tool provided them; unknown is a valid answer.
9. Raw output is stored as SHA-256 verified evidence. Reports cite evidence IDs.
10. Emergency stop blocks new work and cancels running scans. Clearing it is CLI-only.
"""

QUICKSTART = """# WireFox quickstart

```bash
# 1. Create an engagement from the operator CLI (recommended)
wirefox engagement create --org "Example Corp" --domain example.com --days 14

# 2. Start the MCP server over STDIO
wirefox serve

# 3. From an MCP client, inspect readiness
#    tool: integration_status {"tool": "subfinder"}

# 4. Request approval for an intrusive operation
#    tool: approval_request {"engagement_id": "...", "tool": "nuclei",
#          "operation": "vulnerability_scan", "target": "https://example.com"}

# 5. A human approves from the CLI
wirefox approvals approve apr_... --by "Jane Operator"

# 6. The client runs the approved operation with the approval id
#    tool: run_integration {"engagement_id": "...", "tool": "nuclei",
#          "operation": "vulnerability_scan", "target": "https://example.com",
#          "approval_id": "apr_..."}
```
"""


def _json(payload: Any) -> str:
    return json.dumps(payload, indent=2, default=str, sort_keys=False)


def register_resources(mcp: MCPServer) -> None:
    @mcp.resource(
        "wirefox://governance",
        name="wirefox-governance",
        title="WireFox governance state",
        description="Current scope, approval and emergency-stop posture.",
        mime_type="application/json",
    )
    async def governance_resource() -> str:
        app: AppContext = current_context()
        return _json(
            {
                "scope_required": app.settings.scope_required,
                "block_private_ips": app.settings.block_private_ips,
                "lab_mode": app.settings.lab_mode,
                "allow_agent_scope_creation": app.settings.allow_agent_scope_creation,
                "emergency_stop": await app.scope.emergency_stop_active(),
                "approval_decisions": "cli-only",
                "manual_only_integrations": sorted(
                    spec.key for spec in app.registry.specs() if spec.execution == "manual"
                ),
            }
        )

    @mcp.resource(
        "wirefox://integrations",
        name="wirefox-integrations",
        title="WireFox integration catalogue",
        description="Declared capabilities, safety class, verification level and readiness.",
        mime_type="application/json",
    )
    async def integrations_resource() -> str:
        app: AppContext = current_context()
        statuses = {item.key: item for item in await app.registry.list_statuses()}
        items = []
        for spec in app.registry.specs():
            report = statuses.get(spec.key)
            items.append(
                {
                    "key": spec.key,
                    "name": spec.name,
                    "module": spec.module,
                    "execution": spec.execution,
                    "safety": spec.safety.value,
                    "verification": spec.verification,
                    "operations": spec.capabilities,
                    "status": report.status.value if report else "UNKNOWN",
                    "reason": report.reason if report else "",
                    "binary_path": report.binary_path if report else None,
                    "resolved_path": report.resolved_path if report else None,
                    "version": report.version if report else None,
                    "dependencies_ok": report.dependencies_ok if report else None,
                    "compatible": report.compatible if report else None,
                    "install_instructions": report.install_instructions if report else None,
                    "custom_path_env": report.custom_path_env if report else None,
                    "docs_url": spec.docs_url,
                    "license": spec.license,
                }
            )
        return _json(
            {
                "environment": app.registry.environment_info.environment,
                "count": len(items),
                "items": items,
            }
        )

    @mcp.resource(
        "wirefox://environment",
        name="wirefox-environment",
        title="WireFox host environment",
        description="Detected OS/distro, container flags, package managers and binary search paths.",
        mime_type="application/json",
    )
    async def environment_resource() -> str:
        app: AppContext = current_context()
        return _json(
            {
                "environment": app.registry.environment_info.model_dump(mode="json"),
                "auto_install_enabled": False,
                "requires_explicit_approval": True,
                "custom_binary_overrides_supported": ["WIREFOX_BINARY_<TOOL_KEY>", "WIREFOX_TOOL_PATHS", "WIREFOX_GHIDRA_HEADLESS_PATH"],
            }
        )

    @mcp.resource(
        "wirefox://engagements",
        name="wirefox-engagements",
        title="Authorized engagements",
        description="Engagement scope summary. Secrets and credentials are never included.",
        mime_type="application/json",
    )
    async def engagements_resource() -> str:
        app: AppContext = current_context()
        engagements = await app.store.list_engagements()
        return _json(
            {
                "count": len(engagements),
                "items": [engagement_summary(item) for item in engagements],
            }
        )

    @mcp.resource(
        "wirefox://engagement/{engagement_id}/summary",
        name="wirefox-engagement-summary",
        title="Engagement summary",
        description="Counts and latest findings for one engagement.",
        mime_type="application/json",
    )
    async def engagement_summary_resource(ctx: Context, engagement_id: str) -> str:
        app: AppContext = app_context(ctx)
        engagement = await app.store.get_engagement(engagement_id)
        if engagement is None:
            raise ResourceNotFoundError(f"engagement not found: {engagement_id}")
        findings = await app.store.list_findings(engagement_id, limit=50)
        assets = await app.store.list_assets(engagement_id)
        scans = await app.store.list_scans(engagement_id, limit=50)
        return _json(
            {
                **engagement_summary(engagement),
                "counts": {
                    "findings": len(findings),
                    "assets": len(assets),
                    "scans": len(scans),
                },
                "latest_findings": [
                    {
                        "id": item.id,
                        "title": item.title,
                        "severity": item.severity.value,
                        "target": item.target,
                        "status": item.status,
                    }
                    for item in findings[:20]
                ],
            }
        )

    @mcp.resource(
        "wirefox://docs/operating-rules",
        name="wirefox-operating-rules",
        title="WireFox operating rules",
        description="Non-negotiable governance and safety rules.",
        mime_type="text/markdown",
    )
    async def operating_rules_resource() -> str:
        return OPERATING_RULES

    @mcp.resource(
        "wirefox://docs/quickstart",
        name="wirefox-quickstart",
        title="WireFox quickstart",
        description="Operator workflow from engagement creation to approved execution.",
        mime_type="text/markdown",
    )
    async def quickstart_resource() -> str:
        return QUICKSTART

    @mcp.resource(
        "wirefox://standards",
        name="wirefox-standards",
        title="Security standards and methodologies",
        description="OWASP WSTG, ASVS, API Top 10, CRS, CVSS and OpenAPI reference catalogs.",
        mime_type="application/json",
    )
    async def standards_resource() -> str:
        return _json(standards_catalog())
