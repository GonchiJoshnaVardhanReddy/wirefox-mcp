"""MCP surface assembly: tools, resources and prompts register cleanly."""

from __future__ import annotations

import asyncio

from wirefox.server.app import create_server


def test_server_registers_complete_surface() -> None:
    server = create_server()
    tools = asyncio.run(server.list_tools())
    names = {tool.name for tool in tools}
    expected = {
        "server_info",
        "health_check",
        "governance_status",
        "run_integration",
        "integration_status",
        "approval_request",
        "approval_status",
        "scope_check",
        "engagement_get",
        "findings_list",
        "scans_list",
        "assets_list",
        "relations_list",
        "evidence_verify",
        "report_generate",
        "workflow_start",
        "workflow_resume",
        "emergency_stop",
        "audit_list",
    }
    assert expected <= names
    assert len(tools) >= 40
    assert "approval_decide" not in names
    assert "approval_approve" not in names

    resources = asyncio.run(server.list_resources())
    resource_uris = {str(item.uri) for item in resources}
    assert "wirefox://governance" in resource_uris
    assert "wirefox://docs/operating-rules" in resource_uris

    prompts = asyncio.run(server.list_prompts())
    assert {item.name for item in prompts} >= {
        "authorized_assessment_plan",
        "intrusive_validation_review",
        "findings_triage",
        "client_report_outline",
    }
