"""Reusable MCP prompts that encode the approved operator workflow."""

from __future__ import annotations

import json

from mcp.server.mcpserver import MCPServer


def register_prompts(mcp: MCPServer) -> None:
    @mcp.prompt(
        name="authorized_assessment_plan",
        title="Plan an authorized assessment",
        description="Build a scope-first assessment plan using WireFox tools.",
    )
    async def authorized_assessment_plan(
        engagement_id: str, target: str, objective: str = "external attack-surface review"
    ) -> str:
        return (
            "You are planning an authorized security assessment with WireFox MCP.\n\n"
            f"Engagement: {engagement_id}\nTarget: {target}\nObjective: {objective}\n\n"
            "Do this in order:\n"
            "1. Call engagement_get to confirm the engagement is active, unexpired and covers the target.\n"
            "2. Call scope_check for the target and each method you intend to use.\n"
            "3. Call integrations_list and integration_status for candidate tools. Skip anything not READY and say why.\n"
            "4. Propose a minimal, evidence-driven sequence. Prefer passive collection before active probing.\n"
            "5. For any intrusive or sensitive step, call approval_request with the exact target and parameters,\n"
            "   then stop and ask the human to approve from the CLI. Never claim approval was granted.\n"
            "6. After execution, summarize only what tools returned. Label unknowns as unknown.\n\n"
            "Hard rules: no destructive exploitation, no credential access, no persistence, no evasion.\n"
            "Manual-only integrations are handoffs, not automated steps."
        )

    @mcp.prompt(
        name="intrusive_validation_review",
        title="Review an intrusive validation",
        description="Prepare a human-reviewable plan for a potentially intrusive check.",
    )
    async def intrusive_validation_review(
        engagement_id: str,
        target: str,
        technique: str,
        tool: str,
        operation: str,
        params_json: str = "{}",
    ) -> str:
        try:
            params = json.loads(params_json)
        except json.JSONDecodeError:
            params = {"raw": params_json}
        return (
            "Prepare an intrusive-validation approval request for human review.\n\n"
            f"Engagement: {engagement_id}\nTarget: {target}\nTechnique: {technique}\n"
            f"Tool: {tool}\nOperation: {operation}\nParameters: {json.dumps(params, sort_keys=True)}\n\n"
            "Steps:\n"
            "1. Verify scope with scope_check using the operation's testing method.\n"
            "2. Call integration_describe and report the operation's safety class and approval requirement.\n"
            "3. Call exploit_validation_plan with the exact target and parameters. If the tool is manual-only,\n"
            "   present the handoff plan instead of an approval.\n"
            "4. State expected impact, stop conditions, evidence to capture and rollback limitations.\n"
            "5. End by telling the human the exact CLI command to approve or reject the request.\n\n"
            "Do not run the operation. Do not claim the approval exists. Only a human can approve."
        )

    @mcp.prompt(
        name="findings_triage",
        title="Triage findings",
        description="Triage persisted findings without inventing severity or confidence.",
    )
    async def findings_triage(engagement_id: str, focus: str = "") -> str:
        return (
            f"Triage findings for engagement {engagement_id}. Focus: {focus or 'all findings'}.\n\n"
            "1. Call findings_list and group by severity, asset and source tool.\n"
            "2. For each candidate, call finding_get and check evidence_checks. Flag missing or unverified evidence.\n"
            "3. Distinguish scanner observations from verified issues. Never invent confidence or exploitability.\n"
            "4. Prioritize by provided severity, CVE/KEV/EPSS metadata when present, and asset criticality from assets_list.\n"
            "5. Recommend validation steps. Intrusive validation needs a new human approval.\n"
            "6. Return a table of finding ID, severity, target, status, evidence state and next action."
        )

    @mcp.prompt(
        name="client_report_outline",
        title="Draft a client report outline",
        description="Create a report outline grounded in persisted engagement data.",
    )
    async def client_report_outline(engagement_id: str, audience: str = "technical client team") -> str:
        return (
            f"Draft a report outline for engagement {engagement_id} for {audience}.\n\n"
            "Use engagement_get, findings_list, assets_list, scans_list and reports_list as sources.\n"
            "Structure: scope and authorization, methodology and tooling, coverage and limitations,\n"
            "findings by severity, evidence index, remediation priorities, and open questions.\n"
            "State clearly which tools were unavailable and which integrations were manual handoffs.\n"
            "Do not add findings, CVEs, scores or evidence that are not present in WireFox records.\n"
            "Finish by calling report_generate to produce the machine-generated report."
        )
