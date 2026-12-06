"""Typed MCP tool surface.

Every tool validates governance before doing anything. Approval decisions are
deliberately absent: only the CLI can approve or reject a request, so a model
cannot approve its own intrusive action.
"""

from __future__ import annotations

import functools
import time
from datetime import UTC, datetime
from typing import Any, Literal, cast

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from wirefox.core.engagement import (
    close_engagement,
    create_engagement,
    engagement_summary,
)
from wirefox.core.errors import ConfigurationError, InputValidationError, NotFoundError, WireFoxError
from wirefox.core.permissions import ALL_METHODS
from wirefox.core.sanitization import redact_text
from wirefox.schemas.common import ApprovalStatus, ToolState
from wirefox.server.context import AppContext, app_context
from wirefox.utils.logging import get_logger

log = get_logger(__name__)

READ_LOCAL = ToolAnnotations(read_only_hint=True, open_world_hint=False)
READ_NETWORK = ToolAnnotations(read_only_hint=True, open_world_hint=True)
WRITE_LOCAL = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
EXECUTE = ToolAnnotations(read_only_hint=False, destructive_hint=None, open_world_hint=True)
INTRUSIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True)

TargetKindHint = Literal[
    "domain",
    "ip",
    "cidr",
    "url",
    "path",
    "image",
    "account",
    "email",
    "username",
    "repository",
    "package",
    "cluster",
    "device",
    "interface",
    "pcap",
    "ad_domain",
    "cloud_tenant",
    "cloud_resource",
    "other",
]


def _guard(fn: Any) -> Any:
    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await fn(*args, **kwargs)
        except ToolError:
            raise
        except WireFoxError as exc:
            raise ToolError(f"{exc.code}: {exc.message}") from exc
        except KeyError as exc:
            raise ToolError(f"NOT_FOUND: {exc}") from exc
        except Exception as exc:  # pragma: no cover - defensive boundary
            log.exception("tool_crashed", extra={"tool": getattr(fn, "__name__", "unknown")})
            raise ToolError(f"internal error: {type(exc).__name__}") from exc

    return wrapper


def _dump(model: Any) -> dict[str, Any]:
    return cast(dict[str, Any], model.model_dump(mode="json"))


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InputValidationError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _kind_hint_for(app: AppContext, tool: str, operation: str) -> str | None:
    spec = app.registry.spec(tool)
    if spec is None:
        return None
    op = spec.operations.get(operation)
    if op is None:
        return None
    kinds = op.target_kinds
    if len(kinds) == 1:
        return kinds[0]
    return None


async def _create_approval(
    app: AppContext,
    *,
    engagement_id: str,
    tool: str,
    operation: str,
    target: str,
    params: dict[str, Any] | None,
    ttl_minutes: int,
    kind_hint: str | None,
) -> dict[str, Any]:
    spec = app.registry.spec(tool)
    if spec is None:
        raise NotFoundError(f"unknown integration: {tool}")
    op = spec.operations.get(operation)
    if op is None:
        raise NotFoundError(
            f"{spec.name} does not support operation {operation!r}",
            details={"supported_operations": sorted(spec.operations)},
        )
    if spec.execution == "manual":
        raise WireFoxError(
            f"{spec.name} is a manual operator handoff and cannot be approved for execution",
            details={"error_code": "MANUAL_HANDOFF"},
        )
    params = dict(params or {})
    decision = await app.scope.validate(
        engagement_id,
        target,
        op.method,
        network=op.network,
        resolve=False,
        kind_hint=cast(Any, kind_hint),
    )
    if not decision.allowed:
        raise WireFoxError(decision.reason, details={"scope_decision": decision.model_dump(mode="json")})
    record = await app.approvals.request(
        engagement_id=engagement_id,
        tool=tool,
        operation=operation,
        target=target,
        params=params,
        safety=op.safety,
        scope={"method": op.method, "network": op.network, "scope_reason": decision.reason},
        ttl_minutes=ttl_minutes,
    )
    payload = _dump(record)
    payload["human_approval_command"] = (
        f"wirefox approvals approve {record.id} --by <operator-name> --ttl-minutes {ttl_minutes}"
    )
    payload["approval_notice"] = (
        "Only a human operator can approve this request from the CLI. "
        "The approval is single-use and bound to the exact target and parameter set shown in the plan."
    )
    return payload


def register_tools(mcp: MCPServer) -> None:
    """Register the complete WireFox MCP tool surface."""

    # ------------------------------------------------------------------ server

    @mcp.tool(title="Server information", annotations=READ_LOCAL)
    @_guard
    async def server_info(ctx: Context) -> dict[str, Any]:
        """Return WireFox version, governance posture and integration counts."""

        app = app_context(ctx)
        specs = app.registry.specs()
        manual = sum(1 for spec in specs if spec.execution == "manual")
        return {
            "name": app.settings.app_name,
            "version": app.settings.app_version,
            "transport": app.settings.transport,
            "environment": app.registry.environment_info.model_dump(mode="json"),
            "uptime_seconds": round(time.monotonic() - app.started_monotonic, 1),
            "storage": {
                "backend": "sqlite" if app.settings.database_url.startswith("sqlite") else "postgresql",
                "graph": "neo4j+sql" if app.graph.enabled else "sql",
            },
            "governance": {
                "scope_required": app.settings.scope_required,
                "block_private_ips": app.settings.block_private_ips,
                "lab_mode": app.settings.lab_mode,
                "allow_agent_scope_creation": app.settings.allow_agent_scope_creation,
                "approval_decisions": "cli-only",
            },
            "integrations": {
                "total": len(specs),
                "executable": len(specs) - manual,
                "manual_handoff": manual,
            },
            "notice": (
                "WireFox reports only what tools actually returned. Manual integrations are never executed, "
                "and confidence is omitted unless the source provided it."
            ),
        }

    @mcp.tool(title="Health check", annotations=READ_NETWORK)
    @_guard
    async def health_check(
        ctx: Context, deep: bool = False, refresh: bool = False
    ) -> dict[str, Any]:
        """Check database, graph, emergency-stop state and integration readiness."""

        app = app_context(ctx)
        checks: dict[str, Any] = {}
        healthy = True

        started = time.perf_counter()
        try:
            await app.store.get_setting("emergency_stop")
            checks["database"] = {
                "ok": True,
                "latency_ms": round((time.perf_counter() - started) * 1000, 2),
            }
        except Exception as exc:
            healthy = False
            checks["database"] = {"ok": False, "error": redact_text(str(exc))}

        try:
            graph_ok, graph_message = await app.graph.health()
            checks["graph"] = {
                "enabled": app.graph.enabled,
                "ok": graph_ok,
                "message": graph_message,
            }
            if app.graph.enabled and not graph_ok:
                healthy = False
        except Exception as exc:
            healthy = False
            checks["graph"] = {"enabled": app.graph.enabled, "ok": False, "error": redact_text(str(exc))}

        checks["emergency_stop"] = await app.scope.emergency_stop_active()
        if checks["emergency_stop"]:
            healthy = False

        statuses = await app.registry.list_statuses(deep=deep, refresh=refresh)
        counts: dict[str, int] = {}
        for report in statuses:
            counts[report.status.value] = counts.get(report.status.value, 0) + 1
        checks["environment"] = app.registry.environment_info.model_dump(mode="json")
        checks["integrations"] = {
            "total": len(statuses),
            "counts": counts,
            "not_ready": [
                {
                    "key": item.key,
                    "status": item.status.value,
                    "reason": item.reason,
                    **(
                        {"install_instructions": item.install_instructions}
                        if item.install_instructions
                        else {}
                    ),
                }
                for item in statuses
                if item.status is not ToolState.READY
            ][:50],
        }
        checks["mcp_integrations"] = [
            {
                "key": item.key,
                "status": item.status.value,
                "enabled": item.enabled,
                "configured": item.configured,
                "reachable": item.reachable,
                "version": item.version,
                "reason": item.reason,
            }
            for item in statuses
            if item.execution == "mcp"
        ]
        return {
            "status": "ok" if healthy else "degraded",
            "checks": checks,
            "checked_at": datetime.now(UTC).isoformat(),
        }

    @mcp.tool(title="Governance status", annotations=READ_LOCAL)
    @_guard
    async def governance_status(ctx: Context) -> dict[str, Any]:
        """Show the active governance controls without changing them."""

        app = app_context(ctx)
        specs = app.registry.specs()
        return {
            "scope_required": app.settings.scope_required,
            "block_private_ips": app.settings.block_private_ips,
            "lab_mode": app.settings.lab_mode,
            "allow_agent_scope_creation": app.settings.allow_agent_scope_creation,
            "emergency_stop": await app.scope.emergency_stop_active(),
            "approval_decisions": "cli-only",
            "approval_command": "wirefox approvals approve <id> --by <operator-name>",
            "method_taxonomy": sorted(ALL_METHODS),
            "manual_only_integrations": sorted(spec.key for spec in specs if spec.execution == "manual"),
            "notes": [
                "Every network operation requires an active engagement that covers the target.",
                "Intrusive and sensitive operations require a human approval bound to target, operation and parameters.",
                "Approvals are single-use and expire.",
                "Emergency stop blocks new executions and cancels running scans.",
            ],
        }

    @mcp.tool(title="Credential configuration status", annotations=READ_LOCAL)
    @_guard
    async def credentials_status(ctx: Context) -> dict[str, Any]:
        """Report which credential names are configured. Values are never returned."""

        app = app_context(ctx)
        status = app.settings.credential_status()
        return {
            "configured": sorted(name for name, present in status.items() if present),
            "missing": sorted(name for name, present in status.items() if not present),
            "values_returned": False,
        }

    # ------------------------------------------------------------- integrations

    @mcp.tool(title="List integrations", annotations=READ_LOCAL)
    @_guard
    async def integrations_list(
        ctx: Context,
        module: str | None = None,
        execution: str | None = None,
        safety: str | None = None,
        status: str | None = None,
        deep: bool = False,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """List the integration catalogue with truthful readiness statuses.

        Filters: module (e.g. osint, dns, network, web, intel, code, cloud, dast),
        execution (cli, api, library, mcp, manual), safety (passive, active, intrusive, sensitive),
        status (READY, NOT_INSTALLED, API_KEY_REQUIRED, ...).
        """

        app = app_context(ctx)
        if status is not None and status not in {item.value for item in ToolState}:
            raise InputValidationError(
                f"unknown status filter: {status}", details={"allowed": [item.value for item in ToolState]}
            )
        statuses = await app.registry.list_statuses(deep=deep, refresh=refresh)
        items = []
        for report in statuses:
            if module and report.module != module:
                continue
            if execution and report.execution != execution:
                continue
            if safety and report.safety.value != safety:
                continue
            if status and report.status.value != status:
                continue
            spec = app.registry.spec(report.key)
            items.append(
                {
                    "key": report.key,
                    "name": report.name,
                    "module": report.module,
                    "execution": report.execution,
                    "safety": report.safety.value,
                    "verification": report.verification,
                    "status": report.status.value,
                    "reason": report.reason,
                    "binary_path": report.binary_path,
                    "resolved_path": report.resolved_path,
                    "discovery_source": report.discovery_source,
                    "version": report.version,
                    "dependencies_ok": report.dependencies_ok,
                    "missing_dependencies": report.missing_dependencies,
                    "compatible": report.compatible,
                    "compatibility_notes": report.compatibility_notes,
                    "configured": report.configured,
                    "enabled": report.enabled,
                    "reachable": report.reachable,
                    "os_supported": report.os_supported,
                    "install_instructions": report.install_instructions,
                    "custom_path_env": report.custom_path_env,
                    "implementation_stage": report.implementation_stage,
                    "operations": spec.capabilities if spec else [],
                    "required_credentials": list(spec.credentials) if spec else [],
                    "missing_credentials": report.missing_credentials,
                    "docs_url": report.docs_url,
                }
            )
        return {
            "environment": app.registry.environment_info.environment,
            "count": len(items),
            "items": items,
            "note": (
                "manual execution entries report status=MANUAL and are never run by WireFox. "
                "verification distinguishes template, fixture_tested/tested, live_tested and verified_interop."
            ),
        }

    @mcp.tool(title="Integration status", annotations=READ_LOCAL)
    @_guard
    async def integration_status(
        ctx: Context, tool: str, deep: bool = True, refresh: bool = False
    ) -> dict[str, Any]:
        """Return readiness for one integration, including resolved path, version, compatibility and OS install guidance."""

        app = app_context(ctx)
        if app.registry.spec(tool) is None:
            raise NotFoundError(f"unknown integration: {tool}", details={"available": app.registry.keys()})
        report = await app.registry.status(tool, deep=deep, refresh=refresh)
        return _dump(report)

    @mcp.tool(title="Integration readiness report", annotations=READ_LOCAL)
    @_guard
    async def integration_readiness(
        ctx: Context,
        profile: str = "all",
        deep: bool = True,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Detect host OS/distro, discover existing binaries, validate API/MCP config, and plan missing installs without installing."""

        app = app_context(ctx)
        try:
            return await app.registry.install_plan(profile=profile, deep=deep, refresh=refresh)
        except ValueError as exc:
            raise InputValidationError(str(exc)) from exc

    @mcp.tool(title="Describe integration", annotations=READ_LOCAL)
    @_guard
    async def integration_describe(ctx: Context, tool: str) -> dict[str, Any]:
        """Describe an integration's operations, safety classes and approval requirements."""

        app = app_context(ctx)
        spec = app.registry.spec(tool)
        if spec is None:
            raise NotFoundError(f"unknown integration: {tool}")
        payload: dict[str, Any] = {
            "key": spec.key,
            "name": spec.name,
            "module": spec.module,
            "description": spec.description,
            "execution": spec.execution,
            "safety": spec.safety.value,
            "verification": spec.verification,
            "environment": app.registry.environment_info.environment,
            "binary": spec.binary,
            "install_hint": spec.install_hint,
            "install_instructions": app.registry.install_instructions_for(tool),
            "custom_path_env": (
                f"WIREFOX_BINARY_{spec.key.upper()}"
                if spec.execution in {"cli", "mcp"}
                else None
            ),
            "docs_url": spec.docs_url,
            "license": spec.license,
            "os_support": list(spec.os_support),
            "required_runtime": spec.required_runtime,
            "known_limitations": spec.known_limitations,
            "target_kinds": list(spec.target_kinds),
            "required_credentials": list(spec.credentials),
            "operations": {
                name: {
                    "description": op.description,
                    "method": op.method,
                    "safety": op.safety.value,
                    "network": op.network,
                    "requires_approval": op.requires_approval,
                    "timeout_seconds": op.timeout_seconds,
                    "target_kinds": list(op.target_kinds),
                    "result_types": list(op.result_types),
                }
                for name, op in spec.operations.items()
            },
            "manual": spec.execution == "manual",
        }
        adapter = app.registry.get(tool)
        describe = getattr(adapter, "describe_details", None)
        if callable(describe):
            payload["details"] = await describe(deep=False)
        return payload

    @mcp.tool(title="Run integration", annotations=EXECUTE)
    @_guard
    async def run_integration(
        ctx: Context,
        tool: str,
        operation: str,
        target: str,
        engagement_id: str,
        params: dict[str, Any] | None = None,
        approval_id: str | None = None,
        kind_hint: TargetKindHint | None = None,
    ) -> dict[str, Any]:
        """Execute one integration operation inside authorized engagement scope.

        The pipeline validates scope, enforces approval for intrusive/sensitive
        operations, applies timeouts and rate limits, stores hash-verified
        evidence, normalizes results and writes an audit record. Manual-only
        integrations return an honest handoff failure instead of running.
        """

        app = app_context(ctx)
        hint = kind_hint or _kind_hint_for(app, tool, operation)
        result = await app.execution.execute(
            tool=tool,
            operation=operation,
            target=target,
            engagement_id=engagement_id,
            params=params or {},
            approval_id=approval_id,
            session_id=ctx.request_id,
            kind_hint=cast(Any, hint),
        )
        return _dump(result)

    # ---------------------------------------------------------------- approvals

    @mcp.tool(title="Request human approval", annotations=WRITE_LOCAL)
    @_guard
    async def approval_request(
        ctx: Context,
        engagement_id: str,
        tool: str,
        operation: str,
        target: str,
        params: dict[str, Any] | None = None,
        ttl_minutes: int = 60,
        kind_hint: TargetKindHint | None = None,
    ) -> dict[str, Any]:
        """Create a pending approval for an intrusive or sensitive operation.

        This never approves anything. A human must run the returned CLI command.
        The approval is bound to the exact target and parameter set.
        """

        app = app_context(ctx)
        hint = kind_hint or _kind_hint_for(app, tool, operation)
        return await _create_approval(
            app,
            engagement_id=engagement_id,
            tool=tool,
            operation=operation,
            target=target,
            params=params,
            ttl_minutes=ttl_minutes,
            kind_hint=hint,
        )

    @mcp.tool(title="Approval status", annotations=READ_LOCAL)
    @_guard
    async def approval_status(ctx: Context, approval_id: str) -> dict[str, Any]:
        """Read one approval record. Approval decisions remain CLI-only."""

        app = app_context(ctx)
        record = await app.approvals.get(approval_id)
        if record is None:
            raise NotFoundError(f"approval not found: {approval_id}")
        payload = _dump(record)
        payload["usable"] = record.status is ApprovalStatus.APPROVED
        return payload

    @mcp.tool(title="List approvals", annotations=READ_LOCAL)
    @_guard
    async def approvals_list(
        ctx: Context, engagement_id: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        """List approval requests, optionally for one engagement."""

        app = app_context(ctx)
        records = await app.approvals.list(engagement_id)
        return {
            "count": len(records),
            "items": [_dump(record) for record in records[: max(1, min(limit, 500))]],
            "decision_surface": "cli-only",
        }

    @mcp.tool(title="Plan intrusive validation", annotations=WRITE_LOCAL)
    @_guard
    async def exploit_validation_plan(
        ctx: Context,
        engagement_id: str,
        target: str,
        tool: str,
        operation: str,
        technique: str,
        rationale: str,
        params: dict[str, Any] | None = None,
        ttl_minutes: int = 60,
        kind_hint: TargetKindHint | None = None,
    ) -> dict[str, Any]:
        """Build a reviewable validation plan and, when executable, request approval.

        Manual-only tools produce a handoff plan with no approval because WireFox
        will never execute them. Executable tools produce a pending approval that
        only a human can grant.
        """

        app = app_context(ctx)
        spec = app.registry.spec(tool)
        if spec is None:
            raise NotFoundError(f"unknown integration: {tool}")
        op = spec.operations.get(operation)
        if op is None:
            raise NotFoundError(
                f"{spec.name} does not support operation {operation!r}",
                details={"supported_operations": sorted(spec.operations)},
            )
        if spec.execution == "manual":
            return {
                "mode": "manual_handoff",
                "approval_created": False,
                "engagement_id": engagement_id,
                "target": target,
                "tool": spec.name,
                "operation": operation,
                "technique": technique,
                "rationale": rationale[:4000],
                "safety": op.safety.value,
                "operator_steps": [
                    "Confirm the engagement covers this exact target and time window.",
                    "Run the tool manually from an approved operator workstation.",
                    "Keep raw output and record it as evidence through the report workflow.",
                    "Do not automate exploitation, credential access or persistence.",
                ],
                "docs_url": spec.docs_url,
            }
        if op.safety.value not in {"intrusive", "sensitive"} and not op.requires_approval:
            raise InputValidationError(
                f"{spec.name}/{operation} is not an intrusive or sensitive operation; "
                "call run_integration directly"
            )
        hint = kind_hint or _kind_hint_for(app, tool, operation)
        payload = await _create_approval(
            app,
            engagement_id=engagement_id,
            tool=tool,
            operation=operation,
            target=target,
            params=params,
            ttl_minutes=ttl_minutes,
            kind_hint=hint,
        )
        payload["mode"] = "executable_after_human_approval"
        payload["technique"] = technique
        payload["rationale"] = rationale[:4000]
        return payload

    # ---------------------------------------------------------------- engagement

    @mcp.tool(title="Create engagement", annotations=WRITE_LOCAL)
    @_guard
    async def engagement_create(
        ctx: Context,
        organization: str,
        domains: list[str] | None = None,
        ip_ranges: list[str] | None = None,
        excluded_domains: list[str] | None = None,
        excluded_ip_ranges: list[str] | None = None,
        allowed_methods: list[str] | None = None,
        disallowed_methods: list[str] | None = None,
        authorized_targets: dict[str, list[str]] | None = None,
        expires_in_days: int = 30,
        approval_policy: str = "manual_for_intrusive",
        max_concurrency: int = 2,
        max_rps: float = 5.0,
        window_start: str | None = None,
        window_end: str | None = None,
        allow_private_ips: bool = False,
        notes: str = "",
    ) -> dict[str, Any]:
        """Create an authorized engagement. Disabled by default for agents.

        Set WIREFOX_ALLOW_AGENT_SCOPE_CREATION=true only when the operator wants
        the model to create scopes. The CLI is the recommended path.
        """

        app = app_context(ctx)
        if not app.settings.allow_agent_scope_creation:
            raise ToolError(
                "AGENT_SCOPE_CREATION_DISABLED: create engagements from the operator CLI: "
                "wirefox engagement create ... (or set WIREFOX_ALLOW_AGENT_SCOPE_CREATION=true)"
            )
        engagement = await create_engagement(
            app.store,
            organization=organization,
            domains=domains,
            ip_ranges=ip_ranges,
            excluded_domains=excluded_domains,
            excluded_ip_ranges=excluded_ip_ranges,
            allowed_methods=allowed_methods,
            disallowed_methods=disallowed_methods,
            authorized_targets=authorized_targets,
            expires_in_days=expires_in_days,
            approval_policy=approval_policy,
            max_concurrency=max_concurrency,
            max_rps=max_rps,
            window_start=_parse_datetime(window_start),
            window_end=_parse_datetime(window_end),
            allow_private_ips=allow_private_ips,
            notes=notes,
        )
        await app.audit.record(
            tool="engagement",
            operation="create",
            engagement_id=engagement.id,
            target=organization,
            params={
                "domains": engagement.domains,
                "ip_ranges": engagement.ip_ranges,
                "authorized_targets": engagement.authorized_targets,
            },
            session_id=ctx.request_id,
            scope_allowed=True,
            scope_reason="engagement created",
        )
        return engagement_summary(engagement)

    @mcp.tool(title="List engagements", annotations=READ_LOCAL)
    @_guard
    async def engagement_list(ctx: Context, active_only: bool = False) -> dict[str, Any]:
        """List authorized engagements."""

        app = app_context(ctx)
        engagements = await app.store.list_engagements(active_only=active_only)
        return {
            "count": len(engagements),
            "items": [engagement_summary(item) for item in engagements],
        }

    @mcp.tool(title="Get engagement", annotations=READ_LOCAL)
    @_guard
    async def engagement_get(ctx: Context, engagement_id: str) -> dict[str, Any]:
        """Read one engagement plus record counts."""

        app = app_context(ctx)
        engagement = await app.store.get_engagement(engagement_id)
        if engagement is None:
            raise NotFoundError(f"engagement not found: {engagement_id}")
        scans = await app.store.list_scans(engagement_id, limit=500)
        findings = await app.store.list_findings(engagement_id, limit=2000)
        assets = await app.store.list_assets(engagement_id)
        return {
            **engagement_summary(engagement),
            "counts": {
                "scans": len(scans),
                "findings": len(findings),
                "assets": len(assets),
            },
        }

    @mcp.tool(title="Close engagement", annotations=WRITE_LOCAL)
    @_guard
    async def engagement_close(ctx: Context, engagement_id: str, confirm: bool = False) -> dict[str, Any]:
        """Close an engagement so no further operations are authorized.

        Disabled for agents unless WIREFOX_ALLOW_AGENT_SCOPE_CREATION is enabled,
        and always requires confirm=true.
        """

        app = app_context(ctx)
        if not app.settings.allow_agent_scope_creation:
            raise ToolError(
                "AGENT_SCOPE_CLOSE_DISABLED: close engagements from the operator CLI: "
                "wirefox engagement close <id>"
            )
        if not confirm:
            raise InputValidationError("confirm=true is required to close an engagement")
        closed = await close_engagement(app.store, engagement_id)
        await app.audit.record(
            tool="engagement",
            operation="close",
            engagement_id=engagement_id,
            target=None,
            params={},
            session_id=ctx.request_id,
            scope_allowed=True,
            scope_reason="engagement closed by agent under explicit configuration",
        )
        return {"engagement_id": engagement_id, "closed": closed}

    @mcp.tool(title="Check scope", annotations=READ_NETWORK)
    @_guard
    async def scope_check(
        ctx: Context,
        engagement_id: str,
        target: str,
        method: str = "passive_osint",
        network: bool = True,
        resolve: bool = False,
        kind_hint: TargetKindHint | None = None,
    ) -> dict[str, Any]:
        """Evaluate whether a target and method are authorized, without executing."""

        app = app_context(ctx)
        if method not in ALL_METHODS:
            raise InputValidationError(
                f"unknown testing method: {method}", details={"allowed": sorted(ALL_METHODS)}
            )
        decision = await app.scope.validate(
            engagement_id,
            target,
            method,
            network=network,
            resolve=resolve,
            kind_hint=cast(Any, kind_hint),
        )
        return _dump(decision)

    # ------------------------------------------------------------------ findings

    @mcp.tool(title="List findings", annotations=READ_LOCAL)
    @_guard
    async def findings_list(
        ctx: Context, engagement_id: str, severity: str | None = None, limit: int = 200
    ) -> dict[str, Any]:
        """List normalized findings, optionally filtered by severity."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        findings = await app.store.list_findings(
            engagement_id, severity=severity, limit=max(1, min(limit, 2000))
        )
        return {"count": len(findings), "items": [_dump(item) for item in findings]}

    @mcp.tool(title="Get finding", annotations=READ_LOCAL)
    @_guard
    async def finding_get(ctx: Context, finding_id: str) -> dict[str, Any]:
        """Read one finding and verify any referenced evidence."""

        app = app_context(ctx)
        finding = await app.store.get_finding(finding_id)
        if finding is None:
            raise NotFoundError(f"finding not found: {finding_id}")
        evidence = []
        for evidence_id in finding.evidence_ids:
            ref = await app.store.get_evidence(evidence_id)
            if ref is None:
                evidence.append({"id": evidence_id, "present": False})
                continue
            evidence.append(
                {
                    "id": ref.id,
                    "kind": ref.kind,
                    "sha256": ref.sha256,
                    "size": ref.size,
                    "verified": await app.evidence.verify(ref),
                }
            )
        return {**_dump(finding), "evidence_checks": evidence}

    # --------------------------------------------------------------------- scans

    @mcp.tool(title="List scans", annotations=READ_LOCAL)
    @_guard
    async def scans_list(ctx: Context, engagement_id: str, limit: int = 100) -> dict[str, Any]:
        """List scan records for an engagement."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        scans = await app.store.list_scans(engagement_id, limit=max(1, min(limit, 500)))
        return {"count": len(scans), "items": [_dump(item) for item in scans]}

    @mcp.tool(title="Get scan", annotations=READ_LOCAL)
    @_guard
    async def scan_get(ctx: Context, scan_id: str) -> dict[str, Any]:
        """Read one scan record."""

        app = app_context(ctx)
        scan = await app.store.get_scan(scan_id)
        if scan is None:
            raise NotFoundError(f"scan not found: {scan_id}")
        return _dump(scan)

    @mcp.tool(title="Cancel scan", annotations=WRITE_LOCAL)
    @_guard
    async def scan_cancel(ctx: Context, scan_id: str) -> dict[str, Any]:
        """Cancel a running scan or workflow-owned process."""

        app = app_context(ctx)
        scan = await app.store.get_scan(scan_id)
        if scan is None:
            raise NotFoundError(f"scan not found: {scan_id}")
        cancelled = await app.execution.cancel_scan(scan_id)
        await app.audit.record(
            tool=scan.tool,
            operation="cancel",
            engagement_id=scan.engagement_id,
            target=scan.target,
            params={},
            session_id=ctx.request_id,
            scope_allowed=True,
            scope_reason="operator cancellation",
        )
        return {"scan_id": scan_id, "cancelled": cancelled}

    # -------------------------------------------------------------------- assets

    @mcp.tool(title="List assets", annotations=READ_LOCAL)
    @_guard
    async def assets_list(
        ctx: Context, engagement_id: str, asset_type: str | None = None
    ) -> dict[str, Any]:
        """List normalized assets for an engagement."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        assets = await app.store.list_assets(engagement_id, asset_type=asset_type)
        return {"count": len(assets), "items": [_dump(item) for item in assets]}

    @mcp.tool(title="Get asset", annotations=READ_LOCAL)
    @_guard
    async def asset_get(ctx: Context, engagement_id: str, key: str) -> dict[str, Any]:
        """Read one asset by its normalized key."""

        app = app_context(ctx)
        asset = await app.store.get_asset(engagement_id, key)
        if asset is None:
            raise NotFoundError(f"asset not found: {key}")
        return _dump(asset)

    @mcp.tool(title="List relationships", annotations=READ_LOCAL)
    @_guard
    async def relations_list(ctx: Context, engagement_id: str) -> dict[str, Any]:
        """List asset relationships discovered by scans."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        relations = await app.store.list_relations(engagement_id)
        return {"count": len(relations), "items": [_dump(item) for item in relations]}

    @mcp.tool(title="Attack paths", annotations=READ_LOCAL)
    @_guard
    async def attack_paths(ctx: Context, engagement_id: str, limit: int = 50) -> dict[str, Any]:
        """Return graph-derived relationship paths from the Neo4j mirror.

        When Neo4j is not configured this reports that SQL is authoritative and
        returns an empty path list rather than inventing graph results.
        """

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        if not app.graph.enabled:
            return {
                "count": 0,
                "items": [],
                "graph_enabled": False,
                "note": (
                    "Neo4j is not configured. SQL asset and relationship records remain authoritative; "
                    "use assets_list and relations_list."
                ),
            }
        try:
            paths = await app.graph.attack_paths(engagement_id, limit=max(1, min(limit, 200)))
        except ConfigurationError as exc:
            return {
                "count": 0,
                "items": [],
                "graph_enabled": True,
                "note": f"Neo4j is configured but unavailable: {exc.message}",
            }
        return {
            "count": len(paths),
            "items": paths,
            "graph_enabled": app.graph.enabled,
            "note": "SQL asset and relationship records remain authoritative.",
        }

    @mcp.tool(title="Graph topology", annotations=READ_LOCAL)
    @_guard
    async def graph_topology(ctx: Context, engagement_id: str) -> dict[str, Any]:
        """Return the graph topology projection for an engagement."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        if not app.graph.enabled:
            return {
                "nodes": [],
                "edges": [],
                "graph_enabled": False,
                "note": (
                    "Neo4j is not configured. SQL asset and relationship records remain authoritative; "
                    "use assets_list and relations_list."
                ),
            }
        try:
            topology = await app.graph.topology(engagement_id)
        except ConfigurationError as exc:
            return {
                "nodes": [],
                "edges": [],
                "graph_enabled": True,
                "note": f"Neo4j is configured but unavailable: {exc.message}",
            }
        return {**topology, "graph_enabled": True}

    # ------------------------------------------------------------------ evidence

    @mcp.tool(title="List evidence", annotations=READ_LOCAL)
    @_guard
    async def evidence_list(ctx: Context, engagement_id: str, limit: int = 200) -> dict[str, Any]:
        """List hash-verified evidence references."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        items = await app.store.list_evidence(engagement_id, limit=max(1, min(limit, 1000)))
        return {"count": len(items), "items": [_dump(item) for item in items]}

    @mcp.tool(title="Get evidence metadata", annotations=READ_LOCAL)
    @_guard
    async def evidence_get(ctx: Context, evidence_id: str) -> dict[str, Any]:
        """Read evidence metadata and verify the stored hash."""

        app = app_context(ctx)
        ref = await app.store.get_evidence(evidence_id)
        if ref is None:
            raise NotFoundError(f"evidence not found: {evidence_id}")
        return {**_dump(ref), "verified": await app.evidence.verify(ref)}

    @mcp.tool(title="Verify evidence hash", annotations=READ_LOCAL)
    @_guard
    async def evidence_verify(ctx: Context, evidence_id: str) -> dict[str, Any]:
        """Recompute the SHA-256 of stored evidence and compare it with the record."""

        app = app_context(ctx)
        ref = await app.store.get_evidence(evidence_id)
        if ref is None:
            raise NotFoundError(f"evidence not found: {evidence_id}")
        return {
            "evidence_id": ref.id,
            "expected_sha256": ref.sha256,
            "verified": await app.evidence.verify(ref),
        }

    # ------------------------------------------------------------------- reports

    @mcp.tool(title="Generate report", annotations=WRITE_LOCAL)
    @_guard
    async def report_generate(
        ctx: Context,
        engagement_id: str,
        report_format: Literal["markdown", "json"] = "markdown",
        title: str | None = None,
        include_evidence: bool = True,
        include_audit: bool = True,
    ) -> dict[str, Any]:
        """Generate a Markdown or JSON report from persisted engagement data."""

        app = app_context(ctx)
        return await app.reports.generate(
            engagement_id=engagement_id,
            fmt=report_format,
            title=title,
            include_evidence=include_evidence,
            include_audit=include_audit,
        )

    @mcp.tool(title="List reports", annotations=READ_LOCAL)
    @_guard
    async def reports_list(ctx: Context, engagement_id: str) -> dict[str, Any]:
        """List reports generated for an engagement."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        items = await app.store.list_reports(engagement_id)
        return {"count": len(items), "items": items}

    # ----------------------------------------------------------------- workflows

    @mcp.tool(title="List workflow definitions", annotations=READ_LOCAL)
    @_guard
    async def workflow_definitions(ctx: Context) -> dict[str, Any]:
        """List built-in workflow definitions and their steps."""

        app = app_context(ctx)
        return {"items": app.workflows.definitions()}

    @mcp.tool(title="Start workflow", annotations=EXECUTE)
    @_guard
    async def workflow_start(
        ctx: Context,
        engagement_id: str,
        name: str,
        target: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Start a built-in workflow. Intrusive steps pause for human approval."""

        app = app_context(ctx)
        run = await app.workflows.start(
            engagement_id=engagement_id,
            name=name,
            target=target,
            params=params or {},
            session_id=ctx.request_id,
        )
        return _dump(run)

    @mcp.tool(title="Workflow status", annotations=READ_LOCAL)
    @_guard
    async def workflow_status(ctx: Context, workflow_id: str) -> dict[str, Any]:
        """Read workflow progress, including pending approval IDs."""

        app = app_context(ctx)
        return _dump(await app.workflows.status(workflow_id))

    @mcp.tool(title="List workflows", annotations=READ_LOCAL)
    @_guard
    async def workflow_list(ctx: Context, engagement_id: str, limit: int = 50) -> dict[str, Any]:
        """List workflows for an engagement."""

        app = app_context(ctx)
        await app.store.require_engagement(engagement_id)
        runs = await app.store.list_workflows(engagement_id, limit=max(1, min(limit, 200)))
        return {"count": len(runs), "items": [_dump(item) for item in runs]}

    @mcp.tool(title="Resume workflow", annotations=EXECUTE)
    @_guard
    async def workflow_resume(ctx: Context, workflow_id: str, approval_id: str | None = None) -> dict[str, Any]:
        """Resume a workflow waiting for an approval that a human already granted."""

        app = app_context(ctx)
        return _dump(await app.workflows.resume(workflow_id, approval_id=approval_id))

    @mcp.tool(title="Cancel workflow", annotations=WRITE_LOCAL)
    @_guard
    async def workflow_cancel(ctx: Context, workflow_id: str) -> dict[str, Any]:
        """Cancel a workflow and any running scan it owns."""

        app = app_context(ctx)
        return _dump(await app.workflows.cancel(workflow_id))

    # ------------------------------------------------------------------ controls

    @mcp.tool(title="Emergency stop", annotations=WRITE_LOCAL)
    @_guard
    async def emergency_stop(ctx: Context, reason: str) -> dict[str, Any]:
        """Activate emergency stop and cancel every running scan.

        Clearing the stop is intentionally CLI-only: `wirefox emergency-stop --clear`.
        """

        app = app_context(ctx)
        cancelled = await app.execution.emergency_stop()
        await app.audit.record(
            tool="governance",
            operation="emergency_stop",
            engagement_id=None,
            target=None,
            params={"reason": reason[:1000]},
            session_id=ctx.request_id,
            scope_allowed=True,
            scope_reason="operator emergency stop",
        )
        return {
            "emergency_stop": True,
            "cancelled_scans": cancelled,
            "reason": reason[:1000],
            "clear_command": "wirefox emergency-stop --clear --by <operator-name>",
        }

    @mcp.tool(title="Audit trail", annotations=READ_LOCAL)
    @_guard
    async def audit_list(
        ctx: Context, engagement_id: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        """Read append-only audit records with redacted parameters."""

        app = app_context(ctx)
        records = await app.store.list_audit(
            engagement_id, limit=max(1, min(limit, 1000))
        )
        return {"count": len(records), "items": [_dump(item) for item in records]}
