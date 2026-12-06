"""Operator CLI.

This is the only surface that can create scopes and decide approvals. The MCP
server cannot call these commands, so an agent cannot approve its own actions.
"""

from __future__ import annotations

import asyncio
import functools
import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any, Literal, cast

import typer

from wirefox.core.config import get_settings
from wirefox.core.engagement import close_engagement, create_engagement, engagement_summary
from wirefox.core.errors import WireFoxError
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.schemas.common import ApprovalStatus
from wirefox.server.app import create_server
from wirefox.server.context import AppContext, create_app_context
from wirefox.server.http import run_http
from wirefox.utils.logging import configure_logging

app = typer.Typer(
    name="wirefox",
    help="WireFox MCP operator CLI. Scope creation and approval decisions live here.",
    no_args_is_help=True,
)
engagement_app = typer.Typer(help="Create, inspect and close authorized engagements.", no_args_is_help=True)
approvals_app = typer.Typer(help="Review and decide approval requests.", no_args_is_help=True)
tools_app = typer.Typer(help="Inspect integration readiness.", no_args_is_help=True)
report_app = typer.Typer(help="Generate reports from persisted engagement data.", no_args_is_help=True)
db_app = typer.Typer(help="Database maintenance.", no_args_is_help=True)
audit_app = typer.Typer(help="Read the audit trail.", no_args_is_help=True)

app.add_typer(engagement_app, name="engagement")
app.add_typer(approvals_app, name="approvals")
app.add_typer(tools_app, name="tools")
app.add_typer(report_app, name="report")
app.add_typer(db_app, name="db")
app.add_typer(audit_app, name="audit")


def _print(payload: Any) -> None:
    typer.echo(json.dumps(payload, indent=2, default=str))


def _guard(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except WireFoxError as exc:
            typer.secho(f"error [{exc.code}]: {redact_text(exc.message)}", fg=typer.colors.RED, err=True)
            if exc.details:
                typer.secho(json.dumps(redact_value(exc.details), indent=2, default=str), err=True)
            raise typer.Exit(code=1) from exc

    return wrapper


@asynccontextmanager
async def _context() -> AsyncIterator[AppContext]:
    settings = get_settings()
    configure_logging(settings)
    context = await create_app_context(settings)
    try:
        yield context
    finally:
        await context.close()


@app.command()
@_guard
def serve(
    transport: str | None = typer.Option(
        None, "--transport", help="Override transport: stdio or streamable-http."
    ),
    host: str | None = typer.Option(None, "--host", help="HTTP bind host."),
    port: int | None = typer.Option(None, "--port", help="HTTP bind port."),
) -> None:
    """Start the MCP server (STDIO by default)."""

    settings = get_settings()
    if transport:
        if transport not in {"stdio", "streamable-http"}:
            typer.secho("error: transport must be stdio or streamable-http", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)
        settings.transport = cast(Literal["stdio", "streamable-http"], transport)
    if host:
        settings.mcp_http_host = host
    if port:
        settings.mcp_http_port = port
    server = create_server()
    if settings.transport == "stdio":
        asyncio.run(server.run_stdio_async())
    else:
        asyncio.run(run_http(settings))


@app.command()
@_guard
def doctor(
    deep: bool = typer.Option(True, "--deep/--no-deep", help="Run non-destructive version/compatibility probes."),
    refresh: bool = typer.Option(False, "--refresh", help="Bypass cached readiness status."),
) -> None:
    """Check storage, graph, host environment and integration readiness without installing or scanning."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            checks: dict[str, Any] = {}
            checks["environment"] = ctx.registry.environment_info.model_dump(mode="json")
            try:
                await ctx.store.get_setting("emergency_stop")
                checks["database"] = {"ok": True}
            except Exception as exc:
                checks["database"] = {"ok": False, "error": str(exc)}
            graph_ok, graph_message = await ctx.graph.health()
            checks["graph"] = {"enabled": ctx.graph.enabled, "ok": graph_ok, "message": graph_message}
            checks["emergency_stop"] = await ctx.scope.emergency_stop_active()
            statuses = await ctx.registry.list_statuses(deep=deep, refresh=refresh)
            counts: dict[str, int] = {}
            for item in statuses:
                counts[item.status.value] = counts.get(item.status.value, 0) + 1
            checks["integrations"] = {"total": len(statuses), "deep_checked": deep, "counts": counts}
            checks["ready_binaries"] = [
                {
                    "key": item.key,
                    "binary_path": item.binary_path,
                    "resolved_path": item.resolved_path,
                    "discovery_source": item.discovery_source,
                    "version": item.version,
                }
                for item in statuses
                if item.execution == "cli" and item.status.value == "READY"
            ]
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
            burp = next((item for item in statuses if item.key == "burp_suite"), None)
            if burp is not None:
                checks["burp_suite"] = {
                    "enabled": ctx.settings.burp_suite_enabled,
                    "configured": burp.configured,
                    "reachable": burp.reachable,
                    "status": burp.status.value,
                    "reason": burp.reason,
                    "transport": ctx.settings.burp_suite_transport,
                }
            checks["not_ready"] = [
                {
                    "key": item.key,
                    "execution": item.execution,
                    "status": item.status.value,
                    "reason": item.reason,
                    **(
                        {"install_instructions": item.install_instructions}
                        if item.install_instructions
                        else {}
                    ),
                    **(
                        {"missing_credentials": item.missing_credentials}
                        if item.missing_credentials
                        else {}
                    ),
                    **(
                        {"missing_dependencies": item.missing_dependencies}
                        if item.missing_dependencies
                        else {}
                    ),
                }
                for item in statuses
                if item.status.value != "READY"
            ]
            return checks

    payload = asyncio.run(run())
    _print(payload)
    if not payload["database"]["ok"]:
        raise typer.Exit(code=1)


@app.command()
def version() -> None:
    """Print the WireFox version."""

    settings = get_settings()
    typer.echo(f"{settings.app_name} {settings.app_version}")


@app.command("config")
@_guard
def config_show() -> None:
    """Print effective configuration with secrets redacted."""

    _print(get_settings().redacted())


# --------------------------------------------------------------------- engagement


@engagement_app.command("create")
@_guard
def engagement_create(
    organization: str = typer.Option(..., "--org", help="Client or organization name."),
    domain: list[str] = typer.Option([], "--domain", "-d", help="Authorized domain. Repeatable."),
    ip_range: list[str] = typer.Option([], "--ip-range", "-i", help="Authorized CIDR. Repeatable."),
    exclude_domain: list[str] = typer.Option([], "--exclude-domain", help="Excluded domain. Repeatable."),
    exclude_ip_range: list[str] = typer.Option([], "--exclude-ip-range", help="Excluded CIDR. Repeatable."),
    allow_method: list[str] = typer.Option([], "--allow-method", help="Allowed testing method. Repeatable."),
    deny_method: list[str] = typer.Option([], "--deny-method", help="Disallowed testing method. Repeatable."),
    authorize: list[str] = typer.Option(
        [],
        "--authorize",
        help=(
            "Authorize a non-network target as kind:value, for example "
            "path:/workspace/app or repository:github.com/acme/app. Repeatable."
        ),
    ),
    days: int = typer.Option(30, "--days", min=1, max=365, help="Authorization lifetime in days."),
    policy: str = typer.Option(
        "manual_for_intrusive",
        "--policy",
        help="manual_for_intrusive, manual_for_active or manual_for_all.",
    ),
    max_concurrency: int = typer.Option(2, "--max-concurrency", min=1, max=32),
    max_rps: float = typer.Option(5.0, "--max-rps", min=0.1, max=1000.0),
    window_start: str | None = typer.Option(None, "--window-start", help="ISO-8601 start of testing window."),
    window_end: str | None = typer.Option(None, "--window-end", help="ISO-8601 end of testing window."),
    allow_private_ips: bool = typer.Option(False, "--allow-private-ips", help="Allow RFC1918 targets."),
    notes: str = typer.Option("", "--notes"),
) -> None:
    """Create an authorized engagement. Written authorization remains the operator's duty."""

    from datetime import UTC, datetime

    def parse(value: str | None) -> datetime | None:
        if not value:
            return None
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    authorized_targets: dict[str, list[str]] = {}
    for entry in authorize:
        kind, separator, value = entry.partition(":")
        if not separator or not kind.strip() or not value.strip():
            raise typer.BadParameter(
                f"invalid --authorize value {entry!r}; expected kind:value", param_hint="--authorize"
            )
        authorized_targets.setdefault(kind.strip().lower(), []).append(value.strip())

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            engagement = await create_engagement(
                ctx.store,
                organization=organization,
                domains=domain,
                ip_ranges=ip_range,
                excluded_domains=exclude_domain,
                excluded_ip_ranges=exclude_ip_range,
                allowed_methods=allow_method,
                disallowed_methods=deny_method,
                authorized_targets=authorized_targets or None,
                expires_in_days=days,
                approval_policy=policy,
                max_concurrency=max_concurrency,
                max_rps=max_rps,
                window_start=parse(window_start),
                window_end=parse(window_end),
                allow_private_ips=allow_private_ips,
                notes=notes,
            )
            await ctx.audit.record(
                tool="engagement",
                operation="create",
                engagement_id=engagement.id,
                target=organization,
                params={
                    "domains": engagement.domains,
                    "ip_ranges": engagement.ip_ranges,
                    "authorized_targets": engagement.authorized_targets,
                },
                session_id="cli",
                scope_allowed=True,
                scope_reason="engagement created from operator CLI",
            )
            return engagement_summary(engagement)

    _print(asyncio.run(run()))


@engagement_app.command("list")
@_guard
def engagement_list(active_only: bool = typer.Option(False, "--active-only")) -> None:
    """List engagements."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            items = await ctx.store.list_engagements(active_only=active_only)
            return {"count": len(items), "items": [engagement_summary(item) for item in items]}

    _print(asyncio.run(run()))


@engagement_app.command("show")
@_guard
def engagement_show(engagement_id: str = typer.Argument(...)) -> None:
    """Show one engagement and record counts."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            engagement = await ctx.store.get_engagement(engagement_id)
            if engagement is None:
                raise WireFoxError(f"engagement not found: {engagement_id}")
            scans = await ctx.store.list_scans(engagement_id, limit=500)
            findings = await ctx.store.list_findings(engagement_id, limit=2000)
            assets = await ctx.store.list_assets(engagement_id)
            return {
                **engagement_summary(engagement),
                "counts": {"scans": len(scans), "findings": len(findings), "assets": len(assets)},
            }

    _print(asyncio.run(run()))


@engagement_app.command("close")
@_guard
def engagement_close(
    engagement_id: str = typer.Argument(...),
    yes: bool = typer.Option(False, "--yes", help="Confirm closure."),
) -> None:
    """Close an engagement so no further operations are authorized."""

    if not yes:
        typer.secho("refusing to close without --yes", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            closed = await close_engagement(ctx.store, engagement_id)
            await ctx.audit.record(
                tool="engagement",
                operation="close",
                engagement_id=engagement_id,
                target=None,
                params={},
                session_id="cli",
                scope_allowed=True,
                scope_reason="engagement closed from operator CLI",
            )
            return {"engagement_id": engagement_id, "closed": closed}

    _print(asyncio.run(run()))


# ---------------------------------------------------------------------- approvals


@approvals_app.command("list")
@_guard
def approvals_list(
    engagement_id: str | None = typer.Option(None, "--engagement"),
    limit: int = typer.Option(100, "--limit", min=1, max=1000),
) -> None:
    """List approval requests and their status."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            records = await ctx.approvals.list(engagement_id)
            return {
                "count": len(records),
                "items": [record.model_dump(mode="json") for record in records[:limit]],
            }

    _print(asyncio.run(run()))


@approvals_app.command("approve")
@_guard
def approvals_approve(
    approval_id: str = typer.Argument(...),
    by: str = typer.Option(..., "--by", help="Human approver identity."),
    ttl_minutes: int = typer.Option(60, "--ttl-minutes", min=1, max=1440),
) -> None:
    """Approve one pending request. The approval is single-use and expires."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            record = await ctx.approvals.approve(approval_id, by, ttl_minutes=ttl_minutes)
            await ctx.audit.record(
                tool="approval",
                operation="approve",
                engagement_id=record.engagement_id,
                target=record.target,
                params={"approval_id": record.id, "approver": record.approved_by},
                session_id="cli",
                scope_allowed=True,
                scope_reason="human approval from operator CLI",
                approval_id=record.id,
            )
            return record.model_dump(mode="json")

    _print(asyncio.run(run()))


@approvals_app.command("reject")
@_guard
def approvals_reject(
    approval_id: str = typer.Argument(...),
    by: str = typer.Option(..., "--by", help="Human reviewer identity."),
    reason: str = typer.Option(..., "--reason", help="Reason for rejection."),
) -> None:
    """Reject one pending request."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            record = await ctx.approvals.reject(approval_id, by, reason)
            await ctx.audit.record(
                tool="approval",
                operation="reject",
                engagement_id=record.engagement_id,
                target=record.target,
                params={"approval_id": record.id, "reason": reason[:500]},
                session_id="cli",
                scope_allowed=True,
                scope_reason="human rejection from operator CLI",
                approval_id=record.id,
            )
            return record.model_dump(mode="json")

    _print(asyncio.run(run()))


# -------------------------------------------------------------------------- tools


@tools_app.command("list")
@_guard
def tools_list(
    module: str | None = typer.Option(None, "--module"),
    execution: str | None = typer.Option(None, "--execution"),
    status: str | None = typer.Option(None, "--status"),
    deep: bool = typer.Option(True, "--deep/--no-deep"),
    refresh: bool = typer.Option(False, "--refresh"),
) -> None:
    """List integrations with readiness."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            reports = await ctx.registry.list_statuses(deep=deep, refresh=refresh)
            items = [
                {
                    "key": item.key,
                    "name": item.name,
                    "module": item.module,
                    "execution": item.execution,
                    "safety": item.safety.value,
                    "verification": item.verification,
                    "status": item.status.value,
                    "reason": item.reason,
                    "binary_path": item.binary_path,
                    "resolved_path": item.resolved_path,
                    "discovery_source": item.discovery_source,
                    "version": item.version,
                    "dependencies_ok": item.dependencies_ok,
                    "missing_dependencies": item.missing_dependencies,
                    "compatible": item.compatible,
                    "configured": item.configured,
                    "enabled": item.enabled,
                    "reachable": item.reachable,
                    "os_supported": item.os_supported,
                    "install_instructions": item.install_instructions,
                    "custom_path_env": item.custom_path_env,
                }
                for item in reports
                if (not module or item.module == module)
                and (not execution or item.execution == execution)
                and (not status or item.status.value == status)
            ]
            return {
                "environment": ctx.registry.environment_info.environment,
                "count": len(items),
                "items": items,
            }

    _print(asyncio.run(run()))


@tools_app.command("status")
@_guard
def tools_status(
    key: str = typer.Argument(...),
    deep: bool = typer.Option(True, "--deep/--no-deep"),
    refresh: bool = typer.Option(False, "--refresh"),
) -> None:
    """Show one integration's readiness and OS-specific install guidance if missing."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            if ctx.registry.spec(key) is None:
                raise WireFoxError(f"unknown integration: {key}")
            report = await ctx.registry.status(key, deep=deep, refresh=refresh)
            return report.model_dump(mode="json")

    _print(asyncio.run(run()))


@tools_app.command("discover")
@_guard
def tools_discover(
    profile: str | None = typer.Option(None, "--profile", help="Optional tool profile: minimal, recon, web, code, cloud, net, all."),
    deep: bool = typer.Option(True, "--deep/--no-deep"),
    refresh: bool = typer.Option(False, "--refresh"),
) -> None:
    """Detect host environment and audit installed binaries, API keys and MCP readiness."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            return await ctx.registry.readiness_summary(profile=profile, deep=deep, refresh=refresh)

    _print(asyncio.run(run()))


@tools_app.command("install-plan")
@_guard
def tools_install_plan(
    profile: str = typer.Option("all", "--profile", help="Tool profile: minimal, recon, web, code, cloud, net, all."),
    deep: bool = typer.Option(True, "--deep/--no-deep"),
    refresh: bool = typer.Option(False, "--refresh"),
) -> None:
    """Generate a non-mutating install plan for genuinely missing tools only (never auto-installs)."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            return await ctx.registry.install_plan(profile=profile, deep=deep, refresh=refresh)

    _print(asyncio.run(run()))


@tools_app.command("describe")
@_guard
def tools_describe(
    key: str = typer.Argument(...),
    deep: bool = typer.Option(False, "--deep"),
) -> None:
    """Show integration metadata, operations and adapter-specific details."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            spec = ctx.registry.spec(key)
            if spec is None:
                raise WireFoxError(f"unknown integration: {key}")
            adapter = ctx.registry.get(key)
            payload: dict[str, Any] = {
                "key": spec.key,
                "name": spec.name,
                "module": spec.module,
                "description": spec.description,
                "execution": spec.execution,
                "safety": spec.safety.value,
                "verification": spec.verification,
                "environment": ctx.registry.environment_info.environment,
                "os_support": list(spec.os_support),
                "required_runtime": spec.required_runtime,
                "custom_path_env": (
                    f"WIREFOX_BINARY_{spec.key.upper()}"
                    if spec.execution in {"cli", "mcp"}
                    else None
                ),
                "target_kinds": list(spec.target_kinds),
                "install_hint": spec.install_hint,
                "install_instructions": ctx.registry.install_instructions_for(key),
                "docs_url": spec.docs_url,
                "license": spec.license,
                "operations": {
                    name: {
                        "description": operation.description,
                        "method": operation.method,
                        "safety": operation.safety.value,
                        "network": operation.network,
                        "requires_approval": operation.requires_approval,
                        "result_types": list(operation.result_types),
                    }
                    for name, operation in sorted(spec.operations.items())
                },
            }
            describe = getattr(adapter, "describe_details", None)
            if callable(describe):
                payload["details"] = await describe(deep=deep)
            return payload

    _print(asyncio.run(run()))


# ------------------------------------------------------------------------ reports


@report_app.command("generate")
@_guard
def report_generate(
    engagement_id: str = typer.Argument(...),
    report_format: str = typer.Option("markdown", "--format", help="markdown or json"),
    title: str | None = typer.Option(None, "--title"),
    include_evidence: bool = typer.Option(True, "--evidence/--no-evidence"),
    include_audit: bool = typer.Option(True, "--audit/--no-audit"),
) -> None:
    """Generate a report and print its path."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            return await ctx.reports.generate(
                engagement_id=engagement_id,
                fmt=report_format,
                title=title,
                include_evidence=include_evidence,
                include_audit=include_audit,
            )

    _print(asyncio.run(run()))


@report_app.command("list")
@_guard
def report_list(engagement_id: str = typer.Argument(...)) -> None:
    """List generated reports."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            await ctx.store.require_engagement(engagement_id)
            items = await ctx.store.list_reports(engagement_id)
            return {"count": len(items), "items": items}

    _print(asyncio.run(run()))


# --------------------------------------------------------------------------- audit


@audit_app.command("list")
@_guard
def audit_list(
    engagement_id: str | None = typer.Option(None, "--engagement"),
    limit: int = typer.Option(100, "--limit", min=1, max=1000),
) -> None:
    """Read append-only audit records with redacted parameters."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            records = await ctx.store.list_audit(engagement_id, limit=limit)
            return {
                "count": len(records),
                "items": [record.model_dump(mode="json") for record in records],
            }

    _print(asyncio.run(run()))


# --------------------------------------------------------------------------- db


@db_app.command("init")
@_guard
def db_init() -> None:
    """Create database tables and required directories."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            return {
                "initialized": True,
                "backend": "sqlite" if ctx.settings.database_url.startswith("sqlite") else "postgresql",
                "data_dir": str(ctx.settings.data_dir),
            }

    _print(asyncio.run(run()))


# ------------------------------------------------------------------------ control


@app.command("emergency-stop")
@_guard
def emergency_stop(
    clear: bool = typer.Option(False, "--clear", help="Clear the stop. Activation is the safe default."),
    by: str | None = typer.Option(None, "--by", help="Operator identity (required with --clear)."),
    reason: str = typer.Option("operator emergency stop", "--reason"),
) -> None:
    """Activate emergency stop, or clear it with an explicit operator identity."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            if clear:
                if not by:
                    raise WireFoxError("--by is required to clear an emergency stop")
                await ctx.execution.clear_emergency_stop()
                active = False
                cancelled = 0
            else:
                cancelled = await ctx.execution.emergency_stop()
                active = True
            await ctx.audit.record(
                tool="governance",
                operation="emergency_stop_clear" if clear else "emergency_stop",
                engagement_id=None,
                target=None,
                params={"by": by, "reason": reason[:500]},
                session_id="cli",
                scope_allowed=True,
                scope_reason="operator CLI",
            )
            return {"emergency_stop": active, "cancelled_scans": cancelled}

    _print(asyncio.run(run()))


@app.command("approvals-pending")
@_guard
def approvals_pending() -> None:
    """Shortcut: list only pending approvals."""

    async def run() -> dict[str, Any]:
        async with _context() as ctx:
            records = [
                item for item in await ctx.approvals.list() if item.status is ApprovalStatus.PENDING
            ]
            return {
                "count": len(records),
                "items": [record.model_dump(mode="json") for record in records],
            }

    _print(asyncio.run(run()))
