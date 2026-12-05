"""Server application context and lifespan wiring."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings, get_settings
from wirefox.core.evidence import EvidenceStore
from wirefox.core.execution import ExecutionService
from wirefox.core.process_manager import ProcessManager
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.reports import ReportService
from wirefox.core.scope import ScopeEngine
from wirefox.core.workflows import WorkflowService
from wirefox.integrations.catalogue import build_registry
from wirefox.integrations.http import HttpClient
from wirefox.mcp_clients import McpClientManager
from wirefox.storage.db import SqlAlchemyStore
from wirefox.storage.graph import GraphService
from wirefox.utils.logging import get_logger

log = get_logger(__name__)

_CURRENT_CONTEXT: AppContext | None = None


@dataclass
class AppContext:
    """Everything an MCP request needs, created once per server process."""

    settings: Settings
    store: SqlAlchemyStore
    registry: IntegrationRegistry
    scope: ScopeEngine
    approvals: ApprovalService
    evidence: EvidenceStore
    audit: AuditService
    graph: GraphService
    runner: ProcessManager
    http: HttpClient
    mcp_clients: McpClientManager
    execution: ExecutionService
    workflows: WorkflowService
    reports: ReportService
    started_monotonic: float

    async def close(self) -> None:
        try:
            await self.workflows.close()
        except Exception:  # pragma: no cover - shutdown best effort
            log.exception("workflow_shutdown_failed")
        try:
            await self.runner.cancel_all()
        except Exception:  # pragma: no cover
            log.exception("runner_shutdown_failed")
        try:
            await self.registry.close()
        except Exception:  # pragma: no cover
            log.exception("registry_shutdown_failed")
        try:
            await self.mcp_clients.close()
        except Exception:  # pragma: no cover
            log.exception("mcp_client_shutdown_failed")
        try:
            await self.http.close()
        except Exception:  # pragma: no cover
            log.exception("http_shutdown_failed")
        try:
            await self.graph.close()
        except Exception:  # pragma: no cover
            log.exception("graph_shutdown_failed")
        try:
            await self.store.close()
        except Exception:  # pragma: no cover
            log.exception("store_shutdown_failed")


async def create_app_context(settings: Settings) -> AppContext:
    """Construct the full object graph in dependency order."""

    import time

    settings.ensure_dirs()
    started = time.monotonic()

    store = SqlAlchemyStore(settings.database_url)
    await store.initialize()

    graph = GraphService(settings)
    await graph.initialize()

    runner = ProcessManager(settings)
    http = HttpClient(settings)
    await http.start()
    mcp_clients = McpClientManager()

    registry = build_registry(settings, runner=runner, http=http, mcp_clients=mcp_clients)
    await registry.initialize()

    scope = ScopeEngine(settings, store)
    approvals = ApprovalService(settings, store)
    evidence = EvidenceStore(settings)
    audit = AuditService(store)

    execution = ExecutionService(
        settings=settings,
        store=store,
        registry=registry,
        scope=scope,
        approvals=approvals,
        evidence=evidence,
        audit=audit,
        graph=graph,
        runner=runner,
        http=http,
    )
    workflows = WorkflowService(settings, store, registry, execution, approvals)
    reports = ReportService(settings, store)

    return AppContext(
        settings=settings,
        store=store,
        registry=registry,
        scope=scope,
        approvals=approvals,
        evidence=evidence,
        audit=audit,
        graph=graph,
        runner=runner,
        http=http,
        mcp_clients=mcp_clients,
        execution=execution,
        workflows=workflows,
        reports=reports,
        started_monotonic=started,
    )


def current_context() -> AppContext:
    """Return the process-wide context used by static MCP resources.

    The MCP SDK does not inject Context into static (non-template) resources, so
    the lifespan publishes the single server context here. One server process
    owns one context.
    """

    if _CURRENT_CONTEXT is None:
        raise RuntimeError("WireFox server context is not initialized")
    return _CURRENT_CONTEXT


@asynccontextmanager
async def lifespan(server: MCPServer) -> AsyncIterator[AppContext]:
    global _CURRENT_CONTEXT
    settings = get_settings()
    context = await create_app_context(settings)
    _CURRENT_CONTEXT = context
    log.info(
        "wirefox_started",
        extra={
            "integrations": len(context.registry.keys()),
            "transport": settings.transport,
            "database": settings.database_url.split("///")[0],
        },
    )
    try:
        yield context
    finally:
        _CURRENT_CONTEXT = None
        await context.close()
        log.info("wirefox_stopped")


def app_context(ctx: Context[Any, Any]) -> AppContext:
    """Extract the lifespan context from an MCP request context."""

    return ctx.request_context.lifespan_context
