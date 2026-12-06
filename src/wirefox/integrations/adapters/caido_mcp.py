"""Caido MCP integration via the third-party community server (read-only phase).

Security and maintenance review notes:
- Upstream: https://github.com/c0tton-fluff/caido-mcp-server (MIT license, Go CLI)
- Not an official Caido Labs product; treat as third-party untrusted MCP input.
- Recommended pinned version: v4.0.0 (`caido-mcp-server serve` over STDIO).
- Disabled by default (`WIREFOX_CAIDO_MCP_ENABLED=false`).
- Initial capabilities are strictly read-only (`proxy_history_search`,
  `proxy_history_read`, `sitemap_list`, `findings_list`). Mutating, replay,
  automate, intercept and scope-editing remote tools are permanently excluded.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wirefox.core.context import ExecutionContext
from wirefox.core.environment import platform_search_directories
from wirefox.core.errors import (
    ConfigurationError,
    ExecutionError,
    InputValidationError,
    McpClientError,
    McpTimeoutError,
)
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import TRAFFIC_ANALYSIS
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.core.validation import is_domain_within_scope, is_private_or_reserved
from wirefox.integrations.adapters._util import reject_unc_path, safe_int
from wirefox.integrations.base import (
    AdapterOutput,
    Artifact,
    BaseAdapter,
    OperationSpec,
    ToolSpec,
)
from wirefox.integrations.cli import _is_windows_store_zero_alias, _which_in_paths
from wirefox.mcp_clients.client import (
    McpClientManager,
    McpConnection,
    McpTransportConfig,
)
from wirefox.schemas.common import SafetyClass

CAIDO_MCP_PINNED_VERSION = "v4.0.0"

# Strict read-only remote-tool allowlist (supports v3/v4 naming conventions).
ALLOWED_READONLY_REMOTE_TOOLS = frozenset(
    {
        "caido_list_requests",
        "list_requests",
        "caido_get_request",
        "get_request",
        "caido_list_sitemap",
        "list_sitemap",
        "caido_list_findings",
        "list_findings",
        "caido_list_scopes",
        "list_scopes",
        "caido_list_filters",
        "list_filters",
    }
)

EXCLUDED_MUTATING_TOOLS = frozenset(
    {
        "send_request",
        "caido_send_request",
        "replay_request",
        "caido_replay",
        "start_automate",
        "caido_automate",
        "caido_execute",
        "pause_intercept",
        "resume_intercept",
        "forward_request",
        "drop_request",
        "create_scope",
        "update_scope",
        "delete_scope",
        "create_finding",
        "delete_finding",
        "run_workflow",
    }
)

_OPERATION_TOOL_CANDIDATES: dict[str, tuple[str, ...]] = {
    "proxy_history_search": ("caido_list_requests", "list_requests"),
    "proxy_history_read": ("caido_get_request", "get_request"),
    "sitemap_list": ("caido_list_sitemap", "list_sitemap"),
    "findings_list": ("caido_list_findings", "list_findings"),
    "scope_list": ("caido_list_scopes", "list_scopes"),
}


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    lowered = host.lower().strip("[]")
    if lowered == "localhost":
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def _validate_endpoint_url(url: str, *, allow_remote: bool, label: str) -> list[str]:
    if not url or not url.strip():
        return [f"missing configuration: {label}"]
    parts = urlsplit(url.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return [f"{label} must be an http or https URL"]
    if parts.username or parts.password:
        return [f"{label} must not embed credentials"]
    if parts.query or parts.fragment:
        return [f"{label} must not contain a query string or fragment"]
    if not _is_loopback_host(parts.hostname):
        if not allow_remote:
            return [f"{label} must point to loopback unless remote endpoints are explicitly allowed"]
        if parts.scheme != "https":
            return [f"{label} must use HTTPS when pointing to a non-loopback host"]
    return []


def _extract_mcp_text(result: Any) -> str:
    structured = getattr(result, "structured_content", None)
    if structured is None and isinstance(result, dict):
        structured = result.get("structured_content") or result.get("structuredContent")
    if structured is not None:
        return json.dumps(structured, default=str)
    content = getattr(result, "content", None)
    if content is None and isinstance(result, dict):
        content = result.get("content")
    if isinstance(content, list):
        chunks = []
        for entry in content:
            text = getattr(entry, "text", None) if not isinstance(entry, dict) else entry.get("text")
            if isinstance(text, str):
                chunks.append(text)
        return "\n".join(chunks)
    if isinstance(result, str):
        return result
    return json.dumps(result, default=str)


def _extract_records(raw_text: str) -> tuple[list[dict[str, Any]], bool]:
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError:
        return [], False
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)], True
    if isinstance(payload, dict):
        for key in ("requests", "entries", "items", "nodes", "findings", "data", "results"):
            val = payload.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)], True
        return [payload], True
    return [], True


def _parse_strict_host(raw_host: str) -> str | None:
    candidate = raw_host.strip()
    if not candidate or any(ch in candidate for ch in "@/\\?# \t\r\n"):
        return None
    try:
        parsed = urlsplit(f"//{candidate}")
    except ValueError:
        return None
    if parsed.username or parsed.password or not parsed.hostname:
        return None
    try:
        return parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return None


def _strict_host_in_engagement(host: str, ctx: ExecutionContext) -> bool:
    if not host:
        return False
    clean = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        ip = None
    if ip is not None:
        if not ctx.engagement.allow_private_ips and ctx.settings.block_private_ips and is_private_or_reserved(ip):
            return False
        for excluded in ctx.engagement.excluded_ip_ranges:
            try:
                if ip in ipaddress.ip_network(excluded, strict=False):
                    return False
            except ValueError:
                continue
        return any(
            ip in ipaddress.ip_network(cidr, strict=False)
            for cidr in ctx.engagement.ip_ranges
        )
    return is_domain_within_scope(
        clean, ctx.engagement.domains, ctx.engagement.excluded_domains
    )


async def _record_in_scope(
    host_raw: str, url_raw: str, ctx: ExecutionContext
) -> tuple[bool, str | None, str | None]:
    """Require strict HTTP(S)/host attribution and match against engagement scope."""
    parsed_host = _parse_strict_host(host_raw) if host_raw else None
    url_host: str | None = None
    clean_url: str | None = None
    if url_raw:
        if url_raw.startswith(("http://", "https://")):
            try:
                u = urlsplit(url_raw)
            except ValueError:
                return False, None, None
            if u.username or u.password or not u.hostname:
                return False, None, None
            try:
                url_host = u.hostname.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError:
                return False, None, None
            clean_url = url_raw
        elif url_raw.startswith("//") or ":" in url_raw.split("/", 1)[0]:
            return False, None, None

    if parsed_host and url_host and parsed_host != url_host:
        return False, None, None
    effective_host = url_host or parsed_host
    if not effective_host:
        return False, None, None
    if clean_url is None:
        clean_url = (
            f"https://{effective_host}{url_raw}"
            if url_raw.startswith("/")
            else f"https://{effective_host}/"
        )

    if ctx.scope is not None:
        target_for_scope = clean_url if clean_url.startswith(("http://", "https://")) else effective_host
        decision = await ctx.scope.validate(
            ctx.engagement.id, target_for_scope, TRAFFIC_ANALYSIS, network=True, resolve=False
        )
        return bool(decision.allowed), effective_host, redact_text(clean_url, limit=2000)

    return _strict_host_in_engagement(effective_host, ctx), effective_host, redact_text(clean_url, limit=2000)


class CaidoMcpAdapter(BaseAdapter):
    spec = ToolSpec(
        key="caido_mcp",
        name="Caido MCP",
        module="dast",
        description=(
            f"Read-only Caido proxy integration via third-party community server "
            f"(c0tton-fluff/caido-mcp-server pinned {CAIDO_MCP_PINNED_VERSION}, MIT)."
        ),
        execution="mcp",
        safety=SafetyClass.PASSIVE,
        credentials=("caido_access_token",),
        docs_url="https://docs.caido.io/app/tutorials/mcp",
        license="MIT (community server)",
        verification="fixture_tested",
        target_kinds=("domain", "url", "other"),
        known_limitations=(
            "Third-party community server; WireFox restricts remote tools strictly to read-only "
            "history, sitemap and finding queries and never enables Replay/Automate/Intercept."
        ),
        operations={
            "caido_capabilities": OperationSpec(
                name="caido_capabilities",
                description="Inspect discovered remote Caido MCP tools against WireFox's read-only allowlist.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("mcp_capability",),
                network=False,
                timeout_seconds=30,
                target_kinds=("domain", "url", "other"),
            ),
            "caido_health_check": OperationSpec(
                name="caido_health_check",
                description="Verify Caido MCP endpoint connectivity and protocol initialization.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("mcp_health",),
                network=False,
                timeout_seconds=30,
                target_kinds=("domain", "url", "other"),
            ),
            "proxy_history_search": OperationSpec(
                name="proxy_history_search",
                description="Query Caido HTTP history using read-only HTTPQL filters and scope filtering.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("endpoint", "url"),
                network=False,
                timeout_seconds=60,
                target_kinds=("domain", "url"),
            ),
            "proxy_history_read": OperationSpec(
                name="proxy_history_read",
                description="Read one scoped Caido HTTP request/response entry by ID with secret redaction.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("endpoint",),
                network=False,
                timeout_seconds=60,
                target_kinds=("domain", "url", "other"),
            ),
            "sitemap_list": OperationSpec(
                name="sitemap_list",
                description="List in-scope sitemap entries discovered by Caido.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("endpoint", "url"),
                network=False,
                timeout_seconds=60,
                target_kinds=("domain", "url"),
            ),
            "findings_list": OperationSpec(
                name="findings_list",
                description="Read in-scope Caido findings without creating or modifying findings.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "endpoint"),
                network=False,
                timeout_seconds=60,
                target_kinds=("domain", "url", "other"),
            ),
            "scope_list": OperationSpec(
                name="scope_list",
                description="Read configured scopes from Caido without modifying scope rules.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("domain",),
                network=False,
                timeout_seconds=30,
                target_kinds=("domain", "url", "other"),
            ),
        },
    )

    def __init__(
        self,
        settings: Any,
        runner: Any = None,
        http: Any = None,
        mcp_clients: McpClientManager | None = None,
    ) -> None:
        super().__init__(settings, runner=runner, http=http, mcp_clients=mcp_clients)
        self._owns_manager = mcp_clients is None
        self._manager = mcp_clients or McpClientManager()
        self._last_health: dict[str, Any] = {}

    def _resolve_stdio_command(self, command: str) -> tuple[str | None, str | None]:
        custom_getter = getattr(self.settings, "custom_binary_path", None)
        custom = custom_getter(self.spec.key) if callable(custom_getter) else None
        if custom:
            try:
                clean = reject_unc_path(custom)
            except InputValidationError as exc:
                return None, exc.message
            candidate = Path(clean).expanduser()
            if not candidate.is_file() or _is_windows_store_zero_alias(candidate):
                return None, f"configured custom Caido MCP binary not found: {clean}"
            return str(candidate), None
        direct = Path(command).expanduser()
        if direct.is_absolute() or direct.parent != Path("."):
            return (str(direct), None) if direct.is_file() else (None, f"Caido MCP binary not found: {command}")
        which_hit = shutil.which(command)
        if which_hit:
            p = Path(which_hit)
            if not p.exists() or not _is_windows_store_zero_alias(p):
                return which_hit, None
        os_family: Any = "windows" if os.name == "nt" else "linux"
        plat_hit = _which_in_paths(command, platform_search_directories(os_family=os_family))
        if plat_hit and Path(plat_hit).is_file() and not _is_windows_store_zero_alias(Path(plat_hit)):
            return plat_hit, None
        return None, f"Caido MCP binary not found on PATH or platform search paths: {command}"

    @property
    def enabled(self) -> bool:
        return bool(self.settings.caido_mcp_enabled)

    async def cleanup(self) -> None:
        if self._owns_manager:
            await self._manager.close()

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        return redact_value(params)

    def _transport_config(self) -> McpTransportConfig:
        transport = self.settings.caido_mcp_transport
        env: dict[str, str] = dict(self.settings.tool_environment())
        token = self.settings.secret_value("caido_access_token")
        if self.settings.caido_url:
            env["CAIDO_URL"] = self.settings.caido_url
        if token:
            env["CAIDO_ACCESS_TOKEN"] = token

        if transport == "stdio":
            cmd = self.settings.caido_mcp_command.strip()
            resolved_cmd, cmd_err = self._resolve_stdio_command(cmd)
            if cmd_err and self.settings.custom_binary_path(self.spec.key):
                raise ConfigurationError(cmd_err)
            try:
                args = (
                    tuple(shlex.split(self.settings.caido_mcp_args, posix=os.name != "nt"))
                    if self.settings.caido_mcp_args
                    else ()
                )
            except ValueError as exc:
                raise ConfigurationError(f"invalid WIREFOX_CAIDO_MCP_ARGS: {exc}") from exc
            return McpTransportConfig(
                name="caido_mcp",
                transport="stdio",
                command=resolved_cmd or cmd,
                args=args,
                env=env,
                connect_timeout_seconds=float(self.settings.caido_mcp_connect_timeout_seconds),
                call_timeout_seconds=float(self.settings.caido_mcp_call_timeout_seconds),
                max_response_bytes=int(self.settings.caido_mcp_max_output_bytes),
            )
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return McpTransportConfig(
            name="caido_mcp",
            transport=transport,
            url=self.settings.caido_mcp_url.strip(),
            headers=headers,
            connect_timeout_seconds=float(self.settings.caido_mcp_connect_timeout_seconds),
            call_timeout_seconds=float(self.settings.caido_mcp_call_timeout_seconds),
            max_response_bytes=int(self.settings.caido_mcp_max_output_bytes),
        )

    async def validate_configuration(self) -> list[str]:
        if not self.enabled:
            return ["disabled by WIREFOX configuration (WIREFOX_CAIDO_MCP_ENABLED=false)"]
        errors: list[str] = []
        if not self.settings.secret_value("caido_access_token"):
            errors.append("missing credential: WIREFOX_CAIDO_ACCESS_TOKEN")
        errors.extend(
            _validate_endpoint_url(
                self.settings.caido_url,
                allow_remote=self.settings.caido_mcp_allow_remote_endpoint,
                label="CAIDO_URL",
            )
        )
        if self.settings.caido_mcp_transport == "stdio":
            cmd = self.settings.caido_mcp_command.strip()
            if not cmd and not self.settings.custom_binary_path(self.spec.key):
                errors.append("missing configuration: CAIDO_MCP_COMMAND")
            else:
                _, cmd_err = self._resolve_stdio_command(cmd)
                if cmd_err:
                    errors.append(cmd_err)
            if self.settings.caido_mcp_args:
                try:
                    shlex.split(self.settings.caido_mcp_args, posix=os.name != "nt")
                except ValueError as exc:
                    errors.append(f"invalid WIREFOX_CAIDO_MCP_ARGS: {exc}")
        else:
            errors.extend(
                _validate_endpoint_url(
                    self.settings.caido_mcp_url,
                    allow_remote=self.settings.caido_mcp_allow_remote_endpoint,
                    label="CAIDO_MCP_URL",
                )
            )
            if (
                self.settings.caido_mcp_transport == "streamable-http"
                and urlsplit(self.settings.caido_mcp_url.strip()).path in {"", "/"}
            ):
                errors.append("CAIDO_MCP_URL must include the full Streamable HTTP path (e.g. /mcp)")
        return errors

    def health_details(self) -> dict[str, Any]:
        if self._last_health:
            return dict(self._last_health)
        return {
            "enabled": self.enabled,
            "configured": False,
            "reachable": None,
            "transport": self.settings.caido_mcp_transport,
            "endpoint": self.settings.caido_mcp_command
            if self.settings.caido_mcp_transport == "stdio"
            else self.settings.caido_mcp_url,
        }

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        errors = await self.validate_configuration()
        endpoint = (
            self.settings.caido_mcp_command
            if self.settings.caido_mcp_transport == "stdio"
            else self.settings.caido_mcp_url
        )
        if errors:
            self._last_health = {
                "enabled": self.enabled,
                "configured": False,
                "reachable": False if deep else None,
                "transport": self.settings.caido_mcp_transport,
                "endpoint": endpoint,
                "health_ok": False,
            }
            return False, "; ".join(errors), None
        if not deep:
            self._last_health = {
                "enabled": True,
                "configured": True,
                "reachable": None,
                "transport": self.settings.caido_mcp_transport,
                "endpoint": endpoint,
                "health_ok": None,
                "version": CAIDO_MCP_PINNED_VERSION,
            }
            return True, f"Caido MCP configured ({self.settings.caido_mcp_transport}, read-only)", CAIDO_MCP_PINNED_VERSION
        try:
            conn = await self._manager.connection(self._transport_config(), refresh=True)
            await conn.ping()
        except (McpClientError, McpTimeoutError) as exc:
            self._last_health = {
                "enabled": True,
                "configured": True,
                "reachable": False,
                "transport": self.settings.caido_mcp_transport,
                "endpoint": endpoint,
                "health_ok": False,
            }
            return False, redact_text(str(exc)), None
        valid_tools = [
            name
            for name, tool in conn.tools.items()
            if name in ALLOWED_READONLY_REMOTE_TOOLS and tool.name_valid and tool.schema_valid
        ]
        if not valid_tools:
            self._last_health = {
                "enabled": True,
                "configured": True,
                "reachable": True,
                "transport": self.settings.caido_mcp_transport,
                "endpoint": endpoint,
                "health_ok": False,
            }
            return False, "Caido MCP session initialized but exposed zero valid read-only tools", None
        version = conn.server.version if conn.server else CAIDO_MCP_PINNED_VERSION
        self._last_health = {
            "enabled": True,
            "configured": True,
            "reachable": True,
            "transport": self.settings.caido_mcp_transport,
            "endpoint": endpoint,
            "health_ok": True,
            "version": version,
            "valid_tools": len(valid_tools),
        }
        return True, f"Caido MCP initialized ({len(valid_tools)} valid read-only tools)", version

    async def _connect(self) -> McpConnection:
        config_errors = await self.validate_configuration()
        if config_errors:
            raise ConfigurationError("; ".join(config_errors))
        return await self._manager.connection(self._transport_config())

    def _resolve_remote_tool(self, conn: McpConnection, operation: str) -> str:
        candidates = _OPERATION_TOOL_CANDIDATES.get(operation) or ()
        for candidate in candidates:
            if candidate in ALLOWED_READONLY_REMOTE_TOOLS and conn.has_tool(candidate):
                return candidate
        raise ExecutionError(
            f"remote Caido MCP server does not expose an allowlisted tool for {operation}",
            details={"candidates": list(candidates), "discovered": sorted(conn.tools)},
        )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        conn = await self._connect()
        if ctx.operation == "caido_health_check":
            await conn.ping()
            return AdapterOutput(
                items=[ctx.item("mcp_health", "healthy", "caido_mcp")],
                metadata={
                    "pinned_version": CAIDO_MCP_PINNED_VERSION,
                    "server": conn.server.public() if conn.server else None,
                    "read_only": True,
                },
            )

        if ctx.operation == "caido_capabilities":
            items = []
            exposed: list[dict[str, Any]] = []
            blocked: list[str] = []
            for name, tool in sorted(conn.tools.items()):
                if name in ALLOWED_READONLY_REMOTE_TOOLS and tool.name_valid and tool.schema_valid:
                    exposed.append({"name": name, "description": tool.description[:200]})
                    items.append(ctx.item("mcp_capability", name, "caido_mcp", attributes={"allowed": True}))
                else:
                    blocked.append(name)
            return AdapterOutput(
                items=items,
                metadata={
                    "pinned_version": CAIDO_MCP_PINNED_VERSION,
                    "exposed_readonly_tools": exposed,
                    "blocked_remote_tools": blocked,
                },
            )

        remote_tool = self._resolve_remote_tool(conn, ctx.operation)
        args = self._build_remote_args(ctx)
        timeout = max(5.0, min(float(self.settings.caido_mcp_call_timeout_seconds), float(ctx.timeout_seconds)))
        raw_result = await self._manager.call_allowed_tool(
            self._transport_config(),
            ALLOWED_READONLY_REMOTE_TOOLS,
            remote_tool,
            args,
            timeout=timeout,
        )
        raw_text = _extract_mcp_text(raw_result)[: self.settings.caido_mcp_max_output_bytes]
        is_error = bool(getattr(raw_result, "is_error", False) or (isinstance(raw_result, dict) and raw_result.get("isError")))
        if is_error:
            return AdapterOutput(errors=[f"Caido MCP tool {remote_tool} returned an error: {redact_text(raw_text)[:500]}"])

        records, parsed_json = _extract_records(raw_text)
        return await self._normalize_records(ctx, remote_tool, records, parsed_json, raw_text)

    def _build_remote_args(self, ctx: ExecutionContext) -> dict[str, Any]:
        raw_limit = ctx.params.get("limit")
        if raw_limit is not None and raw_limit != "" and safe_int(raw_limit) is None:
            raise InputValidationError("limit must be an integer")
        limit = max(1, min(safe_int(raw_limit, 50) or 50, self.settings.caido_mcp_max_history_items))
        if ctx.operation == "proxy_history_read":
            entry_id = str(ctx.params.get("id") or ctx.params.get("request_id") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", entry_id):
                raise InputValidationError("proxy_history_read requires a valid request 'id'")
            return {"id": entry_id}
        args: dict[str, Any] = {"limit": limit}
        if ctx.operation == "proxy_history_search" and ctx.params.get("httpql"):
            httpql = str(ctx.params["httpql"]).strip()
            if len(httpql) > 1000:
                raise InputValidationError("httpql filter exceeds 1000 characters")
            args["filter"] = httpql
        return args

    async def _normalize_records(
        self,
        ctx: ExecutionContext,
        remote_tool: str,
        records: list[dict[str, Any]],
        parsed_json: bool,
        raw_text: str,
    ) -> AdapterOutput:
        items = []
        findings = []
        dropped = 0
        kept_records: list[dict[str, Any]] = []
        if not parsed_json and raw_text.strip():
            return AdapterOutput(errors=[f"Caido MCP tool {remote_tool} returned non-JSON or unparseable output"])

        if ctx.operation == "scope_list":
            for record in records[: self.settings.caido_mcp_max_history_items]:
                redacted = redact_value(record)
                kept_records.append(redacted)
                for raw_domain in redacted.get("allowlist") or ([] if not redacted.get("name") else [redacted["name"]]):
                    candidate = str(raw_domain).strip().lower()
                    if candidate and is_domain_within_scope(
                        candidate, ctx.engagement.domains, ctx.engagement.excluded_domains
                    ):
                        items.append(ctx.item("domain", candidate, "caido_mcp"))
            return AdapterOutput(
                items=items,
                artifacts=[
                    Artifact(
                        filename="caido-readonly.json",
                        data=json.dumps(kept_records, indent=2, default=str).encode("utf-8"),
                        description="Scoped and redacted Caido scope_list export",
                    )
                ],
                metadata={"remote_tool": remote_tool, "returned": len(kept_records), "pinned_version": CAIDO_MCP_PINNED_VERSION},
            )

        for record in records[: self.settings.caido_mcp_max_history_items]:
            host = str(record.get("host") or "").strip()
            url = str(record.get("url") or record.get("path") or "").strip()
            in_scope, effective_host, safe_endpoint = await _record_in_scope(host, url, ctx)
            if not in_scope or not effective_host or not safe_endpoint:
                dropped += 1
                continue
            redacted = redact_value(record)
            kept_records.append(redacted)
            if ctx.operation == "findings_list":
                title = redact_text(str(redacted.get("title") or redacted.get("name") or "Caido finding"))
                findings.append(
                    ctx.finding(
                        title=f"Caido: {title}",
                        severity=normalize_severity(redacted.get("severity")),
                        description=redact_text(str(redacted.get("description") or ""))[:4000],
                        endpoint=safe_endpoint,
                        attributes={"caido_id": redacted.get("id"), "reporter": redacted.get("reporter")},
                    )
                )
            else:
                items.append(
                    ctx.item(
                        "endpoint",
                        safe_endpoint,
                        "caido_mcp",
                        attributes={
                            "id": redacted.get("id"),
                            "method": redacted.get("method"),
                            "status": redacted.get("status") or redacted.get("statusCode"),
                            "host": effective_host,
                        },
                    )
                )

        artifact = Artifact(
            filename="caido-readonly.json",
            data=json.dumps(kept_records, indent=2, default=str).encode("utf-8"),
            description=f"Scoped and redacted Caido {ctx.operation} export",
        )
        return AdapterOutput(
            items=items,
            findings=findings,
            artifacts=[artifact],
            metadata={
                "remote_tool": remote_tool,
                "returned": len(kept_records),
                "filtered_out_of_scope": dropped,
                "pinned_version": CAIDO_MCP_PINNED_VERSION,
            },
        )
