"""Burp Suite MCP integration.

This adapter talks to PortSwigger's official Burp MCP Server BApp through an
outbound MCP client. The remote server is a *local integration endpoint*, not
an assessment target: WireFox never treats ``127.0.0.1:9876`` as an authorized
scope member.

Remote tool names and JSON schemas are discovered at runtime, but they are
data only. The operations, allowlist, safety classes, approval requirements and
scope checks below are fixed in WireFox and cannot be changed by the remote
server.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from wirefox.core.context import ExecutionContext
from wirefox.core.environment import platform_search_directories
from wirefox.core.errors import (
    ConfigurationError,
    ExecutionError,
    InputValidationError,
    McpClientError,
    McpTimeoutError,
    ScopeDeniedError,
)
from wirefox.core.permissions import INTRUSIVE_VALIDATION, TRAFFIC_ANALYSIS
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.core.validation import is_domain_within_scope
from wirefox.integrations.adapters._util import reject_unc_path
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
    McpTool,
    McpTransportConfig,
)
from wirefox.schemas.common import SafetyClass

# Remote tools WireFox is allowed to call. Keep this list explicit: adding a
# remote tool to Burp must never make it reachable automatically.
ALLOWED_REMOTE_TOOLS = frozenset(
    {
        "send_http1_request",
        "create_repeater_tab",
        "get_proxy_http_history",
        "get_proxy_http_history_regex",
        "get_proxy_websocket_history",
        "get_proxy_websocket_history_regex",
        "url_encode",
        "url_decode",
        "base64_encode",
        "base64_decode",
    }
)

CORE_REMOTE_TOOLS = frozenset(
    {
        "send_http1_request",
        "create_repeater_tab",
        "get_proxy_http_history",
        "get_proxy_websocket_history",
        "url_encode",
        "url_decode",
        "base64_encode",
        "base64_decode",
    }
)

PROFESSIONAL_ONLY_TOOLS = frozenset(
    {
        "get_scanner_issues",
        "generate_collaborator_payload",
        "get_collaborator_interactions",
    }
)

EXCLUDED_REMOTE_TOOLS = frozenset(
    {
        "send_to_intruder",
        "output_project_options",
        "output_user_options",
        "set_project_options",
        "set_user_options",
        "set_task_execution_engine_state",
        "set_proxy_intercept_state",
        "get_active_editor_contents",
        "set_active_editor_contents",
        *PROFESSIONAL_ONLY_TOOLS,
    }
)

_METHOD = re.compile(r"^[A-Z!#$%&'*+.^_`|~-]{1,32}$")
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?$")
_REQUEST_LINE = re.compile(r"^(\S+)\s+(\S+)\s+(HTTP/\d(?:\.\d)?)$")
_STRICT_HTTP_VERSIONS = frozenset({"HTTP/1.0", "HTTP/1.1"})
_HEADER_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SENSITIVE_HEADER = re.compile(
    r"(?i)(authorization|cookie|token|api[_-]?key|secret|session|password|credential)"
)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_TRANSFORMS = {
    "url_encode": "url_encode",
    "url_decode": "url_decode",
    "base64_encode": "base64_encode",
    "base64_decode": "base64_decode",
}


@dataclass(frozen=True)
class ParsedRequest:
    method: str
    target: str
    version: str
    headers: tuple[tuple[str, str], ...]
    body: str


@dataclass(frozen=True)
class ParsedResponse:
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    body: str
    raw_head: str


def _header_values(headers: tuple[tuple[str, str], ...], name: str) -> list[str]:
    lowered = name.lower()
    return [value for key, value in headers if key.lower() == lowered]


def _split_head_body(raw: str, *, strict: bool = False) -> tuple[list[str], str]:
    if strict:
        if "\r\n\r\n" in raw:
            head, body = raw.split("\r\n\r\n", 1)
            stripped = head.replace("\r\n", "")
            if "\r" in stripped or "\n" in stripped:
                raise InputValidationError("HTTP request head contains bare CR or LF character")
            return head.split("\r\n"), body
        elif "\n\n" in raw and "\r" not in raw:
            head, body = raw.split("\n\n", 1)
            return head.split("\n"), body
        else:
            head, body = raw, ""
            if "\r" in head:
                stripped = head.replace("\r\n", "")
                if "\r" in stripped or "\n" in stripped:
                    raise InputValidationError("HTTP request head contains bare CR or LF character")
                return head.split("\r\n"), body
            return head.split("\n"), body
    if "\r\n\r\n" in raw:
        head, body = raw.split("\r\n\r\n", 1)
    elif "\n\n" in raw:
        head, body = raw.split("\n\n", 1)
    else:
        head, body = raw, ""
    return head.replace("\r\n", "\n").split("\n"), body


def _parse_headers(lines: list[str], *, strict: bool = False) -> tuple[tuple[str, str], ...]:
    parsed: list[list[str]] = []
    for line in lines:
        if strict:
            if not line:
                raise InputValidationError("HTTP request header section contains a blank line")
            if line[0] in " \t":
                raise InputValidationError("obsolete folded HTTP header lines (obs-fold) are not permitted")
        else:
            if not line.strip():
                continue
            if line[0] in " \t" and parsed:
                parsed[-1][1] = f"{parsed[-1][1]} {line.strip()}"
                continue
        if ":" not in line:
            raise InputValidationError(f"malformed HTTP header line: {line[:120]!r}")
        raw_name, value = line.split(":", 1)
        if strict and raw_name != raw_name.strip():
            raise InputValidationError("HTTP header name contains illegal whitespace before ':'")
        name = raw_name.strip()
        if not _HEADER_NAME.match(name):
            raise InputValidationError(f"invalid HTTP header name: {name[:80]!r}")
        if strict and _HEADER_CTRL.search(value):
            raise InputValidationError(f"header {name!r} contains control characters")
        parsed.append([name, value.strip()])
    return tuple((name, value) for name, value in parsed)


def _parse_request(raw: str, *, strict: bool = False) -> ParsedRequest:
    lines, body = _split_head_body(raw, strict=strict)
    if not lines or not lines[0].strip():
        raise InputValidationError("HTTP request is empty")
    request_line = lines[0] if strict else lines[0].strip()
    match = _REQUEST_LINE.match(request_line)
    if match is None:
        raise InputValidationError("HTTP request has no valid request line")
    method, target, version = match.groups()
    if strict and version not in _STRICT_HTTP_VERSIONS:
        raise InputValidationError(f"unsupported HTTP version for Burp HTTP/1.x request: {version!r}")
    if not _METHOD.match(method):
        raise InputValidationError(f"invalid HTTP method: {method!r}")
    if any(char in target for char in "\x00\r\n") or (strict and _HEADER_CTRL.search(target)):
        raise InputValidationError("HTTP request target contains control characters")
    return ParsedRequest(
        method=method,
        target=target,
        version=version,
        headers=_parse_headers(lines[1:], strict=strict),
        body=body,
    )


def _parse_response(raw: str) -> ParsedResponse | None:
    lines, body = _split_head_body(raw)
    if not lines or not lines[0].strip():
        return None
    match = _STATUS_LINE.match(lines[0].strip())
    if match is None:
        return None
    try:
        headers = _parse_headers(lines[1:])
    except InputValidationError:
        return None
    return ParsedResponse(
        status=int(match.group(1)),
        reason=(match.group(2) or "").strip(),
        headers=headers,
        body=body,
        raw_head="\n".join(lines),
    )


def _format_host(host: str, port: int, scheme: str) -> str:
    default_port = 443 if scheme == "https" else 80
    rendered = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return rendered if port == default_port else f"{rendered}:{port}"


def _parse_host_header(value: str) -> tuple[str, int | None]:
    parts = urlsplit("//" + value.strip())
    if parts.username or parts.password or parts.path or parts.query or parts.fragment:
        raise InputValidationError("Host header must contain only a hostname and optional port")
    if not parts.hostname:
        raise InputValidationError("Host header has no hostname")
    try:
        host = parts.hostname.encode("idna").decode("ascii").lower()
        port = parts.port
    except (UnicodeError, ValueError) as exc:
        raise InputValidationError("Host header contains an invalid hostname or port") from exc
    if port == 0:
        raise InputValidationError("Host header contains an invalid port")
    return host, port


def _truncate_text(value: str, limit: int) -> tuple[str, bool]:
    encoded = value.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return value, False
    return encoded[:limit].decode("utf-8", errors="ignore"), True


def _redact_headers(headers: tuple[tuple[str, str], ...] | dict[str, str]) -> dict[str, str]:
    items = headers.items() if isinstance(headers, dict) else headers
    result: dict[str, str] = {}
    for name, value in items:
        key = str(name)
        if _SENSITIVE_HEADER.search(key):
            result[key] = "[REDACTED]"
        else:
            result[key] = redact_text(str(value), limit=2000)
    return result


def _request_url(parsed: ParsedRequest) -> tuple[str, str, int, bool] | None:
    """Best-effort URL attribution for a raw proxy-history request.

    Burp history stores raw requests without a scheme. The scheme is inferred
    from the port or an ``X-Forwarded-Proto`` header; the result is used only
    for scope filtering and is labelled as inferred.
    """

    target = parsed.target
    if target.startswith(("http://", "https://")):
        parts = urlsplit(target)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            return None
        return (
            urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, "")),
            parts.hostname.lower(),
            port,
            False,
        )
    hosts = _header_values(parsed.headers, "host")
    if len(hosts) != 1:
        return None
    try:
        host, explicit_port = _parse_host_header(hosts[0])
    except InputValidationError:
        return None
    proto_values = _header_values(parsed.headers, "x-forwarded-proto")
    inferred = True
    if proto_values and proto_values[0].lower() in {"http", "https"}:
        scheme = proto_values[0].lower()
        inferred = False
    elif explicit_port == 443:
        scheme = "https"
    elif explicit_port == 80:
        scheme = "http"
    else:
        scheme = "http"
    port = explicit_port or (443 if scheme == "https" else 80)
    path = target if target.startswith("/") else "/"
    path_part, _, query = path.partition("?")
    return (
        urlunsplit((scheme, _format_host(host, port, scheme), path_part, query, "")),
        host,
        port,
        inferred,
    )


def _split_history_items(text: str) -> tuple[list[dict[str, Any]], list[str], bool]:
    stripped = text.strip()
    if not stripped or stripped == "Reached end of items":
        return [], [], True
    chunks = [chunk for chunk in text.split("\n\n") if chunk.strip()]
    items: list[dict[str, Any]] = []
    unparsed: list[str] = []
    buffer = ""
    for chunk in chunks:
        candidate = f"{buffer}\n\n{chunk}".strip() if buffer else chunk.strip()
        if candidate == "Reached end of items":
            buffer = ""
            continue
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            if candidate.endswith("... (truncated)"):
                items.append({"__truncated__": candidate})
                buffer = ""
            else:
                buffer = candidate
            continue
        if isinstance(parsed, dict):
            items.append(parsed)
        elif isinstance(parsed, list):
            items.extend(item for item in parsed if isinstance(item, dict))
        else:
            unparsed.append(candidate[:500])
        buffer = ""
    if buffer:
        unparsed.append(buffer[:500])
    return items, unparsed, False


class BurpSuiteAdapter(BaseAdapter):
    spec = ToolSpec(
        key="burp_suite",
        name="Burp Suite MCP",
        module="dast",
        description=(
            "Operate a local Burp Suite instance through PortSwigger's official Burp MCP "
            "Server BApp: search proxy/WebSocket history, send one raw HTTP/1.1 request, "
            "create a Repeater tab, and use Burp's encoders. Scanner, Collaborator, "
            "Intruder automation, interception control and configuration editing are not exposed."
        ),
        execution="mcp",
        safety=SafetyClass.INTRUSIVE,
        operations={
            "burp_capabilities": OperationSpec(
                name="burp_capabilities",
                description="Connect and report discovered remote tools, schemas and supported WireFox operations.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                network=False,
                result_types=("integration_capability",),
                target_kinds=("other",),
                timeout_seconds=120,
            ),
            "burp_health_check": OperationSpec(
                name="burp_health_check",
                description="Run a deep health check of enablement, endpoint, connection, initialization, tools and schemas.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                network=False,
                result_types=("health_status",),
                target_kinds=("other",),
                timeout_seconds=120,
            ),
            "proxy_history_search": OperationSpec(
                name="proxy_history_search",
                description="Search Burp proxy HTTP history and return only exchanges covered by engagement scope.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                network=False,
                result_types=("http_exchange", "endpoint"),
                target_kinds=("other",),
                timeout_seconds=180,
            ),
            "proxy_history_read": OperationSpec(
                name="proxy_history_read",
                description="Read one Burp proxy HTTP history item by index, with redaction and scope filtering.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                network=False,
                result_types=("http_exchange", "endpoint"),
                target_kinds=("other",),
                timeout_seconds=120,
            ),
            "websocket_history_search": OperationSpec(
                name="websocket_history_search",
                description="Search Burp WebSocket history for payloads attributable to an authorized target.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                network=False,
                result_types=("websocket_message",),
                target_kinds=("url", "domain"),
                timeout_seconds=180,
            ),
            "http_request": OperationSpec(
                name="http_request",
                description=(
                    "Send one raw HTTP/1.1 request through Burp to an authorized target. "
                    "Intrusive: a human approval is required. Redirects are reported, never followed."
                ),
                method=INTRUSIVE_VALIDATION,
                safety=SafetyClass.INTRUSIVE,
                network=True,
                requires_approval=True,
                result_types=("http_response",),
                target_kinds=("url",),
                timeout_seconds=180,
            ),
            "repeater_create": OperationSpec(
                name="repeater_create",
                description=(
                    "Create a Burp Repeater tab with a raw request. Burp exposes no remote "
                    "repeater-send tool, so this operation never sends the request."
                ),
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.ACTIVE,
                network=False,
                result_types=("repeater_tab",),
                target_kinds=("url",),
                timeout_seconds=120,
            ),
            "encoding_transform": OperationSpec(
                name="encoding_transform",
                description="Run one of Burp's URL or Base64 encoders/decoders on bounded local content.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                network=False,
                result_types=("encoded_value",),
                target_kinds=("other",),
                timeout_seconds=60,
            ),
        },
        credentials=(),
        install_hint=(
            "Install the Burp MCP Server BApp in Burp Suite, enable its MCP endpoint "
            "(default http://127.0.0.1:9876), then set WIREFOX_BURP_SUITE_ENABLED=true."
        ),
        docs_url="https://portswigger.net/burp/documentation/desktop/mcp",
        license="Commercial",
        verification="fixture_tested",
        target_kinds=("url", "domain", "other"),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._owns_manager = self.mcp_clients is None
        if self.mcp_clients is None:
            self.mcp_clients = McpClientManager()
        self._last_health: dict[str, Any] | None = None

    # --------------------------------------------------------------- readiness

    @property
    def enabled(self) -> bool:
        return bool(self.settings.burp_suite_enabled)

    async def initialize(self) -> None:
        # Deliberately no connection here: Burp being closed must never block
        # WireFox startup. The first operation or deep health check connects.
        return None

    async def cleanup(self) -> None:
        if self._owns_manager and self.mcp_clients is not None:
            await self.mcp_clients.close()

    async def validate_configuration(self) -> list[str]:
        if not self.enabled:
            return []
        transport = self.settings.burp_suite_transport
        if transport in {"sse", "streamable-http"}:
            try:
                self._validate_http_endpoint()
            except ConfigurationError as exc:
                return [exc.message]
            return []
        command = self.settings.burp_suite_stdio_command.strip()
        if not command:
            return ["missing configuration: WIREFOX_BURP_SUITE_STDIO_COMMAND is required for stdio transport"]
        if not self._command_exists(command):
            return [f"stdio command not found: {command}"]
        try:
            self._stdio_args()
        except InputValidationError as exc:
            return [exc.message]
        return []

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        details = await self._detailed_health(deep=deep)
        self._last_health = details
        version = (details.get("server") or {}).get("version")
        return bool(details.get("ok")), str(details.get("reason") or ""), version

    def health_details(self) -> dict[str, Any]:
        return self._last_health or {
            "ok": False,
            "checked": False,
            "reason": "health check has not run",
        }

    async def describe_details(self, *, deep: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "transport": self.settings.burp_suite_transport,
            "endpoint": self._endpoint_summary(),
            "allowlisted_remote_tools": sorted(ALLOWED_REMOTE_TOOLS),
            "excluded_remote_tools": sorted(EXCLUDED_REMOTE_TOOLS),
            "operations": {
                name: {
                    "remote_tools": self._operation_tools(name),
                    "safety": spec.safety.value,
                    "requires_approval": spec.requires_approval,
                }
                for name, spec in self.spec.operations.items()
            },
            "unsupported_capabilities": self._unsupported_capabilities({}),
            "remote_metadata_is_untrusted": True,
        }
        if deep:
            payload["health"] = await self._detailed_health(deep=True)
        return payload

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        safe: dict[str, Any] = {}
        for key, value in params.items():
            lowered = key.lower()
            if lowered in {"content", "body", "payload", "tab_name"} and isinstance(value, str):
                safe[key] = redact_text(value, limit=4000)
            elif lowered == "headers" and isinstance(value, dict):
                safe[key] = _redact_headers(value)
            else:
                safe[key] = redact_value(value, key=key)
        return safe

    # --------------------------------------------------------------- execution

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        if not self.enabled:
            raise ConfigurationError(
                "Burp Suite MCP integration is disabled; set WIREFOX_BURP_SUITE_ENABLED=true"
            )
        errors = await self.validate_configuration()
        if errors:
            raise ConfigurationError("; ".join(errors))
        handlers = {
            "burp_capabilities": self._capabilities,
            "burp_health_check": self._health_operation,
            "proxy_history_search": self._proxy_history_search,
            "proxy_history_read": self._proxy_history_read,
            "websocket_history_search": self._websocket_history_search,
            "http_request": self._http_request,
            "repeater_create": self._repeater_create,
            "encoding_transform": self._encoding_transform,
        }
        handler = handlers.get(ctx.operation)
        if handler is None:  # pragma: no cover - registry validates this first
            raise ExecutionError(f"unsupported Burp operation: {ctx.operation}")
        return await handler(ctx)

    # ----------------------------------------------------------------- helpers

    def _command_exists(self, command: str) -> bool:
        custom_getter = getattr(self.settings, "custom_binary_path", None)
        custom = custom_getter(self.spec.key) if callable(custom_getter) else None
        if custom:
            try:
                clean = reject_unc_path(custom)
            except InputValidationError:
                return False
            candidate = Path(clean).expanduser()
            return candidate.is_file() and not _is_windows_store_zero_alias(candidate)
        path = Path(command).expanduser()
        if path.is_absolute() or path.parent != Path("."):
            return path.exists()
        if shutil.which(command) is not None:
            return True
        if self._java_home_command(command) is not None:
            return True
        os_family: Any = "windows" if os.name == "nt" else "linux"
        plat_hit = _which_in_paths(command, platform_search_directories(os_family=os_family))
        return bool(plat_hit and Path(plat_hit).is_file())

    @staticmethod
    def _java_home_command(command: str) -> Path | None:
        if Path(command).stem.lower() != "java":
            return None
        java_home = os.environ.get("JAVA_HOME", "").strip()
        if not java_home:
            return None
        candidate = Path(java_home) / "bin" / (
            "java.exe" if os.name == "nt" else "java"
        )
        return candidate if candidate.exists() else None

    def _resolve_command(self, command: str) -> str:
        custom_getter = getattr(self.settings, "custom_binary_path", None)
        custom = custom_getter(self.spec.key) if callable(custom_getter) else None
        if custom:
            return str(Path(reject_unc_path(custom)).expanduser())
        path = Path(command).expanduser()
        if path.is_absolute() or path.parent != Path("."):
            return command
        found = shutil.which(command)
        if found:
            return found
        java = self._java_home_command(command)
        if java:
            return str(java)
        os_family: Any = "windows" if os.name == "nt" else "linux"
        plat_hit = _which_in_paths(command, platform_search_directories(os_family=os_family))
        return plat_hit or command

    def _stdio_args(self) -> tuple[str, ...]:
        raw = self.settings.burp_suite_stdio_args.strip()
        if not raw:
            return ()
        try:
            return tuple(shlex.split(raw, posix=os.name != "nt"))
        except ValueError as exc:
            raise InputValidationError(f"invalid WIREFOX_BURP_SUITE_STDIO_ARGS: {exc}") from exc

    def _validate_http_endpoint(self) -> tuple[str, str, int]:
        url = self.settings.burp_suite_url.strip()
        if not url:
            raise ConfigurationError("missing configuration: WIREFOX_BURP_SUITE_URL")
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"}:
            raise ConfigurationError("WIREFOX_BURP_SUITE_URL must use http or https")
        if parts.username or parts.password:
            raise ConfigurationError("WIREFOX_BURP_SUITE_URL must not embed credentials")
        if parts.fragment or parts.query:
            raise ConfigurationError("WIREFOX_BURP_SUITE_URL must not contain a query or fragment")
        if not parts.hostname:
            raise ConfigurationError("WIREFOX_BURP_SUITE_URL has no hostname")
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError as exc:
            raise ConfigurationError("WIREFOX_BURP_SUITE_URL has an invalid port") from exc
        host = parts.hostname.lower()
        local = self._is_loopback(host)
        if not local and not self.settings.burp_suite_allow_remote_endpoint:
            raise ConfigurationError(
                "Burp MCP endpoint must be loopback unless WIREFOX_BURP_SUITE_ALLOW_REMOTE_ENDPOINT=true"
            )
        if not local and parts.scheme != "https":
            raise ConfigurationError("remote Burp MCP endpoints must use HTTPS")
        if self.settings.burp_suite_transport == "streamable-http" and parts.path in {"", "/"}:
            raise ConfigurationError(
                "Streamable HTTP requires the full endpoint URL, for example "
                "http://127.0.0.1:9876/mcp; WireFox never appends /mcp automatically"
            )
        return url, host, port

    @staticmethod
    def _is_loopback(host: str) -> bool:
        if host in {"localhost", "127.0.0.1", "::1"}:
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def _transport_config(self) -> McpTransportConfig:
        transport = self.settings.burp_suite_transport
        if transport in {"sse", "streamable-http"}:
            url, _, _ = self._validate_http_endpoint()
            return McpTransportConfig(
                name="burp_suite",
                transport=transport,
                url=url,
                connect_timeout_seconds=float(self.settings.burp_suite_connect_timeout_seconds),
                call_timeout_seconds=float(self.settings.burp_suite_call_timeout_seconds),
                max_response_bytes=int(self.settings.burp_suite_max_output_bytes),
                client_name="wirefox-mcp",
                client_version=self.settings.app_version,
            )
        command = self.settings.burp_suite_stdio_command.strip()
        if not command:
            raise ConfigurationError(
                "missing configuration: WIREFOX_BURP_SUITE_STDIO_COMMAND is required for stdio transport"
            )
        return McpTransportConfig(
            name="burp_suite",
            transport="stdio",
            command=self._resolve_command(command),
            args=self._stdio_args(),
            env=self.settings.tool_environment(),
            connect_timeout_seconds=float(self.settings.burp_suite_connect_timeout_seconds),
            call_timeout_seconds=float(self.settings.burp_suite_call_timeout_seconds),
            max_response_bytes=int(self.settings.burp_suite_max_output_bytes),
            client_name="wirefox-mcp",
            client_version=self.settings.app_version,
        )

    def _endpoint_summary(self) -> dict[str, Any]:
        if self.settings.burp_suite_transport in {"sse", "streamable-http"}:
            return {
                "transport": self.settings.burp_suite_transport,
                "url": self.settings.burp_suite_url.strip(),
            }
        command = self.settings.burp_suite_stdio_command.strip()
        summary: dict[str, Any] = {
            "transport": "stdio",
            "command": Path(command).name if command else "",
        }
        try:
            summary["argument_count"] = len(self._stdio_args())
        except InputValidationError as exc:
            summary["argument_count"] = None
            summary["error"] = exc.message
        return summary

    @staticmethod
    def _int_param(params: dict[str, Any], name: str, default: int) -> int:
        raw = params.get(name)
        if raw is None or raw == "":
            return default
        try:
            return int(raw)
        except (TypeError, ValueError) as exc:
            raise InputValidationError(f"{name} must be an integer") from exc

    async def _connection(self, *, refresh: bool = False) -> McpConnection:
        if self.mcp_clients is None:  # pragma: no cover - constructor guarantees one
            raise ConfigurationError("MCP client manager is not configured")
        return await self.mcp_clients.connection(self._transport_config(), refresh=refresh)

    async def _call(
        self, ctx: ExecutionContext, tool: str, arguments: dict[str, Any]
    ) -> tuple[str, bool]:
        if tool not in ALLOWED_REMOTE_TOOLS:
            raise ExecutionError(f"remote Burp tool is not allowlisted: {tool}")
        connection = await self._connection()
        if not connection.has_tool(tool):
            raise ExecutionError(
                f"Burp MCP server does not expose the required tool: {tool}",
                details={"available_tools": sorted(connection.tools)},
            )
        timeout = max(
            5.0,
            min(
                float(self.settings.burp_suite_call_timeout_seconds),
                float(ctx.timeout_seconds),
            ),
        )
        call_allowed = getattr(self.mcp_clients, "call_allowed_tool", None)
        try:
            if callable(call_allowed):
                result = await call_allowed(
                    self._transport_config(),
                    ALLOWED_REMOTE_TOOLS,
                    tool,
                    arguments,
                    timeout=timeout,
                )
            else:
                meta = connection.tools.get(tool)
                if meta is None or not meta.name_valid or not meta.schema_valid:
                    raise McpClientError(
                        f"remote MCP tool {tool!r} on burp_suite failed schema/name validation"
                    )
                result = await connection.call_tool(tool, arguments, timeout=timeout)
        except McpTimeoutError:
            raise
        except McpClientError as exc:
            raise ExecutionError(
                f"Burp MCP call failed: {redact_text(str(exc), limit=2000)}"
            ) from exc
        except Exception as exc:
            raise ExecutionError(
                f"Burp MCP call failed: {type(exc).__name__}: "
                f"{redact_text(str(exc), limit=2000)}"
            ) from exc
        return self._result_text(tool, result)

    def _result_text(self, tool: str, result: Any) -> tuple[str, bool]:
        if bool(getattr(result, "is_error", False)):
            message = self._content_text(result, limit=4000)
            raise ExecutionError(
                f"Burp MCP tool {tool} returned an error: {redact_text(message, limit=2000)}"
            )
        if getattr(result, "result_type", "complete") == "input_required":
            raise ExecutionError(
                f"Burp MCP tool {tool} requested interactive input, which WireFox does not support"
            )
        text = self._content_text(
            result, limit=int(self.settings.burp_suite_max_output_bytes)
        )
        if not text:
            structured = getattr(result, "structured_content", None)
            if structured is not None:
                text = json.dumps(structured, default=str)
        return _truncate_text(text, self.settings.burp_suite_max_output_bytes)

    @staticmethod
    def _content_text(result: Any, *, limit: int | None = None) -> str:
        parts: list[str] = []
        total = 0
        for item in getattr(result, "content", []) or []:
            text = getattr(item, "text", None)
            if text is None:
                continue
            value = str(text)
            if limit is not None:
                remaining = limit - total
                if remaining <= 0:
                    break
                value = value[:remaining]
            parts.append(value)
            total += len(value)
        return "\n".join(parts)

    def _artifact(self, filename: str, text: str, description: str) -> Artifact:
        bounded, truncated = _truncate_text(
            text, int(self.settings.burp_suite_max_output_bytes)
        )
        if truncated:
            bounded += "\n\n[artifact truncated at the configured Burp output limit]"
        return Artifact(
            filename=filename,
            data=bounded.encode("utf-8", errors="replace"),
            description=description,
        )

    async def _scope_allowed(self, ctx: ExecutionContext, url: str) -> tuple[bool, str]:
        if ctx.scope is None:
            return False, "scope engine is unavailable"
        if not url.startswith(("http://", "https://")):
            return False, "item has no attributable HTTP(S) URL"
        try:
            decision = await ctx.scope.validate(
                ctx.engagement.id,
                url,
                TRAFFIC_ANALYSIS,
                network=True,
                resolve=False,
            )
        except Exception as exc:
            return False, f"scope check failed: {type(exc).__name__}"
        return bool(decision.allowed), str(decision.reason)

    def _target_url(self, ctx: ExecutionContext) -> tuple[str, str, int, str]:
        url = ctx.normalized_target
        if not url.startswith(("http://", "https://")):
            raise InputValidationError(
                "this operation requires a full http:// or https:// target URL"
            )
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise InputValidationError("target URL is not a valid HTTP(S) URL")
        host = parts.hostname.lower()
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError as exc:
            raise InputValidationError("target URL has an invalid port") from exc
        return url, host, port, parts.scheme

    # ------------------------------------------------------------- operations

    async def _capabilities(self, ctx: ExecutionContext) -> AdapterOutput:
        connection = await self._connection()
        try:
            tools = await connection.refresh_tools()
        except McpTimeoutError:
            raise
        except Exception as exc:
            raise ExecutionError(
                f"Burp tool discovery failed: {type(exc).__name__}: "
                f"{redact_text(str(exc), limit=2000)}"
            ) from exc
        professional = sorted(name for name in PROFESSIONAL_ONLY_TOOLS if name in tools)
        edition = "professional" if professional else "unknown"
        operations = {
            name: {
                "remote_tools": self._operation_tools(name),
                "available": self._operation_available(name, tools),
            }
            for name in self.spec.operations
        }
        remote_tools = []
        for name in sorted(tools):
            info = tools[name]
            entry: dict[str, Any] = {
                "name": name,
                "allowlisted": name in ALLOWED_REMOTE_TOOLS,
                "category": (
                    "allowlisted"
                    if name in ALLOWED_REMOTE_TOOLS
                    else "excluded"
                    if name in EXCLUDED_REMOTE_TOOLS
                    else "other"
                ),
                "schema_valid": info.schema_valid,
                "description": redact_text(info.description, limit=500),
            }
            if name in ALLOWED_REMOTE_TOOLS:
                entry["input_schema"] = redact_value(info.input_schema)
            remote_tools.append(entry)
        payload = {
            "server": connection.server.public() if connection.server else None,
            "edition": edition,
            "edition_evidence": {
                "professional_only_tools_present": professional,
                "note": (
                    "Absence of Professional-only tools is not proof of Community edition; "
                    "WireFox reports edition as unknown without reliable evidence."
                ),
            },
            "operations": operations,
            "allowlisted_remote_tools": sorted(ALLOWED_REMOTE_TOOLS),
            "missing_allowlisted_tools": sorted(ALLOWED_REMOTE_TOOLS - set(tools)),
            "remote_tools": remote_tools,
            "unsupported_capabilities": self._unsupported_capabilities(tools),
            "remote_metadata_is_untrusted": True,
            "policy_source": "wirefox",
        }
        raw = redact_text(json.dumps(payload, indent=2, default=str), limit=200_000)
        return AdapterOutput(
            items=[
                ctx.item(
                    "integration_capability",
                    "burp_suite",
                    "burp_suite",
                    attributes={
                        "edition": edition,
                        "remote_tools": len(tools),
                        "allowlisted_available": len(ALLOWED_REMOTE_TOOLS & set(tools)),
                    },
                )
            ],
            artifacts=[
                self._artifact(
                    "burp-capabilities.json",
                    raw,
                    "Discovered Burp MCP capabilities (untrusted remote metadata)",
                )
            ],
            metadata=payload,
        )

    async def _health_operation(self, ctx: ExecutionContext) -> AdapterOutput:
        health = await self._detailed_health(deep=True)
        self._last_health = health
        raw = redact_text(json.dumps(health, indent=2, default=str), limit=200_000)
        output = AdapterOutput(
            items=[
                ctx.item(
                    "health_status",
                    "burp_suite",
                    "burp_suite",
                    attributes={"ok": health.get("ok"), "reason": health.get("reason")},
                )
            ],
            artifacts=[self._artifact("burp-health.json", raw, "Burp MCP health check")],
            metadata={"health": health},
        )
        if not health.get("ok"):
            output.errors.append(str(health.get("reason") or "Burp MCP health check failed"))
        return output

    async def _proxy_history_search(self, ctx: ExecutionContext) -> AdapterOutput:
        params = ctx.params
        count = max(
            1,
            min(
                self._int_param(params, "count", 20),
                self.settings.burp_suite_max_history_items,
            ),
        )
        offset = max(0, self._int_param(params, "offset", 0))
        regex = params.get("regex")
        if regex is not None:
            regex = str(regex)
            if len(regex) > 500:
                raise InputValidationError("regex exceeds 500 characters")
            try:
                re.compile(regex)
            except re.error as exc:
                raise InputValidationError(f"invalid regex: {exc}") from exc
        connection = await self._connection()
        regex_tool = "get_proxy_http_history_regex"
        if regex and connection.has_tool(regex_tool):
            text, truncated = await self._call(
                ctx, regex_tool, {"regex": regex, "count": count, "offset": offset}
            )
            mode = "remote_regex"
        else:
            text, truncated = await self._call(
                ctx, "get_proxy_http_history", {"count": count, "offset": offset}
            )
            mode = "local_filter" if regex else "remote_page"
        items, unparsed, end = _split_history_items(text)
        output = await self._history_output(
            ctx,
            items=items,
            unparsed=unparsed,
            end=end,
            truncated=truncated,
            mode=mode,
            offset=offset,
            count=count,
            include_content=False,
            regex=regex,
        )
        if regex and mode == "local_filter":
            kept = []
            dropped = 0
            for item in items:
                haystack = json.dumps(item, default=str)
                try:
                    matched = re.search(regex, haystack) is not None
                except re.error:
                    matched = False
                if matched:
                    kept.append(item)
                else:
                    dropped += 1
            output = await self._history_output(
                ctx,
                items=kept,
                unparsed=unparsed,
                end=end,
                truncated=truncated,
                mode=mode,
                offset=offset,
                count=count,
                include_content=False,
                regex=regex,
            )
            output.metadata["filtered_by_local_regex"] = dropped
            output.metadata["local_regex_complete"] = False
            output.metadata["note"] = (
                "The remote regex tool was unavailable; WireFox filtered only the fetched page locally."
            )
        return output

    async def _proxy_history_read(self, ctx: ExecutionContext) -> AdapterOutput:
        index = max(0, self._int_param(ctx.params, "index", 0))
        text, truncated = await self._call(
            ctx, "get_proxy_http_history", {"count": 1, "offset": index}
        )
        items, unparsed, end = _split_history_items(text)
        return await self._history_output(
            ctx,
            items=items,
            unparsed=unparsed,
            end=end,
            truncated=truncated,
            mode="read_one",
            offset=index,
            count=1,
            include_content=True,
            regex=None,
        )

    async def _websocket_history_search(self, ctx: ExecutionContext) -> AdapterOutput:
        target_url = ctx.normalized_target
        if not target_url.startswith(("http://", "https://")):
            target_url = f"https://{target_url}/"
        allowed, reason = await self._scope_allowed(ctx, target_url)
        if not allowed:
            raise ScopeDeniedError(
                f"WebSocket history target is not covered by engagement scope: {reason}",
                details={"target": target_url},
            )
        target_host = (urlsplit(target_url).hostname or "").lower()
        if not target_host:
            raise InputValidationError("WebSocket history target has no hostname")
        params = ctx.params
        count = max(
            1,
            min(
                self._int_param(params, "count", 20),
                self.settings.burp_suite_max_history_items,
            ),
        )
        offset = max(0, self._int_param(params, "offset", 0))
        regex = params.get("regex")
        if regex is not None:
            regex = str(regex)
            if len(regex) > 500:
                raise InputValidationError("regex exceeds 500 characters")
            try:
                re.compile(regex)
            except re.error as exc:
                raise InputValidationError(f"invalid regex: {exc}") from exc
        connection = await self._connection()
        regex_tool = "get_proxy_websocket_history_regex"
        if regex and connection.has_tool(regex_tool):
            text, truncated = await self._call(
                ctx, regex_tool, {"regex": regex, "count": count, "offset": offset}
            )
            mode = "remote_regex"
        else:
            text, truncated = await self._call(
                ctx, "get_proxy_websocket_history", {"count": count, "offset": offset}
            )
            mode = "local_filter" if regex else "remote_page"
        items, unparsed, end = _split_history_items(text)
        matched: list[dict[str, Any]] = []
        filtered = 0
        host_token_re = re.compile(rf"(?<![A-Za-z0-9.-]){re.escape(target_host)}(?![A-Za-z0-9.-])", re.IGNORECASE)
        for item in items:
            payload = str(item.get("payload") or "")
            notes = str(item.get("notes") or "")
            haystack = f"{payload}\n{notes}"
            if not host_token_re.search(haystack):
                filtered += 1
                continue
            excluded = False
            for ex in ctx.engagement.excluded_domains:
                ex_re = re.compile(rf"(?<![A-Za-z0-9.-])(?:[A-Za-z0-9-]+\.)*{re.escape(ex)}(?![A-Za-z0-9.-])", re.IGNORECASE)
                if ex_re.search(haystack):
                    excluded = True
                    break
            if excluded or not is_domain_within_scope(
                target_host, ctx.engagement.domains, ctx.engagement.excluded_domains
            ):
                filtered += 1
                continue
            if regex and not re.search(regex, haystack, re.IGNORECASE):
                filtered += 1
                continue
            matched.append(item)
        previews = []
        raw_parts = []
        for item in matched:
            payload = redact_text(str(item.get("payload") or ""), limit=8000)
            notes = redact_text(str(item.get("notes") or ""), limit=2000)
            direction = str(item.get("direction") or "")
            previews.append(
                ctx.item(
                    "websocket_message",
                    f"{direction or 'unknown'}: {payload[:160]}",
                    "burp_suite",
                    attributes={
                        "direction": direction,
                        "payload_preview": payload[:2000],
                        "notes": notes,
                        "attribution": "payload_contains_target",
                    },
                )
            )
            raw_parts.append(
                f"direction: {direction}\nnotes: {notes}\npayload:\n{payload}\n"
            )
        metadata = {
            "mode": mode,
            "target_host": target_host,
            "requested_offset": offset,
            "requested_count": count,
            "returned": len(previews),
            "filtered_unattributed": filtered,
            "unparsed_items": len(unparsed),
            "end_of_history": end,
            "truncated": truncated,
            "attribution": "payload_contains_target",
            "redaction": "pattern-based",
            "remote_metadata_is_untrusted": True,
        }
        return AdapterOutput(
            items=previews,
            artifacts=[
                self._artifact(
                    "burp-websocket-history.txt",
                    "\n\n".join(raw_parts) or "No attributable WebSocket items.",
                    "Redacted Burp WebSocket history (in-scope matches only)",
                )
            ],
            metadata=metadata,
        )

    async def _history_output(
        self,
        ctx: ExecutionContext,
        *,
        items: list[dict[str, Any]],
        unparsed: list[str],
        end: bool,
        truncated: bool,
        mode: str,
        offset: int,
        count: int,
        include_content: bool,
        regex: str | None,
    ) -> AdapterOutput:
        results = []
        raw_parts: list[str] = []
        filtered = 0
        filtered_reasons: dict[str, int] = {}
        for item in items:
            if "__truncated__" in item:
                filtered += 1
                filtered_reasons["remote item was truncated before parsing"] = (
                    filtered_reasons.get("remote item was truncated before parsing", 0) + 1
                )
                continue
            request_raw = str(item.get("request") or "")
            response_raw = str(item.get("response") or "")
            notes_raw = str(item.get("notes") or "")
            try:
                parsed_request = _parse_request(request_raw)
            except InputValidationError:
                parsed_request = None
            attribution = _request_url(parsed_request) if parsed_request else None
            if attribution is None:
                filtered += 1
                filtered_reasons["item has no attributable host"] = (
                    filtered_reasons.get("item has no attributable host", 0) + 1
                )
                continue
            url, host, _port, scheme_inferred = attribution
            safe_url = redact_text(url, limit=2000)
            allowed, reason = await self._scope_allowed(ctx, url)
            if not allowed:
                filtered += 1
                filtered_reasons[reason[:160]] = filtered_reasons.get(reason[:160], 0) + 1
                continue
            parsed_response = _parse_response(response_raw)
            status = parsed_response.status if parsed_response else None
            request_redacted = redact_text(request_raw, limit=200_000)
            response_redacted = redact_text(response_raw, limit=200_000)
            notes_redacted = redact_text(notes_raw, limit=4000)
            attributes: dict[str, Any] = {
                "host": host,
                "method": parsed_request.method if parsed_request else None,
                "status": status,
                "request_bytes": len(request_raw.encode("utf-8", errors="replace")),
                "response_bytes": len(response_raw.encode("utf-8", errors="replace")),
                "scheme_inferred": scheme_inferred,
                "notes": notes_redacted,
                "request_preview": request_redacted[:2000],
                "response_preview": response_redacted[:2000],
                "scope_allowed": True,
            }
            if include_content:
                attributes["request"] = request_redacted[:16000]
                attributes["response"] = response_redacted[:16000]
            results.append(
                ctx.item(
                    "http_exchange",
                    f"{parsed_request.method if parsed_request else 'UNKNOWN'} {safe_url}",
                    "burp_suite",
                    attributes=attributes,
                )
            )
            raw_parts.append(
                "\n".join(
                    [
                        f"=== {parsed_request.method if parsed_request else 'UNKNOWN'} {safe_url} ===",
                        f"status: {status if status is not None else 'unparsed'}",
                        f"scheme_inferred: {scheme_inferred}",
                        "",
                        "--- request (redacted) ---",
                        request_redacted,
                        "",
                        "--- response (redacted) ---",
                        response_redacted,
                        "",
                        "--- notes (redacted) ---",
                        notes_redacted,
                    ]
                )
            )
        next_offset = offset + count if len(items) >= count and not end else None
        metadata: dict[str, Any] = {
            "mode": mode,
            "regex": regex,
            "requested_offset": offset,
            "requested_count": count,
            "returned": len(results),
            "filtered_out_of_scope_or_unattributable": filtered,
            "filtered_reasons": filtered_reasons,
            "unparsed_items": len(unparsed),
            "end_of_history": end,
            "next_offset": next_offset,
            "truncated": truncated,
            "redaction": "pattern-based",
            "scope_filtering": "per-item engagement scope validation; DNS resolution is not repeated for local history reads",
            "remote_metadata_is_untrusted": True,
        }
        return AdapterOutput(
            items=results,
            artifacts=[
                self._artifact(
                    "burp-proxy-history.txt",
                    "\n\n".join(raw_parts) or "No in-scope proxy history items.",
                    "Redacted Burp proxy history (in-scope items only)",
                )
            ],
            metadata=metadata,
        )

    async def _http_request(self, ctx: ExecutionContext) -> AdapterOutput:
        content, target_url, host, port, scheme, parsed = self._build_request(ctx)
        text, truncated = await self._call(
            ctx,
            "send_http1_request",
            {
                "content": content,
                "targetHostname": host,
                "targetPort": port,
                "usesHttps": scheme == "https",
            },
        )
        response = _parse_response(text)
        status = response.status if response else None
        headers = _redact_headers(response.headers) if response else {}
        body = redact_text(response.body, limit=200_000) if response else redact_text(text, limit=200_000)
        redirect: dict[str, Any] | None = None
        if response and status in _REDIRECT_STATUSES:
            locations = _header_values(response.headers, "location")
            if locations:
                location = locations[0]
                redirect_url = urljoin(target_url, location)
                allowed, reason = await self._scope_allowed(ctx, redirect_url)
                redirect = {
                    "status": status,
                    "location": redact_text(location, limit=2000),
                    "allowed": allowed,
                    "reason": reason,
                    "followed": False,
                    "note": "WireFox never follows redirects; re-run with an approved target if needed.",
                }
        attributes: dict[str, Any] = {
            "status": status,
            "reason": response.reason if response else None,
            "target": target_url,
            "request_bytes": len(content.encode("utf-8", errors="replace")),
            "response_bytes": len(text.encode("utf-8", errors="replace")),
            "headers": headers,
            "body_preview": body[:4000],
            "redirect": redirect,
            "request_sent": True,
        }
        raw = "\n".join(
            [
                f"=== request (redacted) ===\n{redact_text(content, limit=200_000)}",
                f"=== response (redacted) ===\n{redact_text(text, limit=200_000)}",
            ]
        )
        metadata = {
            "status": status,
            "target": target_url,
            "request_sent": True,
            "redirect": redirect,
            "truncated": truncated,
            "redaction": "pattern-based",
            "note": "Ordinary HTTP responses are traffic observations, not vulnerability findings.",
        }
        output = AdapterOutput(
            items=[
                ctx.item(
                    "http_response",
                    f"{status if status is not None else 'unparsed'} {target_url}",
                    "burp_suite",
                    attributes=attributes,
                )
            ],
            artifacts=[
                self._artifact(
                    "burp-http-exchange.txt",
                    raw,
                    "Redacted Burp HTTP request/response exchange",
                )
            ],
            metadata=metadata,
        )
        if response is None:
            output.errors.append("Burp returned a response that could not be parsed as HTTP/1.x")
        return output

    async def _repeater_create(self, ctx: ExecutionContext) -> AdapterOutput:
        content, target_url, host, port, scheme, _parsed = self._build_request(ctx)
        if ctx.scope is not None:
            allowed, reason = await self._scope_allowed(ctx, target_url)
            if not allowed:
                raise ScopeDeniedError(reason, details={"target": target_url})
        tab_name = ctx.params.get("tab_name")
        if tab_name is not None:
            tab_name = str(tab_name)[:200]
        text, truncated = await self._call(
            ctx,
            "create_repeater_tab",
            {
                "tabName": tab_name,
                "content": content,
                "targetHostname": host,
                "targetPort": port,
                "usesHttps": scheme == "https",
            },
        )
        safe_tab = redact_text(tab_name, limit=200) if tab_name else "(unnamed)"
        metadata = {
            "target": target_url,
            "tab_name": safe_tab,
            "sent": False,
            "remote_result": redact_text(text, limit=2000),
            "truncated": truncated,
            "note": (
                "create_repeater_tab only creates a Burp Repeater tab. Burp MCP exposes no "
                "remote repeater-send tool, so WireFox did not send this request."
            ),
        }
        return AdapterOutput(
            items=[
                ctx.item(
                    "repeater_tab",
                    safe_tab,
                    "burp_suite",
                    attributes={"target": target_url, "sent": False},
                )
            ],
            artifacts=[
                self._artifact(
                    "burp-repeater-tab.txt",
                    f"tab: {safe_tab}\ntarget: {target_url}\nsent: false\n\n"
                    f"{redact_text(content, limit=200_000)}",
                    "Redacted request placed in a Burp Repeater tab (not sent)",
                )
            ],
            metadata=metadata,
        )

    async def _encoding_transform(self, ctx: ExecutionContext) -> AdapterOutput:
        transform = str(ctx.params.get("transform") or "").strip().lower()
        tool = _TRANSFORMS.get(transform)
        if tool is None:
            raise InputValidationError(
                "transform must be one of url_encode, url_decode, base64_encode, base64_decode"
            )
        content = ctx.params.get("content")
        if not isinstance(content, str):
            raise InputValidationError("content must be a string")
        if len(content.encode("utf-8", errors="replace")) > self.settings.burp_suite_max_request_bytes:
            raise InputValidationError("content exceeds the configured Burp request size limit")
        redacted_content = redact_text(content, limit=200_000)
        if redacted_content != content:
            return AdapterOutput(
                items=[
                    ctx.item(
                        "encoded_value",
                        "[REDACTED]",
                        "burp_suite",
                        attributes={"transform": transform, "redacted_input": True},
                    )
                ],
                metadata={
                    "transform": transform,
                    "redacted_input": True,
                    "note": "Input matched WireFox secret patterns and was not sent to Burp.",
                },
            )
        text, truncated = await self._call(ctx, tool, {"content": content})
        result_text = redact_text(text, limit=self.settings.burp_suite_max_output_bytes)
        metadata = {
            "transform": transform,
            "input_bytes": len(content.encode("utf-8", errors="replace")),
            "output_bytes": len(result_text.encode("utf-8", errors="replace")),
            "truncated": truncated,
            "redacted_input": False,
        }
        return AdapterOutput(
            items=[
                ctx.item(
                    "encoded_value",
                    result_text[:2000],
                    "burp_suite",
                    attributes={"transform": transform, "truncated": truncated},
                )
            ],
            artifacts=[
                self._artifact(
                    f"burp-{transform}.txt",
                    result_text,
                    f"Burp {transform} result (redacted)",
                )
            ],
            metadata=metadata,
        )

    # ------------------------------------------------------------ health/plan

    async def _detailed_health(self, *, deep: bool) -> dict[str, Any]:
        checks: dict[str, Any] = {}
        errors = await self.validate_configuration()
        checks["enabled"] = {"ok": self.enabled, "value": self.enabled}
        checks["configuration"] = {"ok": not errors, "errors": errors}
        checks["endpoint"] = {"ok": not errors, "value": self._endpoint_summary()}
        if not self.enabled:
            return {
                "ok": False,
                "enabled": False,
                "configured": False,
                "reachable": False if deep else None,
                "checked": deep,
                "reason": "Burp Suite MCP integration is disabled",
                "checks": checks,
            }
        if errors:
            return {
                "ok": False,
                "enabled": True,
                "configured": False,
                "reachable": False if deep else None,
                "checked": deep,
                "reason": "; ".join(errors),
                "checks": checks,
            }
        if not deep:
            return {
                "ok": True,
                "enabled": True,
                "configured": True,
                "reachable": None,
                "checked": False,
                "reason": "configuration valid; connection not checked (use deep health)",
                "checks": checks,
                "endpoint": self._endpoint_summary(),
            }
        try:
            connection = await self._connection()
        except Exception as exc:
            checks["connection"] = {
                "ok": False,
                "error": redact_text(f"{type(exc).__name__}: {exc}", limit=2000),
            }
            return {
                "ok": False,
                "enabled": True,
                "configured": True,
                "reachable": False,
                "checked": True,
                "reason": redact_text(
                    f"connection failed: {type(exc).__name__}: {exc}", limit=2000
                ),
                "checks": checks,
                "endpoint": self._endpoint_summary(),
            }
        server = connection.server
        try:
            tools = await connection.refresh_tools()
        except Exception as exc:
            checks["connection"] = {"ok": False, "state": connection.state}
            checks["tools"] = {
                "ok": False,
                "error": redact_text(f"{type(exc).__name__}: {exc}", limit=2000),
            }
            return {
                "ok": False,
                "enabled": True,
                "configured": True,
                "reachable": False,
                "checked": True,
                "reason": (
                    f"tool discovery failed: {type(exc).__name__}: "
                    f"{redact_text(str(exc), limit=2000)}"
                ),
                "server": server.public() if server else None,
                "checks": checks,
                "endpoint": self._endpoint_summary(),
            }
        allowlisted = {name: tools[name] for name in ALLOWED_REMOTE_TOOLS if name in tools}
        valid_schemas = [name for name, info in allowlisted.items() if info.schema_valid and info.name_valid]
        invalid_schemas = sorted(set(allowlisted) - set(valid_schemas))
        missing_core = sorted(CORE_REMOTE_TOOLS - set(tools))
        operations = {
            name: {
                "available": self._operation_available(name, tools),
                "remote_tools": self._operation_tools(name),
            }
            for name in self.spec.operations
        }
        capabilities_ok = any(item["available"] for item in operations.values())
        checks["connection"] = {"ok": True, "state": connection.state}
        checks["initialization"] = {
            "ok": server is not None,
            "protocol_version": server.protocol_version if server else None,
        }
        checks["server_info"] = {
            "ok": server is not None,
            "name": server.name if server else None,
            "version": server.version if server else None,
        }
        checks["tools"] = {
            "ok": bool(allowlisted),
            "discovered": len(tools),
            "allowlisted": len(allowlisted),
            "missing_core": missing_core,
        }
        checks["schemas"] = {
            "ok": bool(valid_schemas) and not invalid_schemas,
            "valid": len(valid_schemas),
            "invalid": invalid_schemas,
        }
        checks["capabilities"] = {"ok": capabilities_ok, "operations": operations}
        checks["unsupported_capabilities"] = self._unsupported_capabilities(tools)
        professional = sorted(name for name in PROFESSIONAL_ONLY_TOOLS if name in tools)
        checks["edition"] = {
            "value": "professional" if professional else "unknown",
            "professional_only_tools_present": professional,
            "note": (
                "Absence of Professional-only tools is not proof of Community edition."
            ),
        }
        ok = (
            server is not None
            and bool(allowlisted)
            and bool(valid_schemas)
            and capabilities_ok
        )
        reason = (
            f"connected to {server.name} {server.version}; "
            f"{len(allowlisted)} allowlisted tools, {len(valid_schemas)} valid schemas"
            if server
            else "connected but server information is missing"
        )
        if missing_core:
            reason += f"; missing core tools: {', '.join(missing_core)}"
        if invalid_schemas:
            reason += f"; invalid schemas: {', '.join(invalid_schemas)}"
        return {
            "ok": ok,
            "enabled": True,
            "configured": True,
            "reachable": True,
            "checked": True,
            "reason": reason,
            "server": server.public() if server else None,
            "edition": checks["edition"]["value"],
            "checks": checks,
            "endpoint": self._endpoint_summary(),
        }

    def _operation_tools(self, operation: str) -> list[str]:
        return {
            "burp_capabilities": [],
            "burp_health_check": [],
            "proxy_history_search": ["get_proxy_http_history", "get_proxy_http_history_regex"],
            "proxy_history_read": ["get_proxy_http_history"],
            "websocket_history_search": [
                "get_proxy_websocket_history",
                "get_proxy_websocket_history_regex",
            ],
            "http_request": ["send_http1_request"],
            "repeater_create": ["create_repeater_tab"],
            "encoding_transform": [
                "url_encode",
                "url_decode",
                "base64_encode",
                "base64_decode",
            ],
        }.get(operation, [])

    def _operation_available(self, operation: str, tools: dict[str, McpTool]) -> bool:
        if operation in {"burp_capabilities", "burp_health_check"}:
            return True
        required = self._operation_tools(operation)
        if operation in {"proxy_history_search", "websocket_history_search"}:
            # Regex tools are optional; the base history tool is required.
            return required[0] in tools
        if operation == "encoding_transform":
            return all(name in tools for name in required)
        return all(name in tools for name in required)

    def _unsupported_capabilities(self, tools: dict[str, McpTool]) -> list[dict[str, Any]]:
        return [
            {
                "capability": "burp_scanner",
                "available_remotely": "get_scanner_issues" in tools,
                "exposed_by_wirefox": False,
                "reason": "Burp Scanner is Professional-only and is not exposed by WireFox.",
            },
            {
                "capability": "burp_collaborator",
                "available_remotely": bool(
                    {"generate_collaborator_payload", "get_collaborator_interactions"} & set(tools)
                ),
                "exposed_by_wirefox": False,
                "reason": "Collaborator is Professional-only and is not exposed by WireFox.",
            },
            {
                "capability": "repeater_send",
                "available_remotely": False,
                "exposed_by_wirefox": False,
                "reason": "Burp MCP has no remote repeater-send tool; repeater_create only creates a tab.",
            },
            {
                "capability": "intruder",
                "available_remotely": "send_to_intruder" in tools,
                "exposed_by_wirefox": False,
                "reason": "Unrestricted Intruder automation is not exposed.",
            },
            {
                "capability": "intercept_and_task_control",
                "available_remotely": bool(
                    {"set_proxy_intercept_state", "set_task_execution_engine_state"} & set(tools)
                ),
                "exposed_by_wirefox": False,
                "reason": "Intercept and task-engine controls are not exposed.",
            },
            {
                "capability": "configuration_editing",
                "available_remotely": bool(
                    {
                        "output_project_options",
                        "output_user_options",
                        "set_project_options",
                        "set_user_options",
                    }
                    & set(tools)
                ),
                "exposed_by_wirefox": False,
                "reason": "Project/user option editing is not exposed.",
            },
            {
                "capability": "active_editor",
                "available_remotely": bool(
                    {"get_active_editor_contents", "set_active_editor_contents"} & set(tools)
                ),
                "exposed_by_wirefox": False,
                "reason": "Active editor read/write is not exposed.",
            },
        ]

    # ------------------------------------------------------------ HTTP builder

    def _build_request(
        self, ctx: ExecutionContext
    ) -> tuple[str, str, str, int, str, ParsedRequest]:
        target_url, host, port, scheme = self._target_url(ctx)
        params = ctx.params
        raw_content = params.get("content")
        if raw_content is not None:
            if not isinstance(raw_content, str):
                raise InputValidationError("content must be a string")
            if "\x00" in raw_content:
                raise InputValidationError("content contains a NUL byte")
            if len(raw_content.encode("utf-8", errors="replace")) > self.settings.burp_suite_max_request_bytes:
                raise InputValidationError("content exceeds the configured Burp request size limit")
            parsed = _parse_request(raw_content, strict=True)
            self._validate_raw_request(parsed, target_url, host, port, scheme)
            # Re-serialize canonically so Burp receives the exact parsed AST without smuggling differentials.
            canonical_lines = [f"{parsed.method} {parsed.target} {parsed.version}"]
            canonical_lines.extend(f"{name}: {value}" for name, value in parsed.headers)
            canonical = "\r\n".join(canonical_lines) + "\r\n\r\n" + parsed.body
            return canonical, target_url, host, port, scheme, parsed

        method = str(params.get("method") or "GET").upper()
        if not _METHOD.match(method):
            raise InputValidationError(f"invalid HTTP method: {method!r}")
        if method == "CONNECT":
            raise InputValidationError("CONNECT requests are not supported")
        path = params.get("path")
        if path is None:
            parts = urlsplit(target_url)
            path = f"{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
        if not isinstance(path, str):
            raise InputValidationError("path must be a string")
        if path.startswith(("http://", "https://")):
            absolute = urlsplit(path)
            if absolute.username or absolute.password:
                raise InputValidationError("absolute request target must not contain credentials")
            if absolute.port == 0:
                raise InputValidationError("absolute request target has an invalid port")
            try:
                absolute_port = absolute.port if absolute.port is not None else (443 if absolute.scheme == "https" else 80)
            except ValueError as exc:
                raise InputValidationError("absolute request target has an invalid port") from exc
            if (
                absolute.scheme != scheme
                or (absolute.hostname or "").lower() != host
                or absolute_port != port
            ):
                raise InputValidationError("absolute request target must match the authorized target")
            path = f"{absolute.path or '/'}" + (f"?{absolute.query}" if absolute.query else "")
        if not path.startswith("/") and not (method == "OPTIONS" and path == "*"):
            raise InputValidationError("path must start with '/'")
        if any(char in path for char in "\x00\r\n"):
            raise InputValidationError("path contains control characters")

        headers_raw = params.get("headers") or {}
        if not isinstance(headers_raw, dict):
            raise InputValidationError("headers must be an object of header name/value strings")
        headers: dict[str, str] = {}
        for name, value in headers_raw.items():
            header_name = str(name)
            header_value = str(value)
            if not _HEADER_NAME.match(header_name):
                raise InputValidationError(f"invalid header name: {header_name[:80]!r}")
            if any(char in header_value for char in "\r\n\x00"):
                raise InputValidationError(f"header {header_name!r} contains control characters")
            lowered = header_name.lower()
            if lowered in {"content-length", "transfer-encoding"}:
                raise InputValidationError(
                    f"{header_name} is managed by WireFox and cannot be supplied"
                )
            if lowered == "host":
                header_host, header_port = _parse_host_header(header_value)
                expected_port = header_port if header_port is not None else (443 if scheme == "https" else 80)
                if header_host != host or expected_port != port:
                    raise InputValidationError(
                        "Host header does not match the authorized target host and port"
                    )
                continue
            headers[header_name] = header_value
        body = params.get("body")
        if body is None:
            body = ""
        if not isinstance(body, str):
            raise InputValidationError("body must be a string")
        if any(char in body for char in "\x00"):
            raise InputValidationError("body contains a NUL byte")
        headers.setdefault("User-Agent", self.settings.user_agent)
        headers["Host"] = _format_host(host, port, scheme)
        body_bytes = body.encode("utf-8", errors="replace")
        if body:
            headers["Content-Length"] = str(len(body_bytes))
        lines = [f"{method} {path} HTTP/1.1"]
        lines.extend(f"{name}: {value}" for name, value in headers.items())
        content = "\r\n".join(lines) + "\r\n\r\n" + body
        if len(content.encode("utf-8", errors="replace")) > self.settings.burp_suite_max_request_bytes:
            raise InputValidationError("request exceeds the configured Burp request size limit")
        parsed = _parse_request(content)
        self._validate_raw_request(parsed, target_url, host, port, scheme)
        return content, target_url, host, port, scheme, parsed

    def _validate_raw_request(
        self,
        parsed: ParsedRequest,
        target_url: str,
        host: str,
        port: int,
        scheme: str,
    ) -> None:
        if parsed.method == "CONNECT":
            raise InputValidationError("CONNECT requests are not supported")
        target = parsed.target
        if target.startswith(("http://", "https://")):
            absolute = urlsplit(target)
            if absolute.username or absolute.password:
                raise InputValidationError(
                    "absolute request target must not contain credentials"
                )
            if absolute.port == 0:
                raise InputValidationError("absolute request target has an invalid port")
            try:
                absolute_port = absolute.port if absolute.port is not None else (443 if absolute.scheme == "https" else 80)
            except ValueError as exc:
                raise InputValidationError(
                    "absolute request target has an invalid port"
                ) from exc
            if (
                absolute.scheme != scheme
                or (absolute.hostname or "").lower() != host
                or absolute_port != port
            ):
                raise InputValidationError(
                    "absolute request target does not match the authorized target"
                )
        elif not target.startswith("/") and not (parsed.method == "OPTIONS" and target == "*"):
            raise InputValidationError("request target must be origin-form (start with '/')")
        hosts = _header_values(parsed.headers, "host")
        if len(hosts) != 1:
            raise InputValidationError(
                "HTTP requests must include exactly one Host header"
                if len(hosts) == 0
                else "request contains multiple Host headers"
            )
        header_host, header_port = _parse_host_header(hosts[0])
        expected_port = header_port if header_port is not None else (443 if scheme == "https" else 80)
        if header_host != host or expected_port != port:
            raise InputValidationError(
                "Host header does not match the authorized target host and port"
            )
        transfer_encoding = _header_values(parsed.headers, "transfer-encoding")
        if transfer_encoding:
            raise InputValidationError("Transfer-Encoding is not supported for Burp HTTP requests")
        content_lengths = _header_values(parsed.headers, "content-length")
        if content_lengths:
            if len(content_lengths) > 1:
                raise InputValidationError("request contains multiple Content-Length headers")
            raw_cl = content_lengths[0].strip()
            if not raw_cl.isascii() or not raw_cl.isdigit():
                raise InputValidationError("Content-Length is not a non-negative integer")
            declared = int(raw_cl)
            actual = len(parsed.body.encode("utf-8", errors="replace"))
            if declared != actual:
                raise InputValidationError(
                    f"Content-Length {declared} does not match the {actual}-byte body"
                )
        elif parsed.body:
            raise InputValidationError("requests with a body must declare Content-Length")
        # target_url is accepted for signature clarity and future host rechecks.
        _ = target_url
