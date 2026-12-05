"""Long-lived outbound MCP connections built on the official Python SDK.

A connection owns one asyncio task. That task enters the official transport
context (SSE, STDIO or Streamable HTTP), enters ``ClientSession``, initializes
the session and then serves calls from a queue. Keeping the transport and the
session in the same task avoids anyio cancel-scope leaks on shutdown and makes
cancellation and reconnect behaviour predictable.

Remote tool metadata is cached for display only. Policy, allowlists and
operation names live in WireFox, never in the remote server's metadata.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx2
import mcp.types as mcp_types
from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from wirefox.core.errors import McpClientError, McpTimeoutError, UnsupportedOperationError
from wirefox.core.sanitization import redact_text, sanitize_text
from wirefox.utils.logging import get_logger

log = get_logger(__name__)

McpTransportKind = Literal["sse", "stdio", "streamable-http"]
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_MAX_TOOL_PAGES = 20
_MAX_TOOLS_TOTAL = 500
_MAX_SCHEMA_BYTES = 131_072
_CLOSE_TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class McpTransportConfig:
    """Everything needed to establish one remote MCP session.

    ``env`` is passed to STDIO children. It is part of the connection
    fingerprint but is never included in logs or repr output.
    """

    name: str
    transport: McpTransportKind
    url: str | None = None
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    connect_timeout_seconds: float = 10.0
    call_timeout_seconds: float = 60.0
    max_concurrency: int = 4
    max_response_bytes: int = 4 * 1024 * 1024
    client_name: str = "wirefox-mcp"
    client_version: str = "0.1.0"

    def fingerprint(self) -> str:
        payload = {
            "name": self.name,
            "transport": self.transport,
            "url": self.url,
            "command": self.command,
            "args": list(self.args),
            "env": sorted(self.env.items()),
            "headers": sorted(self.headers.items()),
            "connect_timeout": self.connect_timeout_seconds,
            "call_timeout": self.call_timeout_seconds,
            "max_concurrency": self.max_concurrency,
            "max_response_bytes": self.max_response_bytes,
            "client_name": self.client_name,
            "client_version": self.client_version,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()

    def __repr__(self) -> str:
        endpoint = self.url or (self.command or "")
        return f"McpTransportConfig(name={self.name!r}, transport={self.transport!r}, endpoint={endpoint!r})"


@dataclass(frozen=True)
class McpServerMetadata:
    protocol_version: str
    name: str
    version: str
    title: str | None = None
    instructions_present: bool = False
    capabilities: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "name": self.name,
            "version": self.version,
            "title": self.title,
            "instructions_present": self.instructions_present,
            "capabilities": sorted(self.capabilities),
        }


@dataclass(frozen=True)
class McpTool:
    """One remote tool as reported by the server. Treat all fields as untrusted."""

    name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None
    schema_valid: bool
    name_valid: bool


@dataclass
class _Request:
    kind: Literal["call", "list_tools", "ping"]
    future: asyncio.Future[Any]
    tool: str | None = None
    arguments: dict[str, Any] | None = None
    timeout: float | None = None


def _tool_from_sdk(tool: Any) -> McpTool:
    raw_name = str(getattr(tool, "name", "") or "")
    name_valid = bool(_TOOL_NAME.match(raw_name))
    raw_schema = getattr(tool, "input_schema", None)
    schema_valid = isinstance(raw_schema, dict)
    schema: dict[str, Any] = raw_schema if isinstance(raw_schema, dict) else {}
    if schema_valid:
        schema_type = schema.get("type")
        if schema_type not in (None, "object"):
            schema_valid = False
        properties = schema.get("properties")
        if properties is not None and (
            not isinstance(properties, dict) or not all(isinstance(v, dict) for v in properties.values())
        ):
            schema_valid = False
        try:
            if len(json.dumps(schema, default=str)) > _MAX_SCHEMA_BYTES:
                schema_valid = False
        except Exception:
            schema_valid = False
    raw_desc = str(getattr(tool, "description", "") or "")[:2000]
    try:
        clean_desc = sanitize_text(raw_desc, max_length=2000)
    except ValueError:
        clean_desc = raw_desc[:2000]
    raw_output = getattr(tool, "output_schema", None)
    return McpTool(
        name=raw_name,
        description=clean_desc,
        input_schema=schema,
        output_schema=raw_output if isinstance(raw_output, dict) else None,
        schema_valid=schema_valid,
        name_valid=name_valid,
    )


class McpConnection:
    """One initialized MCP session served by a dedicated asyncio task."""

    def __init__(self, config: McpTransportConfig) -> None:
        self.config = config
        self._queue: asyncio.Queue[_Request | None] = asyncio.Queue()
        self._ready = asyncio.Event()
        self._stop = asyncio.Event()
        self._start_lock = asyncio.Lock()
        self._call_semaphore = asyncio.Semaphore(max(1, config.max_concurrency))
        self._task: asyncio.Task[None] | None = None
        self._state = "new"
        self._error: BaseException | None = None
        self._server: McpServerMetadata | None = None
        self._tools: dict[str, McpTool] = {}
        self._started = False

    # ------------------------------------------------------------------ state

    @property
    def state(self) -> str:
        return self._state

    @property
    def is_ready(self) -> bool:
        return (
            self._state == "ready"
            and self._task is not None
            and not self._task.done()
            and not self._stop.is_set()
        )

    @property
    def server(self) -> McpServerMetadata | None:
        return self._server

    @property
    def tools(self) -> dict[str, McpTool]:
        return dict(self._tools)

    def has_tool(self, name: str) -> bool:
        return name in self._tools

    # --------------------------------------------------------------- lifecycle

    async def start(self) -> None:
        """Start the worker and wait for initialize plus tool discovery."""

        if self.is_ready:
            return
        async with self._start_lock:
            if self.is_ready:
                return
            if self._task is None or self._task.done():
                self._ready.clear()
                self._stop.clear()
                self._error = None
                self._state = "connecting"
                self._task = asyncio.create_task(
                    self._run(), name=f"wirefox-mcp-client-{self.config.name}"
                )
            try:
                await asyncio.wait_for(
                    self._ready.wait(), timeout=self.config.connect_timeout_seconds
                )
            except TimeoutError as exc:
                await self.close()
                raise McpTimeoutError(
                    f"MCP endpoint {self.config.name} did not initialize within "
                    f"{self.config.connect_timeout_seconds:.0f}s"
                ) from exc
            if self._error is not None:
                raise McpClientError(
                    f"MCP endpoint {self.config.name} failed to initialize: "
                    f"{type(self._error).__name__}: {self._error}"
                ) from self._error
            if not self.is_ready:
                raise McpClientError(
                    f"MCP endpoint {self.config.name} closed before it became ready"
                )
            self._started = True

    async def close(self) -> None:
        """Stop the worker and unwind the transport in the worker's own task."""

        self._stop.set()
        task = self._task
        if task is None:
            return
        if asyncio.current_task() is task:
            return
        with contextlib.suppress(asyncio.QueueFull):
            self._queue.put_nowait(None)
        try:
            await asyncio.wait_for(task, timeout=_CLOSE_TIMEOUT_SECONDS)
        except TimeoutError:
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        except asyncio.CancelledError:
            task.cancel()
            raise
        finally:
            self._fail_pending(McpClientError(f"MCP endpoint {self.config.name} is closed"))

    # ------------------------------------------------------------------ worker

    @contextlib.asynccontextmanager
    async def _open_transport(self) -> Any:
        def _http_client_factory(
            headers: dict[str, str] | None = None,
            timeout: httpx2.Timeout | None = None,
            auth: httpx2.Auth | None = None,
        ) -> httpx2.AsyncClient:
            merged_headers = dict(self.config.headers)
            if headers:
                merged_headers.update(headers)
            effective_timeout = timeout or httpx2.Timeout(
                self.config.connect_timeout_seconds,
                read=max(300.0, self.config.call_timeout_seconds * 2),
            )
            kwargs: dict[str, Any] = {"timeout": effective_timeout, "trust_env": False}
            if merged_headers:
                kwargs["headers"] = merged_headers
            if auth is not None:
                kwargs["auth"] = auth
            return httpx2.AsyncClient(**kwargs)

        if self.config.transport == "sse":
            if not self.config.url:
                raise McpClientError("SSE transport requires a URL")
            async with sse_client(
                self.config.url,
                headers=dict(self.config.headers) or None,
                timeout=self.config.connect_timeout_seconds,
                sse_read_timeout=max(300.0, self.config.call_timeout_seconds * 2),
                httpx_client_factory=_http_client_factory,
            ) as streams:
                yield streams
            return
        if self.config.transport == "streamable-http":
            if not self.config.url:
                raise McpClientError("Streamable HTTP transport requires a URL")
            async with _http_client_factory() as http_client, streamable_http_client(
                self.config.url,
                http_client=http_client,
            ) as streams:
                yield streams
            return
        if not self.config.command:
            raise McpClientError("STDIO transport requires a command")
        async with stdio_client(
            StdioServerParameters(
                command=self.config.command,
                args=list(self.config.args),
                env=dict(self.config.env) or None,
            )
        ) as streams:
            yield streams

    async def _run(self) -> None:
        try:
            async with self._open_transport() as streams, ClientSession(
                streams[0],
                streams[1],
                read_timeout_seconds=self.config.call_timeout_seconds,
                client_info=mcp_types.Implementation(
                    name=self.config.client_name,
                    version=self.config.client_version,
                ),
            ) as session:
                initialized = await session.initialize()
                server_info = initialized.server_info
                clean_title = str(getattr(server_info, "title", "") or "")[:200]
                self._server = McpServerMetadata(
                    protocol_version=sanitize_text(str(initialized.protocol_version), max_length=64),
                    name=sanitize_text(str(server_info.name), max_length=200),
                    version=sanitize_text(str(server_info.version), max_length=200),
                    title=(sanitize_text(clean_title, max_length=200) if clean_title else None),
                    instructions_present=bool(getattr(initialized, "instructions", None)),
                    capabilities=initialized.capabilities.model_dump(
                        mode="json", exclude_none=True
                    ),
                )
                self._tools = await self._list_all_tools(session)
                self._state = "ready"
                self._ready.set()
                await self._serve(session)
        except asyncio.CancelledError:
            self._state = "closed"
            raise
        except BaseException as exc:  # keep the error for the next caller
            self._error = exc
            self._state = "failed"
            log.warning(
                "mcp_client_failed",
                extra={"endpoint": self.config.name, "error": redact_text(f"{type(exc).__name__}: {exc}")},
            )
        finally:
            if self._state == "ready":
                self._state = "closed"
            self._ready.set()
            self._stop.set()
            self._fail_pending(McpClientError(f"MCP endpoint {self.config.name} is closed"))

    async def _serve(self, session: ClientSession) -> None:
        in_flight: set[asyncio.Task[None]] = set()

        async def dispatch(request: _Request) -> None:
            try:
                result: Any
                if request.kind == "call":
                    assert request.tool is not None
                    call_timeout = request.timeout or self.config.call_timeout_seconds
                    result = await asyncio.wait_for(
                        session.call_tool(
                            request.tool,
                            request.arguments or {},
                            read_timeout_seconds=call_timeout,
                        ),
                        timeout=call_timeout,
                    )
                elif request.kind == "list_tools":
                    self._tools = await self._list_all_tools(session)
                    result = self._tools
                else:
                    result = await asyncio.wait_for(
                        session.send_ping(),
                        timeout=self.config.connect_timeout_seconds,
                    )
            except asyncio.CancelledError:
                if not request.future.done():
                    request.future.cancel()
            except BaseException as exc:
                if not request.future.done():
                    request.future.set_exception(exc)
            else:
                if not request.future.done():
                    request.future.set_result(result)

        try:
            while not self._stop.is_set():
                request = await self._queue.get()
                if request is None:
                    return
                task = asyncio.create_task(dispatch(request))
                in_flight.add(task)
                task.add_done_callback(in_flight.discard)

                def _cancel_task(fut: asyncio.Future[Any], t: asyncio.Task[None] = task) -> None:
                    if fut.cancelled() and not t.done():
                        t.cancel()

                request.future.add_done_callback(_cancel_task)
        finally:
            for t in list(in_flight):
                t.cancel()
            if in_flight:
                await asyncio.gather(*in_flight, return_exceptions=True)

    async def _list_all_tools(self, session: ClientSession) -> dict[str, McpTool]:
        discovered: dict[str, McpTool] = {}
        cursor: str | None = None
        for _ in range(_MAX_TOOL_PAGES):
            params = (
                mcp_types.PaginatedRequestParams(cursor=cursor) if cursor else None
            )
            page = await session.list_tools(params=params)
            for tool in page.tools:
                info = _tool_from_sdk(tool)
                if info.name:
                    discovered[info.name] = info
                if len(discovered) >= _MAX_TOOLS_TOTAL:
                    return discovered
            cursor = page.next_cursor
            if not cursor:
                break
        return discovered

    # -------------------------------------------------------------------- calls

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        if not self.is_ready:
            raise McpClientError(f"MCP endpoint {self.config.name} is not connected")
        async with self._call_semaphore:
            future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
            await self._queue.put(
                _Request(kind="call", future=future, tool=name, arguments=arguments, timeout=timeout)
            )
            try:
                result = await asyncio.wait_for(
                    future, timeout=timeout or self.config.call_timeout_seconds
                )
            except TimeoutError as exc:
                future.cancel()
                raise McpTimeoutError(
                    f"MCP tool {name!r} on {self.config.name} exceeded "
                    f"{timeout or self.config.call_timeout_seconds:.0f}s"
                ) from exc
            self._enforce_response_limit(name, result)
            return result

    def _enforce_response_limit(self, tool_name: str, result: Any) -> None:
        limit = self.config.max_response_bytes
        if limit <= 0 or result is None:
            return
        try:
            payload = (
                result.model_dump(mode="json")
                if hasattr(result, "model_dump")
                else result
            )
            encoded = json.dumps(payload, default=str).encode("utf-8", errors="replace")
        except Exception:
            encoded = str(result).encode("utf-8", errors="replace")
        if len(encoded) > limit:
            raise McpClientError(
                f"MCP tool {tool_name!r} response ({len(encoded)} bytes) exceeded limit ({limit} bytes)"
            )

    async def refresh_tools(self) -> dict[str, McpTool]:
        if not self.is_ready:
            raise McpClientError(f"MCP endpoint {self.config.name} is not connected")
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        await self._queue.put(_Request(kind="list_tools", future=future))
        try:
            return await asyncio.wait_for(future, timeout=self.config.call_timeout_seconds)
        except TimeoutError as exc:
            future.cancel()
            raise McpTimeoutError(
                f"MCP tool discovery on {self.config.name} timed out"
            ) from exc

    async def ping(self) -> None:
        if not self.is_ready:
            raise McpClientError(f"MCP endpoint {self.config.name} is not connected")
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        await self._queue.put(_Request(kind="ping", future=future))
        try:
            await asyncio.wait_for(future, timeout=self.config.connect_timeout_seconds)
        except TimeoutError as exc:
            future.cancel()
            raise McpTimeoutError(f"MCP ping on {self.config.name} timed out") from exc

    def _fail_pending(self, error: BaseException) -> None:
        while True:
            try:
                request = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            if request is not None and not request.future.done():
                request.future.set_exception(error)


class McpClientManager:
    """Owns at most one connection per named remote endpoint."""

    def __init__(self) -> None:
        self._connections: dict[str, McpConnection] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._manager_lock = asyncio.Lock()

    def _lock(self, name: str) -> asyncio.Lock:
        lock = self._locks.get(name)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[name] = lock
        return lock

    async def connection(
        self, config: McpTransportConfig, *, refresh: bool = False
    ) -> McpConnection:
        """Return a live connection, reconnecting if the old one died."""

        async with self._lock(config.name):
            existing = self._connections.get(config.name)
            if (
                existing is not None
                and existing.is_ready
                and existing.config.fingerprint() == config.fingerprint()
                and not refresh
            ):
                return existing
            if existing is not None:
                await existing.close()
            connection = McpConnection(config)
            self._connections[config.name] = connection
            try:
                await connection.start()
            except BaseException:
                self._connections.pop(config.name, None)
                await connection.close()
                raise
            return connection

    async def invalidate(self, name: str) -> None:
        async with self._lock(name):
            connection = self._connections.pop(name, None)
            if connection is not None:
                await connection.close()

    async def call_tool(
        self,
        config: McpTransportConfig,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        connection = await self.connection(config)
        try:
            return await connection.call_tool(name, arguments, timeout=timeout)
        except McpClientError:
            if not connection.is_ready:
                await self.invalidate(config.name)
            raise

    async def call_allowed_tool(
        self,
        config: McpTransportConfig,
        allowlist: Iterable[str],
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        """Call a remote tool only when present in the explicit allowlist with valid metadata."""

        allowed = frozenset(allowlist)
        if name not in allowed:
            raise UnsupportedOperationError(
                f"remote MCP tool {name!r} is not in WireFox's explicit allowlist for {config.name}"
            )
        connection = await self.connection(config)
        tool = connection.tools.get(name)
        if tool is None:
            raise UnsupportedOperationError(
                f"remote MCP tool {name!r} is not advertised by {config.name}"
            )
        if not tool.name_valid or not tool.schema_valid:
            raise McpClientError(
                f"remote MCP tool {name!r} on {config.name} failed schema/name validation"
            )
        return await self.call_tool(config, name, arguments, timeout=timeout)

    async def close(self) -> None:
        async with self._manager_lock:
            names = list(self._connections)
        for name in names:
            with contextlib.suppress(BaseException):
                await self.invalidate(name)

    def snapshot(self) -> dict[str, Any]:
        return {
            name: {
                "state": connection.state,
                "transport": connection.config.transport,
                "server": connection.server.public() if connection.server else None,
                "tools": len(connection.tools),
            }
            for name, connection in sorted(self._connections.items())
        }
