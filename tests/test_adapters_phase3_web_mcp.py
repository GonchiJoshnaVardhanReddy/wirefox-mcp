"""Offline fixture and mock-MCP server tests for Phase 3 web/API and Caido MCP."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.errors import (
    ExecutionError,
    InputValidationError,
    McpClientError,
    McpTimeoutError,
    ScopeDeniedError,
    UnsupportedOperationError,
)
from wirefox.core.process_manager import CommandOutput
from wirefox.core.scope import ScopeEngine
from wirefox.integrations.adapters.caido_mcp import (
    ALLOWED_READONLY_REMOTE_TOOLS,
    EXCLUDED_MUTATING_TOOLS,
    CaidoMcpAdapter,
)
from wirefox.integrations.adapters.web_api_testing import (
    DalfoxAdapter,
    JwtToolAdapter,
    MitmproxyAdapter,
    PostmanAdapter,
    RestlerAdapter,
    SchemathesisAdapter,
)
from wirefox.integrations.catalogue import build_registry
from wirefox.mcp_clients.client import McpClientManager, McpServerMetadata, McpTool
from wirefox.schemas.common import ToolState
from wirefox.schemas.scopes import Engagement, ScopeDecision
from wirefox.storage.db import SqlAlchemyStore


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _ctx(
    settings: Settings,
    engagement: Engagement,
    tool: str,
    operation: str,
    target: str,
    workdir: Path,
    *,
    kind: str = "url",
    params: dict[str, Any] | None = None,
    scope: Any = None,
) -> ExecutionContext:
    workdir.mkdir(parents=True, exist_ok=True)
    return ExecutionContext(
        settings=settings,
        engagement=engagement,
        scope_decision=ScopeDecision(
            allowed=True,
            reason="ok",
            engagement_id=engagement.id,
            normalized_target=target,
            target_kind=kind,
        ),
        tool=tool,
        operation=operation,
        target=target,
        normalized_target=target,
        params=params or {},
        scan_id=f"scan_{tool}_{operation}",
        workdir=workdir,
        runner=None,
        http=None,
        scope=scope,
    )


class _MockCaidoConnection:
    def __init__(self, tools: dict[str, McpTool], responses: dict[str, Any]) -> None:
        self.tools = tools
        self.responses = responses
        self.is_ready = True
        self.server = McpServerMetadata(
            protocol_version="2025-03-26",
            name="caido-mcp-server",
            version="4.0.0",
        )
        self.ping_count = 0
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def has_tool(self, name: str) -> bool:
        return name in self.tools

    async def ping(self) -> None:
        self.ping_count += 1

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, *, timeout=None) -> Any:
        self.calls.append((name, arguments or {}))
        val = self.responses.get(name)
        if isinstance(val, Exception):
            raise val
        return val


def _caido_settings(settings: Settings, **overrides: Any) -> Settings:
    data = {
        "caido_mcp_enabled": True,
        "caido_mcp_transport": "streamable-http",
        "caido_mcp_url": "http://127.0.0.1:8085/mcp",
        "caido_url": "http://127.0.0.1:8080",
        "caido_access_token": "caido-secret-token",
    }
    data.update(overrides)
    return settings.model_copy(update=data)


async def test_caido_mcp_disabled_by_default_and_validates_endpoint(settings: Settings) -> None:
    registry = build_registry(settings)
    try:
        report = await registry.status("caido_mcp")
        assert report.status is ToolState.DISABLED
    finally:
        await registry.close()

    bad_remote = _caido_settings(
        settings, caido_mcp_url="http://caido.internal.example/mcp", caido_mcp_allow_remote_endpoint=False
    )
    errs = await CaidoMcpAdapter(bad_remote).validate_configuration()
    assert any("loopback" in err for err in errs)


async def test_caido_mcp_mock_server_discovery_allowlist_scope_and_redaction(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    cfg = _caido_settings(settings)
    tools = {
        "caido_list_requests": McpTool("caido_list_requests", "List requests", {"type": "object"}, None, True, True),
        "caido_get_request": McpTool("caido_get_request", "Get request", {"type": "object"}, None, True, True),
        "caido_list_sitemap": McpTool("caido_list_sitemap", "List sitemap", {"type": "object"}, None, True, True),
        "caido_list_findings": McpTool("caido_list_findings", "List findings", {"type": "object"}, None, True, True),
        "send_request": McpTool("send_request", "Mutate/send", {"type": "object"}, None, True, True),
        "start_automate": McpTool("start_automate", "Fuzz", {"type": "object"}, None, True, True),
    }
    responses = {
        "caido_list_requests": SimpleNamespace(
            is_error=False,
            structured_content={
                "requests": [
                    {
                        "id": "req_1",
                        "host": "api.example.com",
                        "url": "https://api.example.com/v1/me",
                        "method": "GET",
                        "statusCode": 200,
                        "authorization": "Bearer top-secret-jwt",
                    },
                    {
                        "id": "req_2",
                        "host": "secret.example.com",
                        "url": "https://secret.example.com/admin",
                        "method": "GET",
                    },
                    {
                        "id": "req_3",
                        "host": "unrelated.org",
                        "url": "https://unrelated.org/",
                        "method": "GET",
                    },
                ]
            },
        ),
        "caido_list_findings": SimpleNamespace(
            is_error=False,
            structured_content={
                "findings": [
                    {"id": "f1", "title": "Verbose Header", "host": "example.com", "url": "https://example.com/"}
                ]
            },
        ),
    }
    conn = _MockCaidoConnection(tools, responses)
    manager = McpClientManager()

    async def fake_connection(c: Any, *, refresh: bool = False) -> Any:
        return conn

    manager.connection = fake_connection  # type: ignore[method-assign]
    adapter = CaidoMcpAdapter(cfg, mcp_clients=manager)

    # Capabilities expose only read-only tools and block mutating tools
    cap_out = await adapter.execute(
        _ctx(cfg, engagement, "caido_mcp", "caido_capabilities", "example.com", tmp_path / "c1", kind="domain")
    )
    assert "send_request" in cap_out.metadata["blocked_remote_tools"]
    assert "start_automate" in cap_out.metadata["blocked_remote_tools"]
    assert all(item.value in ALLOWED_READONLY_REMOTE_TOOLS for item in cap_out.items)
    assert EXCLUDED_MUTATING_TOOLS.isdisjoint(ALLOWED_READONLY_REMOTE_TOOLS)

    # History search post-filters out-of-scope and redacts secrets
    hist_out = await adapter.execute(
        _ctx(cfg, engagement, "caido_mcp", "proxy_history_search", "https://api.example.com", tmp_path / "c2")
    )
    assert len(hist_out.items) == 1
    assert hist_out.items[0].value == "https://api.example.com/v1/me"
    assert hist_out.metadata["filtered_out_of_scope"] == 2
    assert "top-secret-jwt" not in hist_out.artifacts[0].data.decode("utf-8")

    # Findings list
    fnd_out = await adapter.execute(
        _ctx(cfg, engagement, "caido_mcp", "findings_list", "example.com", tmp_path / "c3", kind="domain")
    )
    assert len(fnd_out.findings) == 1

    # Disallowed remote tool rejected at manager allowlist
    with pytest.raises(UnsupportedOperationError):
        await manager.call_allowed_tool(
            adapter._transport_config(),
            ALLOWED_READONLY_REMOTE_TOOLS,
            "send_request",
            {},
        )


async def test_caido_mcp_errors_timeouts_and_concurrency(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    cfg = _caido_settings(settings)
    manager = McpClientManager()

    # Server unavailable
    async def fail_connect(c: Any, *, refresh: bool = False) -> Any:
        raise McpClientError("connection refused")

    manager.connection = fail_connect  # type: ignore[method-assign]
    adapter = CaidoMcpAdapter(cfg, mcp_clients=manager)
    with pytest.raises(McpClientError):
        await adapter.execute(
            _ctx(cfg, engagement, "caido_mcp", "caido_health_check", "example.com", tmp_path / "e1", kind="domain")
        )

    # Missing tool, malformed output, timeout and concurrent calls
    tools = {
        "caido_list_requests": McpTool("caido_list_requests", "List", {"type": "object"}, None, True, True),
        "caido_list_sitemap": McpTool("caido_list_sitemap", "Sitemap", {"type": "object"}, None, True, True),
    }
    conn = _MockCaidoConnection(
        tools,
        {
            "caido_list_requests": SimpleNamespace(is_error=False, content=[SimpleNamespace(text="not-json")], structured_content=None),
            "caido_list_sitemap": McpTimeoutError("timed out"),
        },
    )

    async def ok_connect(c: Any, *, refresh: bool = False) -> Any:
        return conn

    manager.connection = ok_connect  # type: ignore[method-assign]
    malformed = await adapter.execute(
        _ctx(cfg, engagement, "caido_mcp", "proxy_history_search", "https://example.com", tmp_path / "e2")
    )
    assert any("non-JSON" in err for err in malformed.errors)

    with pytest.raises(McpTimeoutError):
        await adapter.execute(
            _ctx(cfg, engagement, "caido_mcp", "sitemap_list", "https://example.com", tmp_path / "e3")
        )

    with pytest.raises(ExecutionError, match="does not expose an allowlisted tool"):
        await adapter.execute(
            _ctx(cfg, engagement, "caido_mcp", "findings_list", "example.com", tmp_path / "e4", kind="domain")
        )

    # Concurrent capability/health calls
    results = await asyncio.gather(
        adapter.execute(_ctx(cfg, engagement, "caido_mcp", "caido_health_check", "example.com", tmp_path / "e5", kind="domain")),
        adapter.execute(_ctx(cfg, engagement, "caido_mcp", "caido_capabilities", "example.com", tmp_path / "e6", kind="domain")),
    )
    assert len(results) == 2


async def test_phase3_web_api_adapters_and_safety_boundaries(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    # mitmproxy offline flow_inspect
    flow_file = tmp_path / "traffic.mitm"
    _write_text(flow_file, "placeholder")

    class _MitmRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            out_path = Path(kwargs["env"]["WIREFOX_MITM_OUT"])
            _write_text(
                out_path,
                json.dumps({"method": "GET", "url": "https://example.com/api", "status_code": 200, "websocket": False}),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="raw auth bearer secret", stderr="", duration_ms=5)

    mitm_out = await MitmproxyAdapter(settings, runner=_MitmRunner()).execute(
        _ctx(settings, engagement, "mitmproxy", "flow_inspect", str(flow_file), tmp_path / "m1", kind="pcap")
    )
    assert mitm_out.items[0].value == "https://example.com/api"
    assert "withheld by adapter policy" in mitm_out.raw_stdout

    # Dalfox
    class _DalfoxRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(
                Path(argv[argv.index("-o") + 1]),
                json.dumps([{"type": "R", "data": "https://example.com/search?q=1", "param": "q", "severity": "High", "cwe": "CWE-79"}]),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    dalfox = DalfoxAdapter(settings, runner=_DalfoxRunner())
    assert dalfox.spec.operations["xss_scan"].requires_approval is True
    dx_out = await dalfox.execute(_ctx(settings, engagement, "dalfox", "xss_scan", "https://example.com/search?q=1", tmp_path / "dx"))
    assert len(dx_out.findings) == 1
    assert dx_out.findings[0].cwe_ids == ["CWE-79"]

    # JWT Tool read-only audit & redaction
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps({"sub": "123"}).encode()).decode().rstrip("=")
    jwt_token = f"{hdr}.{pld}."

    class _JwtRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            assert argv[-1] == "-Q"
            return CommandOutput(argv=argv, returncode=0, stdout=jwt_token, stderr="", duration_ms=5)

    jwt_adapter = JwtToolAdapter(settings, runner=_JwtRunner())
    assert jwt_adapter.redact_params({"token": jwt_token})["token"] == "[REDACTED]"
    jwt_out = await jwt_adapter.execute(
        _ctx(settings, engagement, "jwt_tool", "jwt_audit", jwt_token, tmp_path / "jwt", kind="other")
    )
    assert len(jwt_out.findings) == 2  # alg=none + missing exp
    assert jwt_token not in jwt_out.raw_stdout

    # Schemathesis & RESTler
    openapi_file = tmp_path / "openapi.yaml"
    _write_text(
        openapi_file,
        "openapi: 3.0.0\ninfo:\n  title: Test\n  version: '1.0'\npaths:\n  /ping:\n    get:\n      responses:\n        '200':\n          description: ok\n",
    )

    class _SchemaRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(
                Path(argv[argv.index("--junit-xml") + 1]),
                "<testsuite><testcase name='GET /ping'><failure message='500 Internal Server Error'/></testcase></testsuite>",
            )
            return CommandOutput(argv=argv, returncode=1, stdout="", stderr="", duration_ms=5)

    st_out = await SchemathesisAdapter(settings, runner=_SchemaRunner()).execute(
        _ctx(settings, engagement, "schemathesis", "api_schema_test", "https://example.com", tmp_path / "st", params={"schema_path": str(openapi_file)})
    )
    assert len(st_out.findings) == 1

    class _RestlerRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            if "fuzz-lean" in argv:
                _write_text(
                    kwargs["cwd"] / "FuzzLean" / "RestlerResults" / "experiment" / "bug_buckets" / "bug_buckets.json",
                    json.dumps({"500_GET_ping": {"endpoint": "https://example.com/ping", "reproducible": True}}),
                )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    rs_out = await RestlerAdapter(settings, runner=_RestlerRunner()).execute(
        _ctx(settings, engagement, "restler", "stateful_api_fuzz", "https://example.com", tmp_path / "rs", params={"schema_path": str(openapi_file)})
    )
    assert len(rs_out.findings) == 1

    # Postman enforces engagement scope on every URL inside collection JSON
    bad_collection = tmp_path / "bad_postman.json"
    _write_text(
        bad_collection,
        json.dumps({"item": [{"name": "Evil", "request": {"url": "https://evil.org/steal"}}]}),
    )
    scope = ScopeEngine(settings, store)
    pm = PostmanAdapter(settings, runner=_RestlerRunner())
    with pytest.raises(ScopeDeniedError):
        await pm.execute(
            _ctx(
                settings,
                engagement,
                "postman",
                "collection_run",
                "https://example.com",
                tmp_path / "pm_bad",
                params={"collection_path": str(bad_collection)},
                scope=scope,
            )
        )

    good_collection = tmp_path / "good_postman.json"
    _write_text(
        good_collection,
        json.dumps({"item": [{"name": "Health", "request": {"url": "https://example.com/health"}}]}),
    )

    class _PmRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(
                Path(argv[argv.index("--reporter-json-export") + 1]),
                json.dumps(
                    {
                        "run": {
                            "executions": [
                                {
                                    "item": {"name": "Health"},
                                    "response": {"code": 500, "responseTime": 12},
                                    "assertions": [{"assertion": "Status is 200", "error": {"message": "expected 200"}}],
                                }
                            ]
                        }
                    }
                ),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    pm_ok = await PostmanAdapter(settings, runner=_PmRunner()).execute(
        _ctx(
            settings,
            engagement,
            "postman",
            "collection_run",
            "https://example.com",
            tmp_path / "pm_ok",
            params={"collection_path": str(good_collection)},
            scope=scope,
        )
    )
    assert len(pm_ok.findings) == 1
    with pytest.raises(InputValidationError):
        JwtToolAdapter(settings).build_argv(
            _ctx(settings, engagement, "jwt_tool", "jwt_audit", "not-a-jwt", tmp_path / "jwt_bad", kind="other")
        )
