"""Burp Suite MCP adapter: discovery, governance, filtering and redaction.

Every remote call is served by a fake MCP client manager. No Burp instance and
no network connection is used by these tests.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.errors import (
    ConfigurationError,
    ExecutionError,
    InputValidationError,
    ScopeDeniedError,
)
from wirefox.core.evidence import EvidenceStore
from wirefox.core.execution import ExecutionService
from wirefox.core.process_manager import ProcessManager
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.scope import ScopeEngine
from wirefox.integrations.adapters.burp_mcp import (
    ALLOWED_REMOTE_TOOLS,
    CORE_REMOTE_TOOLS,
    BurpSuiteAdapter,
    _parse_request,
    _split_history_items,
)
from wirefox.mcp_clients.client import McpServerMetadata, McpTool, McpTransportConfig
from wirefox.schemas.common import SafetyClass
from wirefox.schemas.scopes import Engagement
from wirefox.storage.db import SqlAlchemyStore
from wirefox.storage.graph import GraphService


def _tool(name: str) -> McpTool:
    return McpTool(
        name=name,
        description=f"remote tool {name}",
        input_schema={"type": "object", "properties": {}},
        output_schema=None,
        schema_valid=True,
        name_valid=True,
    )


class FakeCallResult:
    def __init__(self, text: str, *, is_error: bool = False) -> None:
        self.content = [SimpleNamespace(text=text)]
        self.structured_content = None
        self.is_error = is_error
        self.result_type = "complete"


class FakeConnection:
    def __init__(self, tool_names: set[str], responses: dict[str, Any]) -> None:
        self.tools = {name: _tool(name) for name in tool_names}
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.state = "ready"
        self.server = McpServerMetadata(
            protocol_version="2025-06-18",
            name="burp-suite",
            version="1.1.2",
            capabilities={"tools": {}},
        )

    def has_tool(self, name: str) -> bool:
        return name in self.tools

    async def refresh_tools(self) -> dict[str, McpTool]:
        return dict(self.tools)

    async def call_tool(
        self, name: str, arguments: dict[str, Any] | None = None, *, timeout: float | None = None
    ) -> FakeCallResult:
        self.calls.append((name, dict(arguments or {})))
        value = self.responses[name]
        if isinstance(value, Exception):
            raise value
        if callable(value):
            value = value(arguments or {})
        return FakeCallResult(str(value))


class FakeManager:
    def __init__(self, connection: FakeConnection | Exception) -> None:
        self.connection_value = connection
        self.configs: list[McpTransportConfig] = []
        self.closed = False

    async def connection(self, config: McpTransportConfig, *, refresh: bool = False) -> FakeConnection:
        self.configs.append(config)
        if isinstance(self.connection_value, Exception):
            raise self.connection_value
        return self.connection_value

    async def close(self) -> None:
        self.closed = True


class FakeScope:
    def __init__(self, allowed_hosts: set[str]) -> None:
        self.allowed_hosts = allowed_hosts
        self.calls: list[str] = []

    async def validate(
        self,
        engagement_id: str,
        target: str,
        method: str,
        *,
        network: bool = True,
        resolve: bool = False,
        kind_hint: Any = None,
    ) -> SimpleNamespace:
        self.calls.append(target)
        host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
        allowed = host in self.allowed_hosts
        return SimpleNamespace(
            allowed=allowed,
            reason="in scope" if allowed else "host is not covered by any authorized domain",
            normalized_target=target,
        )


def _burp_settings(settings: Settings) -> Settings:
    return settings.model_copy(
        update={
            "burp_suite_enabled": True,
            "burp_suite_transport": "sse",
            "burp_suite_url": "http://127.0.0.1:9876",
        }
    )


def _all_core_tools() -> set[str]:
    return set(CORE_REMOTE_TOOLS)


def _ctx(
    settings: Settings,
    engagement: Engagement,
    operation: str,
    params: dict[str, Any] | None = None,
    *,
    target: str = "example.com",
    scope: Any = None,
) -> ExecutionContext:
    return ExecutionContext(
        settings=settings,
        engagement=engagement,
        scope_decision=SimpleNamespace(allowed=True, reason="in scope", normalized_target=target),
        tool="burp_suite",
        operation=operation,
        target=target,
        normalized_target=target,
        params=params or {},
        scan_id="scan_test",
        workdir=settings.data_dir,
        runner=None,
        http=None,
        scope=scope,
    )


def _history_text(*items: dict[str, Any]) -> str:
    return "\n\n".join(json.dumps(item) for item in items)


def _raw_exchange(host: str) -> dict[str, str]:
    request = (
        f"GET /account HTTP/1.1\r\nHost: {host}\r\n"
        "Authorization: Bearer super-secret-token\r\n"
        "Cookie: session=abcdef123456\r\n\r\n"
    )
    response = (
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        "Set-Cookie: sid=zzz999\r\n\r\n<html>ok</html>"
    )
    return {"request": request, "response": response, "notes": "operator note"}


async def test_capabilities_report_unknown_edition_and_excluded_tools(
    settings: Settings, engagement: Engagement
) -> None:
    tools = _all_core_tools() | {"send_to_intruder", "set_proxy_intercept_state"}
    manager = FakeManager(FakeConnection(tools, {}))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)
    ctx = _ctx(settings, engagement, "burp_capabilities", scope=FakeScope({"example.com"}))

    output = await adapter.execute(ctx)

    assert output.metadata["edition"] == "unknown"
    assert output.metadata["remote_metadata_is_untrusted"] is True
    assert output.metadata["policy_source"] == "wirefox"
    remote = {item["name"]: item for item in output.metadata["remote_tools"]}
    assert remote["send_to_intruder"]["allowlisted"] is False
    assert remote["send_to_intruder"]["category"] == "excluded"
    assert remote["send_http1_request"]["allowlisted"] is True
    assert "repeater_send" in {
        item["capability"] for item in output.metadata["unsupported_capabilities"]
    }
    assert output.items[0].attributes["edition"] == "unknown"
    assert manager.configs[0].url == "http://127.0.0.1:9876"


async def test_professional_tools_are_evidence_but_still_not_exposed(
    settings: Settings, engagement: Engagement
) -> None:
    tools = _all_core_tools() | {"get_scanner_issues", "generate_collaborator_payload"}
    manager = FakeManager(FakeConnection(tools, {}))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    output = await adapter.execute(
        _ctx(settings, engagement, "burp_capabilities", scope=FakeScope({"example.com"}))
    )

    assert output.metadata["edition"] == "professional"
    unsupported = {item["capability"]: item for item in output.metadata["unsupported_capabilities"]}
    assert unsupported["burp_scanner"]["available_remotely"] is True
    assert unsupported["burp_scanner"]["exposed_by_wirefox"] is False
    assert unsupported["burp_collaborator"]["exposed_by_wirefox"] is False


async def test_allowlist_rejects_remote_tools_not_named_by_wirefox(
    settings: Settings, engagement: Engagement
) -> None:
    manager = FakeManager(FakeConnection(_all_core_tools() | {"send_to_intruder"}, {}))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)
    ctx = _ctx(settings, engagement, "http_request", scope=FakeScope({"example.com"}))

    with pytest.raises(ExecutionError, match="not allowlisted"):
        await adapter._call(ctx, "send_to_intruder", {})


async def test_proxy_history_filters_out_of_scope_items_and_redacts_secrets(
    settings: Settings, engagement: Engagement
) -> None:
    history = _history_text(_raw_exchange("example.com"), _raw_exchange("evil.test"))
    manager = FakeManager(
        FakeConnection(_all_core_tools(), {"get_proxy_http_history": history})
    )
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)
    scope = FakeScope({"example.com"})
    ctx = _ctx(
        settings,
        engagement,
        "proxy_history_search",
        {"count": 10, "offset": 0},
        scope=scope,
    )

    output = await adapter.execute(ctx)

    assert len(output.items) == 1
    item = output.items[0]
    assert item.attributes["host"] == "example.com"
    assert item.attributes["status"] == 200
    assert "super-secret-token" not in json.dumps(item.attributes)
    assert "abcdef123456" not in json.dumps(item.attributes)
    assert "zzz999" not in json.dumps(item.attributes)
    artifact = output.artifacts[0].data.decode()
    assert "super-secret-token" not in artifact
    assert "evil.test" not in artifact
    assert output.metadata["filtered_out_of_scope_or_unattributable"] == 1
    assert scope.calls == ["http://example.com/account", "http://evil.test/account"]


async def test_proxy_history_read_uses_single_item_page(
    settings: Settings, engagement: Engagement
) -> None:
    history = _history_text(_raw_exchange("example.com"))
    manager = FakeManager(
        FakeConnection(_all_core_tools(), {"get_proxy_http_history": history})
    )
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)
    ctx = _ctx(
        settings,
        engagement,
        "proxy_history_read",
        {"index": 7},
        scope=FakeScope({"example.com"}),
    )

    output = await adapter.execute(ctx)

    assert manager.connection_value.calls == [
        ("get_proxy_http_history", {"count": 1, "offset": 7})
    ]
    assert output.metadata["mode"] == "read_one"
    assert output.metadata["requested_offset"] == 7
    assert len(output.items) == 1


async def test_websocket_history_requires_in_scope_target_and_filters_payloads(
    settings: Settings, engagement: Engagement
) -> None:
    payloads = _history_text(
        {"payload": "hello example.com", "direction": "client", "notes": ""},
        {"payload": "hello evil.test", "direction": "server", "notes": ""},
    )
    manager = FakeManager(
        FakeConnection(_all_core_tools(), {"get_proxy_websocket_history": payloads})
    )
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    with pytest.raises(ScopeDeniedError):
        await adapter.execute(
            _ctx(
                settings,
                engagement,
                "websocket_history_search",
                {},
                target="https://evil.test/",
                scope=FakeScope({"example.com"}),
            )
        )

    allowed = await adapter.execute(
        _ctx(
            settings,
            engagement,
            "websocket_history_search",
            {},
            target="https://example.com/",
            scope=FakeScope({"example.com"}),
        )
    )
    assert allowed.metadata["returned"] == 1
    assert allowed.items[0].attributes["attribution"] == "payload_contains_target"


async def test_http_request_requires_approval_and_never_follows_redirects(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    response = (
        "HTTP/1.1 302 Found\r\n"
        "Location: https://evil.test/landing\r\n"
        "Content-Length: 0\r\n\r\n"
    )
    connection = FakeConnection(
        _all_core_tools(), {"send_http1_request": response}
    )
    manager = FakeManager(connection)
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    async def fake_resolve(host: str) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr("wirefox.core.scope.resolve_host", fake_resolve)

    registry = IntegrationRegistry(settings)
    registry.register(adapter, adapter.spec)
    approvals = ApprovalService(settings, store)
    execution = ExecutionService(
        settings=settings,
        store=store,
        registry=registry,
        scope=ScopeEngine(settings, store),
        approvals=approvals,
        evidence=EvidenceStore(settings),
        audit=AuditService(store),
        graph=GraphService(settings),
        runner=ProcessManager(settings),
        http=None,
    )
    try:
        blocked = await execution.execute(
            tool="burp_suite",
            operation="http_request",
            target="https://example.com/",
            engagement_id=engagement.id,
            params={"method": "GET", "path": "/"},
        )
        assert blocked.success is False
        assert blocked.metadata["error_code"] == "APPROVAL_REQUIRED"
        assert connection.calls == []

        record = await approvals.request(
            engagement_id=engagement.id,
            tool="burp_suite",
            operation="http_request",
            target="https://example.com/",
            params={"method": "GET", "path": "/"},
            safety=SafetyClass.INTRUSIVE,
            scope={"method": "intrusive_validation"},
        )
        await approvals.approve(record.id, "Jane Operator")

        result = await execution.execute(
            tool="burp_suite",
            operation="http_request",
            target="https://example.com/",
            engagement_id=engagement.id,
            params={"method": "GET", "path": "/"},
            approval_id=record.id,
        )
    finally:
        await registry.close()

    assert result.success is True
    assert connection.calls and connection.calls[0][0] == "send_http1_request"
    arguments = connection.calls[0][1]
    assert arguments["targetHostname"] == "example.com"
    assert arguments["targetPort"] == 443
    assert arguments["usesHttps"] is True
    redirect = result.metadata["redirect"]
    assert redirect["followed"] is False
    assert redirect["allowed"] is False
    assert result.results[0].attributes["status"] == 302
    evidence = await store.list_evidence(engagement.id)
    assert evidence and all(item.sha256 for item in evidence)


async def test_repeater_create_is_local_and_never_claims_to_send(
    settings: Settings, engagement: Engagement
) -> None:
    manager = FakeManager(
        FakeConnection(_all_core_tools(), {"create_repeater_tab": "tab created"})
    )
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)
    ctx = _ctx(
        settings,
        engagement,
        "repeater_create",
        {"method": "GET", "path": "/", "tab_name": "probe"},
        target="https://example.com/",
        scope=FakeScope({"example.com"}),
    )

    output = await adapter.execute(ctx)

    assert output.metadata["sent"] is False
    assert output.items[0].attributes["sent"] is False
    assert manager.connection_value.calls[0][0] == "create_repeater_tab"
    assert "only creates a Burp Repeater tab" in output.metadata["note"]


async def test_encoding_transform_does_not_send_secret_material(
    settings: Settings, engagement: Engagement
) -> None:
    manager = FakeManager(FakeConnection(_all_core_tools(), {"url_encode": "unused"}))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    output = await adapter.execute(
        _ctx(
            settings,
            engagement,
            "encoding_transform",
            {"transform": "url_encode", "content": "Authorization: Bearer abc123"},
        )
    )

    assert output.metadata["redacted_input"] is True
    assert manager.connection_value.calls == []


async def test_configuration_is_validated_without_connecting(
    settings: Settings,
) -> None:
    disabled = BurpSuiteAdapter(settings)
    assert disabled.enabled is False
    assert await disabled.validate_configuration() == []
    ok, reason, _ = await disabled.health_check(deep=True)
    assert ok is False
    assert "disabled" in reason

    streamable = BurpSuiteAdapter(
        settings.model_copy(
            update={
                "burp_suite_enabled": True,
                "burp_suite_transport": "streamable-http",
                "burp_suite_url": "http://127.0.0.1:9876",
            }
        )
    )
    errors = await streamable.validate_configuration()
    assert any("never appends /mcp" in error for error in errors)

    remote = BurpSuiteAdapter(
        settings.model_copy(
            update={
                "burp_suite_enabled": True,
                "burp_suite_transport": "sse",
                "burp_suite_url": "http://burp.example.test:9876",
            }
        )
    )
    errors = await remote.validate_configuration()
    assert any("loopback" in error for error in errors)

    stdio = BurpSuiteAdapter(
        settings.model_copy(
            update={
                "burp_suite_enabled": True,
                "burp_suite_transport": "stdio",
                "burp_suite_stdio_command": "",
            }
        )
    )
    errors = await stdio.validate_configuration()
    assert any("STDIO_COMMAND" in error for error in errors)


async def test_malformed_stdio_args_do_not_crash_health_or_describe(
    settings: Settings,
) -> None:
    adapter = BurpSuiteAdapter(
        settings.model_copy(
            update={
                "burp_suite_enabled": True,
                "burp_suite_transport": "stdio",
                "burp_suite_stdio_command": sys.executable,
                "burp_suite_stdio_args": '"unterminated',
            }
        )
    )

    errors = await adapter.validate_configuration()
    assert any("STDIO_ARGS" in error for error in errors)

    ok, reason, _ = await adapter.health_check(deep=False)
    assert ok is False
    assert "STDIO_ARGS" in reason
    details = adapter.health_details()
    assert details["checks"]["endpoint"]["value"]["error"]

    described = await adapter.describe_details()
    assert "error" in described["endpoint"]


async def test_history_parameters_must_be_integers(
    settings: Settings, engagement: Engagement
) -> None:
    manager = FakeManager(FakeConnection(_all_core_tools(), {}))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    with pytest.raises(InputValidationError, match="count must be an integer"):
        await adapter.execute(
            _ctx(
                settings,
                engagement,
                "proxy_history_search",
                {"count": "many"},
                scope=FakeScope({"example.com"}),
            )
        )

    assert manager.connection_value.calls == []


async def test_http_request_raw_content_rejects_host_mismatch(
    settings: Settings, engagement: Engagement
) -> None:
    manager = FakeManager(FakeConnection(_all_core_tools(), {}))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    with pytest.raises(InputValidationError, match="Host header"):
        await adapter.execute(
            _ctx(
                settings,
                engagement,
                "http_request",
                {"content": "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n"},
                target="https://example.com/",
                scope=FakeScope({"example.com"}),
            )
        )

    assert manager.connection_value.calls == []


async def test_remote_protocol_errors_are_wrapped_as_execution_errors(
    settings: Settings, engagement: Engagement
) -> None:
    manager = FakeManager(
        FakeConnection(_all_core_tools(), {"send_http1_request": RuntimeError("boom")})
    )
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    with pytest.raises(ExecutionError, match="RuntimeError: boom"):
        await adapter._call(
            _ctx(settings, engagement, "http_request", scope=FakeScope({"example.com"})),
            "send_http1_request",
            {},
        )


async def test_health_check_reports_connection_failure_without_raising(
    settings: Settings,
) -> None:
    from wirefox.core.errors import McpClientError

    manager = FakeManager(McpClientError("connection refused"))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    ok, reason, _ = await adapter.health_check(deep=True)
    details = adapter.health_details()

    assert ok is False
    assert "connection failed" in reason
    assert details["checks"]["connection"]["ok"] is False
    assert details["checks"]["enabled"]["ok"] is True


async def test_deep_health_verifies_tools_schemas_and_capabilities(
    settings: Settings,
) -> None:
    manager = FakeManager(FakeConnection(_all_core_tools(), {}))
    adapter = BurpSuiteAdapter(_burp_settings(settings), mcp_clients=manager)

    ok, reason, version = await adapter.health_check(deep=True)
    details = adapter.health_details()

    assert ok is True
    assert version == "1.1.2"
    assert details["checks"]["connection"]["ok"] is True
    assert details["checks"]["initialization"]["ok"] is True
    assert details["checks"]["server_info"]["ok"] is True
    assert details["checks"]["tools"]["ok"] is True
    assert details["checks"]["schemas"]["ok"] is True
    assert details["checks"]["capabilities"]["ok"] is True
    assert details["checks"]["edition"]["value"] == "unknown"


async def test_transport_config_rejects_remote_plain_http(settings: Settings) -> None:
    adapter = BurpSuiteAdapter(
        settings.model_copy(
            update={
                "burp_suite_enabled": True,
                "burp_suite_url": "http://burp.example.test:9876",
                "burp_suite_allow_remote_endpoint": True,
            }
        )
    )
    with pytest.raises(ConfigurationError, match="HTTPS"):
        adapter._transport_config()


def test_stdio_java_resolves_through_java_home(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    java = tmp_path / "bin" / ("java.exe" if os.name == "nt" else "java")
    java.parent.mkdir()
    java.write_text("", encoding="utf-8")
    monkeypatch.setenv("JAVA_HOME", str(tmp_path))
    monkeypatch.setattr(
        "wirefox.integrations.adapters.burp_mcp.shutil.which", lambda _: None
    )
    adapter = BurpSuiteAdapter(
        settings.model_copy(
            update={
                "burp_suite_enabled": True,
                "burp_suite_transport": "stdio",
                "burp_suite_stdio_command": "java",
                "burp_suite_stdio_args": "-jar mcp-proxy-all.jar",
            }
        )
    )

    config = adapter._transport_config()

    assert config.command == str(java)
    assert config.args == ("-jar", "mcp-proxy-all.jar")


def test_history_parser_handles_truncated_items_and_end_marker() -> None:
    items, unparsed, end = _split_history_items(
        '{"request": "GET / HTTP/1.1"}\n\n{"request": "truncated... (truncated)'
    )
    assert len(items) == 2
    assert "__truncated__" in items[1]
    assert unparsed == []
    assert end is False

    assert _split_history_items("Reached end of items") == ([], [], True)


def test_request_parser_rejects_header_injection() -> None:
    with pytest.raises(InputValidationError):
        _parse_request("GET / HTTP/1.1\r\nHost: example.com\r\nBad Header: x\r\n\r\n")


def test_transport_fingerprint_redacts_environment_in_repr() -> None:
    config = McpTransportConfig(
        name="burp_suite",
        transport="stdio",
        command="java",
        env={"JAVA_HOME": "C:/Java", "SECRET": "do-not-log"},
    )
    assert "do-not-log" not in repr(config)
    assert config.fingerprint() == config.fingerprint()
    other = McpTransportConfig(
        name="burp_suite",
        transport="stdio",
        command="java",
        env={"JAVA_HOME": "C:/Other", "SECRET": "do-not-log"},
    )
    assert config.fingerprint() != other.fingerprint()
    assert ALLOWED_REMOTE_TOOLS.isdisjoint(
        {"send_to_intruder", "get_scanner_issues", "generate_collaborator_payload"}
    )
