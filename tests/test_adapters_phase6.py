"""Tests for Phase 6 (PacketStorm API, manual-handoff enforcement and opt-in installers)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import respx
from httpx import Response

from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.engagement import create_engagement
from wirefox.core.errors import ConfigurationError, InputValidationError
from wirefox.core.evidence import EvidenceStore
from wirefox.core.execution import ExecutionService
from wirefox.core.process_manager import ProcessManager
from wirefox.core.scope import ScopeEngine
from wirefox.integrations.adapters.intel import PacketStormAdapter
from wirefox.integrations.catalogue import build_registry
from wirefox.integrations.http import HttpClient
from wirefox.schemas.common import ToolState
from wirefox.schemas.scopes import Engagement, ScopeDecision
from wirefox.storage.db import SqlAlchemyStore
from wirefox.storage.graph import GraphService

PHASE6_MANUAL_KEYS = (
    "inql",
    "http_request_smuggler",
    "autorize",
    "param_miner",
    "purple_knight",
    "sysinternals",
    "ettercap",
    "xsstrike",
    "graphqlmap",
    "routersploit",
    "cloudmapper",
    "pingcastle",
)


def _ctx(
    settings: Settings,
    engagement: Engagement,
    operation: str,
    target: str,
    workdir: Path,
    params: dict[str, Any] | None = None,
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
            target_kind="other",
        ),
        tool="packetstorm",
        operation=operation,
        target=target,
        normalized_target=target,
        params=params or {},
        scan_id=f"scan_ps_{operation}",
        workdir=workdir,
        runner=None,
        http=None,
    )


async def test_packetstorm_requires_api_key_and_parses_post_form(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    registry = build_registry(settings)
    try:
        status = await registry.status("packetstorm", refresh=True)
        assert status.status is ToolState.API_KEY_REQUIRED
        assert "packetstorm_api_key" in status.missing_credentials
    finally:
        await registry.close()

    unconfigured = PacketStormAdapter(settings, http=HttpClient(settings))
    try:
        with pytest.raises(ConfigurationError):
            await unconfigured.execute(_ctx(settings, engagement, "cve_search", "CVE-2025-1000", tmp_path / "ps0"))
    finally:
        assert unconfigured.http is not None
        await unconfigured.http.close()

    bad_url = PacketStormAdapter(
        settings.model_copy(
            update={"packetstorm_api_key": "secret-ps-key", "packetstorm_api_url": "ftp://invalid.example"}
        )
    )
    assert await bad_url.validate_configuration()

    configured = settings.model_copy(update={"packetstorm_api_key": "secret-ps-key"})
    http = HttpClient(configured)
    ps = PacketStormAdapter(configured, http=http)
    try:
        assert await ps.validate_configuration() == []
        with pytest.raises(InputValidationError):
            await ps.execute(_ctx(configured, engagement, "cve_search", "not-a-cve", tmp_path / "ps_bad"))

        with respx.mock(assert_all_called=True) as router:
            router.post("https://packetstorm.news/api").mock(
                return_value=Response(
                    200,
                    json={
                        "results": [
                            {
                                "title": "Example PoC token=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456",
                                "url": "https://packetstorm.news/files/199999/example.html",
                                "posted": "2026-01-15",
                                "author": "Researcher",
                                "cves": ["CVE-2025-1000"],
                            }
                        ]
                    },
                )
            )
            out = await ps.execute(_ctx(configured, engagement, "cve_search", "CVE-2025-1000", tmp_path / "ps1"))
            assert len(router.calls) == 1
            req = router.calls[0].request
            assert req.headers["Apisecret"] == "secret-ps-key"
            body = req.content.decode()
            assert "area=cve" in body and "search=CVE-2025-1000" in body
            assert any(i.type == "exploit_reference" and "199999" in i.value for i in out.items)
            assert any(i.type == "cve" and i.value == "CVE-2025-1000" for i in out.items)
            ref = next(i for i in out.items if i.type == "exploit_reference")
            assert "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456" not in ref.attributes["title"]
    finally:
        await http.close()


async def test_phase6_manual_tools_and_execution_handoff(
    settings: Settings, store: SqlAlchemyStore, tmp_path: Path
) -> None:
    registry = build_registry(settings)
    engagement = await create_engagement(
        store,
        organization="Manual Test Org",
        domains=["example.com"],
        authorized_targets={
            "interface": ["eth0"],
            "ad_domain": ["corp.local"],
            "account": ["aws:123456789012"],
        },
    )
    http = HttpClient(settings)
    execution = ExecutionService(
        settings=settings,
        store=store,
        registry=registry,
        scope=ScopeEngine(settings, store),
        approvals=ApprovalService(settings, store),
        evidence=EvidenceStore(settings),
        audit=AuditService(store),
        graph=GraphService(settings),
        runner=ProcessManager(settings),
        http=http,
    )
    try:
        for key in PHASE6_MANUAL_KEYS:
            assert registry.spec(key).execution == "manual"
            assert (await registry.status(key, refresh=True)).status is ToolState.MANUAL

        # Conditional / safety-sensitive tools kept manual always refuse autonomous run
        for tool, op, target, kind in (
            ("graphqlmap", "graphql_audit", "https://example.com/graphql", "url"),
            ("xsstrike", "xss_fuzzing", "https://example.com/search", "url"),
            ("ettercap", "mitm_capture", "eth0", "interface"),
            ("routersploit", "embedded_exploitation", "example.com", "domain"),
            ("cloudmapper", "cloud_architecture_audit", "aws:123456789012", "account"),
            ("pingcastle", "ad_posture_audit", "corp.local", "ad_domain"),
        ):
            res = await execution.execute(
                engagement_id=engagement.id,
                tool=tool,
                operation=op,
                target=target,
                kind_hint=kind,
            )
            assert res.success is False
            assert res.metadata["error_code"] == "MANUAL_HANDOFF"
    finally:
        await http.close()
        await registry.close()


def test_install_scripts_present() -> None:
    root = Path(__file__).resolve().parents[1] / "scripts" / "install"
    readme = root / "README.md"
    assert readme.is_file()
    assert "opt-in" in readme.read_text(encoding="utf-8").lower()
    for filename in ("arch.sh", "debian-ubuntu.sh", "windows.ps1"):
        path = root / filename
        assert path.is_file(), f"missing install script: {path}"
        content = path.read_text(encoding="utf-8")
        assert "nmap" in content.lower()
