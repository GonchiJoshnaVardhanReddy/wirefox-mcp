"""Offline fixture tests for Phase 2 reconnaissance and web discovery adapters."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import respx
from httpx import Response

from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.errors import ConfigurationError
from wirefox.core.process_manager import CommandOutput
from wirefox.integrations.adapters.recon_active import (
    DnsgenAdapter,
    DnsreconAdapter,
    EyeWitnessAdapter,
    FierceAdapter,
    GotatorAdapter,
    GowitnessAdapter,
    MassDnsAdapter,
)
from wirefox.integrations.adapters.web_discovery import (
    ArjunAdapter,
    DirsearchAdapter,
    FeroxbusterAdapter,
    GobusterAdapter,
    GospiderAdapter,
    HakrawlerAdapter,
    InteractshAdapter,
    KiterunnerAdapter,
    LinkFinderAdapter,
    ParamSpiderAdapter,
    SecretFinderAdapter,
    SubjsAdapter,
    WappalyzerAdapter,
    XnLinkFinderAdapter,
)
from wirefox.integrations.catalogue import build_registry
from wirefox.integrations.http import HttpClient
from wirefox.schemas.common import ToolState
from wirefox.schemas.scopes import Engagement, ScopeDecision


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _ctx(
    settings: Settings,
    engagement: Engagement,
    tool: str,
    operation: str,
    target: str,
    workdir: Path,
    *,
    kind: str = "domain",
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
    )


async def test_phase2_missing_binaries_and_api_keys(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    registry = build_registry(settings)
    try:
        for key in (
            "dnsrecon",
            "fierce",
            "dnsgen",
            "gotator",
            "massdns",
            "gowitness",
            "eyewitness",
            "dirsearch",
            "feroxbuster",
            "gobuster",
            "arjun",
            "paramspider",
            "kiterunner",
            "linkfinder",
            "xnlinkfinder",
            "hakrawler",
            "gospider",
            "secretfinder",
            "subjs",
            "interactsh",
        ):
            assert (await registry.status(key, refresh=True)).status is ToolState.NOT_INSTALLED
        assert (await registry.status("wappalyzer", refresh=True)).status is ToolState.API_KEY_REQUIRED
    finally:
        await registry.close()


async def test_phase2_dns_permutations_and_wildcard_guard(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    # dnsrecon
    class _DnsreconRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(
                Path(argv[argv.index("-j") + 1]),
                json.dumps(
                    [
                        {"type": "A", "name": "api.example.com", "address": "203.0.113.10"},
                        {"type": "A", "name": "secret.example.com", "address": "203.0.113.99"},
                        {"type": "A", "name": "unrelated.org", "address": "198.51.100.1"},
                    ]
                ),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    dr_out = await DnsreconAdapter(settings, runner=_DnsreconRunner()).execute(
        _ctx(settings, engagement, "dnsrecon", "dns_enum", "example.com", tmp_path / "dr")
    )
    subs = [item.value for item in dr_out.items if item.type == "subdomain"]
    assert subs == ["api.example.com"]
    assert dr_out.metadata["filtered_out_of_scope"] == 2

    # fierce
    class _FierceRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout="Found: dev.example.com. (203.0.113.20)\nFound: evil.net. (198.51.100.2)\n",
                stderr="",
                duration_ms=5,
            )

    f_out = await FierceAdapter(settings, runner=_FierceRunner()).execute(
        _ctx(settings, engagement, "fierce", "dns_enum", "example.com", tmp_path / "fierce")
    )
    assert [i.value for i in f_out.items if i.type == "subdomain"] == ["dev.example.com"]

    # dnsgen & gotator scope + output cap
    class _PermRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout="dev-api.example.com\nsecret.example.com\noutsider.com\nstage.example.com\n",
                stderr="",
                duration_ms=5,
            )

    dg_out = await DnsgenAdapter(settings, runner=_PermRunner()).execute(
        _ctx(
            settings,
            engagement,
            "dnsgen",
            "subdomain_permutations",
            "example.com",
            tmp_path / "dg",
            params={"max_outputs": 1},
        )
    )
    assert [i.value for i in dg_out.items] == ["dev-api.example.com"]

    gt_out = await GotatorAdapter(settings, runner=_PermRunner()).execute(
        _ctx(settings, engagement, "gotator", "subdomain_permutations", "example.com", tmp_path / "gt")
    )
    assert {i.value for i in gt_out.items} == {"dev-api.example.com", "stage.example.com"}

    # MassDNS wildcard suppression
    resolvers = tmp_path / "resolvers.txt"
    _write_text(resolvers, "1.1.1.1\n")

    class _MassDnsRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            lines = [
                json.dumps(
                    {
                        "name": f"wild{i}.example.com.",
                        "status": "NOERROR",
                        "data": {"answers": [{"type": "A", "data": "203.0.113.250"}]},
                    }
                )
                for i in range(12)
            ]
            lines.append(
                json.dumps(
                    {
                        "name": "real.example.com.",
                        "status": "NOERROR",
                        "data": {"answers": [{"type": "A", "data": "203.0.113.50"}]},
                    }
                )
            )
            return CommandOutput(argv=argv, returncode=0, stdout="\n".join(lines), stderr="", duration_ms=5)

    md_out = await MassDnsAdapter(settings, runner=_MassDnsRunner()).execute(
        _ctx(
            settings,
            engagement,
            "massdns",
            "bulk_resolve",
            "example.com",
            tmp_path / "md",
            params={"resolvers_file": str(resolvers), "wildcard_threshold": 10},
        )
    )
    assert "203.0.113.250" in md_out.metadata["wildcard_ips"]
    assert md_out.metadata["wildcard_suppressed"] == 12
    assert any(i.value == "203.0.113.50" for i in md_out.items)


async def test_phase2_screenshots_and_content_discovery(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    # Gowitness
    class _GwRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            shots_dir = Path(argv[argv.index("--screenshot-path") + 1])
            _write_bytes(shots_dir / "example.png", b"\x89PNG\r\n\x1a\n")
            _write_text(
                Path(argv[argv.index("--write-jsonl-file") + 1]),
                json.dumps({"url": "https://example.com", "title": "Example", "response_code": 200, "technologies": ["Nginx"]}),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    gw_out = await GowitnessAdapter(settings, runner=_GwRunner()).execute(
        _ctx(settings, engagement, "gowitness", "screenshot", "https://example.com", tmp_path / "gw", kind="url")
    )
    assert len(gw_out.artifacts) == 1
    assert any(i.type == "technology" and i.value == "Nginx" for i in gw_out.items)

    # EyeWitness
    class _EwRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            ew_dir = Path(argv[argv.index("-d") + 1])
            _write_text(ew_dir / "report.csv", "URL,Page Title,Status Code,Category\nhttps://example.com,Home,200,Uncategorized\n")
            _write_bytes(ew_dir / "screens" / "home.png", b"\x89PNG\r\n\x1a\n")
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    ew_out = await EyeWitnessAdapter(settings, runner=_EwRunner()).execute(
        _ctx(settings, engagement, "eyewitness", "screenshot", "https://example.com", tmp_path / "ew", kind="url")
    )
    assert len(ew_out.artifacts) == 1
    assert any(i.type == "web_application" for i in ew_out.items)

    # Dirsearch, Feroxbuster, Gobuster
    class _DirRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(
                Path(argv[argv.index("-o") + 1]),
                json.dumps({"results": [{"url": "https://example.com/admin", "status": 403, "content-length": 120}]}),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    ds_adapter = DirsearchAdapter(settings, runner=_DirRunner())
    assert ds_adapter.spec.operations["content_discovery"].requires_approval is True
    assert len((await ds_adapter.execute(_ctx(settings, engagement, "dirsearch", "content_discovery", "https://example.com", tmp_path / "ds", kind="url"))).items) == 1

    class _FeroxRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(
                Path(argv[argv.index("-o") + 1]),
                json.dumps({"type": "response", "url": "https://example.com/api", "status": 200}),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    fx_out = await FeroxbusterAdapter(settings, runner=_FeroxRunner()).execute(
        _ctx(settings, engagement, "feroxbuster", "content_discovery", "https://example.com", tmp_path / "fx", kind="url")
    )
    assert fx_out.items[0].value == "https://example.com/api"

    wl = tmp_path / "wl.txt"
    _write_text(wl, "admin\napi\n")

    class _GobusterRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(Path(argv[argv.index("-o") + 1]), "/api (Status: 200)\n")
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    gb_out = await GobusterAdapter(settings, runner=_GobusterRunner()).execute(
        _ctx(settings, engagement, "gobuster", "dir_enum", "https://example.com", tmp_path / "gb", kind="url", params={"wordlist": str(wl)})
    )
    assert gb_out.items[0].value == "https://example.com/api"


async def test_phase2_wappalyzer_js_params_and_interactsh(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    # Wappalyzer HTTP API
    wap_settings = settings.model_copy(update={"wappalyzer_api_key": "wap-test-key"})
    http = HttpClient(wap_settings)
    wap = WappalyzerAdapter(wap_settings, http=http)
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://api.wappalyzer.com/v2/lookup/").mock(
            return_value=Response(
                200,
                json=[
                    {
                        "url": "https://example.com",
                        "technologies": [{"name": "React", "versions": ["18.2.0"], "confidence": 100, "categories": [{"name": "JavaScript frameworks"}]}],
                    }
                ],
            )
        )
        wap_out = await wap.execute(
            _ctx(wap_settings, engagement, "wappalyzer", "tech_detect", "https://example.com", tmp_path / "wap", kind="url")
        )
        assert any(i.type == "technology" and i.value == "React" and i.confidence == 1.0 for i in wap_out.items)
    await http.close()

    # Arjun & ParamSpider & Kiterunner
    class _WebToolRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            exe = Path(argv[0]).name
            if exe == "arjun":
                _write_text(Path(argv[argv.index("-oJ") + 1]), json.dumps({"https://example.com/q": {"method": "GET", "params": ["debug", "id"]}}))
            elif exe == "paramspider":
                _write_text(kwargs["cwd"] / "results" / "example.com.txt", "https://example.com/item?id=1&sort=asc\n")
            elif exe == "kr":
                return CommandOutput(argv=argv, returncode=0, stdout=json.dumps({"results": [{"uri": "https://example.com/v1/users", "method": "GET", "status-code": 200}]}), stderr="", duration_ms=5)
            elif exe == "linkfinder":
                return CommandOutput(argv=argv, returncode=0, stdout="/api/v1/login\n", stderr="", duration_ms=5)
            elif exe == "xnlinkfinder":
                _write_text(Path(argv[argv.index("-o") + 1]), "https://example.com/app.js\n")
                _write_text(Path(argv[argv.index("-op") + 1]), "token\n")
            elif exe == "hakrawler":
                return CommandOutput(argv=argv, returncode=0, stdout=json.dumps({"URL": "https://example.com/docs", "Source": "href"}) + "\n", stderr="", duration_ms=5)
            elif exe == "gospider":
                return CommandOutput(argv=argv, returncode=0, stdout=json.dumps({"type": "url", "output": "https://example.com/health", "stat": 200}) + "\n", stderr="", duration_ms=5)
            elif exe == "SecretFinder":
                return CommandOutput(argv=argv, returncode=0, stdout="google_api -> AIzaSyDUMMYKEYVALUE12345\n", stderr="", duration_ms=5)
            elif exe == "subjs":
                return CommandOutput(argv=argv, returncode=0, stdout="https://example.com/static/main.js\n", stderr="", duration_ms=5)
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    runner = _WebToolRunner()
    assert len((await ArjunAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "arjun", "param_discovery", "https://example.com/q", tmp_path / "arjun", kind="url"))).items) == 2
    assert len((await ParamSpiderAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "paramspider", "param_discovery", "example.com", tmp_path / "ps", kind="domain"))).items) >= 2
    assert len((await KiterunnerAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "kiterunner", "api_route_discovery", "https://example.com", tmp_path / "kr", kind="url"))).items) == 1
    assert len((await LinkFinderAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "linkfinder", "js_endpoints", "https://example.com/app.js", tmp_path / "lf", kind="url"))).items) == 1
    assert len((await XnLinkFinderAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "xnlinkfinder", "js_endpoints", "https://example.com", tmp_path / "xnl", kind="url"))).items) == 2
    assert len((await HakrawlerAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "hakrawler", "crawl", "https://example.com", tmp_path / "hak", kind="url"))).items) == 1
    assert len((await GospiderAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "gospider", "crawl", "https://example.com", tmp_path / "gos", kind="url"))).items) == 1
    sf_out = await SecretFinderAdapter(settings, runner=runner).execute(
        _ctx(settings, engagement, "secretfinder", "js_secret_scan", "https://example.com/app.js", tmp_path / "sf", kind="url")
    )
    assert len(sf_out.findings) == 1
    assert "AIzaSyDUMMYKEYVALUE12345" not in sf_out.raw_stdout
    assert "AIzaSyDUMMYKEYVALUE12345" not in json.dumps(sf_out.findings[0].model_dump(mode="json"))
    assert len((await SubjsAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "subjs", "js_discovery", "https://example.com", tmp_path / "sj", kind="url"))).items) == 1

    # interactsh requires explicit server config & approval
    with pytest.raises(ConfigurationError):
        InteractshAdapter(settings).build_argv(
            _ctx(settings, engagement, "interactsh", "oob_poll", "example.com", tmp_path / "int0")
        )

    int_settings = settings.model_copy(update={"interactsh_server": "https://oast.internal.example", "interactsh_token": "tok-1"})
    class _InteractshRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            assert kwargs["env"]["INTERACTSH_TOKEN"] == "tok-1"
            _write_text(
                Path(argv[argv.index("-o") + 1]),
                json.dumps({"protocol": "dns", "full-id": "abc.oast.internal.example", "remote-address": "203.0.113.5"}),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    int_adapter = InteractshAdapter(int_settings, runner=_InteractshRunner())
    assert int_adapter.spec.operations["oob_poll"].requires_approval is True
    int_out = await int_adapter.execute(
        _ctx(int_settings, engagement, "interactsh", "oob_poll", "example.com", tmp_path / "int1")
    )
    assert len(int_out.items) == 1
    assert int_out.items[0].type == "oob_interaction"
