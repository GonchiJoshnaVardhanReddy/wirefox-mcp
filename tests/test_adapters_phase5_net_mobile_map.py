"""Offline fixture and scope tests for Phase 5 network, mobile and mapping/reporting adapters."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from httpx import Response

from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.engagement import create_engagement
from wirefox.core.errors import ConfigurationError, InputValidationError, ScopeDeniedError
from wirefox.core.permissions import MOBILE_SCAN, TRAFFIC_ANALYSIS
from wirefox.core.process_manager import CommandOutput
from wirefox.core.scope import ScopeEngine
from wirefox.integrations.adapters.mapping_reporting import (
    CartographyAdapter,
    DradisAdapter,
    FaradayAdapter,
)
from wirefox.integrations.adapters.mobile_security import (
    AdbAdapter,
    DrozerAdapter,
    GhidraAdapter,
)
from wirefox.integrations.adapters.network_analysis import (
    ArpScanAdapter,
    NetdiscoverAdapter,
    SnortAdapter,
    SuricataAdapter,
    TcpdumpAdapter,
    TSharkAdapter,
    ZeekAdapter,
)
from wirefox.integrations.catalogue import build_registry
from wirefox.integrations.http import HttpClient
from wirefox.schemas.common import ToolState
from wirefox.schemas.scopes import Engagement, ScopeDecision
from wirefox.storage.db import SqlAlchemyStore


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
    kind: str = "other",
    params: dict[str, Any] | None = None,
    scope: ScopeEngine | None = None,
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


def _cmd_out(stdout: str = "", stderr: str = "", rc: int = 0) -> CommandOutput:
    return CommandOutput(argv=["tool"], stdout=stdout, stderr=stderr, returncode=rc, duration_ms=10)


async def test_phase5_registry_registration_and_tshark_upgrade(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    registry = build_registry(settings)
    try:
        tshark_spec = registry.spec("tshark")
        assert tshark_spec.execution == "cli"
        assert {"pcap_summary", "pcap_protocols", "pcap_dns_http", "live_capture"} <= set(
            tshark_spec.operations
        )
        tshark_status = await registry.status("tshark", refresh=True)
        assert tshark_status.status is ToolState.NOT_INSTALLED

        for key in (
            "tshark",
            "tcpdump",
            "zeek",
            "suricata",
            "snort",
            "netdiscover",
            "arp_scan",
            "adb",
            "drozer",
            "ghidra",
            "cartography",
            "faraday",
            "dradis",
        ):
            adapter = registry.get(key)
            spec = registry.spec(key)
            assert adapter is not None
            assert spec.execution in {"cli", "api"}
            status = await registry.status(key, refresh=True)
            assert status.status is not ToolState.MANUAL
    finally:
        await registry.close()


async def test_phase5_config_and_mandatory_interface_device_authorization(
    settings: Settings, store: SqlAlchemyStore, tmp_path: Path
) -> None:
    permissive = settings.model_copy(update={"require_explicit_target_authorization": False})
    scope_engine = ScopeEngine(permissive, store)

    # Engagement WITHOUT interface or device explicit authorization
    eng_no_iface = await create_engagement(
        store,
        organization="Network-only engagement",
        domains=["example.com"],
        ip_ranges=["192.168.1.0/24"],
    )
    with pytest.raises(ScopeDeniedError):
        await scope_engine.assert_allowed(
            eng_no_iface.id, "eth0", TRAFFIC_ANALYSIS, network=False, kind_hint="interface"
        )
    with pytest.raises(ScopeDeniedError):
        await scope_engine.assert_allowed(
            eng_no_iface.id, "emulator-5554", MOBILE_SCAN, network=False, kind_hint="device"
        )

    # Even with interface/device explicitly authorized, exact match only; no mismatch allowed.
    eng_explicit = await create_engagement(
        store,
        organization="Explicit interface and device",
        ip_ranges=["192.168.1.0/24"],
        authorized_targets={"interface": ["eth0"], "device": ["emulator-5554"]},
    )
    dec_iface = await scope_engine.assert_allowed(
        eng_explicit.id, "eth0", TRAFFIC_ANALYSIS, network=False, kind_hint="interface"
    )
    assert dec_iface.allowed is True
    with pytest.raises(ScopeDeniedError):
        await scope_engine.assert_allowed(
            eng_explicit.id, "eth1", TRAFFIC_ANALYSIS, network=False, kind_hint="interface"
        )
    dec_dev = await scope_engine.assert_allowed(
        eng_explicit.id, "emulator-5554", MOBILE_SCAN, network=False, kind_hint="device"
    )
    assert dec_dev.allowed is True

    # Netdiscover & ArpScan reject unauthorized params["interface"]
    netdiscover = NetdiscoverAdapter(permissive)
    with pytest.raises(ScopeDeniedError):
        await netdiscover.execute(
            _ctx(
                permissive,
                eng_explicit,
                "netdiscover",
                "lan_discovery",
                "192.168.1.0/24",
                tmp_path / "nd",
                kind="cidr",
                params={"interface": "wlan0"},
                scope=scope_engine,
            )
        )
    arpscan = ArpScanAdapter(permissive)
    with pytest.raises(ScopeDeniedError):
        await arpscan.execute(
            _ctx(
                permissive,
                eng_explicit,
                "arp_scan",
                "lan_discovery",
                "192.168.1.0/24",
                tmp_path / "arp",
                kind="cidr",
                params={"interface": "wlan0"},
                scope=scope_engine,
            )
        )

    # Cartography requires WIREFOX_NEO4J_URI
    carto = CartographyAdapter(permissive)
    assert any("WIREFOX_NEO4J_URI" in e for e in await carto.validate_configuration())
    with pytest.raises(ConfigurationError):
        carto.build_argv(
            _ctx(permissive, eng_explicit, "cartography", "graph_sync", "aws:123456789012", tmp_path / "carto")
        )

    # Ghidra config validation honors ghidra_headless_path
    fake_ghidra = tmp_path / "analyzeHeadless"
    _write_text(fake_ghidra, "#!/bin/sh\n")
    ghidra_ok = GhidraAdapter(permissive.model_copy(update={"ghidra_headless_path": str(fake_ghidra)}))
    assert await ghidra_ok.validate_configuration() == []


def test_phase5_network_adapters_parsing(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    pcap = tmp_path / "sample.pcap"
    _write_bytes(pcap, b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00")

    # TShark: summary, protocols, dns/http, live capture
    tshark = TSharkAdapter(settings)
    wd_ts = tmp_path / "tshark"
    argv_sum = tshark.build_argv(_ctx(settings, engagement, "tshark", "pcap_summary", str(pcap), wd_ts, kind="pcap"))
    assert "-T" in argv_sum and "fields" in argv_sum
    out_sum = tshark.parse(
        _ctx(settings, engagement, "tshark", "pcap_summary", str(pcap), wd_ts, kind="pcap"),
        _cmd_out(
            "ip.src,ip.dst,tcp.dstport,dns.qry.name,http.host\n"
            "192.168.1.10,93.184.216.34,443,api.example.com,app.example.com\n"
        ),
    )
    assert any(i.type == "ip" and i.value == "192.168.1.10" for i in out_sum.items)
    assert any(i.type == "dns_record" and i.value == "api.example.com" for i in out_sum.items)
    assert any(i.type == "endpoint" and i.value == "http://app.example.com" for i in out_sum.items)

    out_proto = tshark.parse(
        _ctx(settings, engagement, "tshark", "pcap_protocols", str(pcap), wd_ts, kind="pcap"),
        _cmd_out("Protocol Hierarchy Statistics\neth\n  ip\n    tcp\n"),
    )
    assert out_proto.items[0].attributes["hierarchy"].startswith("Protocol Hierarchy")

    out_ek = tshark.parse(
        _ctx(settings, engagement, "tshark", "pcap_dns_http", str(pcap), wd_ts, kind="pcap"),
        _cmd_out(
            json.dumps(
                {
                    "layers": {
                        "ip_ip_src": "192.168.1.20",
                        "ip_ip_dst": "1.1.1.1",
                        "dns_dns_qry_name": "cdn.example.com",
                        "http_http_host": "portal.example.com",
                    }
                }
            )
        ),
    )
    assert any(i.value == "cdn.example.com" for i in out_ek.items)
    assert any(i.value == "http://portal.example.com" for i in out_ek.items)

    _write_bytes(wd_ts / "capture.pcapng", b"pcapng-bytes")
    out_live = tshark.parse(
        _ctx(settings, engagement, "tshark", "live_capture", "eth0", wd_ts, kind="interface"),
        _cmd_out(""),
    )
    assert len(out_live.artifacts) == 1
    assert any(i.type == "interface" and i.value == "eth0" for i in out_live.items)

    # tcpdump
    tcpdump = TcpdumpAdapter(settings)
    wd_td = tmp_path / "tcpdump"
    argv_td = tcpdump.build_argv(
        _ctx(settings, engagement, "tcpdump", "live_capture", "eth0", wd_td, kind="interface", params={"max_packets": 25})
    )
    assert argv_td[:4] == ["tcpdump", "-i", "eth0", "-nn"]
    _write_bytes(wd_td / "tcpdump.pcap", b"pcap-bytes")
    out_td = tcpdump.parse(_ctx(settings, engagement, "tcpdump", "live_capture", "eth0", wd_td, kind="interface"), _cmd_out(""))
    assert len(out_td.artifacts) == 1

    # Zeek JSON logs
    zeek = ZeekAdapter(settings)
    wd_zk = tmp_path / "zeek"
    _write_text(wd_zk / "conn.log", json.dumps({"id.orig_h": "192.168.1.5", "id.resp_h": "93.184.216.34"}) + "\n")
    _write_text(wd_zk / "dns.log", json.dumps({"query": "zeek.example.com", "qtype_name": "A"}) + "\n")
    _write_text(wd_zk / "http.log", json.dumps({"host": "api.example.com", "uri": "/v1"}) + "\n")
    _write_text(
        wd_zk / "notice.log",
        json.dumps({"note": "Scan::Port_Scan", "msg": "token=ghp_SecretToken1234567890", "dst": "192.168.1.9"}) + "\n",
    )
    out_zk = zeek.parse(_ctx(settings, engagement, "zeek", "pcap_analyze", str(pcap), wd_zk, kind="pcap"), _cmd_out(""))
    assert any(i.value == "zeek.example.com" for i in out_zk.items)
    assert any(i.value == "http://api.example.com/v1" for i in out_zk.items)
    assert len(out_zk.findings) == 1
    assert "ghp_SecretToken1234567890" not in out_zk.findings[0].description

    # Suricata eve.json
    suricata = SuricataAdapter(settings)
    wd_sur = tmp_path / "suricata"
    _write_text(
        wd_sur / "eve.json",
        "\n".join(
            [
                json.dumps(
                    {
                        "event_type": "alert",
                        "src_ip": "192.168.1.30",
                        "dest_ip": "93.184.216.34",
                        "dest_port": 80,
                        "alert": {
                            "signature": "ET INFO Cleartext HTTP",
                            "severity": 2,
                            "signature_id": 2001,
                            "category": "Policy",
                        },
                    }
                ),
                json.dumps({"event_type": "dns", "dns": {"rrname": "suri.example.com"}}),
            ]
        ),
    )
    out_sur = suricata.parse(_ctx(settings, engagement, "suricata", "pcap_ids", str(pcap), wd_sur, kind="pcap"), _cmd_out(""))
    assert any(f.severity.value == "medium" and "ET INFO Cleartext HTTP" in f.title for f in out_sur.findings)
    assert any(i.value == "suri.example.com" for i in out_sur.items)

    # Snort JSON and text fallback
    snort = SnortAdapter(settings)
    wd_sn = tmp_path / "snort"
    _write_text(
        wd_sn / "alert_json.txt",
        json.dumps(
            {
                "msg": "SQLi Attempt",
                "sid": 100001,
                "src_addr": "10.0.0.2",
                "src_port": 1234,
                "dst_addr": "192.168.1.8",
                "dst_port": 80,
            }
        ),
    )
    out_sn = snort.parse(_ctx(settings, engagement, "snort", "pcap_ids", str(pcap), wd_sn, kind="pcap"), _cmd_out(""))
    assert len(out_sn.findings) == 1 and "SQLi Attempt" in out_sn.findings[0].title

    # Netdiscover & arp-scan
    nd = NetdiscoverAdapter(settings)
    out_nd = nd.parse(
        _ctx(settings, engagement, "netdiscover", "lan_discovery", "192.168.1.0/24", tmp_path / "nd_p", kind="cidr"),
        _cmd_out(" 192.168.1.1    aa:bb:cc:dd:ee:ff      1      60  Router Corp\n"),
    )
    assert out_nd.items[0].value == "192.168.1.1"
    arp = ArpScanAdapter(settings)
    out_arp = arp.parse(
        _ctx(settings, engagement, "arp_scan", "lan_discovery", "192.168.1.0/24", tmp_path / "arp_p", kind="cidr"),
        _cmd_out("192.168.1.50\t11:22:33:44:55:66\tAcme NIC\n"),
    )
    assert out_arp.items[0].value == "192.168.1.50"


async def test_phase5_mobile_and_mapping_reporting_adapters(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    configured = settings.model_copy(
        update={
            "neo4j_uri": "bolt://127.0.0.1:7687",
            "neo4j_username": "neo4j",
            "neo4j_password": "secret-password",
            "neo4j_database": "neo4j",
            "faraday_url": "https://faraday.internal.local",
            "faraday_token": "faraday-token-value",
            "dradis_url": "https://dradis.internal.local",
            "dradis_api_token": "dradis-token-value",
        }
    )

    # ADB
    adb = AdbAdapter(configured)
    with pytest.raises(InputValidationError):
        adb.build_argv(
            _ctx(configured, engagement, "adb", "package_info", "emulator-5554", tmp_path / "adb", kind="device", params={"package": "bad;pkg"})
        )
    assert adb.build_argv(_ctx(configured, engagement, "adb", "packages_list", "emulator-5554", tmp_path / "adb", kind="device"))[:5] == [
        "adb",
        "-s",
        "emulator-5554",
        "shell",
        "pm",
    ]
    out_adb = adb.parse(
        _ctx(configured, engagement, "adb", "packages_list", "emulator-5554", tmp_path / "adb", kind="device"),
        _cmd_out("package:com.example.wallet\n"),
    )
    assert out_adb.items[0].value == "com.example.wallet"

    # Drozer: strict allowlisted batch commands only
    fake_runner = AsyncMock()
    fake_runner.run.return_value = _cmd_out(
        "Attack Surface:\n  2 activities exported\n  1 content providers exported\n  0 services exported\n"
    )
    drozer = DrozerAdapter(configured, runner=fake_runner)
    drozer.binary_path = "drozer"
    with pytest.raises(InputValidationError):
        await drozer.execute(
            _ctx(
                configured,
                engagement,
                "drozer",
                "attack_surface",
                "emulator-5554",
                tmp_path / "dz",
                kind="device",
                params={"package": "com.example.app;id"},
            )
        )
    out_dz = await drozer.execute(
        _ctx(
            configured,
            engagement,
            "drozer",
            "attack_surface",
            "emulator-5554",
            tmp_path / "dz",
            kind="device",
            params={"package": "com.example.app"},
        )
    )
    sent_input = fake_runner.run.call_args.kwargs["input_text"]
    assert sent_input == "run app.package.attacksurface com.example.app\nexit\n"
    assert len(out_dz.findings) == 2

    # Ghidra
    binary_file = tmp_path / "target.apk"
    _write_bytes(binary_file, b"PK\x03\x04")
    ghidra = GhidraAdapter(configured)
    wd_gh = tmp_path / "ghidra"
    argv_gh = ghidra.build_argv(_ctx(configured, engagement, "ghidra", "binary_analyze", str(binary_file), wd_gh, kind="path"))
    assert "-import" in argv_gh and str(binary_file) in argv_gh
    _write_text(wd_gh / "ghidra-summary.json", json.dumps({"functions": ["Java_com_example_crypto_sign"]}))
    out_gh = ghidra.parse(_ctx(configured, engagement, "ghidra", "binary_analyze", str(binary_file), wd_gh, kind="path"), _cmd_out(""))
    assert out_gh.items[0].value == "Java_com_example_crypto_sign"

    # Cartography reuses WireFox Neo4j without placing password in argv
    carto = CartographyAdapter(configured)
    argv_carto = carto.build_argv(_ctx(configured, engagement, "cartography", "graph_sync", "aws:123456789012", tmp_path / "carto"))
    assert "--neo4j-uri-env-var" in argv_carto and "secret-password" not in argv_carto
    env_carto = carto.build_env(_ctx(configured, engagement, "cartography", "graph_sync", "aws:123456789012", tmp_path / "carto"))
    assert env_carto is not None and env_carto["WIREFOX_NEO4J_URI"] == "bolt://127.0.0.1:7687"

    # Faraday & Dradis mocked HTTP APIs
    with respx.mock(assert_all_called=True) as router:
        router.get("https://faraday.internal.local/_api/v3/ws/acme/vulns").mock(
            return_value=Response(
                200,
                json={"vulnerabilities": [{"value": {"name": "Exposed Key", "severity": "high", "cve": ["CVE-2025-0001"]}}]},
            )
        )
        router.post("https://dradis.internal.local/pro/api/issues").mock(
            return_value=Response(201, json={"id": 42, "title": "Synced Finding"})
        )
        client = HttpClient(configured)
        try:
            faraday = FaradayAdapter(configured, http=client)
            out_far = await faraday.execute(
                _ctx(configured, engagement, "faraday", "workspace_vulns_list", "acme", tmp_path / "far", params={"workspace": "acme"})
            )
            assert len(out_far.findings) == 1 and out_far.findings[0].cve_ids == ["CVE-2025-0001"]

            dradis = DradisAdapter(configured, http=client)
            out_dr = await dradis.execute(
                _ctx(
                    configured,
                    engagement,
                    "dradis",
                    "finding_sync",
                    "acme",
                    tmp_path / "dr",
                    params={"title": "Test Issue", "description": "Bearer ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"},
                )
            )
            assert out_dr.items[0].value == "42"
            req_body = json.loads(router.calls[1].request.content.decode())
            assert "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456" not in req_body["issue"]["text"]
        finally:
            await client.close()
