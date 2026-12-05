"""Security audit regression tests covering P0/P1/P2 fixes across core governance, MCP and adapters."""

from __future__ import annotations

import asyncio
import base64
import json
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

import pytest
import respx
from httpx import Response

from wirefox.core.approval import ApprovalService
from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.engagement import create_engagement
from wirefox.core.errors import (
    ApprovalInvalidError,
    ConfigurationError,
    InputValidationError,
    ScopeDeniedError,
)
from wirefox.core.permissions import VULN_SCAN
from wirefox.core.process_manager import CommandOutput
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.core.scope import ScopeEngine
from wirefox.integrations.adapters.active_scan import HttpxAdapter, NmapAdapter
from wirefox.integrations.adapters.ad_security import (
    LdapSearchAdapter,
    SharpHoundAdapter,
    SmbMapAdapter,
)
from wirefox.integrations.adapters.burp_mcp import BurpSuiteAdapter
from wirefox.integrations.adapters.caido_mcp import _record_in_scope
from wirefox.integrations.adapters.cloud_security import (
    MicroBurstAdapter,
    RoadtoolsAdapter,
    SteampipeAdapter,
)
from wirefox.integrations.adapters.code_security import CodeQLAdapter, TruffleHogAdapter
from wirefox.integrations.adapters.dast import ZapAdapter
from wirefox.integrations.adapters.intel import (
    DependencyTrackAdapter,
    OsvApiAdapter,
    PacketStormAdapter,
)
from wirefox.integrations.adapters.mapping_reporting import (
    CartographyAdapter,
    DradisAdapter,
    FaradayAdapter,
)
from wirefox.integrations.adapters.mobile_security import DrozerAdapter, GhidraAdapter
from wirefox.integrations.adapters.network_analysis import SnortAdapter, TSharkAdapter
from wirefox.integrations.adapters.passive_api import (
    CommonCrawlAdapter,
    CrtShAdapter,
    GithubCodeAdapter,
    HibpAdapter,
    OtxAdapter,
    SecurityTrailsAdapter,
    ShodanAdapter,
    VirusTotalAdapter,
)
from wirefox.integrations.adapters.recon_active import DnsreconAdapter, FierceAdapter
from wirefox.integrations.adapters.vuln_local import (
    ProwlerAdapter,
    SearchSploitAdapter,
    SemgrepAdapter,
    TrivyAdapter,
)
from wirefox.integrations.adapters.vuln_web import FfufAdapter, NucleiAdapter, WpscanAdapter
from wirefox.integrations.adapters.web_api_testing import (
    JwtToolAdapter,
    MitmproxyAdapter,
    PostmanAdapter,
    SchemathesisAdapter,
)
from wirefox.integrations.adapters.web_discovery import (
    DirsearchAdapter,
    InteractshAdapter,
    ParamSpiderAdapter,
)
from wirefox.integrations.http import HttpClient
from wirefox.schemas.common import ApprovalStatus, SafetyClass
from wirefox.schemas.scopes import Engagement, ScopeDecision
from wirefox.storage.db import SqlAlchemyStore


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


async def test_scope_never_bypasses_domain_url_ip_cidr_when_network_false(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    scope = ScopeEngine(settings, store)
    for target in (
        "evil.com",
        "secret.example.com",
        "https://evil.com/path",
        "127.0.0.1",
        "100.64.0.1",
        "::ffff:127.0.0.1",
        "10.0.0.0/24",
    ):
        decision = await scope.validate(engagement.id, target, "passive_osint", network=False)
        assert decision.allowed is False, f"expected denial for {target}"


async def test_atomic_approval_consume_prevents_concurrent_double_spend_and_terminal_rerequest(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    svc = ApprovalService(settings, store)
    rec = await svc.request(
        engagement_id=engagement.id,
        tool="nuclei",
        operation="vulnerability_scan",
        target="example.com",
        params={"severity": "high"},
        safety=SafetyClass.INTRUSIVE,
        scope={"method": VULN_SCAN, "network": True},
    )
    await svc.approve(rec.id, "Auditor")

    verified = await svc.verify_only(
        rec.id,
        engagement_id=engagement.id,
        tool="nuclei",
        operation="vulnerability_scan",
        target="example.com",
        params={"severity": "high"},
    )
    assert verified.status is ApprovalStatus.APPROVED

    outcomes = await asyncio.gather(
        svc.verify_and_consume(
            rec.id,
            engagement_id=engagement.id,
            tool="nuclei",
            operation="vulnerability_scan",
            target="example.com",
            params={"severity": "high"},
        ),
        svc.verify_and_consume(
            rec.id,
            engagement_id=engagement.id,
            tool="nuclei",
            operation="vulnerability_scan",
            target="example.com",
            params={"severity": "high"},
        ),
        return_exceptions=True,
    )
    successes = [o for o in outcomes if not isinstance(o, Exception)]
    errors = [o for o in outcomes if isinstance(o, ApprovalInvalidError)]
    assert len(successes) == 1
    assert len(errors) == 1

    # Re-requesting with identical parameters after consumption must succeed instead of failing IntegrityError.
    rec2 = await svc.request(
        engagement_id=engagement.id,
        tool="nuclei",
        operation="vulnerability_scan",
        target="example.com",
        params={"severity": "high"},
        safety=SafetyClass.INTRUSIVE,
        scope={"method": VULN_SCAN, "network": True},
    )
    assert rec2.id != rec.id
    assert rec2.status is ApprovalStatus.PENDING


def test_sanitization_covers_api_keys_none_jwt_and_sets() -> None:
    redacted_url = redact_text("https://api.example.com/v1?apikey=abc123456&x-api-key=secret99")
    assert "abc123456" not in redacted_url
    assert "secret99" not in redacted_url

    hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(b'{"sub":"admin"}').decode().rstrip("=")
    none_jwt = f"{hdr}.{pld}."
    assert none_jwt not in redact_text(f"token={none_jwt}")

    nested = redact_value({"tag_set": {"ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"}})
    assert isinstance(nested["tag_set"], list)
    assert len(nested["tag_set"]) == 1
    assert "ghp_" not in nested["tag_set"][0] and "REDACTED" in nested["tag_set"][0]


async def test_caido_record_in_scope_rejects_empty_userinfo_ipv6_and_mismatches(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    ctx = _ctx(settings, engagement, "caido", "proxy_history_list", "example.com", tmp_path / "caido")
    assert (await _record_in_scope("", "", ctx))[0] is False
    assert (await _record_in_scope("example.com@evil.org", "", ctx))[0] is False
    assert (await _record_in_scope("[2001:db8::1]:8080", "", ctx))[0] is False
    assert (await _record_in_scope("example.com", "https://evil.org/steal", ctx))[0] is False
    assert (await _record_in_scope("secret.example.com", "", ctx))[0] is False
    ok, host, _ = await _record_in_scope("api.example.com", "https://api.example.com/v1", ctx)
    assert ok is True and host == "api.example.com"


def test_burp_strict_http_request_parser_blocks_smuggling_primitives(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    adapter = BurpSuiteAdapter(settings)
    bad_requests = [
        "GET / HTTP/1.1\r\nHost: api.example.com\nX-Inject: 1\r\n\r\n",  # bare LF
        "GET / HTTP/1.1\r\nHost: api.example.com\rX-Inject: 1\r\n\r\n",  # bare CR
        "GET / HTTP/1.1\r\nHost: api.example.com\r\n folded: val\r\n\r\n",  # obs-fold
        "GET / HTTP/1.1\r\nHost: api.example.com\r\nBad Header : 1\r\n\r\n",  # space before colon
        "GET / HTTP/1.1\r\nHost: api.example.com:0\r\n\r\n",  # port 0
        "CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n",  # CONNECT
        "GET / HTTP/2\r\nHost: api.example.com\r\n\r\n",  # unsupported version
        "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: abc\r\n\r\n",  # bad CL
    ]
    for idx, raw in enumerate(bad_requests):
        with pytest.raises(InputValidationError):
            adapter._build_request(
                _ctx(
                    settings,
                    engagement,
                    "burp_suite",
                    "http_request",
                    "https://api.example.com",
                    tmp_path / f"burp_{idx}",
                    kind="url",
                    params={"content": raw},
                )
            )


async def test_scoped_path_params_and_unc_guards_block_escapes(
    settings: Settings, store: SqlAlchemyStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    allowed_dir = tmp_path / "repo"
    outside_dir = tmp_path / "secret_repo"
    allowed_dir.mkdir()
    outside_dir.mkdir()
    secret_file = outside_dir / "leak.py"
    secret_file.write_text("x = 1\n", encoding="utf-8")

    eng = await create_engagement(
        store,
        organization="Scoped",
        domains=["example.com"],
        authorized_targets={"path": [str(allowed_dir)]},
    )
    scope = ScopeEngine(settings, store)

    for cls in (SemgrepAdapter, TrivyAdapter, CodeQLAdapter, FfufAdapter, DirsearchAdapter):
        param_name = "wordlist" if cls in (FfufAdapter, DirsearchAdapter) else "path"
        adapter = cls(settings)
        with pytest.raises(ScopeDeniedError):
            await adapter.execute(
                _ctx(
                    settings,
                    eng,
                    adapter.spec.key,
                    next(iter(adapter.spec.operations)),
                    str(allowed_dir) if param_name == "path" else "https://example.com",
                    tmp_path / f"wd_{cls.__name__}",
                    kind="path" if param_name == "path" else "url",
                    params={param_name: str(secret_file if param_name == "wordlist" else outside_dir)},
                    scope=scope,
                )
            )
        with pytest.raises(InputValidationError, match="UNC"):
            await adapter.execute(
                _ctx(
                    settings,
                    eng,
                    adapter.spec.key,
                    next(iter(adapter.spec.operations)),
                    str(allowed_dir) if param_name == "path" else "https://example.com",
                    tmp_path / f"wd_unc_{cls.__name__}",
                    kind="path" if param_name == "path" else "url",
                    params={param_name: r"\\evil-smb\share\file"},
                    scope=scope,
                )
            )


def test_adapter_cli_safety_and_flag_hardening(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    # CodeQL requires SENSITIVE + human approval
    assert CodeQLAdapter.spec.safety is SafetyClass.SENSITIVE
    assert CodeQLAdapter.spec.operations["sast_scan"].requires_approval is True

    # Scanners with source/secret output withhold raw stdout/stderr
    for cls in (SemgrepAdapter, TrivyAdapter, LdapSearchAdapter):
        assert cls.retain_raw_output is False

    # Nmap forbids scripts outside vulnerability_scan and leading-dash scripts
    nmap = NmapAdapter(settings)
    with pytest.raises(InputValidationError):
        nmap.build_argv(
            _ctx(settings, engagement, "nmap", "port_scan", "example.com", tmp_path / "nm1", params={"scripts": "http-title"})
        )
    with pytest.raises(InputValidationError):
        nmap.build_argv(
            _ctx(settings, engagement, "nmap", "vulnerability_scan", "example.com", tmp_path / "nm2", params={"scripts": "-exploit"})
        )

    # Httpx disables -follow-redirects to avoid unvalidated SSRF hops
    with pytest.raises(InputValidationError):
        HttpxAdapter(settings).build_argv(
            _ctx(settings, engagement, "httpx", "http_probe", "https://example.com", tmp_path / "hx", kind="url", params={"follow_redirects": True})
        )

    # TruffleHog offline git_scan enforces local path + --no-verification
    th = TruffleHogAdapter(settings)
    with pytest.raises(InputValidationError):
        th.build_argv(_ctx(settings, engagement, "trufflehog", "git_scan", str(repo), tmp_path / "th1", kind="path", params={"verify": True}))
    th_argv = th.build_argv(_ctx(settings, engagement, "trufflehog", "git_scan", str(repo), tmp_path / "th2", kind="path"))
    assert "--no-verification" in th_argv and th_argv[2].startswith("file://")

    # Semgrep blocks remote HTTP config URLs under network=False
    with pytest.raises(InputValidationError):
        SemgrepAdapter(settings).build_argv(
            _ctx(settings, engagement, "semgrep", "sast_scan", str(repo), tmp_path / "sg", kind="path", params={"config": "https://evil.com/rules.yml"})
        )

    # SearchSploit separates query via --
    ss_argv = SearchSploitAdapter(settings).build_argv(
        _ctx(settings, engagement, "searchsploit", "exploit_search", "apache 2.4", tmp_path / "ss", kind="other")
    )
    assert ss_argv[-2:] == ["--", "apache 2.4"]

    # Prowler uses -f for region and drops --quiet; Dirsearch uses -q
    pr_argv = ProwlerAdapter(settings).build_argv(
        _ctx(settings, engagement, "prowler", "cloud_posture_scan", "aws:123", tmp_path / "pr", kind="account", params={"region": "us-east-1"})
    )
    assert "-f" in pr_argv and "us-east-1" in pr_argv and "--quiet" not in pr_argv and "--region" not in pr_argv
    ds_argv = DirsearchAdapter(settings).build_argv(
        _ctx(settings, engagement, "dirsearch", "content_discovery", "https://example.com", tmp_path / "ds", kind="url", params={"wordlist": str(wordlist)})
    )
    assert "-q" in ds_argv and "--quiet" not in ds_argv

    # Steampipe blocks pg_read_file, INTO and leading-dash benchmarks
    sp = SteampipeAdapter(settings)
    for bad_q in ("SELECT pg_read_file('/etc/passwd')", "SELECT * INTO bad_tbl FROM aws_s3_bucket"):
        with pytest.raises(InputValidationError):
            sp.build_argv(_ctx(settings, engagement, "steampipe", "cloud_query", "aws:123", tmp_path / "sp", kind="account", params={"query": bad_q}))
    with pytest.raises(InputValidationError):
        sp.build_argv(_ctx(settings, engagement, "steampipe", "compliance_check", "aws:123", tmp_path / "spb", kind="account", params={"benchmark": "-evil"}))

    # MicroBurst forbids module_path injection and rejects zero-byte WindowsStore pwsh alias
    with pytest.raises(InputValidationError):
        MicroBurstAdapter(settings).build_argv(
            _ctx(settings, engagement, "microburst", "azure_enum", "azure:t1", tmp_path / "mb", kind="cloud_tenant", params={"module_path": str(wordlist)})
        )
    winapps_dir = tmp_path / "WindowsApps"
    winapps_dir.mkdir()
    fake_alias = winapps_dir / "pwsh.EXE"
    fake_alias.write_bytes(b"")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("shutil.which", lambda name: str(fake_alias))
        mp.setattr("wirefox.integrations.adapters.cloud_security.os.name", "nt")
        assert MicroBurstAdapter(settings).resolve_binary() is None

    # Nuclei & WPScan fixes
    with pytest.raises(InputValidationError):
        NucleiAdapter(settings).build_argv(
            _ctx(settings, engagement, "nuclei", "vulnerability_scan", "https://example.com", tmp_path / "nuc", kind="url", params={"templates": "../../etc/passwd"})
        )
    wp_out = WpscanAdapter(settings)._vulns(
        _ctx(settings, engagement, "wpscan", "wordpress_scan", "https://example.com", tmp_path / "wp", kind="url"),
        [{"title": "Plugin XSS", "references": {"cve": ["2024-5555"]}}],
        "slug",
        "1.0",
    )
    assert wp_out[0].cve_ids == ["CVE-2024-5555"]


async def test_ad_cloud_mobile_network_mapping_fixes(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    # LdapSearch: scope check on server, credential attribute block, base64 LDIF decode
    scope = ScopeEngine(settings, store)
    ldap = LdapSearchAdapter(settings)
    with pytest.raises(ScopeDeniedError):
        await ldap.execute(
            _ctx(settings, engagement, "ldapsearch", "ldap_query", "example.com", tmp_path / "ld1", kind="domain", params={"server": "evil.com"}, scope=scope)
        )
    with pytest.raises(InputValidationError):
        ldap.build_argv(
            _ctx(settings, engagement, "ldapsearch", "ldap_query", "example.com", tmp_path / "ld2", params={"attributes": ["userPassword"]})
        )
    b64_cn = base64.b64encode(b"Alice O'Connor").decode("ascii")
    ldif_text = f"dn: CN=alice,DC=example,DC=com\nobjectClass: person\nsAMAccountName:: {b64_cn[:6]}\n {b64_cn[6:]}\n\n"
    ld_parsed = ldap.parse(_ctx(settings, engagement, "ldapsearch", "ldap_query", "example.com", tmp_path / "ld3"), CommandOutput(argv=[], returncode=0, stdout=ldif_text, stderr="", duration_ms=1))
    assert ld_parsed.items[0].value == "Alice O'Connor"

    # SMBMap recognizes WRITE ONLY + redacts comment
    smb_out = SmbMapAdapter(settings).parse(
        _ctx(settings, engagement, "smbmap", "share_enum", "203.0.113.10", tmp_path / "smb", kind="ip"),
        CommandOutput(argv=[], returncode=0, stdout="DropBox    WRITE ONLY    Bearer ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456\n", stderr="", duration_ms=1),
    )
    assert len(smb_out.findings) == 1
    assert "ghp_" not in smb_out.items[0].attributes["comment"]

    # SharpHound supports --nozip JSON files + zip bomb guard
    sh_dir = tmp_path / "sh_nozip"
    sh_dir.mkdir()
    (sh_dir / "users.json").write_text(
        json.dumps({"meta": {"type": "users"}, "data": [{"Properties": {"name": "BOB@EXAMPLE.COM"}}]}),
        encoding="utf-8",
    )
    sh_nozip = SharpHoundAdapter(settings).parse(
        _ctx(settings, engagement, "sharphound", "ad_collection", "example.com", sh_dir, kind="ad_domain"),
        CommandOutput(argv=[], returncode=0, stdout="", stderr="", duration_ms=1),
    )
    assert any(i.type == "ad_account" and i.value == "BOB@EXAMPLE.COM" for i in sh_nozip.items)

    # Zip bomb check: zip file exceeding uncompressed cap should fail gracefully without OOM
    bomb_zip = tmp_path / "sh_bomb" / "sharphound.zip"
    bomb_zip.parent.mkdir()
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.json", " " * (65 * 1024 * 1024))
    bomb_out = SharpHoundAdapter(settings).parse(
        _ctx(settings, engagement, "sharphound", "ad_collection", "example.com", bomb_zip.parent, kind="ad_domain"),
        CommandOutput(argv=[], returncode=0, stdout="", stderr="", duration_ms=1),
    )
    assert any("oversized JSON member" in e for e in bomb_out.errors)

    # Roadtools reads SQLite roadrecon.db directly when roadrecon.json is absent
    rt_dir = tmp_path / "rt"
    rt_dir.mkdir()
    conn = sqlite3.connect(rt_dir / "roadrecon.db")
    conn.execute("CREATE TABLE Users (userPrincipalName TEXT, displayName TEXT, objectId TEXT)")
    conn.execute("INSERT INTO Users VALUES ('u@example.com', 'User', '111')")
    conn.commit()
    conn.close()
    rt_out = RoadtoolsAdapter(settings).parse(
        _ctx(settings, engagement, "roadtools", "entra_gather", "azure:t1", rt_dir, kind="cloud_tenant"),
        CommandOutput(argv=[], returncode=0, stdout="", stderr="", duration_ms=1),
    )
    assert any(i.type == "cloud_resource" and i.value == "u@example.com" for i in rt_out.items)

    # Drozer loopback server enforcement + package_info parser + truncation error
    dz = DrozerAdapter(settings)
    with pytest.raises(InputValidationError):
        dz.build_argv(
            _ctx(settings, engagement, "drozer", "packages_list", "emulator-5554", tmp_path / "dz1", kind="device", params={"server": "198.51.100.5:31415"})
        )
    dz_info = dz.parse(
        _ctx(settings, engagement, "drozer", "package_info", "emulator-5554", tmp_path / "dz2", kind="device", params={"package": "com.example.app"}),
        CommandOutput(argv=[], returncode=0, stdout="Package: com.example.app\n  Version: 1.2\n  UID: 10123\n  Uses Permissions:\n  - android.permission.INTERNET\n", stderr="", duration_ms=1),
    )
    assert dz_info.items[0].attributes["version"] == "1.2"
    assert dz_info.items[0].attributes["permissions"] == ["android.permission.INTERNET"]

    # Ghidra requires explicit authorized_targets['path'] for post_script
    bin_file = tmp_path / "app.bin"
    script_file = tmp_path / "dump.py"
    bin_file.write_bytes(b"ELF")
    script_file.write_text("print(1)\n", encoding="utf-8")
    with pytest.raises(ScopeDeniedError):
        await GhidraAdapter(settings).execute(
            _ctx(settings, engagement, "ghidra", "binary_analyze", str(bin_file), tmp_path / "gh", kind="path", params={"post_script": str(script_file)})
        )

    # TShark -T ek list handling
    ek_line = json.dumps({"layers": {"ip_ip_src": ["203.0.113.1", "203.0.113.2"], "dns_dns_qry_name": ["api.example.com"], "http_http_host": ["api.example.com"]}})
    ts_out = TSharkAdapter(settings).parse(
        _ctx(settings, engagement, "tshark", "pcap_dns_http", "cap.pcap", tmp_path / "ts", kind="pcap"),
        CommandOutput(argv=[], returncode=0, stdout=ek_line, stderr="", duration_ms=1),
    )
    assert {i.value for i in ts_out.items if i.type == "ip"} == {"203.0.113.1", "203.0.113.2"}

    # Snort config_path scope check
    sn_pcap = tmp_path / "sn.pcap"
    sn_pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    allowed_cfg_root = tmp_path / "allowed_cfg"
    allowed_cfg_root.mkdir()
    outside_cfg = tmp_path / "outside_snort.conf"
    outside_cfg.write_text("# snort config\n", encoding="utf-8")
    sn_eng = await create_engagement(
        store,
        organization="SnortScope",
        domains=["example.com"],
        authorized_targets={"pcap": [str(sn_pcap)], "path": [str(allowed_cfg_root)]},
    )
    with pytest.raises(ScopeDeniedError):
        await SnortAdapter(settings).execute(
            _ctx(settings, sn_eng, "snort", "pcap_ids", str(sn_pcap), tmp_path / "sn", kind="pcap", params={"config_path": str(outside_cfg)}, scope=scope)
        )

    # Cartography marks synced=False on failed exit
    carto_fail = CartographyAdapter(settings.model_copy(update={"neo4j_uri": "bolt://127.0.0.1:7687"})).parse(
        _ctx(settings, engagement, "cartography", "graph_sync", "aws:1", tmp_path / "carto"),
        CommandOutput(argv=[], returncode=2, stdout="", stderr="failed", duration_ms=1),
    )
    assert carto_fail.items[0].attributes["synced"] is False


async def test_api_web_and_recon_scope_and_url_safety_fixes(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    # Mitmproxy must not retain raw unredacted capture.mitm artifact & must redact URL secrets
    m_dir = tmp_path / "mitm"
    m_dir.mkdir()
    (m_dir / "capture.mitm").write_bytes(b"RAW-COOKIE-SESSION")
    (m_dir / "flows.jsonl").write_text(json.dumps({"url": "https://api.example.com?apikey=secret_val_12345", "method": "GET"}) + "\n", encoding="utf-8")
    m_out = MitmproxyAdapter(settings).parse(
        _ctx(settings, engagement, "mitmproxy", "traffic_observe", "local", m_dir, kind="other"),
        CommandOutput(argv=[], returncode=0, stdout="", stderr="", duration_ms=1),
    )
    assert all(a.filename != "capture.mitm" for a in m_out.artifacts)
    assert "secret_val_12345" not in m_out.items[0].value

    # JwtTool redacts raw token from output.command
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(b'{"sub":"u"}').decode().rstrip("=")
    jwt_tok = f"{hdr}.{pld}.sigbytes"

    class _JwtRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=1)

    jwt_out = await JwtToolAdapter(settings, runner=_JwtRunner()).execute(
        _ctx(settings, engagement, "jwt_tool", "jwt_audit", jwt_tok, tmp_path / "jwt", kind="other")
    )
    assert jwt_tok not in " ".join(jwt_out.command or [])

    # Schemathesis preserves failure.text
    st_dir = tmp_path / "st"
    st_dir.mkdir()
    (st_dir / "schemathesis-junit.xml").write_text(
        '<testsuite><testcase name="POST /v1"><failure message="500 error">Traceback detail here</failure></testcase></testsuite>',
        encoding="utf-8",
    )
    st_out = SchemathesisAdapter(settings).parse(
        _ctx(settings, engagement, "schemathesis", "api_schema_test", "https://example.com", st_dir, kind="url"),
        CommandOutput(argv=[], returncode=1, stdout="", stderr="", duration_ms=1),
    )
    assert "Traceback detail here" in (st_out.findings[0].description or "")

    # Postman detects structured URLs without raw, {{vars}} in host, and 'event' scripts
    for bad_col in (
        {"item": [{"name": "StructEvil", "request": {"url": {"protocol": "https", "host": ["evil", "org"], "path": ["x"]}}}]},
        {"item": [{"name": "VarHost", "request": {"url": "https://{{evil}}/x"}}]},
        {"event": [{"listen": "prerequest", "script": {"exec": ["pm.sendRequest('https://evil.org')"]}}], "item": [{"name": "Ok", "request": {"url": "https://example.com"}}]},
    ):
        col_path = tmp_path / "col.json"
        col_path.write_text(json.dumps(bad_col), encoding="utf-8")
        # For StructEvil, _collection_urls extracts https://evil.org/x -> validated via scope when present
        if bad_col["item"][0]["name"] == "StructEvil":
            assert PostmanAdapter._collection_urls(bad_col) == ["https://evil.org/x"]
        else:
            with pytest.raises(InputValidationError):
                await PostmanAdapter(settings).execute(
                    _ctx(settings, engagement, "postman", "collection_run", "https://example.com", tmp_path / "pm", kind="url", params={"collection_path": str(col_path)})
                )

    # DNSrecon & Fierce & ParamSpider filter out-of-scope IPs/DNS/URLs before emitting
    dr_dir = tmp_path / "dr"
    dr_dir.mkdir()
    (dr_dir / "dnsrecon.json").write_text(
        json.dumps([
            {"type": "A", "name": "api.example.com", "address": "203.0.113.10"},
            {"type": "A", "name": "evil.org", "address": "198.51.100.99"},
            {"type": "A", "name": "secret.example.com", "address": "203.0.113.99"},
        ]),
        encoding="utf-8",
    )
    dr_out = DnsreconAdapter(settings).parse(
        _ctx(settings, engagement, "dnsrecon", "dns_enum", "example.com", dr_dir),
        CommandOutput(argv=[], returncode=0, stdout="", stderr="", duration_ms=1),
    )
    assert [i.value for i in dr_out.items if i.type == "ip"] == ["203.0.113.10"]

    f_out = FierceAdapter(settings).parse(
        _ctx(settings, engagement, "fierce", "dns_enum", "example.com", tmp_path / "fi"),
        CommandOutput(argv=[], returncode=0, stdout="Found: ok.example.com. (203.0.113.5)\nFound: evil.net. (198.51.100.5)\n", stderr="", duration_ms=1),
    )
    assert [i.value for i in f_out.items if i.type == "ip"] == ["203.0.113.5"]

    ps_out = ParamSpiderAdapter(settings).parse(
        _ctx(settings, engagement, "paramspider", "param_discovery", "example.com", tmp_path / "ps"),
        CommandOutput(argv=[], returncode=0, stdout="https://example.com/a?x=1\nhttps://evil.org/b?y=2\n", stderr="", duration_ms=1),
    )
    assert [i.value for i in ps_out.items if i.type == "url"] == ["https://example.com/a?x=1"]

    # OSV scoped npm parsing + PacketStorm cves string + VirusTotal off-origin pagination + CommonCrawl cdx check
    scoped = OsvApiAdapter._parse_package_spec("npm:@angular/core@17.0.0")
    assert scoped == {"package": {"ecosystem": "npm", "name": "@angular/core"}, "version": "17.0.0"}

    # Faraday traversal + Dradis markup escaping + http://localhost.evil.com URL rejection
    bad_cfg = settings.model_copy(
        update={
            "faraday_url": "http://localhost.evil.com",
            "faraday_token": "tok",
            "dradis_url": "https://dradis.internal.local",
            "dradis_api_token": "tok",
            "zap_url": "http://localhost.evil.com",
            "dependency_track_url": "http://localhost.evil.com",
            "dependency_track_api_key": "k",
            "interactsh_server": "http://localhost.evil.com",
        }
    )
    assert await ZapAdapter(bad_cfg).validate_configuration()
    assert await FaradayAdapter(bad_cfg).validate_configuration()
    assert await DependencyTrackAdapter(bad_cfg).validate_configuration()
    assert await InteractshAdapter(bad_cfg).validate_configuration()

    with respx.mock(assert_all_called=True) as router:
        router.post("https://dradis.internal.local/pro/api/issues").mock(
            return_value=Response(201, json={"id": 9})
        )
        router.get("https://www.virustotal.com/api/v3/domains/example.com").mock(
            return_value=Response(200, json={"data": {"attributes": {"reputation": 0}}})
        )
        router.get("https://www.virustotal.com/api/v3/domains/example.com/subdomains?limit=40").mock(
            return_value=Response(
                200,
                json={
                    "data": [{"id": "api.example.com"}, {"id": "evil.com"}],
                    "links": {"next": "https://attacker.com/steal-key"},
                },
            )
        )
        router.get("https://www.virustotal.com/api/v3/domains/example.com/resolutions").mock(
            return_value=Response(200, json={"data": []})
        )
        router.get("https://index.commoncrawl.org/collinfo.json").mock(
            return_value=Response(200, json=[{"id": "CC-MAIN", "cdx-api": "https://evil.org/cdx"}])
        )
        router.get("https://haveibeenpwned.com/api/v3/breachedaccount/user%2Btag%40example.com").mock(
            return_value=Response(404)
        )
        router.post("https://packetstorm.internal/api").mock(
            return_value=Response(200, json=[{"title": "Advisory", "cves": "CVE-2024-1234"}])
        )
        router.get("https://crt.sh/").mock(
            return_value=Response(200, json=[{"name_value": "api.example.com\nevil.org", "serial_number": "1"}])
        )
        router.get("https://api.shodan.io/dns/domain/example.com").mock(
            return_value=Response(200, json={"domain": "example.com", "subdomains": ["api", "secret"]})
        )
        router.get("https://api.securitytrails.com/v1/domain/example.com/subdomains").mock(
            return_value=Response(200, json={"subdomains": ["api", "secret"]})
        )
        router.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns").mock(
            return_value=Response(
                200,
                json={"passive_dns": [{"hostname": "api.example.com", "address": "203.0.113.1"}, {"hostname": "evil.org", "address": "198.51.100.1"}]},
            )
        )
        router.get("https://api.github.com/advisories").mock(return_value=Response(200, json=[]))
        full_cfg = bad_cfg.model_copy(
            update={
                "virustotal_api_key": "vt-secret",
                "hibp_api_key": "hibp-secret",
                "packetstorm_api_url": "https://packetstorm.internal/api",
                "packetstorm_api_key": "ps-secret",
                "shodan_api_key": "sh-secret",
                "securitytrails_api_key": "st-secret",
                "github_token": "gh-secret",
            }
        )
        http = HttpClient(full_cfg)
        try:
            dradis = DradisAdapter(bad_cfg, http=http)
            await dradis.execute(
                _ctx(bad_cfg, engagement, "dradis", "finding_sync", "acme", tmp_path / "dr_esc", kind="other", params={"title": "T #[Status]#"})
            )
            sent_text = json.loads(router.calls[0].request.content.decode())["issue"]["text"]
            assert "#[Status]#" not in sent_text

            vt = VirusTotalAdapter(full_cfg, http=http)
            vt_out = await vt.execute(_ctx(full_cfg, engagement, "virustotal", "domain_intel", "example.com", tmp_path / "vt"))
            assert any("off-origin" in e for e in vt_out.errors)
            assert [i.value for i in vt_out.items if i.type == "subdomain"] == ["api.example.com"]

            cc_out = await CommonCrawlAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "commoncrawl", "historical_urls", "example.com", tmp_path / "cc")
            )
            assert cc_out.errors

            hibp_out = await HibpAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "hibp", "breach_lookup", "user+tag@example.com", tmp_path / "hibp", kind="email")
            )
            assert hibp_out.metadata["breach_count"] == 0

            ps_api_out = await PacketStormAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "packetstorm", "cve_search", "CVE-2024-1234", tmp_path / "ps_api", kind="other")
            )
            assert [i.value for i in ps_api_out.items if i.type == "cve"] == ["CVE-2024-1234"]

            crt_out = await CrtShAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "crtsh", "cert_search", "example.com", tmp_path / "crt")
            )
            assert [i.value for i in crt_out.items if i.type == "subdomain"] == ["api.example.com"]

            shodan_out = await ShodanAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "shodan", "domain_intel", "example.com", tmp_path / "shodan")
            )
            assert [i.value for i in shodan_out.items if i.type == "subdomain"] == ["api.example.com"]

            st_api_out = await SecurityTrailsAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "securitytrails", "subdomain_discovery", "example.com", tmp_path / "strails")
            )
            assert [i.value for i in st_api_out.items if i.type == "subdomain"] == ["api.example.com"]

            otx_out = await OtxAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "alienvault_otx", "passive_dns", "example.com", tmp_path / "otx")
            )
            assert [i.value for i in otx_out.items if i.type == "ip"] == ["203.0.113.1"]

            await GithubCodeAdapter(full_cfg, http=http).execute(
                _ctx(full_cfg, engagement, "github", "advisory_search", "npm:@angular/core@17.0.0", tmp_path / "gh_adv", kind="package")
            )
            gh_req = router.calls[-1].request
            assert gh_req.url.params["ecosystem"] == "npm" and gh_req.url.params["affects"] == "@angular/core"

            with pytest.raises(ConfigurationError):
                await FaradayAdapter(bad_cfg, http=http).execute(
                    _ctx(bad_cfg, engagement, "faraday", "workspace_vulns_list", "ws", tmp_path / "far_bad", kind="other")
                )
        finally:
            await http.close()

    with pytest.raises(InputValidationError):
        await FaradayAdapter(bad_cfg.model_copy(update={"faraday_url": "https://faraday.internal.local"})).execute(
            _ctx(bad_cfg, engagement, "faraday", "workspace_vulns_list", "../admin", tmp_path / "far_trav", kind="other")
        )
