"""Verification tests for the 6 core baseline adapters marked 'tested'."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import dns.resolver
import pytest
import respx
from httpx import Response

from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.process_manager import CommandOutput
from wirefox.integrations.adapters.active_scan import HttpxAdapter, NmapAdapter
from wirefox.integrations.adapters.dns import DnsAdapter
from wirefox.integrations.adapters.intel import EpssAdapter, KevAdapter, NvdAdapter
from wirefox.integrations.http import HttpClient
from wirefox.schemas.common import SafetyClass
from wirefox.schemas.scopes import Engagement, ScopeDecision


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


async def test_nmap_adapter_operations_and_xml_parsing(
    settings: Settings,
    engagement: Engagement,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    nmap_xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="203.0.113.10" addrtype="ipv4"/>
    <hostnames><hostname name="api.example.com" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.26" extrainfo="TLS" ostype="Linux" cpe="cpe:/a:nginx:nginx:1.26"/>
        <script id="http-vuln-cve2024-0001" output="State: VULNERABLE - CVE-2024-0001 confirmed">
          <table key="CVE-2024-0001"><elem key="state">VULNERABLE</elem></table>
        </script>
      </port>
    </ports>
  </host>
</nmaprun>
"""

    class _NmapRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(argv=argv, returncode=0, stdout=nmap_xml, stderr="", duration_ms=12)

    adapter = NmapAdapter(settings, runner=_NmapRunner())
    assert adapter.spec.operations["vulnerability_scan"].requires_approval is True
    assert adapter.spec.operations["vulnerability_scan"].safety is SafetyClass.INTRUSIVE

    out = await adapter.execute(
        _ctx(settings, engagement, "nmap", "vulnerability_scan", "203.0.113.10", tmp_path / "nmap", kind="ip")
    )
    assert out.command[-2:] == ["--", "203.0.113.10"]
    assert any(i.type == "ip" and i.value == "203.0.113.10" for i in out.items)
    assert any(i.type == "port" and i.value == "203.0.113.10:443/tcp" for i in out.items)
    assert any(i.type == "service" and "nginx" in i.value for i in out.items)
    assert any(f.cve_ids == ["CVE-2024-0001"] for f in out.findings)

    discovery_argv = adapter.build_argv(
        _ctx(settings, engagement, "nmap", "host_discovery", "example.com", tmp_path / "nmap_sn")
    )
    assert "-sn" in discovery_argv
    assert discovery_argv[-2:] == ["--", "example.com"]


async def test_httpx_adapter_probe_parsing(
    settings: Settings,
    engagement: Engagement,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    jsonl = "\n".join(
        [
            json.dumps(
                {
                    "url": "https://api.example.com/v1",
                    "status_code": 200,
                    "title": "Acme API",
                    "webserver": "nginx/1.26",
                    "content_type": "application/json",
                    "content_length": 42,
                    "host": "api.example.com",
                    "port": "443",
                    "scheme": "https",
                    "tech": ["Nginx", "FastAPI"],
                    "ip": "203.0.113.10",
                    "path": "/v1",
                    "method": "GET",
                    "tls": {
                        "subject_cn": "api.example.com",
                        "issuer_cn": "Let's Encrypt",
                        "subject_an": ["api.example.com"],
                    },
                }
            )
        ]
    )

    class _HttpxRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(argv=argv, returncode=0, stdout=jsonl, stderr="", duration_ms=10)

    out = await HttpxAdapter(settings, runner=_HttpxRunner()).execute(
        _ctx(settings, engagement, "httpx", "http_probe", "https://api.example.com", tmp_path / "httpx", kind="url")
    )
    types = {item.type for item in out.items}
    assert {"web_application", "http_status", "http_server", "technology", "ip", "certificate", "endpoint"} <= types


async def test_dns_adapter_forward_and_reverse_offline(
    settings: Settings,
    engagement: Engagement,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeA:
        address = "203.0.113.10"
        rrset = type("RR", (), {"ttl": 300})()

    class _FakeCAA:
        flags = 0
        tag = b"issue"
        value = b"letsencrypt.org"
        rrset = type("RR", (), {"ttl": 3600})()

    class _FakePTR:
        target = "api.example.com."
        rrset = type("RR", (), {"ttl": 300})()

    class _FakeAnswers:
        def __init__(self, items: list[Any], ttl: int = 300) -> None:
            self._items = items
            self.rrset = type("RR", (), {"ttl": ttl})()

        def __iter__(self):
            return iter(self._items)

    class _FakeResolver:
        timeout = 5.0
        lifetime = 10.0

        async def resolve(self, qname: Any, rdtype: str, raise_on_no_answer: bool = False) -> Any:
            if rdtype == "A":
                return _FakeAnswers([_FakeA()])
            if rdtype == "CAA":
                return _FakeAnswers([_FakeCAA()], ttl=3600)
            if rdtype == "PTR":
                return _FakeAnswers([_FakePTR()])
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr("dns.asyncresolver.Resolver", _FakeResolver)
    dns_adapter = DnsAdapter(settings)
    fwd = await dns_adapter.execute(
        _ctx(
            settings,
            engagement,
            "dns",
            "dns_lookup",
            "example.com",
            tmp_path / "dns_fwd",
            params={"record_types": ["A", "CAA", "TXT"]},
        )
    )
    caa_item = next(i for i in fwd.items if i.attributes.get("record_type") == "CAA")
    assert caa_item.value == "0 issue letsencrypt.org"
    assert caa_item.attributes["tag"] == "issue"
    assert caa_item.attributes["caa_value"] == "letsencrypt.org"

    ptr = await dns_adapter.execute(
        _ctx(settings, engagement, "dns", "reverse_lookup", "203.0.113.10", tmp_path / "dns_ptr", kind="ip")
    )
    assert ptr.items[0].value == "api.example.com"


async def test_nvd_kev_epss_adapters_mocked_http(
    settings: Settings, engagement: Engagement, tmp_path: Path
) -> None:
    KevAdapter._cache = None
    nvd_payload = {
        "totalResults": 1,
        "format": "NVD_CVE",
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-9999",
                    "published": "2024-02-01T00:00:00Z",
                    "lastModified": "2024-02-02T00:00:00Z",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Example RCE flaw"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}
                        ]
                    },
                    "weaknesses": [{"description": [{"value": "CWE-94"}]}],
                    "references": [{"url": "https://example.com/advisory"}],
                }
            }
        ],
    }
    kev_payload = {
        "catalogVersion": "2025.01.01",
        "dateReleased": "2025-01-01",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-9999",
                "vendorProject": "Acme",
                "product": "Gateway",
                "vulnerabilityName": "Gateway RCE",
                "dateAdded": "2025-01-01",
                "dueDate": "2025-01-15",
                "requiredAction": "Apply patch",
                "knownRansomwareCampaignUse": "Unknown",
                "shortDescription": "Remote code execution",
            }
        ],
    }
    epss_payload = {
        "data": [{"cve": "CVE-2024-9999", "epss": "0.9412", "percentile": "0.9985", "date": "2025-01-02"}]
    }

    with respx.mock(assert_all_called=True) as router:
        router.get("https://services.nvd.nist.gov/rest/json/cves/2.0").mock(
            return_value=Response(200, json=nvd_payload)
        )
        router.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").mock(
            return_value=Response(200, json=kev_payload)
        )
        router.get("https://api.first.org/data/v1/epss").mock(return_value=Response(200, json=epss_payload))

        http = HttpClient(settings)
        try:
            nvd_out = await NvdAdapter(settings, http=http).execute(
                _ctx(settings, engagement, "nvd", "cve_lookup", "CVE-2024-9999", tmp_path / "nvd", kind="other")
            )
            assert any(i.type == "cve" and i.attributes["cvss_score"] == 9.8 for i in nvd_out.items)
            assert any(i.type == "cwe" and i.value == "CWE-94" for i in nvd_out.items)

            kev_hit = await KevAdapter(settings, http=http).execute(
                _ctx(settings, engagement, "cisa_kev", "kev_check", "CVE-2024-9999", tmp_path / "kev", kind="other")
            )
            assert kev_hit.metadata["kev"] is True

            kev_miss = await KevAdapter(settings, http=http).execute(
                _ctx(settings, engagement, "cisa_kev", "kev_check", "CVE-2024-0000", tmp_path / "kev2", kind="other")
            )
            assert kev_miss.metadata["kev"] is False

            epss_out = await EpssAdapter(settings, http=http).execute(
                _ctx(settings, engagement, "epss", "epss_lookup", "CVE-2024-9999", tmp_path / "epss", kind="other")
            )
            assert epss_out.items[0].attributes["epss"] == 0.9412

            with pytest.raises(InputValidationError):
                await EpssAdapter(settings, http=http).execute(
                    _ctx(settings, engagement, "epss", "epss_lookup", "NOT-A-CVE", tmp_path / "epss_bad", kind="other")
                )
        finally:
            KevAdapter._cache = None
            await http.close()
