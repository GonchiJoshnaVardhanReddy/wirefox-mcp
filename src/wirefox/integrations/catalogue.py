"""Build the complete integration registry.

Implemented adapters are real code paths. Manual entries are visible but are
never executed; unimplemented entries are intentionally absent rather than
faked. See docs/integrations.md for the authoritative capability matrix.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from wirefox.core.config import Settings
from wirefox.core.registry import IntegrationRegistry
from wirefox.integrations.adapters.active_scan import (
    DnsxAdapter,
    HttpxAdapter,
    MasscanAdapter,
    NaabuAdapter,
    NmapAdapter,
    RustScanAdapter,
)
from wirefox.integrations.adapters.ad_security import (
    BloodHoundPythonAdapter,
    Enum4linuxNgAdapter,
    LdapSearchAdapter,
    SharpHoundAdapter,
    SmbClientAdapter,
    SmbMapAdapter,
)
from wirefox.integrations.adapters.burp_mcp import BurpSuiteAdapter
from wirefox.integrations.adapters.caido_mcp import CaidoMcpAdapter
from wirefox.integrations.adapters.cloud_security import (
    AzureHoundAdapter,
    CloudSplainingAdapter,
    GcpBucketBruteAdapter,
    MicroBurstAdapter,
    RoadtoolsAdapter,
    SteampipeAdapter,
)
from wirefox.integrations.adapters.code_security import (
    BanditAdapter,
    BrakemanAdapter,
    CodeQLAdapter,
    DetectSecretsAdapter,
    GosecAdapter,
    OpenSSFScorecardAdapter,
    TruffleHogAdapter,
)
from wirefox.integrations.adapters.dast import ZapAdapter
from wirefox.integrations.adapters.dns import DnsAdapter
from wirefox.integrations.adapters.iac_k8s import (
    CheckovAdapter,
    KicsAdapter,
    KubescapeAdapter,
    LynisAdapter,
)
from wirefox.integrations.adapters.intel import (
    DependencyTrackAdapter,
    EpssAdapter,
    KevAdapter,
    NetBoxAdapter,
    NvdAdapter,
    OsvApiAdapter,
    PacketStormAdapter,
    SonarQubeAdapter,
)
from wirefox.integrations.adapters.manual import manual_specs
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
from wirefox.integrations.adapters.passive_api import (
    CensysAdapter,
    CommonCrawlAdapter,
    CrtShAdapter,
    FofaAdapter,
    GithubCodeAdapter,
    GreyNoiseAdapter,
    HibpAdapter,
    OtxAdapter,
    SecurityTrailsAdapter,
    ShodanAdapter,
    UrlScanAdapter,
    VirusTotalAdapter,
    WaybackCdxAdapter,
    ZoomEyeAdapter,
)
from wirefox.integrations.adapters.passive_cli import (
    AmassAdapter,
    GauAdapter,
    MaigretAdapter,
    SherlockAdapter,
    SubfinderAdapter,
    TheHarvesterAdapter,
    WaybackurlsAdapter,
    WhoisAdapter,
)
from wirefox.integrations.adapters.recon_active import (
    DnsgenAdapter,
    DnsreconAdapter,
    EyeWitnessAdapter,
    FierceAdapter,
    GotatorAdapter,
    GowitnessAdapter,
    MassDnsAdapter,
)
from wirefox.integrations.adapters.supply_chain import (
    DependencyCheckAdapter,
    DockleAdapter,
    GrypeAdapter,
    OsvScannerAdapter,
    SyftAdapter,
)
from wirefox.integrations.adapters.vuln_local import (
    GitleaksAdapter,
    KubeBenchAdapter,
    ProwlerAdapter,
    SearchSploitAdapter,
    SemgrepAdapter,
    TrivyAdapter,
)
from wirefox.integrations.adapters.vuln_web import (
    FfufAdapter,
    KatanaAdapter,
    NiktoAdapter,
    NucleiAdapter,
    SslyzeAdapter,
    TestsslAdapter,
    Wafw00fAdapter,
    WhatWebAdapter,
    WpscanAdapter,
)
from wirefox.integrations.adapters.web_api_testing import (
    DalfoxAdapter,
    JwtToolAdapter,
    MitmproxyAdapter,
    PostmanAdapter,
    RestlerAdapter,
    SchemathesisAdapter,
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
from wirefox.integrations.base import BaseAdapter

ADAPTER_CLASSES: list[Callable[..., BaseAdapter]] = [
    # Passive CLI
    SubfinderAdapter,
    AmassAdapter,
    TheHarvesterAdapter,
    GauAdapter,
    WaybackurlsAdapter,
    WhoisAdapter,
    MaigretAdapter,
    SherlockAdapter,
    # Passive API
    CrtShAdapter,
    ShodanAdapter,
    CensysAdapter,
    VirusTotalAdapter,
    UrlScanAdapter,
    SecurityTrailsAdapter,
    OtxAdapter,
    GreyNoiseAdapter,
    HibpAdapter,
    GithubCodeAdapter,
    CommonCrawlAdapter,
    FofaAdapter,
    ZoomEyeAdapter,
    WaybackCdxAdapter,
    # DNS
    DnsAdapter,
    # Active
    NmapAdapter,
    NaabuAdapter,
    MasscanAdapter,
    RustScanAdapter,
    HttpxAdapter,
    DnsxAdapter,
    DnsreconAdapter,
    FierceAdapter,
    DnsgenAdapter,
    GotatorAdapter,
    MassDnsAdapter,
    GowitnessAdapter,
    EyeWitnessAdapter,
    KatanaAdapter,
    WhatWebAdapter,
    Wafw00fAdapter,
    WappalyzerAdapter,
    LinkFinderAdapter,
    XnLinkFinderAdapter,
    HakrawlerAdapter,
    GospiderAdapter,
    SecretFinderAdapter,
    SubjsAdapter,
    ParamSpiderAdapter,
    # Intrusive web
    FfufAdapter,
    DirsearchAdapter,
    FeroxbusterAdapter,
    GobusterAdapter,
    ArjunAdapter,
    KiterunnerAdapter,
    JwtToolAdapter,
    NucleiAdapter,
    DalfoxAdapter,
    NiktoAdapter,
    WpscanAdapter,
    TestsslAdapter,
    SslyzeAdapter,
    # Code / container / cloud / supply chain
    TrivyAdapter,
    SemgrepAdapter,
    GitleaksAdapter,
    SyftAdapter,
    GrypeAdapter,
    OsvScannerAdapter,
    DependencyCheckAdapter,
    DockleAdapter,
    CodeQLAdapter,
    BanditAdapter,
    GosecAdapter,
    BrakemanAdapter,
    DetectSecretsAdapter,
    TruffleHogAdapter,
    OpenSSFScorecardAdapter,
    CheckovAdapter,
    KicsAdapter,
    KubescapeAdapter,
    LynisAdapter,
    ProwlerAdapter,
    KubeBenchAdapter,
    CloudSplainingAdapter,
    SteampipeAdapter,
    RoadtoolsAdapter,
    AzureHoundAdapter,
    GcpBucketBruteAdapter,
    MicroBurstAdapter,
    # Active Directory
    SharpHoundAdapter,
    BloodHoundPythonAdapter,
    Enum4linuxNgAdapter,
    LdapSearchAdapter,
    SmbMapAdapter,
    SmbClientAdapter,
    # Intelligence
    SearchSploitAdapter,
    NvdAdapter,
    KevAdapter,
    EpssAdapter,
    OsvApiAdapter,
    PacketStormAdapter,
    SonarQubeAdapter,
    DependencyTrackAdapter,
    NetBoxAdapter,
    # DAST
    ZapAdapter,
    BurpSuiteAdapter,
    CaidoMcpAdapter,
    MitmproxyAdapter,
    SchemathesisAdapter,
    RestlerAdapter,
    PostmanAdapter,
    InteractshAdapter,
    # Network & Packet Analysis
    TSharkAdapter,
    TcpdumpAdapter,
    ZeekAdapter,
    SuricataAdapter,
    SnortAdapter,
    NetdiscoverAdapter,
    ArpScanAdapter,
    # Mobile & Reverse Engineering
    AdbAdapter,
    DrozerAdapter,
    GhidraAdapter,
    # Mapping & Reporting
    CartographyAdapter,
    FaradayAdapter,
    DradisAdapter,
]


def build_registry(
    settings: Settings,
    runner: Any = None,
    http: Any = None,
    mcp_clients: Any = None,
) -> IntegrationRegistry:
    registry = IntegrationRegistry(settings, runner=runner, http=http)
    for adapter_class in ADAPTER_CLASSES:
        adapter = adapter_class(settings, runner=runner, http=http, mcp_clients=mcp_clients)
        registry.register(adapter, adapter.spec)
    for spec in manual_specs():
        registry.register(None, spec)
    return registry
