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
from wirefox.integrations.adapters.burp_mcp import BurpSuiteAdapter
from wirefox.integrations.adapters.dast import ZapAdapter
from wirefox.integrations.adapters.dns import DnsAdapter
from wirefox.integrations.adapters.intel import (
    DependencyTrackAdapter,
    EpssAdapter,
    KevAdapter,
    NetBoxAdapter,
    NvdAdapter,
    SonarQubeAdapter,
)
from wirefox.integrations.adapters.manual import manual_specs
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
    TestsslAdapter,
    Wafw00fAdapter,
    WhatWebAdapter,
    WpscanAdapter,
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
    KatanaAdapter,
    WhatWebAdapter,
    Wafw00fAdapter,
    # Intrusive web
    FfufAdapter,
    NucleiAdapter,
    NiktoAdapter,
    WpscanAdapter,
    TestsslAdapter,
    # Code / container / cloud
    TrivyAdapter,
    SemgrepAdapter,
    GitleaksAdapter,
    ProwlerAdapter,
    KubeBenchAdapter,
    # Intelligence
    SearchSploitAdapter,
    NvdAdapter,
    KevAdapter,
    EpssAdapter,
    SonarQubeAdapter,
    DependencyTrackAdapter,
    NetBoxAdapter,
    # DAST
    ZapAdapter,
    BurpSuiteAdapter,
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
