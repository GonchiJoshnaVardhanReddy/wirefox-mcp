"""Permission and testing-method taxonomy.

Every MCP tool declares the method it needs. Engagements allow or deny methods
explicitly; a missing allow-list means "all methods not explicitly disallowed".
"""

from __future__ import annotations

from wirefox.schemas.common import SafetyClass

PASSIVE_OSINT = "passive_osint"
DNS_RESOLUTION = "dns_resolution"
PORT_SCAN = "port_scan"
SERVICE_DETECTION = "service_detection"
HTTP_PROBE = "http_probe"
WEB_CRAWL = "web_crawl"
CONTENT_DISCOVERY = "content_discovery"
TECH_DETECTION = "tech_detection"
SCREENSHOT = "screenshot"
TLS_ASSESSMENT = "tls_assessment"
VULN_SCAN = "vuln_scan"
INTRUSIVE_VALIDATION = "intrusive_validation"
EXPLOIT_INTEL = "exploit_intel"
AD_COLLECTION = "ad_collection"
CLOUD_READ = "cloud_read"
CONTAINER_SCAN = "container_scan"
SOURCE_SCAN = "source_scan"
MOBILE_SCAN = "mobile_scan"
TRAFFIC_ANALYSIS = "traffic_analysis"
WIRELESS_PASSIVE = "wireless_passive"
GRAPH_WRITE = "graph_write"
REPORT_WRITE = "report_write"

ALL_METHODS = frozenset(
    {
        PASSIVE_OSINT,
        DNS_RESOLUTION,
        PORT_SCAN,
        SERVICE_DETECTION,
        HTTP_PROBE,
        WEB_CRAWL,
        CONTENT_DISCOVERY,
        TECH_DETECTION,
        SCREENSHOT,
        TLS_ASSESSMENT,
        VULN_SCAN,
        INTRUSIVE_VALIDATION,
        EXPLOIT_INTEL,
        AD_COLLECTION,
        CLOUD_READ,
        CONTAINER_SCAN,
        SOURCE_SCAN,
        MOBILE_SCAN,
        TRAFFIC_ANALYSIS,
        WIRELESS_PASSIVE,
        GRAPH_WRITE,
        REPORT_WRITE,
    }
)

SAFETY_PERMISSIONS: dict[SafetyClass, tuple[str, ...]] = {
    SafetyClass.PASSIVE: ("network:passive-osint",),
    SafetyClass.ACTIVE: ("network:active-probe", "engagement:scope"),
    SafetyClass.INTRUSIVE: ("network:intrusive-validation", "engagement:scope", "approval:human"),
    SafetyClass.SENSITIVE: ("system:sensitive-collection", "engagement:scope"),
    SafetyClass.MANUAL: ("operator:handoff",),
}


def describe_permissions(safety: SafetyClass, methods: list[str]) -> str:
    perms = ", ".join(SAFETY_PERMISSIONS[safety])
    method_list = ", ".join(methods) if methods else "none"
    return f"Required permissions: {perms}. Testing methods: {method_list}."


def approval_required(safety: SafetyClass, method: str, policy: str) -> bool:
    if safety in {SafetyClass.INTRUSIVE, SafetyClass.SENSITIVE}:
        return True
    if policy == "manual_for_all":
        return True
    return policy == "manual_for_active" and safety is SafetyClass.ACTIVE
