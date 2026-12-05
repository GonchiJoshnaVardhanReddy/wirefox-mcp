"""Catalogue entries for capabilities that are deliberately operator-only.

These tools are never executed by WireFox. The registry exposes them so clients
see an honest capability inventory, and execution returns a manual-handoff
payload instead of pretending a scan ran.
"""

from __future__ import annotations

from dataclasses import dataclass

from wirefox.core.permissions import (
    AD_COLLECTION,
    CLOUD_READ,
    CONTENT_DISCOVERY,
    EXPLOIT_INTEL,
    INTRUSIVE_VALIDATION,
    MOBILE_SCAN,
    PASSIVE_OSINT,
    REPORT_WRITE,
    TRAFFIC_ANALYSIS,
    VULN_SCAN,
    WIRELESS_PASSIVE,
)
from wirefox.integrations.base import OperationSpec, ToolSpec
from wirefox.schemas.common import SafetyClass


@dataclass(frozen=True)
class ManualEntry:
    key: str
    name: str
    module: str
    description: str
    safety: SafetyClass
    method: str
    operation: str
    result_types: tuple[str, ...]
    docs_url: str | None = None
    license: str | None = None
    target_kinds: tuple[str, ...] = ("domain", "url", "ip", "cidr")


_MANUAL: tuple[ManualEntry, ...] = (
    ManualEntry(
        "metasploit", "Metasploit Framework", "exploitation",
        "Exploitation framework; payload delivery and sessions are operator-only.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "exploitation",
        ("finding", "session", "exploit_reference"),
        "https://docs.metasploit.com/", "BSD-3-Clause",
    ),
    ManualEntry(
        "cobalt_strike", "Cobalt Strike", "exploitation",
        "Commercial adversary-simulation C2; no autonomous wrapper is provided.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "exploitation",
        ("finding", "session"),
        "https://www.cobaltstrike.com/", "Commercial",
    ),
    ManualEntry(
        "sliver", "Sliver", "exploitation",
        "Open-source C2 framework; operator-controlled only.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "exploitation",
        ("finding", "session"),
        "https://github.com/BishopFox/sliver", "GPL-3.0",
    ),
    ManualEntry(
        "empire", "PowerShell Empire", "exploitation",
        "Post-exploitation framework; operator-controlled only.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "exploitation",
        ("finding", "session"),
        "https://github.com/BC-SECURITY/Empire", "BSD-3-Clause",
    ),
    ManualEntry(
        "beef", "BeEF", "exploitation",
        "Browser exploitation framework; requires explicit browser-hook authorization.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "browser_hook",
        ("finding", "session"),
        "https://beefproject.com/", "AGPL-3.0",
    ),
    ManualEntry(
        "sqlmap", "sqlmap", "exploitation",
        "SQL injection validation and exploitation; plan-only in WireFox.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "sql_injection",
        ("finding", "endpoint", "database"),
        "https://sqlmap.org/", "GPL-2.0",
    ),
    ManualEntry(
        "commix", "Commix", "exploitation",
        "Command injection validation and exploitation; plan-only in WireFox.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "command_injection",
        ("finding", "endpoint"),
        "https://github.com/commixproject/commix", "GPL-3.0",
    ),
    ManualEntry(
        "ysoserial", "ysoserial", "exploitation",
        "Deserialization payload generation; operator-only.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "deserialization_payload",
        ("finding", "payload_reference"),
        "https://github.com/frohoff/ysoserial", "MIT",
    ),
    ManualEntry(
        "mimikatz", "Mimikatz", "ad",
        "Credential extraction; never automated or collected by WireFox.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "credential_access",
        ("finding", "credential_reference"),
        "https://github.com/gentilkiwi/mimikatz", "CC-BY-4.0",
    ),
    ManualEntry(
        "impacket", "Impacket", "ad",
        "AD protocol toolkit; operator-controlled collection and validation only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "ad_collection",
        ("finding", "account", "service"),
        "https://github.com/fortra/impacket", "Apache-2.0",
    ),
    ManualEntry(
        "responder", "Responder", "ad",
        "LLMNR/NBT-NS/MDNS poisoning; requires separate network-owner authorization.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "credential_capture",
        ("finding", "credential_reference"),
        "https://github.com/lgandx/Responder", "GPL-3.0",
    ),
    ManualEntry(
        "netexec", "NetExec", "ad",
        "AD/Windows remote protocol enumeration and authentication testing; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "ad_collection",
        ("finding", "account", "service"),
        "https://github.com/Pennyw0rth/NetExec", "BSD-2-Clause",
    ),
    ManualEntry(
        "bloodhound", "BloodHound", "ad",
        "AD relationship collection; operator-controlled only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "ad_collection",
        ("finding", "account", "group", "asset"),
        "https://bloodhound.specterops.io/", "GPL-3.0",
    ),
    ManualEntry(
        "rubeus", "Rubeus", "ad",
        "Kerberos abuse toolkit; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "kerberos_abuse",
        ("finding", "ticket_reference"),
        "https://github.com/GhostPack/Rubeus", "BSD-3-Clause",
    ),
    ManualEntry(
        "certipy", "Certipy", "ad",
        "AD CS enumeration and abuse; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "adcs_abuse",
        ("finding", "certificate", "account"),
        "https://github.com/ly4k/Certipy", "MIT",
    ),
    ManualEntry(
        "hashcat", "Hashcat", "credentials",
        "Offline password cracking; requires operator-provided, lawfully obtained hashes.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "password_cracking",
        ("finding", "credential_reference"),
        "https://hashcat.net/hashcat/", "MIT",
    ),
    ManualEntry(
        "john", "John the Ripper", "credentials",
        "Offline password cracking; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "password_cracking",
        ("finding", "credential_reference"),
        "https://www.openwall.com/john/", "GPL-2.0",
    ),
    ManualEntry(
        "hydra", "Hydra", "credentials",
        "Online password guessing; can lock accounts and is never automated.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "password_spray",
        ("finding", "account"),
        "https://github.com/vanhauser-thc/thc-hydra", "AGPL-3.0",
    ),
    ManualEntry(
        "medusa", "Medusa", "credentials",
        "Online password guessing; operator-only.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "password_spray",
        ("finding", "account"),
        "https://github.com/jmk-foofus/medusa", "GPL-2.0",
    ),
    ManualEntry(
        "kerbrute", "Kerbrute", "credentials",
        "Kerberos username enumeration and password spraying; operator-only.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "password_spray",
        ("finding", "account"),
        "https://github.com/ropnop/kerbrute", "Apache-2.0",
    ),
    ManualEntry(
        "chisel", "Chisel", "pivoting",
        "TCP/UDP tunnel; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "tunnel",
        ("finding", "network_path"),
        "https://github.com/jpillora/chisel", "MIT",
    ),
    ManualEntry(
        "ligolo_ng", "Ligolo-ng", "pivoting",
        "Network pivot; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "tunnel",
        ("finding", "network_path"),
        "https://github.com/nicocha30/ligolo-ng", "GPL-3.0",
    ),
    ManualEntry(
        "sshuttle", "sshuttle", "pivoting",
        "VPN-over-SSH tunnel; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "tunnel",
        ("finding", "network_path"),
        "https://github.com/sshuttle/sshuttle", "LGPL-2.1",
    ),
    ManualEntry(
        "proxychains", "ProxyChains", "pivoting",
        "Traffic redirection through operator-controlled proxies; no autonomous use.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "tunnel",
        ("finding", "network_path"),
        "https://github.com/haad/proxychains", "GPL-2.0",
    ),
    ManualEntry(
        "aircrack_ng", "Aircrack-ng", "wireless",
        "Wireless capture and cracking; requires separate RF authorization.",
        SafetyClass.SENSITIVE, WIRELESS_PASSIVE, "wireless_attack",
        ("finding", "wireless_network"),
        "https://www.aircrack-ng.org/", "GPL-2.0",
        ("other",),
    ),
    ManualEntry(
        "kismet", "Kismet", "wireless",
        "Passive wireless discovery; operator-controlled capture only.",
        SafetyClass.SENSITIVE, WIRELESS_PASSIVE, "wireless_collection",
        ("finding", "wireless_network"),
        "https://www.kismetwireless.net/", "GPL-2.0",
        ("other",),
    ),
    ManualEntry(
        "reaver", "Reaver", "wireless",
        "WPS attack tool; intrusive and never automated.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "wireless_attack",
        ("finding", "wireless_network"),
        "https://github.com/t6x/reaver-wps-fork-t6x", "GPL-2.0",
        ("other",),
    ),
    ManualEntry(
        "wifite", "Wifite", "wireless",
        "Automated wireless attack wrapper; intrusive and never automated here.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "wireless_attack",
        ("finding", "wireless_network"),
        "https://github.com/derv82/wifite2", "GPL-2.0",
        ("other",),
    ),
    ManualEntry(
        "bettercap", "BetterCAP", "network",
        "MITM and network attack framework; operator-only.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "network_mitm",
        ("finding", "network_path"),
        "https://www.bettercap.org/", "MIT",
    ),
    ManualEntry(
        "gophish", "GoPhish", "phishing",
        "Phishing simulation platform; requires separate authorization and operator control.",
        SafetyClass.SENSITIVE, INTRUSIVE_VALIDATION, "phishing_campaign",
        ("finding", "campaign"),
        "https://getgophish.com/", "MIT",
        ("account", "domain", "other"),
    ),
    ManualEntry(
        "evilginx", "Evilginx", "phishing",
        "Adversary-in-the-middle phishing proxy; never automated.",
        SafetyClass.SENSITIVE, INTRUSIVE_VALIDATION, "phishing_campaign",
        ("finding", "campaign"),
        "https://github.com/kgretzky/evilginx2", "BSD-3-Clause",
        ("account", "domain", "other"),
    ),
    ManualEntry(
        "mobsf", "MobSF", "mobile",
        "Mobile application security analysis; uploads are operator-controlled.",
        SafetyClass.SENSITIVE, MOBILE_SCAN, "mobile_scan",
        ("finding", "mobile_app"),
        "https://mobsf.github.io/docs/", "GPL-3.0",
        ("path", "other"),
    ),
    ManualEntry(
        "apktool", "Apktool", "mobile",
        "APK decoding; operator-controlled local analysis.",
        SafetyClass.SENSITIVE, MOBILE_SCAN, "apk_decode",
        ("finding", "mobile_app"),
        "https://apktool.org/", "Apache-2.0",
        ("path",),
    ),
    ManualEntry(
        "jadx", "JADX", "mobile",
        "DEX decompilation; operator-controlled local analysis.",
        SafetyClass.SENSITIVE, MOBILE_SCAN, "apk_decompile",
        ("finding", "mobile_app", "code_reference"),
        "https://github.com/skylot/jadx", "Apache-2.0",
        ("path",),
    ),
    ManualEntry(
        "frida", "Frida", "mobile",
        "Runtime instrumentation; requires explicit device and application authorization.",
        SafetyClass.SENSITIVE, MOBILE_SCAN, "mobile_instrumentation",
        ("finding", "mobile_app"),
        "https://frida.re/", "wxWindows",
        ("other", "path"),
    ),
    ManualEntry(
        "objection", "Objection", "mobile",
        "Runtime mobile exploration; operator-only.",
        SafetyClass.SENSITIVE, MOBILE_SCAN, "mobile_instrumentation",
        ("finding", "mobile_app"),
        "https://github.com/sensepost/objection", "GPL-3.0",
        ("other", "path"),
    ),
    ManualEntry(
        "burp_enterprise", "Burp Suite Enterprise", "dast",
        "Licensed DAST platform; API access and scan policy are operator-configured.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "dast_scan",
        ("finding", "endpoint"),
        "https://portswigger.net/burp/documentation/enterprise", "Commercial",
    ),
    ManualEntry(
        "nessus", "Tenable Nessus", "dast",
        "Licensed vulnerability scanner; results must be imported by the operator.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "vuln_scan",
        ("finding", "vulnerability", "cve"),
        "https://developer.tenable.com/", "Commercial",
    ),
    ManualEntry(
        "qualys", "Qualys VMDR", "dast",
        "Licensed cloud scanner; API integration is contract- and tenant-specific.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "vuln_scan",
        ("finding", "vulnerability", "cve"),
        "https://www.qualys.com/docs/", "Commercial",
    ),
    ManualEntry(
        "rapid7_insightvm", "Rapid7 InsightVM", "dast",
        "Licensed vulnerability management platform; operator-managed import.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "vuln_scan",
        ("finding", "vulnerability", "cve"),
        "https://docs.rapid7.com/insightvm/", "Commercial",
    ),
    ManualEntry(
        "openvas", "OpenVAS / Greenbone", "dast",
        "Greenbone scan infrastructure; operator-controlled scan policy and import.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "vuln_scan",
        ("finding", "vulnerability", "cve"),
        "https://greenbone.github.io/docs/", "GPL-3.0",
    ),
    ManualEntry(
        "acunetix", "Acunetix", "dast",
        "Licensed DAST platform; operator-managed scans.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "dast_scan",
        ("finding", "endpoint"),
        "https://www.acunetix.com/support/docs/", "Commercial",
    ),
    ManualEntry(
        "invicti", "Invicti", "dast",
        "Licensed DAST platform; operator-managed scans.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "dast_scan",
        ("finding", "endpoint"),
        "https://www.invicti.com/support/", "Commercial",
    ),
    ManualEntry(
        "defectdojo", "DefectDojo", "vuln_management",
        "Vulnerability management import/export is operator-controlled to preserve data ownership.",
        SafetyClass.SENSITIVE, REPORT_WRITE, "finding_import",
        ("finding", "report_reference"),
        "https://documentation.defectdojo.com/", "BSD-3-Clause",
        ("other", "domain"),
    ),
    ManualEntry(
        "vulners", "Vulners", "intel",
        "Commercial exploit-intelligence API; contract-specific access is operator-managed.",
        SafetyClass.PASSIVE, EXPLOIT_INTEL, "exploit_search",
        ("exploit_reference", "cve"),
        "https://vulners.com/docs/", "Commercial",
        ("other", "domain"),
    ),
    ManualEntry(
        "maltego", "Maltego", "osint",
        "Desktop OSINT graph platform; no headless API wrapper is claimed.",
        SafetyClass.PASSIVE, PASSIVE_OSINT, "osint_graph",
        ("asset", "relation"),
        "https://www.maltego.com/", "Commercial",
        ("domain", "email", "username", "ip"),
    ),
    ManualEntry(
        "spiderfoot", "SpiderFoot", "osint",
        "Broad OSINT automation platform; run as an operator-controlled service.",
        SafetyClass.PASSIVE, PASSIVE_OSINT, "osint_collection",
        ("subdomain", "ip", "url", "email"),
        "https://www.spiderfoot.net/documentation/", "MIT",
        ("domain", "ip", "email"),
    ),
    ManualEntry(
        "recon_ng", "Recon-ng", "osint",
        "Modular OSINT framework; module execution is operator-controlled.",
        SafetyClass.PASSIVE, PASSIVE_OSINT, "osint_collection",
        ("subdomain", "ip", "url", "email"),
        "https://github.com/lanmaster53/recon-ng", "GPL-3.0",
        ("domain", "ip", "email"),
    ),
    ManualEntry(
        "scoutsuite", "ScoutSuite", "cloud",
        "Multi-cloud read-only posture collection; credentials stay with the operator.",
        SafetyClass.SENSITIVE, CLOUD_READ, "cloud_posture_scan",
        ("finding", "cloud_resource"),
        "https://github.com/nccgroup/ScoutSuite", "GPL-2.0",
        ("account", "other"),
    ),
    ManualEntry(
        "pacu", "Pacu", "cloud",
        "AWS exploitation framework; never automated.",
        SafetyClass.INTRUSIVE, CLOUD_READ, "cloud_exploitation",
        ("finding", "cloud_resource", "session"),
        "https://github.com/RhinoSecurityLabs/pacu", "BSD-3-Clause",
        ("account", "other"),
    ),
    ManualEntry(
        "cloudfox", "CloudFox", "cloud",
        "Cloud enumeration; operator-controlled credentials and scope.",
        SafetyClass.SENSITIVE, CLOUD_READ, "cloud_enumeration",
        ("finding", "cloud_resource"),
        "https://github.com/BishopFox/cloudfox", "MIT",
        ("account", "other"),
    ),
    ManualEntry(
        "inql", "InQL", "web",
        "Burp/GraphQL security extension; operator-guided interactive inspection in Burp UI.",
        SafetyClass.SENSITIVE, VULN_SCAN, "graphql_audit",
        ("finding", "endpoint"),
        "https://github.com/doyensec/inql", "Apache-2.0",
        ("url", "domain"),
    ),
    ManualEntry(
        "http_request_smuggler", "HTTP Request Smuggler", "web",
        "Burp extension for HTTP desync/smuggling testing; unsafe to automate unconditionally.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "smuggling_test",
        ("finding", "endpoint"),
        "https://github.com/PortSwigger/http-request-smuggler", "Apache-2.0",
        ("url", "domain"),
    ),
    ManualEntry(
        "autorize", "Autorize", "web",
        "Burp authorization bypass extension requiring interactive multi-role session cookies.",
        SafetyClass.SENSITIVE, VULN_SCAN, "authz_replay",
        ("finding", "endpoint"),
        "https://github.com/Quitten/Autorize", "MIT",
        ("url", "domain"),
    ),
    ManualEntry(
        "param_miner", "Param Miner", "web",
        "Burp extension for hidden header/parameter mining; kept manual alongside automated Arjun.",
        SafetyClass.SENSITIVE, CONTENT_DISCOVERY, "param_discovery",
        ("finding", "endpoint"),
        "https://github.com/PortSwigger/param-miner", "Apache-2.0",
        ("url", "domain"),
    ),
    ManualEntry(
        "purple_knight", "Semperis Purple Knight", "ad",
        "Windows GUI Active Directory security posture tool without a headless Linux CLI.",
        SafetyClass.PASSIVE, AD_COLLECTION, "ad_posture_audit",
        ("finding", "ad_domain"),
        "https://www.semperis.com/purple-knight/", "Proprietary Freeware",
        ("ad_domain", "domain", "other"),
    ),
    ManualEntry(
        "sysinternals", "Microsoft Sysinternals Suite", "ad",
        "Interactive Windows host utilities (Autoruns, Process Explorer, AccessChk); interactive EULA/GUI workflows.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "host_inspection",
        ("finding", "other"),
        "https://learn.microsoft.com/en-us/sysinternals/", "Proprietary Freeware",
        ("other", "path"),
    ),
    ManualEntry(
        "ettercap", "Ettercap", "network",
        "Active MITM and ARP/DNS spoofing suite; excluded from autonomous execution and not treated as passive PCAP.",
        SafetyClass.INTRUSIVE, TRAFFIC_ANALYSIS, "mitm_capture",
        ("finding", "network_path"),
        "https://www.ettercap-project.org/", "GPL-2.0",
        ("interface", "cidr", "ip"),
    ),
    ManualEntry(
        "xsstrike", "XSStrike", "web",
        "Active XSS fuzzer lacking a read-only CLI mode; kept manual pending strictly bounded governance.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "xss_fuzzing",
        ("finding", "endpoint"),
        "https://github.com/s0md3v/XSStrike", "GPL-3.0",
        ("url", "domain"),
    ),
    ManualEntry(
        "graphqlmap", "GraphQLmap", "web",
        "Interactive cmd.Cmd REPL with built-in SQLi/NoSQLi exploitation; no documented non-interactive fixed-query flag.",
        SafetyClass.INTRUSIVE, VULN_SCAN, "graphql_audit",
        ("finding", "endpoint"),
        "https://github.com/swisskyrepo/GraphQLmap", "MIT",
        ("url", "domain"),
    ),
    ManualEntry(
        "routersploit", "RouterSploit", "exploit",
        "Embedded-device exploitation framework; autonomous exploitation is intentionally manual-only.",
        SafetyClass.INTRUSIVE, INTRUSIVE_VALIDATION, "embedded_exploitation",
        ("finding", "exploit_reference"),
        "https://github.com/threat9/routersploit", "BSD-3-Clause",
        ("ip", "cidr", "domain", "url"),
    ),
    ManualEntry(
        "cloudmapper", "CloudMapper", "cloud",
        "AWS architecture auditing suite; kept manual pending compatibility and maintenance validation.",
        SafetyClass.PASSIVE, CLOUD_READ, "cloud_architecture_audit",
        ("finding", "cloud_resource"),
        "https://github.com/duo-labs/cloudmapper", "BSD-3-Clause",
        ("account", "cloud_tenant", "other"),
    ),
    ManualEntry(
        "pingcastle", "PingCastle", "ad",
        "Active Directory maturity and risk assessment (.NET/Windows); kept manual pending licensing and deployment validation.",
        SafetyClass.SENSITIVE, AD_COLLECTION, "ad_posture_audit",
        ("finding", "ad_domain"),
        "https://www.pingcastle.com/", "Commercial / Non-Commercial Notice",
        ("ad_domain", "domain", "other"),
    ),
)


def manual_specs() -> list[ToolSpec]:
    specs: list[ToolSpec] = []
    for entry in _MANUAL:
        specs.append(
            ToolSpec(
                key=entry.key,
                name=entry.name,
                module=entry.module,
                description=entry.description,
                execution="manual",
                safety=entry.safety,
                operations={
                    entry.operation: OperationSpec(
                        name=entry.operation,
                        description=entry.description,
                        method=entry.method,
                        safety=entry.safety,
                        result_types=entry.result_types,
                        network=any(k in {"domain", "url", "ip", "cidr"} for k in entry.target_kinds),
                        requires_approval=entry.safety in {SafetyClass.INTRUSIVE, SafetyClass.SENSITIVE},
                        target_kinds=entry.target_kinds,
                    )
                },
                docs_url=entry.docs_url,
                license=entry.license,
                verification="manual",
                target_kinds=entry.target_kinds,
            )
        )
    return specs
