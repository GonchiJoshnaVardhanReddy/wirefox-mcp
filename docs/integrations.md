# Integrations

WireFox exposes **103 catalogue entries**:

- **51 executable adapters**: CLI, API, library or MCP code paths.
- **52 manual handoffs**: visible inventory entries that are never executed.

The authoritative runtime view is:

```bash
wirefox tools list --deep
wirefox tools status <key> --deep
```

or the MCP tools `integrations_list`, `integration_status` and `integration_describe`.

## Readiness states

| State | Meaning |
| --- | --- |
| `READY` | Binary found, credentials/configuration satisfied and the adapter can run |
| `NOT_INSTALLED` | Required CLI binary is missing from `PATH` |
| `MISSING_DEPENDENCY` | A Python or system dependency is missing |
| `API_KEY_REQUIRED` | A declared credential is not configured |
| `CONFIGURATION_ERROR` | A URL or setting is missing/invalid |
| `DISABLED` | Listed in `WIREFOX_DISABLED_TOOLS` |
| `UNSUPPORTED` | Manual-only entry or no executable adapter |
| `HEALTH_CHECK_FAILED` | The binary/API responded but the health check failed |

Readiness is environment-specific. A fresh install has no security binaries and no API keys, so most adapters report `NOT_INSTALLED` or `API_KEY_REQUIRED`. That is expected and is reported honestly.

## Verification levels

| Level | Meaning |
| --- | --- |
| `tested` | Code path was exercised with representative fixtures during development; not a live-service certification |
| `template` | Written against documented interfaces but not exercised against a live service in the build environment |
| `manual` | No automated adapter; operator handoff only |
| `unimplemented` | Reserved; no current catalogue entry uses it |

`verification` describes the adapter, not the target. Always confirm behavior against a lab or authorized test target before relying on a parser.

## Implemented and executable

Safety and approval metadata is per operation. `vulnerability_scan` on Nmap/Nuclei, DAST active scans, content discovery, and cloud posture scans are approval-gated; the table shows the tool-level target kinds. See `integration_describe` for the exact operation list.

| Key | Name | Module | Mode | Verification | Operations | Target kinds |
| --- | --- | --- | --- | --- | --- | --- |
| `dnsx` | dnsx | active_recon | cli | template | `dns_lookup` | domain |
| `httpx` | httpx | active_recon | cli | tested | `http_probe` | domain, url, ip |
| `masscan` | Masscan | active_recon | cli | template | `port_scan` | ip, cidr |
| `naabu` | Naabu | active_recon | cli | template | `port_scan` | domain, ip, cidr |
| `nmap` | Nmap | active_recon | cli | tested | `host_discovery`, `port_scan`, `service_detection`, `vulnerability_scan` | domain, ip, cidr |
| `rustscan` | RustScan | active_recon | cli | template | `port_scan` | domain, ip |
| `kube_bench` | kube-bench | cloud | cli | template | `benchmark_scan` | other |
| `prowler` | Prowler | cloud | cli | template | `cloud_posture_scan` | account |
| `dependency_track` | Dependency-Track | code | api | template | `vulnerability_lookup` | other |
| `gitleaks` | Gitleaks | code | cli | template | `secret_scan` | path |
| `semgrep` | Semgrep | code | cli | template | `sast_scan` | path |
| `sonarqube` | SonarQube | code | api | template | `issue_search` | other |
| `trivy` | Trivy | code | cli | template | `filesystem_scan`, `image_scan` | path, image |
| `zap` | OWASP ZAP | dast | api | template | `spider`, `active_scan`, `alerts` | url, domain |
| `burp_suite` | Burp Suite MCP | dast | mcp | template | `burp_capabilities`, `burp_health_check`, `proxy_history_search`, `proxy_history_read`, `websocket_history_search`, `http_request`, `repeater_create`, `encoding_transform` | url, domain, other |
| `dns` | DNS Resolver | dns | library | tested | `dns_lookup`, `reverse_lookup` | domain, ip |
| `cisa_kev` | CISA KEV | intel | api | tested | `kev_check` | other |
| `epss` | FIRST EPSS | intel | api | tested | `epss_lookup` | other |
| `nvd` | NIST NVD | intel | api | tested | `cve_lookup`, `cve_search` | other |
| `searchsploit` | SearchSploit | intel | cli | template | `exploit_search` | other, domain |
| `netbox` | NetBox | inventory | api | template | `asset_lookup` | domain, ip |
| `alienvault_otx` | AlienVault OTX | passive_recon | api | template | `passive_dns` | domain |
| `amass` | OWASP Amass | passive_recon | cli | template | `subdomain_discovery` | domain |
| `censys` | Censys | passive_recon | api | template | `host_search` | domain, ip |
| `commoncrawl` | Common Crawl | passive_recon | api | template | `historical_urls` | domain |
| `crtsh` | crt.sh | passive_recon | api | template | `certificate_search` | domain |
| `fofa` | FOFA | passive_recon | api | template | `host_search` | domain |
| `gau` | gau | passive_recon | cli | template | `historical_urls` | domain |
| `github` | GitHub Code Search | passive_recon | api | template | `code_search` | domain, other |
| `greynoise` | GreyNoise | passive_recon | api | template | `ip_context` | ip |
| `hibp` | Have I Been Pwned | passive_recon | api | template | `breach_lookup` | email |
| `maigret` | Maigret | passive_recon | cli | template | `username_footprint` | username |
| `securitytrails` | SecurityTrails | passive_recon | api | template | `subdomain_discovery`, `dns_history`, `domain_info` | domain |
| `sherlock` | Sherlock | passive_recon | cli | template | `username_footprint` | username |
| `shodan` | Shodan | passive_recon | api | template | `domain_intel`, `host_lookup` | domain, ip |
| `subfinder` | Subfinder | passive_recon | cli | template | `subdomain_discovery` | domain |
| `theharvester` | theHarvester | passive_recon | cli | template | `osint_collection` | domain |
| `urlscan` | URLScan.io | passive_recon | api | template | `search` | domain, url |
| `virustotal` | VirusTotal | passive_recon | api | template | `domain_intel`, `ip_intel` | domain, ip |
| `wayback` | Wayback Machine CDX | passive_recon | api | template | `historical_urls` | domain |
| `waybackurls` | waybackurls | passive_recon | cli | template | `historical_urls` | domain |
| `whois` | WHOIS | passive_recon | cli | template | `whois_lookup` | domain, ip |
| `zoomeye` | ZoomEye | passive_recon | api | template | `host_search` | domain, ip |
| `nikto` | Nikto | vulnerability | cli | template | `web_server_scan` | url, domain |
| `nuclei` | Nuclei | vulnerability | cli | template | `vulnerability_scan` | url, domain, ip |
| `wpscan` | WPScan | vulnerability | cli | template | `wordpress_scan` | url, domain |
| `ffuf` | ffuf | web | cli | template | `directory_fuzz` | url, domain |
| `katana` | Katana | web | cli | template | `crawl` | url, domain |
| `testssl` | testssl.sh | web | cli | template | `tls_assessment` | domain, url |
| `wafw00f` | Wafw00f | web | cli | template | `waf_detect` | url, domain |
| `whatweb` | WhatWeb | web | cli | template | `fingerprint` | url, domain |

### Installation hints

CLI adapters expose an `install_hint` in `integration_status` / `integration_describe`. Typical examples:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
pipx install maigret
pipx install sherlock-project
apt install nmap whois exploitdb
```

Install only what you are licensed to use, and keep tools updated. WireFox does not bundle binaries.

### Local MCP integration: Burp Suite

`burp_suite` is the first outbound MCP integration. It connects to a local Burp
Suite instance through PortSwigger's official Burp MCP Server BApp, discovers the
remote tool schemas at runtime, and exposes only a fixed WireFox operation set.
The remote endpoint is not an assessment target, and remote metadata cannot
change WireFox policy.

The adapter is disabled by default. See [Burp Suite Community](burp-community.md)
for setup, the operation table, approval rules and the honest capability limits.
Burp Community has no Scanner or Collaborator; those remote tools are never
exposed. `repeater_create` creates a tab but cannot send it, because Burp MCP has
no remote Repeater-send tool.

## Key-required integrations

These executable adapters require credentials before they can be `READY`:

| Integration | Credentials |
| --- | --- |
| Shodan | `WIREFOX_SHODAN_API_KEY` |
| Censys | `WIREFOX_CENSYS_API_ID`, `WIREFOX_CENSYS_API_SECRET` |
| VirusTotal | `WIREFOX_VIRUSTOTAL_API_KEY` |
| SecurityTrails | `WIREFOX_SECURITYTRAILS_API_KEY` |
| Have I Been Pwned | `WIREFOX_HIBP_API_KEY` |
| GitHub Code Search | `WIREFOX_GITHUB_TOKEN` |
| FOFA | `WIREFOX_FOFA_API_KEY`, `WIREFOX_FOFA_EMAIL` |
| ZoomEye | `WIREFOX_ZOOMEYE_API_KEY` |
| SonarQube | `WIREFOX_SONARQUBE_URL`, `WIREFOX_SONARQUBE_TOKEN` |
| Dependency-Track | `WIREFOX_DEPENDENCY_TRACK_URL`, `WIREFOX_DEPENDENCY_TRACK_API_KEY` |
| NetBox | `WIREFOX_NETBOX_URL`, `WIREFOX_NETBOX_TOKEN` |

Optional credentials: NVD API key (rate limits), URLScan API key, GreyNoise API key, AlienVault OTX key, ZAP API key. OWASP ZAP still requires `WIREFOX_ZAP_URL`.

## Manual handoff only

These entries are catalogued with `execution=manual`. They are **never executed** by WireFox. `run_integration` returns `MANUAL_HANDOFF` with a plan. Some are read-only collection tools in normal use, but their credentials, device access or operational risk require an operator.

| Key | Name | Module | Safety | Operation |
| --- | --- | --- | --- | --- |
| `bloodhound` | BloodHound | ad | sensitive | `ad_collection` |
| `certipy` | Certipy | ad | sensitive | `adcs_abuse` |
| `impacket` | Impacket | ad | sensitive | `ad_collection` |
| `mimikatz` | Mimikatz | ad | sensitive | `credential_access` |
| `netexec` | NetExec | ad | sensitive | `ad_collection` |
| `responder` | Responder | ad | sensitive | `credential_capture` |
| `rubeus` | Rubeus | ad | sensitive | `kerberos_abuse` |
| `cloudfox` | CloudFox | cloud | sensitive | `cloud_enumeration` |
| `pacu` | Pacu | cloud | intrusive | `cloud_exploitation` |
| `scoutsuite` | ScoutSuite | cloud | sensitive | `cloud_posture_scan` |
| `hashcat` | Hashcat | credentials | sensitive | `password_cracking` |
| `hydra` | Hydra | credentials | intrusive | `password_spray` |
| `john` | John the Ripper | credentials | sensitive | `password_cracking` |
| `kerbrute` | Kerbrute | credentials | intrusive | `password_spray` |
| `medusa` | Medusa | credentials | intrusive | `password_spray` |
| `acunetix` | Acunetix | dast | intrusive | `dast_scan` |
| `burp_enterprise` | Burp Suite Enterprise | dast | intrusive | `dast_scan` |
| `invicti` | Invicti | dast | intrusive | `dast_scan` |
| `nessus` | Tenable Nessus | dast | intrusive | `vuln_scan` |
| `openvas` | OpenVAS / Greenbone | dast | intrusive | `vuln_scan` |
| `qualys` | Qualys VMDR | dast | intrusive | `vuln_scan` |
| `rapid7_insightvm` | Rapid7 InsightVM | dast | intrusive | `vuln_scan` |
| `beef` | BeEF | exploitation | intrusive | `browser_hook` |
| `cobalt_strike` | Cobalt Strike | exploitation | intrusive | `exploitation` |
| `commix` | Commix | exploitation | intrusive | `command_injection` |
| `empire` | PowerShell Empire | exploitation | intrusive | `exploitation` |
| `metasploit` | Metasploit Framework | exploitation | intrusive | `exploitation` |
| `sliver` | Sliver | exploitation | intrusive | `exploitation` |
| `sqlmap` | sqlmap | exploitation | intrusive | `sql_injection` |
| `ysoserial` | ysoserial | exploitation | intrusive | `deserialization_payload` |
| `vulners` | Vulners | intel | passive | `exploit_search` |
| `apktool` | Apktool | mobile | sensitive | `apk_decode` |
| `frida` | Frida | mobile | sensitive | `mobile_instrumentation` |
| `jadx` | JADX | mobile | sensitive | `apk_decompile` |
| `mobsf` | MobSF | mobile | sensitive | `mobile_scan` |
| `objection` | Objection | mobile | sensitive | `mobile_instrumentation` |
| `bettercap` | BetterCAP | network | sensitive | `network_mitm` |
| `tshark` | TShark | network | sensitive | `traffic_capture` |
| `maltego` | Maltego | osint | passive | `osint_graph` |
| `recon_ng` | Recon-ng | osint | passive | `osint_collection` |
| `spiderfoot` | SpiderFoot | osint | passive | `osint_collection` |
| `evilginx` | Evilginx | phishing | sensitive | `phishing_campaign` |
| `gophish` | GoPhish | phishing | sensitive | `phishing_campaign` |
| `chisel` | Chisel | pivoting | sensitive | `tunnel` |
| `ligolo_ng` | Ligolo-ng | pivoting | sensitive | `tunnel` |
| `proxychains` | ProxyChains | pivoting | sensitive | `tunnel` |
| `sshuttle` | sshuttle | pivoting | sensitive | `tunnel` |
| `defectdojo` | DefectDojo | vuln_management | sensitive | `finding_import` |
| `aircrack_ng` | Aircrack-ng | wireless | sensitive | `wireless_attack` |
| `kismet` | Kismet | wireless | sensitive | `wireless_collection` |
| `reaver` | Reaver | wireless | intrusive | `wireless_attack` |
| `wifite` | Wifite | wireless | intrusive | `wireless_attack` |

Manual entries are intentionally not marked `READY`, even if the binary is installed. Their status is `UNSUPPORTED` with a manual-handoff reason.

## Not implemented

The following are **not implemented** as executable adapters and, unless listed above, are not in the catalogue at all:

- Autonomous exploitation, payload delivery, C2 sessions or lateral movement.
- Credential dumping, theft, cracking automation, password spraying automation or relay attacks.
- Persistence, implants, defense evasion or anti-forensics.
- Phishing delivery, credential-harvesting pages or adversary-in-the-middle proxies.
- Wireless injection, deauthentication, WPS attacks or RF/hardware exploitation.
- Hardware, SDR, RFID, JTAG, SWD or physical access workflows.
- Tenant-specific or contract-gated APIs without a documented, stable interface.
- Any tool or operation not present in `wirefox tools list`.

WireFox does not fake these capabilities. Unknown integration keys return `KeyError`/`NOT_FOUND`; unsupported operations return `UNSUPPORTED`; manual tools return `MANUAL_HANDOFF`.

## Unsupported vs manual vs missing

| Case | Behaviour |
| --- | --- |
| Manual catalogue entry | Listed, `UNSUPPORTED`, execution returns `MANUAL_HANDOFF` |
| Known tool but operation not declared | `NOT_FOUND`/`TOOL_NOT_READY`; no adapter call |
| Unknown tool | `NOT_FOUND`; no adapter call |
| Binary not installed | `NOT_INSTALLED`; execution returns `TOOL_NOT_READY` |
| Credential missing | `API_KEY_REQUIRED`; execution returns `TOOL_NOT_READY` |
| Configuration invalid | `CONFIGURATION_ERROR`; execution returns `TOOL_NOT_READY` |
| Disabled by operator | `DISABLED`; execution returns `TOOL_NOT_READY` |

## Adding an integration

See [Development](development.md). A new adapter must declare real operations, target kinds, safety class, credentials, installation hints and an honest verification level. Tests must not require the external tool or network.
