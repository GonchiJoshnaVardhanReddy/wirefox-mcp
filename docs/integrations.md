# Integrations

WireFox exposes **186 catalogue entries** (**240 total operations**):

- **123 executable adapters** (**177 executable operations**): `94` CLI, `26` API, `1` library (`dns`), and `2` outbound MCP (`burp_suite`, `caido_mcp`).
- **63 manual handoffs** (`ToolState.MANUAL`, **63 operations**): visible inventory entries that are never executed autonomously.

The authoritative runtime views are:

```bash
wirefox tools discover
wirefox tools list --deep
wirefox tools status <key> --deep
wirefox tools install-plan --profile all
```

or the MCP tools `integrations_list`, `integration_status`, `integration_readiness` and `integration_describe`.

## Readiness states

| State | Meaning |
| --- | --- |
| `READY` | Existing binary/API/MCP integration verified (`binary_path`, `resolved_path`, version, dependencies and compatibility OK); reused in place and never reinstalled |
| `NOT_INSTALLED` | Required CLI binary not found via custom overrides, `PATH`, or platform search directories; includes OS-specific manual install guidance (requires operator approval) |
| `MISSING_DEPENDENCY` | Binary present, but a required companion dependency or runtime version is missing (e.g. JDK 17+ for Ghidra, PowerShell `MicroBurst` module, CodeQL extractor packs) |
| `API_KEY_REQUIRED` | A declared credential is not configured (checked without exposing secret values) |
| `CONFIGURATION_ERROR` | A required URL, server setting, or explicit `WIREFOX_BINARY_<KEY>` override is missing or invalid |
| `DISABLED` | Listed in `WIREFOX_DISABLED_TOOLS` or explicitly disabled (`burp_suite`, `caido_mcp`) |
| `MANUAL` | Operator-assisted handoff only (`execution=manual`); never executed autonomously |
| `UNSUPPORTED` | Catalogue entry or capability with no executable adapter |
| `HEALTH_CHECK_FAILED` | Binary/API/MCP responded but version, compatibility, or reachability check failed (e.g. incompatible binary collision or unreachable MCP endpoint) |
| `REGISTERED` / `IMPLEMENTED` | Lifecycle stages reported via `implementation_stage` / reserved states |

Readiness is environment-aware. On Kali Linux, Debian/Ubuntu, Arch Linux, Windows or Docker, WireFox discovers existing user-managed binaries first (`WIREFOX_BINARY_<KEY>`, `WIREFOX_TOOL_PATHS`, `PATH`, and platform directories such as `/usr/sbin`, `~/go/bin`, `~/.local/bin`, `/usr/share/ghidra/support`), reports compatible tools as `READY`, and generates tailored installation instructions only for genuinely missing tools.

## Verification levels

| Level | Meaning |
| --- | --- |
| `tested` | Core code path was exercised with representative fixtures in unit/integration tests; not a live-service certification |
| `fixture_tested` | Adapter CLI/API/MCP parsing, validation and error handling were verified against mocked/fixture responses |
| `template` | Written against documented interfaces but not exercised against a live service in the build environment |
| `manual` | No automated adapter; operator handoff only (`ToolState.MANUAL`) |
| `unimplemented` | Reserved; no current catalogue entry uses it |

`verification` describes the adapter, not the target. Always confirm behavior against a lab or authorized test target before relying on a parser.

## Implemented and executable (123 integrations)

Safety and approval metadata is per operation. Intrusive scans, DAST active scans, content discovery, Active Directory/cloud collection, live network captures (`interface:<name>`), mobile device inspections (`device:<serial>`) and remote issue/graph sync are approval-gated; the table shows tool-level target kinds. See `integration_describe` for the exact operation list.

| Key | Name | Module | Mode | Verification | Operations | Target kinds |
| --- | --- | --- | --- | --- | --- | --- |
| `dnsgen` | dnsgen | active_recon | cli | fixture_tested | `subdomain_permutations` | domain |
| `dnsrecon` | dnsrecon | active_recon | cli | fixture_tested | `dns_enum` | domain |
| `dnsx` | dnsx | active_recon | cli | template | `dns_lookup` | domain |
| `eyewitness` | EyeWitness | active_recon | cli | fixture_tested | `screenshot` | url, domain |
| `fierce` | Fierce | active_recon | cli | fixture_tested | `dns_enum` | domain |
| `gotator` | gotator | active_recon | cli | fixture_tested | `subdomain_permutations` | domain |
| `gowitness` | Gowitness | active_recon | cli | fixture_tested | `screenshot` | url, domain |
| `httpx` | httpx | active_recon | cli | tested | `http_probe` | domain, url, ip |
| `masscan` | Masscan | active_recon | cli | template | `port_scan` | ip, cidr |
| `massdns` | MassDNS | active_recon | cli | fixture_tested | `bulk_resolve` | domain |
| `naabu` | Naabu | active_recon | cli | template | `port_scan` | domain, ip, cidr |
| `nmap` | Nmap | active_recon | cli | tested | `host_discovery`, `port_scan`, `service_detection`, `vulnerability_scan` | domain, ip, cidr |
| `rustscan` | RustScan | active_recon | cli | template | `port_scan` | domain, ip |
| `bloodhound_python` | bloodhound-python | ad | cli | fixture_tested | `ad_collection` | ad_domain |
| `enum4linux_ng` | enum4linux-ng | ad | cli | fixture_tested | `smb_ldap_enum` | ip, domain |
| `ldapsearch` | ldapsearch | ad | cli | fixture_tested | `ldap_query` | ip, domain, ad_domain |
| `sharphound` | SharpHound | ad | cli | fixture_tested | `ad_collection` | ad_domain |
| `smbclient` | SMBClient | ad | cli | fixture_tested | `share_list` | ip, domain |
| `smbmap` | SMBMap | ad | cli | fixture_tested | `share_enum` | ip, domain |
| `azurehound` | AzureHound | cloud | cli | fixture_tested | `azure_collect` | cloud_tenant, account |
| `cloudsplaining` | CloudSplaining | cloud | cli | fixture_tested | `iam_scan` | path, account |
| `gcpbucketbrute` | GCPBucketBrute | cloud | cli | fixture_tested | `bucket_enum` | cloud_resource, domain, other |
| `kube_bench` | kube-bench | cloud | cli | template | `benchmark_scan` | other |
| `kubescape` | Kubescape | cloud | cli | fixture_tested | `manifest_scan`, `cluster_scan` | path, cluster |
| `lynis` | Lynis | cloud | cli | fixture_tested | `host_audit` | other |
| `microburst` | MicroBurst | cloud | cli | fixture_tested | `azure_enum` | cloud_tenant, account, domain |
| `prowler` | Prowler | cloud | cli | template | `cloud_posture_scan` | account |
| `roadtools` | ROADtools | cloud | cli | fixture_tested | `entra_gather` | cloud_tenant, account |
| `steampipe` | Steampipe | cloud | cli | fixture_tested | `cloud_query`, `compliance_check` | account, cloud_tenant, cloud_resource |
| `bandit` | Bandit | code | cli | fixture_tested | `sast_scan` | path |
| `brakeman` | Brakeman | code | cli | fixture_tested | `sast_scan` | path |
| `checkov` | Checkov | code | cli | fixture_tested | `iac_scan` | path |
| `codeql` | CodeQL | code | cli | fixture_tested | `sast_scan` | path |
| `dependency_check` | OWASP Dependency-Check | code | cli | fixture_tested | `dependency_scan` | path |
| `dependency_track` | Dependency-Track | code | api | template | `vulnerability_lookup` | other |
| `detect_secrets` | detect-secrets | code | cli | fixture_tested | `secret_scan` | path |
| `dockle` | Dockle | code | cli | fixture_tested | `image_audit` | image |
| `gitleaks` | Gitleaks | code | cli | template | `secret_scan` | path |
| `gosec` | Gosec | code | cli | fixture_tested | `sast_scan` | path |
| `grype` | Grype | code | cli | fixture_tested | `sbom_scan`, `dir_scan`, `image_scan` | path, image |
| `kics` | KICS | code | cli | fixture_tested | `iac_scan` | path |
| `openssf_scorecard` | OpenSSF Scorecard | code | cli | fixture_tested | `repo_scorecard`, `local_scorecard` | repository, path |
| `osv_scanner` | OSV-Scanner | code | cli | fixture_tested | `dependency_scan`, `sbom_scan` | path |
| `semgrep` | Semgrep | code | cli | template | `sast_scan` | path |
| `sonarqube` | SonarQube | code | api | template | `issue_search` | other |
| `syft` | Syft | code | cli | fixture_tested | `dir_sbom`, `image_sbom` | path, image |
| `trivy` | Trivy | code | cli | template | `filesystem_scan`, `image_scan` | path, image |
| `trufflehog` | TruffleHog | code | cli | fixture_tested | `filesystem_scan`, `git_scan` | path, repository |
| `burp_suite` | Burp Suite MCP | dast | mcp | fixture_tested | `burp_capabilities`, `burp_health_check`, `proxy_history_search`, `proxy_history_read`, `websocket_history_search`, `http_request`, `repeater_create`, `encoding_transform` | url, domain, other |
| `caido_mcp` | Caido MCP | dast | mcp | fixture_tested | `caido_capabilities`, `caido_health_check`, `proxy_history_search`, `proxy_history_read`, `sitemap_list`, `findings_list`, `scope_list` | domain, url, other |
| `interactsh` | interactsh | dast | cli | fixture_tested | `oob_poll` | domain, url, other |
| `mitmproxy` | mitmproxy | dast | cli | fixture_tested | `flow_inspect`, `traffic_observe` | pcap, other |
| `postman` | Postman CLI | dast | cli | fixture_tested | `collection_run` | url, domain |
| `restler` | RESTler | dast | cli | fixture_tested | `stateful_api_fuzz` | url |
| `schemathesis` | Schemathesis | dast | cli | fixture_tested | `api_schema_test` | url |
| `zap` | OWASP ZAP | dast | api | template | `spider`, `active_scan`, `alerts` | url, domain |
| `dns` | DNS Resolver | dns | library | tested | `dns_lookup`, `reverse_lookup` | domain, ip |
| `cisa_kev` | CISA KEV | intel | api | tested | `kev_check` | other |
| `epss` | FIRST EPSS | intel | api | tested | `epss_lookup` | other |
| `nvd` | NIST NVD | intel | api | tested | `cve_lookup`, `cve_search` | other |
| `osv` | OSV API | intel | api | fixture_tested | `package_query`, `vuln_lookup`, `batch_query` | package, other |
| `packetstorm` | Packet Storm Security | intel | api | fixture_tested | `cve_search`, `advisory_search` | other |
| `searchsploit` | SearchSploit | intel | cli | fixture_tested | `exploit_search`, `cve_search`, `exploit_metadata` | other, domain |
| `cartography` | Cartography | inventory | cli | fixture_tested | `graph_sync` | account, cloud_tenant, domain, other |
| `netbox` | NetBox | inventory | api | template | `asset_lookup` | domain, ip |
| `adb` | Android Debug Bridge (ADB) | mobile | cli | fixture_tested | `device_info`, `packages_list`, `package_info` | device |
| `drozer` | Drozer | mobile | cli | fixture_tested | `packages_list`, `package_info`, `attack_surface` | device |
| `ghidra` | Ghidra (Headless) | mobile | cli | fixture_tested | `binary_analyze` | path |
| `arp_scan` | arp-scan | network | cli | fixture_tested | `lan_discovery` | cidr |
| `netdiscover` | Netdiscover | network | cli | fixture_tested | `lan_discovery`, `passive_listen` | cidr, interface |
| `snort` | Snort | network | cli | fixture_tested | `pcap_ids` | pcap |
| `suricata` | Suricata | network | cli | fixture_tested | `pcap_ids` | pcap |
| `tcpdump` | tcpdump | network | cli | fixture_tested | `pcap_inspect`, `live_capture` | pcap, interface |
| `tshark` | TShark / Wireshark | network | cli | fixture_tested | `pcap_summary`, `pcap_protocols`, `pcap_dns_http`, `live_capture` | pcap, interface |
| `zeek` | Zeek | network | cli | fixture_tested | `pcap_analyze` | pcap |
| `alienvault_otx` | AlienVault OTX | passive_recon | api | template | `passive_dns` | domain |
| `amass` | OWASP Amass | passive_recon | cli | template | `subdomain_discovery` | domain |
| `censys` | Censys | passive_recon | api | template | `host_search` | domain, ip |
| `commoncrawl` | Common Crawl | passive_recon | api | template | `historical_urls` | domain |
| `crtsh` | crt.sh | passive_recon | api | template | `certificate_search` | domain |
| `fofa` | FOFA | passive_recon | api | template | `host_search` | domain |
| `gau` | gau | passive_recon | cli | template | `historical_urls` | domain |
| `github` | GitHub Code Search & Advisories | passive_recon | api | fixture_tested | `code_search`, `advisory_search`, `advisory_lookup` | domain, package, other |
| `greynoise` | GreyNoise | passive_recon | api | template | `ip_context` | ip |
| `hibp` | Have I Been Pwned | passive_recon | api | template | `breach_lookup` | email |
| `maigret` | Maigret | passive_recon | cli | template | `username_footprint` | username |
| `paramspider` | ParamSpider | passive_recon | cli | fixture_tested | `param_discovery` | domain |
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
| `dradis` | Dradis | vuln_management | api | fixture_tested | `project_issues_list`, `finding_sync` | other, domain |
| `faraday` | Faraday | vuln_management | api | fixture_tested | `workspace_vulns_list`, `finding_sync` | other, domain |
| `dalfox` | Dalfox | vulnerability | cli | fixture_tested | `xss_scan` | url |
| `nikto` | Nikto | vulnerability | cli | template | `web_server_scan` | url, domain |
| `nuclei` | Nuclei | vulnerability | cli | template | `vulnerability_scan` | url, domain, ip |
| `wpscan` | WPScan | vulnerability | cli | template | `wordpress_scan` | url, domain |
| `arjun` | Arjun | web | cli | fixture_tested | `param_discovery` | url |
| `dirsearch` | Dirsearch | web | cli | fixture_tested | `content_discovery` | url, domain |
| `feroxbuster` | Feroxbuster | web | cli | fixture_tested | `content_discovery` | url, domain |
| `ffuf` | ffuf | web | cli | template | `directory_fuzz` | url, domain |
| `gobuster` | Gobuster | web | cli | fixture_tested | `dir_enum`, `dns_enum`, `vhost_enum` | url, domain |
| `gospider` | GoSpider | web | cli | fixture_tested | `crawl` | url |
| `hakrawler` | hakrawler | web | cli | fixture_tested | `crawl` | url |
| `jwt_tool` | JWT Tool | web | cli | fixture_tested | `jwt_audit` | other |
| `katana` | Katana | web | cli | template | `crawl` | url, domain |
| `kiterunner` | Kiterunner | web | cli | fixture_tested | `api_route_discovery` | url, domain |
| `linkfinder` | LinkFinder | web | cli | fixture_tested | `js_endpoints` | url |
| `secretfinder` | SecretFinder | web | cli | fixture_tested | `js_secret_scan` | url |
| `sslyze` | SSLyze | web | cli | fixture_tested | `tls_assessment` | domain, url, ip |
| `subjs` | subjs | web | cli | fixture_tested | `js_discovery` | url |
| `testssl` | testssl.sh | web | cli | template | `tls_assessment` | domain, url |
| `wafw00f` | Wafw00f | web | cli | template | `waf_detect` | url, domain |
| `wappalyzer` | Wappalyzer | web | api | fixture_tested | `tech_detect` | url, domain |
| `whatweb` | WhatWeb | web | cli | template | `fingerprint` | url, domain |
| `xnlinkfinder` | xnLinkFinder | web | cli | fixture_tested | `js_endpoints` | url, domain |

See [Installation](installation.md) and [`scripts/install/`](../scripts/install/README.md) for opt-in external tool installation helpers.

### Local MCP integrations: Burp Suite & Caido

- **Burp Suite MCP (`burp_suite`)**: Disabled by default. Connects to a local Burp Suite instance via PortSwigger's official Burp MCP Server BApp and exposes a fixed, scope-checked operation set (no Scanner or Collaborator claims). See [Burp Suite Community](burp-community.md).
- **Caido MCP (`caido_mcp`)**: Disabled by default. Connects to a local Caido MCP server (`WIREFOX_CAIDO_MCP_*`) and enforces a **strictly read-only** remote tool allowlist (`caido_capabilities`, `caido_health_check`, `proxy_history_search`, `proxy_history_read`, `sitemap_list`, `findings_list`, `scope_list`) with post-execution scope filtering and secret redaction. See [Caido MCP](caido-mcp.md).

## Key-required integrations

These executable adapters require credentials or configuration before reporting `READY`:

| Integration | Credentials / Required Config |
| --- | --- |
| Shodan | `WIREFOX_SHODAN_API_KEY` |
| Censys | `WIREFOX_CENSYS_API_ID`, `WIREFOX_CENSYS_API_SECRET` |
| VirusTotal | `WIREFOX_VIRUSTOTAL_API_KEY` |
| SecurityTrails | `WIREFOX_SECURITYTRAILS_API_KEY` |
| Have I Been Pwned | `WIREFOX_HIBP_API_KEY` |
| GitHub Code Search & Advisories | `WIREFOX_GITHUB_TOKEN` |
| FOFA | `WIREFOX_FOFA_API_KEY`, `WIREFOX_FOFA_EMAIL` |
| ZoomEye | `WIREFOX_ZOOMEYE_API_KEY` |
| Wappalyzer | `WIREFOX_WAPPALYZER_API_KEY` |
| Packet Storm Security | `WIREFOX_PACKETSTORM_API_KEY` |
| SonarQube | `WIREFOX_SONARQUBE_URL`, `WIREFOX_SONARQUBE_TOKEN` |
| Dependency-Track | `WIREFOX_DEPENDENCY_TRACK_URL`, `WIREFOX_DEPENDENCY_TRACK_API_KEY` |
| NetBox | `WIREFOX_NETBOX_URL`, `WIREFOX_NETBOX_TOKEN` |
| Faraday | `WIREFOX_FARADAY_URL`, `WIREFOX_FARADAY_TOKEN` |
| Dradis | `WIREFOX_DRADIS_URL`, `WIREFOX_DRADIS_API_TOKEN` |
| Cartography | `WIREFOX_NEO4J_URI` (plus `cartography` CLI) |

Optional credentials: NVD API key (rate limits), URLScan API key, GreyNoise API key, AlienVault OTX key, ZAP API key (`WIREFOX_ZAP_URL` still required), Interactsh token.

## Manual handoff only (63 integrations)

These entries are catalogued with `execution=manual` and report `ToolState.MANUAL`. They are **never executed** by WireFox; `run_integration` returns `MANUAL_HANDOFF` with an operator handoff plan.

| Key | Name | Module | Safety | Operation |
| --- | --- | --- | --- | --- |
| `bloodhound` | BloodHound | ad | sensitive | `ad_collection` |
| `certipy` | Certipy | ad | sensitive | `adcs_abuse` |
| `impacket` | Impacket | ad | sensitive | `ad_collection` |
| `mimikatz` | Mimikatz | ad | sensitive | `credential_access` |
| `netexec` | NetExec | ad | sensitive | `ad_collection` |
| `pingcastle` | PingCastle | ad | sensitive | `ad_posture_audit` |
| `purple_knight` | Semperis Purple Knight | ad | passive | `ad_posture_audit` |
| `responder` | Responder | ad | sensitive | `credential_capture` |
| `rubeus` | Rubeus | ad | sensitive | `kerberos_abuse` |
| `sysinternals` | Microsoft Sysinternals Suite | ad | sensitive | `host_inspection` |
| `cloudfox` | CloudFox | cloud | sensitive | `cloud_enumeration` |
| `cloudmapper` | CloudMapper | cloud | passive | `cloud_architecture_audit` |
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
| `routersploit` | RouterSploit | exploit | intrusive | `embedded_exploitation` |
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
| `ettercap` | Ettercap | network | intrusive | `mitm_capture` |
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
| `autorize` | Autorize | web | sensitive | `authz_replay` |
| `graphqlmap` | GraphQLmap | web | intrusive | `graphql_audit` |
| `http_request_smuggler` | HTTP Request Smuggler | web | intrusive | `smuggling_test` |
| `inql` | InQL | web | sensitive | `graphql_audit` |
| `param_miner` | Param Miner | web | sensitive | `param_discovery` |
| `xsstrike` | XSStrike | web | intrusive | `xss_fuzzing` |
| `aircrack_ng` | Aircrack-ng | wireless | sensitive | `wireless_attack` |
| `kismet` | Kismet | wireless | sensitive | `wireless_collection` |
| `reaver` | Reaver | wireless | intrusive | `wireless_attack` |
| `wifite` | Wifite | wireless | intrusive | `wireless_attack` |

## Not implemented

The following are **not implemented** as executable adapters and, unless listed above, are not in the catalogue at all:

- Autonomous exploitation, payload delivery, C2 sessions or lateral movement.
- Credential dumping, theft, cracking automation, password spraying automation or relay attacks.
- Persistence, implants, defense evasion or anti-forensics.
- Phishing delivery, credential-harvesting pages or adversary-in-the-middle proxies.
- Wireless injection, deauthentication, WPS attacks or RF/hardware exploitation.
- Hardware, SDR, RFID, JTAG, SWD or physical access workflows.
- Active MITM / packet injection (`ettercap` remains `MANUAL`) or non-read-only exploitation fuzzing (`xsstrike`, `graphqlmap`, `routersploit` remain `MANUAL`).
- Any tool or operation not present in `wirefox tools list`.

## Unsupported vs manual vs missing

| Case | Behaviour |
| --- | --- |
| Manual catalogue entry | Listed with `ToolState.MANUAL`; execution returns `MANUAL_HANDOFF` |
| Unimplemented capability | Listed with `ToolState.UNSUPPORTED` (when declared without an adapter); never executed |
| Known tool but operation not declared | `NOT_FOUND`/`TOOL_NOT_READY`; no adapter call |
| Unknown tool | `NOT_FOUND`; no adapter call |
| Binary not installed | `NOT_INSTALLED`; execution returns `TOOL_NOT_READY` |
| Credential missing | `API_KEY_REQUIRED`; execution returns `TOOL_NOT_READY` |
| Configuration invalid | `CONFIGURATION_ERROR`; execution returns `TOOL_NOT_READY` |
| Disabled by operator | `DISABLED`; execution returns `TOOL_NOT_READY` |

## Adding an integration

See [Development](development.md). A new adapter must declare real operations, target kinds, safety class, credentials, installation hints and an honest verification level. Tests must not require the external tool or network.
