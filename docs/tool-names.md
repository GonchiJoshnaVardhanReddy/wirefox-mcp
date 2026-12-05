# All tool names

Complete inventory generated directly from the WireFox registry and MCP server.
Use this file when you need the exact key or operation name; do not guess them.

Regenerate with:

```bash
python scripts/generate_tool_names.py
```

## Counts

| Category | Count |
| --- | ---: |
| MCP tools exposed to the client | **40** |
| Integration entries | **103** |
| — Executable integrations | 51 |
| — Manual handoff integrations | 52 |
| Operations across all integrations | **122** |
| — Executable operations | 70 |
| — Manual operations | 52 |
| CLI integrations | 28 |
| API integrations | 21 |
| Library integrations | 1 |
| MCP integrations | 1 |
| Manual integrations | 52 |

## MCP tools

These are the **40** tools the MCP client can call. Approval decisions are not tools.

| # | Tool | Purpose |
| ---: | --- | --- |
| 1 | `server_info` | Return WireFox version, governance posture and integration counts. |
| 2 | `health_check` | Check database, graph, emergency-stop state and integration readiness. |
| 3 | `governance_status` | Show the active governance controls without changing them. |
| 4 | `credentials_status` | Report which credential names are configured. Values are never returned. |
| 5 | `integrations_list` | List the integration catalogue with truthful readiness statuses. Filters: module (e.g. osint, dns, network, web, intel, code, cloud, dast), execution (cli, api, library, mcp, manual), safety (passive, active, intrusive, sensitive), status (READY, NOT_INSTALLED, API_KEY_REQUIRED, ...). |
| 6 | `integration_status` | Return readiness for one integration, including the exact reason. |
| 7 | `integration_describe` | Describe an integration's operations, safety classes and approval requirements. |
| 8 | `run_integration` | Execute one integration operation inside authorized engagement scope. The pipeline validates scope, enforces approval for intrusive/sensitive operations, applies timeouts and rate limits, stores hash-verified evidence, normalizes results and writes an audit record. Manual-only integrations return an honest handoff failure instead of running. |
| 9 | `approval_request` | Create a pending approval for an intrusive or sensitive operation. This never approves anything. A human must run the returned CLI command. The approval is bound to the exact target and parameter set. |
| 10 | `approval_status` | Read one approval record. Approval decisions remain CLI-only. |
| 11 | `approvals_list` | List approval requests, optionally for one engagement. |
| 12 | `exploit_validation_plan` | Build a reviewable validation plan and, when executable, request approval. Manual-only tools produce a handoff plan with no approval because WireFox will never execute them. Executable tools produce a pending approval that only a human can grant. |
| 13 | `engagement_create` | Create an authorized engagement. Disabled by default for agents. Set WIREFOX_ALLOW_AGENT_SCOPE_CREATION=true only when the operator wants the model to create scopes. The CLI is the recommended path. |
| 14 | `engagement_list` | List authorized engagements. |
| 15 | `engagement_get` | Read one engagement plus record counts. |
| 16 | `engagement_close` | Close an engagement so no further operations are authorized. Disabled for agents unless WIREFOX_ALLOW_AGENT_SCOPE_CREATION is enabled, and always requires confirm=true. |
| 17 | `scope_check` | Evaluate whether a target and method are authorized, without executing. |
| 18 | `findings_list` | List normalized findings, optionally filtered by severity. |
| 19 | `finding_get` | Read one finding and verify any referenced evidence. |
| 20 | `scans_list` | List scan records for an engagement. |
| 21 | `scan_get` | Read one scan record. |
| 22 | `scan_cancel` | Cancel a running scan or workflow-owned process. |
| 23 | `assets_list` | List normalized assets for an engagement. |
| 24 | `asset_get` | Read one asset by its normalized key. |
| 25 | `relations_list` | List asset relationships discovered by scans. |
| 26 | `attack_paths` | Return graph-derived relationship paths from the Neo4j mirror. When Neo4j is not configured this reports that SQL is authoritative and returns an empty path list rather than inventing graph results. |
| 27 | `graph_topology` | Return the graph topology projection for an engagement. |
| 28 | `evidence_list` | List hash-verified evidence references. |
| 29 | `evidence_get` | Read evidence metadata and verify the stored hash. |
| 30 | `evidence_verify` | Recompute the SHA-256 of stored evidence and compare it with the record. |
| 31 | `report_generate` | Generate a Markdown or JSON report from persisted engagement data. |
| 32 | `reports_list` | List reports generated for an engagement. |
| 33 | `workflow_definitions` | List built-in workflow definitions and their steps. |
| 34 | `workflow_start` | Start a built-in workflow. Intrusive steps pause for human approval. |
| 35 | `workflow_status` | Read workflow progress, including pending approval IDs. |
| 36 | `workflow_list` | List workflows for an engagement. |
| 37 | `workflow_resume` | Resume a workflow waiting for an approval that a human already granted. |
| 38 | `workflow_cancel` | Cancel a workflow and any running scan it owns. |
| 39 | `emergency_stop` | Activate emergency stop and cancel every running scan. Clearing the stop is intentionally CLI-only: `wirefox emergency-stop --clear`. |
| 40 | `audit_list` | Read append-only audit records with redacted parameters. |

## Integration catalogue

All **103** integration keys, grouped by module. `manual` means the tool is listed for inventory but is never executed.

### `active_recon`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `dnsx` | dnsx | cli | template | `dns_lookup` |
| `httpx` | httpx | cli | tested | `http_probe` |
| `masscan` | Masscan | cli | template | `port_scan` |
| `naabu` | Naabu | cli | template | `port_scan` |
| `nmap` | Nmap | cli | tested | `host_discovery`, `port_scan`, `service_detection`, `vulnerability_scan` |
| `rustscan` | RustScan | cli | template | `port_scan` |

### `ad`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `bloodhound` | BloodHound | manual | manual | `ad_collection` |
| `certipy` | Certipy | manual | manual | `adcs_abuse` |
| `impacket` | Impacket | manual | manual | `ad_collection` |
| `mimikatz` | Mimikatz | manual | manual | `credential_access` |
| `netexec` | NetExec | manual | manual | `ad_collection` |
| `responder` | Responder | manual | manual | `credential_capture` |
| `rubeus` | Rubeus | manual | manual | `kerberos_abuse` |

### `cloud`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `cloudfox` | CloudFox | manual | manual | `cloud_enumeration` |
| `kube_bench` | kube-bench | cli | template | `benchmark_scan` |
| `pacu` | Pacu | manual | manual | `cloud_exploitation` |
| `prowler` | Prowler | cli | template | `cloud_posture_scan` |
| `scoutsuite` | ScoutSuite | manual | manual | `cloud_posture_scan` |

### `code`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `dependency_track` | Dependency-Track | api | template | `vulnerability_lookup` |
| `gitleaks` | Gitleaks | cli | template | `secret_scan` |
| `semgrep` | Semgrep | cli | template | `sast_scan` |
| `sonarqube` | SonarQube | api | template | `issue_search` |
| `trivy` | Trivy | cli | template | `filesystem_scan`, `image_scan` |

### `credentials`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `hashcat` | Hashcat | manual | manual | `password_cracking` |
| `hydra` | Hydra | manual | manual | `password_spray` |
| `john` | John the Ripper | manual | manual | `password_cracking` |
| `kerbrute` | Kerbrute | manual | manual | `password_spray` |
| `medusa` | Medusa | manual | manual | `password_spray` |

### `dast`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `acunetix` | Acunetix | manual | manual | `dast_scan` |
| `burp_enterprise` | Burp Suite Enterprise | manual | manual | `dast_scan` |
| `burp_suite` | Burp Suite MCP | mcp | template | `burp_capabilities`, `burp_health_check`, `proxy_history_search`, `proxy_history_read`, `websocket_history_search`, `http_request`, `repeater_create`, `encoding_transform` |
| `invicti` | Invicti | manual | manual | `dast_scan` |
| `nessus` | Tenable Nessus | manual | manual | `vuln_scan` |
| `openvas` | OpenVAS / Greenbone | manual | manual | `vuln_scan` |
| `qualys` | Qualys VMDR | manual | manual | `vuln_scan` |
| `rapid7_insightvm` | Rapid7 InsightVM | manual | manual | `vuln_scan` |
| `zap` | OWASP ZAP | api | template | `spider`, `active_scan`, `alerts` |

### `dns`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `dns` | DNS Resolver | library | tested | `dns_lookup`, `reverse_lookup` |

### `exploitation`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `beef` | BeEF | manual | manual | `browser_hook` |
| `cobalt_strike` | Cobalt Strike | manual | manual | `exploitation` |
| `commix` | Commix | manual | manual | `command_injection` |
| `empire` | PowerShell Empire | manual | manual | `exploitation` |
| `metasploit` | Metasploit Framework | manual | manual | `exploitation` |
| `sliver` | Sliver | manual | manual | `exploitation` |
| `sqlmap` | sqlmap | manual | manual | `sql_injection` |
| `ysoserial` | ysoserial | manual | manual | `deserialization_payload` |

### `intel`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `cisa_kev` | CISA KEV | api | tested | `kev_check` |
| `epss` | FIRST EPSS | api | tested | `epss_lookup` |
| `nvd` | NIST NVD | api | tested | `cve_lookup`, `cve_search` |
| `searchsploit` | SearchSploit | cli | template | `exploit_search` |
| `vulners` | Vulners | manual | manual | `exploit_search` |

### `inventory`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `netbox` | NetBox | api | template | `asset_lookup` |

### `mobile`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `apktool` | Apktool | manual | manual | `apk_decode` |
| `frida` | Frida | manual | manual | `mobile_instrumentation` |
| `jadx` | JADX | manual | manual | `apk_decompile` |
| `mobsf` | MobSF | manual | manual | `mobile_scan` |
| `objection` | Objection | manual | manual | `mobile_instrumentation` |

### `network`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `bettercap` | BetterCAP | manual | manual | `network_mitm` |
| `tshark` | TShark | manual | manual | `traffic_capture` |

### `osint`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `maltego` | Maltego | manual | manual | `osint_graph` |
| `recon_ng` | Recon-ng | manual | manual | `osint_collection` |
| `spiderfoot` | SpiderFoot | manual | manual | `osint_collection` |

### `passive_recon`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `alienvault_otx` | AlienVault OTX | api | template | `passive_dns` |
| `amass` | OWASP Amass | cli | template | `subdomain_discovery` |
| `censys` | Censys | api | template | `host_search` |
| `commoncrawl` | Common Crawl | api | template | `historical_urls` |
| `crtsh` | crt.sh | api | template | `certificate_search` |
| `fofa` | FOFA | api | template | `host_search` |
| `gau` | gau | cli | template | `historical_urls` |
| `github` | GitHub Code Search | api | template | `code_search` |
| `greynoise` | GreyNoise | api | template | `ip_context` |
| `hibp` | Have I Been Pwned | api | template | `breach_lookup` |
| `maigret` | Maigret | cli | template | `username_footprint` |
| `securitytrails` | SecurityTrails | api | template | `subdomain_discovery`, `dns_history`, `domain_info` |
| `sherlock` | Sherlock | cli | template | `username_footprint` |
| `shodan` | Shodan | api | template | `domain_intel`, `host_lookup` |
| `subfinder` | Subfinder | cli | template | `subdomain_discovery` |
| `theharvester` | theHarvester | cli | template | `osint_collection` |
| `urlscan` | URLScan.io | api | template | `search` |
| `virustotal` | VirusTotal | api | template | `domain_intel`, `ip_intel` |
| `wayback` | Wayback Machine CDX | api | template | `historical_urls` |
| `waybackurls` | waybackurls | cli | template | `historical_urls` |
| `whois` | WHOIS | cli | template | `whois_lookup` |
| `zoomeye` | ZoomEye | api | template | `host_search` |

### `phishing`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `evilginx` | Evilginx | manual | manual | `phishing_campaign` |
| `gophish` | GoPhish | manual | manual | `phishing_campaign` |

### `pivoting`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `chisel` | Chisel | manual | manual | `tunnel` |
| `ligolo_ng` | Ligolo-ng | manual | manual | `tunnel` |
| `proxychains` | ProxyChains | manual | manual | `tunnel` |
| `sshuttle` | sshuttle | manual | manual | `tunnel` |

### `vuln_management`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `defectdojo` | DefectDojo | manual | manual | `finding_import` |

### `vulnerability`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `nikto` | Nikto | cli | template | `web_server_scan` |
| `nuclei` | Nuclei | cli | template | `vulnerability_scan` |
| `wpscan` | WPScan | cli | template | `wordpress_scan` |

### `web`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `ffuf` | ffuf | cli | template | `directory_fuzz` |
| `katana` | Katana | cli | template | `crawl` |
| `testssl` | testssl.sh | cli | template | `tls_assessment` |
| `wafw00f` | Wafw00f | cli | template | `waf_detect` |
| `whatweb` | WhatWeb | cli | template | `fingerprint` |

### `wireless`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `aircrack_ng` | Aircrack-ng | manual | manual | `wireless_attack` |
| `kismet` | Kismet | manual | manual | `wireless_collection` |
| `reaver` | Reaver | manual | manual | `wireless_attack` |
| `wifite` | Wifite | manual | manual | `wireless_attack` |

## Alphabetical integration names

| # | Name | Key | Mode |
| ---: | --- | --- | --- |
| 1 | Acunetix | `acunetix` | manual |
| 2 | Aircrack-ng | `aircrack_ng` | manual |
| 3 | AlienVault OTX | `alienvault_otx` | api |
| 4 | Apktool | `apktool` | manual |
| 5 | BeEF | `beef` | manual |
| 6 | BetterCAP | `bettercap` | manual |
| 7 | BloodHound | `bloodhound` | manual |
| 8 | Burp Suite Enterprise | `burp_enterprise` | manual |
| 9 | Burp Suite MCP | `burp_suite` | mcp |
| 10 | Censys | `censys` | api |
| 11 | Certipy | `certipy` | manual |
| 12 | Chisel | `chisel` | manual |
| 13 | CISA KEV | `cisa_kev` | api |
| 14 | CloudFox | `cloudfox` | manual |
| 15 | Cobalt Strike | `cobalt_strike` | manual |
| 16 | Commix | `commix` | manual |
| 17 | Common Crawl | `commoncrawl` | api |
| 18 | crt.sh | `crtsh` | api |
| 19 | DefectDojo | `defectdojo` | manual |
| 20 | Dependency-Track | `dependency_track` | api |
| 21 | DNS Resolver | `dns` | library |
| 22 | dnsx | `dnsx` | cli |
| 23 | Evilginx | `evilginx` | manual |
| 24 | ffuf | `ffuf` | cli |
| 25 | FIRST EPSS | `epss` | api |
| 26 | FOFA | `fofa` | api |
| 27 | Frida | `frida` | manual |
| 28 | gau | `gau` | cli |
| 29 | GitHub Code Search | `github` | api |
| 30 | Gitleaks | `gitleaks` | cli |
| 31 | GoPhish | `gophish` | manual |
| 32 | GreyNoise | `greynoise` | api |
| 33 | Hashcat | `hashcat` | manual |
| 34 | Have I Been Pwned | `hibp` | api |
| 35 | httpx | `httpx` | cli |
| 36 | Hydra | `hydra` | manual |
| 37 | Impacket | `impacket` | manual |
| 38 | Invicti | `invicti` | manual |
| 39 | JADX | `jadx` | manual |
| 40 | John the Ripper | `john` | manual |
| 41 | Katana | `katana` | cli |
| 42 | Kerbrute | `kerbrute` | manual |
| 43 | Kismet | `kismet` | manual |
| 44 | kube-bench | `kube_bench` | cli |
| 45 | Ligolo-ng | `ligolo_ng` | manual |
| 46 | Maigret | `maigret` | cli |
| 47 | Maltego | `maltego` | manual |
| 48 | Masscan | `masscan` | cli |
| 49 | Medusa | `medusa` | manual |
| 50 | Metasploit Framework | `metasploit` | manual |
| 51 | Mimikatz | `mimikatz` | manual |
| 52 | MobSF | `mobsf` | manual |
| 53 | Naabu | `naabu` | cli |
| 54 | NetBox | `netbox` | api |
| 55 | NetExec | `netexec` | manual |
| 56 | Nikto | `nikto` | cli |
| 57 | NIST NVD | `nvd` | api |
| 58 | Nmap | `nmap` | cli |
| 59 | Nuclei | `nuclei` | cli |
| 60 | Objection | `objection` | manual |
| 61 | OpenVAS / Greenbone | `openvas` | manual |
| 62 | OWASP Amass | `amass` | cli |
| 63 | OWASP ZAP | `zap` | api |
| 64 | Pacu | `pacu` | manual |
| 65 | PowerShell Empire | `empire` | manual |
| 66 | Prowler | `prowler` | cli |
| 67 | ProxyChains | `proxychains` | manual |
| 68 | Qualys VMDR | `qualys` | manual |
| 69 | Rapid7 InsightVM | `rapid7_insightvm` | manual |
| 70 | Reaver | `reaver` | manual |
| 71 | Recon-ng | `recon_ng` | manual |
| 72 | Responder | `responder` | manual |
| 73 | Rubeus | `rubeus` | manual |
| 74 | RustScan | `rustscan` | cli |
| 75 | ScoutSuite | `scoutsuite` | manual |
| 76 | SearchSploit | `searchsploit` | cli |
| 77 | SecurityTrails | `securitytrails` | api |
| 78 | Semgrep | `semgrep` | cli |
| 79 | Sherlock | `sherlock` | cli |
| 80 | Shodan | `shodan` | api |
| 81 | Sliver | `sliver` | manual |
| 82 | SonarQube | `sonarqube` | api |
| 83 | SpiderFoot | `spiderfoot` | manual |
| 84 | sqlmap | `sqlmap` | manual |
| 85 | sshuttle | `sshuttle` | manual |
| 86 | Subfinder | `subfinder` | cli |
| 87 | Tenable Nessus | `nessus` | manual |
| 88 | testssl.sh | `testssl` | cli |
| 89 | theHarvester | `theharvester` | cli |
| 90 | Trivy | `trivy` | cli |
| 91 | TShark | `tshark` | manual |
| 92 | URLScan.io | `urlscan` | api |
| 93 | VirusTotal | `virustotal` | api |
| 94 | Vulners | `vulners` | manual |
| 95 | Wafw00f | `wafw00f` | cli |
| 96 | Wayback Machine CDX | `wayback` | api |
| 97 | waybackurls | `waybackurls` | cli |
| 98 | WhatWeb | `whatweb` | cli |
| 99 | WHOIS | `whois` | cli |
| 100 | Wifite | `wifite` | manual |
| 101 | WPScan | `wpscan` | cli |
| 102 | ysoserial | `ysoserial` | manual |
| 103 | ZoomEye | `zoomeye` | api |

## Operation names

Every operation is scoped to its integration. Use the integration key plus the operation name in `run_integration`.

### `dnsx` — dnsx

- `dns_lookup` — active; targets: domain

### `httpx` — httpx

- `http_probe` — active; targets: domain, url, ip

### `masscan` — Masscan

- `port_scan` — active; targets: ip, cidr

### `naabu` — Naabu

- `port_scan` — active; targets: domain, ip, cidr

### `nmap` — Nmap

- `host_discovery` — active; targets: domain, ip, cidr
- `port_scan` — active; targets: domain, ip, cidr
- `service_detection` — active; targets: domain, ip, cidr
- `vulnerability_scan` — intrusive, requires approval; targets: domain, ip, cidr

### `rustscan` — RustScan

- `port_scan` — active; targets: domain, ip

### `bloodhound` — BloodHound

- `ad_collection` — sensitive, requires approval; targets: domain, url, ip, cidr

### `certipy` — Certipy

- `adcs_abuse` — sensitive, requires approval; targets: domain, url, ip, cidr

### `impacket` — Impacket

- `ad_collection` — sensitive, requires approval; targets: domain, url, ip, cidr

### `mimikatz` — Mimikatz

- `credential_access` — sensitive, requires approval; targets: domain, url, ip, cidr

### `netexec` — NetExec

- `ad_collection` — sensitive, requires approval; targets: domain, url, ip, cidr

### `responder` — Responder

- `credential_capture` — sensitive, requires approval; targets: domain, url, ip, cidr

### `rubeus` — Rubeus

- `kerberos_abuse` — sensitive, requires approval; targets: domain, url, ip, cidr

### `cloudfox` — CloudFox

- `cloud_enumeration` — sensitive, requires approval; targets: account, other

### `kube_bench` — kube-bench

- `benchmark_scan` — sensitive, requires approval; targets: other

### `pacu` — Pacu

- `cloud_exploitation` — intrusive, requires approval; targets: account, other

### `prowler` — Prowler

- `cloud_posture_scan` — sensitive, requires approval; targets: account

### `scoutsuite` — ScoutSuite

- `cloud_posture_scan` — sensitive, requires approval; targets: account, other

### `dependency_track` — Dependency-Track

- `vulnerability_lookup` — passive; targets: other

### `gitleaks` — Gitleaks

- `secret_scan` — passive; targets: path

### `semgrep` — Semgrep

- `sast_scan` — passive; targets: path

### `sonarqube` — SonarQube

- `issue_search` — passive; targets: other

### `trivy` — Trivy

- `filesystem_scan` — active; targets: path
- `image_scan` — active; targets: image

### `hashcat` — Hashcat

- `password_cracking` — sensitive, requires approval; targets: domain, url, ip, cidr

### `hydra` — Hydra

- `password_spray` — intrusive, requires approval; targets: domain, url, ip, cidr

### `john` — John the Ripper

- `password_cracking` — sensitive, requires approval; targets: domain, url, ip, cidr

### `kerbrute` — Kerbrute

- `password_spray` — intrusive, requires approval; targets: domain, url, ip, cidr

### `medusa` — Medusa

- `password_spray` — intrusive, requires approval; targets: domain, url, ip, cidr

### `acunetix` — Acunetix

- `dast_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `burp_enterprise` — Burp Suite Enterprise

- `dast_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `burp_suite` — Burp Suite MCP

- `burp_capabilities` — passive; targets: other
- `burp_health_check` — passive; targets: other
- `proxy_history_search` — passive; targets: other
- `proxy_history_read` — passive; targets: other
- `websocket_history_search` — passive; targets: url, domain
- `http_request` — intrusive, requires approval; targets: url
- `repeater_create` — active; targets: url
- `encoding_transform` — passive; targets: other

### `invicti` — Invicti

- `dast_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `nessus` — Tenable Nessus

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `openvas` — OpenVAS / Greenbone

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `qualys` — Qualys VMDR

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `rapid7_insightvm` — Rapid7 InsightVM

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `zap` — OWASP ZAP

- `spider` — active; targets: url, domain
- `active_scan` — intrusive, requires approval; targets: url, domain
- `alerts` — passive; targets: url, domain

### `dns` — DNS Resolver

- `dns_lookup` — active; targets: domain
- `reverse_lookup` — active; targets: ip

### `beef` — BeEF

- `browser_hook` — intrusive, requires approval; targets: domain, url, ip, cidr

### `cobalt_strike` — Cobalt Strike

- `exploitation` — intrusive, requires approval; targets: domain, url, ip, cidr

### `commix` — Commix

- `command_injection` — intrusive, requires approval; targets: domain, url, ip, cidr

### `empire` — PowerShell Empire

- `exploitation` — intrusive, requires approval; targets: domain, url, ip, cidr

### `metasploit` — Metasploit Framework

- `exploitation` — intrusive, requires approval; targets: domain, url, ip, cidr

### `sliver` — Sliver

- `exploitation` — intrusive, requires approval; targets: domain, url, ip, cidr

### `sqlmap` — sqlmap

- `sql_injection` — intrusive, requires approval; targets: domain, url, ip, cidr

### `ysoserial` — ysoserial

- `deserialization_payload` — intrusive, requires approval; targets: domain, url, ip, cidr

### `cisa_kev` — CISA KEV

- `kev_check` — passive; targets: other

### `epss` — FIRST EPSS

- `epss_lookup` — passive; targets: other

### `nvd` — NIST NVD

- `cve_lookup` — passive; targets: other
- `cve_search` — passive; targets: other

### `searchsploit` — SearchSploit

- `exploit_search` — passive; targets: other

### `vulners` — Vulners

- `exploit_search` — passive; targets: other, domain

### `netbox` — NetBox

- `asset_lookup` — passive; targets: domain, ip

### `apktool` — Apktool

- `apk_decode` — sensitive, requires approval; targets: path

### `frida` — Frida

- `mobile_instrumentation` — sensitive, requires approval; targets: other, path

### `jadx` — JADX

- `apk_decompile` — sensitive, requires approval; targets: path

### `mobsf` — MobSF

- `mobile_scan` — sensitive, requires approval; targets: path, other

### `objection` — Objection

- `mobile_instrumentation` — sensitive, requires approval; targets: other, path

### `bettercap` — BetterCAP

- `network_mitm` — sensitive, requires approval; targets: domain, url, ip, cidr

### `tshark` — TShark

- `traffic_capture` — sensitive, requires approval; targets: ip, domain, other

### `maltego` — Maltego

- `osint_graph` — passive; targets: domain, email, username, ip

### `recon_ng` — Recon-ng

- `osint_collection` — passive; targets: domain, ip, email

### `spiderfoot` — SpiderFoot

- `osint_collection` — passive; targets: domain, ip, email

### `alienvault_otx` — AlienVault OTX

- `passive_dns` — passive; targets: domain

### `amass` — OWASP Amass

- `subdomain_discovery` — passive; targets: domain

### `censys` — Censys

- `host_search` — passive; targets: domain, ip

### `commoncrawl` — Common Crawl

- `historical_urls` — passive; targets: domain

### `crtsh` — crt.sh

- `certificate_search` — passive; targets: domain

### `fofa` — FOFA

- `host_search` — passive; targets: domain

### `gau` — gau

- `historical_urls` — passive; targets: domain

### `github` — GitHub Code Search

- `code_search` — passive; targets: domain, other

### `greynoise` — GreyNoise

- `ip_context` — passive; targets: ip

### `hibp` — Have I Been Pwned

- `breach_lookup` — passive; targets: email

### `maigret` — Maigret

- `username_footprint` — passive; targets: username

### `securitytrails` — SecurityTrails

- `subdomain_discovery` — passive; targets: domain
- `dns_history` — passive; targets: domain
- `domain_info` — passive; targets: domain

### `sherlock` — Sherlock

- `username_footprint` — passive; targets: username

### `shodan` — Shodan

- `domain_intel` — passive; targets: domain, ip
- `host_lookup` — passive; targets: domain, ip

### `subfinder` — Subfinder

- `subdomain_discovery` — passive; targets: domain

### `theharvester` — theHarvester

- `osint_collection` — passive; targets: domain

### `urlscan` — URLScan.io

- `search` — passive; targets: domain, url

### `virustotal` — VirusTotal

- `domain_intel` — passive; targets: domain, ip
- `ip_intel` — passive; targets: domain, ip

### `wayback` — Wayback Machine CDX

- `historical_urls` — passive; targets: domain

### `waybackurls` — waybackurls

- `historical_urls` — passive; targets: domain

### `whois` — WHOIS

- `whois_lookup` — passive; targets: domain, ip

### `zoomeye` — ZoomEye

- `host_search` — passive; targets: domain, ip

### `evilginx` — Evilginx

- `phishing_campaign` — sensitive, requires approval; targets: account, domain, other

### `gophish` — GoPhish

- `phishing_campaign` — sensitive, requires approval; targets: account, domain, other

### `chisel` — Chisel

- `tunnel` — sensitive, requires approval; targets: domain, url, ip, cidr

### `ligolo_ng` — Ligolo-ng

- `tunnel` — sensitive, requires approval; targets: domain, url, ip, cidr

### `proxychains` — ProxyChains

- `tunnel` — sensitive, requires approval; targets: domain, url, ip, cidr

### `sshuttle` — sshuttle

- `tunnel` — sensitive, requires approval; targets: domain, url, ip, cidr

### `defectdojo` — DefectDojo

- `finding_import` — sensitive, requires approval; targets: other, domain

### `nikto` — Nikto

- `web_server_scan` — intrusive, requires approval; targets: url, domain

### `nuclei` — Nuclei

- `vulnerability_scan` — intrusive, requires approval; targets: url, domain, ip

### `wpscan` — WPScan

- `wordpress_scan` — intrusive, requires approval; targets: url, domain

### `ffuf` — ffuf

- `directory_fuzz` — intrusive, requires approval; targets: url, domain

### `katana` — Katana

- `crawl` — active; targets: url, domain

### `testssl` — testssl.sh

- `tls_assessment` — active; targets: domain, url

### `wafw00f` — Wafw00f

- `waf_detect` — active; targets: url, domain

### `whatweb` — WhatWeb

- `fingerprint` — active; targets: url, domain

### `aircrack_ng` — Aircrack-ng

- `wireless_attack` — sensitive, requires approval; targets: other

### `kismet` — Kismet

- `wireless_collection` — sensitive, requires approval; targets: other

### `reaver` — Reaver

- `wireless_attack` — intrusive, requires approval; targets: other

### `wifite` — Wifite

- `wireless_attack` — intrusive, requires approval; targets: other

## Notes

- MCP tool names are the callable names; integration keys are passed to `run_integration` as `tool`.
- Manual integrations return `MANUAL_HANDOFF` and are never executed by WireFox.
- `verification=template` means the adapter was written against documented interfaces but was not certified against a live service in this build environment.
- Counts are generated from the current registry and can change when adapters are added or removed.
