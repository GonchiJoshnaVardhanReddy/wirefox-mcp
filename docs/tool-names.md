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
| MCP tools exposed to the client | **41** |
| Integration entries | **186** |
| — Executable integrations | 123 |
| — Manual handoff integrations | 63 |
| Operations across all integrations | **240** |
| — Executable operations | 177 |
| — Manual operations | 63 |
| CLI integrations | 94 |
| API integrations | 26 |
| Library integrations | 1 |
| MCP integrations | 2 |
| Manual integrations | 63 |
| Verification: `tested` | 6 |
| Verification: `fixture_tested` | 75 |
| Verification: `template` | 42 |
| Verification: `manual` | 63 |
| Safety: `passive` | 61 |
| Safety: `active` | 25 |
| Safety: `sensitive` | 58 |
| Safety: `intrusive` | 42 |
| MCP resources | 7 |
| MCP resource templates | 1 |
| MCP prompts | 4 |
| Built-in workflows | 4 |

## MCP tools

These are the **41** tools the MCP client can call. Approval decisions are not tools.

| # | Tool | Purpose |
| ---: | --- | --- |
| 1 | `server_info` | Return WireFox version, governance posture and integration counts. |
| 2 | `health_check` | Check database, graph, emergency-stop state and integration readiness. |
| 3 | `governance_status` | Show the active governance controls without changing them. |
| 4 | `credentials_status` | Report which credential names are configured. Values are never returned. |
| 5 | `integrations_list` | List the integration catalogue with truthful readiness statuses. Filters: module (e.g. osint, dns, network, web, intel, code, cloud, dast), execution (cli, api, library, mcp, manual), safety (passive, active, intrusive, sensitive), status (READY, NOT_INSTALLED, API_KEY_REQUIRED, ...). |
| 6 | `integration_status` | Return readiness for one integration, including resolved path, version, compatibility and OS install guidance. |
| 7 | `integration_readiness` | Detect host OS/distro, discover existing binaries, validate API/MCP config, and plan missing installs without installing. |
| 8 | `integration_describe` | Describe an integration's operations, safety classes and approval requirements. |
| 9 | `run_integration` | Execute one integration operation inside authorized engagement scope. The pipeline validates scope, enforces approval for intrusive/sensitive operations, applies timeouts and rate limits, stores hash-verified evidence, normalizes results and writes an audit record. Manual-only integrations return an honest handoff failure instead of running. |
| 10 | `approval_request` | Create a pending approval for an intrusive or sensitive operation. This never approves anything. A human must run the returned CLI command. The approval is bound to the exact target and parameter set. |
| 11 | `approval_status` | Read one approval record. Approval decisions remain CLI-only. |
| 12 | `approvals_list` | List approval requests, optionally for one engagement. |
| 13 | `exploit_validation_plan` | Build a reviewable validation plan and, when executable, request approval. Manual-only tools produce a handoff plan with no approval because WireFox will never execute them. Executable tools produce a pending approval that only a human can grant. |
| 14 | `engagement_create` | Create an authorized engagement. Disabled by default for agents. Set WIREFOX_ALLOW_AGENT_SCOPE_CREATION=true only when the operator wants the model to create scopes. The CLI is the recommended path. |
| 15 | `engagement_list` | List authorized engagements. |
| 16 | `engagement_get` | Read one engagement plus record counts. |
| 17 | `engagement_close` | Close an engagement so no further operations are authorized. Disabled for agents unless WIREFOX_ALLOW_AGENT_SCOPE_CREATION is enabled, and always requires confirm=true. |
| 18 | `scope_check` | Evaluate whether a target and method are authorized, without executing. |
| 19 | `findings_list` | List normalized findings, optionally filtered by severity. |
| 20 | `finding_get` | Read one finding and verify any referenced evidence. |
| 21 | `scans_list` | List scan records for an engagement. |
| 22 | `scan_get` | Read one scan record. |
| 23 | `scan_cancel` | Cancel a running scan or workflow-owned process. |
| 24 | `assets_list` | List normalized assets for an engagement. |
| 25 | `asset_get` | Read one asset by its normalized key. |
| 26 | `relations_list` | List asset relationships discovered by scans. |
| 27 | `attack_paths` | Return graph-derived relationship paths from the Neo4j mirror. When Neo4j is not configured this reports that SQL is authoritative and returns an empty path list rather than inventing graph results. |
| 28 | `graph_topology` | Return the graph topology projection for an engagement. |
| 29 | `evidence_list` | List hash-verified evidence references. |
| 30 | `evidence_get` | Read evidence metadata and verify the stored hash. |
| 31 | `evidence_verify` | Recompute the SHA-256 of stored evidence and compare it with the record. |
| 32 | `report_generate` | Generate a Markdown or JSON report from persisted engagement data. |
| 33 | `reports_list` | List reports generated for an engagement. |
| 34 | `workflow_definitions` | List built-in workflow definitions and their steps. |
| 35 | `workflow_start` | Start a built-in workflow. Intrusive steps pause for human approval. |
| 36 | `workflow_status` | Read workflow progress, including pending approval IDs. |
| 37 | `workflow_list` | List workflows for an engagement. |
| 38 | `workflow_resume` | Resume a workflow waiting for an approval that a human already granted. |
| 39 | `workflow_cancel` | Cancel a workflow and any running scan it owns. |
| 40 | `emergency_stop` | Activate emergency stop and cancel every running scan. Clearing the stop is intentionally CLI-only: `wirefox emergency-stop --clear`. |
| 41 | `audit_list` | Read append-only audit records with redacted parameters. |

## MCP resources and templates

| # | URI or template | Name | Description |
| --- | --- | --- | --- |
| 1 | `wirefox://governance` (static) | `wirefox-governance` | Current scope, approval and emergency-stop posture. |
| 2 | `wirefox://integrations` (static) | `wirefox-integrations` | Declared capabilities, safety class, verification level and readiness. |
| 3 | `wirefox://environment` (static) | `wirefox-environment` | Detected OS/distro, container flags, package managers and binary search paths. |
| 4 | `wirefox://engagements` (static) | `wirefox-engagements` | Engagement scope summary. Secrets and credentials are never included. |
| 5 | `wirefox://docs/operating-rules` (static) | `wirefox-operating-rules` | Non-negotiable governance and safety rules. |
| 6 | `wirefox://docs/quickstart` (static) | `wirefox-quickstart` | Operator workflow from engagement creation to approved execution. |
| 7 | `wirefox://standards` (static) | `wirefox-standards` | OWASP WSTG, ASVS, API Top 10, CRS, CVSS and OpenAPI reference catalogs. |
| 8 | `wirefox://engagement/{engagement_id}/summary` (template) | `wirefox-engagement-summary` | Counts and latest findings for one engagement. |

## MCP prompts

| # | Prompt name | Arguments | Description |
| --- | --- | --- | --- |
| 1 | `authorized_assessment_plan` | `engagement_id`, `target`, `objective` | Build a scope-first assessment plan using WireFox tools. |
| 2 | `intrusive_validation_review` | `engagement_id`, `target`, `technique`, `tool`, `operation`, `params_json` | Prepare a human-reviewable plan for a potentially intrusive check. |
| 3 | `findings_triage` | `engagement_id`, `focus` | Triage persisted findings without inventing severity or confidence. |
| 4 | `client_report_outline` | `engagement_id`, `audience` | Create a report outline grounded in persisted engagement data. |

## Built-in workflows

| # | Workflow | Steps | Description |
| --- | --- | --- | --- |
| 1 | `passive_recon` | `subfinder.subdomain_discovery`, `crtsh.certificate_search`, `wayback.historical_urls`, `dns.dns_lookup`, `httpx.http_probe` | Passive subdomain, certificate, DNS and historical-URL collection. No intrusive steps; missing optional tools are skipped and reported. |
| 2 | `web_assessment` | `httpx.http_probe`, `katana.crawl`, `testssl.tls_assessment`, `nuclei.vulnerability_scan` | HTTP fingerprinting, crawling, TLS review and a Nuclei scan. The Nuclei step pauses for human approval before execution. |
| 3 | `web_content` | `httpx.http_probe`, `whatweb.fingerprint`, `ffuf.directory_fuzz` | HTTP probing, technology fingerprinting and bounded content discovery. Content discovery is intrusive and pauses for approval. |
| 4 | `sbom_supply_chain` | `syft.dir_sbom`, `grype.dir_scan`, `osv_scanner.dependency_scan`, `detect_secrets.secret_scan` | Generate a CycloneDX SBOM with Syft, verify its SHA-256 evidence, scan it with Grype, check dependencies with OSV-Scanner and scan for secrets. |

## Integration catalogue

All **186** integration keys, grouped by module. `manual` means the tool is listed for inventory but is never executed.

### `active_recon`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `dnsgen` | dnsgen | cli | fixture_tested | `subdomain_permutations` |
| `dnsrecon` | dnsrecon | cli | fixture_tested | `dns_enum` |
| `dnsx` | dnsx | cli | template | `dns_lookup` |
| `eyewitness` | EyeWitness | cli | fixture_tested | `screenshot` |
| `fierce` | Fierce | cli | fixture_tested | `dns_enum` |
| `gotator` | gotator | cli | fixture_tested | `subdomain_permutations` |
| `gowitness` | Gowitness | cli | fixture_tested | `screenshot` |
| `httpx` | httpx | cli | tested | `http_probe` |
| `masscan` | Masscan | cli | template | `port_scan` |
| `massdns` | MassDNS | cli | fixture_tested | `bulk_resolve` |
| `naabu` | Naabu | cli | template | `port_scan` |
| `nmap` | Nmap | cli | tested | `host_discovery`, `port_scan`, `service_detection`, `vulnerability_scan` |
| `rustscan` | RustScan | cli | template | `port_scan` |

### `ad`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `bloodhound` | BloodHound | manual | manual | `ad_collection` |
| `bloodhound_python` | bloodhound-python | cli | fixture_tested | `ad_collection` |
| `certipy` | Certipy | manual | manual | `adcs_abuse` |
| `enum4linux_ng` | enum4linux-ng | cli | fixture_tested | `smb_ldap_enum` |
| `impacket` | Impacket | manual | manual | `ad_collection` |
| `ldapsearch` | ldapsearch | cli | fixture_tested | `ldap_query` |
| `mimikatz` | Mimikatz | manual | manual | `credential_access` |
| `netexec` | NetExec | manual | manual | `ad_collection` |
| `pingcastle` | PingCastle | manual | manual | `ad_posture_audit` |
| `purple_knight` | Semperis Purple Knight | manual | manual | `ad_posture_audit` |
| `responder` | Responder | manual | manual | `credential_capture` |
| `rubeus` | Rubeus | manual | manual | `kerberos_abuse` |
| `sharphound` | SharpHound | cli | fixture_tested | `ad_collection` |
| `smbclient` | SMBClient | cli | fixture_tested | `share_list` |
| `smbmap` | SMBMap | cli | fixture_tested | `share_enum` |
| `sysinternals` | Microsoft Sysinternals Suite | manual | manual | `host_inspection` |

### `cloud`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `azurehound` | AzureHound | cli | fixture_tested | `azure_collect` |
| `cloudfox` | CloudFox | manual | manual | `cloud_enumeration` |
| `cloudmapper` | CloudMapper | manual | manual | `cloud_architecture_audit` |
| `cloudsplaining` | CloudSplaining | cli | fixture_tested | `iam_scan` |
| `gcpbucketbrute` | GCPBucketBrute | cli | fixture_tested | `bucket_enum` |
| `kube_bench` | kube-bench | cli | template | `benchmark_scan` |
| `kubescape` | Kubescape | cli | fixture_tested | `manifest_scan`, `cluster_scan` |
| `lynis` | Lynis | cli | fixture_tested | `host_audit` |
| `microburst` | MicroBurst | cli | fixture_tested | `azure_enum` |
| `pacu` | Pacu | manual | manual | `cloud_exploitation` |
| `prowler` | Prowler | cli | template | `cloud_posture_scan` |
| `roadtools` | ROADtools | cli | fixture_tested | `entra_gather` |
| `scoutsuite` | ScoutSuite | manual | manual | `cloud_posture_scan` |
| `steampipe` | Steampipe | cli | fixture_tested | `cloud_query`, `compliance_check` |

### `code`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `bandit` | Bandit | cli | fixture_tested | `sast_scan` |
| `brakeman` | Brakeman | cli | fixture_tested | `sast_scan` |
| `checkov` | Checkov | cli | fixture_tested | `iac_scan` |
| `codeql` | CodeQL | cli | fixture_tested | `sast_scan` |
| `dependency_check` | OWASP Dependency-Check | cli | fixture_tested | `dependency_scan` |
| `dependency_track` | Dependency-Track | api | template | `vulnerability_lookup` |
| `detect_secrets` | detect-secrets | cli | fixture_tested | `secret_scan` |
| `dockle` | Dockle | cli | fixture_tested | `image_audit` |
| `gitleaks` | Gitleaks | cli | template | `secret_scan` |
| `gosec` | Gosec | cli | fixture_tested | `sast_scan` |
| `grype` | Grype | cli | fixture_tested | `sbom_scan`, `dir_scan`, `image_scan` |
| `kics` | KICS | cli | fixture_tested | `iac_scan` |
| `openssf_scorecard` | OpenSSF Scorecard | cli | fixture_tested | `repo_scorecard`, `local_scorecard` |
| `osv_scanner` | OSV-Scanner | cli | fixture_tested | `dependency_scan`, `sbom_scan` |
| `semgrep` | Semgrep | cli | template | `sast_scan` |
| `sonarqube` | SonarQube | api | template | `issue_search` |
| `syft` | Syft | cli | fixture_tested | `dir_sbom`, `image_sbom` |
| `trivy` | Trivy | cli | template | `filesystem_scan`, `image_scan` |
| `trufflehog` | TruffleHog | cli | fixture_tested | `filesystem_scan`, `git_scan` |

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
| `burp_suite` | Burp Suite MCP | mcp | fixture_tested | `burp_capabilities`, `burp_health_check`, `proxy_history_search`, `proxy_history_read`, `websocket_history_search`, `http_request`, `repeater_create`, `encoding_transform` |
| `caido_mcp` | Caido MCP | mcp | fixture_tested | `caido_capabilities`, `caido_health_check`, `proxy_history_search`, `proxy_history_read`, `sitemap_list`, `findings_list`, `scope_list` |
| `interactsh` | interactsh | cli | fixture_tested | `oob_poll` |
| `invicti` | Invicti | manual | manual | `dast_scan` |
| `mitmproxy` | mitmproxy | cli | fixture_tested | `flow_inspect`, `traffic_observe` |
| `nessus` | Tenable Nessus | manual | manual | `vuln_scan` |
| `openvas` | OpenVAS / Greenbone | manual | manual | `vuln_scan` |
| `postman` | Postman CLI | cli | fixture_tested | `collection_run` |
| `qualys` | Qualys VMDR | manual | manual | `vuln_scan` |
| `rapid7_insightvm` | Rapid7 InsightVM | manual | manual | `vuln_scan` |
| `restler` | RESTler | cli | fixture_tested | `stateful_api_fuzz` |
| `schemathesis` | Schemathesis | cli | fixture_tested | `api_schema_test` |
| `zap` | OWASP ZAP | api | template | `spider`, `active_scan`, `alerts` |

### `dns`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `dns` | DNS Resolver | library | tested | `dns_lookup`, `reverse_lookup` |

### `exploit`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `routersploit` | RouterSploit | manual | manual | `embedded_exploitation` |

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
| `osv` | OSV API | api | fixture_tested | `package_query`, `vuln_lookup`, `batch_query` |
| `packetstorm` | Packet Storm Security | api | fixture_tested | `cve_search`, `advisory_search` |
| `searchsploit` | SearchSploit | cli | fixture_tested | `exploit_search`, `cve_search`, `exploit_metadata` |
| `vulners` | Vulners | manual | manual | `exploit_search` |

### `inventory`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `cartography` | Cartography | cli | fixture_tested | `graph_sync` |
| `netbox` | NetBox | api | template | `asset_lookup` |

### `mobile`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `adb` | Android Debug Bridge (ADB) | cli | fixture_tested | `device_info`, `packages_list`, `package_info` |
| `apktool` | Apktool | manual | manual | `apk_decode` |
| `drozer` | Drozer | cli | fixture_tested | `packages_list`, `package_info`, `attack_surface` |
| `frida` | Frida | manual | manual | `mobile_instrumentation` |
| `ghidra` | Ghidra (Headless) | cli | fixture_tested | `binary_analyze` |
| `jadx` | JADX | manual | manual | `apk_decompile` |
| `mobsf` | MobSF | manual | manual | `mobile_scan` |
| `objection` | Objection | manual | manual | `mobile_instrumentation` |

### `network`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `arp_scan` | arp-scan | cli | fixture_tested | `lan_discovery` |
| `bettercap` | BetterCAP | manual | manual | `network_mitm` |
| `ettercap` | Ettercap | manual | manual | `mitm_capture` |
| `netdiscover` | Netdiscover | cli | fixture_tested | `lan_discovery`, `passive_listen` |
| `snort` | Snort | cli | fixture_tested | `pcap_ids` |
| `suricata` | Suricata | cli | fixture_tested | `pcap_ids` |
| `tcpdump` | tcpdump | cli | fixture_tested | `pcap_inspect`, `live_capture` |
| `tshark` | TShark / Wireshark | cli | fixture_tested | `pcap_summary`, `pcap_protocols`, `pcap_dns_http`, `live_capture` |
| `zeek` | Zeek | cli | fixture_tested | `pcap_analyze` |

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
| `github` | GitHub Code Search & Advisories | api | fixture_tested | `code_search`, `advisory_search`, `advisory_lookup` |
| `greynoise` | GreyNoise | api | template | `ip_context` |
| `hibp` | Have I Been Pwned | api | template | `breach_lookup` |
| `maigret` | Maigret | cli | template | `username_footprint` |
| `paramspider` | ParamSpider | cli | fixture_tested | `param_discovery` |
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
| `dradis` | Dradis | api | fixture_tested | `project_issues_list`, `finding_sync` |
| `faraday` | Faraday | api | fixture_tested | `workspace_vulns_list`, `finding_sync` |

### `vulnerability`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `dalfox` | Dalfox | cli | fixture_tested | `xss_scan` |
| `nikto` | Nikto | cli | template | `web_server_scan` |
| `nuclei` | Nuclei | cli | template | `vulnerability_scan` |
| `wpscan` | WPScan | cli | template | `wordpress_scan` |

### `web`

| Key | Name | Mode | Verification | Operations |
| --- | --- | --- | --- | --- |
| `arjun` | Arjun | cli | fixture_tested | `param_discovery` |
| `autorize` | Autorize | manual | manual | `authz_replay` |
| `dirsearch` | Dirsearch | cli | fixture_tested | `content_discovery` |
| `feroxbuster` | Feroxbuster | cli | fixture_tested | `content_discovery` |
| `ffuf` | ffuf | cli | template | `directory_fuzz` |
| `gobuster` | Gobuster | cli | fixture_tested | `dir_enum`, `dns_enum`, `vhost_enum` |
| `gospider` | GoSpider | cli | fixture_tested | `crawl` |
| `graphqlmap` | GraphQLmap | manual | manual | `graphql_audit` |
| `hakrawler` | hakrawler | cli | fixture_tested | `crawl` |
| `http_request_smuggler` | HTTP Request Smuggler | manual | manual | `smuggling_test` |
| `inql` | InQL | manual | manual | `graphql_audit` |
| `jwt_tool` | JWT Tool | cli | fixture_tested | `jwt_audit` |
| `katana` | Katana | cli | template | `crawl` |
| `kiterunner` | Kiterunner | cli | fixture_tested | `api_route_discovery` |
| `linkfinder` | LinkFinder | cli | fixture_tested | `js_endpoints` |
| `param_miner` | Param Miner | manual | manual | `param_discovery` |
| `secretfinder` | SecretFinder | cli | fixture_tested | `js_secret_scan` |
| `sslyze` | SSLyze | cli | fixture_tested | `tls_assessment` |
| `subjs` | subjs | cli | fixture_tested | `js_discovery` |
| `testssl` | testssl.sh | cli | template | `tls_assessment` |
| `wafw00f` | Wafw00f | cli | template | `waf_detect` |
| `wappalyzer` | Wappalyzer | api | fixture_tested | `tech_detect` |
| `whatweb` | WhatWeb | cli | template | `fingerprint` |
| `xnlinkfinder` | xnLinkFinder | cli | fixture_tested | `js_endpoints` |
| `xsstrike` | XSStrike | manual | manual | `xss_fuzzing` |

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
| 4 | Android Debug Bridge (ADB) | `adb` | cli |
| 5 | Apktool | `apktool` | manual |
| 6 | Arjun | `arjun` | cli |
| 7 | arp-scan | `arp_scan` | cli |
| 8 | Autorize | `autorize` | manual |
| 9 | AzureHound | `azurehound` | cli |
| 10 | Bandit | `bandit` | cli |
| 11 | BeEF | `beef` | manual |
| 12 | BetterCAP | `bettercap` | manual |
| 13 | BloodHound | `bloodhound` | manual |
| 14 | bloodhound-python | `bloodhound_python` | cli |
| 15 | Brakeman | `brakeman` | cli |
| 16 | Burp Suite Enterprise | `burp_enterprise` | manual |
| 17 | Burp Suite MCP | `burp_suite` | mcp |
| 18 | Caido MCP | `caido_mcp` | mcp |
| 19 | Cartography | `cartography` | cli |
| 20 | Censys | `censys` | api |
| 21 | Certipy | `certipy` | manual |
| 22 | Checkov | `checkov` | cli |
| 23 | Chisel | `chisel` | manual |
| 24 | CISA KEV | `cisa_kev` | api |
| 25 | CloudFox | `cloudfox` | manual |
| 26 | CloudMapper | `cloudmapper` | manual |
| 27 | CloudSplaining | `cloudsplaining` | cli |
| 28 | Cobalt Strike | `cobalt_strike` | manual |
| 29 | CodeQL | `codeql` | cli |
| 30 | Commix | `commix` | manual |
| 31 | Common Crawl | `commoncrawl` | api |
| 32 | crt.sh | `crtsh` | api |
| 33 | Dalfox | `dalfox` | cli |
| 34 | DefectDojo | `defectdojo` | manual |
| 35 | Dependency-Track | `dependency_track` | api |
| 36 | detect-secrets | `detect_secrets` | cli |
| 37 | Dirsearch | `dirsearch` | cli |
| 38 | DNS Resolver | `dns` | library |
| 39 | dnsgen | `dnsgen` | cli |
| 40 | dnsrecon | `dnsrecon` | cli |
| 41 | dnsx | `dnsx` | cli |
| 42 | Dockle | `dockle` | cli |
| 43 | Dradis | `dradis` | api |
| 44 | Drozer | `drozer` | cli |
| 45 | enum4linux-ng | `enum4linux_ng` | cli |
| 46 | Ettercap | `ettercap` | manual |
| 47 | Evilginx | `evilginx` | manual |
| 48 | EyeWitness | `eyewitness` | cli |
| 49 | Faraday | `faraday` | api |
| 50 | Feroxbuster | `feroxbuster` | cli |
| 51 | ffuf | `ffuf` | cli |
| 52 | Fierce | `fierce` | cli |
| 53 | FIRST EPSS | `epss` | api |
| 54 | FOFA | `fofa` | api |
| 55 | Frida | `frida` | manual |
| 56 | gau | `gau` | cli |
| 57 | GCPBucketBrute | `gcpbucketbrute` | cli |
| 58 | Ghidra (Headless) | `ghidra` | cli |
| 59 | GitHub Code Search & Advisories | `github` | api |
| 60 | Gitleaks | `gitleaks` | cli |
| 61 | Gobuster | `gobuster` | cli |
| 62 | GoPhish | `gophish` | manual |
| 63 | Gosec | `gosec` | cli |
| 64 | GoSpider | `gospider` | cli |
| 65 | gotator | `gotator` | cli |
| 66 | Gowitness | `gowitness` | cli |
| 67 | GraphQLmap | `graphqlmap` | manual |
| 68 | GreyNoise | `greynoise` | api |
| 69 | Grype | `grype` | cli |
| 70 | hakrawler | `hakrawler` | cli |
| 71 | Hashcat | `hashcat` | manual |
| 72 | Have I Been Pwned | `hibp` | api |
| 73 | HTTP Request Smuggler | `http_request_smuggler` | manual |
| 74 | httpx | `httpx` | cli |
| 75 | Hydra | `hydra` | manual |
| 76 | Impacket | `impacket` | manual |
| 77 | InQL | `inql` | manual |
| 78 | interactsh | `interactsh` | cli |
| 79 | Invicti | `invicti` | manual |
| 80 | JADX | `jadx` | manual |
| 81 | John the Ripper | `john` | manual |
| 82 | JWT Tool | `jwt_tool` | cli |
| 83 | Katana | `katana` | cli |
| 84 | Kerbrute | `kerbrute` | manual |
| 85 | KICS | `kics` | cli |
| 86 | Kismet | `kismet` | manual |
| 87 | Kiterunner | `kiterunner` | cli |
| 88 | kube-bench | `kube_bench` | cli |
| 89 | Kubescape | `kubescape` | cli |
| 90 | ldapsearch | `ldapsearch` | cli |
| 91 | Ligolo-ng | `ligolo_ng` | manual |
| 92 | LinkFinder | `linkfinder` | cli |
| 93 | Lynis | `lynis` | cli |
| 94 | Maigret | `maigret` | cli |
| 95 | Maltego | `maltego` | manual |
| 96 | Masscan | `masscan` | cli |
| 97 | MassDNS | `massdns` | cli |
| 98 | Medusa | `medusa` | manual |
| 99 | Metasploit Framework | `metasploit` | manual |
| 100 | MicroBurst | `microburst` | cli |
| 101 | Microsoft Sysinternals Suite | `sysinternals` | manual |
| 102 | Mimikatz | `mimikatz` | manual |
| 103 | mitmproxy | `mitmproxy` | cli |
| 104 | MobSF | `mobsf` | manual |
| 105 | Naabu | `naabu` | cli |
| 106 | NetBox | `netbox` | api |
| 107 | Netdiscover | `netdiscover` | cli |
| 108 | NetExec | `netexec` | manual |
| 109 | Nikto | `nikto` | cli |
| 110 | NIST NVD | `nvd` | api |
| 111 | Nmap | `nmap` | cli |
| 112 | Nuclei | `nuclei` | cli |
| 113 | Objection | `objection` | manual |
| 114 | OpenSSF Scorecard | `openssf_scorecard` | cli |
| 115 | OpenVAS / Greenbone | `openvas` | manual |
| 116 | OSV API | `osv` | api |
| 117 | OSV-Scanner | `osv_scanner` | cli |
| 118 | OWASP Amass | `amass` | cli |
| 119 | OWASP Dependency-Check | `dependency_check` | cli |
| 120 | OWASP ZAP | `zap` | api |
| 121 | Packet Storm Security | `packetstorm` | api |
| 122 | Pacu | `pacu` | manual |
| 123 | Param Miner | `param_miner` | manual |
| 124 | ParamSpider | `paramspider` | cli |
| 125 | PingCastle | `pingcastle` | manual |
| 126 | Postman CLI | `postman` | cli |
| 127 | PowerShell Empire | `empire` | manual |
| 128 | Prowler | `prowler` | cli |
| 129 | ProxyChains | `proxychains` | manual |
| 130 | Qualys VMDR | `qualys` | manual |
| 131 | Rapid7 InsightVM | `rapid7_insightvm` | manual |
| 132 | Reaver | `reaver` | manual |
| 133 | Recon-ng | `recon_ng` | manual |
| 134 | Responder | `responder` | manual |
| 135 | RESTler | `restler` | cli |
| 136 | ROADtools | `roadtools` | cli |
| 137 | RouterSploit | `routersploit` | manual |
| 138 | Rubeus | `rubeus` | manual |
| 139 | RustScan | `rustscan` | cli |
| 140 | Schemathesis | `schemathesis` | cli |
| 141 | ScoutSuite | `scoutsuite` | manual |
| 142 | SearchSploit | `searchsploit` | cli |
| 143 | SecretFinder | `secretfinder` | cli |
| 144 | SecurityTrails | `securitytrails` | api |
| 145 | Semgrep | `semgrep` | cli |
| 146 | Semperis Purple Knight | `purple_knight` | manual |
| 147 | SharpHound | `sharphound` | cli |
| 148 | Sherlock | `sherlock` | cli |
| 149 | Shodan | `shodan` | api |
| 150 | Sliver | `sliver` | manual |
| 151 | SMBClient | `smbclient` | cli |
| 152 | SMBMap | `smbmap` | cli |
| 153 | Snort | `snort` | cli |
| 154 | SonarQube | `sonarqube` | api |
| 155 | SpiderFoot | `spiderfoot` | manual |
| 156 | sqlmap | `sqlmap` | manual |
| 157 | sshuttle | `sshuttle` | manual |
| 158 | SSLyze | `sslyze` | cli |
| 159 | Steampipe | `steampipe` | cli |
| 160 | Subfinder | `subfinder` | cli |
| 161 | subjs | `subjs` | cli |
| 162 | Suricata | `suricata` | cli |
| 163 | Syft | `syft` | cli |
| 164 | tcpdump | `tcpdump` | cli |
| 165 | Tenable Nessus | `nessus` | manual |
| 166 | testssl.sh | `testssl` | cli |
| 167 | theHarvester | `theharvester` | cli |
| 168 | Trivy | `trivy` | cli |
| 169 | TruffleHog | `trufflehog` | cli |
| 170 | TShark / Wireshark | `tshark` | cli |
| 171 | URLScan.io | `urlscan` | api |
| 172 | VirusTotal | `virustotal` | api |
| 173 | Vulners | `vulners` | manual |
| 174 | Wafw00f | `wafw00f` | cli |
| 175 | Wappalyzer | `wappalyzer` | api |
| 176 | Wayback Machine CDX | `wayback` | api |
| 177 | waybackurls | `waybackurls` | cli |
| 178 | WhatWeb | `whatweb` | cli |
| 179 | WHOIS | `whois` | cli |
| 180 | Wifite | `wifite` | manual |
| 181 | WPScan | `wpscan` | cli |
| 182 | xnLinkFinder | `xnlinkfinder` | cli |
| 183 | XSStrike | `xsstrike` | manual |
| 184 | ysoserial | `ysoserial` | manual |
| 185 | Zeek | `zeek` | cli |
| 186 | ZoomEye | `zoomeye` | api |

## Operation names

Every operation is scoped to its integration. Use the integration key plus the operation name in `run_integration`.

### `dnsgen` — dnsgen

- `subdomain_permutations` — passive; targets: domain

### `dnsrecon` — dnsrecon

- `dns_enum` — active; targets: domain

### `dnsx` — dnsx

- `dns_lookup` — active; targets: domain

### `eyewitness` — EyeWitness

- `screenshot` — active; targets: url, domain

### `fierce` — Fierce

- `dns_enum` — active; targets: domain

### `gotator` — gotator

- `subdomain_permutations` — passive; targets: domain

### `gowitness` — Gowitness

- `screenshot` — active; targets: url, domain

### `httpx` — httpx

- `http_probe` — active; targets: domain, url, ip

### `masscan` — Masscan

- `port_scan` — active; targets: ip, cidr

### `massdns` — MassDNS

- `bulk_resolve` — active; targets: domain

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

### `bloodhound_python` — bloodhound-python

- `ad_collection` — sensitive, requires approval; targets: ad_domain

### `certipy` — Certipy

- `adcs_abuse` — sensitive, requires approval; targets: domain, url, ip, cidr

### `enum4linux_ng` — enum4linux-ng

- `smb_ldap_enum` — sensitive, requires approval; targets: ip, domain

### `impacket` — Impacket

- `ad_collection` — sensitive, requires approval; targets: domain, url, ip, cidr

### `ldapsearch` — ldapsearch

- `ldap_query` — sensitive, requires approval; targets: ip, domain, ad_domain

### `mimikatz` — Mimikatz

- `credential_access` — sensitive, requires approval; targets: domain, url, ip, cidr

### `netexec` — NetExec

- `ad_collection` — sensitive, requires approval; targets: domain, url, ip, cidr

### `pingcastle` — PingCastle

- `ad_posture_audit` — sensitive, requires approval; targets: ad_domain, domain, other

### `purple_knight` — Semperis Purple Knight

- `ad_posture_audit` — passive; targets: ad_domain, domain, other

### `responder` — Responder

- `credential_capture` — sensitive, requires approval; targets: domain, url, ip, cidr

### `rubeus` — Rubeus

- `kerberos_abuse` — sensitive, requires approval; targets: domain, url, ip, cidr

### `sharphound` — SharpHound

- `ad_collection` — sensitive, requires approval; targets: ad_domain

### `smbclient` — SMBClient

- `share_list` — sensitive, requires approval; targets: ip, domain

### `smbmap` — SMBMap

- `share_enum` — sensitive, requires approval; targets: ip, domain

### `sysinternals` — Microsoft Sysinternals Suite

- `host_inspection` — sensitive, requires approval; targets: other, path

### `azurehound` — AzureHound

- `azure_collect` — sensitive, requires approval; targets: cloud_tenant, account

### `cloudfox` — CloudFox

- `cloud_enumeration` — sensitive, requires approval; targets: account, other

### `cloudmapper` — CloudMapper

- `cloud_architecture_audit` — passive; targets: account, cloud_tenant, other

### `cloudsplaining` — CloudSplaining

- `iam_scan` — sensitive, requires approval; targets: path, account

### `gcpbucketbrute` — GCPBucketBrute

- `bucket_enum` — sensitive, requires approval; targets: cloud_resource, domain, other

### `kube_bench` — kube-bench

- `benchmark_scan` — sensitive, requires approval; targets: other

### `kubescape` — Kubescape

- `manifest_scan` — passive; targets: path
- `cluster_scan` — sensitive, requires approval; targets: cluster

### `lynis` — Lynis

- `host_audit` — sensitive, requires approval; targets: other

### `microburst` — MicroBurst

- `azure_enum` — sensitive, requires approval; targets: cloud_tenant, account, domain

### `pacu` — Pacu

- `cloud_exploitation` — intrusive, requires approval; targets: account, other

### `prowler` — Prowler

- `cloud_posture_scan` — sensitive, requires approval; targets: account

### `roadtools` — ROADtools

- `entra_gather` — sensitive, requires approval; targets: cloud_tenant, account

### `scoutsuite` — ScoutSuite

- `cloud_posture_scan` — sensitive, requires approval; targets: account, other

### `steampipe` — Steampipe

- `cloud_query` — sensitive, requires approval; targets: account, cloud_tenant, cloud_resource
- `compliance_check` — sensitive, requires approval; targets: account, cloud_tenant, cloud_resource

### `bandit` — Bandit

- `sast_scan` — passive; targets: path

### `brakeman` — Brakeman

- `sast_scan` — passive; targets: path

### `checkov` — Checkov

- `iac_scan` — passive; targets: path

### `codeql` — CodeQL

- `sast_scan` — sensitive, requires approval; targets: path

### `dependency_check` — OWASP Dependency-Check

- `dependency_scan` — passive; targets: path

### `dependency_track` — Dependency-Track

- `vulnerability_lookup` — passive; targets: other

### `detect_secrets` — detect-secrets

- `secret_scan` — passive; targets: path

### `dockle` — Dockle

- `image_audit` — active; targets: image

### `gitleaks` — Gitleaks

- `secret_scan` — passive; targets: path

### `gosec` — Gosec

- `sast_scan` — passive; targets: path

### `grype` — Grype

- `sbom_scan` — passive; targets: path
- `dir_scan` — passive; targets: path
- `image_scan` — active; targets: image

### `kics` — KICS

- `iac_scan` — passive; targets: path

### `openssf_scorecard` — OpenSSF Scorecard

- `repo_scorecard` — passive; targets: repository
- `local_scorecard` — passive; targets: path

### `osv_scanner` — OSV-Scanner

- `dependency_scan` — passive; targets: path
- `sbom_scan` — passive; targets: path

### `semgrep` — Semgrep

- `sast_scan` — passive; targets: path

### `sonarqube` — SonarQube

- `issue_search` — passive; targets: other

### `syft` — Syft

- `dir_sbom` — passive; targets: path
- `image_sbom` — active; targets: image

### `trivy` — Trivy

- `filesystem_scan` — active; targets: path
- `image_scan` — active; targets: image

### `trufflehog` — TruffleHog

- `filesystem_scan` — passive; targets: path
- `git_scan` — passive; targets: path, repository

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

### `caido_mcp` — Caido MCP

- `caido_capabilities` — passive; targets: domain, url, other
- `caido_health_check` — passive; targets: domain, url, other
- `proxy_history_search` — passive; targets: domain, url
- `proxy_history_read` — passive; targets: domain, url, other
- `sitemap_list` — passive; targets: domain, url
- `findings_list` — passive; targets: domain, url, other
- `scope_list` — passive; targets: domain, url, other

### `interactsh` — interactsh

- `oob_poll` — intrusive, requires approval; targets: domain, url, other

### `invicti` — Invicti

- `dast_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `mitmproxy` — mitmproxy

- `flow_inspect` — passive; targets: pcap
- `traffic_observe` — sensitive, requires approval; targets: other

### `nessus` — Tenable Nessus

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `openvas` — OpenVAS / Greenbone

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `postman` — Postman CLI

- `collection_run` — intrusive, requires approval; targets: url, domain

### `qualys` — Qualys VMDR

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `rapid7_insightvm` — Rapid7 InsightVM

- `vuln_scan` — intrusive, requires approval; targets: domain, url, ip, cidr

### `restler` — RESTler

- `stateful_api_fuzz` — intrusive, requires approval; targets: url

### `schemathesis` — Schemathesis

- `api_schema_test` — intrusive, requires approval; targets: url

### `zap` — OWASP ZAP

- `spider` — active; targets: url, domain
- `active_scan` — intrusive, requires approval; targets: url, domain
- `alerts` — passive; targets: url, domain

### `dns` — DNS Resolver

- `dns_lookup` — active; targets: domain
- `reverse_lookup` — active; targets: ip

### `routersploit` — RouterSploit

- `embedded_exploitation` — intrusive, requires approval; targets: ip, cidr, domain, url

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

### `osv` — OSV API

- `package_query` — passive; targets: package
- `vuln_lookup` — passive; targets: other
- `batch_query` — passive; targets: package, other

### `packetstorm` — Packet Storm Security

- `cve_search` — passive; targets: other
- `advisory_search` — passive; targets: other

### `searchsploit` — SearchSploit

- `exploit_search` — passive; targets: other
- `cve_search` — passive; targets: other
- `exploit_metadata` — passive; targets: other

### `vulners` — Vulners

- `exploit_search` — passive; targets: other, domain

### `cartography` — Cartography

- `graph_sync` — sensitive, requires approval; targets: account, cloud_tenant, domain, other

### `netbox` — NetBox

- `asset_lookup` — passive; targets: domain, ip

### `adb` — Android Debug Bridge (ADB)

- `device_info` — sensitive, requires approval; targets: device
- `packages_list` — sensitive, requires approval; targets: device
- `package_info` — sensitive, requires approval; targets: device

### `apktool` — Apktool

- `apk_decode` — sensitive, requires approval; targets: path

### `drozer` — Drozer

- `packages_list` — sensitive, requires approval; targets: device
- `package_info` — sensitive, requires approval; targets: device
- `attack_surface` — sensitive, requires approval; targets: device

### `frida` — Frida

- `mobile_instrumentation` — sensitive, requires approval; targets: other, path

### `ghidra` — Ghidra (Headless)

- `binary_analyze` — passive; targets: path

### `jadx` — JADX

- `apk_decompile` — sensitive, requires approval; targets: path

### `mobsf` — MobSF

- `mobile_scan` — sensitive, requires approval; targets: path, other

### `objection` — Objection

- `mobile_instrumentation` — sensitive, requires approval; targets: other, path

### `arp_scan` — arp-scan

- `lan_discovery` — sensitive, requires approval; targets: cidr

### `bettercap` — BetterCAP

- `network_mitm` — sensitive, requires approval; targets: domain, url, ip, cidr

### `ettercap` — Ettercap

- `mitm_capture` — intrusive, requires approval; targets: interface, cidr, ip

### `netdiscover` — Netdiscover

- `lan_discovery` — sensitive, requires approval; targets: cidr
- `passive_listen` — sensitive, requires approval; targets: interface

### `snort` — Snort

- `pcap_ids` — passive; targets: pcap

### `suricata` — Suricata

- `pcap_ids` — passive; targets: pcap

### `tcpdump` — tcpdump

- `pcap_inspect` — passive; targets: pcap
- `live_capture` — sensitive, requires approval; targets: interface

### `tshark` — TShark / Wireshark

- `pcap_summary` — passive; targets: pcap
- `pcap_protocols` — passive; targets: pcap
- `pcap_dns_http` — passive; targets: pcap
- `live_capture` — sensitive, requires approval; targets: interface

### `zeek` — Zeek

- `pcap_analyze` — passive; targets: pcap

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

### `github` — GitHub Code Search & Advisories

- `code_search` — passive; targets: domain, other
- `advisory_search` — passive; targets: package, other
- `advisory_lookup` — passive; targets: other

### `greynoise` — GreyNoise

- `ip_context` — passive; targets: ip

### `hibp` — Have I Been Pwned

- `breach_lookup` — passive; targets: email

### `maigret` — Maigret

- `username_footprint` — passive; targets: username

### `paramspider` — ParamSpider

- `param_discovery` — passive; targets: domain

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

### `dradis` — Dradis

- `project_issues_list` — passive; targets: other, domain
- `finding_sync` — sensitive, requires approval; targets: other, domain

### `faraday` — Faraday

- `workspace_vulns_list` — passive; targets: other, domain
- `finding_sync` — sensitive, requires approval; targets: other, domain

### `dalfox` — Dalfox

- `xss_scan` — intrusive, requires approval; targets: url

### `nikto` — Nikto

- `web_server_scan` — intrusive, requires approval; targets: url, domain

### `nuclei` — Nuclei

- `vulnerability_scan` — intrusive, requires approval; targets: url, domain, ip

### `wpscan` — WPScan

- `wordpress_scan` — intrusive, requires approval; targets: url, domain

### `arjun` — Arjun

- `param_discovery` — intrusive, requires approval; targets: url

### `autorize` — Autorize

- `authz_replay` — sensitive, requires approval; targets: url, domain

### `dirsearch` — Dirsearch

- `content_discovery` — intrusive, requires approval; targets: url, domain

### `feroxbuster` — Feroxbuster

- `content_discovery` — intrusive, requires approval; targets: url, domain

### `ffuf` — ffuf

- `directory_fuzz` — intrusive, requires approval; targets: url, domain

### `gobuster` — Gobuster

- `dir_enum` — intrusive, requires approval; targets: url, domain
- `dns_enum` — active; targets: domain
- `vhost_enum` — intrusive, requires approval; targets: url, domain

### `gospider` — GoSpider

- `crawl` — active; targets: url

### `graphqlmap` — GraphQLmap

- `graphql_audit` — intrusive, requires approval; targets: url, domain

### `hakrawler` — hakrawler

- `crawl` — active; targets: url

### `http_request_smuggler` — HTTP Request Smuggler

- `smuggling_test` — intrusive, requires approval; targets: url, domain

### `inql` — InQL

- `graphql_audit` — sensitive, requires approval; targets: url, domain

### `jwt_tool` — JWT Tool

- `jwt_audit` — passive; targets: other

### `katana` — Katana

- `crawl` — active; targets: url, domain

### `kiterunner` — Kiterunner

- `api_route_discovery` — intrusive, requires approval; targets: url, domain

### `linkfinder` — LinkFinder

- `js_endpoints` — active; targets: url

### `param_miner` — Param Miner

- `param_discovery` — sensitive, requires approval; targets: url, domain

### `secretfinder` — SecretFinder

- `js_secret_scan` — active; targets: url

### `sslyze` — SSLyze

- `tls_assessment` — active; targets: domain, url, ip

### `subjs` — subjs

- `js_discovery` — active; targets: url

### `testssl` — testssl.sh

- `tls_assessment` — active; targets: domain, url

### `wafw00f` — Wafw00f

- `waf_detect` — active; targets: url, domain

### `wappalyzer` — Wappalyzer

- `tech_detect` — passive; targets: url, domain

### `whatweb` — WhatWeb

- `fingerprint` — active; targets: url, domain

### `xnlinkfinder` — xnLinkFinder

- `js_endpoints` — active; targets: url, domain

### `xsstrike` — XSStrike

- `xss_fuzzing` — intrusive, requires approval; targets: url, domain

### `aircrack_ng` — Aircrack-ng

- `wireless_attack` — sensitive, requires approval; targets: other

### `kismet` — Kismet

- `wireless_collection` — sensitive, requires approval; targets: other

### `reaver` — Reaver

- `wireless_attack` — intrusive, requires approval; targets: other

### `wifite` — Wifite

- `wireless_attack` — intrusive, requires approval; targets: other

## Notes

- Verification tiers: `tested` (live verified), `fixture_tested` (mocked fixtures), `template` (documented interface), and `manual` (handoff only).
- MCP tool names are the callable names; integration keys are passed to `run_integration` as `tool`.
- Manual integrations return `MANUAL_HANDOFF` and are never executed by WireFox.
- `verification=template` means the adapter was written against documented interfaces but was not certified against a live service in this build environment.
- Counts are generated from the current registry and can change when adapters are added or removed.
