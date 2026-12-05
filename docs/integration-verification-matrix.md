# Integration Verification Matrix

Authoritative post-audit inventory and verification classification of all **186** registered WireFox integrations (**240** total operations), generated directly from the live `IntegrationRegistry` (`wirefox.integrations.catalogue.build_registry`), pytest suite, and isolated host readiness checks on Windows 11 (`WIREFOX_DATA_DIR` isolated to scratch).

## Executive Summary

| Metric | Count |
| --- | ---: |
| Total registered integrations | **186** |
| Executable integrations | **123** |
| — CLI adapters (`cli`) | 94 |
| — HTTP API adapters (`api`) | 26 |
| — Python library adapters (`library`) | 1 |
| — Outbound MCP adapters (`mcp`) | 2 |
| Manual handoff entries (`manual`) | **63** |
| Total operations | **240** |
| — Executable operations | 177 |
| — Manual operations | 63 |
| `verification = tested` | **6** |
| `verification = fixture_tested` | **75** |
| `verification = template` | **42** |
| `verification = manual` | **63** |

## Verification Tier Definitions

| Tier | Meaning & Audit Standard | Live Network / Binary Requirement |
| --- | --- | --- |
| `tested` | Core baseline adapter whose build, dispatch, parsing, validation and error paths are covered by dedicated automated unit/fixture tests (`tests/test_core_adapters_verification.py`). | Mocked HTTP / XML / JSONL / DNS resolver fixtures; `dns` library (`dnspython 2.9.2`) was also invoked offline. |
| `fixture_tested` | Adapter command construction / HTTP request construction, scope enforcement, parsing and error handling exercised against mocked or offline fixture payloads in pytest. | Mocked subprocess / HTTP / MCP servers (or local temporary files); not live-certified against external installations. |
| `template` | Full adapter class, `ToolSpec`, parameter validation and output parser written against documented tool interfaces and importable/health-checkable, but lacking dedicated end-to-end parser execution fixtures in pytest (partial validation/error checks exist in `test_security_audit_regressions.py` for several entries). | Not executed against a live external target or binary in this environment. |
| `manual` | Non-executable entry (`ToolState.MANUAL`). Execution immediately returns `MANUAL_HANDOFF` with an operator runbook; never spawns subprocesses or remote calls. | Always manual by design. |

## Local Host Readiness (`wirefox tools list --deep` & `wirefox doctor`)

| Local Readiness State | Count | Explanation |
| --- | ---: | --- |
| `MANUAL` | 63 | Manual handoff catalogue entries (`ToolState.MANUAL`). |
| `NOT_INSTALLED` | 94 | CLI binaries not installed on host PATH (`microburst` fixed to reject Windows Store zero-byte `pwsh.EXE` alias). |
| `API_KEY_REQUIRED` | 15 | API adapters requiring configured keys/tokens or URLs. |
| `READY` | 11 | Library (`dns`) and 10 public/unauthenticated HTTP API adapters (`nvd`, `cisa_kev`, `epss`, `osv`, `crtsh`, `urlscan`, `alienvault_otx`, `greynoise`, `commoncrawl`, `wayback`). HTTP reachability depends on host network policy. |
| `DISABLED` | 2 | Opt-in MCP integrations disabled by default (`burp_suite`, `caido_mcp`). |
| `CONFIGURATION_ERROR` | 1 | Self-hosted DAST API adapter (`zap`) awaiting `WIREFOX_ZAP_URL`. |

## Complete Matrix (All 186 Integrations)

| # | Key | Name | Module | Mode | Safety | Verification | Local Status | Ops | Approval Ops | Automated Test Coverage |
| ---: | --- | --- | --- | --- | --- | --- | --- | ---: | ---: | --- |
| 1 | `dnsgen` | dnsgen | `active_recon` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 2 | `dnsrecon` | dnsrecon | `active_recon` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py`, `test_security_audit_regressions.py` |
| 3 | `dnsx` | dnsx | `active_recon` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | `test_registry.py` |
| 4 | `eyewitness` | EyeWitness | `active_recon` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 5 | `fierce` | Fierce | `active_recon` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py`, `test_security_audit_regressions.py` |
| 6 | `gotator` | gotator | `active_recon` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 7 | `gowitness` | Gowitness | `active_recon` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 8 | `httpx` | httpx | `active_recon` | `cli` | `active` | `tested` | `NOT_INSTALLED` | 1 | 0 | `test_core_adapters_verification.py`, `test_security_audit_regressions.py` |
| 9 | `masscan` | Masscan | `active_recon` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 10 | `massdns` | MassDNS | `active_recon` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 11 | `naabu` | Naabu | `active_recon` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 12 | `nmap` | Nmap | `active_recon` | `cli` | `active` | `tested` | `NOT_INSTALLED` | 4 | 1 | `test_adapters_phase6.py`, `test_core_adapters_verification.py`, `test_registry.py`, `test_security_audit_regressions.py` |
| 13 | `rustscan` | RustScan | `active_recon` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 14 | `bloodhound` | BloodHound | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 15 | `bloodhound_python` | bloodhound-python | `ad` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py`, `test_graph_expanded.py` |
| 16 | `certipy` | Certipy | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 17 | `enum4linux_ng` | enum4linux-ng | `ad` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py` |
| 18 | `impacket` | Impacket | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 19 | `ldapsearch` | ldapsearch | `ad` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 20 | `mimikatz` | Mimikatz | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 21 | `netexec` | NetExec | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 22 | `pingcastle` | PingCastle | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 23 | `purple_knight` | Semperis Purple Knight | `ad` | `manual` | `passive` | `manual` | `MANUAL` | 1 | 0 | `test_adapters_phase6.py` |
| 24 | `responder` | Responder | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 25 | `rubeus` | Rubeus | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 26 | `sharphound` | SharpHound | `ad` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 27 | `smbclient` | SMBClient | `ad` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py` |
| 28 | `smbmap` | SMBMap | `ad` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 29 | `sysinternals` | Microsoft Sysinternals Suite | `ad` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 30 | `azurehound` | AzureHound | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py` |
| 31 | `cloudfox` | CloudFox | `cloud` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 32 | `cloudmapper` | CloudMapper | `cloud` | `manual` | `passive` | `manual` | `MANUAL` | 1 | 0 | `test_adapters_phase6.py` |
| 33 | `cloudsplaining` | CloudSplaining | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py` |
| 34 | `gcpbucketbrute` | GCPBucketBrute | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py` |
| 35 | `kube_bench` | kube-bench | `cloud` | `cli` | `sensitive` | `template` | `NOT_INSTALLED` | 1 | 1 | registry/startup only |
| 36 | `kubescape` | Kubescape | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 1 | `test_adapters_phase1_supply_code.py` |
| 37 | `lynis` | Lynis | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase1_supply_code.py` |
| 38 | `microburst` | MicroBurst | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 39 | `pacu` | Pacu | `cloud` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 40 | `prowler` | Prowler | `cloud` | `cli` | `sensitive` | `template` | `NOT_INSTALLED` | 1 | 1 | `test_graph_expanded.py`, `test_security_audit_regressions.py` |
| 41 | `roadtools` | ROADtools | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 42 | `scoutsuite` | ScoutSuite | `cloud` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 43 | `steampipe` | Steampipe | `cloud` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 2 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 44 | `bandit` | Bandit | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 45 | `brakeman` | Brakeman | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 46 | `checkov` | Checkov | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 47 | `codeql` | CodeQL | `code` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase1_supply_code.py`, `test_security_audit_regressions.py` |
| 48 | `dependency_check` | OWASP Dependency-Check | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 49 | `dependency_track` | Dependency-Track | `code` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 1 | 0 | `test_security_audit_regressions.py` |
| 50 | `detect_secrets` | detect-secrets | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 51 | `dockle` | Dockle | `code` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 52 | `gitleaks` | Gitleaks | `code` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 53 | `gosec` | Gosec | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 54 | `grype` | Grype | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 3 | 0 | `test_adapters_phase1_supply_code.py`, `test_standards_correlation.py` |
| 55 | `kics` | KICS | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 56 | `openssf_scorecard` | OpenSSF Scorecard | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 0 | `test_adapters_phase1_supply_code.py` |
| 57 | `osv_scanner` | OSV-Scanner | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 0 | `test_adapters_phase1_supply_code.py` |
| 58 | `semgrep` | Semgrep | `code` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | `test_security_audit_regressions.py` |
| 59 | `sonarqube` | SonarQube | `code` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 1 | 0 | registry/startup only |
| 60 | `syft` | Syft | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 0 | `test_adapters_phase1_supply_code.py`, `test_graph_expanded.py` |
| 61 | `trivy` | Trivy | `code` | `cli` | `active` | `template` | `NOT_INSTALLED` | 2 | 0 | `test_security_audit_regressions.py`, `test_standards_correlation.py` |
| 62 | `trufflehog` | TruffleHog | `code` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 0 | `test_adapters_phase1_supply_code.py`, `test_security_audit_regressions.py` |
| 63 | `hashcat` | Hashcat | `credentials` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 64 | `hydra` | Hydra | `credentials` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 65 | `john` | John the Ripper | `credentials` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 66 | `kerbrute` | Kerbrute | `credentials` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 67 | `medusa` | Medusa | `credentials` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 68 | `acunetix` | Acunetix | `dast` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 69 | `burp_enterprise` | Burp Suite Enterprise | `dast` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 70 | `burp_suite` | Burp Suite MCP | `dast` | `mcp` | `intrusive` | `fixture_tested` | `DISABLED` | 8 | 1 | `test_burp_mcp.py`, `test_security_audit_regressions.py` |
| 71 | `caido_mcp` | Caido MCP | `dast` | `mcp` | `passive` | `fixture_tested` | `DISABLED` | 7 | 0 | `test_adapters_phase3_web_mcp.py` |
| 72 | `interactsh` | interactsh | `dast` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase2_recon_web.py`, `test_security_audit_regressions.py` |
| 73 | `invicti` | Invicti | `dast` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 74 | `mitmproxy` | mitmproxy | `dast` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 1 | `test_adapters_phase3_web_mcp.py`, `test_security_audit_regressions.py` |
| 75 | `nessus` | Tenable Nessus | `dast` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 76 | `openvas` | OpenVAS / Greenbone | `dast` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 77 | `postman` | Postman CLI | `dast` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase3_web_mcp.py`, `test_security_audit_regressions.py` |
| 78 | `qualys` | Qualys VMDR | `dast` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 79 | `rapid7_insightvm` | Rapid7 InsightVM | `dast` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 80 | `restler` | RESTler | `dast` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase3_web_mcp.py` |
| 81 | `schemathesis` | Schemathesis | `dast` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase3_web_mcp.py`, `test_security_audit_regressions.py` |
| 82 | `zap` | OWASP ZAP | `dast` | `api` | `intrusive` | `template` | `CONFIGURATION_ERROR` | 3 | 1 | `test_security_audit_regressions.py` |
| 83 | `dns` | DNS Resolver | `dns` | `library` | `active` | `tested` | `READY` | 2 | 0 | `test_adapters_phase2_recon_web.py`, `test_adapters_phase5_net_mobile_map.py`, `test_core_adapters_verification.py` |
| 84 | `routersploit` | RouterSploit | `exploit` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 85 | `beef` | BeEF | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 86 | `cobalt_strike` | Cobalt Strike | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 87 | `commix` | Commix | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 88 | `empire` | PowerShell Empire | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 89 | `metasploit` | Metasploit Framework | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 90 | `sliver` | Sliver | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 91 | `sqlmap` | sqlmap | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 92 | `ysoserial` | ysoserial | `exploitation` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 93 | `cisa_kev` | CISA KEV | `intel` | `api` | `passive` | `tested` | `READY` | 1 | 0 | `test_core_adapters_verification.py`, `test_standards_correlation.py` |
| 94 | `epss` | FIRST EPSS | `intel` | `api` | `passive` | `tested` | `READY` | 1 | 0 | `test_core_adapters_verification.py`, `test_standards_correlation.py` |
| 95 | `nvd` | NIST NVD | `intel` | `api` | `passive` | `tested` | `READY` | 2 | 0 | `test_core_adapters_verification.py`, `test_registry.py`, `test_standards_correlation.py` |
| 96 | `osv` | OSV API | `intel` | `api` | `passive` | `fixture_tested` | `READY` | 3 | 0 | `test_adapters_phase1_supply_code.py`, `test_security_audit_regressions.py` |
| 97 | `packetstorm` | Packet Storm Security | `intel` | `api` | `passive` | `fixture_tested` | `API_KEY_REQUIRED` | 2 | 0 | `test_adapters_phase6.py`, `test_security_audit_regressions.py` |
| 98 | `searchsploit` | SearchSploit | `intel` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 3 | 0 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 99 | `vulners` | Vulners | `intel` | `manual` | `passive` | `manual` | `MANUAL` | 1 | 0 | registry/startup only |
| 100 | `cartography` | Cartography | `inventory` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase5_net_mobile_map.py`, `test_security_audit_regressions.py` |
| 101 | `netbox` | NetBox | `inventory` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 1 | 0 | registry/startup only |
| 102 | `adb` | Android Debug Bridge (ADB) | `mobile` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 3 | 3 | `test_adapters_phase5_net_mobile_map.py`, `test_graph_expanded.py` |
| 103 | `apktool` | Apktool | `mobile` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 104 | `drozer` | Drozer | `mobile` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 3 | 3 | `test_adapters_phase5_net_mobile_map.py`, `test_security_audit_regressions.py` |
| 105 | `frida` | Frida | `mobile` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 106 | `ghidra` | Ghidra (Headless) | `mobile` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase5_net_mobile_map.py`, `test_security_audit_regressions.py` |
| 107 | `jadx` | JADX | `mobile` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 108 | `mobsf` | MobSF | `mobile` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 109 | `objection` | Objection | `mobile` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 110 | `arp_scan` | arp-scan | `network` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase5_net_mobile_map.py` |
| 111 | `bettercap` | BetterCAP | `network` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 112 | `ettercap` | Ettercap | `network` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 113 | `netdiscover` | Netdiscover | `network` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 2 | `test_adapters_phase5_net_mobile_map.py` |
| 114 | `snort` | Snort | `network` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase5_net_mobile_map.py`, `test_security_audit_regressions.py` |
| 115 | `suricata` | Suricata | `network` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase5_net_mobile_map.py` |
| 116 | `tcpdump` | tcpdump | `network` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 2 | 1 | `test_adapters_phase5_net_mobile_map.py` |
| 117 | `tshark` | TShark / Wireshark | `network` | `cli` | `sensitive` | `fixture_tested` | `NOT_INSTALLED` | 4 | 1 | `test_adapters_phase5_net_mobile_map.py`, `test_graph_expanded.py`, `test_security_audit_regressions.py` |
| 118 | `zeek` | Zeek | `network` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase5_net_mobile_map.py`, `test_graph_expanded.py` |
| 119 | `maltego` | Maltego | `osint` | `manual` | `passive` | `manual` | `MANUAL` | 1 | 0 | registry/startup only |
| 120 | `recon_ng` | Recon-ng | `osint` | `manual` | `passive` | `manual` | `MANUAL` | 1 | 0 | registry/startup only |
| 121 | `spiderfoot` | SpiderFoot | `osint` | `manual` | `passive` | `manual` | `MANUAL` | 1 | 0 | registry/startup only |
| 122 | `alienvault_otx` | AlienVault OTX | `passive_recon` | `api` | `passive` | `template` | `READY` | 1 | 0 | `test_security_audit_regressions.py` |
| 123 | `amass` | OWASP Amass | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 124 | `censys` | Censys | `passive_recon` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 1 | 0 | registry/startup only |
| 125 | `commoncrawl` | Common Crawl | `passive_recon` | `api` | `passive` | `template` | `READY` | 1 | 0 | `test_security_audit_regressions.py` |
| 126 | `crtsh` | crt.sh | `passive_recon` | `api` | `passive` | `template` | `READY` | 1 | 0 | `test_security_audit_regressions.py` |
| 127 | `fofa` | FOFA | `passive_recon` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 1 | 0 | registry/startup only |
| 128 | `gau` | gau | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 129 | `github` | GitHub Code Search & Advisories | `passive_recon` | `api` | `passive` | `fixture_tested` | `API_KEY_REQUIRED` | 3 | 0 | `test_adapters_phase4_intel_ad_cloud.py`, `test_security_audit_regressions.py` |
| 130 | `greynoise` | GreyNoise | `passive_recon` | `api` | `passive` | `template` | `READY` | 1 | 0 | registry/startup only |
| 131 | `hibp` | Have I Been Pwned | `passive_recon` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 1 | 0 | `test_registry.py`, `test_security_audit_regressions.py` |
| 132 | `maigret` | Maigret | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | `test_registry.py` |
| 133 | `paramspider` | ParamSpider | `passive_recon` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py`, `test_security_audit_regressions.py` |
| 134 | `securitytrails` | SecurityTrails | `passive_recon` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 3 | 0 | `test_security_audit_regressions.py` |
| 135 | `sherlock` | Sherlock | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 136 | `shodan` | Shodan | `passive_recon` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 2 | 0 | `test_security_audit_regressions.py` |
| 137 | `subfinder` | Subfinder | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 138 | `theharvester` | theHarvester | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 139 | `urlscan` | URLScan.io | `passive_recon` | `api` | `passive` | `template` | `READY` | 1 | 0 | registry/startup only |
| 140 | `virustotal` | VirusTotal | `passive_recon` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 2 | 0 | `test_security_audit_regressions.py` |
| 141 | `wayback` | Wayback Machine CDX | `passive_recon` | `api` | `passive` | `template` | `READY` | 1 | 0 | registry/startup only |
| 142 | `waybackurls` | waybackurls | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 143 | `whois` | WHOIS | `passive_recon` | `cli` | `passive` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 144 | `zoomeye` | ZoomEye | `passive_recon` | `api` | `passive` | `template` | `API_KEY_REQUIRED` | 1 | 0 | registry/startup only |
| 145 | `evilginx` | Evilginx | `phishing` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 146 | `gophish` | GoPhish | `phishing` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 147 | `chisel` | Chisel | `pivoting` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 148 | `ligolo_ng` | Ligolo-ng | `pivoting` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 149 | `proxychains` | ProxyChains | `pivoting` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 150 | `sshuttle` | sshuttle | `pivoting` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 151 | `defectdojo` | DefectDojo | `vuln_management` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 152 | `dradis` | Dradis | `vuln_management` | `api` | `sensitive` | `fixture_tested` | `API_KEY_REQUIRED` | 2 | 1 | `test_adapters_phase5_net_mobile_map.py`, `test_security_audit_regressions.py` |
| 153 | `faraday` | Faraday | `vuln_management` | `api` | `sensitive` | `fixture_tested` | `API_KEY_REQUIRED` | 2 | 1 | `test_adapters_phase5_net_mobile_map.py`, `test_security_audit_regressions.py` |
| 154 | `dalfox` | Dalfox | `vulnerability` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase3_web_mcp.py` |
| 155 | `nikto` | Nikto | `vulnerability` | `cli` | `intrusive` | `template` | `NOT_INSTALLED` | 1 | 1 | registry/startup only |
| 156 | `nuclei` | Nuclei | `vulnerability` | `cli` | `intrusive` | `template` | `NOT_INSTALLED` | 1 | 1 | `test_approvals.py`, `test_security_audit_regressions.py` |
| 157 | `wpscan` | WPScan | `vulnerability` | `cli` | `intrusive` | `template` | `NOT_INSTALLED` | 1 | 1 | `test_security_audit_regressions.py` |
| 158 | `arjun` | Arjun | `web` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase2_recon_web.py` |
| 159 | `autorize` | Autorize | `web` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 160 | `dirsearch` | Dirsearch | `web` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase2_recon_web.py`, `test_security_audit_regressions.py` |
| 161 | `feroxbuster` | Feroxbuster | `web` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase2_recon_web.py` |
| 162 | `ffuf` | ffuf | `web` | `cli` | `intrusive` | `template` | `NOT_INSTALLED` | 1 | 1 | `test_security_audit_regressions.py` |
| 163 | `gobuster` | Gobuster | `web` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 3 | 2 | `test_adapters_phase2_recon_web.py` |
| 164 | `gospider` | GoSpider | `web` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 165 | `graphqlmap` | GraphQLmap | `web` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 166 | `hakrawler` | hakrawler | `web` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 167 | `http_request_smuggler` | HTTP Request Smuggler | `web` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 168 | `inql` | InQL | `web` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 169 | `jwt_tool` | JWT Tool | `web` | `cli` | `passive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase3_web_mcp.py`, `test_security_audit_regressions.py` |
| 170 | `katana` | Katana | `web` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 171 | `kiterunner` | Kiterunner | `web` | `cli` | `intrusive` | `fixture_tested` | `NOT_INSTALLED` | 1 | 1 | `test_adapters_phase2_recon_web.py`, `test_graph_expanded.py` |
| 172 | `linkfinder` | LinkFinder | `web` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 173 | `param_miner` | Param Miner | `web` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 174 | `secretfinder` | SecretFinder | `web` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 175 | `sslyze` | SSLyze | `web` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase1_supply_code.py` |
| 176 | `subjs` | subjs | `web` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 177 | `testssl` | testssl.sh | `web` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 178 | `wafw00f` | Wafw00f | `web` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 179 | `wappalyzer` | Wappalyzer | `web` | `api` | `passive` | `fixture_tested` | `API_KEY_REQUIRED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 180 | `whatweb` | WhatWeb | `web` | `cli` | `active` | `template` | `NOT_INSTALLED` | 1 | 0 | registry/startup only |
| 181 | `xnlinkfinder` | xnLinkFinder | `web` | `cli` | `active` | `fixture_tested` | `NOT_INSTALLED` | 1 | 0 | `test_adapters_phase2_recon_web.py` |
| 182 | `xsstrike` | XSStrike | `web` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | `test_adapters_phase6.py` |
| 183 | `aircrack_ng` | Aircrack-ng | `wireless` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 184 | `kismet` | Kismet | `wireless` | `manual` | `sensitive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 185 | `reaver` | Reaver | `wireless` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
| 186 | `wifite` | Wifite | `wireless` | `manual` | `intrusive` | `manual` | `MANUAL` | 1 | 1 | registry/startup only |
