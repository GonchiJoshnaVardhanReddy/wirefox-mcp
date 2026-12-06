<p align="center">
  <img src="docs/assets/logo.png" alt="WireFox — Under the Crimson Moon" width="380">
</p>

<h1 align="center">WireFox MCP</h1>

<p align="center">
  Scope-governed cybersecurity orchestration over the Model Context Protocol.
</p>

<p align="center">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-blue">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-2.x-6f42c1">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-green">
</p>

WireFox is an MCP server that lets an AI client drive real security tooling **without giving the model authority over scope or approval**. Every operation is tied to a human-created engagement, intrusive work requires a human approval bound to the exact target and parameters, and manual-only tools are exposed as honest handoffs rather than fake automation.

It does not implement credential theft, persistence, evasion, destructive exploitation or autonomous exploitation. Those are out of scope by design.

## Why WireFox

Most "AI pentest" wrappers let the model decide what is in scope, approve its own risky actions, and report results it never observed. WireFox inverts that:

- **Scope is an engagement, not a prompt.** Targets are validated against authorized domains, IP ranges, exclusions, method allow/deny lists and time windows.
- **Approval is a human CLI action.** Approval tools exist, but decisions live in `wirefox approvals approve|reject`. An agent cannot approve its own request.
- **Approvals are fingerprints.** Target, operation and full parameter set are hashed. Change anything and the approval is invalid. Approvals are single-use and expire.
- **Manual means manual.** Metasploit, Cobalt Strike, sqlmap, BloodHound, Hydra and similar tools appear in the catalogue with `execution=manual`; execution returns a handoff plan and a failure, never a fabricated success.
- **Evidence is hashed.** Raw output and artifacts are stored with SHA-256 and can be re-verified.
- **Unknown stays unknown.** Severity and confidence are only emitted when the source provided them.

## Feature overview

| Area | What is implemented |
| --- | --- |
| Transports | STDIO by default; Streamable HTTP with Bearer authentication and DNS-rebinding protection |
| Persistence | SQLite by default; PostgreSQL via `asyncpg`; SQLAlchemy 2.0 async Core |
| Asset graph | Neo4j best-effort mirror with SQL fallback and authoritative SQL records |
| Governance | Engagements, method taxonomy, exclusions, time windows, emergency stop |
| Approvals | Fingerprint-bound, single-use, expiring, CLI-only decisions |
| Execution | argv-only subprocesses, timeouts, output caps, process-tree kill, concurrency and token-bucket rate limits |
| Evidence | SHA-256 verified raw output and tool artifacts |
| Normalization | Typed `NormalizedResult`, findings, assets, relations, audit records |
| Workflows | `passive_recon`, `web_assessment`, `web_content` and `sbom_supply_chain` pipelines with approval pauses and SHA-256 SBOM artifact staging |
| Reporting | Markdown, JSON and SARIF reports from persisted data only; finding correlation and prioritization helpers |
| MCP surface | **41** MCP tools, **7** static resources, **1** resource template, **4** prompts |
| Integrations | **186** catalogue entries / **240** operations (**123** executable with 177 operations across CLI/API/library/MCP, **63** manual handoffs; verification: 6 `tested`, 75 `fixture_tested`, 42 `template`, 63 `manual`) across recon, web & API testing, code/SBOM/supply-chain/IaC, Active Directory, cloud, network/PCAP/IDS, mobile/RE, vulnerability intel and reporting |
| Burp & Caido | Local Burp Suite MCP (`burp_suite`) and strictly read-only Caido MCP (`caido_mcp`) integrations with scope post-filtering, explicit allowlists and secret redaction |

## Safety model

```text
MCP client
   │  run_integration(tool, operation, target, engagement_id, approval_id?)
   ▼
ExecutionService
   ├─ 1. Tool/operation must exist in the registry
   ├─ 2. Engagement must exist, be active, unexpired and inside its window
   ├─ 3. Target must match authorized domains/CIDRs, exclusions & per-class scope (`interface`/`device` always explicit, no wildcards)
   ├─ 4. Active, sensitive and intrusive network operations re-resolve DNS and block private/CGNAT/reserved ranges
   ├─ 5. Intrusive/sensitive operations verify and atomically consume a parameter-bound single-use approval
   ├─ 6. Emergency stop is checked before planning and right before execution
   ├─ 7. Concurrency, rate limit, timeout and output caps apply
   ├─ 8. Raw output is stored as SHA-256 evidence
   ├─ 9. Results/findings/assets are persisted and audited
   └─ 10. Graph mirror updates are best-effort; SQL remains authoritative
```

Approval requests are created by `approval_request` or `exploit_validation_plan`. A human then runs:

```bash
wirefox approvals approve apr_... --by "Jane Operator" --ttl-minutes 60
```

The agent can only *use* the approval ID. It cannot create, grant or extend one.

## Installation

Requirements: Python 3.12+, pip, and whichever external tools you intend to use.

```bash
git clone https://github.com/GonchiJoshnaVardhanReddy/wirefox-mcp.git
cd wirefox-mcp
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   source .venv/bin/activate
pip install -e ".[dev]"
```

Initialize storage, detect your OS/distro (Kali Linux, Arch, Debian, Ubuntu, Windows, Docker), and inspect existing integrations:

```bash
wirefox db init
wirefox tools discover
wirefox doctor
wirefox tools install-plan --profile all
```

WireFox discovers existing user-managed binaries first (`WIREFOX_BINARY_<KEY>`, `WIREFOX_TOOL_PATHS`, `PATH`, and common/user directories such as `/usr/local/bin`, `/usr/sbin`, `~/go/bin`, `~/.local/bin`, `~/.cargo/bin`, and `/usr/share/ghidra/support`), marks compatible tools `READY` without reinstalling or modifying them, and only generates OS-specific installation instructions for genuinely missing tools (explicit operator approval is always required). Unknown Linux distributions fall back cleanly to generic `linux` without depending on a specific package manager. API keys and MCP endpoints (`burp_suite`, `caido_mcp`) are validated without exposing secrets. See [docs/installation.md](docs/installation.md) for the distinction between generally supported platforms and platforms live-verified in this build environment.

## Quickstart

```bash
# 1. Create an engagement (operator CLI only by default)
wirefox engagement create \
  --org "Example Corp" \
  --domain example.com \
  --days 14 \
  --max-rps 3

# 2. Start the MCP server over STDIO
wirefox serve

# 3. Add it to an MCP client (example: Claude Desktop style config)
```

```json
{
  "mcpServers": {
    "wirefox": {
      "command": "wirefox-mcp",
      "env": {
        "WIREFOX_DATA_DIR": "D:/wirefox-data"
      }
    }
  }
}
```

Then, from the client:

1. `engagement_get` and `scope_check` to confirm authorization.
2. `integration_status` for the tools you plan to use.
3. `approval_request` for an intrusive step.
4. Human runs `wirefox approvals approve ...`.
5. `run_integration` with the approval ID.
6. `findings_list`, `evidence_verify`, `report_generate`.

## Configuration

All settings use the `WIREFOX_` prefix and can be provided via environment variables or `.env`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `WIREFOX_DATA_DIR` | `./data` | Evidence, artifacts, reports and default SQLite location |
| `WIREFOX_DATABASE_URL` | `sqlite+aiosqlite:///./data/wirefox.db` | SQLAlchemy async URL; PostgreSQL supported |
| `WIREFOX_NEO4J_URI` | empty | Enables the Neo4j graph mirror |
| `WIREFOX_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |
| `WIREFOX_MCP_HTTP_AUTH_TOKEN` | empty | Required for HTTP unless insecure mode is explicitly enabled |
| `WIREFOX_MCP_HTTP_HOST` / `PORT` / `PATH` | `127.0.0.1` / `8765` / `/mcp` | HTTP bind and endpoint |
| `WIREFOX_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Host-header allow-list for HTTP |
| `WIREFOX_SCOPE_REQUIRED` | `true` | Keep enabled |
| `WIREFOX_BLOCK_PRIVATE_IPS` | `true` | Blocks private, loopback, link-local, CGNAT (`100.64.0.0/10`) and reserved targets |
| `WIREFOX_ALLOW_AGENT_SCOPE_CREATION` | `false` | Allows MCP clients to create/close engagements |
| `WIREFOX_REQUIRE_EXPLICIT_TARGET_AUTHORIZATION` | `false` | Requires explicit per-class authorization for non-network targets (`interface` and `device` always require explicit entries) |
| `WIREFOX_HTTP_RATE_LIMIT_PER_MINUTE` | `120` | Per-client request limit per minute for Streamable HTTP transport |
| `WIREFOX_MAX_CONCURRENCY` | `4` | Global execution concurrency |
| `WIREFOX_DEFAULT_TIMEOUT_SECONDS` | `300` | Default per-operation timeout |
| `WIREFOX_DISABLED_TOOLS` | empty | Comma-separated integration keys to disable |
| `WIREFOX_TOOL_PATHS` | empty | Custom user-managed binary path overrides (JSON map or `key=path`) |
| `WIREFOX_BINARY_<TOOL_KEY>` | empty | Override one integration executable without changing system `PATH` |
| `WIREFOX_BURP_SUITE_ENABLED` | `false` | Enable the local Burp Suite MCP integration |
| `WIREFOX_BURP_SUITE_URL` | `http://127.0.0.1:9876` | Burp MCP SSE endpoint or full Streamable HTTP URL |
| `WIREFOX_CAIDO_MCP_ENABLED` | `false` | Enable the strictly read-only Caido MCP integration |
| `WIREFOX_CAIDO_MCP_URL` | empty | Caido MCP SSE/Streamable HTTP endpoint (defaults to `stdio` via `caido-mcp-server serve`) |

Credential variables are documented in [docs/configuration.md](docs/configuration.md). Secrets are redacted from logs, audit records and configuration output.

### Streamable HTTP

```bash
export WIREFOX_MCP_HTTP_AUTH_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
wirefox serve --transport streamable-http --host 127.0.0.1 --port 8765
```

Requests must send `Authorization: Bearer <token>`. The server refuses to start HTTP without a token unless `WIREFOX_ALLOW_INSECURE_HTTP=true` is set for isolated testing. Host and Origin headers are validated.

## Tool surface

WireFox exposes **41** MCP tools, **7** static resources, **1** resource template, **4** prompts and **4** built-in workflows (see [docs/tool-names.md](docs/tool-names.md) for the complete generated inventory):

Governance and catalog:

- `server_info`, `health_check`, `governance_status`, `credentials_status`
- `engagement_create` (gated), `engagement_list`, `engagement_get`, `engagement_close` (gated)
- `scope_check`
- `integrations_list`, `integration_status`, `integration_readiness`, `integration_describe`
- `approval_request`, `approval_status`, `approvals_list`, `exploit_validation_plan`

Execution and results:

- `run_integration`
- `findings_list`, `finding_get`
- `scans_list`, `scan_get`, `scan_cancel`
- `assets_list`, `asset_get`, `relations_list`, `attack_paths`, `graph_topology`
- `evidence_list`, `evidence_get`, `evidence_verify`
- `report_generate`, `reports_list`
- `workflow_definitions`, `workflow_start`, `workflow_status`, `workflow_list`, `workflow_resume`, `workflow_cancel`
- `emergency_stop`, `audit_list`

Resources (7 static): `wirefox://governance`, `wirefox://environment`, `wirefox://integrations`, `wirefox://engagements`, `wirefox://docs/operating-rules`, `wirefox://docs/quickstart`, `wirefox://standards`.

Resource template (1): `wirefox://engagement/{engagement_id}/summary`.

Prompts (4): `authorized_assessment_plan`, `intrusive_validation_review`, `findings_triage`, `client_report_outline`.

Workflows (4): `passive_recon`, `web_assessment`, `web_content`, `sbom_supply_chain`.

## Integration classification

The authoritative matrix is [docs/integrations.md](docs/integrations.md). Summary:

**Implemented and executable** (123 integrations across 14 modules; subject to installation/credentials):

- Active & passive reconnaissance: Nmap, Masscan, Naabu, RustScan, dnsrecon, Fierce, dnsgen, gotator, MassDNS, Gowitness, EyeWitness, Subfinder, OWASP Amass, theHarvester, gau, waybackurls, ParamSpider, WHOIS, Maigret, Sherlock, crt.sh, Shodan, Censys, VirusTotal, URLScan.io, SecurityTrails, AlienVault OTX, GreyNoise, HIBP, GitHub Code Search & Advisories, Common Crawl, FOFA, ZoomEye, Wayback Machine CDX, DNS Resolver
- Web & API discovery/testing: Dirsearch, Feroxbuster, Gobuster, Wappalyzer, Arjun, Kiterunner, LinkFinder, xnLinkFinder, Hakrawler, GoSpider, SecretFinder, subjs, ffuf, httpx, dnsx, Katana, WhatWeb, Wafw00f, Nuclei, Nikto, WPScan, Dalfox, JWT Tool, Schemathesis, RESTler, Postman, Interactsh, mitmproxy, testssl.sh, SSLyze, OWASP ZAP
- Local MCP integrations: Burp Suite MCP (`burp_suite`, see [Burp Suite Community](docs/burp-community.md)) and strictly read-only Caido MCP (`caido_mcp`, see [Caido MCP](docs/caido-mcp.md))
- Code, SBOM, supply-chain & IaC: Syft, Grype, OSV-Scanner, OWASP Dependency-Check, Dockle, CodeQL, Bandit, gosec, Brakeman, detect-secrets, TruffleHog, OpenSSF Scorecard, Checkov, KICS, Kubescape, Lynis, Trivy, Semgrep, Gitleaks, Prowler, kube-bench, SonarQube, Dependency-Track
- Active Directory & Cloud posture: SharpHound, BloodHound.py, enum4linux-ng, ldapsearch, SmbMap, smbclient, Cloudsplaining, Steampipe, ROADtools, AzureHound, GCPBucketBrute, MicroBurst
- Network traffic, IDS & local discovery: TShark/Wireshark, tcpdump, Zeek, Suricata, Snort, Netdiscover, arp-scan (live capture requires mandatory explicit `interface:<name>` authorization)
- Mobile, reverse engineering & reporting: ADB (read-only), Drozer (strict allowlisted batch inspection), Ghidra headless, Cartography (reuses WireFox Neo4j), Faraday, Dradis (device operations require mandatory explicit `device:<serial>` authorization)
- Vulnerability intelligence: NIST NVD, CISA KEV, FIRST EPSS, OSV API, SearchSploit/Exploit-DB, Packet Storm (`API_KEY_REQUIRED` when key omitted), NetBox

**Manual handoff only** (63 entries, `ToolState.MANUAL`; never executed): Metasploit, Cobalt Strike, Sliver, Empire, BeEF, sqlmap, Commix, ysoserial, Mimikatz, Impacket, Responder, NetExec, BloodHound, Rubeus, Certipy, Purple Knight, PingCastle, Sysinternals, Hashcat, John, Hydra, Medusa, Kerbrute, Chisel, Ligolo-ng, sshuttle, ProxyChains, Aircrack-ng, Kismet, Reaver, Wifite, BetterCAP, Ettercap, GoPhish, Evilginx, MobSF, Apktool, JADX, Frida, Objection, Burp Enterprise, InQL, HTTP Request Smuggler, Autorize, Param Miner, XSStrike, GraphQLmap, RouterSploit, Nessus, Qualys, Rapid7 InsightVM, OpenVAS/Greenbone, Acunetix, Invicti, DefectDojo, Vulners, Maltego, SpiderFoot, Recon-ng, ScoutSuite, CloudMapper, Pacu, CloudFox.

See [Installation](docs/installation.md) and [`scripts/install/`](scripts/install/README.md) for opt-in external tool setup scripts.

**Required but not implemented here** (see docs): licensed platform APIs that require tenant-specific contracts, hardware/RF workflows, and any exploitation/persistence/evasion capability. Nothing is faked; unsupported requests return an explicit failure.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check .
mypy src
```

The offline test suite (128 tests) mocks subprocesses and HTTP services; it does not require external security tools, credentials or network access. Regenerate the complete tool, resource, prompt, workflow and integration inventory with:

```bash
python scripts/generate_tool_names.py
```

## Documentation

- [Architecture](docs/architecture.md)
- [Safety and governance](docs/safety.md)
- [Installation](docs/installation.md)
- [Configuration](docs/configuration.md)
- [Integrations](docs/integrations.md)
- [Burp Suite Community](docs/burp-community.md)
- [Caido MCP](docs/caido-mcp.md)
- [Tools reference](docs/tools.md)
- [All tool names](docs/tool-names.md)
- [Workflows](docs/workflows.md)
- [Evidence and reporting](docs/evidence-and-reporting.md)
- [Deployment](docs/deployment.md)
- [Security audit](docs/security-audit.md)
- [Integration verification matrix](docs/integration-verification-matrix.md)
- [Validation report](docs/validation-report.md)
- [Development](docs/development.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Legal and ethics](docs/legal-and-ethics.md)

## Limitations

- Across the 186 registered entries, **6** are verified live (`tested`), **75** have mocked fixture coverage (`fixture_tested`), **42** are marked `verification=template` (written against documented interfaces without live-service verification in the build environment), and **63** are `manual` handoffs. See [docs/tool-names.md](docs/tool-names.md) for per-integration details.
- Tool output schemas change between versions; parsers are defensive and surface parse errors instead of inventing data.
- Neo4j is optional. When unavailable, SQL remains authoritative and graph-only views return empty results with an explanation.
- Manual integrations require an operator. WireFox will not automate exploitation, credential access, persistence or evasion.
- The Burp Suite MCP (`burp_suite`) and Caido MCP (`caido_mcp`) adapters are covered by mocked tests only. Live interoperability with a specific Burp/Caido version is unverified until you test it in your environment.
- You remain responsible for written authorization, laws, rules of engagement and target safety.

## License

Apache-2.0. See [LICENSE](LICENSE).
