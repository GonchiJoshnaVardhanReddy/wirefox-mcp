# Post-Implementation Security Audit Report

**Repository:** `D:\MCP\wirefox-mcp` (`main` branch, base commit `c9ee883`, preserving all prior uncommitted expansion changes)

**Scope:** Independent source-first security review and hardening across Core Governance, Execution/Workflows, Persistence, MCP Server & Transports, Outbound MCP Client Adapters, All 123 Executable Adapters, All 63 Manual Handoff Specifications, Installers, Container Configuration, and Automated Tests.

## 1. Executive Summary

WireFox MCP implements strong architectural guardrails—including fingerprint-bound CLI-only human approvals, explicit mandatory authorization for network interfaces (`interface:<name>`) and Android devices (`device:<serial>`), a centralized `ScopeEngine`, process-tree termination, and SHA-256 evidence persistence.

However, this independent audit identified and remediated **critical (P0)** governance/scope bypasses, **high (P1)** parameter-injection, SSRF, secret-exposure, and HTTP-request-smuggling bugs, and **medium (P2)** parser, flag, installer, and documentation inaccuracies:

- **3 Critical (P0) defects fixed:**
  1. `network=False` complete bypass of domain, URL, IP, and CIDR scope checks in [`ScopeEngine.validate()`](src/wirefox/core/scope.py).
  2. Non-atomic check-then-consume TOCTOU double-spend race on single-use human approvals in [`SqlAlchemyStore`](src/wirefox/storage/db.py) / [`ApprovalService`](src/wirefox/core/approval.py) / [`ExecutionService`](src/wirefox/core/execution.py), plus `IntegrityError` when re-requesting after terminal states.
  3. Fail-open post-filtering and parsing defects in [`CaidoMcpAdapter`](src/wirefox/integrations/adapters/caido_mcp.py) (`_record_in_scope` empty host, `user@host`, IPv6 colon confusion, and unverified host/URL attribution mismatches).
- **20+ High (P1) & 15+ Medium (P2) findings fixed** across outbound MCP adapters (`BurpSuiteAdapter`, `McpClientManager`), execution & rate limiting, logging/redaction, declarative parameter path/host scope validation (`CLIAdapter.validate_execution`), local/cloud/AD/mobile/web/API/network adapters, container defaults, and installer scripts.
- **Honest Readiness & Verification Calibration:** Corrected `MicroBurstAdapter` false `READY` detection against zero-byte Windows Store `pwsh.EXE` App Execution Aliases, upgraded `CodeQLAdapter` to `SafetyClass.SENSITIVE` (`requires_approval=True`) due to repository build script execution during database creation, aligned `burp_suite` and `searchsploit` to `fixture_tested`, added dedicated verification suites covering all 6 core `"tested"` adapters (`tests/test_core_adapters_verification.py`), and added comprehensive security regression tests (`tests/test_security_audit_regressions.py`).

---

## 2. Verified P0 Findings & Remediations

| ID | Component | Root Cause & Exploit Scenario | Remediation Implemented |
| :--- | :--- | :--- | :--- |
| **P0-1** | `src/wirefox/core/scope.py`, `src/wirefox/core/validation.py` | When an operation declared `network=False` (passive API OSINT, local checks, read-only queries), `ScopeEngine.validate()` skipped `_check_host`, `_check_ip_target`, and `_check_cidr_target`, allowing an agent to target off-scope domains (`evil.com`), excluded subdomains (`secret.example.com`), private/CGNAT IPs (`127.0.0.1`, `100.64.0.1`), or IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`). | Always validate `domain`, `url`, `ip`, and `cidr` targets against engagement allow-lists, exclusions, and blocked internal/CGNAT (`100.64.0.0/10`)/IPv4-mapped IPv6 ranges regardless of `op.network`. Gate DNS resolution (`_resolve_and_check`) on `network and resolve`, add OS `loop.getaddrinfo()` fallback in `resolve_host()`, and fail closed on unexpected resolver exceptions. |
| **P0-2** | `src/wirefox/storage/base.py`, `src/wirefox/storage/db.py`, `src/wirefox/core/approval.py`, `src/wirefox/core/execution.py` | Approval consumption verified `status == APPROVED` and then updated the row separately (`TOCTOU`), allowing two concurrent `run_integration` calls with the same single-use `approval_id` to pass verification before consumption. Additionally, re-requesting an approval with identical parameters after terminal states (`CONSUMED`, `REJECTED`, `EXPIRED`) raised a unique-constraint `IntegrityError`. | Implemented atomic conditional SQL update `consume_approval(approval_id, expected_fingerprint, now)` (`WHERE id=:id AND status='approved' AND fingerprint=:fp AND expires_at > :now`, checking `rowcount == 1`). Separated non-consuming `verify_only()` prior to execution queueing and atomic `verify_and_consume()` immediately before adapter invocation. Salted terminal-state fingerprints on subsequent requests. |
| **P0-3** | `src/wirefox/integrations/adapters/caido_mcp.py` | `_host_in_engagement` split on `:` (corrupting IPv6 literals and failing to parse `@` userinfo safely) and failed to block empty hosts or records whose `host` field disagreed with the full `url` field. Also omitted HTTP Bearer header propagation on remote Caido MCP SSE/HTTP transports, omitted `scope_list`, and misclassified empty `[]` JSON arrays. | Replaced `_host_in_engagement` with strict `_parse_strict_host` and `_record_in_scope`, enforcing `urlsplit`, IDNA normalization, `@`/userinfo rejection, host/URL consistency checks, `ctx.scope.validate`, and strict IPv4/IPv6/exclusion checks. Added Bearer token headers, timeout forwarding to `call_allowed_tool`, `scope_list` operation, and allowlisted tool verification during `health_check(deep=True)`. |

---

## 3. Verified P1 Findings & Remediations

### 3.1 Outbound MCP & HTTP Request Smuggling Defense
- **`src/wirefox/mcp_clients/client.py`**: Replaced incorrect `httpx` client usage with `httpx2` matching `mcp==2.3.0` (`McpHttpClientFactory`), disabled environment proxy inheritance (`trust_env=False`), sanitized remote `McpServerMetadata`/`McpTool` display fields via `sanitize_text`, enforced schema size/type bounds (`131_720` bytes, max `500` tools), refactored `_serve` to run bounded concurrent tasks without dropping sessions on individual call failures, added `connect_timeout_seconds` on `send_ping()`, and fixed lock-safe `close()` via `invalidate()`.
- **`src/wirefox/integrations/adapters/burp_mcp.py`**: Fixed mixed-CRLF smuggling bypass in `_split_head_body(..., strict=True)` where `head.replace("\r\n", "\n")` previously hid bare `\n` characters inside `\r\n`-framed request heads; enforced strict rejection of bare CR/LF, blank header lines, `obs-fold`, header-name spaces, port `0`, `CONNECT`, non-`HTTP/1.0|1.1` versions, and non-digit `Content-Length`, with canonical `\r\n` AST re-serialization. Routed calls through `call_allowed_tool`, enforced scope and `excluded_domains` in `websocket_history_search` and `repeater_create`, and redacted proxy history `url` strings.

### 3.2 Governance, Rate Limiting & Secret Sanitization
- **`src/wirefox/core/execution.py`**, **`src/wirefox/core/rate_limit.py`**, **`src/wirefox/core/workflows.py`**, **`src/wirefox/server/http.py`**, **`src/wirefox/server/tools.py`**, **`src/wirefox/integrations/adapters/manual.py`**:
  - Enabled DNS resolution (`resolve=True`) on `SafetyClass.SENSITIVE` network operations.
  - Checked `verify_only` and `rate_limit` *before* acquiring execution semaphores / consuming single-use approvals.
  - Updated `TokenBucket` refill rate and capacity in place instead of resetting token debt.
  - Enforced `engagement.approval_policy` across workflow steps, validated step scope before creating approvals, redacted workflow parameters, and guarded concurrent `workflow_resume` with `_lock` + `_tasks`.
  - Added HTTP `RateLimitMiddleware` (`http_rate_limit_per_minute`) and bracketed IPv6 hosts in `_transport_security`.
  - Disallowed `approval_request` calls for `execution == "manual"` tools and fixed `manual_specs()` `network` flags for network-targeted manual entries.
- **`src/wirefox/core/sanitization.py`**, **`src/wirefox/server/app.py`**, **`src/wirefox/__main__.py`**, **`src/wirefox/cli.py`**, **`src/wirefox/integrations/http.py`**:
  - Wired `configure_logging(settings)` in server startup, `__main__`, and CLI contexts.
  - Extended URL query-parameter redaction to `(?:key|apikey|x-api-key)`, extended JWT regex to cover `alg=none` unsigned tokens (`header.payload.`), added `set`/`frozenset` redaction inside `redact_value`, and redacted HTTP client and CLI error details.

### 3.3 Parameter-Override Scope Bypasses, Code Execution & CLI Flag Injections
- **`src/wirefox/integrations/cli.py`** & **`src/wirefox/integrations/adapters/_util.py`**:
  - Added `CLIAdapter.validate_execution()` and declarative `scoped_path_params` / `scoped_host_params` enforced before execution on both `CLIAdapter` and `MultiStepCLIAdapter`.
  - Added `reject_unc_path()`, `validate_cli_token()` (rejecting leading `-` flags and control chars), `bounded_int()`, and `validated_local_path(..., require_file/require_dir)`.
- **Adapter Execution & Code-Execution Hardening:**
  - `MicroBurstAdapter` (`cloud_security.py`): Removed arbitrary `params["module_path"]` `Import-Module` execution, added zero-byte Windows Store `pwsh.EXE` alias detection in `resolve_binary()`, and added `Get-Module -ListAvailable MicroBurst` validation in `health_check(deep=True)`.
  - `CodeQLAdapter` (`code_security.py`): Elevated `safety` from `PASSIVE` to `SafetyClass.SENSITIVE` with `requires_approval=True` because `codeql database create` builds the target repository.
  - `GhidraAdapter` (`mobile_security.py`): Renamed `_binary()` -> `resolve_binary()` so `IntegrationRegistry` respects `WIREFOX_GHIDRA_HEADLESS_PATH`, and required explicit `engagement.authorized_targets["path"]` when supplying `post_script`.
  - `NmapAdapter` (`active_scan.py`): Restricted custom `scripts` exclusively to approval-gated `vulnerability_scan`, blocked leading-dash script names, validated `scan_type`, and inserted `"--"` before the target.
  - `HttpxAdapter` (`active_scan.py`): Disabled `-follow-redirects` to eliminate unvalidated SSRF redirect hops.
  - `TruffleHogAdapter` (`code_security.py`): Validated `git_scan` local paths via `validated_local_path`, disallowed `verify=True` under `network=False`, and enforced `--no-verification`.
  - `SemgrepAdapter` (`vuln_local.py`): Disallowed remote `http://`/`https://` ruleset configs when `network=False`.
  - `SteampipeAdapter` (`cloud_security.py`): Blocked `SELECT ... INTO`, `pg_*`, `lo_*`, `dblink*`, `set_config`, `current_setting`, and leading-dash benchmark identifiers.
  - `PostmanAdapter` (`web_api_testing.py`): Reconstructed structured `url` objects lacking `"raw"`, rejected unresolved `{{var}}` URL hosts, and rejected collections containing `"event"` pre-request/test scripts.
  - `LdapSearchAdapter` (`ad_security.py`): Added `scoped_host_params = ("server",)`, `--` delimiter before LDAP filter, leading-dash rejection and credential-attribute blocklist (`userPassword`, `unicodePwd`, `ms-Mcs-AdmPwd`, etc.), and `retain_raw_output = False`.
  - `DrozerAdapter` (`mobile_security.py`): Restricted `server` strictly to loopback addresses (`127.0.0.1`, `localhost`, `[::1]`) and unified execution onto `CLIAdapter.execute()` via `build_stdin()` so scope validation, truncation warnings, and non-zero exit codes propagate accurately.
  - **Pre-Emission Scope Filtering & Service SSRF Guards:** Applied strict `validate_service_url()` inside `execute()` across self-hosted HTTP/API adapters (`ZapAdapter`, `SonarQubeAdapter`, `DependencyTrackAdapter`, `NetBoxAdapter`, `OsvApiAdapter`, `CensysAdapter`, `WappalyzerAdapter`, `InteractshAdapter`, `FaradayAdapter`, `DradisAdapter`), UUID validation on Dependency-Track project IDs, URL encoding on `HibpAdapter`, origin validation on `VirusTotalAdapter` pagination (`links.next`) and `CommonCrawlAdapter` (`cdx-api`), and domain/URL scope filtering before emitting `ip`/`dns_record`/`subdomain`/`url` across `DnsreconAdapter`, `FierceAdapter`, `MassDnsAdapter`, `OtxAdapter`, `ParamSpiderAdapter`, `CrtShAdapter`, `ShodanAdapter`, `SecurityTrailsAdapter`, `ZoomEyeAdapter`, `SubfinderAdapter`, `AmassAdapter`, `TheHarvesterAdapter`, `GauAdapter`.
  - **Secret/Raw Output Suppression & Archive Bounds:** Set `retain_raw_output = False` across `TrivyAdapter`, `SemgrepAdapter`, `GitleaksAdapter`, `CheckovAdapter`, `KicsAdapter`, `KubescapeAdapter`, `LynisAdapter`, `LdapSearchAdapter`; stopped persisting unredacted `capture.mitm` artifacts and redacted endpoint URLs in `MitmproxyAdapter`; redacted JWTs from `output.command` in `JwtToolAdapter`; added 128 MiB total / 64 MiB member uncompressed zip-bomb limits in `_ingest_bloodhound_zip` (`ad_security.py`).

### 3.4 Installer & Container Hardening
- **`docker-compose.yml` & `Dockerfile`**: Required explicit `WIREFOX_MCP_HTTP_AUTH_TOKEN` and `POSTGRES_PASSWORD` (removed empty token crash-loop and `change-me` fallback default), and switched container `HEALTHCHECK` to `wirefox doctor`.
- **`scripts/install/arch.sh` & `debian-ubuntu.sh`**: Removed broken `go install` of Rust `feroxbuster`, moved `ffuf`/`gobuster`/`fierce`/`dnsrecon` to reliable `go install`/`pipx`, added `DEBIAN_FRONTEND=noninteractive`, Go 1.22+ and `PATH` notes.
- **`scripts/install/windows.ps1`**: Fixed PowerShell parameter-name collision (`$Args` shadowing automatic `$args` in `Invoke-Step` — discovered and verified via `-DryRun`), added `$LASTEXITCODE` checks, mid-session `$env:PATH` refresh after minimal installs, and the `net` profile.

---

## 4. Verified P2 Bugs Fixed

- **ROADtools SQLite Parser (`cloud_security.py`)**: Corrected `RoadtoolsAdapter` against actual ROADtools CLI behavior (`roadrecon gather` stores data in `roadrecon.db` SQLite rather than JSON) by reading `roadrecon.db` in read-only SQLite mode when `roadrecon.json` is absent.
- **TShark `-T ek` Lists (`network_analysis.py`)**: Extracted list-valued `ip_ip_src`, `ip_ip_dst`, `dns_dns_qry_name`, `http_http_host` entries cleanly via `as_list()`.
- **OSV & GitHub Scoped npm Specs (`intel.py`, `passive_api.py`)**: Fixed `@scope/pkg@version` splitting (`npm:@angular/core@17.0.0`) so scoped packages no longer corrupt package name vs version.
- **LDIF Base64 Attributes (`_util.py`)**: Added base64 decoding for `attr:: value` records (including multi-line folded continuations) in `parse_ldif_records()`.
- **DNS CAA Attributes (`dns.py`)**: Decoded `bytes` tags and values before populating structured item `attributes` (prevented `"b'issue'"` string representations).
- **WPScan, Dirsearch, Prowler, SharpHound, SMBMap, CloudSplaining, PacketStorm, Schemathesis, Cartography, Faraday, Dradis**: Added `references.cve` parsing (`wpscan`), `-q` (`dirsearch`), `-f` region flag and removed deprecated `--quiet` (`prowler`), `--nozip` raw JSON ingestion (`sharphound`), `WRITE ONLY` share detection & comment redaction (`smbmap`), combined `inline_policies` + `customer_managed_policies` iteration (`cloudsplaining`), `cves` string guard (`packetstorm`), `failure.text` fallback (`schemathesis`), `success_return_codes=(0,)` and honest `synced` flag (`cartography`), `..` slug prevention (`faraday`), `#[...]#` Dradis markup escaping & dict/list response wrappers (`dradis`), and parameterized `host`/`name` token bounds (`naabu`, `rustscan`, `netdiscover`, `arp_scan`, `kube_bench`, `searchsploit`, `whois`, `theharvester`, `gau`, `nuclei`, `kiterunner`, `ffuf`).

---

## 5. Residual Risks & Operational Boundaries

1. **Unverified `template` Adapters (`42` entries)**: Adapters tagged `verification="template"` implement full schemas, validation, and parsers from documentation, but have not been exercised end-to-end against live external services or binary outputs in this build environment. Always verify behavior on a staging target before field use.
2. **External Binary Behavior & DNS Rebinding**: `ScopeEngine` resolves hostnames at validation time (`OP.network=True`), which reduces but cannot completely eliminate TOCTOU DNS rebinding or shared-hosting SNI/Host-header mismatches inside third-party CLI binaries (`nmap`, `nuclei`, `httpx`, `sql` clients). Keep human approvals (`--ttl-minutes` tightly scoped) and OS/egress firewall rules in place.
3. **Platform Specifics**: Linux-only network tools (`netdiscover`, `arp-scan`, `tcpdump`) and root-raw-socket scan modes require a Unix/Linux host (or WSL2/container with explicit capabilities) and cannot run natively on Windows 11.
