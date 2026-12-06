# Configuration

WireFox uses `pydantic-settings`. Every setting is available as an environment variable with the `WIREFOX_` prefix, or in a `.env` file in the working directory. Environment variables win over `.env`.

Start from [`.env.example`](../.env.example). Never commit a real `.env`.

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Runtime

| Variable | Default | Description |
| --- | --- | --- |
| `WIREFOX_ENVIRONMENT` | `development` | `development`, `test` or `production` |
| `WIREFOX_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |
| `WIREFOX_LOG_JSON` | `true` | Structured JSON logs; set `false` for human-readable logs |
| `WIREFOX_APP_NAME` | `WireFox MCP` | Display name |
| `WIREFOX_APP_VERSION` | `0.1.0` | Reported server version |

## Storage

| Variable | Default | Description |
| --- | --- | --- |
| `WIREFOX_DATA_DIR` | `./data` | Evidence, artifacts, reports and the default SQLite directory |
| `WIREFOX_DATABASE_URL` | `sqlite+aiosqlite:///./data/wirefox.db` | SQLAlchemy async URL. `sqlite:///` and `postgresql://` are normalized automatically |
| `WIREFOX_RETENTION_DAYS` | `30` | Retention window used by `purge_expired` |
| `WIREFOX_NEO4J_URI` | empty | Enables the Neo4j mirror, e.g. `neo4j+s://...` |
| `WIREFOX_NEO4J_USERNAME` | `neo4j` | Neo4j username |
| `WIREFOX_NEO4J_PASSWORD` | empty | Neo4j password |
| `WIREFOX_NEO4J_DATABASE` | `neo4j` | Neo4j database name |

PostgreSQL requires the optional extra:

```bash
pip install -e ".[postgres]"
export WIREFOX_DATABASE_URL="postgresql+asyncpg://wirefox:password@127.0.0.1:5432/wirefox"
```

SQLite runs with WAL, foreign keys and a 30-second busy timeout. Neo4j is optional; SQL always keeps the authoritative asset and relationship records.

## MCP transport

| Variable | Default | Description |
| --- | --- | --- |
| `WIREFOX_TRANSPORT` | `stdio` | `stdio` or `streamable-http` |
| `WIREFOX_MCP_HTTP_HOST` | `127.0.0.1` | HTTP bind host |
| `WIREFOX_MCP_HTTP_PORT` | `8765` | HTTP bind port |
| `WIREFOX_MCP_HTTP_PATH` | `/mcp` | Streamable HTTP endpoint |
| `WIREFOX_MCP_HTTP_AUTH_TOKEN` | empty | Bearer token. Required for HTTP unless insecure mode is explicitly enabled |
| `WIREFOX_ALLOW_INSECURE_HTTP` | `false` | Permit HTTP without a token. Isolated local testing only |
| `WIREFOX_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Comma-separated Host-header allow-list |
| `WIREFOX_MCP_ALLOWED_ORIGINS` | `http://localhost:*,http://127.0.0.1:*` | Comma-separated Origin allow-list |
| `WIREFOX_HTTP_RATE_LIMIT_PER_MINUTE` | `120` | Inbound HTTP request budget (reserved for deployment controls) |

The server refuses to start Streamable HTTP with no token unless `WIREFOX_ALLOW_INSECURE_HTTP=true`. Requests must send `Authorization: Bearer <token>`. The token comparison is constant-time. DNS-rebinding protection validates Host and Origin headers.

## Execution limits

| Variable | Default | Description |
| --- | --- | --- |
| `WIREFOX_MAX_CONCURRENCY` | `4` | Global adapter concurrency (1-64) |
| `WIREFOX_MAX_TARGETS` | `256` | Reserved; not currently enforced. Workflow fan-out is capped per step |
| `WIREFOX_DEFAULT_TIMEOUT_SECONDS` | `300` | Default operation timeout |
| `WIREFOX_MAX_OUTPUT_BYTES` | `8388608` | Per-process stdout/stderr cap |
| `WIREFOX_DEFAULT_RPS` | `5.0` | Reserved; the engagement's `max_rps` is authoritative |
| `WIREFOX_HTTP_TIMEOUT_SECONDS` | `30` | HTTP adapter timeout |
| `WIREFOX_HTTP_MAX_RETRIES` | `3` | Retries for retryable HTTP statuses |
| `WIREFOX_HTTP_MAX_RESPONSE_BYTES` | `20971520` | HTTP response cap |
| `WIREFOX_HTTP_VERIFY_TLS` | `true` | Verify TLS certificates for API adapters |
| `WIREFOX_HTTP_TRUST_ENV` | `false` | Honor `HTTP(S)_PROXY` for adapter HTTP calls |
| `WIREFOX_TOOL_HEALTH_CACHE_SECONDS` | `120` | Tool status cache |
| `WIREFOX_PASSTHROUGH_ENV` | empty | Comma-separated environment variables passed to child tools. Use sparingly |
| `WIREFOX_DISABLED_TOOLS` | empty | Comma-separated integration keys to disable |
| `WIREFOX_TOOL_PATHS` | empty | JSON map (`{"nmap":"/opt/nmap"}`) or `key=path,key2=path2` overrides pointing WireFox at custom user-managed binaries |
| `WIREFOX_BINARY_<TOOL_KEY>` | empty | Per-tool executable path override (e.g. `WIREFOX_BINARY_HTTPX=/usr/bin/httpx-toolkit`); takes precedence over `WIREFOX_TOOL_PATHS` and `PATH` |

Child processes receive a minimal environment (`PATH`, `GOPATH`/`GOBIN`, home, temp and OS essentials) plus only the variables listed in `WIREFOX_PASSTHROUGH_ENV`. API credentials are not passed to CLI tools unless you explicitly add them there. WireFox always executes the discovered user-managed binary and never installs duplicates or overwrites existing tool configurations.

## Governance

| Variable | Default | Description |
| --- | --- | --- |
| `WIREFOX_SCOPE_REQUIRED` | `true` | Keep enabled. Disabling it removes the engagement requirement |
| `WIREFOX_BLOCK_PRIVATE_IPS` | `true` | Block RFC1918, loopback, link-local and reserved addresses |
| `WIREFOX_LAB_MODE` | `false` | Sets `block_private_ips=false` for lab use. The engagement must still allow private IPs |
| `WIREFOX_ALLOW_AGENT_SCOPE_CREATION` | `false` | Allow MCP clients to create/close engagements |
| `WIREFOX_REQUIRE_EXPLICIT_TARGET_AUTHORIZATION` | `false` | Require explicit per-class `authorized_targets` for non-network targets (`interface` and `device` ALWAYS require explicit exact authorization regardless of this setting) |
| `WIREFOX_MAX_REDIRECTS` | `5` | HTTP redirect limit for adapters that follow redirects |

`WIREFOX_SCOPE_REQUIRED=false` is intended only for isolated development. Do not use it against real targets.

## Burp Suite MCP

The local Burp integration is disabled by default. It talks to PortSwigger's
official Burp MCP Server BApp; see [Burp Suite Community](burp-community.md).

| Variable | Default | Description |
| --- | --- | --- |
| `WIREFOX_BURP_SUITE_ENABLED` | `false` | Enable the `burp_suite` adapter |
| `WIREFOX_BURP_SUITE_TRANSPORT` | `sse` | `sse`, `stdio` or `streamable-http` |
| `WIREFOX_BURP_SUITE_URL` | `http://127.0.0.1:9876` | SSE root or full Streamable HTTP URL. `/mcp` is never appended automatically |
| `WIREFOX_BURP_SUITE_STDIO_COMMAND` | empty | STDIO proxy executable, e.g. `java` |
| `WIREFOX_BURP_SUITE_STDIO_ARGS` | empty | Shell-style arguments for the proxy |
| `WIREFOX_BURP_SUITE_CONNECT_TIMEOUT_SECONDS` | `10` | Connect/initialize timeout |
| `WIREFOX_BURP_SUITE_CALL_TIMEOUT_SECONDS` | `60` | Per remote-tool call timeout |
| `WIREFOX_BURP_SUITE_MAX_OUTPUT_BYTES` | `2097152` | Remote result and artifact cap |
| `WIREFOX_BURP_SUITE_MAX_REQUEST_BYTES` | `1048576` | Raw request/content cap |
| `WIREFOX_BURP_SUITE_MAX_HISTORY_ITEMS` | `100` | Maximum history page size |
| `WIREFOX_BURP_SUITE_ALLOW_REMOTE_ENDPOINT` | `false` | Allow a non-loopback endpoint; HTTPS is then required |

The endpoint is a local integration endpoint, not an assessment target. Loopback
is permitted for this connection only and does not relax private-IP blocking for
scan targets. Burp being unavailable never blocks WireFox startup.

## Caido MCP

The Caido MCP integration is disabled by default (`WIREFOX_CAIDO_MCP_ENABLED=false`)
and restricted to a read-only allowlist. See [Caido MCP](caido-mcp.md).

| Variable | Default | Description |
| --- | --- | --- |
| `WIREFOX_CAIDO_MCP_ENABLED` | `false` | Enable the `caido_mcp` read-only adapter |
| `WIREFOX_CAIDO_MCP_TRANSPORT` | `stdio` | `stdio`, `sse` or `streamable-http` |
| `WIREFOX_CAIDO_MCP_URL` | `http://127.0.0.1:4100/mcp` | Remote SSE or Streamable HTTP URL |
| `WIREFOX_CAIDO_MCP_COMMAND` | `npx` | STDIO launcher executable |
| `WIREFOX_CAIDO_MCP_ARGS` | empty | Launcher args (e.g. `-y @caido/mcp-server@4.0.0`) |
| `WIREFOX_CAIDO_URL` | `http://127.0.0.1:8080` | Local Caido instance URL |
| `WIREFOX_CAIDO_ACCESS_TOKEN` | empty | PAT / Bearer token (`SecretStr`), redacted everywhere |
| `WIREFOX_CAIDO_MCP_MAX_HISTORY_ITEMS` | `100` | Maximum history records per query |
| `WIREFOX_CAIDO_MCP_ALLOW_REMOTE_ENDPOINT` | `false` | Require HTTPS if remote endpoints are explicitly allowed |

## API credentials

Credentials are read only by the adapters that declare them. A missing required credential produces `API_KEY_REQUIRED`, not a fake success.

| Variable | Adapter | Required |
| --- | --- | --- |
| `WIREFOX_SHODAN_API_KEY` | Shodan | Yes |
| `WIREFOX_CENSYS_API_ID` + `WIREFOX_CENSYS_API_SECRET` | Censys | Yes |
| `WIREFOX_CENSYS_BASE_URL` | Censys endpoint | No (default `https://search.censys.io/api/v2`) |
| `WIREFOX_VIRUSTOTAL_API_KEY` | VirusTotal | Yes |
| `WIREFOX_URLSCAN_API_KEY` | URLScan | No (public search may work; key raises limits) |
| `WIREFOX_SECURITYTRAILS_API_KEY` | SecurityTrails | Yes |
| `WIREFOX_ALIENVAULT_OTX_API_KEY` | AlienVault OTX | No |
| `WIREFOX_GREYNOISE_API_KEY` | GreyNoise | No (community endpoint) |
| `WIREFOX_HIBP_API_KEY` | Have I Been Pwned | Yes |
| `WIREFOX_GITHUB_TOKEN` | GitHub code search | Yes |
| `WIREFOX_FOFA_API_KEY` + `WIREFOX_FOFA_EMAIL` | FOFA | Both required by the adapter |
| `WIREFOX_ZOOMEYE_API_KEY` | ZoomEye | Yes |
| `WIREFOX_NVD_API_KEY` | NIST NVD | No (raises rate limits) |
| `WIREFOX_ZAP_URL` + `WIREFOX_ZAP_API_KEY` | OWASP ZAP | URL required; key optional |
| `WIREFOX_SONARQUBE_URL` + `WIREFOX_SONARQUBE_TOKEN` | SonarQube | Both required |
| `WIREFOX_DEPENDENCY_TRACK_URL` + `WIREFOX_DEPENDENCY_TRACK_API_KEY` | Dependency-Track | Both required |
| `WIREFOX_NETBOX_URL` + `WIREFOX_NETBOX_TOKEN` | NetBox | Both required |
| `WIREFOX_OSV_API_URL` | OSV API | No (default `https://api.osv.dev`) |
| `WIREFOX_WAPPALYZER_API_URL` + `WIREFOX_WAPPALYZER_API_KEY` | Wappalyzer API | Key required for remote lookup API |
| `WIREFOX_INTERACTSH_SERVER` + `WIREFOX_INTERACTSH_TOKEN` | Interactsh OOB probe | Optional custom server / token |
| `WIREFOX_PACKETSTORM_API_URL` + `WIREFOX_PACKETSTORM_API_KEY` | Packet Storm Security | Key required (`API_KEY_REQUIRED` if unset) |
| `WIREFOX_GHIDRA_HEADLESS_PATH` | Ghidra `analyzeHeadless` | Optional override if not on `PATH` |
| `WIREFOX_FARADAY_URL` + `WIREFOX_FARADAY_TOKEN` | Faraday REST API | Both required |
| `WIREFOX_DRADIS_URL` + `WIREFOX_DRADIS_API_TOKEN` | Dradis REST API | Both required |

Self-hosted URLs must use HTTPS unless they point at localhost. This prevents accidentally sending tokens over plaintext.

The following credentials exist in settings but are reserved for manual-only integrations and are not used by an executable adapter in this version: `WIREFOX_DEFECTDOJO_URL`, `WIREFOX_DEFECTDOJO_API_KEY`, `WIREFOX_MOBSF_URL`, `WIREFOX_MOBSF_API_KEY`, `WIREFOX_BURP_ENTERPRISE_URL`, `WIREFOX_BURP_ENTERPRISE_API_KEY`, `WIREFOX_VULNERS_API_KEY`.

## Secret handling

- Settings that hold secrets use `SecretStr`.
- `wirefox config` prints `***` for configured secrets and `null` for unset ones.
- Audit records redact secret-like keys recursively.
- Logs avoid request headers and raw credentials.
- URLs with embedded credentials are rejected.
- Error messages redact URL userinfo and query values that look secret.

Redaction is defense in depth, not permission to put secrets in target URLs or tool parameters.

## Precedence and troubleshooting

1. Process environment variables.
2. `.env` in the current working directory.
3. Field defaults.

Check what the process sees:

```bash
wirefox config
wirefox doctor
```

`wirefox config` shows the effective non-secret configuration and credential presence. If a value looks wrong, confirm you are running from the expected directory and that no shell profile exports an older `WIREFOX_*` value.
