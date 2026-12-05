# Caido MCP Integration

WireFox includes an experimental outbound MCP client adapter (`caido_mcp`) for integrating with a local Caido instance via an authenticated Caido MCP server (for example `@caido/mcp-server` or `caido-community/mcp-server`).

`caido_mcp` is **disabled by default** (`WIREFOX_CAIDO_MCP_ENABLED=false`) and operates under a **strictly read-only tool allowlist**.

## Security Architecture Review

Integrating an interactive interception proxy MCP server carries specific risks that WireFox mitigates defensively:

1. **Prompt Injection from Captured Traffic**: Untrusted HTTP responses and remote MCP tool descriptions are never trusted as policy. Captured traffic is filtered through redaction rules and capped by `WIREFOX_CAIDO_MCP_MAX_OUTPUT_BYTES` and `WIREFOX_CAIDO_MCP_MAX_HISTORY_ITEMS`.
2. **Scope Bypass Prevention**: Proxy history, WebSocket frames, findings and sitemap records returned by Caido are post-filtered against the active engagement's authorized domains, IP ranges and exclusions (`is_domain_within_scope` and CIDR checks). Out-of-scope or unattributable entries are dropped and tallied in metadata instead of returned.
3. **Read-Only Enforcement**: Only explicit read-only operations are exposed by WireFox:
   - `caido_capabilities` (discover tools/schemas and report verified read-only coverage)
   - `caido_health_check` (deep enablement, transport, connection and schema inspection)
   - `proxy_history_search` (scope-filtered HTTP request/response history)
   - `proxy_history_read` (single bounded request/response lookup by ID)
   - `findings_list` (read Caido findings filtered to in-scope targets)
   - `sitemap_list` (enumerate in-scope hosts/paths from the Caido sitemap)
   - `scope_list` (inspect remote Caido scope rules)
4. **Disallowed Active / Mutating Surface**: Repeater request sending, active tampering, tamper/match-and-replace creation, project deletion and scope modification tools are **excluded** from WireFox's remote tool allowlist.
5. **Loopback & Credential Controls**: Non-loopback endpoints are rejected unless `WIREFOX_CAIDO_MCP_ALLOW_REMOTE_ENDPOINT=true` and TLS (`https://`) is used. `WIREFOX_CAIDO_ACCESS_TOKEN` is stored as `SecretStr` and redacted from logs, audit entries and normalized outputs.

## Configuration

See [Configuration](configuration.md) and [`.env.example`](../.env.example).

| Variable | Default | Purpose |
| --- | --- | --- |
| `WIREFOX_CAIDO_MCP_ENABLED` | `false` | Opt-in enablement flag |
| `WIREFOX_CAIDO_MCP_TRANSPORT` | `stdio` | `stdio`, `sse` or `streamable-http` |
| `WIREFOX_CAIDO_MCP_URL` | `http://127.0.0.1:4100/mcp` | Remote URL for SSE or Streamable HTTP |
| `WIREFOX_CAIDO_MCP_COMMAND` | `npx` | Executable used when transport is `stdio` |
| `WIREFOX_CAIDO_MCP_ARGS` | empty | Shell-style args (recommend pinned version, e.g. `-y @caido/mcp-server@4.0.0`) |
| `WIREFOX_CAIDO_URL` | `http://127.0.0.1:8080` | Local Caido GraphQL/HTTP instance URL |
| `WIREFOX_CAIDO_ACCESS_TOKEN` | empty | Bearer / PAT passed securely via env (`CAIDO_ACCESS_TOKEN`) or header |
| `WIREFOX_CAIDO_MCP_CONNECT_TIMEOUT_SECONDS` | `10` | Connection/initialize timeout |
| `WIREFOX_CAIDO_MCP_CALL_TIMEOUT_SECONDS` | `60` | Per remote-tool call timeout |
| `WIREFOX_CAIDO_MCP_MAX_OUTPUT_BYTES` | `2097152` | Per-call response cap |
| `WIREFOX_CAIDO_MCP_MAX_HISTORY_ITEMS` | `100` | Maximum items returned from history queries |
| `WIREFOX_CAIDO_MCP_ALLOW_REMOTE_ENDPOINT` | `false` | Require HTTPS if non-loopback endpoint is allowed |

Verify status before use:

```bash
wirefox tools status caido_mcp --deep
wirefox tools describe caido_mcp
```

## Verification Note

In the current build environment, `caido_mcp` is `verification=fixture_tested`: all capability checks, allowlist gates, scope filters and secret redaction were verified against mocked outbound MCP sessions. Live interoperability with your local Caido instance version should be confirmed via `wirefox tools status caido_mcp --deep`.
