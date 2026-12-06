# Troubleshooting

Start with:

```bash
wirefox version
wirefox config
wirefox doctor
wirefox tools list --deep
```

`wirefox doctor` checks the database, graph state, emergency stop and every integration status. It exits non-zero only when the database check fails; integration warnings are informational.

## Server and transport

### `Streamable HTTP requires WIREFOX_MCP_HTTP_AUTH_TOKEN`

The HTTP transport refuses to start without a token. Set a strong token:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
export WIREFOX_MCP_HTTP_AUTH_TOKEN="..."
```

`WIREFOX_ALLOW_INSECURE_HTTP=true` bypasses the check for isolated local testing only.

### HTTP requests return 401

- Send `Authorization: Bearer <token>` exactly.
- Confirm the client and server see the same token; restart the server after changing the environment.
- Reverse proxies must preserve the `Authorization` header.

### HTTP requests fail Host/Origin validation

DNS-rebinding protection rejects hosts and origins not in the allow-list. Add the public hostname to `WIREFOX_ALLOWED_HOSTS` and the browser/client origin to `WIREFOX_MCP_ALLOWED_ORIGINS`. Do not disable the protection; configure it.

### STDIO client cannot connect or sees garbage

- STDIO servers must not write anything to stdout except MCP messages. WireFox logs to stderr; check that wrappers or `print` statements are not polluting stdout.
- Use the absolute path to the virtual environment's `wirefox-mcp` launcher.
- On Windows, use `wirefox-mcp.exe` or the `.venv\Scripts\wirefox-mcp.exe` path.
- Make sure the client's `command` and `env` are correct; a different working directory changes which `.env` is loaded.

### Port already in use

Change `WIREFOX_MCP_HTTP_PORT` or stop the conflicting process. On Windows: `Get-NetTCPConnection -LocalPort 8765`. On POSIX: `ss -ltnp | grep 8765`.

## Storage

### `database` check fails in doctor

- Confirm the parent directory of the SQLite file exists and is writable.
- `WIREFOX_DATA_DIR` is created on startup, but a custom database URL may point elsewhere.
- For PostgreSQL, confirm the server is running, the database exists, the user/password are correct and `asyncpg` is installed (`pip install -e ".[postgres]"`).
- URL schemes are normalized (`sqlite:///` → `sqlite+aiosqlite:///`, `postgresql://` → `postgresql+asyncpg://`), but malformed URLs still fail.

### `database is locked` (SQLite)

SQLite allows one writer at a time. WireFox sets WAL and a 30-second busy timeout, but concurrent workflows and external readers can still contend. Reduce `WIREFOX_MAX_CONCURRENCY`, stop duplicate server instances using the same file, or move to PostgreSQL.

### Data disappeared after moving the project

Evidence and report paths are stored relative to `WIREFOX_DATA_DIR`. If you move the data directory, move the database and the `evidence/` and `reports/` subdirectories together, and point `WIREFOX_DATA_DIR` at the new location.

### Schema errors after an upgrade

The current release creates missing tables but does not migrate changed columns. Restore a backup or recreate the database if a schema change is incompatible. Check release notes before upgrading.

## Scope and approvals

### `SCOPE_DENIED`

Read the `details`/reason. Common causes:

- Target is not a subdomain of an authorized domain, or is in an excluded domain.
- IP is outside every authorized CIDR, or inside an excluded range.
- Target is a private, loopback, link-local or reserved address and private IPs are blocked.
- The engagement is closed, expired or outside its testing window.
- The method is denied or not in the allow-list.
- DNS resolution produced an address outside scope.
- The target format does not match the operation's target kinds (for example, passing an email to a domain-only operation).
- Live network interface captures (`interface:<name>`) or Android device inspections (`device:<serial>`) were attempted without an exact explicit `--authorize` entry on the engagement. Wildcards and inferred domain/CIDR authorizations are always rejected for `interface` and `device`.

Run `scope_check` before executing to see the decision without side effects.

### `APPROVAL_REQUIRED`

The operation is intrusive/sensitive or the engagement policy requires approval. Create a request with `approval_request` or `exploit_validation_plan`, then have a human approve it:

```bash
wirefox approvals-pending
wirefox approvals approve apr_... --by "Jane Operator" --ttl-minutes 60
```

Do not guess or reuse an approval ID.

### `APPROVAL_INVALID`

- The approval is for a different engagement, tool, operation, target or parameter set.
- The approval expired, was rejected or was already consumed.
- The target normalization differs (trailing dot, URL case, default port, parameter ordering).

Approvals are single-use. If execution failed after consumption, request a new approval.

### Approval not visible in `approvals-pending`

Only pending approvals are listed. Check `approvals list` (including approved/rejected/expired) and confirm the engagement ID.

### `EMERGENCY_STOP_ACTIVE`

Everything is blocked until an operator clears the stop:

```bash
wirefox emergency-stop --clear --by "Jane Operator" --reason "incident resolved"
```

Investigate why the stop was activated before clearing it.

## Integrations

### `NOT_INSTALLED`

The binary is not on `PATH` for the server process. Install it and confirm the same user/environment can run it:

```bash
wirefox tools status nmap --deep
```

Container deployments do not include security tools unless you add them.

### `API_KEY_REQUIRED`

Set the credential in the server environment or `.env`, then restart. `wirefox config` shows which credentials are configured without printing values.

### `CONFIGURATION_ERROR`

Usually a self-hosted URL or credential pair is missing or invalid:

- ZAP requires `WIREFOX_ZAP_URL`.
- SonarQube requires URL and token.
- Dependency-Track requires URL and key.
- NetBox requires URL and token.
- Wappalyzer API requires `WIREFOX_WAPPALYZER_API_KEY`.
- Packet Storm reports `API_KEY_REQUIRED` unless `WIREFOX_PACKETSTORM_API_KEY` is configured.
- Faraday and Dradis require their respective URL and API token.
- Cartography requires `WIREFOX_NEO4J_URI` (it reuses WireFox's Neo4j backend).
- Caido MCP is disabled (`DISABLED`) until `WIREFOX_CAIDO_MCP_ENABLED=true` (see [Caido MCP](caido-mcp.md)).
- Self-hosted URLs must use HTTPS unless they are localhost. This prevents accidentally sending tokens over plaintext.

### `TOOL_NOT_READY` / Kali Linux `httpx` collision / binary outside `PATH`

The adapter's readiness check failed. Run `wirefox tools discover` or `wirefox tools status <key> --deep` to inspect the resolved path, dependency check, compatibility output, and OS-specific install instructions.

- **Binary already installed outside `PATH`**: Set `WIREFOX_BINARY_<TOOL_KEY>=/path/to/binary` or `WIREFOX_TOOL_PATHS='{"key":"/path/to/binary"}'`. WireFox uses your existing binary directly instead of reinstalling a duplicate copy.
- **Kali `httpx` vs `httpx-toolkit`**: Kali's `/usr/bin/httpx` may belong to Python's `python3-httpx` package while ProjectDiscovery's scanner is `/usr/bin/httpx-toolkit`. WireFox rejects Python `httpx` automatically and uses `httpx-toolkit` (or set `WIREFOX_BINARY_HTTPX`).
- **Missing companion dependency (`MISSING_DEPENDENCY`)**: E.g., Ghidra requires JDK 17+, MicroBurst requires the `MicroBurst` PowerShell module, and CodeQL requires language extractor packs. Install the companion dependency without reinstalling the main binary.

### `MANUAL_HANDOFF`

The tool is intentionally manual-only. WireFox will not execute it. Present the handoff plan to the operator. This is not a bug and there is no flag to enable execution.

### Burp Suite MCP is `DISABLED` or `CONFIGURATION_ERROR`

- `DISABLED` is expected until you set `WIREFOX_BURP_SUITE_ENABLED=true`.
- Install and enable the Burp MCP Server BApp, then confirm its host/port.
- For SSE, use the root URL such as `http://127.0.0.1:9876`.
- For Streamable HTTP, use the full endpoint including `/mcp`. WireFox never
  appends `/mcp` automatically.
- Remote endpoints are refused unless `WIREFOX_BURP_SUITE_ALLOW_REMOTE_ENDPOINT=true`,
  and they must use HTTPS.
- For the STDIO proxy, confirm `WIREFOX_BURP_SUITE_STDIO_COMMAND` exists and that
  Java is available via `PATH` or `JAVA_HOME`.

Run the deep diagnostics:

```bash
wirefox tools status burp_suite --deep
wirefox tools describe burp_suite --deep
```

The deep check verifies connection, initialization, server info, tools, schemas
and supported operations. It reports edition as `unknown` unless Professional-only
tools provide reliable evidence.

### Burp history is empty or items are dropped

- Confirm the traffic actually passed through Burp Proxy.
- History reads are filtered to the engagement scope. Out-of-scope and
  unattributable items are counted in `filtered_reasons`, not returned.
- `proxy_history_read` uses a zero-based `index` because Burp MCP has no
  read-by-ID tool.
- WebSocket attribution is payload-based. A message that does not contain the
  target host is dropped.

### `repeater_create` did not send the request

That is correct. Burp MCP exposes no remote Repeater-send tool. `repeater_create`
only creates a tab and reports `sent: false`. Use `http_request` with a human
approval when you intend to send traffic.

### A CLI tool hangs or times out

- The operation timeout is per `OperationSpec`/`WIREFOX_DEFAULT_TIMEOUT_SECONDS`.
- WireFox kills the process tree on timeout.
- A tool may wait on stdin; adapters that need stdin pass it explicitly.
- Check whether the tool prompts for confirmation or a license. Use its non-interactive flags in the adapter.
- Reduce target size or rate.

### Output is truncated

`WIREFOX_MAX_OUTPUT_BYTES` caps stdout/stderr per process. Raise it if you need full output, but be aware of memory and disk use. Evidence records the truncation.

### A parser returns zero results but the tool worked

- Confirm the tool's output format matches the parser (JSON mode, correct flags).
- Check the evidence file for raw output.
- Tool versions change output; pin versions and update parsers with tests.
- Some tools write to stderr or a file instead of stdout; check the adapter.

### API returns 401/403/429

- 401/403: invalid or missing credential, or the account lacks API access.
- 429: rate limit. WireFox retries retryable statuses with backoff, but you may need to lower `WIREFOX_DEFAULT_RPS`, wait, or upgrade the API plan.
- Some APIs require a user agent or a specific endpoint; check `docs/configuration.md`.

### TLS errors against self-hosted services

Use a valid certificate. Do not disable `WIREFOX_HTTP_VERIFY_TLS` in production. For a lab, use a trusted internal CA rather than disabling verification.

## Workflows

### Workflow stuck in `waiting_approval`

Approve the pending approval and call `workflow_resume` with the workflow ID. If the approval was rejected or expired, the workflow will fail on resume; start a new workflow.

### Workflow stuck in `running` after a restart

Background tasks do not survive a process restart. Treat the run as stale: cancel it and start again. Completed steps are persisted, but there is no automatic restart.

### Step skipped with "not ready"

The tool was not `READY` at that moment. Install/configure it and rerun the workflow. Passive workflows intentionally skip missing optional tools.

### Step skipped with "no inputs available"

Fan-out found no values of the required type from earlier steps. Check that earlier steps completed and produced `subdomain`, `url`, `endpoint`, `ip`, `domain` or `web_application` results.

## Evidence and reports

### `evidence_verify` returns false

- The file was modified or deleted after storage.
- The data directory was moved without the evidence tree.
- The stored relative path no longer resolves.

Restore from backup. Do not edit evidence files in place.

### Report has no findings

Reports only include persisted records for the engagement. Confirm scans actually ran and succeeded (`scans_list`), and that you passed the right engagement ID. Manual handoffs never produce findings.

### Report path missing on disk

Reports are written under `WIREFOX_DATA_DIR/reports/<engagement_id>/`. Check permissions and disk space. The database row is written after the file, so a missing file usually means the write failed or the data directory moved.

## Logs and diagnostics

- Logs are JSON by default (`WIREFOX_LOG_JSON=true`). Set `false` for human-readable output.
- Raise `WIREFOX_LOG_LEVEL=DEBUG` temporarily; do not leave it on in production.
- Secrets are redacted, but review logs before sharing them.
- Audit records (`wirefox audit list`) show denied and failed attempts with scope reasons.
- When filing an issue, include the version, OS, Python version, transport, the error code, and redacted logs. Never include API keys, tokens or target data you are not allowed to share.

## Getting unstuck

If a run behaves unexpectedly:

1. Activate the emergency stop.
2. Inspect `scans_list`, `scan_get`, `audit_list` and the evidence.
3. Reproduce with `scope_check` and a single target in a lab.
4. Fix configuration or parser issues before retrying.
5. Clear the emergency stop only when it is safe.

See [Safety and governance](safety.md) and [Deployment](deployment.md).
