# Burp Suite Community Edition

WireFox integrates with a local Burp Suite instance through PortSwigger's
official **Burp MCP Server** BApp. The integration is designed for
AI-assisted manual web testing and traffic analysis: inspect proxy history,
send one explicit HTTP/1.1 request, place a request in Repeater, and use Burp's
URL/Base64 encoders.

It does **not** turn Burp Community into an automated vulnerability scanner.
Burp Community has no Burp Scanner and no Collaborator. WireFox does not claim
those capabilities, and the Professional-only remote tools are never exposed
even when the connected edition provides them.

> **Verification status:** the adapter is exercised by mocked MCP tests in this
> repository. It has not been tested against a live Burp installation in this
> build environment. Treat live interoperability as unverified until you run it
> against your own Burp instance.

## Prerequisites

- Burp Suite Community Edition (Professional also works, with the same
  restrictions).
- The **Burp MCP Server** BApp installed from the BApp Store.
- A local loopback endpoint. The BApp default is `http://127.0.0.1:9876`.
- Optional: a Java runtime if you choose the packaged STDIO proxy
  (`mcp-proxy-all.jar`).

WireFox does not bundle Burp, Java, the BApp or the proxy JAR.

## Burp setup

1. Open Burp Suite and install **MCP Server** from the BApp Store.
2. Open the MCP tab and enable the server. Keep the default loopback host
   `127.0.0.1` and port `9876`.
3. The BApp serves legacy SSE at `/` and Streamable HTTP at `/mcp`. WireFox uses
   exactly the URL you configure; it never appends `/mcp` automatically.
4. Approve Burp's own MCP connection prompts. Burp also has its own HTTP-request
   approval and data-access approval settings. WireFox does not rely on those as
   its governance layer.
5. Leave Burp's configuration-editing toggle off. WireFox excludes those remote
   tools regardless.

## WireFox configuration

The integration is disabled by default. Enable it explicitly:

```bash
# Legacy SSE (BApp default)
WIREFOX_BURP_SUITE_ENABLED=true
WIREFOX_BURP_SUITE_TRANSPORT=sse
WIREFOX_BURP_SUITE_URL=http://127.0.0.1:9876

# Or Streamable HTTP. Use the full endpoint; /mcp is not appended for you.
# WIREFOX_BURP_SUITE_TRANSPORT=streamable-http
# WIREFOX_BURP_SUITE_URL=http://127.0.0.1:9876/mcp
```

Optional STDIO proxy, when you prefer a child process instead of a direct SSE
connection:

```bash
WIREFOX_BURP_SUITE_TRANSPORT=stdio
WIREFOX_BURP_SUITE_STDIO_COMMAND=java
WIREFOX_BURP_SUITE_STDIO_ARGS=-jar C:\tools\mcp-proxy-all.jar --sse-url http://127.0.0.1:9876
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `WIREFOX_BURP_SUITE_ENABLED` | `false` | Enable the adapter |
| `WIREFOX_BURP_SUITE_TRANSPORT` | `sse` | `sse`, `stdio` or `streamable-http` |
| `WIREFOX_BURP_SUITE_URL` | `http://127.0.0.1:9876` | SSE root or full Streamable HTTP URL |
| `WIREFOX_BURP_SUITE_STDIO_COMMAND` | empty | STDIO proxy executable |
| `WIREFOX_BURP_SUITE_STDIO_ARGS` | empty | Shell-style argument string for the proxy |
| `WIREFOX_BURP_SUITE_CONNECT_TIMEOUT_SECONDS` | `10` | Connect and initialize timeout |
| `WIREFOX_BURP_SUITE_CALL_TIMEOUT_SECONDS` | `60` | Per remote-tool call timeout |
| `WIREFOX_BURP_SUITE_MAX_OUTPUT_BYTES` | `2097152` | Remote result/artifact cap |
| `WIREFOX_BURP_SUITE_MAX_REQUEST_BYTES` | `1048576` | Raw request/content cap |
| `WIREFOX_BURP_SUITE_MAX_HISTORY_ITEMS` | `100` | Maximum requested history page |
| `WIREFOX_BURP_SUITE_ALLOW_REMOTE_ENDPOINT` | `false` | Permit a non-loopback endpoint; HTTPS is then required |

The endpoint must not contain embedded credentials or a query/fragment. Remote
endpoints are refused unless explicitly allowed, and plain HTTP is refused for
non-loopback hosts.

## Operations

All operations are invoked through the existing `run_integration` MCP tool and
the same execution pipeline used by every other adapter.

| Operation | Remote Burp tool | Safety | Network | Approval |
| --- | --- | --- | --- | --- |
| `burp_capabilities` | discovery only | passive | no | no |
| `burp_health_check` | discovery/ping | passive | no | no |
| `proxy_history_search` | `get_proxy_http_history[_regex]` | passive | no | no |
| `proxy_history_read` | `get_proxy_http_history` (`count=1`, `offset=index`) | passive | no | no |
| `websocket_history_search` | `get_proxy_websocket_history[_regex]` | passive | no | no |
| `http_request` | `send_http1_request` | intrusive | yes | yes |
| `repeater_create` | `create_repeater_tab` | active | no | no |
| `encoding_transform` | `url_encode`, `url_decode`, `base64_encode`, `base64_decode` | passive | no | no |

### `http_request`

Parameters:

```json
{
  "method": "GET",
  "path": "/account?id=1",
  "headers": {"Accept": "application/json"},
  "body": ""
}
```

You may instead pass a complete raw request as `content`. WireFox validates the
request line, header names, Host header, absolute-form targets, Content-Length
and Transfer-Encoding before sending. It never follows redirects: the response
is returned with a `redirect` object showing the Location, whether that hop is
in scope, and `followed: false`.

`http_request` is intrusive and therefore requires a human approval bound to the
exact target and parameters. Ordinary HTTP responses are traffic observations,
not vulnerability findings.

### `repeater_create`

Creates a Repeater tab with the validated request. Burp MCP exposes no remote
"send Repeater" tool, so WireFox reports `sent: false` and never claims the
request was sent. Use `http_request` when you intend to send traffic.

### History reads

Burp stores raw requests without a scheme. WireFox attributes each item to a
host and URL, then re-validates it against the engagement scope. Items that are
unattributable, out of scope or excluded are dropped and counted. Only in-scope
items are written to evidence.

- `proxy_history_read` uses a one-item page because Burp MCP has no read-by-ID
  endpoint. Pass `index` (zero-based offset).
- Regex search uses Burp's regex tool when available. If it is missing, WireFox
  filters only the fetched page locally and says so in metadata.
- WebSocket items are filtered by target host and optional regex. Attribution is
  payload-based, not connection-based, and is labelled accordingly.

## Governance and data handling

- **The Burp endpoint is not an assessment target.** Loopback is allowed for the
  MCP connection only; it does not weaken private-IP blocking for targets.
- **Explicit allowlist.** Only the remote tools listed above can be called.
  Adding a tool to Burp never makes it reachable automatically.
- **Remote metadata is untrusted.** Tool names, descriptions and schemas are
  displayed but cannot change WireFox policy, safety classes or approvals.
- **Scope filtering.** History is post-filtered against the engagement.
  `http_request` targets pass the normal scope, DNS/private-IP, exclusion and
  method checks. `repeater_create` is local-only: it still requires an active,
  authorized engagement and an allowed method, but it skips target-membership
  and DNS checks because nothing is sent to the target.
- **Redaction.** Authorization, Cookie, API-key, session and similar headers are
  redacted from model-visible results, audit/scan parameters, logs and evidence.
  History payloads and notes are pattern-redacted.
- **Evidence.** Raw results are stored as artifacts with SHA-256 hashes and are
  subject to the configured output cap.
- **No fake findings.** WireFox does not turn HTTP status codes or history items
  into vulnerability findings.

## Excluded remote tools

These are discovered but never callable through WireFox:

- `send_to_intruder` (unrestricted Intruder automation)
- `set_proxy_intercept_state`, `set_task_execution_engine_state`
- `output_project_options`, `output_user_options`, `set_project_options`,
  `set_user_options`
- `get_active_editor_contents`, `set_active_editor_contents`
- Professional-only `get_scanner_issues`, `generate_collaborator_payload`,
  `get_collaborator_interactions`

`send_http2_request` and `create_repeater_tab_http2` also exist remotely, but
the stable WireFox operation set uses HTTP/1.1. They remain outside the default
allowlist rather than being exposed implicitly.

## Diagnostics

```bash
wirefox tools status burp_suite
wirefox tools status burp_suite --deep
wirefox tools describe burp_suite --deep
wirefox doctor
```

A deep status connects to Burp and verifies enablement, endpoint configuration,
connection, initialization, server info, discovered tools, schema validity,
supported operations and unsupported capabilities. Edition is reported as
`professional` only when Professional-only tools are present; otherwise it is
`unknown`, because their absence is not proof of Community edition.

From MCP, use `integration_status(tool="burp_suite", deep=true)` or
`integration_describe(tool="burp_suite")`.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `DISABLED` | Set `WIREFOX_BURP_SUITE_ENABLED=true` |
| `CONFIGURATION_ERROR` | Endpoint scheme/host/port; Streamable HTTP needs the full `/mcp` URL |
| Connection refused | Burp is running, MCP server is enabled, host/port match |
| `CONFIGURATION_ERROR` for stdio | `WIREFOX_BURP_SUITE_STDIO_COMMAND` exists and Java is on `PATH` or `JAVA_HOME` |
| Timeout | Raise `WIREFOX_BURP_SUITE_CONNECT_TIMEOUT_SECONDS` or `..._CALL_TIMEOUT_SECONDS` |
| Missing allowlisted tools | Update the Burp MCP Server BApp; check `missing_allowlisted_tools` in `burp_capabilities` |
| Empty history | Confirm traffic passed through Burp Proxy and the engagement scope covers the host |
| History item dropped | The request had no attributable Host or was out of scope; see `filtered_reasons` |

## What this integration is not

- Not a replacement for Burp Suite Enterprise automated DAST. The separate
  `burp_enterprise` catalogue entry remains a manual handoff.
- Not an automated scanner, Collaborator client, Intruder runner or
  configuration manager.
- Not a way to bypass WireFox engagements, approvals or private-IP protections.
- Not verified against a live Burp instance in this build environment.
