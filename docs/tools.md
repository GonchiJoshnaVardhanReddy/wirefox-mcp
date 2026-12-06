# Tools reference

WireFox registers 41 MCP tools. Every tool returns JSON-serializable data. Tool failures are raised as MCP `ToolError` with a typed `code`, `message` and `details`; execution failures inside `run_integration` are returned as a normalized result with `success=false` so the client can inspect the scan record and error code.

For a generated flat inventory of every MCP tool, integration key and operation name, see [All tool names](tool-names.md).

Approval decisions are deliberately not tools. See [Safety and governance](safety.md).

## Server and governance

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `server_info` | none | Version, transport, database backend, graph state, counts |
| `health_check` | `deep=false`, `refresh=false` | Process, database, graph and integration readiness |
| `governance_status` | none | Scope requirement, approval policy defaults, emergency-stop state |
| `credentials_status` | none | Which credential fields are configured (never values) |
| `scope_check` | `engagement_id`, `target`, `method="passive_osint"`, `network=true`, `resolve=false`, `kind_hint` | Validate a target without executing anything |
| `emergency_stop` | `reason` | Activate the global stop and cancel running scans |

`health_check` with `deep=true` may run tool version checks and is slower. Status is cached for `WIREFOX_TOOL_HEALTH_CACHE_SECONDS` unless `refresh=true`.

## Engagements

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `engagement_create` | organization, domains, ip_ranges, exclusions, method lists, expiry, policy, limits, window, private-IP flag, notes | Create an engagement. Disabled unless `WIREFOX_ALLOW_AGENT_SCOPE_CREATION=true` |
| `engagement_list` | `active_only=false` | List engagements |
| `engagement_get` | `engagement_id` | Full engagement and scope summary |
| `engagement_close` | `engagement_id`, `confirm=false` | Close an engagement. Same creation gate and explicit confirmation |

The recommended path is still the operator CLI:

```bash
wirefox engagement create --org "Example Corp" --domain example.com --days 14
```

## Integration catalogue

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `integrations_list` | `module`, `execution`, `safety`, `status`, `deep=false`, `refresh=false` | Filter the 186-entry catalogue with resolved paths, dependency/compatibility status and install instructions when missing |
| `integration_status` | `tool`, `deep=true`, `refresh=false` | Executable path resolution, version, dependency/compatibility check, secret-safe credential posture, MCP reachability and OS install instructions when missing |
| `integration_readiness` | `profile="all"`, `deep=true`, `refresh=false` | Full host-environment audit: skips already-installed `READY` tools and returns an approval-required install plan only for missing tools |
| `integration_describe` | `tool` | Operations, target kinds, methods, safety, custom path env var, OS-tailored install guidance and adapter-specific details |

Status values: `READY`, `NOT_INSTALLED`, `MISSING_DEPENDENCY`, `API_KEY_REQUIRED`, `CONFIGURATION_ERROR`, `DISABLED`, `MANUAL`, `UNSUPPORTED`, `HEALTH_CHECK_FAILED` (plus reserved lifecycle states `REGISTERED` and `IMPLEMENTED`).

Notice `caido_mcp` (`Caido MCP`) also exposes read-only `caido_capabilities`, `caido_health_check`, `proxy_history_search`, `proxy_history_read`, `findings_list`, `sitemap_list` and `scope_list` operations. See [Caido MCP](caido-mcp.md).

### Burp Suite MCP operations

`burp_suite` is invoked through `run_integration` like any other integration:

| Operation | Target | Approval | Purpose |
| --- | --- | --- | --- |
| `burp_capabilities` | `other` | no | Connect, discover remote tools/schemas and report supported WireFox operations |
| `burp_health_check` | `other` | no | Deep enablement/endpoint/connection/tool/schema/capability check |
| `proxy_history_search` | `other` | no | Page through Burp proxy history, filtered to engagement scope |
| `proxy_history_read` | `other` | no | Read one history item by zero-based `index` |
| `websocket_history_search` | url/domain | no | Search WebSocket history attributable to an in-scope target |
| `http_request` | url | **yes** | Send one validated HTTP/1.1 request; redirects are not followed |
| `repeater_create` | url | no | Create a Repeater tab; never sends the request |
| `encoding_transform` | `other` | no | URL/Base64 encode or decode bounded content |

See [Burp Suite Community](burp-community.md) for parameters, redaction and capability limits.

## Execution and approvals

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `run_integration` | `tool`, `operation`, `target`, `engagement_id`, `params`, `approval_id`, `kind_hint` | Run one operation through the full governance pipeline |
| `approval_request` | engagement, tool, operation, target, params, `ttl_minutes`, `kind_hint` | Create a pending approval request |
| `approval_status` | `approval_id` | Inspect an approval |
| `approvals_list` | `engagement_id`, `limit=100` | List approvals |
| `exploit_validation_plan` | engagement, target, tool, operation, technique, rationale, params, TTL, kind_hint | Create a structured intrusive-validation approval request |

`run_integration` returns a `NormalizedResult` with:

- `success`, `tool`, `module`, `operation`, `target`, `scan_id`
- `started_at`, `completed_at`, `execution_mode`, `scope_validated`
- `results`, `findings`, `errors`, `evidence`, `summary`, `metadata`

Common failure codes: `SCOPE_DENIED`, `APPROVAL_REQUIRED`, `APPROVAL_INVALID`, `TOOL_NOT_READY`, `RATE_LIMITED`, `EXECUTION_TIMEOUT`, `EXECUTION_ERROR`, `MANUAL_HANDOFF`.

Example:

```json
{
  "tool": "httpx",
  "operation": "http_probe",
  "target": "example.com",
  "engagement_id": "eng_...",
  "params": {"rate_limit": 2}
}
```

Intrusive example:

```json
{
  "tool": "nuclei",
  "operation": "vulnerability_scan",
  "target": "https://app.example.com",
  "engagement_id": "eng_...",
  "params": {"severity": "high", "rate_limit": 1},
  "approval_id": "apr_..."
}
```

`kind_hint` is usually inferred from the operation. Pass it explicitly for ambiguous targets (`other` for a CVE or free-text query, `email`, `username`, `path`, `image`, `account`).

## Findings, scans and assets

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `findings_list` | `engagement_id`, `severity`, `limit=200` | List persisted findings |
| `finding_get` | `finding_id` | One finding with evidence and validation status |
| `scans_list` | `engagement_id`, `limit=100` | Scan history |
| `scan_get` | `scan_id` | Scan detail and result counts |
| `scan_cancel` | `scan_id` | Request cancellation of a running scan |
| `assets_list` | `engagement_id`, `asset_type` | Assets persisted in SQL |
| `asset_get` | `engagement_id`, `key` | One asset |
| `relations_list` | `engagement_id` | Asset relationships |
| `attack_paths` | `engagement_id`, `limit=50` | Neo4j path query. Requires Neo4j |
| `graph_topology` | `engagement_id` | Neo4j nodes/edges. Requires Neo4j |

When Neo4j is not configured, `attack_paths` and `graph_topology` return empty data with `graph_enabled=false` and an explanation. They do not invent a graph from SQL.

## Evidence and reports

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `evidence_list` | `engagement_id`, `limit=200` | Evidence metadata |
| `evidence_get` | `evidence_id` | Evidence metadata and path |
| `evidence_verify` | `evidence_id` | Re-hash the file and report integrity |
| `report_generate` | `engagement_id`, `report_format=markdown`, `title`, `include_evidence=true`, `include_audit=true` | Generate Markdown or JSON from persisted data |
| `reports_list` | `engagement_id` | Generated reports |

Reports include an explicit methodology/limitations section and never claim that an unrun tool produced results.

## Workflows

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `workflow_definitions` | none | List workflow names and steps |
| `workflow_start` | `engagement_id`, `name`, `target`, `params` | Start a background workflow |
| `workflow_status` | `workflow_id` | Step state, approvals and summaries |
| `workflow_list` | `engagement_id`, `limit=50` | Workflow history |
| `workflow_resume` | `workflow_id`, `approval_id` | Resume a workflow paused for approval |
| `workflow_cancel` | `workflow_id` | Cancel a workflow and its running scan |

See [Workflows](workflows.md) for definitions and the approval pause behavior.

## Audit

| Tool | Parameters | Purpose |
| --- | --- | --- |
| `audit_list` | `engagement_id`, `limit=100` | Append-only audit trail |

Audit records contain redacted parameters and scope/approval outcomes. They are written for denied and failed attempts as well as successful runs.

## Resources

| URI | Purpose |
| --- | --- |
| `wirefox://governance` | Current governance rules and emergency-stop state |
| `wirefox://integrations` | Catalogue summary |
| `wirefox://engagements` | Engagement list |
| `wirefox://engagement/{id}/summary` | Per-engagement summary |
| `wirefox://docs/operating-rules` | Agent operating contract |
| `wirefox://docs/quickstart` | Minimal safe workflow |
| `wirefox://standards` | CVSS / OWASP / OpenAPI reference catalog |

## Prompts

| Prompt | Purpose |
| --- | --- |
| `authorized_assessment_plan` | Build a plan constrained to an engagement |
| `intrusive_validation_review` | Prepare a human review for an intrusive step |
| `findings_triage` | Triage persisted findings without inventing severity |
| `client_report_outline` | Outline a report from persisted data |

## Error handling guidance

- Treat `success=false` as a real failure. Do not summarize it as a completed scan.
- `APPROVAL_REQUIRED` means stop and request human approval. Do not retry with a guessed approval ID.
- `TOOL_NOT_READY` includes a status report; fix installation, credentials or configuration rather than retrying.
- `MANUAL_HANDOFF` is not an error to work around. Present the handoff to the operator.
- `scope_validated=true` means the pipeline checked scope; it is not proof that the target owner authorized the activity.
