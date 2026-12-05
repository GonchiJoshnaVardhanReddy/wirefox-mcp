# Architecture

WireFox MCP is a Python 3.12+ async service that exposes security tooling through the Model Context Protocol (MCP). The design separates **authority** (who may authorize what) from **execution** (which adapter runs) and **evidence** (what actually happened).

## Design principles

1. **Fail closed.** Missing engagement, unknown operation, expired approval or a scope error stops execution before an adapter is called.
2. **The model is not an authority.** Engagements and approval decisions are operator CLI actions by default. MCP clients can request work and request approval, but cannot grant it.
3. **Adapters are declarative.** A `ToolSpec` describes operations, methods, safety class, target kinds, credentials and verification level. The registry uses that metadata for validation, status reporting and tool descriptions.
4. **No invented results.** Adapters return parsed output or explicit errors. Unknown severity and confidence remain `unknown`/`null`. Manual integrations return a handoff failure.
5. **SQL is authoritative.** Neo4j is an optional mirror for graph queries. Every asset and relationship is also persisted in SQL.

## Process and component view

```text
MCP client (STDIO or Streamable HTTP)
        │
        ▼
server/app.py ── registers ── tools / resources / prompts
        │
        ▼
server/context.py ── lifespan builds one AppContext
        │
        ├── SqlAlchemyStore        SQLite or PostgreSQL
        ├── GraphService           optional Neo4j mirror
        ├── IntegrationRegistry    186 catalogue entries, 123 executable adapters (63 manual)
        ├── ScopeEngine            engagement, target, method and DNS checks
        ├── ApprovalService        fingerprint-bound human approvals
        ├── EvidenceStore          SHA-256 evidence on disk
        ├── AuditService           append-only audit records
        ├── ProcessManager         argv-only subprocess execution
        ├── HttpClient             bounded HTTP with retries
        ├── McpClientManager       outbound MCP sessions for local integration endpoints
        ├── ExecutionService       the governance pipeline
        ├── WorkflowService        background workflows with approval pauses
        └── ReportService          Markdown/JSON reports from persisted data
```

The lifespan constructs components in dependency order and tears them down in reverse. Static MCP resources use `current_context()` because the MCP SDK does not inject `Context` into non-template resources; one server process owns one context.

## Package layout

| Path | Responsibility |
| --- | --- |
| `src/wirefox/core/` | Config, errors, validation, scope, approvals, execution, evidence, audit, normalization, standards/CVSS/OpenAPI helpers, finding correlation, SARIF export, workflows, reports, rate limits, process/HTTP clients |
| `src/wirefox/integrations/` | Adapter base types (`CLIAdapter`, `MultiStepCLIAdapter`, `HttpAdapter`), registry catalogue, CLI/API/library/MCP adapters, `addons/mitm_export.py`, and manual handoff entries |
| `src/wirefox/mcp_clients/` | Outbound MCP client lifecycle: official SDK transports (SSE, STDIO, Streamable HTTP), discovery, timeouts and reconnect |
| `src/wirefox/storage/` | SQLAlchemy schema/store and Neo4j graph service |
| `src/wirefox/schemas/` | Pydantic models for common results, assets, scopes, workflows |
| `src/wirefox/server/` | MCP tool/resource/prompt registration, lifespan context, HTTP transport |
| `src/wirefox/cli.py` | Operator CLI: engagements, approvals, reports, doctor, serve |
| `tests/` | Offline unit/integration tests; no external tools or network required |
| `scripts/smoke_stdio.py` | End-to-end STDIO smoke test |

## Request lifecycle

`run_integration` is the only MCP tool that starts an adapter. Its path through `ExecutionService.execute()` is:

1. Resolve the tool and operation in the registry. Unknown combinations fail with `TOOL_NOT_READY`/`NOT_FOUND`.
2. Load the engagement. Reject missing, closed, expired or out-of-window engagements.
3. Normalize the target using the operation's target kinds. Reject control characters, invalid URLs, credentials in URLs, and other malformed input.
4. Check the engagement's method allow/deny lists.
5. Check domain, IP range, per-class `authorized_targets` and exclusion rules (including mandatory explicit `interface:<name>` and `device:<serial>` authorization with no wildcards). For active/intrusive network operations, resolve DNS and re-check every resolved address (including private/reserved ranges). Immediately before invoking the adapter (especially after a human approval pause), re-validate the target scope.
6. If the operation is intrusive or sensitive, require an approval ID. Verify the approval fingerprint against engagement, tool, operation, target and canonical parameters; verify status, expiry and single use. Consume it before execution.
7. Acquire the global concurrency semaphore and a token-bucket rate limit.
8. Run the adapter with a timeout and output caps. CLI adapters use argument arrays, never a shell. MCP adapters call only an explicit allowlist of remote tools through the official SDK client; remote schemas are untrusted data.
9. Persist a scan record, normalized results, findings, assets/relations, evidence and an audit record. Scan and audit parameters pass through the adapter's `redact_params` view.
10. Mirror assets/relations to Neo4j if enabled. Graph failures are logged and do not invalidate SQL results.

Failures before execution return a normalized failure result with an error code and no fabricated evidence. Failures inside an adapter return the adapter's errors and any output that was actually collected.

## Persistence

`SqlAlchemyStore` uses SQLAlchemy 2.0 async Core with `aiosqlite` (default) or `asyncpg` (PostgreSQL). Tables cover:

- engagements and engagement target lists
- scans and result items
- findings (deduplicated by a stable key)
- assets and asset relations
- evidence references and SHA-256 hashes
- approvals
- audit records
- workflow runs and step state
- reports
- key/value settings (emergency stop)

SQLite enables WAL and foreign keys. The schema is created on startup; there is no separate migration framework yet. Back up the database and `data/evidence` together.

## Graph

`GraphService` is enabled only when `WIREFOX_NEO4J_URI` is set. It creates constraints and writes asset nodes and relationships best-effort. `attack_paths` and `graph_topology` require Neo4j; when it is disabled or unavailable, MCP tools return an empty graph result plus an explanation that SQL records remain authoritative.

## Transports

- **STDIO** is the default. `wirefox serve` runs `MCPServer.run_stdio_async()`.
- **Streamable HTTP** wraps the SDK's Starlette app with a constant-time Bearer-token middleware. DNS-rebinding protection is enabled through `TransportSecuritySettings`, with allowed hosts and origins from configuration. The server refuses to start HTTP without a token unless `WIREFOX_ALLOW_INSECURE_HTTP=true`.

## Concurrency and limits

- A global semaphore limits concurrent adapter executions (`WIREFOX_MAX_CONCURRENCY`).
- A token-bucket rate limiter applies per-engagement and per-tool limits.
- `ProcessManager` enforces timeouts, output caps, process-tree termination and a minimal child environment.
- `HttpClient` enforces timeouts, response-size caps, retry/backoff and TLS verification.

## Extension points

- Add an adapter by subclassing `BaseAdapter` (or `CLIAdapter`/`HttpAdapter`) and registering it in `integrations/catalogue.py`.
- Add an operation by extending `ToolSpec.operations` with an `OperationSpec`. Operation target kinds default to the tool's target kinds.
- Add a workflow in `core/workflows.py`. Steps may reference only registered tools and operations; tests enforce this.
- Add an MCP tool in `server/tools.py` and keep it thin: validate input, call a service, return JSON.

See [Development](development.md) for the concrete adapter checklist.
