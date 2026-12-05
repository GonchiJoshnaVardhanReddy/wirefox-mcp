# Evidence and reporting

WireFox separates three records:

- **Evidence**: the raw bytes an adapter produced or collected, stored on disk with a SHA-256 hash.
- **Normalized results**: typed items, findings, assets and relations derived from those bytes.
- **Reports**: Markdown or JSON documents generated from persisted SQL records.

Reports never call tools. If a scan did not run, nothing about it appears in the report except the absence of results and any recorded failure.

## Evidence storage

`EvidenceStore` writes under:

```text
$WIREFOX_DATA_DIR/evidence/<engagement_id>/<scan_id or "manual">/<evidence_id>-<filename>
```

- Evidence IDs are stable hashes prefixed `ev_`.
- Every write computes SHA-256 over the exact bytes and records size and relative path.
- Files are chmod `0600` where the platform supports it.
- Individual evidence is capped at 256 MiB.
- Paths are resolved and checked so a stored reference cannot escape the evidence root.
- Reads are capped (32 MiB for normal reads, 256 MiB for verification).

Evidence is referenced by findings and stored in the database with `id`, `kind`, `sha256`, `size`, `path` and `description`. The path is relative to the data directory so the data directory can be relocated.

### Verification

`evidence_verify` re-reads the file and compares its SHA-256 with the stored hash. It returns `verified=true/false`. A missing file or unreadable path returns false rather than an exception. Verification proves the bytes have not changed since storage; it does not prove the tool told the truth.

### Retention

`WIREFOX_RETENTION_DAYS` (default 30) is used by purge routines. `EvidenceStore.purge_before()` removes evidence files older than the cutoff by modification time. Back up the database and `data/evidence` together: deleting one without the other leaves dangling references or orphaned files.

## What gets stored

| Source | Evidence |
| --- | --- |
| CLI adapters | Raw stdout, stderr and exit code, subject to `WIREFOX_MAX_OUTPUT_BYTES` |
| HTTP adapters | Response bodies for successful queries, within `WIREFOX_HTTP_MAX_RESPONSE_BYTES` |
| Parsed findings | References to the evidence that produced them |

Output beyond the cap is truncated by the process manager, and the truncation is visible in the captured metadata. WireFox does not silently pretend truncated output was complete.

## Normalized results

`NormalizedResult` is the common shape returned by `run_integration`:

```json
{
  "success": true,
  "tool": "httpx",
  "module": "active_recon",
  "operation": "http_probe",
  "target": "example.com",
  "scan_id": "scan_...",
  "started_at": "...",
  "completed_at": "...",
  "execution_mode": "cli",
  "scope_validated": true,
  "results": [],
  "findings": [],
  "errors": [],
  "evidence": [],
  "summary": {},
  "metadata": {}
}
```

Parsing rules:

- `severity` is emitted only when the source provided a recognizable severity. Otherwise it stays `unknown`.
- `confidence` is `null` unless the source explicitly provided a numeric or labeled confidence.
- CVSS scores are copied, not calculated.
- Deduplication uses a stable key over tool, target, title and relevant identifiers.
- Unparseable lines are retained in evidence; they are not converted into invented findings.

## Assets and relations

Adapters emit assets (`domain`, `subdomain`, `ip`, `url`, `endpoint`, `service`, `technology`, `certificate`, `repository`, `container_image`, `sbom_package`, `dependency`, `cloud_account`, `cloud_resource`, `ad_domain`, `ad_account`, `ad_group`, `ad_computer`, `mobile_application`, `network_interface`, `pcap_capture`, and so on) and relations (`resolves_to`, `hosts`, `exposes`, `uses`, `depends_on`, `contains_vulnerability`, `member_of`, `belongs_to`, `captured_on`, `related_to`, and so on). Assets are upserted by `(engagement_id, key)` with source tracking. Relations are deduplicated by source, type and target.

`core/reports.py`, `core/sarif.py`, `core/correlation.py` and `core/standards.py` additionally support SARIF v2.1.0 ingestion, cross-tool finding correlation/prioritization, CVSS v3/v4 vector parsing and OpenAPI schema inspection, and engagements record `authorized_targets` in generated reports.

SQL is authoritative. When Neo4j is enabled, the graph builder mirrors nodes and edges best-effort. Graph failures are logged and do not roll back SQL writes.

## Reports

`report_generate` accepts:

| Parameter | Default | Notes |
| --- | --- | --- |
| `engagement_id` | required | Report is scoped to one engagement |
| `report_format` | `markdown` | `markdown` or `json` |
| `title` | generated | Report title |
| `include_evidence` | `true` | Include evidence metadata |
| `include_audit` | `true` | Include audit trail |

Reports are written to:

```text
$WIREFOX_DATA_DIR/reports/<engagement_id>/<report_id>.md|json
```

and registered in the `reports` table. `reports_list` returns metadata; `report_generate` returns the relative and absolute path.

### Markdown contents

- Title, generation timestamp, engagement and approval policy
- A limitations notice
- Executive summary with severity counts, asset/scan/evidence counts
- Authorized scope, including exclusions, methods, window and expiry
- Findings table plus per-finding detail (target, tool, status, CVE/CWE, CVSS, confidence, evidence IDs, description, remediation)
- Assets and relationships
- Scan table with status and error
- Evidence table with truncated SHA-256 and path
- Audit trail
- Methodology and limitations

### JSON contents

The same data as structured JSON with full finding, asset, relation, scan, evidence and audit objects. Use JSON when feeding another system; use Markdown for humans.

### Honesty rules

- The report is generated only from persisted records for that engagement.
- `severity_counts` counts `unknown` as its own bucket.
- Missing CVSS or confidence prints `not provided`.
- Manual-only tools appear in the audit/catalogue but never contribute findings.
- A failed scan appears as a failed scan, not as a successful one with zero findings.
- The limitations section is always included.

## Audit trail

Every execution attempt writes an audit record, including denials. Fields include timestamp, engagement, session, tool, operation, target, redacted parameters, scope allowed/reason, approval ID, return code, duration and error. `audit_list` exposes the trail; reports can include the last 200 records per engagement.

Redaction recursively replaces values under keys that look secret (`token`, `password`, `secret`, `api_key`, `authorization`, and similar) and redacts URL userinfo and secret-looking query values. Redaction is defense in depth; do not put secrets in target strings or parameters.

## Backups

Back up together:

```text
data/wirefox.db        (or the PostgreSQL database)
data/evidence/
data/reports/
```

A database-only backup preserves findings but loses verifiable raw evidence. An evidence-only backup preserves bytes but loses the mapping to findings and audits. Restore both to the same relative layout.
