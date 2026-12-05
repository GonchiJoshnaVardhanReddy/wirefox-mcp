# Workflows

WireFox workflows run a fixed sequence of registered tool operations in the background. They are convenience pipelines over `ExecutionService`; they do not bypass scope, approval, rate limiting or evidence handling. Every step still goes through the same governance pipeline as a direct `run_integration` call.

## Definitions

| Name | Purpose | Steps |
| --- | --- | --- |
| `passive_recon` | Passive subdomain, certificate, DNS and historical-URL collection | Subfinder → crt.sh → Wayback → DNS (fan-out) → HTTP probe (fan-out) |
| `web_assessment` | HTTP fingerprinting, crawling, TLS review and a Nuclei scan | httpx → Katana → testssl.sh → Nuclei (approval) |
| `web_content` | HTTP probing, technology fingerprinting and bounded content discovery | httpx → WhatWeb → ffuf (approval) |
| `sbom_supply_chain` | Software Bill of Materials generation, vulnerability matching and secret checks | Syft → Grype (`sbom_evidence_id`) → OSV-Scanner (`sbom_evidence_id`) → detect-secrets |

List the authoritative definitions at runtime:

```bash
# MCP
workflow_definitions()

# or inspect the JSON returned by the tool
```

Each definition declares, per step: a name, tool key, operation, optional input type and a fan-out cap. The registry is validated by tests, so a workflow cannot reference a tool or operation that does not exist.

## Starting a workflow

```json
{
  "engagement_id": "eng_...",
  "name": "passive_recon",
  "target": "example.com",
  "params": {"rate_limit": 2}
}
```

Call `workflow_start` over MCP. It returns immediately with a `workflow_id` and `status=pending`; execution continues in the background. Poll `workflow_status` or list with `workflow_list`.

CLI equivalents exist for reports and audit, but workflow start/resume/cancel are MCP tools.

## Step behaviour

For each step, the engine:

1. Skips steps already completed or skipped (resume safety).
2. Resolves inputs. Steps without `input_type` use the original target. Fan-out steps use values collected by earlier steps, de-duplicated and capped by `max_inputs` (20 for DNS/HTTP probe, 10 by default).
3. If no inputs are available, marks the step `skipped` with `no inputs available from previous steps`.
4. Checks tool readiness. A tool that is `NOT_INSTALLED`, `API_KEY_REQUIRED`, `CONFIGURATION_ERROR`, `DISABLED` or otherwise not `READY` is marked `skipped` with the readiness reason. The workflow does not fail just because an optional tool is absent.
5. If the operation is intrusive or sensitive (or declares `requires_approval`), pauses the workflow in `waiting_approval` and creates a pending approval bound to the first target and the base parameters.
6. Otherwise runs the operation for each target, collecting `subdomain`, `url`, `endpoint`, `ip`, `domain` and `web_application` results for later fan-out.
7. Marks the step `completed` or `failed`. A step with errors but some results is `completed` with the errors recorded; a step with errors and no results is `failed`.

Workflow status is one of `pending`, `running`, `waiting_approval`, `completed`, `failed`, `cancelled` or `partial`.

## Approval pauses

An intrusive step does not execute until a human approves it:

1. Workflow reaches the step and stores a pending approval ID in `context.approvals[<step index>]`.
2. Workflow status becomes `waiting_approval`; step status becomes `waiting_approval`.
3. The operator reviews and approves:

```bash
wirefox approvals-pending
wirefox approvals approve apr_... --by "Jane Operator" --ttl-minutes 60
```

4. Resume the workflow with the approval ID:

```json
{"workflow_id": "wf_...", "approval_id": "apr_..."}
```

If `approval_id` is omitted, `workflow_resume` uses the ID stored on the waiting step. If the approval is not in `approved` state, the workflow fails with `approval is not approved`.

Because an approval is bound to one exact target, an approval-gated step is limited to a single target. Fan-out would require a separate approval per target, which the workflow does not manufacture.

A consumed approval cannot be reused. If the step fails after execution starts, request a new approval and resume again.

## Resume semantics

`workflow_resume` only works on a workflow in `waiting_approval`. It clears the error, sets status to `running`, and starts a new background task from the current step. Completed and skipped steps are not re-run. The engine persists state after every step and after every target within a step, so a process restart leaves the last committed state in SQL.

Workflows are not automatically restarted after a process restart. Use `workflow_status` to inspect them; a run left in `running` after a crash must be treated as stale and cancelled or restarted manually.

## Cancellation

`workflow_cancel` cancels the background task and, if the current step has a scan ID, calls `cancel_scan`. The workflow becomes `cancelled` with `cancelled by operator`. Tool processes are terminated by the process manager's process-tree kill.

`emergency_stop` also cancels running scans. It does not rewrite workflow rows, so check status afterwards.

## Failure handling

| Situation | Result |
| --- | --- |
| Tool not ready | Step `skipped`, workflow continues |
| No fan-out inputs | Step `skipped`, workflow continues |
| Scope denied for a target | Recorded in step errors; workflow continues unless no results at all |
| Approval not approved | Workflow `failed` |
| Approval missing on resume | Tool error `NOT_FOUND` |
| Unhandled exception | Workflow `failed`, current step marked `failed` |
| Process shutdown | Tasks cancelled; state remains as last persisted |

Failed steps never report fabricated results. The step summary contains scan IDs, result counts and findings counts aggregated from actual execution results.

## Limits

- Workflows are fixed sequences, not arbitrary user-defined DAGs. Adding one requires code and a test.
- There is no retry loop beyond resuming after approval. A failed step stops progress at that step; resume is only defined for approval waits.
- Fan-out is capped per step. The global concurrency semaphore and per-engagement rate limits still apply, so large fan-outs queue rather than hammer a target.
- `WIREFOX_MAX_TARGETS` is reserved and not currently enforced by workflows; the per-step `max_inputs` cap is the effective control.
- Workflow definitions are process-local. A workflow started by one server instance is visible in the shared database but its background task lives in that process.

See [Tools reference](tools.md) for tool parameters and [Safety and governance](safety.md) for the approval model.
