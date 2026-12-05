# Safety and governance

WireFox is built for authorized security work. Its governance model exists to keep an AI client from expanding scope, approving its own intrusive actions, or reporting work that never happened.

This document describes the controls that are actually implemented. It is not a substitute for a contract, rules of engagement or legal review.

## Authority boundaries

| Action | MCP client | Human operator CLI |
| --- | --- | --- |
| Create an engagement | Only if `WIREFOX_ALLOW_AGENT_SCOPE_CREATION=true` (default false) | `wirefox engagement create` |
| Close an engagement | Only with the same gate plus `confirm=true` | `wirefox engagement close --yes` |
| Request approval | Yes (`approval_request`, `exploit_validation_plan`) | n/a |
| Approve or reject | **No tool exists** | `wirefox approvals approve|reject` |
| Clear emergency stop | **No tool exists** | `wirefox emergency-stop --clear --by ...` |
| Activate emergency stop | Yes (`emergency_stop`) | `wirefox emergency-stop` |
| Run an integration | Yes, subject to all checks | n/a |

Approval decisions are intentionally absent from the MCP surface. An agent can create a request and later use the resulting approval ID, but a human must grant it.

## Engagements

An engagement is the unit of authorization. It contains:

- organization and notes
- authorized domains and CIDR ranges
- excluded domains and CIDR ranges
- optional method allow-list and deny-list
- start/end testing window
- expiration timestamp
- approval policy: `manual_for_intrusive` (default), `manual_for_active` or `manual_for_all`
- private-IP opt-in
- per-engagement concurrency and requests-per-second limits
- active/closed state

Every operation, including passive OSINT that only contacts third parties, requires an active engagement. A closed or expired engagement is denied even if the target still matches.

## Target validation

`ScopeEngine.validate()` normalizes the target and checks, in order:

1. Emergency stop.
2. Engagement existence, active state, expiry and testing window.
3. Method deny-list, then method allow-list if one is configured.
4. Target normalization across the 19 `TargetKind` classes (`domain`, `url`, `ip`, `cidr`, `path`, `image`, `repository`, `package`, `cluster`, `device`, `interface`, `pcap`, `ad_domain`, `cloud_tenant`, `cloud_resource`, `account`, `email`, `username`, `other`).
5. Domain/URL/IP/CIDR scope membership and private/reserved/CGNAT/loopback checks always run across both `network=True` and `network=False` operations, with explicit exclusions taking precedence.
6. IP/CIDR containment against authorized ranges, with explicit private/reserved/CGNAT blocking (RFC 1918, RFC 6598 CGNAT, loopback, link-local, documentation/ULA/IPv4-mapped ranges) unless explicitly allowed.
7. Non-network target checks against `authorized_targets`:
   - `interface:<name>` and `device:<serial>` **always** require explicit exact engagement authorization (`wildcards * and ? are rejected`), regardless of `WIREFOX_REQUIRE_EXPLICIT_TARGET_AUTHORIZATION`, and can never be inferred from an authorized domain or CIDR.
   - Other non-network target classes (including local `path` and `pcap` overrides supplied via parameters) honor per-class allow-lists when configured (or fail closed when `WIREFOX_REQUIRE_EXPLICIT_TARGET_AUTHORIZATION=true`).
8. Private, loopback, link-local and reserved address blocking unless the engagement explicitly allows private IPs and the global block is disabled.
9. For active, intrusive and sensitive network operations (`op.network=True`), DNS resolution (including OS resolver fallback) and re-checking of every resolved address, failing closed on unexpected resolution errors.
10. Immediate pre-execution scope revalidation right before executing the adapter, followed by single-use atomic approval consumption, ensuring time windows, revocation, exclusions or approvals cannot drift or race between approval creation and run time.

Domain matching is suffix-aware (`api.example.com` matches `example.com`) but not naive substring matching. Exclusions are checked first.

## Method taxonomy

Methods are defined in `core/permissions.py` and include:

`passive_osint`, `dns_resolution`, `port_scan`, `service_detection`, `http_probe`, `web_crawl`, `content_discovery`, `tech_detection`, `screenshot`, `tls_assessment`, `vuln_scan`, `intrusive_validation`, `exploit_intel`, `ad_collection`, `cloud_read`, `container_scan`, `source_scan`, `mobile_scan`, `traffic_analysis`, `wireless_passive`, `graph_write`, `report_write`.

Each operation declares the method it needs. An engagement can deny a method explicitly, or allow only a subset.

## Approval model

An approval is bound to:

- engagement ID
- tool key
- operation name
- exact normalized target string
- canonical parameter set (sorted keys, stable JSON, `approval_id` excluded)

These values are SHA-256 hashed into a fingerprint. Changing the target, operation, tool or any parameter invalidates the approval. An approval is:

- created in `pending` state by an MCP request,
- approved or rejected only by the CLI,
- capped at the engagement's expiration time,
- single-use: consumed immediately before execution,
- marked `expired` when used after its TTL,
- unusable after rejection or consumption.

A failed execution does not restore a consumed approval. Request a new one.

### When approval is required

Approval is required when any of these is true:

- the operation declares `requires_approval=true`,
- the operation safety class is `intrusive`,
- the engagement policy is `manual_for_active` and the operation is `active`,
- the engagement policy is `manual_for_all`.

Sensitive operations are approval-gated in the catalogue as well. The `manual` execution mode returns a handoff instead of running, regardless of approval.

## Safety classes

| Class | Meaning | Typical handling |
| --- | --- | --- |
| `passive` | Third-party data sources only | Scope + engagement; no target traffic |
| `active` | Direct, low-impact interaction with the target | Scope, DNS re-check, rate limits |
| `intrusive` | Validation that may alter state or disrupt service | Human approval, single-use, timeouts |
| `sensitive` | Credentials/AD/cloud/infrastructure collection | Human approval; collection-only policy |
| `manual` | No automated wrapper | Handoff plan; never executed |

## Emergency stop

`wirefox emergency-stop` sets a persistent flag in the database. Every scope validation checks it before anything else. The MCP `emergency_stop` tool can activate it with a reason. Clearing it requires the CLI and an operator identity:

```bash
wirefox emergency-stop --clear --by "Jane Operator" --reason "incident resolved"
```

Use it when a target behaves unexpectedly, when authorization is withdrawn, or when a runaway workflow must stop.

## Local MCP integrations (Burp Suite & Caido)

The Burp Suite (`burp_suite`) and Caido (`caido_mcp`) adapters connect outbound to local MCP endpoints. That endpoint
is an integration channel, not an authorized assessment target:

- Only loopback endpoints are accepted by default. Remote endpoints require an
  explicit opt-in and HTTPS.
- The connection does not relax private-IP, DNS or scope checks for operations
  that send traffic to a target or stage target requests; operations such as
  `repeater_create` still validate the target URL and domain exclusions against engagement scope.
- WireFox calls only an explicit allowlist of remote tools. Remote tool names,
  descriptions and schemas are untrusted display data and cannot change policy.
- Proxy, sitemap and WebSocket history is post-filtered against the engagement before it
  is shown or stored. Unattributable and out-of-scope items are dropped.
- In `burp_suite`, `http_request` is intrusive and needs a human approval; redirects are reported, never followed. `caido_mcp` enforces a strictly read-only remote allowlist and exposes no Repeater-send or proxy mutation tools.
- Cookies, Authorization headers, API keys and session identifiers are redacted
  from model-visible output, logs, audit records and evidence.
- Burp Scanner, Collaborator, Intruder automation, intercept control, configuration
  editing and active-editor tools are not exposed. Burp Community does not have
  Scanner or Collaborator, and WireFox does not claim otherwise.

See [Burp Suite Community](burp-community.md) and [Caido MCP](caido-mcp.md) for the full operation tables.

## Manual-only capabilities

The catalogue includes 63 operator-only tools (`ToolState.MANUAL`) across exploitation, C2, credential access, pivoting, wireless, phishing, mobile instrumentation, Burp extensions (`inql`, `http_request_smuggler`, `autorize`, `param_miner`), un-sandboxable active fuzzers (`xsstrike`, `graphqlmap`, `ettercap`, `routersploit`), Windows/AD suites (`purple_knight`, `pingcastle`, `sysinternals`), `cloudmapper` and licensed enterprise scanners. They are visible with `ToolState.MANUAL` so clients get an honest inventory. Execution returns:

- `success=false`
- `error_code=MANUAL_HANDOFF`
- a handoff payload naming the tool, operation, target, safety class and reason

It never returns fabricated findings or a fake success.

## Prohibited by design

WireFox does not implement:

- credential theft or dumping
- persistence, backdoors or implants
- defense evasion or anti-forensics
- destructive exploitation
- autonomous exploitation or lateral movement
- phishing delivery, payload hosting or C2 operation
- wireless attacks
- bypassing authorization or scope controls

These are not "disabled features" that a flag turns on. There is no code path for them.

## Evidence and audit

- Raw adapter output and artifacts are written to `data/evidence` with SHA-256 hashes.
- `evidence_verify` re-hashes the file and reports a mismatch.
- Audit records include tool, operation, target, engagement, scope decision, approval ID, return code, duration and error, with secrets redacted.
- Reports are generated from persisted records, not from model memory.

## Limits of the model

- Scope checks are technical controls, not proof of authorization. The operator remains responsible for written permission.
- DNS re-resolution reduces, but does not eliminate, DNS rebinding and CDN/shared-hosting risk.
- A tool's own behavior can exceed expectations. Choose non-intrusive options first and test in a lab.
- Third-party APIs may retain queries and results under their own terms.
- The catalogue's `template` verification level means the adapter was written against documented interfaces but was not certified against a live service in this build environment.

See [Legal and ethics](legal-and-ethics.md) before running anything against a real target.
