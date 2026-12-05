# Development

## Setup

```bash
git clone https://github.com/GonchiJoshnaVardhanReddy/wirefox-mcp.git
cd wirefox-mcp
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   source .venv/bin/activate
pip install -e ".[dev]"
wirefox db init
wirefox doctor
```

Run the checks:

```bash
pytest -q
ruff check .
mypy src
```

The suite is offline. It mocks subprocess execution, HTTP calls and external services, so no security binaries, credentials or network access are required. If a change requires a real binary or API, it belongs in an optional manual verification, not in the default test suite.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/wirefox/core/` | Config, errors, validation, scope, approvals, execution, evidence, audit, normalization, workflows, reports, rate limiting, process and HTTP clients |
| `src/wirefox/integrations/` | `base.py` types, `catalogue.py` registry assembly, `adapters/` implementations |
| `src/wirefox/storage/` | SQLAlchemy schema/store and Neo4j graph service |
| `src/wirefox/schemas/` | Pydantic models |
| `src/wirefox/server/` | MCP tools, resources, prompts, lifespan, HTTP transport |
| `src/wirefox/cli.py` | Operator CLI |
| `tests/` | Offline tests |
| `scripts/smoke_stdio.py` | End-to-end STDIO smoke test |

## Architecture rules

1. **Adapters do not govern themselves.** Scope, approval, rate limiting, evidence and persistence belong to `ExecutionService`. An adapter receives a validated context and runs.
2. **No shell.** CLI adapters build argument arrays and go through `ProcessManager`. Never use `shell=True`.
3. **No invented data.** If a parser cannot identify a field, leave it `None`/`unknown`. Never guess severity, confidence, CVSS or CVE.
4. **Fail closed.** Unknown tools, operations or target kinds must error before any external call.
5. **Manual is a handoff.** Tools with `execution="manual"` must never execute code.
6. **SQL is authoritative.** Neo4j writes are best-effort.
7. **Static resources cannot take `Context`.** Use `current_context()` from `server/context.py` for non-template resources.

## Adding an adapter

1. Choose a base class in `src/wirefox/integrations/adapters/`:
   - `CLIAdapter` for argv-based tools (or `MultiStepCLIAdapter` for multi-step CLI flows such as CodeQL).
   - `HttpAdapter` for REST/JSON APIs.
   - `BaseAdapter` for library code or outbound MCP adapters (`McpClientManager`).
2. Create a `ToolSpec` with:
   - `key`, `name`, `module`, `description`
   - `execution` (`cli`, `api`, `library` or `manual`)
   - tool-level `safety` and `target_kinds`
   - `operations`: each an `OperationSpec` with `name`, `description`, `method`, `safety`, `result_types`, `network`, `requires_approval`, `timeout_seconds` and, when narrower than the tool, `target_kinds`
   - `binary`/`version_args` for CLI tools, `credentials` for APIs
   - `install_hint`, `docs_url`, `license`
   - an honest `verification` level
3. Implement `validate_configuration()` and the operation methods.
4. Parse output into `ResultItem`, `Finding`, asset and relation models. Keep raw output as evidence.
5. Register the adapter in `integrations/catalogue.py`.
6. Add tests with mocked process/HTTP responses. Cover at least one success path and one failure/parse path.
7. Add the tool to `tests/test_registry.py` expectations if it has unusual target kinds.

### Target kinds

Valid kinds: `domain`, `url`, `ip`, `cidr`, `path`, `image`, `repository`, `package`, `cluster`, `device`, `interface`, `pcap`, `ad_domain`, `cloud_tenant`, `cloud_resource`, `account`, `email`, `username`, `other`. (`device` and `interface` always require mandatory exact `authorized_targets` entries regardless of global settings.)

Operation target kinds default to the tool's. `ToolSpec.__post_init__` propagates narrower tool kinds to operations that still use the default. A test asserts every operation's kinds are a subset of its tool's kinds. Be conservative: declaring `url` for a tool that only accepts a domain is a scope-validation bug waiting to happen.

### Safety and approval

- `passive`: third-party data only.
- `active`: direct but non-exploitative interaction.
- `intrusive`: may alter state or disrupt; set `requires_approval=True` where appropriate.
- `sensitive`: credentials, AD, cloud or infrastructure collection; collection-only.
- `manual`: no automated wrapper.

Do not add offensive capability that the project prohibits (credential theft, persistence, evasion, destructive exploitation, autonomous exploitation). See [Legal and ethics](legal-and-ethics.md).

## Adding a workflow

Edit `WORKFLOWS` in `core/workflows.py`. Each step references a registered tool and operation. Tests assert that every workflow step resolves. Steps may fan out over collected `subdomain`, `url`, `endpoint`, `ip`, `domain` or `web_application` results with an `input_type` and `max_inputs` cap. Intrusive/sensitive steps pause for approval automatically.

## Adding an MCP tool

Add a thin async function in `server/tools.py`:

- Validate inputs and raise `ToolError` with a typed code on bad input.
- Call an existing service; do not put governance logic in the tool.
- Return JSON-serializable data.
- Do not add a tool that approves or rejects approvals, clears an emergency stop, or creates scope unless explicitly gated by configuration.

Update `docs/tools.md` and any tests that count tools.

## Testing patterns

- Mock `ProcessManager.run` for CLI adapters; assert the exact argv array.
- Use `respx` or an injected fake client for HTTP adapters.
- Use `tmp_path` for the data directory and `sqlite+aiosqlite:///:memory:` or a temp file for the database.
- Assert failure codes, not just exceptions. Scope denial, approval missing and manual handoff return normalized failures.
- Test redaction and evidence hashing when touching those paths.

Run a single test file:

```bash
pytest tests/test_execution.py -q
```

Run the STDIO smoke test after changes to the server surface:

```bash
python scripts/smoke_stdio.py
```

## Code style

- Python 3.12+, `from __future__ import annotations`.
- Ruff handles lint and import order; mypy runs on `src`.
- Prefer small functions and explicit types.
- Keep public schemas Pydantic models with stable field names.
- Log with structured `extra` fields; never log secrets.
- Use `stable_id(prefix, ...)` for deterministic IDs.

## Database changes

The schema lives in `storage/db.py`. The current release uses `metadata.create_all` on startup and has no migration framework. If you change a column:

1. Add a migration path or a new table; do not silently break existing databases.
2. Document the upgrade step.
3. Test against both SQLite and PostgreSQL where practical.

## Pull requests

- Keep changes focused.
- Include tests for behavior changes.
- Update docs when the tool surface, configuration or safety model changes.
- Run `pytest`, `ruff` and `mypy` before pushing.
- Describe any live-service verification separately from offline tests. Do not claim a tool was tested against a live target when it was not.

## Releasing

1. Bump the version in `pyproject.toml` and `core/config.py`.
2. Update the changelog/release notes.
3. Run the full check suite and smoke test.
4. Build the wheel and container image.
5. Tag the release and publish.

See [Architecture](architecture.md) for the request lifecycle and [Integrations](integrations.md) for the current catalogue.
