# Deployment

WireFox runs as a local STDIO server by default or as a network Streamable HTTP service behind Bearer authentication. It does not need root and does not bundle security binaries.

## Deployment checklist

Before exposing the server to any client:

1. Create a dedicated OS user and data directory.
2. Install Python 3.12+ and the package in a virtual environment.
3. Copy `.env.example` to `.env` and set a strong `WIREFOX_MCP_HTTP_AUTH_TOKEN` for HTTP.
4. Initialize the database with `wirefox db init`.
5. Run `wirefox doctor` and confirm database ok and graph state is expected.
6. Install only the external tools you are licensed and authorized to use.
7. Configure API credentials for the adapters you need.
8. Create engagements with the operator CLI before allowing agent access.
9. Keep the server behind a private network, VPN or authenticated reverse proxy. Bearer auth is not a substitute for network controls.
10. Back up the database, evidence and reports.

## Local STDIO (recommended)

STDIO is the default and the safest transport. The MCP client starts the process and communicates over standard input/output. No port is opened.

```bash
wirefox serve
# or
wirefox-mcp
```

Client configuration example:

```json
{
  "mcpServers": {
    "wirefox": {
      "command": "wirefox-mcp",
      "env": {
        "WIREFOX_DATA_DIR": "/var/lib/wirefox",
        "WIREFOX_ENVIRONMENT": "production"
      }
    }
  }
}
```

On Windows, point `command` at the virtual environment's `wirefox-mcp.exe` or use an absolute path to the launcher. STDIO servers must not print to stdout outside the MCP protocol; WireFox logs to stderr.

## Streamable HTTP

```bash
export WIREFOX_TRANSPORT=streamable-http
export WIREFOX_MCP_HTTP_HOST=127.0.0.1
export WIREFOX_MCP_HTTP_PORT=8765
export WIREFOX_MCP_HTTP_AUTH_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export WIREFOX_ALLOWED_HOSTS="127.0.0.1,localhost"
export WIREFOX_MCP_ALLOWED_ORIGINS="http://localhost:*,http://127.0.0.1:*"

wirefox serve --transport streamable-http --host 127.0.0.1 --port 8765
```

Clients send:

```http
Authorization: Bearer <token>
```

The endpoint is `http://127.0.0.1:8765/mcp` by default.

Security behavior:

- Missing or wrong token → `401` with `WWW-Authenticate: Bearer`.
- Token comparison is constant-time.
- The server refuses to start without a token unless `WIREFOX_ALLOW_INSECURE_HTTP=true`.
- DNS-rebinding protection validates Host and Origin using `WIREFOX_ALLOWED_HOSTS` and `WIREFOX_MCP_ALLOWED_ORIGINS`.
- Bind to `127.0.0.1` unless you have a reverse proxy with TLS and authentication in front.

Do not enable `WIREFOX_ALLOW_INSECURE_HTTP` on a shared network. It exists only for isolated local testing.

## Docker

Build and run:

```bash
docker build -t wirefox-mcp:local .
docker run --rm -p 127.0.0.1:8765:8765 \
  -e WIREFOX_MCP_HTTP_AUTH_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  -v wirefox-data:/data \
  wirefox-mcp:local
```

Or with Compose:

```bash
cp .env.example .env
# set WIREFOX_MCP_HTTP_AUTH_TOKEN and other values
docker compose up -d --build
docker compose logs -f wirefox
```

The image:

- Uses `python:3.12-slim`.
- Installs the package with the `postgres` extra.
- Runs as the unprivileged `wirefox` user.
- Stores data in `/data` (a volume).
- Listens on `8765` and sets `WIREFOX_TRANSPORT=streamable-http`.
- Has a health check using `wirefox doctor`.

The container does **not** include nmap, nuclei, ffuf, sqlmap or any other security tool. Extend the image or mount a toolchain if you need them:

```dockerfile
FROM wirefox-mcp:local
USER root
RUN apt-get update && apt-get install -y --no-install-recommends nmap && rm -rf /var/lib/apt/lists/*
USER wirefox
```

Pin versions and verify checksums when adding tools. Container isolation is not a license to scan anything.

### PostgreSQL with Compose

```bash
export POSTGRES_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"
export WIREFOX_DATABASE_URL="postgresql+asyncpg://wirefox:${POSTGRES_PASSWORD}@postgres:5432/wirefox"
docker compose --profile postgres up -d --build
```

The `postgres` service is behind the `postgres` profile and is not started by default. The application creates its schema on startup; there is no migration framework yet.

## Reverse proxy

If you must expose HTTP beyond localhost, terminate TLS and add authentication at the proxy. Forward only the `/mcp` path, preserve the `Authorization` header, and set `WIREFOX_ALLOWED_HOSTS` / `WIREFOX_MCP_ALLOWED_ORIGINS` to the public host and origin. Do not disable DNS-rebinding protection.

Example nginx sketch:

```nginx
location /mcp {
    proxy_pass http://127.0.0.1:8765;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Authorization $http_authorization;
    proxy_buffering off;
    proxy_read_timeout 3600s;
}
```

Streamable HTTP may use long-lived responses; disable proxy buffering and raise read timeouts.

## Service management

### systemd (Linux)

```ini
[Unit]
Description=WireFox MCP
After=network.target

[Service]
Type=simple
User=wirefox
WorkingDirectory=/opt/wirefox
EnvironmentFile=/etc/wirefox/wirefox.env
ExecStart=/opt/wirefox/.venv/bin/wirefox serve --transport streamable-http
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/wirefox

[Install]
WantedBy=multi-user.target
```

Set `WIREFOX_DATA_DIR=/var/lib/wirefox` and the database URL in the environment file. Keep that file mode `0600`.

### Windows service

Use a service wrapper (NSSM, WinSW) to run `wirefox-mcp.exe`. Set the data directory to a path writable by the service account, and keep the environment file out of world-readable locations.

## Scaling and concurrency

- One process owns one MCP server context and one SQL database.
- Multiple processes can share PostgreSQL, but workflow background tasks and in-process semaphores are per process. Use one instance per engagement set if you need strict global concurrency.
- SQLite is fine for a single instance. Use PostgreSQL for multiple instances or heavier write volume.
- Tune `WIREFOX_MAX_CONCURRENCY`, the engagement's `max_concurrency` and `max_rps` conservatively. Network tools can saturate a link or trip IDS at high rates.

## Upgrades

1. Stop the server.
2. Back up the database, `data/evidence` and `data/reports`.
3. Install the new version into the virtual environment.
4. Start the server and run `wirefox doctor`.
5. Verify schema compatibility. The current release creates missing tables but does not migrate changed columns; check release notes before upgrading across schema changes.

## Operational hygiene

- Rotate API keys and the HTTP token periodically.
- Review `audit_list` and `approvals-pending` regularly.
- Remove expired engagements and purge old evidence according to your retention policy.
- Keep the host patched; security tooling is attractive attack surface.
- Monitor disk usage. Evidence and reports grow with every scan, and output caps are per process, not per engagement.
- Do not expose the server to the public internet without TLS, authentication, rate limiting and monitoring.

See [Configuration](configuration.md) for every setting, [Installation](installation.md) for opt-in external tool installers, and [Troubleshooting](troubleshooting.md) for failure modes.
