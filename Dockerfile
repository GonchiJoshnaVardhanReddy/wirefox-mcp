# syntax=docker/dockerfile:1
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# The server itself has no OS-level security tools bundled. Extend this image
# or mount a toolchain if you need nmap, nuclei, ffuf, etc. inside the container.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir ".[postgres]" \
    && groupadd --system wirefox \
    && useradd --system --gid wirefox --home-dir /app --shell /usr/sbin/nologin wirefox \
    && mkdir -p /data \
    && chown -R wirefox:wirefox /app /data

USER wirefox

ENV WIREFOX_DATA_DIR=/data \
    WIREFOX_DATABASE_URL=sqlite+aiosqlite:////data/wirefox.db \
    WIREFOX_MCP_HTTP_HOST=0.0.0.0 \
    WIREFOX_MCP_HTTP_PORT=8765 \
    WIREFOX_TRANSPORT=streamable-http

EXPOSE 8765
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD ["wirefox", "version"]

ENTRYPOINT ["wirefox"]
CMD ["serve", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8765"]
