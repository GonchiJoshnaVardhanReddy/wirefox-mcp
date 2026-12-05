"""Console entry point for `wirefox-mcp`."""

from __future__ import annotations

import asyncio

from wirefox.core.config import get_settings
from wirefox.server.app import create_server
from wirefox.server.http import run_http
from wirefox.utils.logging import configure_logging


def main() -> None:
    settings = get_settings()
    configure_logging(settings)
    server = create_server()
    if settings.transport == "stdio":
        asyncio.run(server.run_stdio_async())
    else:
        asyncio.run(run_http(settings))


if __name__ == "__main__":
    main()
