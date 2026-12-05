"""Read-only mitmproxy export addon invoked inside an isolated mitmdump subprocess.

Writes redacted flow metadata to WIREFOX_MITM_OUT as JSON lines without
recording Authorization, Cookie or API-key header values.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

_SENSITIVE_HEADER = re.compile(
    r"(?i)(authorization|cookie|set-cookie|token|api[_-]?key|secret|session|credential)"
)


def _redact_headers(headers: Any) -> dict[str, str]:
    clean: dict[str, str] = {}
    for key, value in getattr(headers, "items", lambda: [])():
        name = str(key)
        clean[name] = "[REDACTED]" if _SENSITIVE_HEADER.search(name) else str(value)[:500]
    return clean


class WireFoxFlowExporter:
    def __init__(self) -> None:
        out_path = os.environ.get("WIREFOX_MITM_OUT", "")
        self._out = Path(out_path) if out_path else None
        self._limit = int(os.environ.get("WIREFOX_MITM_MAX_FLOWS", "500"))
        self._count = 0

    def response(self, flow: Any) -> None:
        if self._out is None or self._count >= self._limit:
            return
        self._count += 1
        req = getattr(flow, "request", None)
        resp = getattr(flow, "response", None)
        entry = {
            "method": getattr(req, "method", None),
            "url": getattr(req, "pretty_url", None),
            "host": getattr(req, "pretty_host", None),
            "status_code": getattr(resp, "status_code", None),
            "request_headers": _redact_headers(getattr(req, "headers", None)),
            "response_headers": _redact_headers(getattr(resp, "headers", None)),
            "content_length": len(getattr(resp, "raw_content", b"") or b""),
            "websocket": bool(getattr(flow, "websocket", None)),
        }
        with self._out.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, default=str) + "\n")


addons = [WireFoxFlowExporter()]
