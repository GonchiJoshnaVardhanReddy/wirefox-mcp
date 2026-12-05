"""Secret redaction and input sanitization."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

_SENSITIVE_KEY = re.compile(
    r"(api[_-]?key|apikey|secret|token|password|passwd|authorization|cookie|session|private[_-]?key|credential)",
    re.IGNORECASE,
)

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:proxy-)?authorization\s*[:=]\s*)(?:basic|bearer|digest|negotiate|ntlm)?\s*[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:x-)?(?:api[_-]?key|auth[_-]?token|csrf[_-]?token|session[_-]?id)\s*[:=]\s*)[^\r\n,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:x-amz-security-token|x-goog-api-key|x-api-token)\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:phpsessid|jsessionid|asp\.net_sessionid)\s*[:=]\s*)[^;\r\n,]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|token|secret|password)\s*[:=]\s*)[^\s,;'\"]+"), r"\1[REDACTED]"),
    (re.compile(r'(?i)("(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|session(?:id)?|access[_-]?token|refresh[_-]?token|id[_-]?token)"\s*:\s*)"(?:[^"\\]|\\.)*"'), r'\1"[REDACTED]"'),
    (re.compile(r"(?i)([?&](?:password|passwd|secret|token|api[_-]?key|apikey|key|x-api-key|session(?:id)?|access[_-]?token|refresh[_-]?token)=)[^&\s#]+"), r"\1[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(://[^/\s:@]+:)[^/\s@]+(@)"), r"\1[REDACTED]\2"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.DOTALL), "[REDACTED_PRIVATE_KEY]"),
)

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def redact_text(value: str, *, limit: int = 200_000) -> str:
    text = value[:limit]
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact_value(value: Any, *, key: str = "", depth: int = 0) -> Any:
    if depth > 8:
        return "[TRUNCATED]"
    if key and _SENSITIVE_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {str(k): redact_value(v, key=str(k), depth=depth + 1) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return [redact_value(item, depth=depth + 1) for item in sorted(value, key=str)]
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [redact_value(item, depth=depth + 1) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    return value


def sanitize_text(value: str, *, max_length: int = 4096) -> str:
    cleaned = _CONTROL_CHARS.sub("", value).strip()
    if len(cleaned) > max_length:
        raise ValueError(f"value exceeds maximum length of {max_length}")
    return cleaned


def safe_filename(value: str, *, fallback: str = "artifact") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    return cleaned[:80] or fallback
