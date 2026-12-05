"""Parsing helpers shared by adapters."""

from __future__ import annotations

import base64
import csv
import io
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from defusedxml import ElementTree as ET

from wirefox.core.errors import InputValidationError
from wirefox.core.validation import is_domain_within_scope, normalize_domain

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))+$")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def parse_json_lines(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            if len(errors) < 5:
                errors.append(f"malformed JSON on line {index}")
            continue
        if isinstance(value, dict):
            records.append(value)
        elif isinstance(value, list):
            records.extend(item for item in value if isinstance(item, dict))
        else:
            if len(errors) < 5:
                errors.append(f"unexpected JSON type on line {index}")
    return records, errors


def parse_json_document(text: str) -> tuple[Any | None, list[str]]:
    try:
        return json.loads(text), []
    except json.JSONDecodeError as exc:
        return None, [f"malformed JSON output: {exc.msg} at line {exc.lineno}"]


def parse_json_flexible(text: str) -> tuple[Any | None, list[str]]:
    """Parse JSON that may be preceded or followed by human-readable log lines.

    Several scanners print progress messages to stdout even when asked for JSON.
    This finds the first complete JSON document without guessing at its shape.
    """

    payload, errors = parse_json_document(text)
    if payload is not None:
        return payload, []
    decoder = json.JSONDecoder()
    for index, character in enumerate(text):
        if character not in "[{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        return value, []
    return None, errors


def reject_unc_path(value: Any) -> str:
    """Reject UNC network paths that could trigger outbound SMB authentication."""

    text = str(value).strip()
    if text.startswith("\\\\") or text.startswith("//"):
        raise InputValidationError(f"UNC network paths are not allowed: {text}")
    return text


def validate_cli_token(
    value: Any,
    label: str,
    *,
    pattern: re.Pattern[str] | None = None,
    allow_leading_dash: bool = False,
    max_length: int = 256,
) -> str:
    """Validate an adapter parameter passed onto a child CLI command line."""

    if value is None:
        raise InputValidationError(f"{label} is required")
    text = str(value).strip()
    if not text:
        raise InputValidationError(f"{label} must not be empty")
    if len(text) > max_length:
        raise InputValidationError(f"{label} exceeds maximum length ({max_length})")
    if any(ch in text for ch in ("\r", "\n", "\x00")):
        raise InputValidationError(f"{label} contains forbidden control characters")
    if not allow_leading_dash and text.startswith("-"):
        raise InputValidationError(f"{label} must not start with '-'")
    if pattern is not None and not pattern.fullmatch(text):
        raise InputValidationError(f"{label} has invalid format: {text}")
    return text


def bounded_int(
    value: Any,
    label: str,
    *,
    default: int,
    minimum: int = 1,
    maximum: int = 1000,
    strict: bool = False,
) -> int:
    """Parse an integer parameter and enforce [minimum, maximum] bounds."""

    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool):
        raise InputValidationError(f"{label} must be an integer")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise InputValidationError(f"{label} must be an integer") from exc
    if parsed < minimum or parsed > maximum:
        if strict:
            raise InputValidationError(f"{label} must be between {minimum} and {maximum}")
        return max(minimum, min(parsed, maximum))
    return parsed


def validated_local_path(
    value: Any, *, require_file: bool = False, require_dir: bool = False
) -> Path:
    """Resolve an operator-supplied local path and require that it exists."""

    if value is None or not str(value).strip():
        raise InputValidationError("a local path is required")
    reject_unc_path(str(value))
    path = Path(str(value)).expanduser()
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise InputValidationError(f"path does not exist: {path}") from exc
    if not resolved.exists():
        raise InputValidationError(f"path does not exist: {resolved}")
    if require_file and not resolved.is_file():
        raise InputValidationError(f"path must be a file: {resolved}")
    if require_dir and not resolved.is_dir():
        raise InputValidationError(f"path must be a directory: {resolved}")
    return resolved


def parse_csv_records(text: str) -> tuple[list[dict[str, str]], list[str]]:
    """Parse CSV text with header row into a list of dictionaries."""

    stripped = text.strip()
    if not stripped:
        return [], []
    try:
        reader = csv.DictReader(io.StringIO(stripped))
        rows = [
            {str(k): str(v) for k, v in row.items() if k is not None}
            for row in reader
        ]
        return rows, []
    except csv.Error as exc:
        return [], [f"malformed CSV output: {exc}"]


def parse_xml_document(text: str) -> tuple[Any | None, list[str]]:
    """Parse XML safely with defusedxml."""

    stripped = text.strip()
    if not stripped:
        return None, ["empty XML output"]
    try:
        return ET.fromstring(stripped), []
    except ET.ParseError as exc:
        return None, [f"malformed XML output: {exc}"]


def _decode_ldif_b64(raw: str) -> str:
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True).decode("utf-8", errors="replace")
    except Exception:
        return raw


def parse_ldif_records(text: str) -> list[dict[str, list[str]]]:
    """Parse LDIF output from ldapsearch into normalized attribute maps."""

    records: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] = {}
    last_key: str | None = None
    last_b64 = False

    def finalize_last() -> None:
        nonlocal last_key, last_b64
        if last_key is not None and last_b64 and current.get(last_key):
            current[last_key][-1] = _decode_ldif_b64(current[last_key][-1])
        last_key = None
        last_b64 = False

    for raw_line in text.splitlines():
        if raw_line.startswith("#") or raw_line.startswith("version:"):
            continue
        if not raw_line.strip():
            finalize_last()
            if current:
                records.append(current)
                current = {}
            continue
        if raw_line.startswith(" ") and last_key is not None and current.get(last_key):
            current[last_key][-1] += raw_line[1:]
            continue
        if ":" not in raw_line:
            continue
        finalize_last()
        key, rest = raw_line.split(":", 1)
        attr = key.strip()
        is_b64 = rest.startswith(":")
        val = rest[1:].lstrip(" ").strip() if is_b64 else rest.lstrip("< ").strip()
        current.setdefault(attr, []).append(val)
        last_key = attr
        last_b64 = is_b64
    finalize_last()
    if current:
        records.append(current)
    return records


def filter_in_scope_domains(
    candidates: Iterable[str],
    authorized_domains: list[str],
    excluded_domains: list[str] | None = None,
    *,
    max_items: int = 5000,
) -> tuple[list[str], int]:
    """Filter generated/discovered domain names strictly to authorized scope."""

    accepted: list[str] = []
    seen: set[str] = set()
    dropped = 0
    for raw in candidates:
        candidate = str(raw).strip().lower().rstrip(".")
        if not candidate:
            continue
        if not is_domain_within_scope(candidate, authorized_domains, excluded_domains):
            dropped += 1
            continue
        norm = normalize_domain(candidate)
        if norm not in seen:
            seen.add(norm)
            accepted.append(norm)
            if len(accepted) >= max_items:
                break
    return accepted, dropped


def is_candidate_host_in_scope(host: Any, engagement: Any) -> bool:
    """Check whether a passive/active DNS hostname obeys engagement scope."""

    clean = str(host or "").strip().lower().lstrip("*.").rstrip(".")
    if not clean:
        return False
    excluded = getattr(engagement, "excluded_domains", None) or []
    domains = getattr(engagement, "domains", None) or []
    if any(clean == ex or clean.endswith("." + ex) for ex in excluded):
        return False
    if domains:
        return is_domain_within_scope(clean, domains, excluded)
    return True


def is_candidate_url_in_scope(url: Any, engagement: Any) -> bool:
    """Check whether a URL's hostname obeys engagement domain scope."""

    raw = str(url or "").strip()
    if not raw:
        return False
    host = urlsplit(raw).hostname
    if not host:
        return False
    return is_candidate_host_in_scope(host, engagement)


def validate_service_url(url: str, label: str) -> list[str]:
    """Require HTTPS for non-loopback self-hosted API URLs and reject embedded creds."""

    if not url:
        return [f"missing configuration: {label}"]
    parts = urlsplit(url.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return [f"{label} must be a valid http(s) URL"]
    if parts.username or parts.password:
        return [f"{label} must not embed credentials in the URL"]
    host = parts.hostname.lower()
    if parts.scheme != "https" and host not in {"127.0.0.1", "localhost", "::1"}:
        return [f"{label} must use HTTPS unless it is localhost"]
    return []


def looks_like_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(value.strip().rstrip(".")))


def extract_urls(text: str) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for match in _URL_RE.findall(text):
        url = match.rstrip(").,;]")
        if url not in seen:
            seen.add(url)
            result.append(url)
    return result


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def as_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def safe_int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def safe_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def nested(data: Any, *keys: str, default: Any = None) -> Any:
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


def unique_strings(values: Iterable[Any]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = as_str(value)
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def parse_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 10_000_000_000:
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        return parse_datetime(int(text))
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
