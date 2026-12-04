"""Target normalization, DNS resolution and input validation."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

import dns.asyncresolver
import dns.exception
import dns.resolver

from wirefox.core.errors import InputValidationError

TargetKind = Literal["domain", "ip", "cidr", "url", "path", "image", "account", "email", "username", "other"]

_DOMAIN_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?(?:@sha256:[a-f0-9]{64})?$")
_ACCOUNT = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9._/-]+$")
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_USERNAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@dataclass(frozen=True)
class NormalizedTarget:
    raw: str
    normalized: str
    kind: TargetKind
    host: str | None = None
    port: int | None = None
    scheme: str | None = None


def normalize_domain(value: str) -> str:
    candidate = value.strip().lower().rstrip(".")
    if "://" in candidate or "/" in candidate or "?" in candidate or "#" in candidate:
        raise InputValidationError(f"not a bare domain: {value!r}")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InputValidationError(f"invalid internationalized domain: {value!r}") from exc
    if len(ascii_domain) > 253:
        raise InputValidationError("domain exceeds 253 characters")
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise InputValidationError(f"domain must contain at least two labels: {value!r}")
    for label in labels:
        if not _DOMAIN_LABEL.match(label):
            raise InputValidationError(f"invalid domain label: {label!r}")
    return ascii_domain


def normalize_url(value: str) -> tuple[str, str, int, str]:
    candidate = value.strip()
    parts = urlsplit(candidate)
    if parts.scheme not in {"http", "https"}:
        raise InputValidationError("only http and https URLs are supported")
    if parts.username or parts.password:
        raise InputValidationError("URLs must not embed credentials")
    if not parts.hostname:
        raise InputValidationError("URL has no hostname")
    host = parts.hostname.lower()
    try:
        host_ascii = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InputValidationError(f"invalid URL hostname: {host!r}") from exc
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise InputValidationError("URL port out of range")
    netloc = host_ascii if parts.port in {None, 443 if parts.scheme == "https" else 80} else f"{host_ascii}:{port}"
    path = parts.path or "/"
    normalized = urlunsplit((parts.scheme, netloc, path, parts.query, ""))
    return normalized, host_ascii, port, parts.scheme


def normalize_target(value: str, *, kind_hint: TargetKind | None = None) -> NormalizedTarget:
    raw = value.strip()
    if not raw or len(raw) > 2048:
        raise InputValidationError("target must be between 1 and 2048 characters")
    if any(ch in raw for ch in "\x00\r\n"):
        raise InputValidationError("target contains control characters")

    if kind_hint == "path":
        path = Path(raw).expanduser()
        if not path.exists():
            raise InputValidationError(f"path does not exist: {raw}")
        return NormalizedTarget(raw=raw, normalized=str(path.resolve()), kind="path")

    if kind_hint == "image":
        if not _IMAGE.match(raw.lower()):
            raise InputValidationError(f"invalid container image reference: {raw!r}")
        return NormalizedTarget(raw=raw, normalized=raw.lower(), kind="image")

    if kind_hint == "account":
        if not _ACCOUNT.match(raw.lower()):
            raise InputValidationError("account targets must look like 'provider:identifier'")
        return NormalizedTarget(raw=raw, normalized=raw.lower(), kind="account")

    if kind_hint == "email":
        if not _EMAIL.match(raw):
            raise InputValidationError(f"invalid email address: {raw!r}")
        return NormalizedTarget(raw=raw, normalized=raw.lower(), kind="email")

    if kind_hint == "username":
        if not _USERNAME.match(raw):
            raise InputValidationError("usernames may only contain letters, digits, dot, underscore and dash")
        return NormalizedTarget(raw=raw, normalized=raw, kind="username")

    if kind_hint == "other":
        return NormalizedTarget(raw=raw, normalized=raw, kind="other")

    if raw.startswith(("http://", "https://")):
        normalized, host, port, scheme = normalize_url(raw)
        return NormalizedTarget(raw=raw, normalized=normalized, kind="url", host=host, port=port, scheme=scheme)

    if "/" in raw and not raw.startswith("/"):
        try:
            network = ipaddress.ip_network(raw, strict=False)
            return NormalizedTarget(raw=raw, normalized=str(network), kind="cidr")
        except ValueError:
            pass

    try:
        address = ipaddress.ip_address(raw)
        return NormalizedTarget(raw=raw, normalized=str(address), kind="ip", host=str(address))
    except ValueError:
        pass

    domain = normalize_domain(raw)
    return NormalizedTarget(raw=raw, normalized=domain, kind="domain", host=domain)


def is_private_or_reserved(address: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    ip = ipaddress.ip_address(address) if isinstance(address, str) else address
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


async def resolve_host(host: str, *, timeout: float = 5.0) -> list[str]:
    """Resolve A/AAAA records. Returns an empty list for NXDOMAIN."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    addresses: set[str] = set()
    for record_type in ("A", "AAAA"):
        try:
            answers = await resolver.resolve(host, record_type, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            continue
        except dns.resolver.NoNameservers:
            continue
        if answers.rrset is None:
            continue
        for answer in answers:
            addresses.add(answer.to_text())
    return sorted(addresses)


def validate_port_spec(value: str, *, max_ports: int = 4096) -> str:
    spec = value.strip()
    if not spec or len(spec) > 2048:
        raise InputValidationError("invalid port specification")
    if not re.fullmatch(r"[0-9,\-]+", spec):
        raise InputValidationError("ports may only contain digits, commas and ranges")
    total = 0
    for chunk in spec.split(","):
        if not chunk:
            raise InputValidationError("empty port entry")
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            if not start_s.isdigit() or not end_s.isdigit():
                raise InputValidationError(f"invalid port range: {chunk!r}")
            start, end = int(start_s), int(end_s)
            if start < 1 or end > 65535 or start > end:
                raise InputValidationError(f"port range out of bounds: {chunk!r}")
            total += end - start + 1
        else:
            port = int(chunk)
            if not 1 <= port <= 65535:
                raise InputValidationError(f"port out of bounds: {port}")
            total += 1
    if total > max_ports:
        raise InputValidationError(f"port specification exceeds {max_ports} ports")
    return spec


def clamp_int(value: int, *, minimum: int, maximum: int) -> int:
    return max(minimum, min(maximum, value))


def ensure_within_root(root: Path, candidate: Path) -> Path:
    resolved_root = root.expanduser().resolve()
    resolved = candidate.expanduser().resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise InputValidationError(f"path must be inside workspace root {resolved_root}")
    return resolved
