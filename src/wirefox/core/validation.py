"""Target normalization, DNS resolution and input validation."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

import dns.asyncresolver
import dns.exception
import dns.resolver

from wirefox.core.errors import InputValidationError

TargetKind = Literal[
    "domain",
    "ip",
    "cidr",
    "url",
    "path",
    "image",
    "account",
    "email",
    "username",
    "repository",
    "package",
    "cluster",
    "device",
    "interface",
    "pcap",
    "ad_domain",
    "cloud_tenant",
    "cloud_resource",
    "other",
]

_DOMAIN_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?(?:@sha256:[a-f0-9]{64})?$")
_ACCOUNT = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9._/-]+$")
_CLOUD_RESOURCE = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9._/:@+-]{1,500}$")
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_USERNAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_REPOSITORY_HOST = re.compile(
    r"^(?:https?://)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_REPOSITORY_SHORT = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")
_PACKAGE = re.compile(r"^[A-Za-z0-9._+-]+[:/][^\s\x00-\x1f]{1,300}$")
_CLUSTER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,252}$")
_DEVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
_INTERFACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_AD_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*$"
)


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
    try:
        raw_port = parts.port
    except ValueError as exc:
        raise InputValidationError("URL port out of range") from exc
    if raw_port is not None and raw_port == 0:
        raise InputValidationError("URL port out of range")
    default_port = 443 if parts.scheme == "https" else 80
    port = raw_port if raw_port is not None else default_port
    if not 1 <= port <= 65535:
        raise InputValidationError("URL port out of range")
    host_fmt = f"[{host_ascii}]" if ":" in host_ascii else host_ascii
    netloc = host_fmt if raw_port in {None, default_port} else f"{host_fmt}:{port}"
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

    if kind_hint in {"account", "cloud_tenant"}:
        if not _ACCOUNT.match(raw.lower()):
            raise InputValidationError(f"{kind_hint} targets must look like 'provider:identifier'")
        return NormalizedTarget(raw=raw, normalized=raw.lower(), kind=kind_hint)

    if kind_hint == "cloud_resource":
        if not _CLOUD_RESOURCE.match(raw.lower()):
            raise InputValidationError(
                "cloud_resource targets must look like 'provider:resource-type/identifier'"
            )
        return NormalizedTarget(raw=raw, normalized=raw.lower(), kind="cloud_resource")

    if kind_hint == "email":
        if not _EMAIL.match(raw):
            raise InputValidationError(f"invalid email address: {raw!r}")
        return NormalizedTarget(raw=raw, normalized=raw.lower(), kind="email")

    if kind_hint == "username":
        if not _USERNAME.match(raw):
            raise InputValidationError("usernames may only contain letters, digits, dot, underscore and dash")
        return NormalizedTarget(raw=raw, normalized=raw, kind="username")

    if kind_hint == "repository":
        candidate = raw.rstrip("/")
        if candidate.startswith(("http://", "https://")):
            parts = urlsplit(candidate)
            if parts.username or parts.password:
                raise InputValidationError("repository URLs must not embed credentials")
            candidate = f"{parts.hostname or ''}{parts.path}"
        match = _REPOSITORY_HOST.match(candidate)
        if match:
            host, owner, repo = match.groups()
            return NormalizedTarget(
                raw=raw,
                normalized=f"{host.lower()}/{owner}/{repo}".lower(),
                kind="repository",
            )
        match = _REPOSITORY_SHORT.match(candidate)
        if match:
            owner, repo = match.groups()
            return NormalizedTarget(
                raw=raw,
                normalized=f"github.com/{owner}/{repo}".lower(),
                kind="repository",
            )
        raise InputValidationError("repository targets must look like github.com/owner/repo")

    if kind_hint == "package":
        candidate = raw.strip()
        if not _PACKAGE.match(candidate):
            raise InputValidationError(
                "package targets must look like 'ecosystem/name@version' or 'ecosystem:name@version'"
            )
        return NormalizedTarget(raw=raw, normalized=candidate, kind="package")

    if kind_hint == "cluster":
        candidate = raw.strip()
        if not _CLUSTER.match(candidate):
            raise InputValidationError(f"invalid cluster target: {raw!r}")
        return NormalizedTarget(raw=raw, normalized=candidate, kind="cluster")

    if kind_hint == "device":
        candidate = raw.strip()
        if "*" in candidate or "?" in candidate or not _DEVICE.match(candidate):
            raise InputValidationError(f"invalid device target: {raw!r}")
        return NormalizedTarget(raw=raw, normalized=candidate, kind="device")

    if kind_hint == "interface":
        candidate = raw.strip()
        if "*" in candidate or "?" in candidate or not _INTERFACE.match(candidate):
            raise InputValidationError(f"invalid interface target: {raw!r}")
        return NormalizedTarget(raw=raw, normalized=candidate, kind="interface")

    if kind_hint == "pcap":
        path = Path(raw).expanduser()
        if not path.is_file():
            raise InputValidationError(f"PCAP file does not exist: {raw}")
        return NormalizedTarget(raw=raw, normalized=str(path.resolve()), kind="pcap")

    if kind_hint == "ad_domain":
        candidate = raw.strip().lower().rstrip(".")
        if not _AD_DOMAIN.match(candidate):
            raise InputValidationError(f"invalid Active Directory domain: {raw!r}")
        return NormalizedTarget(raw=raw, normalized=candidate, kind="ad_domain", host=candidate)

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


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_private_or_reserved(address: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    ip = ipaddress.ip_address(address) if isinstance(address, str) else address
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_private_or_reserved(ip.ipv4_mapped)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
    )


async def resolve_host(host: str, *, timeout: float = 5.0) -> list[str]:
    """Resolve A/AAAA records via dnspython plus OS resolver fallback (catches hosts overrides)."""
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
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        for info in infos:
            addr = info[4][0]
            if isinstance(addr, str) and addr:
                addresses.add(addr.split("%", 1)[0])
    except (OSError, TimeoutError):
        pass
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


def is_domain_within_scope(
    candidate: str,
    authorized_domains: list[str],
    excluded_domains: list[str] | None = None,
) -> bool:
    """Return True if candidate is a valid subdomain/host inside authorized_domains and not excluded."""

    try:
        host = normalize_domain(candidate)
    except InputValidationError:
        return False
    for excluded in excluded_domains or ():
        clean_excluded = excluded.lower().rstrip(".")
        if host == clean_excluded or host.endswith("." + clean_excluded):
            return False
    for domain in authorized_domains:
        clean_domain = domain.lower().rstrip(".")
        if host == clean_domain or host.endswith("." + clean_domain):
            return True
    return False
