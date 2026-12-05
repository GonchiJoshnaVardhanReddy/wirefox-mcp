"""Engagement creation and closure shared by the CLI and MCP surfaces."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Any, cast, get_args

from wirefox.core.errors import InputValidationError
from wirefox.core.permissions import ALL_METHODS
from wirefox.core.validation import TargetKind, normalize_target
from wirefox.schemas.common import stable_id
from wirefox.schemas.scopes import ApprovalPolicy, Engagement
from wirefox.storage.base import Store


def _normalize_domains(values: list[str], label: str) -> list[str]:
    cleaned: list[str] = []
    for value in values:
        text = value.strip()
        if not text:
            continue
        try:
            normalized = normalize_target(text, kind_hint="domain")
        except Exception as exc:
            raise InputValidationError(f"invalid {label} entry {value!r}: {exc}") from exc
        cleaned.append(normalized.normalized)
    return sorted(set(cleaned))


def _normalize_networks(values: list[str], label: str) -> list[str]:
    cleaned: list[str] = []
    for value in values:
        text = value.strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise InputValidationError(f"invalid {label} entry {value!r}: {exc}") from exc
        cleaned.append(str(network))
    return sorted(set(cleaned))


_AUTHORIZABLE_KINDS = frozenset(get_args(TargetKind))


def _normalize_authorized_targets(values: dict[str, list[str]] | None) -> dict[str, list[str]]:
    cleaned: dict[str, list[str]] = {}
    for kind, entries in (values or {}).items():
        key = kind.strip().lower()
        if key not in _AUTHORIZABLE_KINDS:
            raise InputValidationError(
                f"unknown authorized target kind: {kind!r}",
                details={"allowed_kinds": sorted(_AUTHORIZABLE_KINDS)},
            )
        normalized_entries: list[str] = []
        for entry in entries:
            text = entry.strip()
            if not text:
                continue
            if "*" in text or "?" in text:
                raise InputValidationError(
                    f"wildcard patterns are not permitted in authorized {key} targets: {entry!r}"
                )
            try:
                normalized = normalize_target(text, kind_hint=cast(TargetKind, key))
            except Exception as exc:
                raise InputValidationError(
                    f"invalid authorized {key} target {entry!r}: {exc}"
                ) from exc
            normalized_entries.append(normalized.normalized)
        if normalized_entries:
            cleaned[key] = sorted(set(normalized_entries))
    return cleaned


def _normalize_methods(values: list[str]) -> list[str]:
    methods = sorted({value.strip() for value in values if value.strip()})
    unknown = [method for method in methods if method not in ALL_METHODS]
    if unknown:
        raise InputValidationError(
            f"unknown testing methods: {', '.join(unknown)}",
            details={"allowed_methods": sorted(ALL_METHODS)},
        )
    return methods


async def create_engagement(
    store: Store,
    *,
    organization: str,
    domains: list[str] | None = None,
    ip_ranges: list[str] | None = None,
    excluded_domains: list[str] | None = None,
    excluded_ip_ranges: list[str] | None = None,
    allowed_methods: list[str] | None = None,
    disallowed_methods: list[str] | None = None,
    authorized_targets: dict[str, list[str]] | None = None,
    expires_in_days: int = 30,
    approval_policy: str = "manual_for_intrusive",
    max_concurrency: int = 2,
    max_rps: float = 5.0,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    allow_private_ips: bool = False,
    notes: str = "",
) -> Engagement:
    organization = organization.strip()
    if not organization:
        raise InputValidationError("organization is required")
    if expires_in_days < 1 or expires_in_days > 365:
        raise InputValidationError("expires_in_days must be between 1 and 365")
    clean_domains = _normalize_domains(domains or [], "domain")
    clean_ranges = _normalize_networks(ip_ranges or [], "IP range")
    clean_authorized = _normalize_authorized_targets(authorized_targets)
    if not clean_domains and not clean_ranges and not clean_authorized:
        raise InputValidationError(
            "at least one authorized domain, IP range or explicit target authorization is required"
        )
    try:
        policy = ApprovalPolicy(approval_policy)
    except ValueError as exc:
        raise InputValidationError(
            f"unknown approval policy: {approval_policy}",
            details={"allowed": [item.value for item in ApprovalPolicy]},
        ) from exc
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=expires_in_days)
    if window_start and window_start.tzinfo is None:
        window_start = window_start.replace(tzinfo=UTC)
    if window_end and window_end.tzinfo is None:
        window_end = window_end.replace(tzinfo=UTC)
    if window_start and window_end and window_start >= window_end:
        raise InputValidationError("window_start must precede window_end")
    if window_end and window_end <= now:
        raise InputValidationError("window_end must be in the future")
    engagement = Engagement(
        id=stable_id("eng", organization, clean_domains, clean_ranges, now.isoformat()),
        organization=organization,
        domains=clean_domains,
        ip_ranges=clean_ranges,
        excluded_domains=_normalize_domains(excluded_domains or [], "excluded domain"),
        excluded_ip_ranges=_normalize_networks(excluded_ip_ranges or [], "excluded IP range"),
        allowed_methods=_normalize_methods(allowed_methods or []),
        disallowed_methods=_normalize_methods(disallowed_methods or []),
        authorized_targets=clean_authorized,
        max_concurrency=max(1, min(int(max_concurrency), 32)),
        max_rps=max(0.1, min(float(max_rps), 1000.0)),
        window_start=window_start,
        window_end=window_end,
        expires_at=expires_at,
        approval_policy=policy,
        allow_private_ips=allow_private_ips,
        notes=notes[:4000],
        created_at=now,
    )
    return await store.create_engagement(engagement)


async def close_engagement(store: Store, engagement_id: str) -> bool:
    engagement = await store.get_engagement(engagement_id)
    if engagement is None:
        raise InputValidationError(f"engagement not found: {engagement_id}")
    return await store.set_engagement_active(engagement_id, False)


def engagement_summary(engagement: Engagement) -> dict[str, Any]:
    return {
        "id": engagement.id,
        "organization": engagement.organization,
        "domains": engagement.domains,
        "ip_ranges": engagement.ip_ranges,
        "excluded_domains": engagement.excluded_domains,
        "excluded_ip_ranges": engagement.excluded_ip_ranges,
        "allowed_methods": engagement.allowed_methods,
        "disallowed_methods": engagement.disallowed_methods,
        "authorized_targets": engagement.authorized_targets,
        "approval_policy": engagement.approval_policy.value,
        "window_start": engagement.window_start.isoformat() if engagement.window_start else None,
        "window_end": engagement.window_end.isoformat() if engagement.window_end else None,
        "expires_at": engagement.expires_at.isoformat(),
        "active": engagement.active,
        "allow_private_ips": engagement.allow_private_ips,
        "max_concurrency": engagement.max_concurrency,
        "max_rps": engagement.max_rps,
        "notes": engagement.notes,
        "created_at": engagement.created_at.isoformat(),
    }
