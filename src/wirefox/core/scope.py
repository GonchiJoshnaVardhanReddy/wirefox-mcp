"""Engagement scope enforcement.

Every network operation passes through this engine before a tool runs.
Passive OSINT still requires an engagement; active operations additionally
require the resolved target to remain inside the authorized ranges.
"""

from __future__ import annotations

import ipaddress
import os
from datetime import UTC, datetime
from pathlib import Path

from wirefox.core.config import Settings
from wirefox.core.errors import NotFoundError
from wirefox.core.validation import (
    NormalizedTarget,
    TargetKind,
    is_private_or_reserved,
    normalize_target,
    resolve_host,
)
from wirefox.schemas.scopes import Engagement, ScopeDecision
from wirefox.storage.base import Store
from wirefox.utils.logging import get_logger

log = get_logger(__name__)


def _network_within(
    child: ipaddress.IPv4Network | ipaddress.IPv6Network,
    parent: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    if child.version != parent.version:
        return False
    return int(child.network_address) >= int(parent.network_address) and int(
        child.broadcast_address
    ) <= int(parent.broadcast_address)

EMERGENCY_STOP_KEY = "emergency_stop"
_MANDATORY_EXPLICIT_KINDS = frozenset({"interface", "device"})
_BLOCKED_PRIVATE_CIDRS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("ff00::/8"),
)


class ScopeEngine:
    def __init__(self, settings: Settings, store: Store) -> None:
        self.settings = settings
        self.store = store

    async def emergency_stop_active(self) -> bool:
        return (await self.store.get_setting(EMERGENCY_STOP_KEY)) == "1"

    async def set_emergency_stop(self, active: bool) -> None:
        await self.store.set_setting(EMERGENCY_STOP_KEY, "1" if active else "0")

    async def validate(
        self,
        engagement_id: str,
        target: str,
        method: str,
        *,
        network: bool = True,
        resolve: bool = False,
        kind_hint: TargetKind | None = None,
    ) -> ScopeDecision:
        if await self.emergency_stop_active():
            return self._deny(engagement_id, target, "emergency stop is active", "emergency_stop")

        engagement = await self.store.get_engagement(engagement_id)
        if engagement is None:
            if self.settings.scope_required:
                raise NotFoundError(f"engagement not found: {engagement_id}")
            return ScopeDecision(
                allowed=True,
                reason="scope enforcement disabled and no engagement exists",
                engagement_id=engagement_id,
                normalized_target=target,
                target_kind="unknown",
            )

        engagement_denial = self._check_engagement(engagement, method)
        if engagement_denial:
            return self._deny(engagement.id, target, engagement_denial[0], engagement_denial[1])

        normalized = normalize_target(target, kind_hint=kind_hint)
        if normalized.kind in {"domain", "url"}:
            host = normalized.host or ""
            decision = self._check_host(engagement, host, normalized.normalized, normalized.kind)
            if not decision.allowed:
                return decision
            if engagement.authorized_targets.get(normalized.kind):
                per_class = self._check_non_network_target(engagement, normalized, method)
                if not per_class.allowed:
                    return per_class
            if network and resolve:
                return await self._resolve_and_check(engagement, host, decision, normalized.kind)
            return decision

        if normalized.kind == "ip":
            return self._check_ip_target(engagement, normalized.normalized, normalized.kind)

        if normalized.kind == "cidr":
            return self._check_cidr_target(engagement, normalized.normalized)

        if not network or normalized.kind not in {"domain", "url", "ip", "cidr"}:
            return self._check_non_network_target(engagement, normalized, method)

        return self._deny(engagement.id, target, f"unsupported network target kind: {normalized.kind}", "target_kind")

    def _check_engagement(self, engagement: Engagement, method: str) -> tuple[str, str] | None:
        now = datetime.now(UTC)
        if not engagement.active:
            return "engagement is closed", "engagement_inactive"
        if engagement.expires_at <= now:
            return "engagement authorization has expired", "engagement_expired"
        if engagement.window_start and now < engagement.window_start:
            return "outside the authorized testing window", "window_not_started"
        if engagement.window_end and now > engagement.window_end:
            return "outside the authorized testing window", "window_ended"
        if method in engagement.disallowed_methods:
            return f"testing method explicitly disallowed: {method}", "method_disallowed"
        if engagement.allowed_methods and method not in engagement.allowed_methods:
            return f"testing method not in engagement allow-list: {method}", "method_not_allowed"
        return None

    def _check_non_network_target(
        self, engagement: Engagement, normalized: NormalizedTarget, method: str
    ) -> ScopeDecision:
        """Enforce optional per-class authorization for local and logical targets.

        Paths, repositories, images, packages, clusters, devices, interfaces,
        PCAPs, cloud accounts/resources and AD domains are not network targets,
        so domain/IP scope cannot authorize them. When an engagement lists
        entries for the target's class, only those entries are allowed.
        """

        kind = normalized.kind
        entries = engagement.authorized_targets.get(kind) or []
        if kind in _MANDATORY_EXPLICIT_KINDS and ("*" in normalized.normalized or "?" in normalized.normalized):
            return self._deny(
                engagement.id,
                normalized.normalized,
                f"wildcards are not permitted for {kind} targets",
                "wildcard_denied",
                kind,
            )
        if not entries:
            if kind in _MANDATORY_EXPLICIT_KINDS or (
                self.settings.require_explicit_target_authorization and kind != "other"
            ):
                return self._deny(
                    engagement.id,
                    normalized.normalized,
                    f"no authorized {kind} targets are configured for this engagement",
                    "no_class_authorization",
                    kind,
                )
            return ScopeDecision(
                allowed=True,
                reason=(
                    "engagement and method authorized; no per-class target restriction "
                    f"configured for {kind}"
                ),
                engagement_id=engagement.id,
                normalized_target=normalized.normalized,
                target_kind=kind,
                matched_rule=method,
            )

        if kind == "path":
            target_path = Path(os.path.normcase(normalized.normalized))
            for entry in entries:
                root = Path(os.path.normcase(entry))
                if target_path == root or root in target_path.parents:
                    return ScopeDecision(
                        allowed=True,
                        reason=f"path is inside authorized path {entry}",
                        engagement_id=engagement.id,
                        normalized_target=normalized.normalized,
                        target_kind=kind,
                        matched_rule=entry,
                    )
            return self._deny(
                engagement.id,
                normalized.normalized,
                "path is outside all authorized paths for this engagement",
                "path_mismatch",
                kind,
            )

        if kind == "pcap":
            target_pcap = os.path.normcase(normalized.normalized)
            for entry in entries:
                if target_pcap == os.path.normcase(entry):
                    return ScopeDecision(
                        allowed=True,
                        reason=f"pcap matches authorized entry {entry}",
                        engagement_id=engagement.id,
                        normalized_target=normalized.normalized,
                        target_kind=kind,
                        matched_rule=entry,
                    )
            return self._deny(
                engagement.id,
                normalized.normalized,
                "pcap is not listed in this engagement's authorized pcap targets",
                "pcap_mismatch",
                kind,
            )

        if kind in {"domain", "ad_domain"}:
            host = normalized.normalized.lower().rstrip(".")
            for entry in entries:
                candidate = entry.lower().rstrip(".")
                if host == candidate or host.endswith("." + candidate):
                    return ScopeDecision(
                        allowed=True,
                        reason=f"{kind} matches authorized entry {entry}",
                        engagement_id=engagement.id,
                        normalized_target=normalized.normalized,
                        target_kind=kind,
                        matched_rule=entry,
                    )
            return self._deny(
                engagement.id,
                normalized.normalized,
                f"{kind} is not covered by any authorized entry",
                f"{kind}_mismatch",
                kind,
            )

        case_insensitive = kind in {"image", "repository"}
        target_value = normalized.normalized.lower() if case_insensitive else normalized.normalized
        for entry in entries:
            candidate = entry.lower() if case_insensitive else entry
            if target_value == candidate:
                return ScopeDecision(
                    allowed=True,
                    reason=f"{kind} matches authorized entry {entry}",
                    engagement_id=engagement.id,
                    normalized_target=normalized.normalized,
                    target_kind=kind,
                    matched_rule=entry,
                )
        return self._deny(
            engagement.id,
            normalized.normalized,
            f"{kind} is not listed in this engagement's authorized {kind} targets",
            f"{kind}_mismatch",
            kind,
        )

    def _check_host(self, engagement: Engagement, host: str, normalized: str, kind: TargetKind) -> ScopeDecision:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            return self._check_ip_target(engagement, str(ip), kind, normalized=normalized)

        host = host.lower().rstrip(".")
        for excluded in engagement.excluded_domains:
            if host == excluded or host.endswith("." + excluded):
                return self._deny(engagement.id, normalized, f"host is excluded: {excluded}", "excluded_domain", kind)
        for domain in engagement.domains:
            if host == domain or host.endswith("." + domain):
                return ScopeDecision(
                    allowed=True,
                    reason=f"host matches authorized domain {domain}",
                    engagement_id=engagement.id,
                    normalized_target=normalized,
                    target_kind=kind,
                    matched_rule=domain,
                )
        return self._deny(engagement.id, normalized, "host is not covered by any authorized domain", "domain_mismatch", kind)

    def _check_ip_target(
        self, engagement: Engagement, ip_value: str, kind: TargetKind, *, normalized: str | None = None
    ) -> ScopeDecision:
        target = normalized or ip_value
        try:
            address = ipaddress.ip_address(ip_value)
        except ValueError:
            return self._deny(engagement.id, target, "invalid IP address", "invalid_ip", kind)

        if not engagement.allow_private_ips and self.settings.block_private_ips and is_private_or_reserved(address):
            return self._deny(
                engagement.id,
                target,
                "private, loopback, link-local or reserved IPs are blocked by default",
                "private_ip_blocked",
                kind,
            )
        for excluded in engagement.excluded_ip_ranges:
            if self._ip_in_cidr(address, excluded):
                return self._deny(engagement.id, target, f"IP is excluded: {excluded}", "excluded_ip", kind)
        if not engagement.ip_ranges:
            return self._deny(
                engagement.id,
                target,
                "engagement has no authorized IP ranges; IP targets are not authorized",
                "no_ip_scope",
                kind,
            )
        for cidr in engagement.ip_ranges:
            if self._ip_in_cidr(address, cidr):
                return ScopeDecision(
                    allowed=True,
                    reason=f"IP matches authorized range {cidr}",
                    engagement_id=engagement.id,
                    normalized_target=target,
                    target_kind=kind,
                    matched_rule=cidr,
                    resolved_ips=[str(address)],
                )
        return self._deny(engagement.id, target, "IP is outside all authorized ranges", "ip_mismatch", kind)

    def _check_cidr_target(self, engagement: Engagement, cidr_value: str) -> ScopeDecision:
        try:
            target_network = ipaddress.ip_network(cidr_value, strict=False)
        except ValueError:
            return self._deny(engagement.id, cidr_value, "invalid CIDR", "invalid_cidr")
        if not engagement.allow_private_ips and self.settings.block_private_ips:
            for blocked in _BLOCKED_PRIVATE_CIDRS:
                if target_network.version == blocked.version and target_network.overlaps(blocked):
                    return self._deny(
                        engagement.id,
                        cidr_value,
                        "private, loopback, link-local or reserved CIDRs are blocked by default",
                        "private_ip_blocked",
                        "cidr",
                    )
        if not engagement.ip_ranges:
            return self._deny(
                engagement.id, cidr_value, "engagement has no authorized IP ranges", "no_ip_scope", "cidr"
            )
        for excluded in engagement.excluded_ip_ranges:
            try:
                if target_network.overlaps(ipaddress.ip_network(excluded, strict=False)):
                    return self._deny(
                        engagement.id, cidr_value, f"CIDR overlaps excluded range {excluded}", "excluded_ip", "cidr"
                    )
            except ValueError:
                continue
        for cidr in engagement.ip_ranges:
            try:
                parent = ipaddress.ip_network(cidr, strict=False)
                if _network_within(target_network, parent):
                    return ScopeDecision(
                        allowed=True,
                        reason=f"CIDR is contained in authorized range {cidr}",
                        engagement_id=engagement.id,
                        normalized_target=cidr_value,
                        target_kind="cidr",
                        matched_rule=cidr,
                    )
            except (ValueError, TypeError):
                continue
        return self._deny(engagement.id, cidr_value, "CIDR is not contained in any authorized range", "ip_mismatch", "cidr")

    async def _resolve_and_check(
        self, engagement: Engagement, host: str, decision: ScopeDecision, kind: TargetKind
    ) -> ScopeDecision:
        try:
            addresses = await resolve_host(host)
        except Exception as exc:
            return self._deny(
                engagement.id,
                decision.normalized_target,
                f"DNS resolution failed: {exc}",
                "dns_resolution_error",
                kind,
            )
        decision.resolved_ips = addresses
        if not addresses:
            decision.details["resolution"] = "no A/AAAA records"
            return decision

        for value in addresses:
            address = ipaddress.ip_address(value)
            if not engagement.allow_private_ips and self.settings.block_private_ips and is_private_or_reserved(address):
                return self._deny(
                    engagement.id,
                    decision.normalized_target,
                    f"resolved IP is private or reserved: {value}",
                    "private_ip_blocked",
                    kind,
                    resolved_ips=addresses,
                )
            for excluded in engagement.excluded_ip_ranges:
                if self._ip_in_cidr(address, excluded):
                    return self._deny(
                        engagement.id,
                        decision.normalized_target,
                        f"resolved IP is excluded: {value}",
                        "excluded_ip",
                        kind,
                        resolved_ips=addresses,
                    )
            if engagement.ip_ranges and not any(
                self._in_range(address, cidr) for cidr in engagement.ip_ranges
            ):
                return self._deny(
                        engagement.id,
                        decision.normalized_target,
                        f"resolved IP is outside authorized ranges: {value}",
                        "ip_mismatch",
                        kind,
                        resolved_ips=addresses,
                    )
        return decision

    @classmethod
    def _ip_in_cidr(cls, address: ipaddress.IPv4Address | ipaddress.IPv6Address, cidr: str) -> bool:
        if cls._in_range(address, cidr):
            return True
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            return cls._in_range(address.ipv4_mapped, cidr)
        return False

    @staticmethod
    def _in_range(address: ipaddress.IPv4Address | ipaddress.IPv6Address, cidr: str) -> bool:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if address.version == net.version and address in net:
                return True
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None and net.version == 4:
                return address.ipv4_mapped in net
            return False
        except ValueError:
            return False

    def _deny(
        self,
        engagement_id: str,
        target: str,
        reason: str,
        rule: str,
        kind: TargetKind | str = "unknown",
        *,
        resolved_ips: list[str] | None = None,
    ) -> ScopeDecision:
        return ScopeDecision(
            allowed=False,
            reason=reason,
            engagement_id=engagement_id,
            normalized_target=target,
            target_kind=str(kind),
            matched_rule=rule,
            resolved_ips=resolved_ips or [],
        )

    async def assert_allowed(
        self,
        engagement_id: str,
        target: str,
        method: str,
        *,
        network: bool = True,
        resolve: bool = False,
        kind_hint: TargetKind | None = None,
    ) -> ScopeDecision:
        decision = await self.validate(
            engagement_id, target, method, network=network, resolve=resolve, kind_hint=kind_hint
        )
        if not decision.allowed:
            from wirefox.core.errors import ScopeDeniedError

            raise ScopeDeniedError(decision.reason, details=decision.model_dump(mode="json"))
        return decision

    async def check_redirects(
        self,
        engagement_id: str,
        url: str,
        method: str,
        *,
        max_redirects: int | None = None,
    ) -> tuple[bool, str, list[str]]:
        """Follow redirects without sending bodies and validate every hop."""
        import httpx

        from wirefox.core.validation import normalize_url

        chain: list[str] = []
        current = url
        limit = self.settings.max_redirects if max_redirects is None else max_redirects
        try:
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=httpx.Timeout(10.0),
                verify=True,
                trust_env=False,
                headers={"User-Agent": self.settings.user_agent},
            ) as client:
                for _ in range(limit + 1):
                    normalized, host, _, _ = normalize_url(current)
                    chain.append(normalized)
                    decision = await self.assert_allowed(
                        engagement_id, normalized, method, network=True, resolve=True
                    )
                    if not decision.allowed:  # pragma: no cover - assert_allowed raises
                        return False, decision.reason, chain
                    response = await client.request("HEAD", normalized)
                    if response.status_code in {405, 501}:
                        response = await client.request("GET", normalized, headers={"Range": "bytes=0-0"})
                    if response.status_code not in {301, 302, 303, 307, 308}:
                        return True, "redirect chain validated", chain
                    location = response.headers.get("location")
                    if not location:
                        return True, "redirect without Location header", chain
                    current = str(httpx.URL(normalized).join(location))
                return False, f"redirect limit of {limit} exceeded", chain
        except Exception as exc:
            return False, f"redirect validation failed: {exc}", chain
