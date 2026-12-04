"""Scope enforcement tests: the governance core must fail closed."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from wirefox.core.config import Settings
from wirefox.core.engagement import create_engagement
from wirefox.core.scope import ScopeEngine
from wirefox.schemas.common import stable_id
from wirefox.schemas.scopes import Engagement
from wirefox.storage.db import SqlAlchemyStore


async def test_authorized_domain_and_subdomain_allowed(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    scope = ScopeEngine(settings, store)
    for target in ("example.com", "api.example.com", "https://app.example.com/login"):
        decision = await scope.validate(engagement.id, target, "passive_osint")
        assert decision.allowed, decision.reason


async def test_excluded_and_unrelated_domains_denied(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    scope = ScopeEngine(settings, store)
    excluded = await scope.validate(engagement.id, "secret.example.com", "passive_osint")
    assert not excluded.allowed
    assert excluded.matched_rule == "excluded_domain"

    unrelated = await scope.validate(engagement.id, "example.org", "passive_osint")
    assert not unrelated.allowed
    assert "not covered" in unrelated.reason


async def test_method_deny_list_and_allow_list(
    settings: Settings, store: SqlAlchemyStore
) -> None:
    denied = await create_engagement(
        store,
        organization="Denied Methods",
        domains=["denied.example"],
        disallowed_methods=["vuln_scan"],
    )
    scope = ScopeEngine(settings, store)
    decision = await scope.validate(denied.id, "denied.example", "vuln_scan")
    assert not decision.allowed
    assert "explicitly disallowed" in decision.reason

    allowed_only = await create_engagement(
        store,
        organization="Allow List",
        domains=["allowed.example"],
        allowed_methods=["passive_osint"],
    )
    allowed = await scope.validate(allowed_only.id, "allowed.example", "passive_osint")
    assert allowed.allowed
    other = await scope.validate(allowed_only.id, "allowed.example", "port_scan")
    assert not other.allowed
    assert "allow-list" in other.reason


async def test_closed_and_expired_engagements_denied(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    scope = ScopeEngine(settings, store)
    await store.set_engagement_active(engagement.id, False)
    closed = await scope.validate(engagement.id, "example.com", "passive_osint")
    assert not closed.allowed
    assert "closed" in closed.reason

    expired = Engagement(
        id=stable_id("eng", "expired"),
        organization="Expired",
        domains=["expired.example"],
        expires_at=datetime.now(UTC) - timedelta(days=1),
    )
    await store.create_engagement(expired)
    decision = await scope.validate(expired.id, "expired.example", "passive_osint")
    assert not decision.allowed
    assert "expired" in decision.reason


async def test_private_ip_blocked_by_default(settings: Settings, store: SqlAlchemyStore) -> None:
    engagement = await create_engagement(
        store,
        organization="Private Test",
        ip_ranges=["192.168.10.0/24"],
    )
    scope = ScopeEngine(settings, store)
    decision = await scope.validate(engagement.id, "192.168.10.5", "port_scan")
    assert not decision.allowed
    assert decision.matched_rule == "private_ip_blocked"


async def test_private_ip_allowed_when_explicitly_authorized(
    settings: Settings, store: SqlAlchemyStore
) -> None:
    engagement = await create_engagement(
        store,
        organization="Lab Test",
        ip_ranges=["192.168.10.0/24"],
        allow_private_ips=True,
    )
    scope = ScopeEngine(settings, store)
    inside = await scope.validate(engagement.id, "192.168.10.5", "port_scan")
    assert inside.allowed, inside.reason
    outside = await scope.validate(engagement.id, "192.168.11.5", "port_scan")
    assert not outside.allowed
    assert "outside" in outside.reason


async def test_cidr_containment(settings: Settings, store: SqlAlchemyStore) -> None:
    engagement = await create_engagement(
        store,
        organization="CIDR Test",
        ip_ranges=["203.0.113.0/24"],
    )
    scope = ScopeEngine(settings, store)
    inside = await scope.validate(engagement.id, "203.0.113.0/26", "port_scan")
    assert inside.allowed, inside.reason
    outside = await scope.validate(engagement.id, "203.0.114.0/24", "port_scan")
    assert not outside.allowed


async def test_emergency_stop_blocks_everything(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    scope = ScopeEngine(settings, store)
    await scope.set_emergency_stop(True)
    decision = await scope.validate(engagement.id, "example.com", "passive_osint")
    assert not decision.allowed
    assert "emergency stop" in decision.reason
    await scope.set_emergency_stop(False)
    assert (await scope.validate(engagement.id, "example.com", "passive_osint")).allowed


async def test_non_network_target_requires_active_engagement(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement, tmp_path: Path
) -> None:
    local = tmp_path / "source"
    local.mkdir()
    scope = ScopeEngine(settings, store)
    decision = await scope.validate(
        engagement.id, str(local), "source_scan", network=False, kind_hint="path"
    )
    assert decision.allowed
    assert decision.target_kind == "path"
