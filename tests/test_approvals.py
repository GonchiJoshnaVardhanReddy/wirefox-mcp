"""Approval lifecycle: fingerprint binding, human decision and single use."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from wirefox.core.approval import ApprovalService, approval_fingerprint
from wirefox.core.config import Settings
from wirefox.core.errors import ApprovalInvalidError
from wirefox.schemas.common import ApprovalStatus, SafetyClass
from wirefox.schemas.scopes import Engagement
from wirefox.storage.db import SqlAlchemyStore


def _service(settings: Settings, store: SqlAlchemyStore) -> ApprovalService:
    return ApprovalService(settings, store)


async def _request(service: ApprovalService, engagement: Engagement, target: str = "example.com"):
    return await service.request(
        engagement_id=engagement.id,
        tool="nuclei",
        operation="vulnerability_scan",
        target=target,
        params={"templates": "default", "severity": "high"},
        safety=SafetyClass.INTRUSIVE,
        scope={"method": "vuln_scan", "network": True},
    )


async def test_request_is_pending_and_bound_to_fingerprint(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    service = _service(settings, store)
    record = await _request(service, engagement)
    assert record.status is ApprovalStatus.PENDING
    assert record.approved_by is None
    assert record.fingerprint == approval_fingerprint(
        engagement.id,
        "nuclei",
        "vulnerability_scan",
        "example.com",
        {"templates": "default", "severity": "high"},
    )
    assert record.plan["safety_class"] == "intrusive"


async def test_human_approval_then_single_use_consumption(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    service = _service(settings, store)
    record = await _request(service, engagement)
    approved = await service.approve(record.id, "Jane Operator", ttl_minutes=15)
    assert approved.status is ApprovalStatus.APPROVED
    assert approved.approved_by == "Jane Operator"
    assert approved.expires_at is not None

    consumed = await service.verify_and_consume(
        record.id,
        engagement_id=engagement.id,
        tool="nuclei",
        operation="vulnerability_scan",
        target="example.com",
        params={"templates": "default", "severity": "high"},
    )
    assert consumed.status is ApprovalStatus.CONSUMED

    with pytest.raises(ApprovalInvalidError, match="not usable"):
        await service.verify_and_consume(
            record.id,
            engagement_id=engagement.id,
            tool="nuclei",
            operation="vulnerability_scan",
            target="example.com",
            params={"templates": "default", "severity": "high"},
        )


async def test_changed_parameters_invalidate_approval(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    service = _service(settings, store)
    record = await _request(service, engagement)
    await service.approve(record.id, "Jane Operator")

    with pytest.raises(ApprovalInvalidError, match="does not match"):
        await service.verify_and_consume(
            record.id,
            engagement_id=engagement.id,
            tool="nuclei",
            operation="vulnerability_scan",
            target="example.com",
            params={"templates": "aggressive"},
        )


async def test_expired_approval_is_marked_expired(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    service = _service(settings, store)
    record = await _request(service, engagement)
    approved = await service.approve(record.id, "Jane Operator")
    approved.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await store.update_approval(approved)

    with pytest.raises(ApprovalInvalidError, match="expired"):
        await service.verify_and_consume(
            record.id,
            engagement_id=engagement.id,
            tool="nuclei",
            operation="vulnerability_scan",
            target="example.com",
            params={"templates": "default", "severity": "high"},
        )
    refreshed = await service.get(record.id)
    assert refreshed is not None
    assert refreshed.status is ApprovalStatus.EXPIRED


async def test_rejection_cannot_be_approved_or_consumed(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    service = _service(settings, store)
    record = await _request(service, engagement)
    rejected = await service.reject(record.id, "Jane Operator", "out of window")
    assert rejected.status is ApprovalStatus.REJECTED
    with pytest.raises(ApprovalInvalidError):
        await service.approve(record.id, "Jane Operator")
    with pytest.raises(ApprovalInvalidError, match="not usable"):
        await service.verify_and_consume(
            record.id,
            engagement_id=engagement.id,
            tool="nuclei",
            operation="vulnerability_scan",
            target="example.com",
            params={"templates": "default", "severity": "high"},
        )


async def test_duplicate_request_is_idempotent(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    service = _service(settings, store)
    first = await _request(service, engagement)
    second = await _request(service, engagement)
    assert first.id == second.id
    assert len(await service.list(engagement.id)) == 1
