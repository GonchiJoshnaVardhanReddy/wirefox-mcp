"""Human approval workflow bound to target, operation and parameters."""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from wirefox.core.config import Settings
from wirefox.core.errors import ApprovalInvalidError, InputValidationError, NotFoundError
from wirefox.core.sanitization import redact_value
from wirefox.schemas.common import ApprovalRecord, ApprovalStatus, SafetyClass, Severity, stable_id
from wirefox.storage.base import Store

RISK_BY_SAFETY: dict[SafetyClass, Severity] = {
    SafetyClass.PASSIVE: Severity.INFO,
    SafetyClass.ACTIVE: Severity.LOW,
    SafetyClass.INTRUSIVE: Severity.HIGH,
    SafetyClass.SENSITIVE: Severity.MEDIUM,
    SafetyClass.MANUAL: Severity.MEDIUM,
}

IMPACT_TEXT: dict[SafetyClass, str] = {
    SafetyClass.PASSIVE: "No direct target interaction; third-party data sources only.",
    SafetyClass.ACTIVE: "Direct but non-exploitative interaction with authorized assets.",
    SafetyClass.INTRUSIVE: (
        "Potentially intrusive validation. May alter application state, trigger alerts, "
        "or disrupt a fragile service. Run only against explicitly authorized targets."
    ),
    SafetyClass.SENSITIVE: (
        "Read-only sensitive collection (AD/cloud/infrastructure). Credentials are not extracted."
    ),
    SafetyClass.MANUAL: "No automated execution; operator handoff only.",
}


def approval_fingerprint(
    engagement_id: str, tool: str, operation: str, target: str, params: dict[str, Any]
) -> str:
    canonical_params = {k: v for k, v in params.items() if k != "approval_id"}
    payload = json.dumps(
        {
            "engagement_id": engagement_id,
            "tool": tool,
            "operation": operation,
            "target": target,
            "params": canonical_params,
        },
        sort_keys=True,
        default=str,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


class ApprovalService:
    def __init__(self, settings: Settings, store: Store) -> None:
        self.settings = settings
        self.store = store

    async def request(
        self,
        *,
        engagement_id: str,
        tool: str,
        operation: str,
        target: str,
        params: dict[str, Any],
        safety: SafetyClass,
        scope: dict[str, Any],
        ttl_minutes: int = 60,
    ) -> ApprovalRecord:
        if ttl_minutes < 1 or ttl_minutes > 24 * 60:
            raise InputValidationError("approval TTL must be between 1 minute and 24 hours")
        fingerprint = approval_fingerprint(engagement_id, tool, operation, target, params)
        approval_id = stable_id("apr", engagement_id, fingerprint)
        existing = await self.store.get_approval(approval_id)
        now = datetime.now(UTC)
        if existing:
            if existing.status is ApprovalStatus.PENDING:
                return existing
            if existing.status is ApprovalStatus.APPROVED:
                if existing.expires_at and existing.expires_at > now:
                    return existing
                existing.status = ApprovalStatus.EXPIRED
                await self.store.update_approval(existing)
            approval_id = stable_id("apr", engagement_id, fingerprint, secrets.token_hex(8))

        risk = RISK_BY_SAFETY.get(safety, Severity.MEDIUM)
        plan = {
            "engagement_id": engagement_id,
            "tool": tool,
            "operation": operation,
            "target": target,
            "parameters": redact_value(params),
            "safety_class": safety.value,
            "impact": IMPACT_TEXT[safety],
            "scope_decision": scope,
            "controls": [
                "scope revalidated immediately before execution",
                "execution timeout and concurrency limits enforced",
                "raw output stored as hash-verified evidence",
                "approval bound to this exact target and parameter set",
                "emergency stop checked before every run",
            ],
            "rollback": "No automatic rollback. Operator must assess target state if validation is intrusive.",
            "requested_at": datetime.now(UTC).isoformat(),
            "requested_ttl_minutes": ttl_minutes,
        }
        record = ApprovalRecord(
            id=approval_id,
            engagement_id=engagement_id,
            tool=tool,
            operation=operation,
            target=target,
            fingerprint=fingerprint,
            risk_level=risk,
            plan=plan,
            status=ApprovalStatus.PENDING,
            requested_at=datetime.now(UTC),
        )
        return await self.store.create_approval(record)

    async def approve(self, approval_id: str, approver: str, *, ttl_minutes: int = 60) -> ApprovalRecord:
        record = await self.store.get_approval(approval_id)
        if record is None:
            raise NotFoundError(f"approval not found: {approval_id}")
        if record.status is not ApprovalStatus.PENDING:
            raise ApprovalInvalidError(f"approval is not pending (status={record.status.value})")
        if not approver.strip():
            raise InputValidationError("approver identity is required")
        engagement = await self.store.get_engagement(record.engagement_id)
        if engagement is None:
            raise NotFoundError(f"engagement not found: {record.engagement_id}")
        now = datetime.now(UTC)
        expires = min(now + timedelta(minutes=ttl_minutes), engagement.expires_at)
        record.status = ApprovalStatus.APPROVED
        record.approved_at = now
        record.approved_by = approver.strip()[:128]
        record.expires_at = expires
        await self.store.update_approval(record)
        return record

    async def reject(self, approval_id: str, approver: str, reason: str) -> ApprovalRecord:
        record = await self.store.get_approval(approval_id)
        if record is None:
            raise NotFoundError(f"approval not found: {approval_id}")
        if record.status is not ApprovalStatus.PENDING:
            raise ApprovalInvalidError(f"approval is not pending (status={record.status.value})")
        record.status = ApprovalStatus.REJECTED
        record.approved_by = approver.strip()[:128] or "operator"
        record.reason = reason[:2000]
        await self.store.update_approval(record)
        return record

    async def verify_only(
        self,
        approval_id: str,
        *,
        engagement_id: str,
        tool: str,
        operation: str,
        target: str,
        params: dict[str, Any],
    ) -> ApprovalRecord:
        record = await self.store.get_approval(approval_id)
        if record is None:
            raise ApprovalInvalidError(f"approval not found: {approval_id}")
        if record.status is not ApprovalStatus.APPROVED:
            raise ApprovalInvalidError(f"approval is not usable (status={record.status.value})")
        now = datetime.now(UTC)
        if record.expires_at is None or record.expires_at <= now:
            record.status = ApprovalStatus.EXPIRED
            await self.store.update_approval(record)
            raise ApprovalInvalidError("approval has expired")
        expected = approval_fingerprint(engagement_id, tool, operation, target, params)
        if expected != record.fingerprint:
            raise ApprovalInvalidError(
                "approval does not match the requested target/operation/parameters; request a new approval"
            )
        return record

    async def verify_and_consume(
        self,
        approval_id: str,
        *,
        engagement_id: str,
        tool: str,
        operation: str,
        target: str,
        params: dict[str, Any],
    ) -> ApprovalRecord:
        expected = approval_fingerprint(engagement_id, tool, operation, target, params)
        outcome, record = await self.store.consume_approval(approval_id, expected, datetime.now(UTC))
        if outcome == "consumed" and record is not None:
            return record
        if outcome == "not_found" or record is None:
            raise ApprovalInvalidError(f"approval not found: {approval_id}")
        if outcome == "invalid_status":
            raise ApprovalInvalidError(f"approval is not usable (status={record.status.value})")
        if outcome == "expired":
            raise ApprovalInvalidError("approval has expired")
        raise ApprovalInvalidError(
            "approval does not match the requested target/operation/parameters; request a new approval"
        )

    async def get(self, approval_id: str) -> ApprovalRecord | None:
        return await self.store.get_approval(approval_id)

    async def list(self, engagement_id: str | None = None) -> list[ApprovalRecord]:
        return await self.store.list_approvals(engagement_id)
