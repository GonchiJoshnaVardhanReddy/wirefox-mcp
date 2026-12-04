"""Append-only audit trail with redacted parameters."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from wirefox.core.sanitization import redact_value
from wirefox.schemas.common import AuditRecord, stable_id
from wirefox.storage.base import Store


class AuditService:
    def __init__(self, store: Store) -> None:
        self.store = store

    async def record(
        self,
        *,
        tool: str,
        operation: str,
        engagement_id: str | None,
        target: str | None,
        params: dict[str, Any] | None = None,
        session_id: str | None = None,
        scope_allowed: bool | None = None,
        scope_reason: str | None = None,
        approval_id: str | None = None,
        return_code: int | None = None,
        duration_ms: int | None = None,
        error: str | None = None,
    ) -> AuditRecord:
        record = AuditRecord(
            id=stable_id("aud", tool, operation, engagement_id, target, datetime.now(UTC).isoformat()),
            ts=datetime.now(UTC),
            engagement_id=engagement_id,
            session_id=session_id,
            tool=tool,
            operation=operation,
            target=target,
            params_redacted=redact_value(params or {}),
            scope_allowed=scope_allowed,
            scope_reason=scope_reason,
            approval_id=approval_id,
            return_code=return_code,
            duration_ms=duration_ms,
            error=error,
        )
        await self.store.add_audit(record)
        return record

    async def list(self, engagement_id: str | None = None, *, limit: int = 200) -> list[AuditRecord]:
        return await self.store.list_audit(engagement_id, limit=limit)
