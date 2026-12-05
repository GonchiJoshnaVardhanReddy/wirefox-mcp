"""Async SQLAlchemy persistence for SQLite and PostgreSQL."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, event, inspect, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import StaticPool

from wirefox.core.errors import InputValidationError, NotFoundError
from wirefox.schemas.assets import Asset, AssetRelation
from wirefox.schemas.common import (
    SEVERITY_ORDER,
    ApprovalRecord,
    ApprovalStatus,
    AuditRecord,
    EvidenceRef,
    Finding,
    ResultItem,
    ScanRecord,
    Severity,
)
from wirefox.schemas.scopes import Engagement
from wirefox.schemas.workflows import WorkflowRun
from wirefox.storage.schema import (
    approvals,
    asset_edges,
    assets,
    audit_log,
    engagements,
    evidence,
    findings,
    metadata,
    reports,
    results,
    scans,
    settings,
    workflows,
)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _now() -> datetime:
    return datetime.now(UTC)


def _json_dict(value: Any) -> dict[str, list[str]]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return {}
    if not isinstance(value, dict):
        return {}
    return {
        str(key): [str(entry) for entry in entries]
        for key, entries in value.items()
        if isinstance(entries, list)
    }


class SqlAlchemyStore:
    """One implementation for SQLite (default) and PostgreSQL (optional)."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.engine: AsyncEngine = self._build_engine(database_url)

    def _build_engine(self, url: str) -> AsyncEngine:
        kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"timeout": 30}
            if ":memory:" in url:
                kwargs["poolclass"] = StaticPool
                kwargs["connect_args"] = {"check_same_thread": False}
            engine = create_async_engine(url, **kwargs)

            @event.listens_for(engine.sync_engine, "connect")
            def _sqlite_pragmas(dbapi_connection: Any, _record: Any) -> None:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA busy_timeout=30000")
                cursor.close()

            return engine
        return create_async_engine(url, **kwargs)

    async def initialize(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(metadata.create_all)
            await conn.run_sync(self._migrate_schema)

    @staticmethod
    def _migrate_schema(connection: Any) -> None:
        """Additive migrations for databases created before a schema change."""

        inspector = inspect(connection)
        if "engagements" not in inspector.get_table_names():
            return
        columns = {column["name"] for column in inspector.get_columns("engagements")}
        if "authorized_targets" not in columns:
            connection.execute(text("ALTER TABLE engagements ADD COLUMN authorized_targets JSON"))
            connection.execute(
                text(
                    "UPDATE engagements SET authorized_targets = :empty "
                    "WHERE authorized_targets IS NULL"
                ),
                {"empty": "{}"},
            )

    async def close(self) -> None:
        await self.engine.dispose()

    # ------------------------------------------------------------------ engagements
    async def create_engagement(self, engagement: Engagement) -> Engagement:
        async with self.engine.begin() as conn:
            try:
                await conn.execute(
                    engagements.insert().values(
                        id=engagement.id,
                        organization=engagement.organization,
                        domains=engagement.domains,
                        ip_ranges=engagement.ip_ranges,
                        excluded_domains=engagement.excluded_domains,
                        excluded_ip_ranges=engagement.excluded_ip_ranges,
                        allowed_methods=engagement.allowed_methods,
                        disallowed_methods=engagement.disallowed_methods,
                        authorized_targets=engagement.authorized_targets,
                        max_concurrency=engagement.max_concurrency,
                        max_rps=engagement.max_rps,
                        window_start=engagement.window_start,
                        window_end=engagement.window_end,
                        expires_at=engagement.expires_at,
                        approval_policy=engagement.approval_policy.value,
                        allow_private_ips=engagement.allow_private_ips,
                        active=engagement.active,
                        notes=engagement.notes,
                        created_at=engagement.created_at,
                    )
                )
            except IntegrityError as exc:
                raise InputValidationError(f"engagement already exists: {engagement.id}") from exc
        return engagement

    async def get_engagement(self, engagement_id: str) -> Engagement | None:
        async with self.engine.connect() as conn:
            row = (await conn.execute(select(engagements).where(engagements.c.id == engagement_id))).first()
        return self._row_to_engagement(row._mapping) if row else None

    async def list_engagements(self, *, active_only: bool = False) -> list[Engagement]:
        stmt = select(engagements).order_by(engagements.c.created_at.desc())
        if active_only:
            stmt = stmt.where(engagements.c.active.is_(True))
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [self._row_to_engagement(row._mapping) for row in rows]

    async def set_engagement_active(self, engagement_id: str, active: bool) -> bool:
        async with self.engine.begin() as conn:
            result = await conn.execute(
                update(engagements).where(engagements.c.id == engagement_id).values(active=active)
            )
        return bool(result.rowcount)

    @staticmethod
    def _row_to_engagement(row: Any) -> Engagement:
        return Engagement(
            id=row["id"],
            organization=row["organization"],
            domains=row["domains"] or [],
            ip_ranges=row["ip_ranges"] or [],
            excluded_domains=row["excluded_domains"] or [],
            excluded_ip_ranges=row["excluded_ip_ranges"] or [],
            allowed_methods=row["allowed_methods"] or [],
            disallowed_methods=row["disallowed_methods"] or [],
            authorized_targets=_json_dict(row["authorized_targets"]),
            max_concurrency=row["max_concurrency"],
            max_rps=row["max_rps"],
            window_start=_aware(row["window_start"]),
            window_end=_aware(row["window_end"]),
            expires_at=_aware(row["expires_at"]) or _now(),
            approval_policy=row["approval_policy"],
            allow_private_ips=row["allow_private_ips"],
            active=row["active"],
            notes=row["notes"] or "",
            created_at=_aware(row["created_at"]) or _now(),
        )

    # ------------------------------------------------------------------ scans
    async def create_scan(self, scan: ScanRecord) -> ScanRecord:
        async with self.engine.begin() as conn:
            await conn.execute(
                scans.insert().values(
                    id=scan.id,
                    engagement_id=scan.engagement_id,
                    tool=scan.tool,
                    module=scan.module,
                    operation=scan.operation,
                    target=scan.target,
                    status=scan.status.value,
                    execution_mode=scan.execution_mode.value,
                    scope_validated=scan.scope_validated,
                    started_at=scan.started_at,
                    completed_at=scan.completed_at,
                    params=scan.params,
                    summary=scan.summary,
                    raw_path=scan.raw_path,
                    error=scan.error,
                )
            )
        return scan

    async def update_scan(
        self,
        scan_id: str,
        *,
        status: str | None = None,
        completed_at: object | None = None,
        summary: dict | None = None,
        raw_path: str | None = None,
        error: str | None = None,
    ) -> None:
        values: dict[str, Any] = {}
        if status is not None:
            values["status"] = status
        if completed_at is not None:
            values["completed_at"] = completed_at
        if summary is not None:
            values["summary"] = summary
        if raw_path is not None:
            values["raw_path"] = raw_path
        if error is not None:
            values["error"] = error
        if not values:
            return
        async with self.engine.begin() as conn:
            await conn.execute(update(scans).where(scans.c.id == scan_id).values(**values))

    async def get_scan(self, scan_id: str) -> ScanRecord | None:
        async with self.engine.connect() as conn:
            row = (await conn.execute(select(scans).where(scans.c.id == scan_id))).first()
        if not row:
            return None
        return self._row_to_scan(row._mapping)

    async def list_scans(self, engagement_id: str, *, limit: int = 100) -> list[ScanRecord]:
        stmt = (
            select(scans)
            .where(scans.c.engagement_id == engagement_id)
            .order_by(scans.c.started_at.desc())
            .limit(limit)
        )
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [self._row_to_scan(row._mapping) for row in rows]

    @staticmethod
    def _row_to_scan(row: Any) -> ScanRecord:
        return ScanRecord(
            id=row["id"],
            engagement_id=row["engagement_id"],
            tool=row["tool"],
            module=row["module"],
            operation=row["operation"],
            target=row["target"],
            status=row["status"],
            execution_mode=row["execution_mode"],
            scope_validated=row["scope_validated"],
            started_at=_aware(row["started_at"]) or _now(),
            completed_at=_aware(row["completed_at"]),
            params=row["params"] or {},
            summary=row["summary"] or {},
            raw_path=row["raw_path"],
            error=row["error"],
        )

    async def add_results(self, scan_id: str, engagement_id: str, items: list[ResultItem]) -> int:
        if not items:
            return 0
        async with self.engine.begin() as conn:
            await conn.execute(
                results.insert(),
                [
                    {
                        "scan_id": scan_id,
                        "engagement_id": engagement_id,
                        "type": item.type,
                        "value": item.value[:10000],
                        "source": item.source,
                        "confidence": item.confidence,
                        "first_seen": item.first_seen,
                        "last_seen": item.last_seen,
                        "attributes": item.attributes,
                    }
                    for item in items
                ],
            )
        return len(items)

    # ------------------------------------------------------------------ findings
    async def upsert_findings(
        self, engagement_id: str, scan_id: str, findings_in: list[Finding]
    ) -> list[Finding]:
        merged: list[Finding] = []
        async with self.engine.begin() as conn:
            for finding in findings_in:
                row = (
                    await conn.execute(
                        select(findings).where(
                            findings.c.engagement_id == engagement_id,
                            findings.c.fingerprint == finding.fingerprint,
                        )
                    )
                ).first()
                if row is None:
                    try:
                        await conn.execute(findings.insert().values(**self._finding_values(finding, engagement_id, scan_id)))
                    except IntegrityError:
                        row = (
                            await conn.execute(
                                select(findings).where(
                                    findings.c.engagement_id == engagement_id,
                                    findings.c.fingerprint == finding.fingerprint,
                                )
                            )
                        ).first()
                        if row is None:
                            raise
                        merged.append(await self._merge_finding(conn, row._mapping, finding))
                    else:
                        merged.append(finding)
                else:
                    merged.append(await self._merge_finding(conn, row._mapping, finding))
        return merged

    async def _merge_finding(self, conn: Any, row: Any, finding: Finding) -> Finding:
        existing = self._row_to_finding(row)
        severity = max(existing.severity, finding.severity, key=lambda s: SEVERITY_ORDER[s])
        evidence_ids = sorted(set(existing.evidence_ids) | set(finding.evidence_ids))
        attributes = {**existing.attributes, **finding.attributes}
        updated = existing.model_copy(
            update={
                "severity": severity,
                "last_seen": _now(),
                "evidence_ids": evidence_ids,
                "attributes": attributes,
                "cvss_score": finding.cvss_score if finding.cvss_score is not None else existing.cvss_score,
                "epss_score": finding.epss_score if finding.epss_score is not None else existing.epss_score,
                "kev": finding.kev if finding.kev is not None else existing.kev,
                "cve_ids": sorted(set(existing.cve_ids) | set(finding.cve_ids)),
                "remediation": existing.remediation or finding.remediation,
            }
        )
        await conn.execute(
            update(findings)
            .where(findings.c.id == existing.id)
            .values(
                severity=updated.severity.value,
                last_seen=updated.last_seen,
                evidence_ids=updated.evidence_ids,
                attributes=updated.attributes,
                cvss_score=updated.cvss_score,
                epss_score=updated.epss_score,
                kev=updated.kev,
                cve_ids=updated.cve_ids,
                remediation=updated.remediation,
            )
        )
        return updated

    @staticmethod
    def _finding_values(finding: Finding, engagement_id: str, scan_id: str) -> dict[str, Any]:
        return {
            "id": finding.id,
            "fingerprint": finding.fingerprint,
            "engagement_id": engagement_id,
            "scan_id": scan_id,
            "title": finding.title,
            "severity": finding.severity.value,
            "description": finding.description,
            "target": finding.target,
            "endpoint": finding.endpoint,
            "parameter": finding.parameter,
            "cve_ids": finding.cve_ids,
            "cwe_ids": finding.cwe_ids,
            "cvss_score": finding.cvss_score,
            "cvss_vector": finding.cvss_vector,
            "epss_score": finding.epss_score,
            "kev": finding.kev,
            "confidence": finding.confidence,
            "source": finding.source,
            "tool": finding.tool,
            "remediation": finding.remediation,
            "evidence_ids": finding.evidence_ids,
            "status": finding.status,
            "first_seen": finding.first_seen,
            "last_seen": finding.last_seen,
            "attributes": finding.attributes,
        }

    async def list_findings(
        self, engagement_id: str, *, severity: str | None = None, limit: int = 500
    ) -> list[Finding]:
        stmt = select(findings).where(findings.c.engagement_id == engagement_id)
        if severity:
            stmt = stmt.where(findings.c.severity == severity)
        stmt = stmt.order_by(findings.c.last_seen.desc()).limit(limit)
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [self._row_to_finding(row._mapping) for row in rows]

    async def get_finding(self, finding_id: str) -> Finding | None:
        async with self.engine.connect() as conn:
            row = (await conn.execute(select(findings).where(findings.c.id == finding_id))).first()
        return self._row_to_finding(row._mapping) if row else None

    @staticmethod
    def _row_to_finding(row: Any) -> Finding:
        return Finding(
            id=row["id"],
            fingerprint=row["fingerprint"],
            title=row["title"],
            severity=Severity(row["severity"]),
            description=row["description"] or "",
            target=row["target"],
            endpoint=row["endpoint"],
            parameter=row["parameter"],
            cve_ids=row["cve_ids"] or [],
            cwe_ids=row["cwe_ids"] or [],
            cvss_score=row["cvss_score"],
            cvss_vector=row["cvss_vector"],
            epss_score=row["epss_score"],
            kev=row["kev"],
            confidence=row["confidence"],
            source=row["source"],
            tool=row["tool"],
            remediation=row["remediation"],
            evidence_ids=row["evidence_ids"] or [],
            status=row["status"],
            first_seen=_aware(row["first_seen"]) or _now(),
            last_seen=_aware(row["last_seen"]) or _now(),
            attributes=row["attributes"] or {},
        )

    # ------------------------------------------------------------------ evidence
    async def add_evidence(self, item: EvidenceRef, *, engagement_id: str, scan_id: str | None) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                evidence.insert().values(
                    id=item.id,
                    engagement_id=engagement_id,
                    scan_id=scan_id,
                    kind=item.kind,
                    path=item.path,
                    sha256=item.sha256,
                    size=item.size,
                    description=item.description,
                    created_at=item.created_at,
                )
            )

    async def get_evidence(self, evidence_id: str) -> EvidenceRef | None:
        async with self.engine.connect() as conn:
            row = (await conn.execute(select(evidence).where(evidence.c.id == evidence_id))).first()
        return self._row_to_evidence(row._mapping) if row else None

    async def list_evidence(self, engagement_id: str, *, limit: int = 500) -> list[EvidenceRef]:
        stmt = (
            select(evidence)
            .where(evidence.c.engagement_id == engagement_id)
            .order_by(evidence.c.created_at.desc())
            .limit(limit)
        )
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [self._row_to_evidence(row._mapping) for row in rows]

    @staticmethod
    def _row_to_evidence(row: Any) -> EvidenceRef:
        return EvidenceRef(
            id=row["id"],
            kind=row["kind"],
            sha256=row["sha256"],
            size=row["size"],
            path=row["path"],
            description=row["description"] or "",
            created_at=_aware(row["created_at"]) or _now(),
        )

    # ------------------------------------------------------------------ audit
    async def add_audit(self, record: AuditRecord) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                audit_log.insert().values(
                    id=record.id,
                    ts=record.ts,
                    engagement_id=record.engagement_id,
                    session_id=record.session_id,
                    tool=record.tool,
                    operation=record.operation,
                    target=record.target,
                    params_redacted=record.params_redacted,
                    scope_allowed=record.scope_allowed,
                    scope_reason=record.scope_reason,
                    approval_id=record.approval_id,
                    return_code=record.return_code,
                    duration_ms=record.duration_ms,
                    error=record.error,
                )
            )

    async def list_audit(self, engagement_id: str | None = None, *, limit: int = 200) -> list[AuditRecord]:
        stmt = select(audit_log).order_by(audit_log.c.ts.desc()).limit(limit)
        if engagement_id:
            stmt = stmt.where(audit_log.c.engagement_id == engagement_id)
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [
            AuditRecord(
                id=row.id,
                ts=_aware(row.ts) or _now(),
                engagement_id=row.engagement_id,
                session_id=row.session_id,
                tool=row.tool,
                operation=row.operation,
                target=row.target,
                params_redacted=row.params_redacted or {},
                scope_allowed=row.scope_allowed,
                scope_reason=row.scope_reason,
                approval_id=row.approval_id,
                return_code=row.return_code,
                duration_ms=row.duration_ms,
                error=row.error,
            )
            for row in rows
        ]

    # ------------------------------------------------------------------ approvals
    async def create_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        async with self.engine.begin() as conn:
            await conn.execute(approvals.insert().values(**self._approval_values(record)))
        return record

    async def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        async with self.engine.connect() as conn:
            row = (await conn.execute(select(approvals).where(approvals.c.id == approval_id))).first()
        return self._row_to_approval(row._mapping) if row else None

    async def update_approval(self, record: ApprovalRecord) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                update(approvals)
                .where(approvals.c.id == record.id)
                .values(
                    status=record.status.value,
                    approved_at=record.approved_at,
                    approved_by=record.approved_by,
                    expires_at=record.expires_at,
                    reason=record.reason,
                )
            )

    async def consume_approval(
        self, approval_id: str, expected_fingerprint: str, now: datetime
    ) -> tuple[str, ApprovalRecord | None]:
        """Atomically verify and consume a single-use approval."""
        now_utc = _aware(now) or _now()
        async with self.engine.begin() as conn:
            result = await conn.execute(
                update(approvals)
                .where(
                    approvals.c.id == approval_id,
                    approvals.c.status == ApprovalStatus.APPROVED.value,
                    approvals.c.fingerprint == expected_fingerprint,
                    approvals.c.expires_at.is_not(None),
                    approvals.c.expires_at > now_utc,
                )
                .values(status=ApprovalStatus.CONSUMED.value)
            )
            if result.rowcount == 1:
                row = (await conn.execute(select(approvals).where(approvals.c.id == approval_id))).first()
                return "consumed", (self._row_to_approval(row._mapping) if row else None)

            row = (await conn.execute(select(approvals).where(approvals.c.id == approval_id))).first()
            if row is None:
                return "not_found", None
            rec = self._row_to_approval(row._mapping)
            if rec.status.value != ApprovalStatus.APPROVED.value:
                return "invalid_status", rec
            if rec.expires_at is None or rec.expires_at <= now_utc:
                await conn.execute(
                    update(approvals)
                    .where(approvals.c.id == approval_id, approvals.c.status == ApprovalStatus.APPROVED.value)
                    .values(status=ApprovalStatus.EXPIRED.value)
                )
                rec.status = ApprovalStatus.EXPIRED
                return "expired", rec
            if rec.fingerprint != expected_fingerprint:
                return "fingerprint_mismatch", rec
            return "invalid_status", rec

    async def list_approvals(self, engagement_id: str | None = None, *, limit: int = 200) -> list[ApprovalRecord]:
        stmt = select(approvals).order_by(approvals.c.requested_at.desc()).limit(limit)
        if engagement_id:
            stmt = stmt.where(approvals.c.engagement_id == engagement_id)
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [self._row_to_approval(row._mapping) for row in rows]

    @staticmethod
    def _approval_values(record: ApprovalRecord) -> dict[str, Any]:
        return {
            "id": record.id,
            "engagement_id": record.engagement_id,
            "tool": record.tool,
            "operation": record.operation,
            "target": record.target,
            "fingerprint": record.fingerprint,
            "risk_level": record.risk_level.value,
            "plan": record.plan,
            "status": record.status.value,
            "requested_at": record.requested_at,
            "approved_at": record.approved_at,
            "approved_by": record.approved_by,
            "expires_at": record.expires_at,
            "reason": record.reason,
        }

    @staticmethod
    def _row_to_approval(row: Any) -> ApprovalRecord:
        return ApprovalRecord(
            id=row["id"],
            engagement_id=row["engagement_id"],
            tool=row["tool"],
            operation=row["operation"],
            target=row["target"],
            fingerprint=row["fingerprint"],
            risk_level=row["risk_level"],
            plan=row["plan"] or {},
            status=row["status"],
            requested_at=_aware(row["requested_at"]) or _now(),
            approved_at=_aware(row["approved_at"]),
            approved_by=row["approved_by"],
            expires_at=_aware(row["expires_at"]),
            reason=row["reason"],
        )

    # ------------------------------------------------------------------ settings
    async def set_setting(self, key: str, value: str) -> None:
        async with self.engine.begin() as conn:
            existing = (await conn.execute(select(settings).where(settings.c.key == key))).first()
            if existing:
                await conn.execute(update(settings).where(settings.c.key == key).values(value=value))
            else:
                await conn.execute(settings.insert().values(key=key, value=value))

    async def get_setting(self, key: str) -> str | None:
        async with self.engine.connect() as conn:
            row = (await conn.execute(select(settings).where(settings.c.key == key))).first()
        return row.value if row else None

    # ------------------------------------------------------------------ workflows
    async def create_workflow(self, run: WorkflowRun) -> WorkflowRun:
        async with self.engine.begin() as conn:
            await conn.execute(
                workflows.insert().values(
                    id=run.id,
                    engagement_id=run.engagement_id,
                    name=run.name,
                    status=run.status.value,
                    current_step=run.current_step,
                    steps=[step.model_dump(mode="json") for step in run.steps],
                    context=run.context,
                    error=run.error,
                    created_at=run.created_at,
                    updated_at=run.updated_at,
                )
            )
        return run

    async def update_workflow(self, run: WorkflowRun) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                update(workflows)
                .where(workflows.c.id == run.id)
                .values(
                    status=run.status.value,
                    current_step=run.current_step,
                    steps=[step.model_dump(mode="json") for step in run.steps],
                    context=run.context,
                    error=run.error,
                    updated_at=run.updated_at,
                )
            )

    async def get_workflow(self, workflow_id: str) -> WorkflowRun | None:
        async with self.engine.connect() as conn:
            row = (await conn.execute(select(workflows).where(workflows.c.id == workflow_id))).first()
        if not row:
            return None
        return WorkflowRun(
            id=row.id,
            engagement_id=row.engagement_id,
            name=row.name,
            status=row.status,
            current_step=row.current_step,
            steps=row.steps or [],
            context=row.context or {},
            error=row.error,
            created_at=_aware(row.created_at) or _now(),
            updated_at=_aware(row.updated_at) or _now(),
        )

    async def list_workflows(self, engagement_id: str, *, limit: int = 50) -> list[WorkflowRun]:
        stmt = (
            select(workflows)
            .where(workflows.c.engagement_id == engagement_id)
            .order_by(workflows.c.created_at.desc())
            .limit(limit)
        )
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [
            WorkflowRun(
                id=row.id,
                engagement_id=row.engagement_id,
                name=row.name,
                status=row.status,
                current_step=row.current_step,
                steps=row.steps or [],
                context=row.context or {},
                error=row.error,
                created_at=_aware(row.created_at) or _now(),
                updated_at=_aware(row.updated_at) or _now(),
            )
            for row in rows
        ]

    # ------------------------------------------------------------------ assets
    async def upsert_assets(
        self, engagement_id: str, assets_in: list[Asset], relations: list[AssetRelation]
    ) -> None:
        async with self.engine.begin() as conn:
            for asset in assets_in:
                row = (
                    await conn.execute(
                        select(assets).where(
                            assets.c.engagement_id == engagement_id, assets.c.key == asset.key
                        )
                    )
                ).first()
                if row:
                    sources = sorted(set((row.sources or []) + asset.sources))
                    attributes = {**(row.attributes or {}), **asset.attributes}
                    await conn.execute(
                        update(assets)
                        .where(assets.c.engagement_id == engagement_id, assets.c.key == asset.key)
                        .values(
                            attributes=attributes,
                            sources=sources,
                            confidence=asset.confidence if asset.confidence is not None else row.confidence,
                            last_seen=asset.last_seen,
                        )
                    )
                else:
                    await conn.execute(
                        assets.insert().values(
                            engagement_id=engagement_id,
                            key=asset.key,
                            type=asset.type.value,
                            name=asset.name,
                            attributes=asset.attributes,
                            sources=asset.sources,
                            confidence=asset.confidence,
                            first_seen=asset.first_seen,
                            last_seen=asset.last_seen,
                        )
                    )
            for rel in relations:
                row = (
                    await conn.execute(
                        select(asset_edges).where(
                            asset_edges.c.engagement_id == engagement_id,
                            asset_edges.c.source_key == rel.source_key,
                            asset_edges.c.target_key == rel.target_key,
                            asset_edges.c.type == rel.type.value,
                        )
                    )
                ).first()
                if row:
                    sources = sorted(set((row.sources or []) + rel.sources))
                    attributes = {**(row.attributes or {}), **rel.attributes}
                    await conn.execute(
                        update(asset_edges)
                        .where(asset_edges.c.id == row.id)
                        .values(sources=sources, attributes=attributes, last_seen=rel.last_seen)
                    )
                else:
                    await conn.execute(
                        asset_edges.insert().values(
                            engagement_id=engagement_id,
                            source_key=rel.source_key,
                            target_key=rel.target_key,
                            type=rel.type.value,
                            confidence=rel.confidence,
                            sources=rel.sources,
                            attributes=rel.attributes,
                            first_seen=rel.first_seen,
                            last_seen=rel.last_seen,
                        )
                    )

    async def list_assets(self, engagement_id: str, *, asset_type: str | None = None) -> list[Asset]:
        stmt = select(assets).where(assets.c.engagement_id == engagement_id)
        if asset_type:
            stmt = stmt.where(assets.c.type == asset_type)
        stmt = stmt.order_by(assets.c.type, assets.c.name)
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [self._row_to_asset(row._mapping) for row in rows]

    async def get_asset(self, engagement_id: str, key: str) -> Asset | None:
        async with self.engine.connect() as conn:
            row = (
                await conn.execute(
                    select(assets).where(assets.c.engagement_id == engagement_id, assets.c.key == key)
                )
            ).first()
        return self._row_to_asset(row._mapping) if row else None

    @staticmethod
    def _row_to_asset(row: Any) -> Asset:
        return Asset(
            key=row["key"],
            type=row["type"],
            name=row["name"],
            attributes=row["attributes"] or {},
            sources=row["sources"] or [],
            confidence=row["confidence"],
            first_seen=_aware(row["first_seen"]) or _now(),
            last_seen=_aware(row["last_seen"]) or _now(),
        )

    async def list_relations(self, engagement_id: str) -> list[AssetRelation]:
        stmt = select(asset_edges).where(asset_edges.c.engagement_id == engagement_id)
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [
            AssetRelation(
                source_key=row.source_key,
                target_key=row.target_key,
                type=row.type,
                confidence=row.confidence,
                sources=row.sources or [],
                attributes=row.attributes or {},
                first_seen=_aware(row.first_seen) or _now(),
                last_seen=_aware(row.last_seen) or _now(),
            )
            for row in rows
        ]

    # ------------------------------------------------------------------ reports
    async def add_report(
        self, report_id: str, engagement_id: str, title: str, fmt: str, path: str, metadata_in: dict
    ) -> None:
        async with self.engine.begin() as conn:
            await conn.execute(
                reports.insert().values(
                    id=report_id,
                    engagement_id=engagement_id,
                    title=title,
                    format=fmt,
                    path=path,
                    metadata=metadata_in,
                    created_at=_now(),
                )
            )

    async def list_reports(self, engagement_id: str) -> list[dict]:
        stmt = select(reports).where(reports.c.engagement_id == engagement_id).order_by(reports.c.created_at.desc())
        async with self.engine.connect() as conn:
            rows = (await conn.execute(stmt)).all()
        return [
            {
                "id": row.id,
                "title": row.title,
                "format": row.format,
                "path": row.path,
                "metadata": row.metadata or {},
                "created_at": (_aware(row.created_at) or _now()).isoformat(),
            }
            for row in rows
        ]

    # ------------------------------------------------------------------ retention
    async def purge_expired(self, retention_days: int) -> dict[str, int]:
        cutoff = _now() - timedelta(days=retention_days)
        counts: dict[str, int] = {}
        async with self.engine.begin() as conn:
            for name, table, column in (
                ("evidence", evidence, evidence.c.created_at),
                ("audit_log", audit_log, audit_log.c.ts),
                ("scans", scans, scans.c.started_at),
            ):
                result = await conn.execute(delete(table).where(column < cutoff))
                counts[name] = int(result.rowcount or 0)
        return counts

    async def require_engagement(self, engagement_id: str) -> Engagement:
        engagement = await self.get_engagement(engagement_id)
        if engagement is None:
            raise NotFoundError(f"engagement not found: {engagement_id}")
        return engagement
