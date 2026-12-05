"""Portable SQLAlchemy table definitions (SQLite and PostgreSQL)."""

from __future__ import annotations

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
)

metadata = MetaData()

engagements = Table(
    "engagements",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("organization", String(255), nullable=False),
    Column("domains", JSON, nullable=False),
    Column("ip_ranges", JSON, nullable=False),
    Column("excluded_domains", JSON, nullable=False),
    Column("excluded_ip_ranges", JSON, nullable=False),
    Column("allowed_methods", JSON, nullable=False),
    Column("disallowed_methods", JSON, nullable=False),
    Column("authorized_targets", JSON, nullable=False, default=dict),
    Column("max_concurrency", Integer, nullable=False, default=2),
    Column("max_rps", Float, nullable=False, default=5.0),
    Column("window_start", DateTime(timezone=True), nullable=True),
    Column("window_end", DateTime(timezone=True), nullable=True),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("approval_policy", String(40), nullable=False),
    Column("allow_private_ips", Boolean, nullable=False, default=False),
    Column("active", Boolean, nullable=False, default=True),
    Column("notes", Text, nullable=False, default=""),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

scans = Table(
    "scans",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
    Column("tool", String(80), nullable=False),
    Column("module", String(80), nullable=False),
    Column("operation", String(80), nullable=False),
    Column("target", String(2048), nullable=False),
    Column("status", String(32), nullable=False),
    Column("execution_mode", String(32), nullable=False),
    Column("scope_validated", Boolean, nullable=False, default=False),
    Column("started_at", DateTime(timezone=True), nullable=False),
    Column("completed_at", DateTime(timezone=True), nullable=True),
    Column("params", JSON, nullable=False),
    Column("summary", JSON, nullable=False),
    Column("raw_path", Text, nullable=True),
    Column("error", Text, nullable=True),
)
Index("ix_scans_engagement_started", scans.c.engagement_id, scans.c.started_at)

results = Table(
    "results",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("scan_id", String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
    Column("engagement_id", String(64), nullable=False),
    Column("type", String(64), nullable=False),
    Column("value", Text, nullable=False),
    Column("source", String(128), nullable=False),
    Column("confidence", Float, nullable=True),
    Column("first_seen", DateTime(timezone=True), nullable=True),
    Column("last_seen", DateTime(timezone=True), nullable=True),
    Column("attributes", JSON, nullable=False),
)
Index("ix_results_scan", results.c.scan_id)
Index("ix_results_engagement_type", results.c.engagement_id, results.c.type)

findings = Table(
    "findings",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("fingerprint", String(64), nullable=False),
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
    Column("scan_id", String(64), nullable=True),
    Column("title", Text, nullable=False),
    Column("severity", String(16), nullable=False),
    Column("description", Text, nullable=False, default=""),
    Column("target", Text, nullable=False),
    Column("endpoint", Text, nullable=True),
    Column("parameter", Text, nullable=True),
    Column("cve_ids", JSON, nullable=False),
    Column("cwe_ids", JSON, nullable=False),
    Column("cvss_score", Float, nullable=True),
    Column("cvss_vector", Text, nullable=True),
    Column("epss_score", Float, nullable=True),
    Column("kev", Boolean, nullable=True),
    Column("confidence", Float, nullable=True),
    Column("source", String(128), nullable=False),
    Column("tool", String(80), nullable=False),
    Column("remediation", Text, nullable=True),
    Column("evidence_ids", JSON, nullable=False),
    Column("status", String(32), nullable=False),
    Column("first_seen", DateTime(timezone=True), nullable=False),
    Column("last_seen", DateTime(timezone=True), nullable=False),
    Column("attributes", JSON, nullable=False),
    UniqueConstraint("engagement_id", "fingerprint", name="uq_findings_engagement_fingerprint"),
)
Index("ix_findings_engagement_severity", findings.c.engagement_id, findings.c.severity)

evidence = Table(
    "evidence",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
    Column("scan_id", String(64), nullable=True),
    Column("kind", String(64), nullable=False),
    Column("path", Text, nullable=False),
    Column("sha256", String(64), nullable=False),
    Column("size", Integer, nullable=False),
    Column("description", Text, nullable=False, default=""),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("ts", DateTime(timezone=True), nullable=False),
    Column("engagement_id", String(64), nullable=True),
    Column("session_id", String(128), nullable=True),
    Column("tool", String(80), nullable=False),
    Column("operation", String(80), nullable=False),
    Column("target", Text, nullable=True),
    Column("params_redacted", JSON, nullable=False),
    Column("scope_allowed", Boolean, nullable=True),
    Column("scope_reason", Text, nullable=True),
    Column("approval_id", String(64), nullable=True),
    Column("return_code", Integer, nullable=True),
    Column("duration_ms", Integer, nullable=True),
    Column("error", Text, nullable=True),
)
Index("ix_audit_engagement_ts", audit_log.c.engagement_id, audit_log.c.ts)

approvals = Table(
    "approvals",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
    Column("tool", String(80), nullable=False),
    Column("operation", String(80), nullable=False),
    Column("target", Text, nullable=False),
    Column("fingerprint", String(64), nullable=False),
    Column("risk_level", String(16), nullable=False),
    Column("plan", JSON, nullable=False),
    Column("status", String(32), nullable=False),
    Column("requested_at", DateTime(timezone=True), nullable=False),
    Column("approved_at", DateTime(timezone=True), nullable=True),
    Column("approved_by", String(128), nullable=True),
    Column("expires_at", DateTime(timezone=True), nullable=True),
    Column("reason", Text, nullable=True),
)
Index("ix_approvals_engagement_status", approvals.c.engagement_id, approvals.c.status)

settings = Table(
    "settings",
    metadata,
    Column("key", String(128), primary_key=True),
    Column("value", Text, nullable=False),
)

workflows = Table(
    "workflows",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
    Column("name", String(128), nullable=False),
    Column("status", String(32), nullable=False),
    Column("current_step", Integer, nullable=False, default=0),
    Column("steps", JSON, nullable=False),
    Column("context", JSON, nullable=False),
    Column("error", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)
Index("ix_workflows_engagement", workflows.c.engagement_id)

assets = Table(
    "assets",
    metadata,
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), primary_key=True),
    Column("key", String(255), primary_key=True),
    Column("type", String(64), nullable=False),
    Column("name", Text, nullable=False),
    Column("attributes", JSON, nullable=False),
    Column("sources", JSON, nullable=False),
    Column("confidence", Float, nullable=True),
    Column("first_seen", DateTime(timezone=True), nullable=False),
    Column("last_seen", DateTime(timezone=True), nullable=False),
)
Index("ix_assets_engagement_type", assets.c.engagement_id, assets.c.type)

asset_edges = Table(
    "asset_edges",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
    Column("source_key", String(255), nullable=False),
    Column("target_key", String(255), nullable=False),
    Column("type", String(64), nullable=False),
    Column("confidence", Float, nullable=True),
    Column("sources", JSON, nullable=False),
    Column("attributes", JSON, nullable=False),
    Column("first_seen", DateTime(timezone=True), nullable=False),
    Column("last_seen", DateTime(timezone=True), nullable=False),
    UniqueConstraint("engagement_id", "source_key", "target_key", "type", name="uq_asset_edge"),
)
Index("ix_asset_edges_engagement", asset_edges.c.engagement_id)

reports = Table(
    "reports",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("engagement_id", String(64), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
    Column("title", Text, nullable=False),
    Column("format", String(16), nullable=False),
    Column("path", Text, nullable=False),
    Column("metadata", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)
