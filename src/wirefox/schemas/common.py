"""Core result, finding, evidence and integration-status models."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


def stable_id(prefix: str, *parts: object) -> str:
    """Deterministic identifier used for idempotent findings/assets."""
    payload = json.dumps(parts, sort_keys=True, default=str, separators=(",", ":"))
    return f"{prefix}_{hashlib.sha256(payload.encode()).hexdigest()[:24]}"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}


class SafetyClass(StrEnum):
    """How a tool touches the target or the world."""

    PASSIVE = "passive"          # third-party data sources only
    ACTIVE = "active"            # connects to the target, low impact
    INTRUSIVE = "intrusive"      # exploitation/validation, approval required
    SENSITIVE = "sensitive"      # credentials/AD/cloud, collection-only policy
    MANUAL = "manual"            # no automated wrapper, operator handoff


class ToolExecutionMode(StrEnum):
    PASSIVE = "passive"
    ACTIVE = "active"
    INTRUSIVE = "intrusive"
    SENSITIVE = "sensitive"
    MANUAL = "manual"


VerificationLevel = Literal[
    "tested",
    "fixture_tested",
    "live_tested",
    "verified_interop",
    "template",
    "manual",
    "unimplemented",
]


class ToolState(StrEnum):
    REGISTERED = "REGISTERED"
    IMPLEMENTED = "IMPLEMENTED"
    READY = "READY"
    NOT_INSTALLED = "NOT_INSTALLED"
    MISSING_DEPENDENCY = "MISSING_DEPENDENCY"
    API_KEY_REQUIRED = "API_KEY_REQUIRED"
    CONFIGURATION_ERROR = "CONFIGURATION_ERROR"
    DISABLED = "DISABLED"
    UNSUPPORTED = "UNSUPPORTED"
    MANUAL = "MANUAL"
    HEALTH_CHECK_FAILED = "HEALTH_CHECK_FAILED"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CONSUMED = "consumed"
    INVALIDATED = "invalidated"


class ResultItem(BaseModel):
    """One normalized observation. Confidence is only set when the source states it."""

    type: str
    value: str
    source: str
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """A normalized security finding with stable deduplication identity."""

    id: str
    fingerprint: str
    title: str
    severity: Severity = Severity.UNKNOWN
    description: str = ""
    target: str
    endpoint: str | None = None
    parameter: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    kev: bool | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    source: str
    tool: str
    remediation: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    status: Literal["open", "verified", "false_positive", "accepted_risk", "fixed"] = "open"
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    attributes: dict[str, Any] = Field(default_factory=dict)


class EvidenceRef(BaseModel):
    id: str
    kind: str
    sha256: str
    size: int
    path: str
    description: str = ""
    created_at: datetime = Field(default_factory=utcnow)


class NormalizedResult(BaseModel):
    """The common envelope every integration returns."""

    success: bool
    tool: str
    module: str
    operation: str
    target: str
    scan_id: str
    started_at: datetime
    completed_at: datetime
    execution_mode: ToolExecutionMode
    scope_validated: bool
    summary: dict[str, Any] = Field(default_factory=dict)
    results: list[ResultItem] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolStatusReport(BaseModel):
    key: str
    name: str
    module: str
    execution: str
    status: ToolState
    reason: str = ""
    installed: bool | None = None
    binary_path: str | None = None
    resolved_path: str | None = None
    discovery_source: str | None = None
    version: str | None = None
    dependencies_ok: bool | None = None
    missing_dependencies: list[str] = Field(default_factory=list)
    health_ok: bool | None = None
    compatible: bool | None = None
    compatibility_notes: str | None = None
    configured: bool | None = None
    enabled: bool | None = None
    reachable: bool | None = None
    missing_credentials: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    safety: SafetyClass
    install_hint: str | None = None
    install_instructions: str | None = None
    environment: str | None = None
    os_supported: bool = True
    custom_path_env: str | None = None
    docs_url: str | None = None
    license: str | None = None
    verification: VerificationLevel = "template"
    implementation_stage: Literal["registered", "implemented"] = "implemented"
    os_support: tuple[str, ...] = ()
    required_runtime: str | None = None
    health_command: str | None = None
    known_limitations: str | None = None
    last_checked: datetime = Field(default_factory=utcnow)


class ApprovalRecord(BaseModel):
    id: str
    engagement_id: str
    tool: str
    operation: str
    target: str
    fingerprint: str
    risk_level: Severity
    plan: dict[str, Any]
    status: ApprovalStatus
    requested_at: datetime = Field(default_factory=utcnow)
    approved_at: datetime | None = None
    approved_by: str | None = None
    expires_at: datetime | None = None
    reason: str | None = None


class ScanStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    DENIED = "denied"
    PARTIAL = "partial"


class ScanRecord(BaseModel):
    id: str
    engagement_id: str
    tool: str
    module: str
    operation: str
    target: str
    status: ScanStatus
    execution_mode: ToolExecutionMode
    scope_validated: bool
    started_at: datetime
    completed_at: datetime | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    raw_path: str | None = None
    error: str | None = None


class AuditRecord(BaseModel):
    id: str
    ts: datetime = Field(default_factory=utcnow)
    engagement_id: str | None = None
    session_id: str | None = None
    tool: str
    operation: str
    target: str | None = None
    params_redacted: dict[str, Any] = Field(default_factory=dict)
    scope_allowed: bool | None = None
    scope_reason: str | None = None
    approval_id: str | None = None
    return_code: int | None = None
    duration_ms: int | None = None
    error: str | None = None


class ConfigDictModel(BaseModel):
    model_config = ConfigDict(extra="ignore")
