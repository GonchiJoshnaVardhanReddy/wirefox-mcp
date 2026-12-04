"""Normalization helpers and deterministic finding deduplication."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from wirefox.schemas.common import (
    SEVERITY_ORDER,
    Finding,
    NormalizedResult,
    ResultItem,
    Severity,
    ToolExecutionMode,
    stable_id,
    utcnow,
)

_SEVERITY_ALIASES = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "unknown": Severity.UNKNOWN,
    "none": Severity.UNKNOWN,
}


def normalize_severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    if value is None:
        return Severity.UNKNOWN
    return _SEVERITY_ALIASES.get(str(value).strip().lower(), Severity.UNKNOWN)


def result_item(
    result_type: str,
    value: str,
    source: str,
    *,
    confidence: float | None = None,
    first_seen: datetime | None = None,
    last_seen: datetime | None = None,
    attributes: dict[str, Any] | None = None,
) -> ResultItem:
    if confidence is not None and not 0.0 <= confidence <= 1.0:
        confidence = None
    return ResultItem(
        type=result_type,
        value=value,
        source=source,
        confidence=confidence,
        first_seen=first_seen,
        last_seen=last_seen,
        attributes=attributes or {},
    )


def finding_fingerprint(
    *,
    engagement_id: str,
    tool: str,
    title: str,
    target: str,
    endpoint: str | None = None,
    parameter: str | None = None,
    cve_ids: Iterable[str] = (),
) -> str:
    payload = {
        "engagement_id": engagement_id,
        "tool": tool,
        "title": " ".join(title.lower().split()),
        "target": target.lower().rstrip("."),
        "endpoint": (endpoint or "").lower(),
        "parameter": (parameter or "").lower(),
        "cves": sorted({cve.upper() for cve in cve_ids}),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def make_finding(
    *,
    engagement_id: str,
    tool: str,
    title: str,
    target: str,
    source: str | None = None,
    severity: Any = Severity.UNKNOWN,
    description: str = "",
    endpoint: str | None = None,
    parameter: str | None = None,
    cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
    cvss_score: float | None = None,
    cvss_vector: str | None = None,
    epss_score: float | None = None,
    kev: bool | None = None,
    confidence: float | None = None,
    remediation: str | None = None,
    evidence_ids: list[str] | None = None,
    attributes: dict[str, Any] | None = None,
) -> Finding:
    cves = sorted({cve.upper() for cve in (cve_ids or []) if cve})
    fingerprint = finding_fingerprint(
        engagement_id=engagement_id,
        tool=tool,
        title=title,
        target=target,
        endpoint=endpoint,
        parameter=parameter,
        cve_ids=cves,
    )
    if cvss_score is not None and not 0.0 <= cvss_score <= 10.0:
        cvss_score = None
    if epss_score is not None and not 0.0 <= epss_score <= 1.0:
        epss_score = None
    if confidence is not None and not 0.0 <= confidence <= 1.0:
        confidence = None
    return Finding(
        id=stable_id("fnd", engagement_id, fingerprint),
        fingerprint=fingerprint,
        title=title.strip() or "Untitled finding",
        severity=normalize_severity(severity),
        description=description,
        target=target,
        endpoint=endpoint,
        parameter=parameter,
        cve_ids=cves,
        cwe_ids=cwe_ids or [],
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        epss_score=epss_score,
        kev=kev,
        confidence=confidence,
        source=source or tool,
        tool=tool,
        remediation=remediation,
        evidence_ids=evidence_ids or [],
        attributes=attributes or {},
        first_seen=utcnow(),
        last_seen=utcnow(),
    )


def dedupe_results(items: list[ResultItem]) -> list[ResultItem]:
    merged: dict[tuple[str, str], ResultItem] = {}
    for item in items:
        key = (item.type, item.value.lower() if item.type in {"domain", "subdomain", "url", "endpoint"} else item.value)
        existing = merged.get(key)
        if existing is None:
            merged[key] = item.model_copy(deep=True)
            continue
        existing.attributes.update(item.attributes)
        existing.first_seen = min(
            [value for value in (existing.first_seen, item.first_seen) if value], default=None
        )
        existing.last_seen = max(
            [value for value in (existing.last_seen, item.last_seen) if value], default=None
        )
        if existing.confidence is None:
            existing.confidence = item.confidence
        elif item.confidence is not None:
            existing.confidence = max(existing.confidence, item.confidence)
        if item.source and item.source not in existing.source.split(","):
            existing.source = f"{existing.source},{item.source}"
    return list(merged.values())


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for finding in findings:
        existing = merged.get(finding.fingerprint)
        if existing is None:
            merged[finding.fingerprint] = finding.model_copy(deep=True)
            continue
        existing.severity = max(existing.severity, finding.severity, key=lambda item: SEVERITY_ORDER[item])
        existing.evidence_ids = sorted(set(existing.evidence_ids) | set(finding.evidence_ids))
        existing.cve_ids = sorted(set(existing.cve_ids) | set(finding.cve_ids))
        existing.attributes.update(finding.attributes)
        existing.remediation = existing.remediation or finding.remediation
        if finding.cvss_score is not None:
            existing.cvss_score = max(existing.cvss_score or 0.0, finding.cvss_score)
    return list(merged.values())


def summarize(items: list[ResultItem], findings: list[Finding], **extra: Any) -> dict[str, Any]:
    by_type: dict[str, int] = {}
    for item in items:
        by_type[item.type] = by_type.get(item.type, 0) + 1
    by_severity: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
    summary: dict[str, Any] = {
        "total_results": len(items),
        "total_findings": len(findings),
        "results_by_type": by_type,
        "findings_by_severity": by_severity,
    }
    summary.update(extra)
    return summary


def build_result(
    *,
    tool: str,
    module: str,
    operation: str,
    target: str,
    scan_id: str,
    started_at: datetime,
    execution_mode: str,
    scope_validated: bool,
    items: list[ResultItem] | None = None,
    findings: list[Finding] | None = None,
    errors: list[str] | None = None,
    evidence: list | None = None,
    metadata: dict[str, Any] | None = None,
    success: bool | None = None,
    summary_extra: dict[str, Any] | None = None,
) -> NormalizedResult:
    deduped_items = dedupe_results(items or [])
    deduped_findings = dedupe_findings(findings or [])
    error_list = errors or []
    return NormalizedResult(
        success=(not error_list) if success is None else success,
        tool=tool,
        module=module,
        operation=operation,
        target=target,
        scan_id=scan_id,
        started_at=started_at,
        completed_at=utcnow(),
        execution_mode=ToolExecutionMode(execution_mode),
        scope_validated=scope_validated,
        summary=summarize(deduped_items, deduped_findings, **(summary_extra or {})),
        results=deduped_items,
        findings=deduped_findings,
        errors=error_list,
        evidence=evidence or [],
        metadata=metadata or {},
    )
