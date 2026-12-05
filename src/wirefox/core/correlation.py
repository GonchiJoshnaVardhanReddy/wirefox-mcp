"""Cross-tool finding correlation, CVE/KEV/EPSS enrichment and prioritization."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from wirefox.core.standards import severity_from_cvss_score
from wirefox.schemas.common import SEVERITY_ORDER, Finding, ResultItem, Severity


def enrich_findings_from_items(
    findings: list[Finding],
    items: list[ResultItem],
) -> list[Finding]:
    """Enrich findings using CVE, EPSS, KEV, CVSS and OSV metadata observed in items.

    Never invents CVSS scores, EPSS scores, KEV status or confidence; only copies
    attributes that an authoritative intel/scanner source actually produced.
    """

    cve_meta: dict[str, dict[str, Any]] = {}
    for item in items:
        if item.type in {"cve", "kev", "epss"}:
            cve_id = item.value.upper()
            bucket = cve_meta.setdefault(cve_id, {})
            attrs = item.attributes or {}
            if attrs.get("cvss_score") is not None and bucket.get("cvss_score") is None:
                bucket["cvss_score"] = attrs["cvss_score"]
            if attrs.get("cvss_vector") and not bucket.get("cvss_vector"):
                bucket["cvss_vector"] = attrs["cvss_vector"]
            if attrs.get("epss") is not None and bucket.get("epss_score") is None:
                bucket["epss_score"] = attrs["epss"]
            if attrs.get("kev") is True or item.type == "kev":
                bucket["kev"] = True
            for cwe in attrs.get("cwe_ids") or []:
                bucket.setdefault("cwe_ids", set()).add(str(cwe).upper())

    enriched: list[Finding] = []
    for finding in findings:
        updated = finding.model_copy(deep=True)
        for cve in updated.cve_ids:
            meta = cve_meta.get(cve.upper())
            if not meta:
                continue
            if updated.cvss_score is None and meta.get("cvss_score") is not None:
                score = float(meta["cvss_score"])
                if 0.0 <= score <= 10.0:
                    updated.cvss_score = score
            if updated.cvss_vector is None and meta.get("cvss_vector"):
                updated.cvss_vector = str(meta["cvss_vector"])
            if updated.epss_score is None and meta.get("epss_score") is not None:
                epss = float(meta["epss_score"])
                if 0.0 <= epss <= 1.0:
                    updated.epss_score = epss
            if updated.kev is None and meta.get("kev"):
                updated.kev = True
            if meta.get("cwe_ids"):
                updated.cwe_ids = sorted(set(updated.cwe_ids) | set(meta["cwe_ids"]))
            if updated.severity is Severity.UNKNOWN and updated.cvss_score is not None:
                updated.severity = severity_from_cvss_score(updated.cvss_score)
        enriched.append(updated)
    return enriched


def correlate_findings(findings: list[Finding]) -> dict[str, Any]:
    """Group findings by CVE, CWE and affected target/endpoint for triage."""

    by_cve: dict[str, list[str]] = defaultdict(list)
    by_cwe: dict[str, list[str]] = defaultdict(list)
    by_endpoint: dict[str, list[str]] = defaultdict(list)
    for finding in findings:
        for cve in finding.cve_ids:
            by_cve[cve.upper()].append(finding.id)
        for cwe in finding.cwe_ids:
            by_cwe[cwe.upper()].append(finding.id)
        location = finding.endpoint or finding.target
        if location:
            by_endpoint[location].append(finding.id)
    return {
        "total_findings": len(findings),
        "cve_clusters": {key: sorted(set(ids)) for key, ids in sorted(by_cve.items())},
        "cwe_clusters": {key: sorted(set(ids)) for key, ids in sorted(by_cwe.items())},
        "target_clusters": {key: sorted(set(ids)) for key, ids in sorted(by_endpoint.items())},
        "kev_findings": [finding.id for finding in findings if finding.kev is True],
    }


def prioritize_findings(findings: list[Finding]) -> list[Finding]:
    """Order findings deterministically by KEV flag, severity, CVSS, EPSS and title."""

    return sorted(
        findings,
        key=lambda item: (
            1 if item.kev is True else 0,
            SEVERITY_ORDER[item.severity],
            item.cvss_score if item.cvss_score is not None else -1.0,
            item.epss_score if item.epss_score is not None else -1.0,
            item.title.lower(),
        ),
        reverse=True,
    )
