"""Shared SARIF 2.1.0 parsing for code, IaC and container scanners.

SARIF is the common interchange format for CodeQL, Checkov, KICS, Kubescape,
Gosec and several other tools. Parsing it once here keeps every adapter honest:
rule metadata, locations, CWE tags and security severity are normalized the
same way regardless of which tool produced the report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from wirefox.core.normalizer import normalize_severity
from wirefox.integrations.adapters._util import as_list, as_str, nested, safe_float, safe_int
from wirefox.schemas.common import Severity

if TYPE_CHECKING:
    from wirefox.core.context import ExecutionContext
    from wirefox.schemas.common import Finding, ResultItem

_CWE_RE = re.compile(r"CWE[-_/ ]?(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class SarifRecord:
    """One normalized SARIF result."""

    rule_id: str
    rule_name: str | None
    level: str | None
    message: str
    description: str
    uri: str | None
    start_line: int | None
    end_line: int | None
    help_uri: str | None
    security_severity: float | None
    tags: tuple[str, ...] = ()
    properties: dict[str, Any] = field(default_factory=dict)

    @property
    def cwe_ids(self) -> list[str]:
        found: set[int] = set()
        for tag in self.tags:
            for match in _CWE_RE.findall(tag):
                found.add(int(match))
        for value in self.properties.get("cwe") or []:
            for match in _CWE_RE.findall(str(value)):
                found.add(int(match))
        return [f"CWE-{number}" for number in sorted(found)]

    @property
    def severity(self) -> Severity:
        score = self.security_severity
        if score is not None:
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            if score > 0.0:
                return Severity.LOW
        return {
            "error": Severity.HIGH,
            "warning": Severity.MEDIUM,
            "note": Severity.LOW,
            "none": Severity.INFO,
        }.get((self.level or "").lower(), Severity.UNKNOWN)


def _message_text(value: Any) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, dict):
        for key in ("text", "markdown"):
            text = value.get(key)
            if isinstance(text, str) and text.strip():
                return text.strip()
    return None


def _normalize_uri(value: Any) -> str | None:
    text = as_str(value)
    if not text:
        return None
    if text.startswith("file://"):
        text = text[7:]
    return unquote(text)


def _rule_lookup(run: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[int, dict[str, Any]]]:
    rules = nested(run, "tool", "driver", "rules", default=[]) or []
    by_id: dict[str, dict[str, Any]] = {}
    by_index: dict[int, dict[str, Any]] = {}
    if not isinstance(rules, list):
        return by_id, by_index
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        by_index[index] = rule
        rule_id = as_str(rule.get("id"))
        if rule_id:
            by_id[rule_id] = rule
    return by_id, by_index


def _security_severity(rule: dict[str, Any], result: dict[str, Any]) -> float | None:
    for source in (result, rule):
        score = safe_float(nested(source, "properties", "security-severity"))
        if score is not None:
            return score
    return None


def parse_sarif(payload: Any) -> tuple[list[SarifRecord], list[str]]:
    """Parse a SARIF 2.1.0 document into normalized records.

    Malformed individual results are skipped and reported instead of aborting
    the whole scan. A document with no usable runs is an error.
    """

    if not isinstance(payload, dict):
        return [], ["SARIF document must be a JSON object"]
    errors: list[str] = []
    version = as_str(payload.get("version"))
    if version and not version.startswith("2.1"):
        errors.append(f"unsupported SARIF version: {version}")
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        return [], [*errors, "SARIF document has no runs"]

    records: list[SarifRecord] = []
    for run_index, run in enumerate(runs, start=1):
        if not isinstance(run, dict):
            errors.append(f"SARIF run {run_index} is not an object")
            continue
        by_id, by_index = _rule_lookup(run)
        results = run.get("results") or []
        if not isinstance(results, list):
            errors.append(f"SARIF run {run_index} has no result list")
            continue
        for result_index, result in enumerate(results, start=1):
            if not isinstance(result, dict):
                errors.append(f"SARIF run {run_index} result {result_index} is not an object")
                continue
            if result.get("suppressions"):
                continue
            rule_id_value = as_str(result.get("ruleId"))
            rule_index = safe_int(result.get("ruleIndex"))
            rule = by_id.get(rule_id_value or "") or (
                by_index.get(rule_index) if rule_index is not None else None
            )
            rule = rule or {}
            rule_id = rule_id_value or as_str(rule.get("id")) or f"sarif-rule-{result_index}"
            message = _message_text(result.get("message")) or "SARIF result"
            description = (
                _message_text(rule.get("fullDescription"))
                or _message_text(rule.get("shortDescription"))
                or message
            )
            locations = result.get("locations") or []
            physical = nested(locations[0], "physicalLocation", default={}) if locations else {}
            if not isinstance(physical, dict):
                physical = {}
            region = nested(physical, "region", default={}) or {}
            if not isinstance(region, dict):
                region = {}
            uri = _normalize_uri(nested(physical, "artifactLocation", "uri"))
            tags = tuple(
                str(tag)
                for tag in [
                    *as_list(nested(rule, "properties", "tags")),
                    *as_list(nested(result, "properties", "tags")),
                ]
                if tag
            )
            properties: dict[str, Any] = {}
            for key in ("precision", "problem.severity", "kind", "name"):
                value = nested(rule, "properties", key)
                if value is not None:
                    properties[key] = value
            records.append(
                SarifRecord(
                    rule_id=rule_id,
                    rule_name=as_str(rule.get("name")),
                    level=as_str(result.get("level")) or as_str(nested(rule, "defaultConfiguration", "level")),
                    message=message,
                    description=description,
                    uri=uri,
                    start_line=safe_int(region.get("startLine")),
                    end_line=safe_int(region.get("endLine")),
                    help_uri=as_str(rule.get("helpUri")),
                    security_severity=_security_severity(rule, result),
                    tags=tags,
                    properties=properties,
                )
            )
    return records, errors


def sarif_to_findings(
    ctx: ExecutionContext,
    records: list[SarifRecord],
    source_name: str,
    *,
    max_findings: int = 5000,
) -> tuple[list[ResultItem], list[Finding]]:
    """Convert normalized SARIF records into WireFox items and findings."""

    items: list[ResultItem] = []
    findings: list[Finding] = []
    for record in records[:max_findings]:
        endpoint = (
            f"{record.uri}:{record.start_line}"
            if record.uri and record.start_line
            else record.uri or ctx.normalized_target
        )
        severity = record.severity
        items.append(
            ctx.item(
                "code_reference",
                endpoint,
                ctx.tool,
                attributes={
                    "rule_id": record.rule_id,
                    "rule_name": record.rule_name,
                    "severity": severity.value,
                    "uri": record.uri,
                    "start_line": record.start_line,
                },
            )
        )
        findings.append(
            ctx.finding(
                title=f"{source_name}: {record.rule_name or record.rule_id}",
                severity=severity,
                description=record.description[:4000],
                endpoint=endpoint,
                cwe_ids=record.cwe_ids,
                remediation=record.help_uri,
                attributes={
                    "rule_id": record.rule_id,
                    "rule_name": record.rule_name,
                    "uri": record.uri,
                    "start_line": record.start_line,
                    "end_line": record.end_line,
                    "level": record.level,
                    "tags": list(record.tags),
                    "precision": record.properties.get("precision"),
                },
            )
        )
    return items, findings


def normalize_sarif_severity(value: Any) -> Severity:
    """Normalize a SARIF level string without requiring a full record."""

    return normalize_severity(value)
