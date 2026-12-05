"""Markdown and JSON report generation from persisted engagement data."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

from wirefox.core.config import Settings
from wirefox.core.sanitization import safe_filename
from wirefox.schemas.common import SEVERITY_ORDER, Severity, stable_id
from wirefox.storage.base import Store


class ReportService:
    def __init__(self, settings: Settings, store: Store) -> None:
        self.settings = settings
        self.store = store

    async def generate(
        self,
        *,
        engagement_id: str,
        fmt: str = "markdown",
        title: str | None = None,
        include_evidence: bool = True,
        include_audit: bool = True,
    ) -> dict[str, Any]:
        fmt = fmt.lower()
        if fmt not in {"markdown", "json"}:
            raise ValueError("report format must be 'markdown' or 'json'")
        engagement = await self.store.require_engagement(engagement_id)
        findings = await self.store.list_findings(engagement_id, limit=2000)
        assets = await self.store.list_assets(engagement_id)
        relations = await self.store.list_relations(engagement_id)
        scans = await self.store.list_scans(engagement_id, limit=500)
        evidence = await self.store.list_evidence(engagement_id, limit=1000) if include_evidence else []
        audit = await self.store.list_audit(engagement_id, limit=1000) if include_audit else []
        findings.sort(key=lambda item: (-SEVERITY_ORDER[item.severity], item.title.lower()))
        report_title = title or f"WireFox security assessment: {engagement.organization}"
        generated_at = datetime.now(UTC)
        report_id = stable_id("rpt", engagement.id, fmt, generated_at.isoformat())
        payload = self._payload(
            engagement=engagement,
            findings=findings,
            assets=assets,
            relations=relations,
            scans=scans,
            evidence=evidence,
            audit=audit,
            title=report_title,
            generated_at=generated_at,
            report_id=report_id,
        )
        if fmt == "json":
            content = json.dumps(payload, indent=2, default=str, sort_keys=False)
            extension = "json"
        else:
            content = self._markdown(payload)
            extension = "md"
        directory = self.settings.data_dir / "reports" / safe_filename(engagement.id)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{report_id}.{extension}"
        await asyncio.to_thread(path.write_text, content, encoding="utf-8")
        relative = path.relative_to(self.settings.data_dir).as_posix()
        metadata = {
            "findings": len(findings),
            "assets": len(assets),
            "relations": len(relations),
            "scans": len(scans),
            "evidence": len(evidence),
            "generated_at": generated_at.isoformat(),
            "severity_counts": payload["summary"]["severity_counts"],
        }
        await self.store.add_report(report_id, engagement.id, report_title, fmt, relative, metadata)
        return {
            "id": report_id,
            "engagement_id": engagement.id,
            "format": fmt,
            "path": relative,
            "absolute_path": str(path),
            "title": report_title,
            **metadata,
        }

    def _payload(self, **kwargs: Any) -> dict[str, Any]:
        engagement = kwargs["engagement"]
        findings = kwargs["findings"]
        assets = kwargs["assets"]
        relations = kwargs["relations"]
        scans = kwargs["scans"]
        evidence = kwargs["evidence"]
        audit = kwargs["audit"]
        severity_counts = {severity.value: 0 for severity in Severity}
        for finding in findings:
            severity_counts[finding.severity.value] += 1
        status_counts: dict[str, int] = {}
        for scan in scans:
            status_counts[scan.status.value] = status_counts.get(scan.status.value, 0) + 1
        return {
            "report_id": kwargs["report_id"],
            "title": kwargs["title"],
            "generated_at": kwargs["generated_at"].isoformat(),
            "generator": "WireFox MCP",
            "engagement": {
                "id": engagement.id,
                "organization": engagement.organization,
                "domains": engagement.domains,
                "ip_ranges": engagement.ip_ranges,
                "excluded_domains": engagement.excluded_domains,
                "excluded_ip_ranges": engagement.excluded_ip_ranges,
                "allowed_methods": engagement.allowed_methods,
                "disallowed_methods": engagement.disallowed_methods,
                "authorized_targets": engagement.authorized_targets,
                "window_start": engagement.window_start.isoformat() if engagement.window_start else None,
                "window_end": engagement.window_end.isoformat() if engagement.window_end else None,
                "expires_at": engagement.expires_at.isoformat(),
                "approval_policy": engagement.approval_policy.value,
                "active": engagement.active,
                "notes": engagement.notes,
            },
            "summary": {
                "total_findings": len(findings),
                "severity_counts": severity_counts,
                "total_assets": len(assets),
                "total_relations": len(relations),
                "scans": len(scans),
                "scan_status_counts": status_counts,
                "evidence_items": len(evidence),
            },
            "findings": [finding.model_dump(mode="json") for finding in findings],
            "assets": [asset.model_dump(mode="json") for asset in assets],
            "relations": [relation.model_dump(mode="json") for relation in relations],
            "scans": [scan.model_dump(mode="json") for scan in scans],
            "evidence": [item.model_dump(mode="json") for item in evidence],
            "audit": [record.model_dump(mode="json") for record in audit],
            "limitations": [
                "Automated results are observations, not proof of exploitability.",
                "Findings marked unknown were not assigned a severity by the source tool.",
                "Confidence is only present when the source explicitly provided it.",
                "Manual-only integrations are never executed by WireFox.",
                "Report contents depend on the tools and credentials available at scan time.",
            ],
        }

    def _markdown(self, payload: dict[str, Any]) -> str:
        engagement = payload["engagement"]
        summary = payload["summary"]
        lines: list[str] = [
            f"# {payload['title']}",
            "",
            f"**Generated:** {payload['generated_at']}  ",
            f"**Engagement:** `{engagement['id']}`  ",
            f"**Organization:** {engagement['organization']}  ",
            f"**Approval policy:** `{engagement['approval_policy']}`",
            "",
            "> Automated results are observations, not proof of exploitability. "
            "Manual validation status is recorded per finding.",
            "",
            "## Executive summary",
            "",
            f"- Findings: **{summary['total_findings']}**",
            f"- Assets: **{summary['total_assets']}**",
            f"- Scans: **{summary['scans']}**",
            f"- Evidence items: **{summary['evidence_items']}**",
            "",
            "| Severity | Count |",
            "| --- | ---: |",
        ]
        for severity, count in summary["severity_counts"].items():
            lines.append(f"| {severity.title()} | {count} |")
        lines += [
            "",
            "## Authorized scope",
            "",
            f"- Domains: {', '.join(f'`{item}`' for item in engagement['domains']) or 'none'}",
            f"- IP ranges: {', '.join(f'`{item}`' for item in engagement['ip_ranges']) or 'none'}",
            f"- Excluded domains: {', '.join(f'`{item}`' for item in engagement['excluded_domains']) or 'none'}",
            f"- Excluded IP ranges: {', '.join(f'`{item}`' for item in engagement['excluded_ip_ranges']) or 'none'}",
            f"- Authorized non-network targets: {', '.join(f'`{k}:{v}`' for k, vals in (engagement.get('authorized_targets') or {}).items() for v in vals) or 'none'}",
            f"- Allowed methods: {', '.join(f'`{item}`' for item in engagement['allowed_methods']) or 'all not disallowed'}",
            f"- Window: {engagement['window_start'] or 'not set'} to {engagement['window_end'] or 'not set'}",
            f"- Authorization expires: {engagement['expires_at']}",
            "",
            "## Findings",
            "",
        ]
        if not payload["findings"]:
            lines += ["No findings were recorded.", ""]
        else:
            lines += [
                "| Severity | Title | Target | Status | CVE |",
                "| --- | --- | --- | --- | --- |",
            ]
            for finding in payload["findings"]:
                title = str(finding["title"]).replace("|", "\\|")
                target = str(finding.get("endpoint") or finding.get("target") or "").replace("|", "\\|")
                cves = ", ".join(finding.get("cve_ids") or [])
                lines.append(
                    f"| {finding['severity'].title()} | {title} | `{target}` | {finding['status']} | {cves} |"
                )
            lines.append("")
            for finding in payload["findings"]:
                lines += [
                    f"### [{finding['severity'].upper()}] {finding['title']}",
                    "",
                    f"- **Target:** `{finding.get('endpoint') or finding.get('target')}`",
                    f"- **Tool:** `{finding.get('tool')}`",
                    f"- **Status:** `{finding.get('status')}`",
                    f"- **CVE:** {', '.join(finding.get('cve_ids') or []) or 'none'}",
                    f"- **CWE:** {', '.join(finding.get('cwe_ids') or []) or 'none'}",
                    f"- **CVSS:** {finding.get('cvss_score') if finding.get('cvss_score') is not None else 'not provided'}",
                    f"- **Confidence:** {finding.get('confidence') if finding.get('confidence') is not None else 'not provided'}",
                    f"- **Evidence IDs:** {', '.join(finding.get('evidence_ids') or []) or 'none'}",
                    "",
                    str(finding.get("description") or "No description provided."),
                    "",
                ]
                if finding.get("remediation"):
                    lines += ["**Remediation:** " + str(finding["remediation"]), ""]
        lines += ["## Assets", ""]
        if not payload["assets"]:
            lines += ["No assets were recorded.", ""]
        else:
            lines += ["| Type | Name | Key | Sources |", "| --- | --- | --- | --- |"]
            for asset in payload["assets"]:
                name = str(asset["name"]).replace("|", "\\|")
                sources = ", ".join(asset.get("sources") or [])
                lines.append(f"| {asset['type']} | {name} | `{asset['key']}` | {sources} |")
            lines.append("")
        if payload["relations"]:
            lines += ["## Relationships", "", "| Source | Type | Target |", "| --- | --- | --- |"]
            for relation in payload["relations"]:
                lines.append(
                    f"| `{relation['source_key']}` | {relation['type']} | `{relation['target_key']}` |"
                )
            lines.append("")
        lines += ["## Scans", ""]
        if not payload["scans"]:
            lines += ["No scans were recorded.", ""]
        else:
            lines += [
                "| Tool | Operation | Target | Status | Started | Error |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
            for scan in payload["scans"]:
                error = str(scan.get("error") or "").replace("|", "\\|")[:120]
                lines.append(
                    f"| `{scan['tool']}` | {scan['operation']} | `{scan['target']}` | "
                    f"{scan['status']} | {scan['started_at']} | {error} |"
                )
            lines.append("")
        if payload["evidence"]:
            lines += ["## Evidence", "", "| ID | Kind | SHA-256 | Path | Description |", "| --- | --- | --- | --- | --- |"]
            for item in payload["evidence"]:
                description = str(item.get("description") or "").replace("|", "\\|")[:120]
                lines.append(
                    f"| `{item['id']}` | {item['kind']} | `{item['sha256'][:16]}…` | "
                    f"`{item['path']}` | {description} |"
                )
            lines.append("")
        if payload["audit"]:
            lines += ["## Audit trail", "", "| Time | Tool | Operation | Target | Scope | Approval |", "| --- | --- | --- | --- | --- | --- |"]
            for record in payload["audit"][-200:]:
                lines.append(
                    f"| {record['ts']} | `{record['tool']}` | {record['operation']} | "
                    f"`{record.get('target') or ''}` | {record.get('scope_allowed')} | {record.get('approval_id') or ''} |"
                )
            lines.append("")
        lines += ["## Limitations", ""]
        lines += [f"- {item}" for item in payload["limitations"]]
        lines.append("")
        return "\n".join(lines)
