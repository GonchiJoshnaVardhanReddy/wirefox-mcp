"""DAST integration for a locally or privately hosted OWASP ZAP instance."""

from __future__ import annotations

import asyncio
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import ConfigurationError, ExecutionError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import VULN_SCAN, WEB_CRAWL
from wirefox.integrations.adapters._util import parse_json_document, safe_int
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import HttpAdapter
from wirefox.schemas.common import SafetyClass


class ZapAdapter(HttpAdapter):
    spec = ToolSpec(
        key="zap",
        name="OWASP ZAP",
        module="dast",
        description="Spider and active-scan through an operator-managed ZAP API instance.",
        execution="api",
        safety=SafetyClass.INTRUSIVE,
        credentials=(),
        docs_url="https://www.zaproxy.org/docs/api/",
        license="Apache-2.0",
        verification="template",
        target_kinds=("url", "domain"),
        operations={
            "spider": OperationSpec(
                name="spider",
                description="Spider the target through ZAP.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("endpoint", "url"),
                timeout_seconds=1800,
            ),
            "active_scan": OperationSpec(
                name="active_scan",
                description="Run ZAP active scanning and return normalized alerts; approval required.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("finding", "endpoint", "cwe"),
                requires_approval=True,
                timeout_seconds=3600,
            ),
            "alerts": OperationSpec(
                name="alerts",
                description="Read existing ZAP alerts for the target without starting a scan.",
                method=VULN_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "endpoint", "cwe"),
                timeout_seconds=120,
            ),
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        url = self.settings.zap_url
        if not url:
            errors.append("missing configuration: ZAP_URL")
        elif not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            errors.append("ZAP_URL must use HTTPS unless it is localhost")
        return errors

    @property
    def base(self) -> str:
        return self.settings.zap_url.rstrip("/")

    async def _api(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.base:
            raise ConfigurationError("ZAP_URL is not configured")
        query = dict(params or {})
        if self.credential("zap_api_key"):
            query["apikey"] = self.credential("zap_api_key") or ""
        response = await self.http.request(
            "GET", f"{self.base}/JSON/{path}", params=query, expected_status=(200,)
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            raise ExecutionError(f"unexpected ZAP response: {errors}")
        return payload

    async def _poll(self, view: str, scan_id: str, timeout_seconds: int) -> None:
        deadline = asyncio.get_running_loop().time() + timeout_seconds
        while True:
            payload = await self._api(view, {"scanId": scan_id})
            status = safe_int(payload.get("status"), 0) or 0
            if status >= 100:
                return
            if asyncio.get_running_loop().time() >= deadline:
                raise ExecutionError(f"ZAP {view} scan did not finish within {timeout_seconds}s")
            await asyncio.sleep(3)

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        target = ctx.normalized_target
        if not target.startswith(("http://", "https://")):
            target = f"https://{target}"
        if ctx.operation == "alerts":
            return await self._alerts(ctx, target)
        if ctx.operation == "spider":
            return await self._spider(ctx, target)
        return await self._active_scan(ctx, target)

    async def _spider(self, ctx: ExecutionContext, target: str) -> AdapterOutput:
        started = await self._api(
            "spider/action/scan/",
            {"url": target, "recurse": "true", "subtreeOnly": "true"},
        )
        scan_id = str(started.get("scan") or "")
        if not scan_id:
            raise ExecutionError("ZAP did not return a spider scan id")
        await self._poll("spider/view/status/", scan_id, ctx.timeout_seconds)
        results = await self._api("spider/view/results/", {"scanId": scan_id})
        urls = [str(url) for url in results.get("results") or [] if url]
        items = [ctx.item("endpoint", url, "zap") for url in urls]
        return AdapterOutput(items=items, metadata={"scan_id": scan_id, "urls": len(urls)})

    async def _active_scan(self, ctx: ExecutionContext, target: str) -> AdapterOutput:
        started = await self._api(
            "ascan/action/scan/",
            {"url": target, "recurse": "true", "inScopeOnly": "true"},
        )
        scan_id = str(started.get("scan") or "")
        if not scan_id:
            raise ExecutionError("ZAP did not return an active scan id")
        await self._poll("ascan/view/status/", scan_id, ctx.timeout_seconds)
        output = await self._alerts(ctx, target)
        output.metadata["scan_id"] = scan_id
        return output

    async def _alerts(self, ctx: ExecutionContext, target: str) -> AdapterOutput:
        payload = await self._api("core/view/alerts/", {"baseurl": target, "start": 0, "count": 5000})
        items = []
        findings = []
        for alert in payload.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("name") or alert.get("alert") or "ZAP alert")
            risk = str(alert.get("risk") or "unknown")
            cwe_id = safe_int(alert.get("cweid"))
            cwe_ids = [f"CWE-{cwe_id}"] if cwe_id and cwe_id > 0 else []
            url = alert.get("url") or target
            items.append(
                ctx.item(
                    "finding",
                    f"{name} at {url}",
                    "zap",
                    attributes={
                        "plugin_id": alert.get("pluginId"),
                        "risk": risk,
                        "confidence": alert.get("confidence"),
                        "param": alert.get("param"),
                        "method": alert.get("method"),
                    },
                )
            )
            for cwe in cwe_ids:
                items.append(ctx.item("cwe", cwe, "zap", attributes={"plugin_id": alert.get("pluginId")}))
            findings.append(
                ctx.finding(
                    title=f"ZAP: {name}",
                    severity=normalize_severity(risk),
                    description=str(alert.get("description") or "")[:4000],
                    endpoint=str(url),
                    parameter=alert.get("param"),
                    cwe_ids=cwe_ids,
                    remediation=str(alert.get("solution") or "") or None,
                    attributes={
                        "plugin_id": alert.get("pluginId"),
                        "risk": risk,
                        "confidence": alert.get("confidence"),
                        "method": alert.get("method"),
                        "attack": alert.get("attack"),
                        "reference": alert.get("reference"),
                        "evidence_present": bool(alert.get("evidence")),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, metadata={"alerts": len(findings)})
