"""Vulnerability intelligence and read-only platform integrations."""

from __future__ import annotations

import re
import time
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import ConfigurationError, InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import EXPLOIT_INTEL, PASSIVE_OSINT, SOURCE_SCAN
from wirefox.integrations.adapters._util import parse_json_document, safe_float
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import HttpAdapter
from wirefox.schemas.common import SafetyClass

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def _require_cve(value: str) -> str:
    cve = value.strip().upper()
    if not _CVE_RE.match(cve):
        raise InputValidationError("expected a CVE identifier such as CVE-2024-1234")
    return cve


def _nvd_metric(cve: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = entries[0]
        data = entry.get("cvssData") or {}
        score = safe_float(data.get("baseScore"))
        vector = data.get("vectorString")
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        return score, vector, str(severity).lower() if severity else None
    return None, None, None


class NvdAdapter(HttpAdapter):
    spec = ToolSpec(
        key="nvd",
        name="NIST NVD",
        module="intel",
        description="Authoritative CVE metadata, CVSS metrics and weaknesses from the NVD API 2.0.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=(),
        docs_url="https://nvd.nist.gov/developers/vulnerabilities",
        license="Public domain (NIST)",
        verification="tested",
        target_kinds=("other",),
        operations={
            "cve_lookup": OperationSpec(
                name="cve_lookup",
                description="Look up one CVE by identifier.",
                method=EXPLOIT_INTEL,
                safety=SafetyClass.PASSIVE,
                result_types=("cve", "cwe"),
                network=False,
                target_kinds=("other",),
            ),
            "cve_search": OperationSpec(
                name="cve_search",
                description="Keyword search across NVD CVEs.",
                method=EXPLOIT_INTEL,
                safety=SafetyClass.PASSIVE,
                result_types=("cve", "cwe"),
                network=False,
                target_kinds=("other",),
            ),
        },
    )

    @property
    def base(self) -> str:
        return "https://services.nvd.nist.gov/rest/json/cves/2.0"

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        headers = {}
        if self.credential("nvd_api_key"):
            headers["apiKey"] = self.credential("nvd_api_key") or ""
        if ctx.operation == "cve_lookup":
            lookup_cve = _require_cve(str(ctx.params.get("cve") or ctx.normalized_target))
            params: dict[str, Any] = {"cveId": lookup_cve}
        else:
            query = str(ctx.params.get("query") or ctx.normalized_target).strip()
            if not query or len(query) > 300:
                raise InputValidationError("NVD keyword query must be between 1 and 300 characters")
            params = {
                "keywordSearch": query,
                "resultsPerPage": max(1, min(int(ctx.params.get("limit") or 20), 100)),
            }
        response = await self.http.request("GET", self.base, params=params, headers=headers, expected_status=(200,))
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected NVD response"])
        items = []
        for entry in payload.get("vulnerabilities") or []:
            cve_record = (entry or {}).get("cve") or {}
            cve_id = str(cve_record.get("id") or "").upper()
            if not cve_id:
                continue
            descriptions = cve_record.get("descriptions") or []
            description = next(
                (item.get("value") for item in descriptions if item.get("lang") == "en"), ""
            ) or ""
            score, vector, severity = _nvd_metric(cve_record)
            cwes = []
            for weakness in cve_record.get("weaknesses") or []:
                for desc in weakness.get("description") or []:
                    value = str(desc.get("value") or "")
                    if value.startswith("CWE-"):
                        cwes.append(value)
            references = [
                ref.get("url")
                for ref in cve_record.get("references") or []
                if isinstance(ref, dict) and ref.get("url")
            ]
            items.append(
                ctx.item(
                    "cve",
                    cve_id,
                    "nvd",
                    attributes={
                        "description": str(description)[:4000],
                        "cvss_score": score,
                        "cvss_vector": vector,
                        "severity": severity,
                        "published": cve_record.get("published"),
                        "last_modified": cve_record.get("lastModified"),
                        "vuln_status": cve_record.get("vulnStatus"),
                        "cwe_ids": sorted(set(cwes)),
                        "references": references[:25],
                    },
                )
            )
            for cwe in sorted(set(cwes)):
                items.append(ctx.item("cwe", cwe, "nvd", attributes={"cve": cve_id}))
        return AdapterOutput(
            items=items,
            metadata={"total_results": payload.get("totalResults"), "format": payload.get("format")},
            errors=errors,
        )


class KevAdapter(HttpAdapter):
    spec = ToolSpec(
        key="cisa_kev",
        name="CISA KEV",
        module="intel",
        description="CISA Known Exploited Vulnerabilities catalog lookups.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        license="Public domain (CISA)",
        verification="tested",
        target_kinds=("other",),
        operations={
            "kev_check": OperationSpec(
                name="kev_check",
                description="Check whether a CVE is in the KEV catalog, or search by keyword.",
                method=EXPLOIT_INTEL,
                safety=SafetyClass.PASSIVE,
                result_types=("kev", "cve"),
                network=False,
                target_kinds=("other",),
            )
        },
    )

    _cache: tuple[float, dict[str, Any]] | None = None

    async def _catalog(self) -> dict[str, Any]:
        now = time.monotonic()
        if self._cache and now - self._cache[0] < 6 * 3600:
            return self._cache[1]
        response = await self.http.request(
            "GET",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            expected_status=(200,),
            max_bytes=32 * 1024 * 1024,
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            raise ConfigurationError(f"unexpected KEV catalog response: {errors}")
        self.__class__._cache = (now, payload)
        return payload

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        catalog = await self._catalog()
        query = str(ctx.params.get("query") or ctx.normalized_target).strip()
        if not query:
            raise InputValidationError("KEV query is required")
        cve_query = _CVE_RE.match(query)
        items = []
        matches = 0
        for entry in catalog.get("vulnerabilities") or []:
            if not isinstance(entry, dict):
                continue
            haystack = " ".join(
                str(entry.get(key) or "")
                for key in ("cveID", "vendorProject", "product", "vulnerabilityName", "shortDescription")
            ).lower()
            if cve_query:
                matched = str(entry.get("cveID") or "").upper() == query.upper()
            else:
                matched = query.lower() in haystack
            if not matched:
                continue
            matches += 1
            cve_id = str(entry.get("cveID") or "").upper()
            items.append(
                ctx.item(
                    "kev",
                    cve_id,
                    "cisa_kev",
                    attributes={
                        "vendor": entry.get("vendorProject"),
                        "product": entry.get("product"),
                        "name": entry.get("vulnerabilityName"),
                        "date_added": entry.get("dateAdded"),
                        "due_date": entry.get("dueDate"),
                        "required_action": entry.get("requiredAction"),
                        "ransomware_use": entry.get("knownRansomwareCampaignUse"),
                        "description": entry.get("shortDescription"),
                    },
                )
            )
            if cve_id:
                items.append(ctx.item("cve", cve_id, "cisa_kev", attributes={"kev": True}))
        return AdapterOutput(
            items=items,
            metadata={
                "catalog_version": catalog.get("catalogVersion"),
                "catalog_released": catalog.get("dateReleased"),
                "matches": matches,
                "kev": matches > 0 if cve_query else None,
            },
        )


class EpssAdapter(HttpAdapter):
    spec = ToolSpec(
        key="epss",
        name="FIRST EPSS",
        module="intel",
        description="Exploit Prediction Scoring System probability and percentile for CVEs.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://www.first.org/epss/api",
        license="FIRST EPSS terms",
        verification="tested",
        target_kinds=("other",),
        operations={
            "epss_lookup": OperationSpec(
                name="epss_lookup",
                description="Look up EPSS scores for one or more CVEs.",
                method=EXPLOIT_INTEL,
                safety=SafetyClass.PASSIVE,
                result_types=("epss", "cve"),
                network=False,
                target_kinds=("other",),
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        raw = ctx.params.get("cves") or ctx.normalized_target
        values = raw if isinstance(raw, list) else str(raw).replace(" ", ",").split(",")
        cves = sorted({_require_cve(str(value)) for value in values if str(value).strip()})
        if not cves:
            raise InputValidationError("at least one CVE is required")
        if len(cves) > 100:
            raise InputValidationError("EPSS lookup accepts at most 100 CVEs per request")
        response = await self.http.request(
            "GET",
            "https://api.first.org/data/v1/epss",
            params={"cve": ",".join(cves)},
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected EPSS response"])
        items = []
        for record in payload.get("data") or []:
            if not isinstance(record, dict):
                continue
            cve = str(record.get("cve") or "").upper()
            score = safe_float(record.get("epss"))
            percentile = safe_float(record.get("percentile"))
            items.append(
                ctx.item(
                    "epss",
                    cve,
                    "epss",
                    attributes={
                        "epss": score,
                        "percentile": percentile,
                        "date": record.get("date"),
                    },
                )
            )
            items.append(ctx.item("cve", cve, "epss", attributes={"epss": score, "percentile": percentile}))
        return AdapterOutput(items=items, metadata={"requested": cves, "returned": len(items)})


class SonarQubeAdapter(HttpAdapter):
    spec = ToolSpec(
        key="sonarqube",
        name="SonarQube",
        module="code",
        description="Read-only retrieval of SonarQube issues for an authorized project.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("sonarqube_token",),
        docs_url="https://docs.sonarsource.com/sonarqube-server/latest/web-api/",
        license="Commercial platform",
        verification="template",
        target_kinds=("other",),
        operations={
            "issue_search": OperationSpec(
                name="issue_search",
                description="List unresolved issues for a project key.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference"),
                network=False,
                target_kinds=("other",),
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        if not self.settings.sonarqube_url:
            errors.append("missing configuration: SONARQUBE_URL")
        elif not self.settings.sonarqube_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            errors.append("SONARQUBE_URL must use HTTPS unless it is localhost")
        return errors

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        project = str(ctx.params.get("project") or ctx.normalized_target).strip()
        if not project or len(project) > 200:
            raise InputValidationError("a SonarQube project key is required")
        response = await self.http.request(
            "GET",
            f"{self.settings.sonarqube_url.rstrip('/')}/api/issues/search",
            params={"componentKeys": project, "resolved": "false", "ps": 100, "p": 1},
            headers={"Authorization": f"Bearer {self.credential('sonarqube_token')}"},
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected SonarQube response"])
        items = []
        findings = []
        for issue in payload.get("issues") or []:
            if not isinstance(issue, dict):
                continue
            component = str(issue.get("component") or project)
            line = issue.get("line")
            endpoint = f"{component}:{line}" if line else component
            items.append(
                ctx.item(
                    "code_reference",
                    endpoint,
                    "sonarqube",
                    attributes={"rule": issue.get("rule"), "type": issue.get("type")},
                )
            )
            findings.append(
                ctx.finding(
                    title=f"SonarQube: {issue.get('message') or issue.get('rule')}",
                    severity=normalize_severity(issue.get("severity")),
                    description=str(issue.get("message") or "")[:4000],
                    endpoint=endpoint,
                    attributes={
                        "rule": issue.get("rule"),
                        "type": issue.get("type"),
                        "status": issue.get("status"),
                        "component": component,
                        "line": line,
                        "creation_date": issue.get("creationDate"),
                        "tags": issue.get("tags"),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, metadata={"total": payload.get("total")})


class DependencyTrackAdapter(HttpAdapter):
    spec = ToolSpec(
        key="dependency_track",
        name="Dependency-Track",
        module="code",
        description="Read-only software composition analysis findings from Dependency-Track.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("dependency_track_api_key",),
        docs_url="https://docs.dependencytrack.org/integrations/rest-api/",
        license="Apache-2.0",
        verification="template",
        target_kinds=("other",),
        operations={
            "vulnerability_lookup": OperationSpec(
                name="vulnerability_lookup",
                description="List findings for a project by name.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "vulnerability", "cve", "package"),
                network=False,
                target_kinds=("other",),
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        if not self.settings.dependency_track_url:
            errors.append("missing configuration: DEPENDENCY_TRACK_URL")
        elif not self.settings.dependency_track_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            errors.append("DEPENDENCY_TRACK_URL must use HTTPS unless it is localhost")
        return errors

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        project_name = str(ctx.params.get("project") or ctx.normalized_target).strip()
        if not project_name:
            raise InputValidationError("a Dependency-Track project name is required")
        base = self.settings.dependency_track_url.rstrip("/")
        headers = {"X-Api-Key": self.credential("dependency_track_api_key") or ""}
        response = await self.http.request(
            "GET", f"{base}/api/v1/project", params={"name": project_name}, headers=headers, expected_status=(200,)
        )
        projects, errors = parse_json_document(response.text)
        if not isinstance(projects, list) or not projects:
            return AdapterOutput(errors=errors or [f"project not found: {project_name}"])
        project = projects[0] if isinstance(projects[0], dict) else {}
        uuid = project.get("uuid")
        if not uuid:
            return AdapterOutput(errors=["Dependency-Track project has no uuid"])
        findings_response = await self.http.request(
            "GET", f"{base}/api/v1/finding/project/{uuid}", headers=headers, expected_status=(200,)
        )
        payload, finding_errors = parse_json_document(findings_response.text)
        if not isinstance(payload, list):
            return AdapterOutput(errors=finding_errors or ["unexpected Dependency-Track response"])
        items = []
        findings = []
        for entry in payload:
            if not isinstance(entry, dict):
                continue
            component = entry.get("component") or {}
            vuln = entry.get("vulnerability") or {}
            vuln_id = str(vuln.get("vulnId") or "").upper()
            package = component.get("name")
            version = component.get("version")
            items.append(
                ctx.item(
                    "vulnerability",
                    f"{vuln_id} in {package} {version or ''}".strip(),
                    "dependency_track",
                    attributes={"project": project_name, "purl": component.get("purl")},
                )
            )
            if vuln_id.startswith("CVE-"):
                items.append(ctx.item("cve", vuln_id, "dependency_track", attributes={"project": project_name}))
            findings.append(
                ctx.finding(
                    title=f"{vuln.get('title') or vuln_id} in {package}",
                    severity=normalize_severity(vuln.get("severity")),
                    description=str(vuln.get("description") or "")[:4000],
                    endpoint=str(component.get("purl") or project_name),
                    cve_ids=[vuln_id] if vuln_id.startswith("CVE-") else [],
                    cwe_ids=[str(cwe) for cwe in vuln.get("cwes") or [] if cwe],
                    cvss_score=safe_float(vuln.get("cvssV3BaseScore")),
                    attributes={
                        "project": project_name,
                        "package": package,
                        "version": version,
                        "purl": component.get("purl"),
                        "source": vuln.get("source"),
                        "analysis_state": (entry.get("analysis") or {}).get("state"),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, metadata={"project_uuid": uuid})


class NetBoxAdapter(HttpAdapter):
    spec = ToolSpec(
        key="netbox",
        name="NetBox",
        module="inventory",
        description="Read-only IP and DNS inventory lookups from NetBox.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("netbox_token",),
        docs_url="https://demo.netbox.dev/static/docs/rest-api/overview/",
        license="Apache-2.0",
        verification="template",
        target_kinds=("domain", "ip"),
        operations={
            "asset_lookup": OperationSpec(
                name="asset_lookup",
                description="Search NetBox IP addresses and DNS names.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("ip", "dns_record", "asset"),
                network=False,
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        if not self.settings.netbox_url:
            errors.append("missing configuration: NETBOX_URL")
        elif not self.settings.netbox_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            errors.append("NETBOX_URL must use HTTPS unless it is localhost")
        return errors

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        response = await self.http.request(
            "GET",
            f"{self.settings.netbox_url.rstrip('/')}/api/ipam/ip-addresses/",
            params={"q": ctx.normalized_target, "limit": 100},
            headers={"Authorization": f"Token {self.credential('netbox_token')}"},
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected NetBox response"])
        items = []
        for record in payload.get("results") or []:
            if not isinstance(record, dict):
                continue
            address = str(record.get("address") or "")
            ip = address.split("/")[0]
            if ip:
                items.append(
                    ctx.item(
                        "ip",
                        ip,
                        "netbox",
                        attributes={
                            "status": (record.get("status") or {}).get("value"),
                            "dns_name": record.get("dns_name"),
                            "description": record.get("description"),
                            "tenant": (record.get("tenant") or {}).get("name"),
                        },
                    )
                )
            if record.get("dns_name"):
                items.append(
                    ctx.item(
                        "dns_record",
                        str(record["dns_name"]),
                        "netbox",
                        attributes={"record_type": "A", "address": ip},
                    )
                )
        return AdapterOutput(items=items, metadata={"count": payload.get("count")})
