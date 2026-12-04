"""Passive reconnaissance API adapters using documented public APIs."""

from __future__ import annotations

import base64

from wirefox.core.context import ExecutionContext
from wirefox.core.permissions import PASSIVE_OSINT
from wirefox.integrations.adapters._util import (
    parse_datetime,
    parse_json_document,
    parse_json_lines,
    safe_int,
    unique_strings,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import HttpAdapter
from wirefox.schemas.common import SafetyClass


class CrtShAdapter(HttpAdapter):
    spec = ToolSpec(
        key="crtsh",
        name="crt.sh",
        module="passive_recon",
        description="Certificate Transparency search for hostnames and certificates.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://crt.sh/",
        license="Public service",
        verification="template",
        target_kinds=("domain",),
        operations={
            "certificate_search": OperationSpec(
                name="certificate_search",
                description="Query certificate transparency logs for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain", "certificate"),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        response = await self.http.request(
            "GET",
            "https://crt.sh/",
            params={"q": f"%.{ctx.normalized_target}", "output": "json"},
            expected_status=(200,),
            max_bytes=32 * 1024 * 1024,
        )
        payload, errors = parse_json_document(response.text)
        if payload is None:
            return AdapterOutput(errors=errors or ["crt.sh returned a non-JSON response"])
        if not isinstance(payload, list):
            return AdapterOutput(errors=["crt.sh returned an unexpected JSON shape"])
        items = []
        seen: set[str] = set()
        for record in payload:
            if not isinstance(record, dict):
                continue
            names = [name.strip().lower().lstrip("*.") for name in str(record.get("name_value", "")).splitlines()]
            names = unique_strings(name for name in names if name)
            for name in names:
                if name not in seen:
                    seen.add(name)
                    items.append(
                        ctx.item(
                            "subdomain",
                            name,
                            "crt.sh",
                            attributes={
                                "certificate_serial": record.get("serial_number"),
                                "issuer": record.get("issuer_name"),
                                "not_before": record.get("not_before"),
                                "not_after": record.get("not_after"),
                            },
                        )
                    )
            serial = record.get("serial_number")
            if serial:
                items.append(
                    ctx.item(
                        "certificate",
                        f"crt.sh serial {serial}",
                        "crt.sh",
                        attributes={
                            "serial_number": serial,
                            "names": names,
                            "issuer_name": record.get("issuer_name"),
                            "not_before": record.get("not_before"),
                            "not_after": record.get("not_after"),
                            "entry_timestamp": record.get("entry_timestamp"),
                        },
                    )
                )
        return AdapterOutput(items=items, metadata={"certificate_records": len(payload)})


class ShodanAdapter(HttpAdapter):
    spec = ToolSpec(
        key="shodan",
        name="Shodan",
        module="passive_recon",
        description="Internet-wide host and DNS intelligence via the Shodan API.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("shodan_api_key",),
        docs_url="https://developer.shodan.io/api",
        license="Commercial API terms",
        verification="template",
        target_kinds=("domain", "ip"),
        operations={
            "domain_intel": OperationSpec(
                name="domain_intel",
                description="Subdomains and DNS records for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain", "dns_record"),
                network=False,
            ),
            "host_lookup": OperationSpec(
                name="host_lookup",
                description="Exposed ports, services and known CVEs for an IP.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("ip", "port", "service", "cve", "subdomain"),
                network=False,
            ),
        },
    )

    @property
    def base(self) -> str:
        return "https://api.shodan.io"

    def _params(self) -> dict[str, str]:
        return {"key": self.credential("shodan_api_key") or ""}

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        if ctx.operation == "domain_intel":
            return await self._domain(ctx)
        return await self._host(ctx)

    async def _domain(self, ctx: ExecutionContext) -> AdapterOutput:
        response = await self.http.request(
            "GET",
            f"{self.base}/dns/domain/{ctx.normalized_target}",
            params=self._params(),
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Shodan response"])
        items = []
        domain = str(payload.get("domain") or ctx.normalized_target)
        for subdomain in payload.get("subdomains") or []:
            name = str(subdomain).strip().lower()
            items.append(
                ctx.item(
                    "subdomain",
                    name if "." in name else f"{name}.{domain}",
                    "shodan",
                    attributes={"tags": payload.get("tags")},
                )
            )
        for record in payload.get("data") or []:
            if not isinstance(record, dict) or not record.get("value"):
                continue
            items.append(
                ctx.item(
                    "dns_record",
                    str(record["value"]),
                    "shodan",
                    attributes={
                        "record_type": record.get("type"),
                        "name": record.get("name") or domain,
                        "ttl": record.get("ttl"),
                    },
                )
            )
        return AdapterOutput(items=items, metadata={"tags": payload.get("tags") or []})

    async def _host(self, ctx: ExecutionContext) -> AdapterOutput:
        response = await self.http.request(
            "GET",
            f"{self.base}/shodan/host/{ctx.normalized_target}",
            params=self._params(),
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Shodan response"])
        host = str(payload.get("ip_str") or ctx.normalized_target)
        items = [ctx.item("ip", host, "shodan", attributes={"org": payload.get("org"), "isp": payload.get("isp")})]
        for hostname in payload.get("hostnames") or []:
            items.append(ctx.item("subdomain", str(hostname).lower(), "shodan"))
        for port in payload.get("ports") or []:
            items.append(ctx.item("port", f"{host}:{port}", "shodan", attributes={"host": host, "port": port}))
        for service in payload.get("data") or []:
            if not isinstance(service, dict):
                continue
            port = service.get("port")
            product = service.get("product")
            version = service.get("version")
            if port:
                items.append(
                    ctx.item(
                        "service",
                        f"{product or service.get('_shodan', {}).get('module', 'unknown')} on {host}:{port}",
                        "shodan",
                        attributes={
                            "host": host,
                            "port": port,
                            "name": product or service.get("_shodan", {}).get("module"),
                            "product": product,
                            "version": version,
                            "transport": service.get("transport"),
                            "cpe": service.get("cpe"),
                        },
                    )
                )
            for cve in (service.get("vulns") or payload.get("vulns") or {}):
                if isinstance(cve, str):
                    items.append(ctx.item("cve", cve.upper(), "shodan", attributes={"host": host, "port": port}))
        return AdapterOutput(
            items=items,
            metadata={"org": payload.get("org"), "os": payload.get("os"), "country": payload.get("country_code")},
        )


class CensysAdapter(HttpAdapter):
    spec = ToolSpec(
        key="censys",
        name="Censys",
        module="passive_recon",
        description="Internet host search via the Censys legacy Search API (v2).",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("censys_api_id", "censys_api_secret"),
        docs_url="https://search.censys.io/api",
        license="Commercial API terms",
        verification="template",
        target_kinds=("domain", "ip"),
        operations={
            "host_search": OperationSpec(
                name="host_search",
                description="Search Censys hosts by domain or IP.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("ip", "port", "service", "technology"),
                network=False,
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        if not self.settings.censys_base_url.startswith("https://"):
            errors.append("CENSYS_BASE_URL must use HTTPS")
        return errors

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        query = f"names:{ctx.normalized_target}" if ctx.scope_decision.target_kind == "domain" else f"ip:{ctx.normalized_target}"
        response = await self.http.request(
            "GET",
            f"{self.settings.censys_base_url.rstrip('/')}/hosts/search",
            params={"q": query, "per_page": 100},
            auth=(self.credential("censys_api_id") or "", self.credential("censys_api_secret") or ""),
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Censys response"])
        hits = (payload.get("result") or {}).get("hits") or []
        items = []
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            ip = hit.get("ip")
            if ip:
                items.append(ctx.item("ip", str(ip), "censys", attributes={"name": hit.get("name")}))
            for service in hit.get("services") or []:
                if not isinstance(service, dict):
                    continue
                port = service.get("port")
                transport = service.get("transport_protocol")
                if ip and port:
                    items.append(
                        ctx.item(
                            "port",
                            f"{ip}:{port}",
                            "censys",
                            attributes={"host": ip, "port": port, "transport": transport},
                        )
                    )
                    service_name = service.get("service_name")
                    if service_name:
                        items.append(
                            ctx.item(
                                "service",
                                f"{service_name} on {ip}:{port}",
                                "censys",
                                attributes={
                                    "host": ip,
                                    "port": port,
                                    "name": service_name,
                                    "product": (service.get("software") or [{}])[0].get("product")
                                    if service.get("software")
                                    else None,
                                    "version": (service.get("software") or [{}])[0].get("version")
                                    if service.get("software")
                                    else None,
                                },
                            )
                        )
        return AdapterOutput(
            items=items,
            metadata={"total": (payload.get("result") or {}).get("total"), "query": query},
        )


class VirusTotalAdapter(HttpAdapter):
    spec = ToolSpec(
        key="virustotal",
        name="VirusTotal",
        module="passive_recon",
        description="Domain, IP and subdomain intelligence from VirusTotal API v3.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("virustotal_api_key",),
        docs_url="https://docs.virustotal.com/reference/overview",
        license="Commercial API terms",
        verification="template",
        target_kinds=("domain", "ip"),
        operations={
            "domain_intel": OperationSpec(
                name="domain_intel",
                description="Reputation, subdomains and historical resolutions for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain", "ip", "domain_reputation"),
                network=False,
            ),
            "ip_intel": OperationSpec(
                name="ip_intel",
                description="Reputation and ASN data for an IP.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("ip_reputation",),
                network=False,
            ),
        },
    )

    @property
    def base(self) -> str:
        return "https://www.virustotal.com/api/v3"

    @property
    def headers(self) -> dict[str, str]:
        return {"x-apikey": self.credential("virustotal_api_key") or ""}

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        if ctx.operation == "ip_intel":
            return await self._ip(ctx)
        return await self._domain(ctx)

    async def _domain(self, ctx: ExecutionContext) -> AdapterOutput:
        response = await self.http.request(
            "GET",
            f"{self.base}/domains/{ctx.normalized_target}",
            headers=self.headers,
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected VirusTotal response"])
        attributes = (payload.get("data") or {}).get("attributes") or {}
        items = [
            ctx.item(
                "domain_reputation",
                ctx.normalized_target,
                "virustotal",
                attributes={
                    "reputation": attributes.get("reputation"),
                    "last_analysis_stats": attributes.get("last_analysis_stats"),
                    "categories": attributes.get("categories"),
                    "creation_date": attributes.get("creation_date"),
                    "last_modification_date": attributes.get("last_modification_date"),
                },
            )
        ]
        max_pages = max(1, min(int(ctx.params.get("max_pages") or 2), 5))
        next_url: str | None = f"{self.base}/domains/{ctx.normalized_target}/subdomains?limit=40"
        for _ in range(max_pages):
            if not next_url:
                break
            sub_response = await self.http.request("GET", next_url, headers=self.headers, expected_status=(200,))
            sub_payload, sub_errors = parse_json_document(sub_response.text)
            if not isinstance(sub_payload, dict):
                errors.extend(sub_errors)
                break
            for entry in sub_payload.get("data") or []:
                subdomain = (entry.get("id") or "").strip().lower()
                if subdomain:
                    items.append(ctx.item("subdomain", subdomain, "virustotal"))
            next_url = (sub_payload.get("links") or {}).get("next")
        resolutions = await self.http.request(
            "GET",
            f"{self.base}/domains/{ctx.normalized_target}/resolutions",
            headers=self.headers,
            params={"limit": 40},
            expected_status=(200, 404),
        )
        if resolutions.status_code == 200:
            res_payload, res_errors = parse_json_document(resolutions.text)
            if isinstance(res_payload, dict):
                for entry in res_payload.get("data") or []:
                    attrs = entry.get("attributes") or {}
                    ip = attrs.get("ip_address")
                    if ip:
                        items.append(
                            ctx.item(
                                "ip",
                                str(ip),
                                "virustotal",
                                attributes={
                                    "resolved_from": [ctx.normalized_target],
                                    "host_name": attrs.get("host_name"),
                                    "date": attrs.get("date"),
                                },
                            )
                        )
            else:
                errors.extend(res_errors)
        return AdapterOutput(items=items, errors=errors)

    async def _ip(self, ctx: ExecutionContext) -> AdapterOutput:
        response = await self.http.request(
            "GET",
            f"{self.base}/ip_addresses/{ctx.normalized_target}",
            headers=self.headers,
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected VirusTotal response"])
        attributes = (payload.get("data") or {}).get("attributes") or {}
        item = ctx.item(
            "ip_reputation",
            ctx.normalized_target,
            "virustotal",
            attributes={
                "reputation": attributes.get("reputation"),
                "last_analysis_stats": attributes.get("last_analysis_stats"),
                "asn": attributes.get("asn"),
                "as_owner": attributes.get("as_owner"),
                "country": attributes.get("country"),
            },
        )
        return AdapterOutput(items=[item])


class UrlScanAdapter(HttpAdapter):
    spec = ToolSpec(
        key="urlscan",
        name="URLScan.io",
        module="passive_recon",
        description="Passive web scan search results and page metadata.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://urlscan.io/docs/api/",
        license="URLScan API terms",
        verification="template",
        target_kinds=("domain", "url"),
        operations={
            "search": OperationSpec(
                name="search",
                description="Search existing URLScan results for a domain or URL.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("url", "ip", "web_application"),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        query = (
            f"page.url:{ctx.normalized_target}"
            if ctx.scope_decision.target_kind == "url"
            else f"domain:{ctx.normalized_target}"
        )
        headers = {}
        if self.credential("urlscan_api_key"):
            headers["api-key"] = self.credential("urlscan_api_key") or ""
        size = max(1, min(int(ctx.params.get("size") or 100), 100))
        response = await self.http.request(
            "GET",
            "https://urlscan.io/api/v1/search/",
            params={"q": query, "size": size},
            headers=headers,
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected URLScan response"])
        items = []
        for result in payload.get("results") or []:
            if not isinstance(result, dict):
                continue
            page = result.get("page") or {}
            task = result.get("task") or {}
            url = page.get("url") or task.get("url")
            if url:
                items.append(
                    ctx.item(
                        "web_application",
                        str(url),
                        "urlscan",
                        attributes={
                            "domain": page.get("domain"),
                            "title": page.get("title"),
                            "server": page.get("server"),
                            "status": page.get("status"),
                            "scan_time": task.get("time"),
                            "scan_id": task.get("uuid"),
                            "tags": task.get("tags"),
                        },
                    )
                )
            if page.get("ip"):
                items.append(
                    ctx.item(
                        "ip",
                        str(page["ip"]),
                        "urlscan",
                        attributes={"asn": page.get("asn"), "asnname": page.get("asnname"), "country": page.get("country")},
                    )
                )
        return AdapterOutput(items=items, metadata={"total": payload.get("total")})


class SecurityTrailsAdapter(HttpAdapter):
    spec = ToolSpec(
        key="securitytrails",
        name="SecurityTrails",
        module="passive_recon",
        description="Subdomain and historical DNS intelligence via SecurityTrails.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("securitytrails_api_key",),
        docs_url="https://docs.securitytrails.com/",
        license="Commercial API terms",
        verification="template",
        target_kinds=("domain",),
        operations={
            "subdomain_discovery": OperationSpec(
                name="subdomain_discovery",
                description="List known subdomains.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain",),
                network=False,
            ),
            "dns_history": OperationSpec(
                name="dns_history",
                description="Historical DNS records for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("dns_record", "ip"),
                network=False,
            ),
            "domain_info": OperationSpec(
                name="domain_info",
                description="Current DNS records for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("dns_record", "ip"),
                network=False,
            ),
        },
    )

    @property
    def headers(self) -> dict[str, str]:
        return {"APIKEY": self.credential("securitytrails_api_key") or "", "Accept": "application/json"}

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        if ctx.operation == "subdomain_discovery":
            return await self._subdomains(ctx)
        if ctx.operation == "dns_history":
            return await self._history(ctx)
        return await self._domain_info(ctx)

    async def _subdomains(self, ctx: ExecutionContext) -> AdapterOutput:
        response = await self.http.request(
            "GET",
            f"https://api.securitytrails.com/v1/domain/{ctx.normalized_target}/subdomains",
            headers=self.headers,
            params={"children_only": "false", "include_inactive": "true"},
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected SecurityTrails response"])
        items = [
            ctx.item("subdomain", f"{sub}.{ctx.normalized_target}", "securitytrails")
            for sub in payload.get("subdomains") or []
            if sub
        ]
        return AdapterOutput(items=items)

    async def _history(self, ctx: ExecutionContext) -> AdapterOutput:
        record_type = str(ctx.params.get("record_type") or "a").lower()
        if record_type not in {"a", "aaaa", "mx", "ns", "txt", "soa", "cname"}:
            return AdapterOutput(errors=[f"unsupported DNS record type: {record_type}"])
        response = await self.http.request(
            "GET",
            f"https://api.securitytrails.com/v1/history/{ctx.normalized_target}/dns/{record_type}",
            headers=self.headers,
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected SecurityTrails response"])
        items = []
        for record in payload.get("records") or []:
            first_seen = parse_datetime(record.get("first_seen"))
            last_seen = parse_datetime(record.get("last_seen"))
            for value in record.get("values") or []:
                if not isinstance(value, dict):
                    continue
                if value.get("ip"):
                    items.append(
                        ctx.item(
                            "ip",
                            str(value["ip"]),
                            "securitytrails",
                            first_seen=first_seen,
                            last_seen=last_seen,
                            attributes={"record_type": record_type.upper(), "name": ctx.normalized_target},
                        )
                    )
                elif value.get("value"):
                    items.append(
                        ctx.item(
                            "dns_record",
                            str(value["value"]),
                            "securitytrails",
                            first_seen=first_seen,
                            last_seen=last_seen,
                            attributes={"record_type": record_type.upper(), "name": ctx.normalized_target},
                        )
                    )
        return AdapterOutput(items=items)

    async def _domain_info(self, ctx: ExecutionContext) -> AdapterOutput:
        response = await self.http.request(
            "GET",
            f"https://api.securitytrails.com/v1/domain/{ctx.normalized_target}",
            headers=self.headers,
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected SecurityTrails response"])
        items = []
        current = payload.get("current_dns") or {}
        for record_type, entry in current.items():
            for value in (entry or {}).get("values") or []:
                if not isinstance(value, dict):
                    continue
                if value.get("ip"):
                    items.append(
                        ctx.item(
                            "ip",
                            str(value["ip"]),
                            "securitytrails",
                            attributes={"record_type": record_type.upper(), "name": ctx.normalized_target},
                        )
                    )
                elif value.get("value"):
                    items.append(
                        ctx.item(
                            "dns_record",
                            str(value["value"]),
                            "securitytrails",
                            attributes={"record_type": record_type.upper(), "name": ctx.normalized_target},
                        )
                    )
        return AdapterOutput(items=items, metadata={"hostname": payload.get("hostname")})


class OtxAdapter(HttpAdapter):
    spec = ToolSpec(
        key="alienvault_otx",
        name="AlienVault OTX",
        module="passive_recon",
        description="Passive DNS and threat intelligence from AlienVault OTX.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://otx.alienvault.com/api",
        license="OTX API terms",
        verification="template",
        target_kinds=("domain",),
        operations={
            "passive_dns": OperationSpec(
                name="passive_dns",
                description="Passive DNS records for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain", "ip", "dns_record"),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        headers = {}
        if self.credential("alienvault_otx_api_key"):
            headers["X-OTX-API-KEY"] = self.credential("alienvault_otx_api_key") or ""
        items = []
        errors: list[str] = []
        page = 1
        max_pages = max(1, min(int(ctx.params.get("max_pages") or 2), 5))
        while page <= max_pages:
            response = await self.http.request(
                "GET",
                f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.normalized_target}/passive_dns",
                params={"page": page},
                headers=headers,
                expected_status=(200,),
            )
            payload, page_errors = parse_json_document(response.text)
            if not isinstance(payload, dict):
                errors.extend(page_errors or ["unexpected OTX response"])
                break
            for record in payload.get("passive_dns") or []:
                if not isinstance(record, dict):
                    continue
                hostname = record.get("hostname")
                address = record.get("address")
                first_seen = parse_datetime(record.get("first"))
                last_seen = parse_datetime(record.get("last"))
                if hostname:
                    items.append(
                        ctx.item(
                            "subdomain",
                            str(hostname).lower(),
                            "alienvault_otx",
                            first_seen=first_seen,
                            last_seen=last_seen,
                            attributes={"record_type": record.get("record_type")},
                        )
                    )
                if address:
                    items.append(
                        ctx.item(
                            "ip",
                            str(address),
                            "alienvault_otx",
                            first_seen=first_seen,
                            last_seen=last_seen,
                            attributes={"resolved_from": [hostname] if hostname else []},
                        )
                    )
            if not payload.get("has_next"):
                break
            page += 1
        return AdapterOutput(items=items, errors=errors)


class GreyNoiseAdapter(HttpAdapter):
    spec = ToolSpec(
        key="greynoise",
        name="GreyNoise",
        module="passive_recon",
        description="IP noise and classification context from GreyNoise Community API.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://docs.greynoise.io/",
        license="GreyNoise API terms",
        verification="template",
        target_kinds=("ip",),
        operations={
            "ip_context": OperationSpec(
                name="ip_context",
                description="Classification and scan-noise context for an IP.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("ip_reputation", "cve"),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        headers = {}
        if self.credential("greynoise_api_key"):
            headers["key"] = self.credential("greynoise_api_key") or ""
        response = await self.http.request(
            "GET",
            f"https://api.greynoise.io/v3/community/{ctx.normalized_target}",
            headers=headers,
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"not_found": True})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected GreyNoise response"])
        items = [
            ctx.item(
                "ip_reputation",
                ctx.normalized_target,
                "greynoise",
                attributes={
                    "classification": payload.get("classification"),
                    "noise": payload.get("noise"),
                    "riot": payload.get("riot"),
                    "name": payload.get("name"),
                    "link": payload.get("link"),
                    "last_seen": payload.get("last_seen"),
                    "first_seen": payload.get("first_seen"),
                    "vpn": payload.get("vpn"),
                    "tor": payload.get("tor"),
                },
            )
        ]
        for cve in payload.get("cve") or []:
            items.append(ctx.item("cve", str(cve).upper(), "greynoise"))
        return AdapterOutput(items=items)


class HibpAdapter(HttpAdapter):
    spec = ToolSpec(
        key="hibp",
        name="Have I Been Pwned",
        module="passive_recon",
        description="Breach exposure lookup for an email address (requires API key).",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("hibp_api_key",),
        docs_url="https://haveibeenpwned.com/API/v3",
        license="HIBP API terms",
        verification="template",
        target_kinds=("email",),
        operations={
            "breach_lookup": OperationSpec(
                name="breach_lookup",
                description="List breaches associated with an email address.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("breach",),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        response = await self.http.request(
            "GET",
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{ctx.normalized_target}",
            params={"truncateResponse": "false"},
            headers={"hibp-api-key": self.credential("hibp_api_key") or ""},
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"breach_count": 0})
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, list):
            return AdapterOutput(errors=errors or ["unexpected HIBP response"])
        items = []
        for breach in payload:
            if not isinstance(breach, dict):
                continue
            items.append(
                ctx.item(
                    "breach",
                    str(breach.get("Name") or "unknown"),
                    "hibp",
                    attributes={
                        "title": breach.get("Title"),
                        "domain": breach.get("Domain"),
                        "breach_date": breach.get("BreachDate"),
                        "added_date": breach.get("AddedDate"),
                        "pwn_count": breach.get("PwnCount"),
                        "data_classes": breach.get("DataClasses"),
                        "is_verified": breach.get("IsVerified"),
                        "is_sensitive": breach.get("IsSensitive"),
                    },
                )
            )
        return AdapterOutput(items=items, metadata={"breach_count": len(items)})


class GithubCodeAdapter(HttpAdapter):
    spec = ToolSpec(
        key="github",
        name="GitHub Code Search",
        module="passive_recon",
        description="Public repository code search via the GitHub REST API (requires token).",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("github_token",),
        docs_url="https://docs.github.com/en/rest/search/search",
        license="GitHub API terms",
        verification="template",
        target_kinds=("domain", "other"),
        operations={
            "code_search": OperationSpec(
                name="code_search",
                description="Search public code references; does not download repository contents.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("code_reference", "repository"),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        query = str(ctx.params.get("query") or ctx.normalized_target)
        size = max(1, min(int(ctx.params.get("size") or 50), 100))
        response = await self.http.request(
            "GET",
            "https://api.github.com/search/code",
            params={"q": query, "per_page": size},
            headers={
                "Authorization": f"Bearer {self.credential('github_token')}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected GitHub response"])
        items = []
        for entry in payload.get("items") or []:
            if not isinstance(entry, dict):
                continue
            repo = entry.get("repository") or {}
            items.append(
                ctx.item(
                    "code_reference",
                    str(entry.get("html_url") or ""),
                    "github",
                    attributes={
                        "repository": repo.get("full_name"),
                        "path": entry.get("path"),
                        "sha": entry.get("sha"),
                        "score": entry.get("score"),
                    },
                )
            )
            if repo.get("html_url"):
                items.append(
                    ctx.item(
                        "repository",
                        str(repo["html_url"]),
                        "github",
                        attributes={"full_name": repo.get("full_name"), "private": repo.get("private")},
                    )
                )
        return AdapterOutput(items=items, metadata={"total_count": payload.get("total_count"), "query": query})


class CommonCrawlAdapter(HttpAdapter):
    spec = ToolSpec(
        key="commoncrawl",
        name="Common Crawl",
        module="passive_recon",
        description="Historical URL discovery from the Common Crawl index.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://commoncrawl.org/",
        license="Common Crawl terms",
        verification="template",
        target_kinds=("domain",),
        operations={
            "historical_urls": OperationSpec(
                name="historical_urls",
                description="Query the latest Common Crawl index for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("url",),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        info_response = await self.http.request(
            "GET", "https://index.commoncrawl.org/collinfo.json", expected_status=(200,)
        )
        collections, errors = parse_json_document(info_response.text)
        if not isinstance(collections, list) or not collections:
            return AdapterOutput(errors=errors or ["Common Crawl collection list unavailable"])
        cdx_api = collections[0].get("cdx-api")
        if not cdx_api:
            return AdapterOutput(errors=["Common Crawl collection has no cdx-api endpoint"])
        limit = max(1, min(int(ctx.params.get("limit") or 500), 5000))
        response = await self.http.request(
            "GET",
            cdx_api,
            params={
                "url": f"*.{ctx.normalized_target}",
                "output": "json",
                "fl": "timestamp,original,statuscode,mimetype,digest",
                "collapse": "urlkey",
                "limit": limit,
            },
            expected_status=(200, 404),
        )
        if response.status_code == 404:
            return AdapterOutput(metadata={"collection": collections[0].get("id")})
        records, parse_errors = parse_json_lines(response.text)
        items = []
        for record in records:
            url = record.get("url") or record.get("original")
            if not url:
                continue
            items.append(
                ctx.item(
                    "url",
                    str(url),
                    "commoncrawl",
                    attributes={
                        "timestamp": record.get("timestamp"),
                        "status": record.get("status"),
                        "mime": record.get("mime"),
                        "digest": record.get("digest"),
                    },
                )
            )
        return AdapterOutput(
            items=items,
            errors=parse_errors,
            metadata={"collection": collections[0].get("id")},
        )


class FofaAdapter(HttpAdapter):
    spec = ToolSpec(
        key="fofa",
        name="FOFA",
        module="passive_recon",
        description="Internet asset search via the FOFA API (email + key required).",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("fofa_api_key",),
        docs_url="https://fofa.info/api",
        license="FOFA API terms",
        verification="template",
        target_kinds=("domain",),
        operations={
            "host_search": OperationSpec(
                name="host_search",
                description="Search FOFA assets for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("web_application", "ip", "port", "http_server"),
                network=False,
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        if not self.settings.fofa_email:
            errors.append("missing configuration: FOFA_EMAIL")
        return errors

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        query = f'domain="{ctx.normalized_target}"'
        encoded = base64.b64encode(query.encode()).decode()
        fields = "host,ip,port,title,server,domain"
        response = await self.http.request(
            "GET",
            "https://fofa.info/api/v1/search/all",
            params={
                "email": self.settings.fofa_email,
                "key": self.credential("fofa_api_key") or "",
                "qbase64": encoded,
                "size": max(1, min(int(ctx.params.get("size") or 100), 1000)),
                "fields": fields,
            },
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected FOFA response"])
        if payload.get("error"):
            return AdapterOutput(errors=[f"FOFA error: {payload.get('errmsg') or 'unknown'}"])
        columns = fields.split(",")
        items = []
        for row in payload.get("results") or []:
            record = dict(zip(columns, row, strict=False))
            host = record.get("host")
            if host:
                items.append(
                    ctx.item(
                        "web_application",
                        str(host),
                        "fofa",
                        attributes={"title": record.get("title"), "domain": record.get("domain")},
                    )
                )
            if record.get("ip"):
                items.append(ctx.item("ip", str(record["ip"]), "fofa"))
            if record.get("port") and record.get("ip"):
                items.append(
                    ctx.item(
                        "port",
                        f"{record['ip']}:{record['port']}",
                        "fofa",
                        attributes={"host": record.get("ip"), "port": safe_int(record.get("port"))},
                    )
                )
            if record.get("server"):
                items.append(ctx.item("http_server", str(record["server"]), "fofa"))
        return AdapterOutput(items=items, metadata={"query": query})


class ZoomEyeAdapter(HttpAdapter):
    spec = ToolSpec(
        key="zoomeye",
        name="ZoomEye",
        module="passive_recon",
        description="Internet asset search via the ZoomEye API.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("zoomeye_api_key",),
        docs_url="https://www.zoomeye.org/doc",
        license="ZoomEye API terms",
        verification="template",
        target_kinds=("domain", "ip"),
        operations={
            "host_search": OperationSpec(
                name="host_search",
                description="Search ZoomEye hosts for a domain or IP.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("ip", "port", "service", "technology"),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        query = (
            f"ip:{ctx.normalized_target}"
            if ctx.scope_decision.target_kind == "ip"
            else f"site:{ctx.normalized_target}"
        )
        response = await self.http.request(
            "GET",
            "https://api.zoomeye.org/host/search",
            params={"query": query, "page": 1, "pagesize": max(1, min(int(ctx.params.get("size") or 100), 100))},
            headers={"API-KEY": self.credential("zoomeye_api_key") or ""},
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected ZoomEye response"])
        items = []
        for match in payload.get("matches") or []:
            if not isinstance(match, dict):
                continue
            ip = match.get("ip")
            portinfo = match.get("portinfo") or {}
            port = portinfo.get("port")
            if ip:
                items.append(ctx.item("ip", str(ip), "zoomeye"))
            for domain in match.get("domains") or []:
                items.append(ctx.item("subdomain", str(domain).lower(), "zoomeye"))
            if ip and port:
                items.append(
                    ctx.item(
                        "port",
                        f"{ip}:{port}",
                        "zoomeye",
                        attributes={"host": ip, "port": port},
                    )
                )
                service = portinfo.get("service") or portinfo.get("app")
                if service:
                    items.append(
                        ctx.item(
                            "service",
                            f"{service} on {ip}:{port}",
                            "zoomeye",
                            attributes={
                                "host": ip,
                                "port": port,
                                "name": service,
                                "product": portinfo.get("product"),
                                "version": portinfo.get("version"),
                            },
                        )
                    )
        return AdapterOutput(items=items, metadata={"total": payload.get("total")})


class WaybackCdxAdapter(HttpAdapter):
    spec = ToolSpec(
        key="wayback",
        name="Wayback Machine CDX",
        module="passive_recon",
        description="Historical URL discovery via the Wayback Machine CDX API.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        docs_url="https://archive.org/developers/wayback-cdx-server.html",
        license="Internet Archive terms",
        verification="template",
        target_kinds=("domain",),
        operations={
            "historical_urls": OperationSpec(
                name="historical_urls",
                description="List archived URLs for a domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("url",),
                network=False,
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        limit = max(1, min(int(ctx.params.get("limit") or 500), 5000))
        response = await self.http.request(
            "GET",
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{ctx.normalized_target}",
                "output": "json",
                "fl": "timestamp,original,statuscode,mimetype,digest",
                "collapse": "urlkey",
                "limit": limit,
            },
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        if not isinstance(payload, list):
            return AdapterOutput(errors=errors or ["unexpected Wayback CDX response"])
        if not payload:
            return AdapterOutput(metadata={"archived_urls": 0})
        header = payload[0] if isinstance(payload[0], list) else []
        items = []
        for row in payload[1:]:
            record = dict(zip(header, row, strict=False)) if header else {}
            url = record.get("original")
            if not url:
                continue
            items.append(
                ctx.item(
                    "url",
                    str(url),
                    "wayback",
                    attributes={
                        "timestamp": record.get("timestamp"),
                        "status": record.get("statuscode"),
                        "mime": record.get("mimetype"),
                        "digest": record.get("digest"),
                    },
                )
            )
        return AdapterOutput(items=items, metadata={"archived_urls": len(items)})
