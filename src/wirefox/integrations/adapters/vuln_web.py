"""Web crawling, content discovery and vulnerability scanning adapters."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import (
    CONTENT_DISCOVERY,
    HTTP_PROBE,
    TLS_ASSESSMENT,
    VULN_SCAN,
    WEB_CRAWL,
)
from wirefox.integrations.adapters._util import (
    bounded_int,
    parse_json_document,
    parse_json_lines,
    safe_float,
    safe_int,
    validate_cli_token,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_WPSCAN_ENUM_MODES = frozenset({"vp", "ap", "p", "vt", "at", "t", "tt", "cb", "dbe", "u", "m"})


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


class KatanaAdapter(CLIAdapter):
    spec = ToolSpec(
        key="katana",
        name="Katana",
        module="web",
        description="Crawl web applications and collect endpoints, forms and technologies.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="katana",
        version_args=("-version",),
        install_hint="go install github.com/projectdiscovery/katana/cmd/katana@latest",
        docs_url="https://github.com/projectdiscovery/katana",
        license="MIT",
        verification="template",
        target_kinds=("url", "domain"),
        operations={
            "crawl": OperationSpec(
                name="crawl",
                description="Crawl a web application to the configured depth.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("endpoint", "url", "technology", "web_application"),
                timeout_seconds=900,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        argv = [
            self.binary_path or "katana",
            "-u",
            ctx.normalized_target,
            "-jsonl",
            "-silent",
            "-no-color",
            "-d",
            str(max(1, min(int(params.get("depth") or 2), 5))),
            "-rl",
            str(max(1, min(int(params.get("rate_limit") or 50), 5000))),
            "-c",
            str(max(1, min(int(params.get("concurrency") or 10), 100))),
            "-timeout",
            str(max(1, min(int(params.get("request_timeout") or 10), 120))),
        ]
        if params.get("js_crawl", True):
            argv.append("-jc")
        if params.get("known_files", True):
            argv += ["-kf", "all"]
        if params.get("form_extraction", True):
            argv.append("-fx")
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records:
            request = record.get("request") or {}
            response = record.get("response") or {}
            endpoint = request.get("endpoint") or record.get("url")
            if not endpoint:
                continue
            method = request.get("method") or "GET"
            items.append(
                ctx.item(
                    "endpoint",
                    str(endpoint),
                    "katana",
                    attributes={
                        "method": method,
                        "status_code": response.get("status_code"),
                        "content_type": (response.get("headers") or {}).get("content-type"),
                        "tag": request.get("tag"),
                    },
                )
            )
            for tech in response.get("technologies") or []:
                items.append(ctx.item("technology", str(tech), "katana", attributes={"url": endpoint}))
        return AdapterOutput(items=items, errors=errors)


class WhatWebAdapter(CLIAdapter):
    spec = ToolSpec(
        key="whatweb",
        name="WhatWeb",
        module="web",
        description="Fingerprint web technologies, servers and embedded devices.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="whatweb",
        version_args=("--version",),
        install_hint="apt install whatweb  # or gem install whatweb",
        docs_url="https://github.com/urbanadventurer/WhatWeb",
        license="GPL-2.0",
        verification="template",
        target_kinds=("url", "domain"),
        operations={
            "fingerprint": OperationSpec(
                name="fingerprint",
                description="Fingerprint a web application.",
                method=HTTP_PROBE,
                safety=SafetyClass.ACTIVE,
                result_types=("technology", "http_server", "web_application"),
                timeout_seconds=300,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "whatweb",
            "--log-json",
            str(ctx.workdir / "whatweb.json"),
            "--no-errors",
            "--color=never",
            "--max-threads",
            str(max(1, min(int(ctx.params.get("threads") or 5), 50))),
            ctx.normalized_target,
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "whatweb.json"
        if not path.exists():
            return AdapterOutput(errors=["whatweb did not produce its JSON log"])
        records, errors = parse_json_lines(path.read_text(encoding="utf-8", errors="replace"))
        items = []
        for record in records:
            target = record.get("target") or ctx.normalized_target
            items.append(ctx.item("web_application", str(target), "whatweb"))
            for plugin, value in (record.get("plugins") or {}).items():
                attributes: dict[str, Any] = {"url": target, "plugin": plugin}
                if isinstance(value, dict):
                    attributes.update({k: v for k, v in value.items() if k in {"version", "string", "account", "model"}})
                items.append(ctx.item("technology", str(plugin), "whatweb", attributes=attributes))
                if plugin.lower() in {"apache", "nginx", "iis", "lighttpd", "caddy"}:
                    version = value.get("version") if isinstance(value, dict) else None
                    items.append(
                        ctx.item(
                            "http_server",
                            f"{plugin}/{version}" if version else str(plugin),
                            "whatweb",
                            attributes={"url": target},
                        )
                    )
        return AdapterOutput(items=items, errors=errors)


class Wafw00fAdapter(CLIAdapter):
    spec = ToolSpec(
        key="wafw00f",
        name="Wafw00f",
        module="web",
        description="Identify web application firewalls and their vendors.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="wafw00f",
        version_args=("--version",),
        install_hint="pipx install wafw00f",
        docs_url="https://github.com/EnableSecurity/wafw00f",
        license="BSD-3-Clause",
        verification="template",
        target_kinds=("url", "domain"),
        operations={
            "waf_detect": OperationSpec(
                name="waf_detect",
                description="Detect WAF presence and vendor.",
                method=HTTP_PROBE,
                safety=SafetyClass.ACTIVE,
                result_types=("waf",),
                timeout_seconds=180,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "wafw00f",
            ctx.normalized_target,
            "-f",
            "json",
            "-o",
            str(ctx.workdir / "wafw00f.json"),
            "-noambig",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "wafw00f.json"
        if not path.exists():
            return AdapterOutput(errors=["wafw00f did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, list):
            return AdapterOutput(errors=errors or ["unexpected wafw00f JSON shape"])
        items = []
        for record in payload:
            if not isinstance(record, dict) or not record.get("detected"):
                continue
            items.append(
                ctx.item(
                    "waf",
                    str(record.get("firewall") or "unknown"),
                    "wafw00f",
                    attributes={
                        "url": record.get("url"),
                        "manufacturer": record.get("manufacturer"),
                        "code": record.get("code"),
                    },
                )
            )
        return AdapterOutput(items=items)


class FfufAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="ffuf",
        name="ffuf",
        module="web",
        description="Content and parameter discovery with a bounded wordlist.",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="ffuf",
        version_args=("-V",),
        install_hint="go install github.com/ffuf/ffuf/v2@latest",
        docs_url="https://github.com/ffuf/ffuf",
        license="MIT",
        verification="template",
        target_kinds=("url", "domain"),
        operations={
            "directory_fuzz": OperationSpec(
                name="directory_fuzz",
                description="Discover paths and files using a wordlist.",
                method=CONTENT_DISCOVERY,
                safety=SafetyClass.INTRUSIVE,
                result_types=("endpoint", "http_status"),
                requires_approval=True,
                timeout_seconds=1800,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        target = ctx.normalized_target
        if "FUZZ" not in target:
            target = target.rstrip("/") + "/FUZZ"
        wordlist = ctx.params.get("wordlist")
        if wordlist:
            path = validated_local_path(wordlist, require_file=True)
            if path.stat().st_size > 20 * 1024 * 1024:
                raise InputValidationError("wordlist exceeds the 20 MiB limit")
        else:
            path = Path(__file__).resolve().parents[2] / "data" / "wordlists" / "common.txt"
            if not path.is_file():
                raise InputValidationError("bundled wordlist is missing; provide `wordlist`")
        rate_limit = bounded_int(ctx.params.get("rate_limit"), "rate_limit", default=20, minimum=1, maximum=1000)
        threads = bounded_int(ctx.params.get("threads"), "threads", default=10, minimum=1, maximum=100)
        req_timeout = bounded_int(
            ctx.params.get("request_timeout"), "request_timeout", default=10, minimum=1, maximum=60
        )
        match_codes = validate_cli_token(
            ctx.params.get("match_codes") or "200,204,301,302,307,401,403,405",
            "match_codes",
            pattern=re.compile(r"[0-9][0-9,]{0,59}"),
            max_length=60,
        )
        argv = [
            self.binary_path or "ffuf",
            "-u",
            target,
            "-w",
            str(path),
            "-of",
            "json",
            "-o",
            str(ctx.workdir / "ffuf.json"),
            "-rate",
            str(rate_limit),
            "-t",
            str(threads),
            "-timeout",
            str(req_timeout),
            "-mc",
            match_codes,
            "-noninteractive",
            "-s",
        ]
        if ctx.params.get("extensions"):
            extensions = validate_cli_token(
                ctx.params["extensions"],
                "extensions",
                pattern=re.compile(r"[A-Za-z0-9._][A-Za-z0-9,._-]{0,99}"),
                max_length=100,
            )
            argv += ["-e", extensions]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "ffuf.json"
        if not path.exists():
            return AdapterOutput(errors=["ffuf did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected ffuf JSON shape"])
        items = []
        for result in payload.get("results") or []:
            if not isinstance(result, dict) or not result.get("url"):
                continue
            url = str(result["url"])
            items.append(
                ctx.item(
                    "endpoint",
                    url,
                    "ffuf",
                    attributes={
                        "status_code": result.get("status"),
                        "length": result.get("length"),
                        "words": result.get("words"),
                        "lines": result.get("lines"),
                        "content_type": result.get("content-type"),
                        "redirect_location": result.get("redirectlocation"),
                        "input": result.get("input"),
                    },
                )
            )
            if result.get("status") is not None:
                items.append(
                    ctx.item("http_status", str(result["status"]), "ffuf", attributes={"url": url})
                )
        return AdapterOutput(items=items, errors=errors)


class NucleiAdapter(CLIAdapter):
    spec = ToolSpec(
        key="nuclei",
        name="Nuclei",
        module="vulnerability",
        description="Template-based vulnerability scanning with ProjectDiscovery Nuclei.",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="nuclei",
        version_args=("-version",),
        install_hint="go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        docs_url="https://docs.projectdiscovery.io/tools/nuclei/overview",
        license="MIT",
        verification="template",
        target_kinds=("url", "domain", "ip"),
        operations={
            "vulnerability_scan": OperationSpec(
                name="vulnerability_scan",
                description="Run non-OOB Nuclei templates against an authorized target.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("finding", "endpoint", "cve", "technology"),
                requires_approval=True,
                timeout_seconds=3600,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        argv = [
            self.binary_path or "nuclei",
            "-u",
            ctx.normalized_target,
            "-jsonl",
            "-silent",
            "-no-color",
            "-no-interactsh",
            "-rl",
            str(max(1, min(int(params.get("rate_limit") or 50), 1000))),
            "-c",
            str(max(1, min(int(params.get("concurrency") or 10), 50))),
            "-timeout",
            str(max(1, min(int(params.get("request_timeout") or 10), 60))),
            "-retries",
            "1",
        ]
        if params.get("severities"):
            severities = validate_cli_token(
                str(params["severities"]).lower(),
                "severities",
                pattern=re.compile(r"[a-z][a-z,]*"),
                max_length=80,
            )
            argv += ["-severity", severities]
        if params.get("tags"):
            tags = validate_cli_token(
                params["tags"],
                "tags",
                pattern=re.compile(r"[A-Za-z0-9_][A-Za-z0-9,._-]*"),
                max_length=200,
            )
            argv += ["-tags", tags]
        if params.get("templates"):
            templates = validate_cli_token(
                params["templates"],
                "templates",
                pattern=re.compile(r"[A-Za-z0-9._][A-Za-z0-9,._/-]*"),
                max_length=200,
            )
            if ".." in templates or templates.startswith(("/", "\\")):
                raise InputValidationError("Nuclei template identifier must be relative without '..'")
            argv += ["-t", templates]
        if params.get("headers"):
            headers = validate_cli_token(params["headers"], "headers", max_length=500)
            if ":" not in headers or not headers.split(":", 1)[0].strip():
                raise InputValidationError("header value must follow 'Name: value' format")
            argv += ["-H", headers]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        findings = []
        for record in records:
            info = record.get("info") or {}
            classification = info.get("classification") or {}
            matched_at = record.get("matched-at") or record.get("url") or record.get("host")
            template_id = record.get("template-id") or record.get("templateID") or "unknown-template"
            name = info.get("name") or template_id
            cves = classification.get("cve-id") or []
            if isinstance(cves, str):
                cves = [cves]
            cves = sorted({str(cve).upper() for cve in cves if cve})
            cwes = classification.get("cwe-id") or []
            if isinstance(cwes, str):
                cwes = [cwes]
            score = safe_float(classification.get("cvss-score"))
            severity = normalize_severity(info.get("severity"))
            items.append(
                ctx.item(
                    "finding",
                    f"{name} at {matched_at}",
                    "nuclei",
                    attributes={
                        "template_id": template_id,
                        "severity": severity.value,
                        "matched_at": matched_at,
                        "matcher": record.get("matcher-name"),
                        "tags": info.get("tags"),
                        "type": record.get("type"),
                    },
                )
            )
            for cve in cves:
                items.append(ctx.item("cve", cve, "nuclei", attributes={"template_id": template_id}))
            findings.append(
                ctx.finding(
                    title=f"Nuclei: {name}",
                    severity=severity,
                    description=str(info.get("description") or "")[:4000],
                    endpoint=str(matched_at) if matched_at else None,
                    cve_ids=cves,
                    cwe_ids=[str(cwe) for cwe in cwes if cwe],
                    cvss_score=score,
                    cvss_vector=classification.get("cvss-metrics"),
                    remediation=str(info.get("remediation") or "") or None,
                    attributes={
                        "template_id": template_id,
                        "matcher_name": record.get("matcher-name"),
                        "tags": info.get("tags"),
                        "extracted_results": record.get("extracted-results"),
                        "reference": info.get("reference"),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class NiktoAdapter(CLIAdapter):
    spec = ToolSpec(
        key="nikto",
        name="Nikto",
        module="vulnerability",
        description="Web server misconfiguration and known-file scanner (noisy, approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="nikto",
        version_args=("-Version",),
        install_hint="apt install nikto  # or clone the Nikto repository",
        docs_url="https://github.com/sullo/nikto",
        license="GPL-2.0",
        verification="template",
        target_kinds=("url", "domain"),
        operations={
            "web_server_scan": OperationSpec(
                name="web_server_scan",
                description="Check for common web server issues and exposed files.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("finding", "endpoint"),
                requires_approval=True,
                timeout_seconds=1800,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "nikto",
            "-h",
            ctx.normalized_target,
            "-Format",
            "json",
            "-output",
            str(ctx.workdir / "nikto.json"),
            "-nointeractive",
            "-ask",
            "no",
            "-maxtime",
            f"{max(60, min(int(ctx.params.get('max_time') or 600), 3600))}s",
            "-Tuning",
            "123bde",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "nikto.json"
        if not path.exists():
            return AdapterOutput(errors=["nikto did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        records = payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else []
        items = []
        findings = []
        for record in records:
            if not isinstance(record, dict):
                continue
            host = record.get("host") or ctx.normalized_target
            for vuln in record.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                message = str(vuln.get("msg") or "Nikto finding")[:4000]
                url = vuln.get("url") or host
                items.append(
                    ctx.item(
                        "finding",
                        f"{message} ({url})",
                        "nikto",
                        attributes={
                            "id": vuln.get("id"),
                            "method": vuln.get("method"),
                            "osvdb": vuln.get("osvdb"),
                            "url": url,
                        },
                    )
                )
                findings.append(
                    ctx.finding(
                        title=f"Nikto: {message[:180]}",
                        severity="unknown",
                        description=message,
                        endpoint=str(url),
                        attributes={
                            "nikto_id": vuln.get("id"),
                            "osvdb": vuln.get("osvdb"),
                            "method": vuln.get("method"),
                        },
                    )
                )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class WpscanAdapter(CLIAdapter):
    spec = ToolSpec(
        key="wpscan",
        name="WPScan",
        module="vulnerability",
        description="WordPress enumeration and vulnerability lookup (no credential attacks).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="wpscan",
        version_args=("--version",),
        install_hint="gem install wpscan  # or use the official Docker image",
        docs_url="https://github.com/wpscanteam/wpscan",
        license="Non-commercial license",
        verification="template",
        target_kinds=("url", "domain"),
        operations={
            "wordpress_scan": OperationSpec(
                name="wordpress_scan",
                description="Enumerate WordPress version, plugins, themes and users; no password attacks.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("technology", "finding", "user", "cve"),
                requires_approval=True,
                timeout_seconds=1800,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        max_time = bounded_int(ctx.params.get("max_time"), "max_time", default=600, minimum=60, maximum=3600)
        enum_raw = str(ctx.params.get("enumerate") or "vp,vt,u").lower()
        enum_tokens = [tok.strip() for tok in enum_raw.split(",") if tok.strip()]
        if not enum_tokens or any(tok not in _WPSCAN_ENUM_MODES for tok in enum_tokens):
            raise InputValidationError(f"unsupported WPScan enumerate mode: {enum_raw!r}")
        return [
            self.binary_path or "wpscan",
            "--url",
            ctx.normalized_target,
            "--format",
            "json",
            "--output",
            str(ctx.workdir / "wpscan.json"),
            "--no-banner",
            "--random-user-agent",
            "--disable-tls-checks",
            "--max-scan-duration",
            str(max_time),
            "--enumerate",
            ",".join(enum_tokens),
            "--plugins-detection",
            "passive",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "wpscan.json"
        if not path.exists():
            return AdapterOutput(errors=["wpscan did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected wpscan JSON shape"])
        items = []
        findings = []
        version = payload.get("version") or {}
        if version.get("number"):
            items.append(
                ctx.item(
                    "technology",
                    f"WordPress {version['number']}",
                    "wpscan",
                    attributes={"status": version.get("status"), "release_date": version.get("release_date")},
                )
            )
            findings.extend(self._vulns(ctx, version.get("vulnerabilities") or [], "WordPress core", None))
        for kind in ("plugins", "themes"):
            for slug, data in (payload.get(kind) or {}).items():
                if not isinstance(data, dict):
                    continue
                version_info = data.get("version") or {}
                items.append(
                    ctx.item(
                        "technology",
                        f"{kind[:-1].title()}: {slug} {version_info.get('number') or ''}".strip(),
                        "wpscan",
                        attributes={"slug": slug, "version": version_info.get("number")},
                    )
                )
                findings.extend(self._vulns(ctx, data.get("vulnerabilities") or [], slug, version_info.get("number")))
        for user in (payload.get("users") or {}).values():
            if isinstance(user, dict) and user.get("slug"):
                items.append(ctx.item("user", str(user["slug"]), "wpscan"))
        return AdapterOutput(items=items, findings=findings, errors=errors)

    def _vulns(self, ctx: ExecutionContext, vulns: list[Any], component: str, version: str | None) -> list[Any]:
        findings = []
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            title = str(vuln.get("title") or "WordPress vulnerability")
            score = safe_float((vuln.get("cvss") or {}).get("score"))
            raw_refs = vuln.get("references")
            refs: dict[str, Any] = raw_refs if isinstance(raw_refs, dict) else {}
            raw_cves = vuln.get("cve") or refs.get("cve") or []
            if isinstance(raw_cves, str):
                raw_cves = [raw_cves]
            cves: list[str] = []
            for raw_cve in raw_cves:
                token = str(raw_cve or "").strip().upper()
                if not token:
                    continue
                if token.startswith("CVE-"):
                    cves.append(token)
                elif re.fullmatch(r"\d{4}-\d{4,7}", token):
                    cves.append(f"CVE-{token}")
            findings.append(
                ctx.finding(
                    title=f"WPScan: {component} - {title}",
                    severity=_severity_from_score(score),
                    description=str(vuln.get("description") or "")[:4000],
                    endpoint=ctx.normalized_target,
                    cve_ids=cves,
                    cvss_score=score,
                    cvss_vector=(vuln.get("cvss") or {}).get("vector"),
                    remediation=f"Update {component} to {vuln.get('fixed_in')}" if vuln.get("fixed_in") else None,
                    attributes={
                        "component": component,
                        "installed_version": version,
                        "fixed_in": vuln.get("fixed_in"),
                        "references": (vuln.get("references") or {}).get("url"),
                    },
                )
            )
        return findings


class TestsslAdapter(CLIAdapter):
    spec = ToolSpec(
        key="testssl",
        name="testssl.sh",
        module="web",
        description="TLS/SSL configuration assessment with testssl.sh.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="testssl.sh",
        binary_aliases=("testssl",),
        version_args=("--version",),
        health_return_codes=(0, 1),
        install_hint="apt install testssl.sh  # or clone drwetter/testssl.sh",
        docs_url="https://testssl.sh/",
        license="GPL-2.0",
        verification="template",
        target_kinds=("domain", "url"),
        operations={
            "tls_assessment": OperationSpec(
                name="tls_assessment",
                description="Assess protocols, ciphers, certificate and common TLS issues.",
                method=TLS_ASSESSMENT,
                safety=SafetyClass.ACTIVE,
                result_types=("tls_finding", "finding", "certificate", "cve"),
                timeout_seconds=900,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "testssl.sh",
            "--quiet",
            "--color",
            "0",
            "--jsonfile",
            str(ctx.workdir / "testssl.json"),
            "--severity",
            "LOW",
            ctx.normalized_target,
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "testssl.json"
        if not path.exists():
            return AdapterOutput(errors=["testssl.sh did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        records = payload if isinstance(payload, list) else []
        items = []
        findings = []
        for record in records:
            if not isinstance(record, dict):
                continue
            severity_text = str(record.get("severity") or "").upper()
            finding_text = str(record.get("finding") or "").strip()
            if not finding_text:
                continue
            cves = sorted({match.upper() for match in _CVE_RE.findall(finding_text)})
            cwes = re.findall(r"CWE-\d+", finding_text)
            items.append(
                ctx.item(
                    "tls_finding",
                    finding_text,
                    "testssl",
                    attributes={
                        "id": record.get("id"),
                        "severity": severity_text,
                        "cve": record.get("cve"),
                        "cwe": record.get("cwe"),
                        "hint": record.get("hint"),
                    },
                )
            )
            if severity_text in {"OK", "INFO", ""}:
                continue
            findings.append(
                ctx.finding(
                    title=f"TLS: {finding_text[:180]}",
                    severity=normalize_severity(severity_text),
                    description="; ".join(
                        part for part in [finding_text, str(record.get("hint") or "")] if part
                    )[:4000],
                    endpoint=ctx.normalized_target,
                    cve_ids=cves,
                    cwe_ids=cwes,
                    attributes={"testssl_id": record.get("id"), "severity": severity_text},
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class SslyzeAdapter(CLIAdapter):
    spec = ToolSpec(
        key="sslyze",
        name="SSLyze",
        module="web",
        description="Structured TLS/SSL configuration and certificate analysis via SSLyze JSON output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="sslyze",
        version_args=("--version",),
        install_hint="pipx install sslyze",
        docs_url="https://nabla-c0d3.github.io/sslyze/documentation/",
        license="LGPL-3.0",
        verification="fixture_tested",
        target_kinds=("domain", "url", "ip"),
        operations={
            "tls_assessment": OperationSpec(
                name="tls_assessment",
                description="Inspect TLS protocols, cipher suites, certificates and TLS vulnerabilities.",
                method=TLS_ASSESSMENT,
                safety=SafetyClass.ACTIVE,
                result_types=("tls_finding", "finding", "certificate"),
                timeout_seconds=600,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        target = ctx.normalized_target
        port = safe_int(ctx.params.get("port"))
        if target.startswith(("http://", "https://")):
            parts = urlsplit(target)
            host = parts.hostname or target
            port = port or parts.port or (443 if parts.scheme == "https" else 80)
        else:
            host = target
            port = port or 443
        if not 1 <= port <= 65535:
            raise InputValidationError("TLS target port out of range")
        return [
            self.binary_path or "sslyze",
            f"--json_out={ctx.workdir / 'sslyze.json'}",
            f"{host}:{port}",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "sslyze.json"
        if not report_path.exists():
            return AdapterOutput(errors=["sslyze did not produce sslyze.json"])
        payload, errors = parse_json_document(report_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected SSLyze JSON shape"])

        items = []
        findings = []
        deprecated = (
            ("ssl_2_0_cipher_suites", "SSL 2.0", "high"),
            ("ssl_3_0_cipher_suites", "SSL 3.0", "high"),
            ("tls_1_0_cipher_suites", "TLS 1.0", "medium"),
            ("tls_1_1_cipher_suites", "TLS 1.1", "low"),
        )
        for server_result in payload.get("server_scan_results") or []:
            if not isinstance(server_result, dict):
                continue
            loc = server_result.get("server_location") or {}
            host = f"{loc.get('hostname') or ctx.normalized_target}:{loc.get('port') or 443}"
            scan_res = server_result.get("scan_result") or {}

            cert_info = (scan_res.get("certificate_info") or {}).get("result") or {}
            for dep in cert_info.get("certificate_deployments") or []:
                chain = (dep or {}).get("received_certificate_chain") or []
                if chain and isinstance(chain[0], dict):
                    leaf = chain[0]
                    subject = str((leaf.get("subject") or {}).get("rfc4514_string") or host)
                    fp = leaf.get("fingerprint_sha256")
                    items.append(
                        ctx.item(
                            "certificate",
                            subject,
                            "sslyze",
                            attributes={
                                "fingerprint_sha256": fp,
                                "not_valid_after": leaf.get("not_valid_after"),
                                "not_valid_before": leaf.get("not_valid_before"),
                                "names": [loc.get("hostname")] if loc.get("hostname") else [],
                            },
                        )
                    )

            for key, label, sev in deprecated:
                suite_res = (scan_res.get(key) or {}).get("result") or {}
                accepted = suite_res.get("accepted_cipher_suites") or []
                if accepted:
                    items.append(
                        ctx.item(
                            "tls_finding",
                            f"{label} accepted on {host}",
                            "sslyze",
                            attributes={"protocol": label, "cipher_count": len(accepted)},
                        )
                    )
                    findings.append(
                        ctx.finding(
                            title=f"Deprecated TLS protocol supported: {label}",
                            severity=normalize_severity(sev),
                            description=f"{host} accepted {len(accepted)} cipher suite(s) over {label}.",
                            endpoint=host,
                            remediation=f"Disable {label} and allow only TLS 1.2+ with modern AEAD ciphers.",
                            attributes={"protocol": label, "cipher_count": len(accepted)},
                        )
                    )

            heartbleed = (scan_res.get("heartbleed") or {}).get("result") or {}
            if heartbleed.get("is_vulnerable_to_heartbleed"):
                findings.append(
                    ctx.finding(
                        title="OpenSSL Heartbleed vulnerability detected",
                        severity="critical",
                        description=f"{host} reported vulnerable to Heartbleed (CVE-2014-0160).",
                        endpoint=host,
                        cve_ids=["CVE-2014-0160"],
                    )
                )

            ccs = (scan_res.get("openssl_ccs_injection") or {}).get("result") or {}
            if ccs.get("is_vulnerable_to_ccs_injection"):
                findings.append(
                    ctx.finding(
                        title="OpenSSL CCS injection vulnerability detected",
                        severity="high",
                        description=f"{host} reported vulnerable to OpenSSL CCS injection (CVE-2014-0224).",
                        endpoint=host,
                        cve_ids=["CVE-2014-0224"],
                    )
                )

        return AdapterOutput(items=items, findings=findings, errors=errors)
