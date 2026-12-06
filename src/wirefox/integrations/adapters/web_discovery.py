"""Web content discovery, JS/API route mining, technology lookup and OOB polling adapters."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import ConfigurationError, InputValidationError
from wirefox.core.permissions import (
    CONTENT_DISCOVERY,
    DNS_RESOLUTION,
    INTRUSIVE_VALIDATION,
    PASSIVE_OSINT,
    TECH_DETECTION,
    WEB_CRAWL,
)
from wirefox.integrations.adapters._util import (
    bounded_int,
    extract_urls,
    filter_in_scope_domains,
    is_candidate_url_in_scope,
    parse_json_document,
    parse_json_flexible,
    parse_json_lines,
    safe_int,
    validate_cli_token,
    validate_service_url,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter, HttpAdapter
from wirefox.schemas.common import SafetyClass

_GOBUSTER_DIR_RE = re.compile(r"^(/\S+)\s+\(Status:\s*(\d{3})\)")
_GOBUSTER_DNS_RE = re.compile(r"Found:\s*([A-Za-z0-9._-]+)")
_SECRETFINDER_RE = re.compile(r"^([^:\r\n]{1,120})\s*->\s*(.+)$")


def _http_url(value: str) -> str:
    return value if value.startswith(("http://", "https://")) else f"https://{value}"


class DirsearchAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="dirsearch",
        name="Dirsearch",
        module="web",
        description="Web path and file discovery with JSON report output (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="dirsearch",
        version_args=("--version",),
        install_hint="pipx install dirsearch",
        docs_url="https://github.com/maurosoria/dirsearch",
        license="GPL-2.0",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "content_discovery": OperationSpec(
                name="content_discovery",
                description="Enumerate web directories and files with bounded threads and rate limit.",
                method=CONTENT_DISCOVERY,
                safety=SafetyClass.INTRUSIVE,
                result_types=("endpoint", "url"),
                requires_approval=True,
                timeout_seconds=1200,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        threads = bounded_int(params.get("threads"), "threads", default=10, minimum=1, maximum=25)
        max_rate = bounded_int(params.get("rate_limit"), "rate_limit", default=10, minimum=1, maximum=100)
        argv = [
            self.binary_path or "dirsearch",
            "-u",
            _http_url(ctx.normalized_target),
            "--format=json",
            "-o",
            str(ctx.workdir / "dirsearch.json"),
            "-t",
            str(threads),
            "--max-rate",
            str(max_rate),
            "-q",
        ]
        if params.get("wordlist"):
            argv += ["-w", str(validated_local_path(params["wordlist"], require_file=True))]
        if params.get("extensions"):
            exts = validate_cli_token(
                params["extensions"],
                "extensions",
                pattern=re.compile(r"[A-Za-z0-9._][A-Za-z0-9,._-]{0,199}"),
                max_length=200,
            )
            argv += ["-e", exts]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "dirsearch.json"
        if not report.exists():
            return AdapterOutput(errors=["dirsearch did not produce dirsearch.json"])
        payload, errors = parse_json_document(report.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected dirsearch JSON shape"])
        items = []
        results = payload.get("results") or []
        for entry in (results if isinstance(results, list) else [])[:5000]:
            if not isinstance(entry, dict):
                continue
            url = entry.get("url")
            if not url:
                continue
            items.append(
                ctx.item(
                    "endpoint",
                    str(url),
                    "dirsearch",
                    attributes={
                        "status": entry.get("status"),
                        "content_length": entry.get("content-length"),
                        "content_type": entry.get("content-type"),
                        "redirect": entry.get("redirect"),
                    },
                )
            )
        return AdapterOutput(items=items, errors=errors)


class FeroxbusterAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="feroxbuster",
        name="Feroxbuster",
        module="web",
        description="Fast recursive web content discovery with JSONL output (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="feroxbuster",
        version_args=("--version",),
        install_hint="cargo install feroxbuster  # or apt install feroxbuster",
        docs_url="https://epi052.github.io/feroxbuster-docs/",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "content_discovery": OperationSpec(
                name="content_discovery",
                description="Discover web routes and files with strict depth and rate bounds.",
                method=CONTENT_DISCOVERY,
                safety=SafetyClass.INTRUSIVE,
                result_types=("endpoint", "url"),
                requires_approval=True,
                timeout_seconds=1200,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        threads = max(1, min(int(params.get("threads") or 10), 25))
        depth = max(1, min(int(params.get("depth") or 2), 4))
        rate = max(1, min(int(params.get("rate_limit") or 10), 100))
        argv = [
            self.binary_path or "feroxbuster",
            "-u",
            _http_url(ctx.normalized_target),
            "--json",
            "-o",
            str(ctx.workdir / "feroxbuster.jsonl"),
            "--no-state",
            "--silent",
            "-t",
            str(threads),
            "-d",
            str(depth),
            "--rate-limit",
            str(rate),
        ]
        if params.get("wordlist"):
            argv += ["-w", str(validated_local_path(params["wordlist"]))]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "feroxbuster.jsonl"
        raw = (
            report.read_text(encoding="utf-8", errors="replace")
            if report.exists()
            else output.stdout
        )
        records, errors = parse_json_lines(raw)
        items = []
        for record in records[:5000]:
            if record.get("type") not in {None, "response"}:
                continue
            url = record.get("url")
            if not url:
                continue
            items.append(
                ctx.item(
                    "endpoint",
                    str(url),
                    "feroxbuster",
                    attributes={
                        "status": record.get("status"),
                        "content_length": record.get("content_length"),
                        "words": record.get("word_count"),
                        "lines": record.get("line_count"),
                    },
                )
            )
        return AdapterOutput(items=items, errors=errors)


class GobusterAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="gobuster",
        name="Gobuster",
        module="web",
        description="Directory, DNS and virtual-host brute-force discovery.",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="gobuster",
        version_args=("version",),
        install_hint="go install github.com/OJ/gobuster/v3@latest",
        docs_url="https://github.com/OJ/gobuster",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "dir_enum": OperationSpec(
                name="dir_enum",
                description="Enumerate directories/files on a target URL (approval required).",
                method=CONTENT_DISCOVERY,
                safety=SafetyClass.INTRUSIVE,
                result_types=("endpoint",),
                requires_approval=True,
                timeout_seconds=1200,
            ),
            "dns_enum": OperationSpec(
                name="dns_enum",
                description="Brute-force subdomains for an authorized domain.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.ACTIVE,
                result_types=("subdomain",),
                timeout_seconds=900,
                target_kinds=("domain",),
            ),
            "vhost_enum": OperationSpec(
                name="vhost_enum",
                description="Enumerate virtual hosts against a target URL (approval required).",
                method=CONTENT_DISCOVERY,
                safety=SafetyClass.INTRUSIVE,
                result_types=("subdomain", "web_application"),
                requires_approval=True,
                timeout_seconds=900,
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        wordlist = validated_local_path(params.get("wordlist"))
        threads = max(1, min(int(params.get("threads") or 10), 25))
        binary = self.binary_path or "gobuster"
        out_path = str(ctx.workdir / "gobuster.txt")
        if ctx.operation == "dns_enum":
            return [
                binary,
                "dns",
                "--domain",
                ctx.normalized_target,
                "-w",
                str(wordlist),
                "-t",
                str(threads),
                "-q",
                "--no-color",
                "-o",
                out_path,
            ]
        subcommand = "vhost" if ctx.operation == "vhost_enum" else "dir"
        return [
            binary,
            subcommand,
            "-u",
            _http_url(ctx.normalized_target),
            "-w",
            str(wordlist),
            "-t",
            str(threads),
            "-q",
            "--no-color",
            "-o",
            out_path,
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "gobuster.txt"
        raw = report.read_text(encoding="utf-8", errors="replace") if report.exists() else output.stdout
        items = []
        base_url = _http_url(ctx.normalized_target).rstrip("/")
        if ctx.operation in {"dns_enum", "vhost_enum"}:
            raw_hosts: list[str] = []
            for line in raw.splitlines():
                match = _GOBUSTER_DNS_RE.search(line)
                if match:
                    raw_hosts.append(match.group(1).strip().lower())
            in_scope, dropped = filter_in_scope_domains(
                raw_hosts, ctx.engagement.domains, ctx.engagement.excluded_domains
            )
            for host in in_scope:
                items.append(ctx.item("subdomain", host, "gobuster"))
            return AdapterOutput(items=items, metadata={"filtered_out_of_scope": dropped})

        for line in raw.splitlines()[:5000]:
            match = _GOBUSTER_DIR_RE.match(line.strip())
            if match:
                path, status = match.groups()
                items.append(
                    ctx.item(
                        "endpoint",
                        f"{base_url}{path}",
                        "gobuster",
                        attributes={"status": safe_int(status), "path": path},
                    )
                )
        return AdapterOutput(items=items)


class WappalyzerAdapter(HttpAdapter):
    spec = ToolSpec(
        key="wappalyzer",
        name="Wappalyzer",
        module="web",
        description="Web technology stack detection via the Wappalyzer Lookup API.",
        execution="api",
        safety=SafetyClass.PASSIVE,
        credentials=("wappalyzer_api_key",),
        docs_url="https://www.wappalyzer.com/docs/api/v2/lookup/",
        license="Commercial API terms",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "tech_detect": OperationSpec(
                name="tech_detect",
                description="Look up detected web technologies and versions for a URL or domain.",
                method=TECH_DETECTION,
                safety=SafetyClass.PASSIVE,
                result_types=("technology", "web_application"),
                network=False,
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        errors.extend(self.validate_service_url(self.settings.wappalyzer_api_url, "WAPPALYZER_API_URL"))
        return errors

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        url_errors = self.validate_service_url(self.settings.wappalyzer_api_url, "WAPPALYZER_API_URL")
        if url_errors:
            raise ConfigurationError("; ".join(url_errors))
        target_url = _http_url(ctx.normalized_target)
        response = await self.http.request(
            "GET",
            self.settings.wappalyzer_api_url,
            params={"urls": target_url},
            headers={"x-api-key": self.credential("wappalyzer_api_key") or ""},
            expected_status=(200,),
        )
        payload, errors = parse_json_document(response.text)
        records = payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else []
        items = [ctx.item("web_application", target_url, "wappalyzer")]
        for entry in records:
            if not isinstance(entry, dict):
                continue
            url = str(entry.get("url") or target_url)
            for tech in entry.get("technologies") or []:
                if not isinstance(tech, dict) or not tech.get("name"):
                    continue
                versions = tech.get("versions") or []
                items.append(
                    ctx.item(
                        "technology",
                        str(tech["name"]),
                        "wappalyzer",
                        confidence=(
                            float(tech["confidence"]) / 100.0
                            if isinstance(tech.get("confidence"), (int, float))
                            and 0 <= float(tech["confidence"]) <= 100
                            else None
                        ),
                        attributes={
                            "url": url,
                            "version": versions[0] if versions else None,
                            "versions": versions,
                            "categories": [c.get("name") for c in tech.get("categories") or [] if isinstance(c, dict)],
                        },
                    )
                )
        return AdapterOutput(items=items, errors=errors)


class ArjunAdapter(CLIAdapter):
    spec = ToolSpec(
        key="arjun",
        name="Arjun",
        module="web",
        description="HTTP parameter discovery suite with JSON output (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="arjun",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install arjun",
        docs_url="https://github.com/s0md3v/Arjun",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "param_discovery": OperationSpec(
                name="param_discovery",
                description="Discover hidden HTTP query/body parameters on an authorized endpoint.",
                method=CONTENT_DISCOVERY,
                safety=SafetyClass.INTRUSIVE,
                result_types=("parameter", "endpoint"),
                requires_approval=True,
                timeout_seconds=900,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        threads = max(1, min(int(ctx.params.get("threads") or 4), 10))
        method = str(ctx.params.get("method") or "GET").upper()
        if method not in {"GET", "POST", "JSON"}:
            raise InputValidationError(f"unsupported Arjun HTTP method: {method!r}")
        return [
            self.binary_path or "arjun",
            "-u",
            ctx.normalized_target,
            "-m",
            method,
            "-t",
            str(threads),
            "-oJ",
            str(ctx.workdir / "arjun.json"),
            "--stable",
            "-q",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "arjun.json"
        if not report.exists():
            return AdapterOutput(errors=["arjun did not produce arjun.json"])
        payload, errors = parse_json_document(report.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Arjun JSON shape"])
        items = []
        for endpoint, info in payload.items():
            if not isinstance(info, dict):
                continue
            for param in info.get("params") or []:
                items.append(
                    ctx.item(
                        "parameter",
                        str(param),
                        "arjun",
                        attributes={"endpoint": endpoint, "method": info.get("method")},
                    )
                )
        return AdapterOutput(items=items, errors=errors)


class ParamSpiderAdapter(CLIAdapter):
    spec = ToolSpec(
        key="paramspider",
        name="ParamSpider",
        module="passive_recon",
        description="Passive historical URL and query parameter mining from web archives.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="paramspider",
        version_args=("--help",),
        install_hint="pipx install git+https://github.com/devanshbatham/ParamSpider",
        docs_url="https://github.com/devanshbatham/ParamSpider",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("domain",),
        operations={
            "param_discovery": OperationSpec(
                name="param_discovery",
                description="Mine historical parameterized URLs for an authorized domain.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("url", "parameter"),
                network=False,
                timeout_seconds=300,
                target_kinds=("domain",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [self.binary_path or "paramspider", "-d", ctx.normalized_target, "-s"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        result_file = ctx.workdir / "results" / f"{ctx.normalized_target}.txt"
        raw = (
            result_file.read_text(encoding="utf-8", errors="replace")
            if result_file.exists()
            else output.stdout
        )
        items = []
        seen_params: set[str] = set()
        for url in extract_urls(raw)[:5000]:
            if not is_candidate_url_in_scope(url, ctx.engagement):
                continue
            items.append(ctx.item("url", url, "paramspider"))
            query = urlsplit(url).query
            for chunk in query.split("&"):
                name = chunk.split("=", 1)[0].strip()
                if name and name not in seen_params:
                    seen_params.add(name)
                    items.append(ctx.item("parameter", name, "paramspider", attributes={"url": url}))
        return AdapterOutput(items=items)


class KiterunnerAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="kiterunner",
        name="Kiterunner",
        module="web",
        description="Context-aware API endpoint and route discovery scanner (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="kr",
        version_args=("version",),
        install_hint="https://github.com/assetnote/kiterunner/releases",
        docs_url="https://github.com/assetnote/kiterunner",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "api_route_discovery": OperationSpec(
                name="api_route_discovery",
                description="Discover API routes against an authorized web/API target.",
                method=CONTENT_DISCOVERY,
                safety=SafetyClass.INTRUSIVE,
                result_types=("api", "endpoint"),
                requires_approval=True,
                timeout_seconds=1200,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        max_conn = bounded_int(
            params.get("max_connections"), "max_connections", default=10, minimum=1, maximum=50
        )
        argv = [
            self.binary_path or "kr",
            "scan",
            _http_url(ctx.normalized_target),
            "-o",
            "json",
            "-x",
            str(max_conn),
            "--fail-status-codes",
            "404",
        ]
        if params.get("wordlist"):
            argv += ["-w", str(validated_local_path(params["wordlist"], require_file=True))]
        elif params.get("assetnote_list"):
            list_name = validate_cli_token(
                params["assetnote_list"],
                "assetnote_list",
                pattern=re.compile(r"[A-Za-z0-9._][A-Za-z0-9._:/-]{0,119}"),
                max_length=120,
            )
            argv += ["-A", list_name]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records[:5000]:
            target = record.get("target") or _http_url(ctx.normalized_target).rstrip("/")
            path = record.get("path") or ""
            for res in record.get("results") or [record]:
                if not isinstance(res, dict):
                    continue
                route = str(res.get("uri") or res.get("url") or f"{target}{path}")
                if not route:
                    continue
                items.append(
                    ctx.item(
                        "api",
                        route,
                        "kiterunner",
                        attributes={
                            "method": res.get("method"),
                            "status": res.get("status-code") or res.get("status"),
                            "length": res.get("length"),
                        },
                    )
                )
        return AdapterOutput(items=items, errors=errors)


class LinkFinderAdapter(CLIAdapter):
    spec = ToolSpec(
        key="linkfinder",
        name="LinkFinder",
        module="web",
        description="Discover endpoints and relative paths inside JavaScript files.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="linkfinder",
        binary_aliases=("linkfinder.py", "LinkFinder"),
        version_args=("--help",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install git+https://github.com/GerbenJavado/LinkFinder.git",
        docs_url="https://github.com/GerbenJavado/LinkFinder",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "js_endpoints": OperationSpec(
                name="js_endpoints",
                description="Extract endpoints referenced in a JavaScript file or page.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("endpoint", "url"),
                timeout_seconds=300,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [self.binary_path or "linkfinder", "-i", ctx.normalized_target, "-o", "cli"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        seen: set[str] = set()
        for raw_line in output.stdout.splitlines()[:5000]:
            line = raw_line.strip()
            if not line or line.startswith(("Running", "Usage:", "[")):
                continue
            if line not in seen:
                seen.add(line)
                items.append(ctx.item("endpoint", line, "linkfinder", attributes={"source_url": ctx.normalized_target}))
        return AdapterOutput(items=items)


class XnLinkFinderAdapter(CLIAdapter):
    spec = ToolSpec(
        key="xnlinkfinder",
        name="xnLinkFinder",
        module="web",
        description="Endpoint and parameter discovery across web targets and JavaScript files.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="xnlinkfinder",
        binary_aliases=("xnLinkFinder", "xnLinkFinder.py"),
        version_args=("--version",),
        fallback_version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install xnlinkfinder",
        docs_url="https://github.com/xnl-h4ck3r/xnLinkFinder",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "js_endpoints": OperationSpec(
                name="js_endpoints",
                description="Extract endpoints and parameter names from target responses/JS.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("endpoint", "parameter"),
                timeout_seconds=600,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        parts = urlsplit(_http_url(ctx.normalized_target))
        scope_filter = parts.hostname or ctx.normalized_target
        return [
            self.binary_path or "xnlinkfinder",
            "-i",
            ctx.normalized_target,
            "-sf",
            scope_filter,
            "-o",
            str(ctx.workdir / "links.txt"),
            "-op",
            str(ctx.workdir / "params.txt"),
            "-q",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        links_file = ctx.workdir / "links.txt"
        params_file = ctx.workdir / "params.txt"
        raw_links = links_file.read_text(encoding="utf-8", errors="replace") if links_file.exists() else output.stdout
        items = [
            ctx.item("endpoint", line.strip(), "xnlinkfinder")
            for line in raw_links.splitlines()[:5000]
            if line.strip()
        ]
        if params_file.exists():
            for line in params_file.read_text(encoding="utf-8", errors="replace").splitlines()[:2000]:
                if line.strip():
                    items.append(ctx.item("parameter", line.strip(), "xnlinkfinder"))
        return AdapterOutput(items=items)


class HakrawlerAdapter(CLIAdapter):
    stdin_from_target = True
    spec = ToolSpec(
        key="hakrawler",
        name="hakrawler",
        module="web",
        description="Fast web crawler for gathering URLs and JavaScript files with JSON output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="hakrawler",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="go install github.com/hakluke/hakrawler@latest",
        docs_url="https://github.com/hakluke/hakrawler",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "crawl": OperationSpec(
                name="crawl",
                description="Crawl an authorized URL up to a bounded depth.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("endpoint", "url"),
                timeout_seconds=300,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        depth = max(1, min(int(ctx.params.get("depth") or 2), 4))
        threads = max(1, min(int(ctx.params.get("threads") or 5), 16))
        return [
            self.binary_path or "hakrawler",
            "-json",
            "-d",
            str(depth),
            "-t",
            str(threads),
            "-u",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records[:5000]:
            url = record.get("URL") or record.get("url")
            if url:
                items.append(
                    ctx.item(
                        "endpoint",
                        str(url),
                        "hakrawler",
                        attributes={"source": record.get("Source")},
                    )
                )
        return AdapterOutput(items=items, errors=errors)


class GospiderAdapter(CLIAdapter):
    spec = ToolSpec(
        key="gospider",
        name="GoSpider",
        module="web",
        description="Concurrent web spider emitting JSON crawl records.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="gospider",
        version_args=("--version",),
        install_hint="go install github.com/jaeles-project/gospider@latest",
        docs_url="https://github.com/jaeles-project/gospider",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "crawl": OperationSpec(
                name="crawl",
                description="Spider an authorized web URL with concurrency and depth limits.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("endpoint", "url"),
                timeout_seconds=600,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        depth = max(1, min(int(ctx.params.get("depth") or 2), 4))
        conc = max(1, min(int(ctx.params.get("concurrency") or 5), 20))
        return [
            self.binary_path or "gospider",
            "-s",
            ctx.normalized_target,
            "--json",
            "-d",
            str(depth),
            "-c",
            str(conc),
            "-t",
            str(conc),
            "-q",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records[:5000]:
            url = record.get("output") or record.get("url")
            if url:
                items.append(
                    ctx.item(
                        "endpoint",
                        str(url),
                        "gospider",
                        attributes={"type": record.get("type"), "stat": record.get("stat")},
                    )
                )
        return AdapterOutput(items=items, errors=errors)


class SecretFinderAdapter(CLIAdapter):
    retain_raw_output = False
    spec = ToolSpec(
        key="secretfinder",
        name="SecretFinder",
        module="web",
        description="Inspect authorized JavaScript assets for secret patterns with value redaction.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="SecretFinder",
        binary_aliases=("SecretFinder.py", "secretfinder"),
        version_args=("--help",),
        health_return_codes=(0, 1, 2),
        install_hint="https://github.com/m4ll0k/SecretFinder",
        docs_url="https://github.com/m4ll0k/SecretFinder",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "js_secret_scan": OperationSpec(
                name="js_secret_scan",
                description="Inspect an authorized JavaScript URL for secret patterns; raw matches are redacted.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("finding", "secret"),
                timeout_seconds=300,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [self.binary_path or "SecretFinder", "-i", ctx.normalized_target, "-o", "cli"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        findings = []
        for raw_line in output.stdout.splitlines()[:1000]:
            line = raw_line.strip()
            match = _SECRETFINDER_RE.match(line)
            if not match:
                continue
            rule_name = match.group(1).strip()
            items.append(
                ctx.item(
                    "secret",
                    f"{rule_name} in {ctx.normalized_target}",
                    "secretfinder",
                    attributes={"rule": rule_name, "source_url": ctx.normalized_target},
                )
            )
            findings.append(
                ctx.finding(
                    title=f"Potential JS secret pattern: {rule_name}",
                    severity="unknown",
                    description=(
                        f"SecretFinder rule {rule_name} matched in {ctx.normalized_target}. "
                        "Matched secret content is withheld by WireFox redaction policy."
                    ),
                    endpoint=ctx.normalized_target,
                    attributes={"rule": rule_name},
                )
            )
        return AdapterOutput(items=items, findings=findings)


class SubjsAdapter(CLIAdapter):
    stdin_from_target = True
    spec = ToolSpec(
        key="subjs",
        name="subjs",
        module="web",
        description="Fetch JavaScript file URLs referenced by an authorized web target.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="subjs",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="go install github.com/lc/subjs@latest",
        docs_url="https://github.com/lc/subjs",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "js_discovery": OperationSpec(
                name="js_discovery",
                description="Extract JavaScript asset URLs from an authorized web URL.",
                method=WEB_CRAWL,
                safety=SafetyClass.ACTIVE,
                result_types=("endpoint", "url"),
                timeout_seconds=300,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        conc = max(1, min(int(ctx.params.get("concurrency") or 10), 30))
        return [self.binary_path or "subjs", "-c", str(conc)]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = [ctx.item("endpoint", url, "subjs") for url in extract_urls(output.stdout)[:5000]]
        return AdapterOutput(items=items)


class InteractshAdapter(CLIAdapter):
    spec = ToolSpec(
        key="interactsh",
        name="interactsh",
        module="dast",
        description="Controlled out-of-band (OOB) interaction polling via interactsh-client (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="interactsh-client",
        version_args=("-version",),
        install_hint="go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
        docs_url="https://github.com/projectdiscovery/interactsh",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("domain", "url", "other"),
        known_limitations="Requires explicit WIREFOX_INTERACTSH_SERVER configuration and human approval.",
        operations={
            "oob_poll": OperationSpec(
                name="oob_poll",
                description="Poll a configured interactsh server for bounded OOB interaction events.",
                method=INTRUSIVE_VALIDATION,
                safety=SafetyClass.INTRUSIVE,
                result_types=("oob_interaction",),
                requires_approval=True,
                timeout_seconds=300,
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        errors.extend(validate_service_url(self.settings.interactsh_server, "WIREFOX_INTERACTSH_SERVER"))
        return errors

    def build_env(self, ctx: ExecutionContext) -> dict[str, str] | None:
        token = self.settings.secret_value("interactsh_token")
        if not token:
            return None
        env = dict(self.settings.tool_environment())
        env["INTERACTSH_TOKEN"] = token
        return env

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        url_errors = validate_service_url(self.settings.interactsh_server, "WIREFOX_INTERACTSH_SERVER")
        if url_errors:
            raise ConfigurationError("; ".join(url_errors))
        polls = bounded_int(ctx.params.get("number"), "number", default=1, minimum=1, maximum=5)
        poll_interval = bounded_int(
            ctx.params.get("poll_interval"), "poll_interval", default=5, minimum=1, maximum=30
        )
        return [
            self.binary_path or "interactsh-client",
            "-server",
            self.settings.interactsh_server,
            "-json",
            "-o",
            str(ctx.workdir / "interactions.jsonl"),
            "-n",
            str(polls),
            "-pi",
            str(poll_interval),
            "-silent",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "interactions.jsonl"
        raw = (
            report.read_text(encoding="utf-8", errors="replace")
            if report.exists()
            else output.stdout
        )
        records, errors = parse_json_lines(raw) if raw.strip() else ([], [])
        if not records and raw.strip():
            payload, doc_errs = parse_json_flexible(raw)
            if isinstance(payload, list):
                records = [r for r in payload if isinstance(r, dict)]
                errors = doc_errs
        items = []
        for record in records[:1000]:
            proto = str(record.get("protocol") or "unknown")
            full_id = str(record.get("full-id") or record.get("unique-id") or ctx.normalized_target)
            items.append(
                ctx.item(
                    "oob_interaction",
                    f"{proto}:{full_id}",
                    "interactsh",
                    attributes={
                        "protocol": proto,
                        "remote_address": record.get("remote-address"),
                        "timestamp": record.get("timestamp"),
                        "q_type": record.get("q-type"),
                    },
                )
            )
        return AdapterOutput(items=items, errors=errors)
