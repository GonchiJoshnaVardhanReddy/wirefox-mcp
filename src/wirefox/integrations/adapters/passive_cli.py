"""Passive reconnaissance CLI adapters (no direct target probing)."""

from __future__ import annotations

import json
import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.permissions import PASSIVE_OSINT
from wirefox.integrations.adapters._util import (
    bounded_int,
    extract_urls,
    is_candidate_host_in_scope,
    is_candidate_url_in_scope,
    looks_like_domain,
    parse_json_lines,
    validate_cli_token,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_DOMAIN_ITEM = ("subdomain",)


class SubfinderAdapter(CLIAdapter):
    spec = ToolSpec(
        key="subfinder",
        name="Subfinder",
        module="passive_recon",
        description="Passive subdomain enumeration using public data sources.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="subfinder",
        version_args=("-version",),
        install_hint="go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        docs_url="https://github.com/projectdiscovery/subfinder",
        license="MIT",
        verification="template",
        target_kinds=("domain",),
        operations={
            "subdomain_discovery": OperationSpec(
                name="subdomain_discovery",
                description="Enumerate subdomains from passive sources.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=_DOMAIN_ITEM,
                network=False,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        argv = [self.binary_path or "subfinder", "-d", ctx.normalized_target, "-silent", "-json"]
        if params.get("all_sources"):
            argv.append("-all")
        if params.get("recursive"):
            argv.append("-recursive")
        if params.get("timeout"):
            timeout_sec = bounded_int(params["timeout"], "timeout", default=30, minimum=1, maximum=300)
            argv += ["-timeout", str(timeout_sec)]
        if params.get("rate_limit"):
            rl = bounded_int(params["rate_limit"], "rate_limit", default=100, minimum=1, maximum=10000)
            argv += ["-rl", str(rl)]
        if params.get("max_time"):
            mt = bounded_int(params["max_time"], "max_time", default=10, minimum=1, maximum=120)
            argv += ["-max-time", str(mt)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records:
            host = record.get("host") or record.get("input")
            if not host:
                continue
            clean_host = str(host).strip().lower()
            if not is_candidate_host_in_scope(clean_host, ctx.engagement):
                continue
            items.append(
                ctx.item(
                    "subdomain",
                    clean_host,
                    "subfinder",
                    attributes={
                        "discovery_source": record.get("source"),
                        "input": record.get("input"),
                        "ip": record.get("ip"),
                    },
                )
            )
        if not records:
            for line in output.stdout.splitlines():
                candidate = line.strip().lower()
                if looks_like_domain(candidate) and is_candidate_host_in_scope(candidate, ctx.engagement):
                    items.append(ctx.item("subdomain", candidate, "subfinder"))
        return AdapterOutput(items=items, errors=errors)


class AmassAdapter(CLIAdapter):
    spec = ToolSpec(
        key="amass",
        name="OWASP Amass",
        module="passive_recon",
        description="Passive attack-surface mapping and subdomain enumeration with Amass.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="amass",
        version_args=("-version",),
        install_hint="go install -v github.com/owasp-amass/amass/v4/...@master",
        docs_url="https://owasp.org/www-project-amass/",
        license="Apache-2.0",
        verification="template",
        target_kinds=("domain",),
        operations={
            "subdomain_discovery": OperationSpec(
                name="subdomain_discovery",
                description="Passive subdomain enumeration (amass enum -passive).",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain", "ip"),
                network=False,
                timeout_seconds=900,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        out = ctx.workdir / "amass.jsonl"
        argv = [
            self.binary_path or "amass",
            "enum",
            "-passive",
            "-d",
            ctx.normalized_target,
            "-silent",
            "-json",
            str(out),
        ]
        minutes = ctx.params.get("timeout_minutes")
        if minutes:
            argv += ["-timeout", str(bounded_int(minutes, "timeout_minutes", default=15, minimum=1, maximum=120))]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        text = output.stdout
        artifact = self.read_artifact(ctx, "amass.jsonl")
        if artifact is not None:
            text = artifact.data.decode("utf-8", errors="replace")
        records, errors = parse_json_lines(text)
        items = []
        for record in records:
            name = record.get("name")
            name_in_scope = bool(name) and is_candidate_host_in_scope(str(name), ctx.engagement)
            if name and looks_like_domain(str(name)) and name_in_scope:
                items.append(
                    ctx.item(
                        "subdomain",
                        str(name).lower(),
                        "amass",
                        attributes={"sources": record.get("sources"), "tag": record.get("tag")},
                    )
                )
            if not name or name_in_scope:
                for address in record.get("addresses") or []:
                    if isinstance(address, dict) and address.get("ip"):
                        items.append(
                            ctx.item(
                                "ip",
                                str(address["ip"]),
                                "amass",
                                attributes={
                                    "resolved_from": [str(name)] if name else [],
                                    "asn": address.get("asn"),
                                    "cidr": address.get("cidr"),
                                    "description": address.get("desc"),
                                },
                            )
                        )
        return AdapterOutput(items=items, errors=errors)


class TheHarvesterAdapter(CLIAdapter):
    spec = ToolSpec(
        key="theharvester",
        name="theHarvester",
        module="passive_recon",
        description="OSINT collection of hosts, emails, IPs and URLs from public sources.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="theHarvester",
        binary_aliases=("theharvester",),
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install theHarvester",
        docs_url="https://github.com/laramies/theHarvester",
        license="GPL-2.0",
        verification="template",
        target_kinds=("domain",),
        operations={
            "osint_collection": OperationSpec(
                name="osint_collection",
                description="Collect public OSINT from selected theHarvester sources.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain", "email", "ip", "url"),
                network=False,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        sources = validate_cli_token(
            ctx.params.get("sources") or "crtsh",
            "sources",
            pattern=re.compile(r"[A-Za-z0-9,_-]+"),
            max_length=200,
        )
        limit = bounded_int(ctx.params.get("limit"), "limit", default=100, minimum=1, maximum=5000)
        return [
            self.binary_path or "theHarvester",
            "-d",
            ctx.normalized_target,
            "-b",
            sources,
            "-l",
            str(limit),
            "-f",
            str(ctx.workdir / "harvester"),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        errors: list[str] = []
        path = ctx.workdir / "harvester.json"
        if path.exists():
            try:
                payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                payload = None
                errors.append(f"malformed theHarvester JSON: {exc.msg}")
            if payload is not None:
                records = payload if isinstance(payload, list) else [payload]
                for record in records:
                    if not isinstance(record, dict):
                        continue
                    for host in record.get("hosts") or []:
                        host_text = str(host)
                        hostname, _, ip = host_text.partition(":")
                        host_allowed = is_candidate_host_in_scope(hostname, ctx.engagement)
                        if looks_like_domain(hostname) and host_allowed:
                            items.append(ctx.item("subdomain", hostname.lower(), "theharvester"))
                        if ip and host_allowed:
                            items.append(
                                ctx.item("ip", ip, "theharvester", attributes={"resolved_from": [hostname]})
                            )
                    for email in record.get("emails") or []:
                        items.append(ctx.item("email", str(email), "theharvester"))
                    for ip in record.get("ips") or []:
                        items.append(ctx.item("ip", str(ip), "theharvester"))
                    for key in ("urls", "interesting_urls"):
                        for url in record.get(key) or []:
                            if is_candidate_url_in_scope(url, ctx.engagement):
                                items.append(ctx.item("url", str(url), "theharvester"))
        if not items:
            for line in output.stdout.splitlines():
                candidate = line.strip().lower()
                if looks_like_domain(candidate) and is_candidate_host_in_scope(candidate, ctx.engagement):
                    items.append(ctx.item("subdomain", candidate, "theharvester"))
        return AdapterOutput(items=items, errors=errors)


class GauAdapter(CLIAdapter):
    spec = ToolSpec(
        key="gau",
        name="gau",
        module="passive_recon",
        description="Fetch known URLs from AlienVault OTX, Wayback Machine and Common Crawl.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="gau",
        version_args=("--version",),
        install_hint="go install github.com/lc/gau/v2/cmd/gau@latest",
        docs_url="https://github.com/lc/gau",
        license="MIT",
        verification="template",
        target_kinds=("domain",),
        operations={
            "historical_urls": OperationSpec(
                name="historical_urls",
                description="Collect historical URLs from public archives.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("url",),
                network=False,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        threads = bounded_int(ctx.params.get("threads"), "threads", default=5, minimum=1, maximum=50)
        timeout_sec = bounded_int(ctx.params.get("timeout"), "timeout", default=30, minimum=5, maximum=300)
        argv = [
            self.binary_path or "gau",
            "--threads",
            str(threads),
            "--timeout",
            str(timeout_sec),
            "--retries",
            "2",
        ]
        if ctx.params.get("include_subdomains", True):
            argv.append("--subs")
        if ctx.params.get("providers"):
            providers = validate_cli_token(
                ctx.params["providers"],
                "providers",
                pattern=re.compile(r"[A-Za-z0-9,_-]+"),
                max_length=100,
            )
            argv += ["--providers", providers]
        argv.append(ctx.normalized_target)
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        for line in output.stdout.splitlines():
            url = line.strip()
            if url.startswith(("http://", "https://")) and is_candidate_url_in_scope(url, ctx.engagement):
                items.append(ctx.item("url", url, "gau"))
        return AdapterOutput(items=items)


class WaybackurlsAdapter(CLIAdapter):
    stdin_from_target = True
    spec = ToolSpec(
        key="waybackurls",
        name="waybackurls",
        module="passive_recon",
        description="Fetch Wayback Machine URLs for a domain (stdin-driven CLI).",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="waybackurls",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="go install github.com/tomnomnom/waybackurls@latest",
        docs_url="https://github.com/tomnomnom/waybackurls",
        license="MIT",
        verification="template",
        target_kinds=("domain",),
        operations={
            "historical_urls": OperationSpec(
                name="historical_urls",
                description="Collect archived URLs from the Wayback Machine.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("url",),
                network=False,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [self.binary_path or "waybackurls"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = [
            ctx.item("url", line.strip(), "waybackurls")
            for line in output.stdout.splitlines()
            if line.strip().startswith(("http://", "https://"))
        ]
        return AdapterOutput(items=items)


class WhoisAdapter(CLIAdapter):
    spec = ToolSpec(
        key="whois",
        name="WHOIS",
        module="passive_recon",
        description="Registration and ownership records via the system WHOIS client.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="whois",
        version_args=("--version",),
        install_hint="apt install whois  # Arch: pacman -S whois",
        docs_url="https://www.rfc-editor.org/rfc/rfc3912",
        license="GPL-2.0",
        verification="template",
        target_kinds=("domain", "ip"),
        operations={
            "whois_lookup": OperationSpec(
                name="whois_lookup",
                description="Retrieve WHOIS registration data.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("whois_record", "dns_record"),
                network=False,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        target = validate_cli_token(ctx.normalized_target, "target", max_length=255)
        return [self.binary_path or "whois", target]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        fields: dict[str, list[str]] = {}
        for line in output.stdout.splitlines():
            if ":" not in line or line.lstrip().startswith(("%", "#")):
                continue
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if not key or not value:
                continue
            fields.setdefault(key, []).append(value)
        interesting = {
            "registrar",
            "registrant organization",
            "registrant org",
            "org",
            "organisation",
            "country",
            "creation date",
            "created",
            "registry expiry date",
            "expiration date",
            "updated date",
            "name server",
            "nserver",
            "registrant email",
            "abuse-mailbox",
        }
        selected = {key: values for key, values in fields.items() if key in interesting}
        items = [
            ctx.item(
                "whois_record",
                ctx.normalized_target,
                "whois",
                attributes={"fields": selected, "raw_field_count": len(fields)},
            )
        ]
        for server in fields.get("name server", []) + fields.get("nserver", []):
            items.append(
                ctx.item(
                    "dns_record",
                    server.split()[0].lower(),
                    "whois",
                    attributes={"record_type": "NS", "name": ctx.normalized_target},
                )
            )
        return AdapterOutput(items=items)


class MaigretAdapter(CLIAdapter):
    spec = ToolSpec(
        key="maigret",
        name="Maigret",
        module="passive_recon",
        description="Username footprint across public websites (passive lookups).",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="maigret",
        version_args=("--version",),
        install_hint="pipx install maigret",
        docs_url="https://github.com/soxoj/maigret",
        license="MIT",
        verification="template",
        target_kinds=("username",),
        operations={
            "username_footprint": OperationSpec(
                name="username_footprint",
                description="Check public profiles for a username.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("profile",),
                network=False,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "maigret",
            ctx.normalized_target,
            "--no-color",
            "--timeout",
            str(max(5, min(int(ctx.params.get("timeout") or 15), 120))),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = [
            ctx.item("profile", url, "maigret", attributes={"line": line.strip()[:300]})
            for line in output.stdout.splitlines()
            for url in extract_urls(line)
        ]
        return AdapterOutput(items=items)


class SherlockAdapter(CLIAdapter):
    spec = ToolSpec(
        key="sherlock",
        name="Sherlock",
        module="passive_recon",
        description="Username presence checks across public sites.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="sherlock",
        version_args=("--version",),
        install_hint="pipx install sherlock-project",
        docs_url="https://github.com/sherlock-project/sherlock",
        license="MIT",
        verification="template",
        target_kinds=("username",),
        operations={
            "username_footprint": OperationSpec(
                name="username_footprint",
                description="Check public profile presence for a username.",
                method=PASSIVE_OSINT,
                safety=SafetyClass.PASSIVE,
                result_types=("profile",),
                network=False,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "sherlock",
            ctx.normalized_target,
            "--timeout",
            str(max(5, min(int(ctx.params.get("timeout") or 15), 120))),
            "--print-found",
            "--no-color",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        for line in output.stdout.splitlines():
            for url in extract_urls(line):
                site = re.sub(r"https?://(www\.)?", "", url).split("/")[0]
                items.append(ctx.item("profile", url, "sherlock", attributes={"site": site}))
        return AdapterOutput(items=items)
