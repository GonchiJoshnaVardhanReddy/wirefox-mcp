"""Passive reconnaissance CLI adapters (no direct target probing)."""

from __future__ import annotations

import json
import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.permissions import PASSIVE_OSINT
from wirefox.integrations.adapters._util import (
    extract_urls,
    looks_like_domain,
    parse_json_lines,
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
            argv += ["-timeout", str(max(1, int(params["timeout"])))]
        if params.get("rate_limit"):
            argv += ["-rl", str(max(1, int(params["rate_limit"])))]
        if params.get("max_time"):
            argv += ["-max-time", str(max(1, int(params["max_time"])))]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records:
            host = record.get("host") or record.get("input")
            if not host:
                continue
            items.append(
                ctx.item(
                    "subdomain",
                    str(host).strip().lower(),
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
                candidate = line.strip()
                if looks_like_domain(candidate):
                    items.append(ctx.item("subdomain", candidate.lower(), "subfinder"))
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
            argv += ["-timeout", str(max(1, int(minutes)))]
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
            if name and looks_like_domain(str(name)):
                items.append(
                    ctx.item(
                        "subdomain",
                        str(name).lower(),
                        "amass",
                        attributes={"sources": record.get("sources"), "tag": record.get("tag")},
                    )
                )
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
        version_args=("-h",),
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
        sources = str(ctx.params.get("sources") or "crtsh")
        limit = max(1, min(int(ctx.params.get("limit") or 100), 5000))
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
                        if looks_like_domain(hostname):
                            items.append(ctx.item("subdomain", hostname.lower(), "theharvester"))
                        if ip:
                            items.append(
                                ctx.item("ip", ip, "theharvester", attributes={"resolved_from": [hostname]})
                            )
                    for email in record.get("emails") or []:
                        items.append(ctx.item("email", str(email), "theharvester"))
                    for ip in record.get("ips") or []:
                        items.append(ctx.item("ip", str(ip), "theharvester"))
                    for key in ("urls", "interesting_urls"):
                        for url in record.get(key) or []:
                            items.append(ctx.item("url", str(url), "theharvester"))
        if not items:
            for line in output.stdout.splitlines():
                candidate = line.strip()
                if looks_like_domain(candidate):
                    items.append(ctx.item("subdomain", candidate.lower(), "theharvester"))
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
        argv = [
            self.binary_path or "gau",
            "--threads",
            str(max(1, min(int(ctx.params.get("threads") or 5), 50))),
            "--timeout",
            str(max(5, min(int(ctx.params.get("timeout") or 30), 300))),
            "--retries",
            "2",
        ]
        if ctx.params.get("include_subdomains", True):
            argv.append("--subs")
        if ctx.params.get("providers"):
            argv += ["--providers", str(ctx.params["providers"])]
        argv.append(ctx.normalized_target)
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        for line in output.stdout.splitlines():
            url = line.strip()
            if url.startswith(("http://", "https://")):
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
        version_args=(),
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
        return [self.binary_path or "whois", ctx.normalized_target]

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
