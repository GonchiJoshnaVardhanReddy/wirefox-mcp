"""Active DNS enumeration, permutation, bulk resolution and screenshot adapters."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.permissions import DNS_RESOLUTION, SCREENSHOT
from wirefox.integrations.adapters._util import (
    bounded_int,
    filter_in_scope_domains,
    is_candidate_host_in_scope,
    parse_csv_records,
    parse_json_document,
    parse_json_lines,
    parse_xml_document,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_FIERCE_RE = re.compile(r"Found:\s*([A-Za-z0-9._-]+)\.\s*\(([^)]+)\)")


def _write_seed_file(
    ctx: ExecutionContext,
    filename: str,
    *,
    max_inputs: int = 500,
) -> tuple[Path, list[str], int]:
    raw_seeds = ctx.params.get("domains") or ctx.params.get("subdomains") or [ctx.normalized_target]
    if isinstance(raw_seeds, str):
        raw_seeds = [line.strip() for line in raw_seeds.splitlines() if line.strip()]
    if not isinstance(raw_seeds, list):
        raise InputValidationError("domains/subdomains parameter must be a list or newline string")
    accepted, dropped = filter_in_scope_domains(
        [str(s) for s in raw_seeds[: max_inputs * 2]],
        ctx.engagement.domains,
        ctx.engagement.excluded_domains,
        max_items=max_inputs,
    )
    if not accepted:
        raise InputValidationError("no in-scope seed domains provided")
    seed_path = ctx.workdir / filename
    seed_path.write_text("\n".join(accepted) + "\n", encoding="utf-8")
    return seed_path, accepted, dropped


class DnsreconAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="dnsrecon",
        name="dnsrecon",
        module="active_recon",
        description="DNS enumeration and record discovery with JSON output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="dnsrecon",
        version_args=("-V",),
        fallback_version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install dnsrecon  # or apt install dnsrecon",
        docs_url="https://github.com/darkoperator/dnsrecon",
        license="GPL-2.0",
        verification="fixture_tested",
        target_kinds=("domain",),
        operations={
            "dns_enum": OperationSpec(
                name="dns_enum",
                description="Enumerate DNS records and subdomains for an authorized domain.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.ACTIVE,
                result_types=("dns_record", "subdomain", "ip"),
                timeout_seconds=600,
                target_kinds=("domain",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        scan_type = str(ctx.params.get("type") or "std").lower()
        if scan_type not in {"std", "brt", "srv", "axfr", "bing", "crt", "zonewalk"}:
            raise InputValidationError(f"unsupported dnsrecon scan type: {scan_type!r}")
        argv = [
            self.binary_path or "dnsrecon",
            "-d",
            ctx.normalized_target,
            "-t",
            scan_type,
            "-j",
            str(ctx.workdir / "dnsrecon.json"),
        ]
        if ctx.params.get("threads"):
            argv += ["--threads", str(max(1, min(int(ctx.params["threads"]), 16)))]
        if ctx.params.get("wordlist") and scan_type == "brt":
            wl = validated_local_path(ctx.params["wordlist"])
            argv += ["-D", str(wl)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "dnsrecon.json"
        if not report.exists():
            return AdapterOutput(errors=["dnsrecon did not produce its JSON report"])
        payload, errors = parse_json_document(report.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, list):
            return AdapterOutput(errors=errors or ["unexpected dnsrecon JSON shape"])

        items = []
        raw_names: list[str] = []
        dropped = 0
        for entry in payload[:5000]:
            if not isinstance(entry, dict):
                continue
            rtype = str(entry.get("type") or "").upper()
            name = str(entry.get("name") or "").strip().lower().rstrip(".")
            address = str(entry.get("address") or "").strip()
            target = str(entry.get("target") or "").strip()
            if name and not is_candidate_host_in_scope(name, ctx.engagement):
                dropped += 1
                continue
            if name:
                raw_names.append(name)
            if address:
                try:
                    ipaddress.ip_address(address)
                except ValueError:
                    pass
                else:
                    items.append(
                        ctx.item(
                            "ip",
                            address,
                            "dnsrecon",
                            attributes={"resolved_from": [name] if name else [], "record_type": rtype},
                        )
                    )
            val = address or target or str(entry.get("strings") or "")
            if val:
                items.append(
                    ctx.item(
                        "dns_record",
                        val,
                        "dnsrecon",
                        attributes={"record_type": rtype or "UNKNOWN", "name": name or ctx.normalized_target},
                    )
                )
        in_scope, scope_dropped = filter_in_scope_domains(
            raw_names, ctx.engagement.domains, ctx.engagement.excluded_domains
        )
        dropped += scope_dropped
        for sub in in_scope:
            items.append(ctx.item("subdomain", sub, "dnsrecon"))
        return AdapterOutput(
            items=items,
            errors=errors,
            metadata={"filtered_out_of_scope": dropped},
        )


class FierceAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="fierce",
        name="Fierce",
        module="active_recon",
        description="DNS reconnaissance and non-contiguous IP space locator.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="fierce",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install fierce",
        docs_url="https://github.com/mschwager/fierce",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("domain",),
        operations={
            "dns_enum": OperationSpec(
                name="dns_enum",
                description="Locate non-contiguous DNS/IP space for an authorized domain.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.ACTIVE,
                result_types=("subdomain", "ip", "dns_record"),
                timeout_seconds=600,
                target_kinds=("domain",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        argv = [self.binary_path or "fierce", "--domain", ctx.normalized_target]
        if ctx.params.get("delay"):
            argv += ["--delay", str(max(0.0, min(float(ctx.params["delay"]), 10.0)))]
        if ctx.params.get("wordlist"):
            wl = validated_local_path(ctx.params["wordlist"])
            argv += ["--subdomain-file", str(wl)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        raw_hosts: list[str] = []
        dropped = 0
        for line in output.stdout.splitlines():
            match = _FIERCE_RE.search(line)
            if not match:
                continue
            host = match.group(1).strip().lower().rstrip(".")
            ip_val = match.group(2).strip()
            if not is_candidate_host_in_scope(host, ctx.engagement):
                dropped += 1
                continue
            raw_hosts.append(host)
            try:
                ipaddress.ip_address(ip_val)
                items.append(ctx.item("ip", ip_val, "fierce", attributes={"resolved_from": [host]}))
            except ValueError:
                pass
        in_scope, scope_dropped = filter_in_scope_domains(
            raw_hosts, ctx.engagement.domains, ctx.engagement.excluded_domains
        )
        for sub in in_scope:
            items.append(ctx.item("subdomain", sub, "fierce"))
        return AdapterOutput(items=items, metadata={"filtered_out_of_scope": dropped + scope_dropped})


class DnsgenAdapter(CLIAdapter):
    scoped_path_params = (("wordlist", "path"),)
    spec = ToolSpec(
        key="dnsgen",
        name="dnsgen",
        module="active_recon",
        description="Generate scope-bounded domain name permutations from discovered subdomains.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="dnsgen",
        version_args=("--help",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install dnsgen",
        docs_url="https://github.com/ProjectAnte/dnsgen",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("domain",),
        operations={
            "subdomain_permutations": OperationSpec(
                name="subdomain_permutations",
                description="Generate bounded, scope-filtered domain name permutations offline.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain",),
                network=False,
                timeout_seconds=120,
                target_kinds=("domain",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        max_inputs = max(1, min(int(ctx.params.get("max_inputs") or 200), 500))
        seed_path, _, _ = _write_seed_file(ctx, "seeds.txt", max_inputs=max_inputs)
        argv = [self.binary_path or "dnsgen", str(seed_path)]
        if ctx.params.get("wordlist"):
            wl = validated_local_path(ctx.params["wordlist"])
            argv += ["-w", str(wl)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        max_outputs = max(1, min(int(ctx.params.get("max_outputs") or 1000), 5000))
        candidates = [line.strip() for line in output.stdout.splitlines() if line.strip()]
        in_scope, dropped = filter_in_scope_domains(
            candidates,
            ctx.engagement.domains,
            ctx.engagement.excluded_domains,
            max_items=max_outputs,
        )
        items = [
            ctx.item("subdomain", sub, "dnsgen", attributes={"generated": True})
            for sub in in_scope
        ]
        return AdapterOutput(
            items=items,
            metadata={"generated": len(in_scope), "filtered_out_of_scope": dropped, "max_outputs": max_outputs},
        )


class GotatorAdapter(CLIAdapter):
    scoped_path_params = (("perm_file", "path"),)
    spec = ToolSpec(
        key="gotator",
        name="gotator",
        module="active_recon",
        description="Fast scope-bounded subdomain permutation generator.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="gotator",
        version_args=("-version",),
        install_hint="go install github.com/Josue87/gotator@latest",
        docs_url="https://github.com/Josue87/gotator",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("domain",),
        operations={
            "subdomain_permutations": OperationSpec(
                name="subdomain_permutations",
                description="Generate bounded, scope-filtered DNS permutations offline.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.PASSIVE,
                result_types=("subdomain",),
                network=False,
                timeout_seconds=120,
                target_kinds=("domain",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        max_inputs = max(1, min(int(ctx.params.get("max_inputs") or 200), 500))
        seed_path, _, _ = _write_seed_file(ctx, "seeds.txt", max_inputs=max_inputs)
        depth = max(1, min(int(ctx.params.get("depth") or 1), 2))
        argv = [
            self.binary_path or "gotator",
            "-sub",
            str(seed_path),
            "-depth",
            str(depth),
            "-mindup",
            "-silent",
        ]
        if ctx.params.get("perm_file"):
            perm = validated_local_path(ctx.params["perm_file"])
            argv += ["-perm", str(perm)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        max_outputs = max(1, min(int(ctx.params.get("max_outputs") or 1000), 5000))
        candidates = [line.strip() for line in output.stdout.splitlines() if line.strip()]
        in_scope, dropped = filter_in_scope_domains(
            candidates,
            ctx.engagement.domains,
            ctx.engagement.excluded_domains,
            max_items=max_outputs,
        )
        items = [
            ctx.item("subdomain", sub, "gotator", attributes={"generated": True})
            for sub in in_scope
        ]
        return AdapterOutput(
            items=items,
            metadata={"generated": len(in_scope), "filtered_out_of_scope": dropped, "max_outputs": max_outputs},
        )


class MassDnsAdapter(CLIAdapter):
    scoped_path_params = (("resolvers_file", "path"),)
    spec = ToolSpec(
        key="massdns",
        name="MassDNS",
        module="active_recon",
        description="High-performance DNS stub resolver with scope filtering and wildcard suppression.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="massdns",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="apt install massdns  # or build blechschmidt/massdns",
        docs_url="https://github.com/blechschmidt/massdns",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("domain",),
        os_support=("linux", "macos"),
        operations={
            "bulk_resolve": OperationSpec(
                name="bulk_resolve",
                description="Resolve a bounded list of in-scope subdomains with wildcard suppression.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.ACTIVE,
                result_types=("subdomain", "ip", "dns_record"),
                timeout_seconds=600,
                target_kinds=("domain",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        max_inputs = max(1, min(int(ctx.params.get("max_inputs") or 500), 2000))
        hosts_file, _, _ = _write_seed_file(ctx, "hosts.txt", max_inputs=max_inputs)
        resolvers = validated_local_path(ctx.params.get("resolvers_file"))
        concurrency = max(1, min(int(ctx.params.get("concurrency") or 25), 200))
        record_type = str(ctx.params.get("record_type") or "A").upper()
        if record_type not in {"A", "AAAA", "CNAME", "TXT"}:
            raise InputValidationError(f"unsupported MassDNS record type: {record_type!r}")
        return [
            self.binary_path or "massdns",
            "-r",
            str(resolvers),
            "-t",
            record_type,
            "-o",
            "J",
            "-s",
            str(concurrency),
            "-q",
            str(hosts_file),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        ip_counts: dict[str, int] = {}
        parsed_entries: list[tuple[str, str, str]] = []
        for record in records[:5000]:
            if str(record.get("status") or "").upper() not in {"NOERROR", ""}:
                continue
            name = str(record.get("name") or "").strip().lower().rstrip(".")
            for ans in (record.get("data") or {}).get("answers") or []:
                if not isinstance(ans, dict):
                    continue
                rtype = str(ans.get("type") or "").upper()
                data = str(ans.get("data") or "").strip()
                if not name or not data:
                    continue
                parsed_entries.append((name, rtype, data))
                if rtype in {"A", "AAAA"}:
                    ip_counts[data] = ip_counts.get(data, 0) + 1

        wildcard_threshold = bounded_int(
            ctx.params.get("wildcard_threshold"), "wildcard_threshold", default=20, minimum=3, maximum=500
        )
        wildcard_ips = {ip for ip, count in ip_counts.items() if count >= wildcard_threshold}

        items = []
        raw_names: list[str] = []
        suppressed = 0
        dropped = 0
        for name, rtype, data in parsed_entries:
            if not is_candidate_host_in_scope(name, ctx.engagement):
                dropped += 1
                continue
            if rtype in {"A", "AAAA"} and data in wildcard_ips:
                suppressed += 1
                continue
            raw_names.append(name)
            if rtype in {"A", "AAAA"}:
                items.append(ctx.item("ip", data, "massdns", attributes={"resolved_from": [name]}))
            items.append(
                ctx.item("dns_record", data, "massdns", attributes={"record_type": rtype, "name": name})
            )
        in_scope, scope_dropped = filter_in_scope_domains(
            raw_names, ctx.engagement.domains, ctx.engagement.excluded_domains
        )
        dropped += scope_dropped
        for sub in in_scope:
            items.append(ctx.item("subdomain", sub, "massdns"))
        return AdapterOutput(
            items=items,
            errors=errors,
            metadata={
                "wildcard_ips": sorted(wildcard_ips),
                "wildcard_suppressed": suppressed,
                "filtered_out_of_scope": dropped,
            },
        )


class GowitnessAdapter(CLIAdapter):
    spec = ToolSpec(
        key="gowitness",
        name="Gowitness",
        module="active_recon",
        description="Headless web screenshot and HTTP metadata capture with JSONL output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="gowitness",
        version_args=("version",),
        install_hint="go install github.com/sensepost/gowitness@latest",
        docs_url="https://github.com/sensepost/gowitness",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "screenshot": OperationSpec(
                name="screenshot",
                description="Capture screenshot and HTTP status metadata for an authorized URL or host.",
                method=SCREENSHOT,
                safety=SafetyClass.ACTIVE,
                result_types=("web_application", "technology", "screenshot"),
                timeout_seconds=300,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        target = ctx.normalized_target
        if not target.startswith(("http://", "https://")):
            target = f"https://{target}"
        shots_dir = ctx.workdir / "screenshots"
        shots_dir.mkdir(parents=True, exist_ok=True)
        return [
            self.binary_path or "gowitness",
            "scan",
            "single",
            "--url",
            target,
            "--screenshot-path",
            str(shots_dir),
            "--write-jsonl",
            "--write-jsonl-file",
            str(ctx.workdir / "gowitness.jsonl"),
            "--timeout",
            str(max(5, min(int(ctx.params.get("request_timeout") or 15), 60))),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        jsonl_path = ctx.workdir / "gowitness.jsonl"
        errors: list[str] = []
        records: list[dict[str, Any]] = []
        if jsonl_path.exists():
            records, errors = parse_json_lines(jsonl_path.read_text(encoding="utf-8", errors="replace"))
        elif output.stdout.strip():
            records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records:
            url = str(record.get("url") or ctx.normalized_target)
            items.append(
                ctx.item(
                    "web_application",
                    url,
                    "gowitness",
                    attributes={
                        "title": record.get("title"),
                        "response_code": record.get("response_code"),
                        "screenshot_file": record.get("file_name"),
                    },
                )
            )
            for tech in record.get("technologies") or []:
                name = tech.get("value") if isinstance(tech, dict) else str(tech)
                if name:
                    items.append(ctx.item("technology", str(name), "gowitness", attributes={"url": url}))
        artifacts = []
        shots_dir = ctx.workdir / "screenshots"
        if shots_dir.exists():
            for shot in sorted(shots_dir.glob("*.png"))[:25]:
                artifacts.append(
                    self.read_artifact(
                        ctx,
                        f"screenshots/{shot.name}",
                        description=f"Gowitness screenshot {shot.name}",
                    )
                )
        artifacts = [art for art in artifacts if art is not None]
        for art in artifacts:
            items.append(ctx.item("screenshot", art.filename, "gowitness"))
        return AdapterOutput(items=items, artifacts=artifacts, errors=errors)


class EyeWitnessAdapter(CLIAdapter):
    spec = ToolSpec(
        key="eyewitness",
        name="EyeWitness",
        module="active_recon",
        description="Web application screenshot and header triage report generator.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="eyewitness",
        binary_aliases=("EyeWitness", "EyeWitness.py"),
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="apt install eyewitness  # or RedSiege/EyeWitness",
        docs_url="https://github.com/RedSiege/EyeWitness",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "screenshot": OperationSpec(
                name="screenshot",
                description="Capture web screenshots and server headers into an isolated report folder.",
                method=SCREENSHOT,
                safety=SafetyClass.ACTIVE,
                result_types=("web_application", "screenshot"),
                timeout_seconds=600,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        target = ctx.normalized_target
        if not target.startswith(("http://", "https://")):
            target = f"https://{target}"
        urls_file = ctx.workdir / "urls.txt"
        urls_file.write_text(f"{target}\n", encoding="utf-8")
        threads = max(1, min(int(ctx.params.get("threads") or 4), 10))
        timeout = max(5, min(int(ctx.params.get("request_timeout") or 15), 60))
        return [
            self.binary_path or "eyewitness",
            "--web",
            "-f",
            str(urls_file),
            "-d",
            str(ctx.workdir / "ew"),
            "--no-prompt",
            "--threads",
            str(threads),
            "--timeout",
            str(timeout),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        ew_dir = ctx.workdir / "ew"
        if not ew_dir.exists():
            return AdapterOutput(errors=["eyewitness did not produce report output directory"])
        items = []
        errors: list[str] = []
        csv_file = ew_dir / "report.csv"
        if csv_file.exists():
            rows, csv_errs = parse_csv_records(csv_file.read_text(encoding="utf-8", errors="replace"))
            errors.extend(csv_errs)
            for row in rows:
                url = row.get("URL") or row.get("url") or ctx.normalized_target
                items.append(
                    ctx.item(
                        "web_application",
                        url,
                        "eyewitness",
                        attributes={
                            "title": row.get("Page Title") or row.get("title"),
                            "status": row.get("Status Code") or row.get("status"),
                            "category": row.get("Category"),
                        },
                    )
                )
        xml_file = ew_dir / "report.xml"
        if xml_file.exists() and not items:
            root, xml_errs = parse_xml_document(xml_file.read_text(encoding="utf-8", errors="replace"))
            errors.extend(xml_errs)
            if root is not None:
                for server in root.findall(".//server"):
                    url = server.findtext("url") or ctx.normalized_target
                    items.append(
                        ctx.item(
                            "web_application",
                            url,
                            "eyewitness",
                            attributes={"title": server.findtext("title")},
                        )
                    )
        artifacts = []
        screens_dir = ew_dir / "screens"
        if screens_dir.exists():
            for png in sorted(screens_dir.glob("*.png"))[:25]:
                art = self.read_artifact(
                    ctx,
                    f"ew/screens/{png.name}",
                    description=f"EyeWitness screenshot {png.name}",
                )
                if art is not None:
                    artifacts.append(art)
                    items.append(ctx.item("screenshot", png.name, "eyewitness"))
        return AdapterOutput(items=items, artifacts=artifacts, errors=errors)
