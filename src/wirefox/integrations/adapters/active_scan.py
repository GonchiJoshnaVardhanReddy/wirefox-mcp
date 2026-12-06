"""Active network and HTTP probing adapters."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.permissions import (
    DNS_RESOLUTION,
    HTTP_PROBE,
    PORT_SCAN,
    SERVICE_DETECTION,
    VULN_SCAN,
)
from wirefox.core.validation import validate_port_spec
from wirefox.integrations.adapters._util import (
    bounded_int,
    parse_json_lines,
    safe_int,
    validate_cli_token,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class NmapAdapter(CLIAdapter):
    spec = ToolSpec(
        key="nmap",
        name="Nmap",
        module="active_recon",
        description="Host discovery, port scanning, service detection and NSE assessment.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="nmap",
        version_args=("--version",),
        install_hint="apt install nmap  # Arch: pacman -S nmap",
        docs_url="https://nmap.org/book/man.html",
        license="NPSL",
        verification="tested",
        target_kinds=("domain", "ip", "cidr"),
        operations={
            "host_discovery": OperationSpec(
                name="host_discovery",
                description="Discover live hosts without port scanning (-sn).",
                method=PORT_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("ip", "subdomain"),
            ),
            "port_scan": OperationSpec(
                name="port_scan",
                description="TCP connect port discovery.",
                method=PORT_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("ip", "port"),
            ),
            "service_detection": OperationSpec(
                name="service_detection",
                description="Port scan with service/version detection.",
                method=SERVICE_DETECTION,
                safety=SafetyClass.ACTIVE,
                result_types=("ip", "port", "service"),
            ),
            "vulnerability_scan": OperationSpec(
                name="vulnerability_scan",
                description="NSE vuln script assessment; intrusive, approval required.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("ip", "port", "service", "nmap_script", "finding"),
                requires_approval=True,
                timeout_seconds=1800,
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        argv = [self.binary_path or "nmap", "-oX", "-", "-T4", "--max-retries", "2"]
        if ctx.operation == "host_discovery":
            argv.append("-sn")
        else:
            if params.get("skip_host_discovery", True):
                argv.append("-Pn")
            scan_type = str(params.get("scan_type") or "connect").lower()
            if scan_type not in {"connect", "syn"}:
                raise InputValidationError(f"unsupported Nmap scan_type: {scan_type!r}")
            argv.append("-sS" if scan_type == "syn" else "-sT")
            if ctx.operation in {"service_detection", "vulnerability_scan"}:
                vi = bounded_int(params.get("version_intensity"), "version_intensity", default=5, minimum=0, maximum=9)
                argv += ["-sV", "--version-intensity", str(vi)]
            if params.get("scripts"):
                if ctx.operation != "vulnerability_scan":
                    raise InputValidationError(
                        "custom NSE scripts are only allowed during approval-gated vulnerability_scan"
                    )
                scripts = validate_cli_token(
                    params["scripts"],
                    "scripts",
                    pattern=re.compile(r"[A-Za-z0-9_][A-Za-z0-9_,.\-]*"),
                    max_length=200,
                )
                argv += ["--script", scripts]
            elif ctx.operation == "vulnerability_scan":
                argv += ["--script", "vuln"]
            if params.get("ports"):
                argv += ["-p", validate_port_spec(str(params["ports"]))]
            elif params.get("top_ports"):
                top_ports = bounded_int(params.get("top_ports"), "top_ports", default=100, minimum=1, maximum=65535)
                argv += ["--top-ports", str(top_ports)]
            else:
                argv += ["-p", "1-1000"]
        if params.get("max_rate"):
            max_rate = bounded_int(params.get("max_rate"), "max_rate", default=500, minimum=1, maximum=100000)
            argv += ["--max-rate", str(max_rate)]
        if params.get("host_timeout"):
            host_timeout = bounded_int(params.get("host_timeout"), "host_timeout", default=60, minimum=10, maximum=3600)
            argv += ["--host-timeout", f"{host_timeout}s"]
        if params.get("os_detection"):
            argv.append("-O")
        argv += ["--", ctx.normalized_target]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        findings = []
        errors: list[str] = []
        if not output.stdout.strip():
            return AdapterOutput(errors=["nmap produced no XML output"])
        try:
            root = ET.fromstring(output.stdout)
        except ET.ParseError as exc:
            return AdapterOutput(errors=[f"malformed nmap XML: {exc}"])
        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.get("state") not in {"up", "unknown"}:
                continue
            addresses = [
                address.get("addr")
                for address in host.findall("address")
                if address.get("addr") and address.get("addrtype") in {"ipv4", "ipv6"}
            ]
            hostnames = [
                hostname.get("name")
                for hostname in host.findall("./hostnames/hostname")
                if hostname.get("name")
            ]
            for address in addresses:
                items.append(ctx.item("ip", str(address), "nmap"))
            for hostname in hostnames:
                items.append(ctx.item("subdomain", str(hostname).lower(), "nmap", attributes={"addresses": addresses}))
            for port in host.findall("./ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = safe_int(port.get("portid"))
                if portid is None:
                    continue
                protocol = port.get("protocol") or "tcp"
                host_value = addresses[0] if addresses else (hostnames[0] if hostnames else ctx.normalized_target)
                items.append(
                    ctx.item(
                        "port",
                        f"{host_value}:{portid}/{protocol}",
                        "nmap",
                        attributes={"host": host_value, "port": portid, "protocol": protocol},
                    )
                )
                service = port.find("service")
                if service is not None:
                    name = service.get("name")
                    product = service.get("product")
                    version = service.get("version")
                    items.append(
                        ctx.item(
                            "service",
                            f"{product or name or 'unknown'} on {host_value}:{portid}/{protocol}",
                            "nmap",
                            attributes={
                                "host": host_value,
                                "port": portid,
                                "protocol": protocol,
                                "name": name,
                                "product": product,
                                "version": version,
                                "extrainfo": service.get("extrainfo"),
                                "cpe": [cpe.text for cpe in service.findall("cpe") if cpe.text],
                            },
                        )
                    )
                for script in port.findall("script"):
                    script_id = script.get("id") or "nse"
                    script_output = (script.get("output") or "")[:8000]
                    items.append(
                        ctx.item(
                            "nmap_script",
                            script_id,
                            "nmap",
                            attributes={"host": host_value, "port": portid, "output": script_output},
                        )
                    )
                    if ctx.operation == "vulnerability_scan" and (
                        "VULNERABLE" in script_output.upper() or "State: VULNERABLE" in script_output
                    ):
                        cves = sorted({match.upper() for match in _CVE_RE.findall(script_output)})
                        findings.append(
                            ctx.finding(
                                title=f"Nmap NSE reported a vulnerability: {script_id}",
                                severity="unknown",
                                description=script_output[:4000],
                                endpoint=f"{host_value}:{portid}",
                                cve_ids=cves,
                                confidence=None,
                                remediation="Validate the reported issue manually before remediation planning.",
                                attributes={"script": script_id, "host": host_value, "port": portid},
                            )
                        )
            for script in host.findall("./hostscript/script"):
                script_id = script.get("id") or "nse"
                script_output = (script.get("output") or "")[:8000]
                items.append(
                    ctx.item(
                        "nmap_script",
                        script_id,
                        "nmap",
                        attributes={"host": addresses[0] if addresses else ctx.normalized_target, "output": script_output},
                    )
                )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class NaabuAdapter(CLIAdapter):
    spec = ToolSpec(
        key="naabu",
        name="Naabu",
        module="active_recon",
        description="Fast TCP port discovery with JSON output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="naabu",
        version_args=("-version",),
        install_hint="go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        docs_url="https://github.com/projectdiscovery/naabu",
        license="MIT",
        verification="template",
        target_kinds=("domain", "ip", "cidr"),
        operations={
            "port_scan": OperationSpec(
                name="port_scan",
                description="Discover open TCP ports.",
                method=PORT_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("ip", "port"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        scan_type = validate_cli_token(params.get("scan_type") or "connect", "scan_type").lower()
        if scan_type not in {"connect", "syn", "c", "s"}:
            raise InputValidationError(f"unsupported Naabu scan_type: {scan_type!r}")
        rate_limit = bounded_int(params.get("rate_limit"), "rate_limit", default=1000, minimum=1, maximum=100000)
        argv = [
            self.binary_path or "naabu",
            "-host",
            ctx.normalized_target,
            "-json",
            "-silent",
            "-s",
            scan_type,
            "-rate",
            str(rate_limit),
        ]
        if params.get("ports"):
            argv += ["-p", validate_port_spec(str(params["ports"]))]
        elif params.get("top_ports"):
            top_ports = bounded_int(params.get("top_ports"), "top_ports", default=100, minimum=1, maximum=65535)
            argv += ["-top-ports", str(top_ports)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records:
            host = record.get("ip") or record.get("host")
            port = safe_int(record.get("port"))
            if host and port:
                if record.get("ip"):
                    items.append(ctx.item("ip", str(record["ip"]), "naabu", attributes={"hostname": record.get("host")}))
                items.append(
                    ctx.item(
                        "port",
                        f"{host}:{port}",
                        "naabu",
                        attributes={
                            "host": host,
                            "port": port,
                            "protocol": record.get("protocol") or "tcp",
                            "hostname": record.get("host") if record.get("ip") else None,
                        },
                    )
                )
        return AdapterOutput(items=items, errors=errors)


class MasscanAdapter(CLIAdapter):
    spec = ToolSpec(
        key="masscan",
        name="Masscan",
        module="active_recon",
        description="High-speed port discovery for authorized IP ranges (requires privileges).",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="masscan",
        version_args=("--version",),
        install_hint="apt install masscan  # Arch: pacman -S masscan",
        docs_url="https://github.com/robertdavidgraham/masscan",
        license="AGPL-3.0",
        verification="template",
        target_kinds=("ip", "cidr"),
        operations={
            "port_scan": OperationSpec(
                name="port_scan",
                description="High-speed port scan of an authorized IP range.",
                method=PORT_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("ip", "port"),
                target_kinds=("ip", "cidr"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        ports = validate_port_spec(str(params.get("ports") or "1-1000"))
        rate = max(1, min(int(params.get("rate_limit") or 1000), 100000))
        return [
            self.binary_path or "masscan",
            ctx.normalized_target,
            "-p",
            ports,
            "--rate",
            str(rate),
            "-oJ",
            str(ctx.workdir / "masscan.json"),
            "--wait",
            "3",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "masscan.json"
        if not path.exists():
            return AdapterOutput(errors=["masscan did not produce its JSON output file"])
        import json

        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            return AdapterOutput(errors=[f"malformed masscan JSON: {exc.msg}"])
        items = []
        for host in payload if isinstance(payload, list) else []:
            ip = host.get("ip")
            if ip:
                items.append(ctx.item("ip", str(ip), "masscan"))
            for port in host.get("ports") or []:
                if port.get("status") != "open":
                    continue
                portid = safe_int(port.get("port"))
                if ip and portid:
                    items.append(
                        ctx.item(
                            "port",
                            f"{ip}:{portid}/{port.get('proto') or 'tcp'}",
                            "masscan",
                            attributes={"host": ip, "port": portid, "protocol": port.get("proto") or "tcp"},
                        )
                    )
        return AdapterOutput(items=items)


class RustScanAdapter(CLIAdapter):
    spec = ToolSpec(
        key="rustscan",
        name="RustScan",
        module="active_recon",
        description="Fast port discovery with greppable output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="rustscan",
        version_args=("--version",),
        install_hint="cargo install rustscan  # or download a release binary",
        docs_url="https://github.com/bee-san/RustScan",
        license="GPL-3.0",
        verification="template",
        target_kinds=("domain", "ip"),
        operations={
            "port_scan": OperationSpec(
                name="port_scan",
                description="Fast TCP port discovery.",
                method=PORT_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("ip", "port"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        argv = [self.binary_path or "rustscan", "-a", ctx.normalized_target, "--greppable", "--ulimit", "5000"]
        if params.get("ports"):
            argv += ["-p", validate_port_spec(str(params["ports"]))]
        if params.get("batch_size"):
            batch_size = bounded_int(params.get("batch_size"), "batch_size", default=500, minimum=1, maximum=65535)
            argv += ["-b", str(batch_size)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        for line in output.stdout.splitlines():
            match = re.match(r"^\s*(\S+)\s*->\s*\[([^\]]+)\]", line)
            if match:
                host = match.group(1)
                for port_text in match.group(2).split(","):
                    port = safe_int(port_text.strip())
                    if port:
                        items.append(
                            ctx.item(
                                "port",
                                f"{host}:{port}/tcp",
                                "rustscan",
                                attributes={"host": host, "port": port, "protocol": "tcp"},
                            )
                        )
                continue
            match = re.match(r"^\s*Open\s+(\S+):(\d+)", line, re.IGNORECASE)
            if match:
                host, port_text = match.group(1), match.group(2)
                items.append(
                    ctx.item(
                        "port",
                        f"{host}:{port_text}/tcp",
                        "rustscan",
                        attributes={"host": host, "port": safe_int(port_text), "protocol": "tcp"},
                    )
                )
        return AdapterOutput(items=items)


class HttpxAdapter(CLIAdapter):
    spec = ToolSpec(
        key="httpx",
        name="httpx",
        module="active_recon",
        description="HTTP probing, status/title/tech/TLS fingerprinting with JSONL output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="httpx",
        binary_aliases=("httpx-toolkit",),
        version_args=("-version",),
        compatibility_markers=("current version", "projectdiscovery"),
        incompatible_markers=("no such option", "usage: httpx [options]"),
        install_hint="go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
        docs_url="https://github.com/projectdiscovery/httpx",
        license="MIT",
        verification="tested",
        target_kinds=("domain", "url", "ip"),
        operations={
            "http_probe": OperationSpec(
                name="http_probe",
                description="Probe HTTP(S) services and collect metadata.",
                method=HTTP_PROBE,
                safety=SafetyClass.ACTIVE,
                result_types=("web_application", "endpoint", "technology", "http_status", "http_server", "ip", "certificate"),
            )
        },
    )

    @staticmethod
    def _is_python_httpx_script(path: str) -> bool:
        """Detect Python's httpx CLI wrapper on Debian/Kali so ProjectDiscovery httpx-toolkit wins."""
        candidate = Path(path)
        try:
            if not candidate.is_file():
                return False
            with candidate.open("rb") as handle:
                head = handle.read(512).lower()
        except OSError:
            return False
        if not head.startswith(b"#!") or b"python" not in head:
            return False
        return b"httpx-toolkit" not in head and (b"httpx" in head or b"rich_click" in head)

    def discover_candidates(self) -> list[Any]:
        candidates = super().discover_candidates()
        filtered = [
            c
            for c in candidates
            if not (c.binary_path and self._is_python_httpx_script(c.binary_path))
        ]
        return filtered if filtered else candidates

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        if params.get("follow_redirects"):
            raise InputValidationError(
                "follow_redirects is disabled in httpx to prevent unvalidated SSRF redirects; "
                "use ScopeEngine.check_redirects before probing redirect chains"
            )
        req_timeout = bounded_int(params.get("request_timeout"), "request_timeout", default=10, minimum=1, maximum=120)
        rate_limit = bounded_int(params.get("rate_limit"), "rate_limit", default=50, minimum=1, maximum=10000)
        threads = bounded_int(params.get("threads"), "threads", default=10, minimum=1, maximum=200)
        return [
            self.binary_path or "httpx",
            "-u",
            ctx.normalized_target,
            "-json",
            "-silent",
            "-no-color",
            "-timeout",
            str(req_timeout),
            "-rl",
            str(rate_limit),
            "-t",
            str(threads),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records:
            url = record.get("url") or record.get("final_url")
            if url:
                items.append(
                    ctx.item(
                        "web_application",
                        str(url),
                        "httpx",
                        attributes={
                            "status_code": record.get("status_code"),
                            "title": record.get("title"),
                            "webserver": record.get("webserver"),
                            "content_type": record.get("content_type"),
                            "content_length": record.get("content_length"),
                            "host": record.get("host"),
                            "port": record.get("port"),
                            "scheme": record.get("scheme"),
                            "cdn": record.get("cdn"),
                            "cname": record.get("cname"),
                            "final_url": record.get("final_url"),
                            "redirect_location": record.get("redirect_location"),
                        },
                    )
                )
            if record.get("status_code") is not None:
                items.append(
                    ctx.item(
                        "http_status",
                        str(record["status_code"]),
                        "httpx",
                        attributes={"url": url},
                    )
                )
            if record.get("webserver"):
                items.append(ctx.item("http_server", str(record["webserver"]), "httpx", attributes={"url": url}))
            for tech in record.get("tech") or []:
                items.append(ctx.item("technology", str(tech), "httpx", attributes={"url": url}))
            if record.get("ip"):
                items.append(ctx.item("ip", str(record["ip"]), "httpx", attributes={"url": url}))
            tls = record.get("tls") or {}
            if isinstance(tls, dict) and tls:
                items.append(
                    ctx.item(
                        "certificate",
                        str(tls.get("subject_cn") or tls.get("issuer_cn") or url),
                        "httpx",
                        attributes={
                            "url": url,
                            "subject_cn": tls.get("subject_cn"),
                            "issuer_cn": tls.get("issuer_cn"),
                            "not_before": tls.get("not_before"),
                            "not_after": tls.get("not_after"),
                            "cipher": tls.get("cipher"),
                            "version": tls.get("version"),
                            "names": tls.get("subject_an") or [],
                        },
                    )
                )
            path = record.get("path")
            if url and path and path not in {"", "/"}:
                items.append(
                    ctx.item(
                        "endpoint",
                        str(url),
                        "httpx",
                        attributes={"status_code": record.get("status_code"), "method": record.get("method")},
                    )
                )
        return AdapterOutput(items=items, errors=errors)


class DnsxAdapter(CLIAdapter):
    spec = ToolSpec(
        key="dnsx",
        name="dnsx",
        module="active_recon",
        description="Bulk DNS resolution with JSON output.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="dnsx",
        version_args=("-version",),
        install_hint="go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
        docs_url="https://github.com/projectdiscovery/dnsx",
        license="MIT",
        verification="template",
        target_kinds=("domain",),
        operations={
            "dns_lookup": OperationSpec(
                name="dns_lookup",
                description="Resolve DNS records and addresses.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.ACTIVE,
                result_types=("dns_record", "ip"),
                target_kinds=("domain",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "dnsx",
            "-d",
            ctx.normalized_target,
            "-json",
            "-silent",
            "-a",
            "-aaaa",
            "-mx",
            "-ns",
            "-txt",
            "-cname",
            "-soa",
            "-resp",
            "-rl",
            str(max(1, min(int(ctx.params.get("rate_limit") or 100), 10000))),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        for record in records:
            host = record.get("host") or ctx.normalized_target
            for record_type, keys in {
                "A": ("a",),
                "AAAA": ("aaaa",),
                "MX": ("mx",),
                "NS": ("ns",),
                "TXT": ("txt",),
                "CNAME": ("cname",),
                "SOA": ("soa",),
            }.items():
                for key in keys:
                    values = record.get(key) or []
                    if isinstance(values, str):
                        values = [values]
                    for value in values:
                        items.append(
                            ctx.item(
                                "dns_record",
                                str(value),
                                "dnsx",
                                attributes={"record_type": record_type, "name": host},
                            )
                        )
                        if record_type in {"A", "AAAA"}:
                            items.append(
                                ctx.item(
                                    "ip",
                                    str(value),
                                    "dnsx",
                                    attributes={"resolved_from": [host], "record_type": record_type},
                                )
                            )
        return AdapterOutput(items=items, errors=errors)
