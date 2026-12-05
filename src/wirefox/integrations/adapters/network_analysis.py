"""Network traffic analysis, IDS log parsing and local discovery adapters."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import TRAFFIC_ANALYSIS
from wirefox.core.sanitization import redact_text
from wirefox.integrations.adapters._util import (
    as_list,
    bounded_int,
    parse_csv_records,
    parse_json_lines,
    safe_int,
    validate_cli_token,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_ARP_LINE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s*(.*)$")
_NETDISCOVER_RE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s+\d+\s+\d+\s+(.*)$")
_SNORT_ALERT_RE = re.compile(r"\[\*\*\]\s*\[[^\]]+\]\s*(.+?)\s*\[\*\*\].*?(\d+\.\d+\.\d+\.\d+(?::\d+)?)\s*->\s*(\d+\.\d+\.\d+\.\d+(?::\d+)?)")


class TSharkAdapter(CLIAdapter):
    scoped_path_params = (("pcap", "pcap"),)
    spec = ToolSpec(
        key="tshark",
        name="TShark / Wireshark",
        module="network",
        description=(
            "Protocol metadata extraction, DNS/HTTP dissection and bounded packet capture "
            "(offline PCAP analysis prioritized; live interface capture requires explicit "
            "interface authorization and human approval)."
        ),
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="tshark",
        version_args=("--version",),
        install_hint="apt install tshark  # Arch: pacman -S wireshark-cli",
        docs_url="https://www.wireshark.org/docs/man-pages/tshark.html",
        license="GPL-2.0",
        verification="fixture_tested",
        target_kinds=("pcap", "interface"),
        operations={
            "pcap_summary": OperationSpec(
                name="pcap_summary",
                description="Extract bounded IP, port, DNS and HTTP host metadata from an offline PCAP.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("pcap_reference", "ip", "dns_record", "domain"),
                network=False,
                timeout_seconds=300,
                target_kinds=("pcap",),
            ),
            "pcap_protocols": OperationSpec(
                name="pcap_protocols",
                description="Summarize protocol hierarchy statistics in an offline PCAP.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("pcap_reference",),
                network=False,
                timeout_seconds=300,
                target_kinds=("pcap",),
            ),
            "pcap_dns_http": OperationSpec(
                name="pcap_dns_http",
                description="Extract structured DNS, HTTP and TLS handshake JSON metadata from a PCAP.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("dns_record", "endpoint", "ip"),
                network=False,
                timeout_seconds=300,
                target_kinds=("pcap",),
            ),
            "live_capture": OperationSpec(
                name="live_capture",
                description="Bounded live capture on an explicitly authorized interface (requires human approval).",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.SENSITIVE,
                result_types=("pcap_reference",),
                network=False,
                requires_approval=True,
                timeout_seconds=300,
                target_kinds=("interface",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "tshark"
        max_packets = max(1, min(int(ctx.params.get("max_packets") or 500), 10000))
        if ctx.operation == "live_capture":
            duration = max(1, min(int(ctx.params.get("duration_seconds") or 15), 120))
            return [
                binary,
                "-i",
                ctx.normalized_target,
                "-a",
                f"duration:{duration}",
                "-c",
                str(max_packets),
                "-w",
                str(ctx.workdir / "capture.pcapng"),
            ]
        pcap = validated_local_path(ctx.params.get("pcap") or ctx.normalized_target)
        if ctx.operation == "pcap_protocols":
            return [binary, "-r", str(pcap), "-q", "-z", "io,phs"]
        if ctx.operation == "pcap_dns_http":
            return [
                binary,
                "-r",
                str(pcap),
                "-Y",
                "dns || http || tls.handshake",
                "-T",
                "ek",
                "-c",
                str(max_packets),
            ]
        return [
            binary,
            "-r",
            str(pcap),
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=,",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "tcp.dstport",
            "-e",
            "dns.qry.name",
            "-e",
            "http.host",
            "-c",
            str(max_packets),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        if ctx.operation == "live_capture":
            cap = self.read_artifact(ctx, "capture.pcapng", description="Bounded TShark packet capture")
            items = [ctx.item("interface", ctx.normalized_target, "tshark")]
            if cap is not None:
                items.append(ctx.item("pcap_reference", cap.filename, "tshark", attributes={"size": len(cap.data)}))
            return AdapterOutput(items=items, artifacts=[cap] if cap else [])

        if ctx.operation == "pcap_protocols":
            return AdapterOutput(
                items=[ctx.item("pcap_reference", ctx.normalized_target, "tshark", attributes={"hierarchy": output.stdout[:4000]})]
            )

        if ctx.operation == "pcap_dns_http":
            records, errors = parse_json_lines(output.stdout)
            items = [ctx.item("pcap_reference", ctx.normalized_target, "tshark")]
            for rec in records[:2000]:
                layers = rec.get("layers") or {}
                if not isinstance(layers, dict):
                    continue
                for ip in (*as_list(layers.get("ip_ip_src")), *as_list(layers.get("ip_ip_dst"))):
                    if isinstance(ip, str) and ip:
                        items.append(ctx.item("ip", ip, "tshark"))
                for qry in as_list(layers.get("dns_dns_qry_name")):
                    if isinstance(qry, str) and qry:
                        items.append(ctx.item("dns_record", qry, "tshark", attributes={"record_type": "QUERY"}))
                for host in as_list(layers.get("http_http_host")):
                    if isinstance(host, str) and host:
                        items.append(ctx.item("endpoint", redact_text(f"http://{host}"), "tshark"))
            return AdapterOutput(items=items, errors=errors)

        rows, errors = parse_csv_records(output.stdout)
        items = [ctx.item("pcap_reference", ctx.normalized_target, "tshark")]
        for row in rows[:2000]:
            for key in ("ip.src", "ip.dst"):
                val = (row.get(key) or "").strip()
                if val:
                    items.append(ctx.item("ip", val, "tshark"))
            if row.get("dns.qry.name"):
                items.append(ctx.item("dns_record", row["dns.qry.name"], "tshark", attributes={"record_type": "QUERY"}))
            if row.get("http.host"):
                items.append(ctx.item("endpoint", redact_text(f"http://{row['http.host']}"), "tshark"))
        return AdapterOutput(items=items, errors=errors)


class TcpdumpAdapter(CLIAdapter):
    scoped_path_params = (("pcap", "pcap"),)
    spec = ToolSpec(
        key="tcpdump",
        name="tcpdump",
        module="network",
        description="Packet inspection and bounded capture with explicit interface authorization.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="tcpdump",
        version_args=("--version",),
        install_hint="apt install tcpdump  # Arch: pacman -S tcpdump",
        docs_url="https://www.tcpdump.org/",
        license="BSD-3-Clause",
        verification="fixture_tested",
        target_kinds=("pcap", "interface"),
        os_support=("linux", "macos"),
        operations={
            "pcap_inspect": OperationSpec(
                name="pcap_inspect",
                description="Inspect bounded packet summaries from an offline PCAP file.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("pcap_reference",),
                network=False,
                timeout_seconds=180,
                target_kinds=("pcap",),
            ),
            "live_capture": OperationSpec(
                name="live_capture",
                description="Capture bounded packets on an explicitly authorized network interface (approval required).",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.SENSITIVE,
                result_types=("pcap_reference",),
                network=False,
                requires_approval=True,
                timeout_seconds=300,
                target_kinds=("interface",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "tcpdump"
        max_packets = max(1, min(int(ctx.params.get("max_packets") or 500), 10000))
        if ctx.operation == "live_capture":
            return [
                binary,
                "-i",
                ctx.normalized_target,
                "-nn",
                "-c",
                str(max_packets),
                "-w",
                str(ctx.workdir / "tcpdump.pcap"),
            ]
        pcap = validated_local_path(ctx.params.get("pcap") or ctx.normalized_target)
        return [binary, "-nn", "-r", str(pcap), "-c", str(max_packets)]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        if ctx.operation == "live_capture":
            cap = self.read_artifact(ctx, "tcpdump.pcap", description="Bounded tcpdump packet capture")
            items = [ctx.item("interface", ctx.normalized_target, "tcpdump")]
            if cap is not None:
                items.append(ctx.item("pcap_reference", cap.filename, "tcpdump", attributes={"size": len(cap.data)}))
            return AdapterOutput(items=items, artifacts=[cap] if cap else [])
        lines = [line for line in output.stdout.splitlines() if line.strip()]
        return AdapterOutput(
            items=[ctx.item("pcap_reference", ctx.normalized_target, "tcpdump", attributes={"packet_lines": len(lines)})]
        )


class ZeekAdapter(CLIAdapter):
    spec = ToolSpec(
        key="zeek",
        name="Zeek",
        module="network",
        description="Offline PCAP network security monitor producing structured JSON protocol logs.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="zeek",
        version_args=("--version",),
        install_hint="https://docs.zeek.org/en/master/install.html",
        docs_url="https://docs.zeek.org/",
        license="BSD-3-Clause",
        verification="fixture_tested",
        target_kinds=("pcap",),
        os_support=("linux", "macos"),
        operations={
            "pcap_analyze": OperationSpec(
                name="pcap_analyze",
                description="Process an offline PCAP with Zeek JSON logs (conn, dns, http, ssl, notice).",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("pcap_reference", "ip", "dns_record", "endpoint", "finding"),
                network=False,
                timeout_seconds=600,
                target_kinds=("pcap",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        pcap = validated_local_path(ctx.params.get("pcap") or ctx.normalized_target)
        return [
            self.binary_path or "zeek",
            "-C",
            "-r",
            str(pcap),
            "LogAscii::use_json=T",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = [ctx.item("pcap_reference", ctx.normalized_target, "zeek")]
        findings = []
        errors: list[str] = []

        conn_log = ctx.workdir / "conn.log"
        if conn_log.exists():
            recs, errs = parse_json_lines(conn_log.read_text(encoding="utf-8", errors="replace"))
            errors.extend(errs)
            for rec in recs[:2000]:
                for k in ("id.orig_h", "id.resp_h"):
                    if rec.get(k):
                        items.append(ctx.item("ip", str(rec[k]), "zeek"))

        dns_log = ctx.workdir / "dns.log"
        if dns_log.exists():
            recs, errs = parse_json_lines(dns_log.read_text(encoding="utf-8", errors="replace"))
            errors.extend(errs)
            for rec in recs[:2000]:
                if rec.get("query"):
                    items.append(
                        ctx.item(
                            "dns_record",
                            str(rec["query"]),
                            "zeek",
                            attributes={"record_type": rec.get("qtype_name") or "QUERY"},
                        )
                    )

        http_log = ctx.workdir / "http.log"
        if http_log.exists():
            recs, errs = parse_json_lines(http_log.read_text(encoding="utf-8", errors="replace"))
            errors.extend(errs)
            for rec in recs[:2000]:
                host = rec.get("host")
                uri = rec.get("uri") or "/"
                if host:
                    items.append(ctx.item("endpoint", redact_text(f"http://{host}{uri}"), "zeek"))

        notice_log = ctx.workdir / "notice.log"
        if notice_log.exists():
            recs, errs = parse_json_lines(notice_log.read_text(encoding="utf-8", errors="replace"))
            errors.extend(errs)
            for rec in recs[:1000]:
                findings.append(
                    ctx.finding(
                        title=f"Zeek notice: {rec.get('note') or 'Notice'}",
                        severity="medium",
                        description=redact_text(str(rec.get("msg") or ""))[:4000],
                        endpoint=str(rec.get("dst") or rec.get("src") or ctx.normalized_target),
                    )
                )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class SuricataAdapter(CLIAdapter):
    scoped_path_params = (("pcap", "pcap"),)
    spec = ToolSpec(
        key="suricata",
        name="Suricata",
        module="network",
        description="Offline PCAP intrusion detection and EVE JSON metadata extraction.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="suricata",
        version_args=("-V",),
        install_hint="apt install suricata  # Arch: pacman -S suricata",
        docs_url="https://docs.suricata.io/",
        license="GPL-2.0",
        verification="fixture_tested",
        target_kinds=("pcap",),
        operations={
            "pcap_ids": OperationSpec(
                name="pcap_ids",
                description="Analyze an offline PCAP with Suricata and parse EVE JSON alerts/events.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "pcap_reference", "ip", "dns_record", "endpoint"),
                network=False,
                timeout_seconds=600,
                target_kinds=("pcap",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        pcap = validated_local_path(ctx.params.get("pcap") or ctx.normalized_target)
        return [
            self.binary_path or "suricata",
            "-r",
            str(pcap),
            "-l",
            str(ctx.workdir),
            "-k",
            "none",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        eve = ctx.workdir / "eve.json"
        if not eve.exists():
            return AdapterOutput(errors=["suricata did not produce eve.json"])
        records, errors = parse_json_lines(eve.read_text(encoding="utf-8", errors="replace"))
        items = [ctx.item("pcap_reference", ctx.normalized_target, "suricata")]
        findings = []
        sev_map = {1: "high", 2: "medium", 3: "low"}
        for rec in records[:5000]:
            etype = rec.get("event_type")
            for k in ("src_ip", "dest_ip"):
                if rec.get(k):
                    items.append(ctx.item("ip", str(rec[k]), "suricata"))
            if etype == "alert" and isinstance(rec.get("alert"), dict):
                alert = rec["alert"]
                findings.append(
                    ctx.finding(
                        title=f"Suricata: {alert.get('signature') or 'Alert'}",
                        severity=normalize_severity(sev_map.get(safe_int(alert.get("severity")) or 0, "unknown")),
                        description=f"Category: {alert.get('category')}; {rec.get('src_ip')} -> {rec.get('dest_ip')}:{rec.get('dest_port')}",
                        endpoint=f"{rec.get('dest_ip')}:{rec.get('dest_port') or ''}".rstrip(":"),
                        attributes={"signature_id": alert.get("signature_id"), "category": alert.get("category")},
                    )
                )
            elif etype == "dns" and isinstance(rec.get("dns"), dict) and rec["dns"].get("rrname"):
                items.append(ctx.item("dns_record", str(rec["dns"]["rrname"]), "suricata"))
            elif etype == "http" and isinstance(rec.get("http"), dict) and rec["http"].get("hostname"):
                items.append(
                    ctx.item(
                        "endpoint",
                        redact_text(f"http://{rec['http']['hostname']}{rec['http'].get('url') or '/'}"),
                        "suricata",
                    )
                )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class SnortAdapter(CLIAdapter):
    scoped_path_params = (("pcap", "pcap"), ("config_path", "path"))
    spec = ToolSpec(
        key="snort",
        name="Snort",
        module="network",
        description="Offline PCAP IDS alert extraction via Snort.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="snort",
        version_args=("-V",),
        install_hint="apt install snort  # or Snort 3 build",
        docs_url="https://docs.snort.org/",
        license="GPL-2.0",
        verification="fixture_tested",
        target_kinds=("pcap",),
        operations={
            "pcap_ids": OperationSpec(
                name="pcap_ids",
                description="Analyze an offline PCAP with Snort and normalize alert logs.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "pcap_reference"),
                network=False,
                timeout_seconds=600,
                target_kinds=("pcap",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        pcap = validated_local_path(ctx.params.get("pcap") or ctx.normalized_target)
        argv = [
            self.binary_path or "snort",
            "-r",
            str(pcap),
            "-l",
            str(ctx.workdir),
            "-A",
            "alert_json",
        ]
        if ctx.params.get("config_path"):
            argv += ["-c", str(validated_local_path(ctx.params["config_path"]))]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = [ctx.item("pcap_reference", ctx.normalized_target, "snort")]
        findings = []
        errors: list[str] = []
        json_logs = sorted(ctx.workdir.glob("alert_json*.txt")) + sorted(ctx.workdir.glob("*.json"))
        if json_logs:
            records, errors = parse_json_lines(json_logs[0].read_text(encoding="utf-8", errors="replace"))
            for rec in records[:2000]:
                findings.append(
                    ctx.finding(
                        title=f"Snort: {redact_text(str(rec.get('msg') or rec.get('sid') or 'Alert'))}",
                        severity="medium",
                        description=f"{rec.get('src_addr')}:{rec.get('src_port')} -> {rec.get('dst_addr')}:{rec.get('dst_port')}",
                        endpoint=str(rec.get("dst_addr") or ctx.normalized_target),
                        attributes={"sid": rec.get("sid"), "gid": rec.get("gid"), "proto": rec.get("proto")},
                    )
                )
        else:
            for line in output.stdout.splitlines()[:1000]:
                match = _SNORT_ALERT_RE.search(line)
                if match:
                    msg, src, dst = match.groups()
                    findings.append(
                        ctx.finding(
                            title=f"Snort: {redact_text(msg.strip())}",
                            severity="medium",
                            description=f"{src} -> {dst}",
                            endpoint=dst,
                        )
                    )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class NetdiscoverAdapter(CLIAdapter):
    spec = ToolSpec(
        key="netdiscover",
        name="Netdiscover",
        module="network",
        description="Active/passive ARP reconnaissance on authorized CIDR ranges or interfaces (approval required).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="netdiscover",
        version_args=("-h",),
        install_hint="apt install netdiscover  # Arch: pacman -S netdiscover",
        docs_url="https://github.com/netdiscover-scanner/netdiscover",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("cidr", "interface"),
        os_support=("linux",),
        operations={
            "lan_discovery": OperationSpec(
                name="lan_discovery",
                description="Run active ARP discovery across an authorized CIDR range.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.SENSITIVE,
                result_types=("ip",),
                network=True,
                requires_approval=True,
                timeout_seconds=300,
                target_kinds=("cidr",),
            ),
            "passive_listen": OperationSpec(
                name="passive_listen",
                description="Listen passively for ARP traffic on an explicitly authorized interface.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.SENSITIVE,
                result_types=("ip", "interface"),
                network=False,
                requires_approval=True,
                timeout_seconds=180,
                target_kinds=("interface",),
            ),
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        if ctx.operation == "lan_discovery" and ctx.params.get("interface") and ctx.scope is not None:
            await ctx.scope.assert_allowed(
                ctx.engagement.id,
                str(ctx.params["interface"]),
                TRAFFIC_ANALYSIS,
                network=False,
                kind_hint="interface",
            )
        return await super().execute(ctx)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "netdiscover"
        if ctx.operation == "passive_listen":
            iface = validate_cli_token(
                ctx.normalized_target,
                "interface",
                pattern=re.compile(r"[A-Za-z0-9._-]+"),
                max_length=64,
            )
            sleep_sec = bounded_int(ctx.params.get("listen_seconds"), "listen_seconds", default=30, minimum=5, maximum=120)
            return [binary, "-p", "-P", "-N", "-S", "-s", str(sleep_sec), "-i", iface]
        ipaddress.ip_network(ctx.normalized_target, strict=False)
        argv = [binary, "-r", ctx.normalized_target, "-P", "-N"]
        if ctx.params.get("interface"):
            iface = validate_cli_token(
                ctx.params["interface"],
                "interface",
                pattern=re.compile(r"[A-Za-z0-9._-]+"),
                max_length=64,
            )
            argv += ["-i", iface]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        for line in output.stdout.splitlines()[:2000]:
            match = _NETDISCOVER_RE.match(line)
            if match:
                ip_val, mac, vendor = match.groups()
                items.append(
                    ctx.item("ip", ip_val, "netdiscover", attributes={"mac": mac, "vendor": vendor.strip()})
                )
        return AdapterOutput(items=items)


class ArpScanAdapter(CLIAdapter):
    spec = ToolSpec(
        key="arp_scan",
        name="arp-scan",
        module="network",
        description="Local-network ARP host discovery on an authorized CIDR (approval required).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="arp-scan",
        version_args=("--version",),
        install_hint="apt install arp-scan  # Arch: pacman -S arp-scan",
        docs_url="https://github.com/royhills/arp-scan",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("cidr",),
        os_support=("linux", "macos"),
        operations={
            "lan_discovery": OperationSpec(
                name="lan_discovery",
                description="Scan an authorized local CIDR via arp-scan.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.SENSITIVE,
                result_types=("ip",),
                network=True,
                requires_approval=True,
                timeout_seconds=300,
                target_kinds=("cidr",),
            )
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        if ctx.params.get("interface") and ctx.scope is not None:
            await ctx.scope.assert_allowed(
                ctx.engagement.id,
                str(ctx.params["interface"]),
                TRAFFIC_ANALYSIS,
                network=False,
                kind_hint="interface",
            )
        return await super().execute(ctx)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        ipaddress.ip_network(ctx.normalized_target, strict=False)
        argv = [self.binary_path or "arp-scan", "-q"]
        if ctx.params.get("interface"):
            iface = validate_cli_token(
                ctx.params["interface"],
                "interface",
                pattern=re.compile(r"[A-Za-z0-9._-]+"),
                max_length=64,
            )
            argv.append(f"--interface={iface}")
        argv.append(ctx.normalized_target)
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        for line in output.stdout.splitlines()[:2000]:
            match = _ARP_LINE_RE.match(line.strip())
            if match:
                ip_val, mac, vendor = match.groups()
                items.append(
                    ctx.item("ip", ip_val, "arp_scan", attributes={"mac": mac, "vendor": vendor.strip()})
                )
        return AdapterOutput(items=items)
