"""Infrastructure-as-Code, Kubernetes and host posture adapters."""

from __future__ import annotations

import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import CLOUD_READ, SOURCE_SCAN
from wirefox.integrations.adapters._util import parse_json_document, validated_local_path
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.integrations.sarif import parse_sarif, sarif_to_findings
from wirefox.schemas.common import SafetyClass

_CLUSTER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,200}$")


class CheckovAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="checkov",
        name="Checkov",
        module="code",
        description="Infrastructure-as-Code static policy scanner for Terraform, Kubernetes, Docker and Cloud.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="checkov",
        version_args=("--version",),
        install_hint="pipx install checkov",
        docs_url="https://www.checkov.io/",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "iac_scan": OperationSpec(
                name="iac_scan",
                description="Scan IaC manifests with Checkov SARIF output.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference", "cwe"),
                network=False,
                timeout_seconds=1200,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        flag = "-d" if path.is_dir() else "-f"
        return [
            self.binary_path or "checkov",
            flag,
            str(path),
            "-o",
            "sarif",
            "--output-file-path",
            str(ctx.workdir),
            "--quiet",
            "--soft-fail",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        sarif_path = ctx.workdir / "results_sarif.sarif"
        raw = (
            sarif_path.read_text(encoding="utf-8", errors="replace")
            if sarif_path.exists()
            else output.stdout
        )
        payload, parse_errors = parse_json_document(raw)
        if payload is None:
            return AdapterOutput(errors=parse_errors or ["checkov did not produce valid SARIF output"])
        records, sarif_errors = parse_sarif(payload)
        items, findings = sarif_to_findings(ctx, records, "Checkov")
        return AdapterOutput(items=items, findings=findings, errors=[*parse_errors, *sarif_errors])


class KicsAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="kics",
        name="KICS",
        module="code",
        description="Checkmarx KICS static scanner for Terraform, Kubernetes, Dockerfile and cloud templates.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="kics",
        version_args=("version",),
        install_hint="https://docs.kics.io/latest/getting-started/",
        docs_url="https://docs.kics.io/",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "iac_scan": OperationSpec(
                name="iac_scan",
                description="Scan IaC files with KICS SARIF output.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference", "cwe"),
                network=False,
                timeout_seconds=1200,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        return [
            self.binary_path or "kics",
            "scan",
            "-p",
            str(path),
            "-o",
            str(ctx.workdir),
            "--report-formats",
            "sarif",
            "--no-progress",
            "--silent",
            "--ignore-on-exit",
            "all",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        sarif_path = ctx.workdir / "results.sarif"
        if not sarif_path.exists():
            return AdapterOutput(errors=["kics did not produce results.sarif"])
        payload, parse_errors = parse_json_document(sarif_path.read_text(encoding="utf-8", errors="replace"))
        if payload is None:
            return AdapterOutput(errors=parse_errors or ["malformed KICS SARIF output"])
        records, sarif_errors = parse_sarif(payload)
        items, findings = sarif_to_findings(ctx, records, "KICS")
        return AdapterOutput(items=items, findings=findings, errors=[*parse_errors, *sarif_errors])


class KubescapeAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="kubescape",
        name="Kubescape",
        module="cloud",
        description="Kubernetes manifest and cluster security posture scanner.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="kubescape",
        version_args=("version",),
        install_hint="curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash",
        docs_url="https://kubescape.io/docs/",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path", "cluster"),
        operations={
            "manifest_scan": OperationSpec(
                name="manifest_scan",
                description="Scan local Kubernetes YAML/Helm manifests offline.",
                method=CLOUD_READ,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            ),
            "cluster_scan": OperationSpec(
                name="cluster_scan",
                description="Scan an authorized Kubernetes cluster context (requires human approval).",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding", "cloud_resource"),
                network=False,
                requires_approval=True,
                timeout_seconds=1800,
                target_kinds=("cluster",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        out_path = ctx.workdir / "kubescape.sarif"
        binary = self.binary_path or "kubescape"
        if ctx.operation == "cluster_scan":
            if not _CLUSTER_RE.match(ctx.normalized_target):
                raise InputValidationError("invalid Kubernetes cluster context name")
            return [
                binary,
                "scan",
                "--kube-context",
                ctx.normalized_target,
                "--format",
                "sarif",
                "--output",
                str(out_path),
            ]
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        return [
            binary,
            "scan",
            str(path),
            "--format",
            "sarif",
            "--output",
            str(out_path),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        sarif_path = ctx.workdir / "kubescape.sarif"
        if not sarif_path.exists():
            return AdapterOutput(errors=["kubescape did not produce kubescape.sarif"])
        payload, parse_errors = parse_json_document(sarif_path.read_text(encoding="utf-8", errors="replace"))
        if payload is None:
            return AdapterOutput(errors=parse_errors or ["malformed Kubescape SARIF output"])
        records, sarif_errors = parse_sarif(payload)
        items, findings = sarif_to_findings(ctx, records, "Kubescape")
        return AdapterOutput(items=items, findings=findings, errors=[*parse_errors, *sarif_errors])


class LynisAdapter(CLIAdapter):
    retain_raw_output = False
    spec = ToolSpec(
        key="lynis",
        name="Lynis",
        module="cloud",
        description="Local Unix/Linux host security auditing tool (requires explicit approval).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="lynis",
        version_args=("show", "version"),
        install_hint="apt install lynis  # Arch: pacman -S lynis",
        docs_url="https://cisofy.com/documentation/lynis/",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("other",),
        os_support=("linux", "macos"),
        known_limitations="Remote privileged audits remain operator-controlled; local quick audit only.",
        operations={
            "host_audit": OperationSpec(
                name="host_audit",
                description="Run a read-only local Lynis host audit and parse report warnings/suggestions.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding",),
                network=False,
                requires_approval=True,
                timeout_seconds=900,
                target_kinds=("other",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "lynis",
            "audit",
            "system",
            "--quick",
            "--quiet",
            "--no-colors",
            "--report-file",
            str(ctx.workdir / "lynis-report.dat"),
            "--logfile",
            str(ctx.workdir / "lynis.log"),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "lynis-report.dat"
        if not report_path.exists():
            return AdapterOutput(errors=["lynis did not produce lynis-report.dat"])
        findings = []
        hardening_index: str | None = None
        for raw_line in report_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if key == "hardening_index":
                hardening_index = value
            elif key == "warning[]":
                parts = value.split("|")
                test_id = parts[0] if parts else "warning"
                desc = parts[1] if len(parts) > 1 else value
                findings.append(
                    ctx.finding(
                        title=f"Lynis warning: {test_id}",
                        severity=normalize_severity("high"),
                        description=desc[:4000],
                        endpoint=ctx.normalized_target,
                        attributes={"test_id": test_id, "kind": "warning"},
                    )
                )
            elif key == "suggestion[]":
                parts = value.split("|")
                test_id = parts[0] if parts else "suggestion"
                desc = parts[1] if len(parts) > 1 else value
                findings.append(
                    ctx.finding(
                        title=f"Lynis suggestion: {test_id}",
                        severity=normalize_severity("low"),
                        description=desc[:4000],
                        endpoint=ctx.normalized_target,
                        attributes={"test_id": test_id, "kind": "suggestion"},
                    )
                )
        return AdapterOutput(
            findings=findings,
            metadata={"hardening_index": hardening_index},
        )
