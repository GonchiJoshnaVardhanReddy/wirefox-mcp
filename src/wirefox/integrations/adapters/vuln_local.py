"""Local code, container, cloud and exploit-intelligence adapters."""

from __future__ import annotations

import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import (
    CLOUD_READ,
    CONTAINER_SCAN,
    EXPLOIT_INTEL,
    SOURCE_SCAN,
)
from wirefox.integrations.adapters._util import (
    bounded_int,
    parse_json_document,
    safe_float,
    safe_int,
    validate_cli_token,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_EDB_ID_RE = re.compile(r"^\d{1,10}$")
_TRIVY_SCANNERS = frozenset({"vuln", "misconfig", "secret", "rbac", "license"})
_PROWLER_SEVERITIES = frozenset({"critical", "high", "medium", "low", "informational"})


class TrivyAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="trivy",
        name="Trivy",
        module="code",
        description="Vulnerability, secret and misconfiguration scanning for filesystems, repositories and images.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="trivy",
        version_args=("--version",),
        install_hint="https://trivy.dev/latest/getting-started/installation/",
        docs_url="https://trivy.dev/latest/docs/",
        license="Apache-2.0",
        verification="template",
        target_kinds=("path", "image"),
        operations={
            "filesystem_scan": OperationSpec(
                name="filesystem_scan",
                description="Scan a local filesystem path for vulnerabilities, secrets and misconfigurations.",
                method=CONTAINER_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("finding", "vulnerability", "secret", "misconfiguration", "cve", "package"),
                network=False,
                timeout_seconds=1800,
                target_kinds=("path",),
            ),
            "image_scan": OperationSpec(
                name="image_scan",
                description="Scan a container image reference for vulnerabilities and secrets.",
                method=CONTAINER_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("finding", "vulnerability", "secret", "cve", "package"),
                network=False,
                timeout_seconds=1800,
                target_kinds=("image",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        params = ctx.params
        raw_scanners = str(params.get("scanners") or "vuln,secret,misconfig").lower()
        scanner_tokens = [s.strip() for s in raw_scanners.split(",") if s.strip()]
        if not scanner_tokens or any(tok not in _TRIVY_SCANNERS for tok in scanner_tokens):
            raise InputValidationError(f"invalid Trivy scanners list: {raw_scanners!r}")
        timeout_sec = bounded_int(params.get("timeout"), "timeout", default=600, minimum=60, maximum=3600)
        argv = [
            self.binary_path or "trivy",
            "image" if ctx.operation == "image_scan" else "fs",
            "--format",
            "json",
            "--output",
            str(ctx.workdir / "trivy.json"),
            "--quiet",
            "--scanners",
            ",".join(scanner_tokens),
            "--timeout",
            f"{timeout_sec}s",
        ]
        if ctx.operation == "image_scan":
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,300}", ctx.normalized_target):
                raise InputValidationError("invalid container image reference")
            argv.append(ctx.normalized_target)
        else:
            argv.append(str(validated_local_path(ctx.params.get("path") or ctx.normalized_target)))
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "trivy.json"
        if not path.exists():
            return AdapterOutput(errors=["trivy did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected trivy JSON shape"])
        items = []
        findings = []
        for result in payload.get("Results") or []:
            if not isinstance(result, dict):
                continue
            target = result.get("Target") or ctx.normalized_target
            for vuln in result.get("Vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("VulnerabilityID") or "unknown")
                package = vuln.get("PkgName")
                installed = vuln.get("InstalledVersion")
                fixed = vuln.get("FixedVersion")
                severity = normalize_severity(vuln.get("Severity"))
                cvss = vuln.get("CVSS") or {}
                score = None
                for source in cvss.values():
                    if isinstance(source, dict):
                        score = safe_float(source.get("V3Score")) or safe_float(source.get("V2Score")) or score
                items.append(
                    ctx.item(
                        "vulnerability",
                        f"{vuln_id} in {package} {installed or ''}".strip(),
                        "trivy",
                        attributes={
                            "target": target,
                            "package": package,
                            "installed_version": installed,
                            "fixed_version": fixed,
                            "severity": severity.value,
                            "primary_url": vuln.get("PrimaryURL"),
                        },
                    )
                )
                if vuln_id.upper().startswith("CVE-"):
                    items.append(ctx.item("cve", vuln_id.upper(), "trivy", attributes={"target": target}))
                findings.append(
                    ctx.finding(
                        title=f"Vulnerable package: {package} ({vuln_id})",
                        severity=severity,
                        description=str(vuln.get("Description") or vuln.get("Title") or "")[:4000],
                        endpoint=str(target),
                        cve_ids=[vuln_id] if vuln_id.upper().startswith("CVE-") else [],
                        cwe_ids=[str(cwe) for cwe in vuln.get("CweIDs") or [] if cwe],
                        cvss_score=score,
                        remediation=f"Upgrade {package} to {fixed}" if fixed else None,
                        attributes={
                            "package": package,
                            "installed_version": installed,
                            "fixed_version": fixed,
                            "primary_url": vuln.get("PrimaryURL"),
                            "target": target,
                        },
                    )
                )
            for secret in result.get("Secrets") or []:
                if not isinstance(secret, dict):
                    continue
                # Never persist the matched secret value.
                findings.append(
                    ctx.finding(
                        title=f"Potential secret: {secret.get('Title') or secret.get('RuleID')}",
                        severity="unknown",
                        description=(
                            "A secret-scanner rule matched. The value is intentionally redacted; "
                            "verify the file and rotate the credential if valid."
                        ),
                        endpoint=f"{target}:{secret.get('StartLine') or '?'}",
                        attributes={
                            "rule_id": secret.get("RuleID"),
                            "category": secret.get("Category"),
                            "severity": secret.get("Severity"),
                            "start_line": secret.get("StartLine"),
                            "end_line": secret.get("EndLine"),
                            "target": target,
                        },
                    )
                )
            for misconfig in result.get("Misconfigurations") or []:
                if not isinstance(misconfig, dict) or misconfig.get("Status") == "PASS":
                    continue
                findings.append(
                    ctx.finding(
                        title=f"Misconfiguration: {misconfig.get('Title') or misconfig.get('ID')}",
                        severity=normalize_severity(misconfig.get("Severity")),
                        description=str(misconfig.get("Description") or "")[:4000],
                        endpoint=str(target),
                        remediation=str(misconfig.get("Resolution") or "") or None,
                        attributes={
                            "id": misconfig.get("ID"),
                            "avd_id": misconfig.get("AVDID"),
                            "status": misconfig.get("Status"),
                            "target": target,
                        },
                    )
                )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class SemgrepAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="semgrep",
        name="Semgrep",
        module="code",
        description="Static analysis for security defects in source code.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="semgrep",
        version_args=("--version",),
        install_hint="pipx install semgrep",
        docs_url="https://semgrep.dev/docs/",
        license="LGPL-2.1",
        verification="template",
        target_kinds=("path",),
        operations={
            "sast_scan": OperationSpec(
                name="sast_scan",
                description="Run Semgrep rules against a local source tree.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference", "cwe"),
                network=False,
                timeout_seconds=1800,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        config = validate_cli_token(
            ctx.params.get("config") or "p/default",
            "config",
            pattern=re.compile(r"[A-Za-z0-9._/:@-]{1,300}"),
            max_length=300,
        )
        if config.lower().startswith(("http://", "https://")):
            raise InputValidationError("remote HTTP Semgrep config URLs are disabled when network=False")
        rule_timeout = bounded_int(ctx.params.get("rule_timeout"), "rule_timeout", default=30, minimum=10, maximum=300)
        max_bytes = bounded_int(
            ctx.params.get("max_target_bytes"), "max_target_bytes", default=5_000_000, minimum=1024, maximum=50_000_000
        )
        argv = [
            self.binary_path or "semgrep",
            "scan",
            "--json",
            "--output",
            str(ctx.workdir / "semgrep.json"),
            "--config",
            config,
            "--timeout",
            str(rule_timeout),
            "--max-target-bytes",
            str(max_bytes),
            "--quiet",
            "--disable-version-check",
            "--metrics",
            "off",
            str(path),
        ]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "semgrep.json"
        if not path.exists():
            return AdapterOutput(errors=["semgrep did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected semgrep JSON shape"])
        items = []
        findings = []
        for result in payload.get("results") or []:
            if not isinstance(result, dict):
                continue
            extra = result.get("extra") or {}
            metadata = extra.get("metadata") or {}
            check_id = str(result.get("check_id") or "semgrep-rule")
            path_value = str(result.get("path") or ctx.normalized_target)
            start = result.get("start") or {}
            line = start.get("line")
            endpoint = f"{path_value}:{line}" if line else path_value
            cwes = metadata.get("cwe") or []
            if isinstance(cwes, str):
                cwes = [cwes]
            cwe_ids = sorted({match.upper() for item in cwes for match in re.findall(r"CWE-\d+", str(item))})
            items.append(
                ctx.item(
                    "code_reference",
                    endpoint,
                    "semgrep",
                    attributes={"check_id": check_id, "severity": extra.get("severity")},
                )
            )
            for cwe in cwe_ids:
                items.append(ctx.item("cwe", cwe, "semgrep", attributes={"check_id": check_id}))
            findings.append(
                ctx.finding(
                    title=f"Semgrep: {check_id}",
                    severity=normalize_severity(extra.get("severity")),
                    description=str(extra.get("message") or "")[:4000],
                    endpoint=endpoint,
                    cwe_ids=cwe_ids,
                    remediation=str(metadata.get("fix") or "") or None,
                    attributes={
                        "check_id": check_id,
                        "path": path_value,
                        "start_line": line,
                        "end_line": (result.get("end") or {}).get("line"),
                        "references": metadata.get("references"),
                        "confidence": metadata.get("confidence"),
                        "owasp": metadata.get("owasp"),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class GitleaksAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="gitleaks",
        name="Gitleaks",
        module="code",
        description="Detect hard-coded secrets in a local repository or directory with redacted reports.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="gitleaks",
        version_args=("version",),
        install_hint="go install github.com/gitleaks/gitleaks/v8@latest",
        docs_url="https://github.com/gitleaks/gitleaks",
        license="MIT",
        verification="template",
        target_kinds=("path",),
        operations={
            "secret_scan": OperationSpec(
                name="secret_scan",
                description="Scan a directory for hard-coded secrets; matched values are redacted.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "secret"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        return [
            self.binary_path or "gitleaks",
            "detect",
            "--source",
            str(path),
            "--report-format",
            "json",
            "--report-path",
            str(ctx.workdir / "gitleaks.json"),
            "--redact",
            "--no-banner",
            "--exit-code",
            "0",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "gitleaks.json"
        if not path.exists():
            return AdapterOutput(errors=["gitleaks did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        if payload is None:
            return AdapterOutput(errors=errors or ["unexpected gitleaks JSON shape"])
        records = payload if isinstance(payload, list) else []
        items = []
        findings = []
        for record in records:
            if not isinstance(record, dict):
                continue
            rule = str(record.get("RuleID") or "secret-rule")
            file_value = str(record.get("File") or ctx.normalized_target)
            line = record.get("StartLine")
            items.append(
                ctx.item(
                    "secret",
                    f"{rule} in {file_value}:{line}",
                    "gitleaks",
                    attributes={
                        "rule_id": rule,
                        "file": file_value,
                        "start_line": line,
                        "end_line": record.get("EndLine"),
                        "entropy": record.get("Entropy"),
                        "tags": record.get("Tags"),
                    },
                )
            )
            findings.append(
                ctx.finding(
                    title=f"Potential hard-coded secret: {rule}",
                    severity="unknown",
                    description=(
                        str(record.get("Description") or "A secret-scanner rule matched.")[:4000]
                        + " The matched value is redacted; verify and rotate if valid."
                    ),
                    endpoint=f"{file_value}:{line}" if line else file_value,
                    attributes={
                        "rule_id": rule,
                        "file": file_value,
                        "start_line": line,
                        "end_line": record.get("EndLine"),
                        "author": record.get("Author"),
                        "date": record.get("Date"),
                        "tags": record.get("Tags"),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class SearchSploitAdapter(CLIAdapter):
    spec = ToolSpec(
        key="searchsploit",
        name="SearchSploit",
        module="intel",
        description="Search the local Exploit-DB mirror for public exploit references (metadata only).",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="searchsploit",
        version_args=("-h",),
        fallback_version_args=("--help",),
        health_return_codes=(0, 1, 2),
        install_hint="apt install exploitdb  # or git clone exploitdb",
        docs_url="https://www.exploit-db.com/searchsploit",
        license="GPL-2.0",
        verification="fixture_tested",
        target_kinds=("other", "domain"),
        operations={
            "exploit_search": OperationSpec(
                name="exploit_search",
                description="Search exploit metadata; exploit code is never executed.",
                method=EXPLOIT_INTEL,
                safety=SafetyClass.PASSIVE,
                result_types=("exploit_reference", "cve"),
                network=False,
                timeout_seconds=120,
                target_kinds=("other",),
            ),
            "cve_search": OperationSpec(
                name="cve_search",
                description="Search Exploit-DB entries matching a CVE identifier (--cve).",
                method=EXPLOIT_INTEL,
                safety=SafetyClass.PASSIVE,
                result_types=("exploit_reference", "cve"),
                network=False,
                timeout_seconds=120,
                target_kinds=("other",),
            ),
            "exploit_metadata": OperationSpec(
                name="exploit_metadata",
                description="Retrieve Exploit-DB metadata and reference URL for an EDB-ID without running code.",
                method=EXPLOIT_INTEL,
                safety=SafetyClass.PASSIVE,
                result_types=("exploit_reference", "cve"),
                network=False,
                timeout_seconds=120,
                target_kinds=("other",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "searchsploit"
        query = str(ctx.params.get("query") or ctx.normalized_target).strip()
        if ctx.operation == "cve_search":
            cve = query.upper()
            if not _CVE_RE.fullmatch(cve):
                raise InputValidationError("cve_search requires a valid CVE identifier (e.g. CVE-2024-1234)")
            return [binary, "--cve", cve, "--json"]
        if ctx.operation == "exploit_metadata":
            edb_id = str(ctx.params.get("edb_id") or query).removeprefix("EDB-").strip()
            if not _EDB_ID_RE.match(edb_id):
                raise InputValidationError("exploit_metadata requires a numeric Exploit-DB ID")
            return [binary, "--id", "-w", "--json", edb_id]
        clean_query = validate_cli_token(query, "query", max_length=300)
        return [binary, "--json", "--", clean_query]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        payload, errors = parse_json_document(output.stdout)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected searchsploit JSON shape"])
        items = []
        for record in payload.get("RESULTS_EXPLOIT") or []:
            if not isinstance(record, dict):
                continue
            title = str(record.get("Title") or "Exploit-DB entry")
            edb_id = record.get("EDB-ID")
            cves = sorted({match.upper() for match in _CVE_RE.findall(title)})
            items.append(
                ctx.item(
                    "exploit_reference",
                    f"EDB-{edb_id}: {title}",
                    "searchsploit",
                    attributes={
                        "edb_id": edb_id,
                        "type": record.get("Type"),
                        "platform": record.get("Platform"),
                        "date": record.get("Date"),
                        "path": record.get("Path"),
                        "url": record.get("URL"),
                    },
                )
            )
            for cve in cves:
                items.append(ctx.item("cve", cve, "searchsploit", attributes={"edb_id": edb_id}))
        return AdapterOutput(items=items, errors=errors)


class ProwlerAdapter(CLIAdapter):
    spec = ToolSpec(
        key="prowler",
        name="Prowler",
        module="cloud",
        description="Cloud security posture assessment via Prowler (read-only checks).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="prowler",
        version_args=("--version",),
        install_hint="pipx install prowler",
        docs_url="https://docs.prowler.com/",
        license="Apache-2.0",
        verification="template",
        target_kinds=("account",),
        operations={
            "cloud_posture_scan": OperationSpec(
                name="cloud_posture_scan",
                description="Run read-only Prowler checks for the configured cloud provider.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding", "cloud_resource"),
                requires_approval=True,
                timeout_seconds=3600,
                target_kinds=("account",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        provider = str(ctx.params.get("provider") or "aws").lower()
        if provider not in {"aws", "azure", "gcp", "kubernetes", "m365"}:
            raise InputValidationError(f"unsupported Prowler provider: {provider}")
        argv = [
            self.binary_path or "prowler",
            provider,
            "--output-formats",
            "json-ocsf",
            "--output-directory",
            str(ctx.workdir / "prowler"),
            "--no-banner",
        ]
        if ctx.params.get("profile"):
            profile = validate_cli_token(
                ctx.params["profile"], "profile", pattern=re.compile(r"[A-Za-z0-9._-]+"), max_length=100
            )
            argv += ["--profile", profile]
        if ctx.params.get("region"):
            region = validate_cli_token(
                ctx.params["region"], "region", pattern=re.compile(r"[A-Za-z0-9,-]+"), max_length=100
            )
            argv += ["-f", region]
        if ctx.params.get("severity"):
            raw_sev = str(ctx.params["severity"]).lower()
            sev_tokens = [s.strip() for s in raw_sev.split(",") if s.strip()]
            if not sev_tokens or any(tok not in _PROWLER_SEVERITIES for tok in sev_tokens):
                raise InputValidationError(f"unsupported Prowler severity: {raw_sev!r}")
            argv += ["--severity", ",".join(sev_tokens)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        directory = ctx.workdir / "prowler"
        if not directory.exists():
            return AdapterOutput(errors=["prowler did not produce an output directory"])
        findings = []
        errors: list[str] = []
        for path in sorted(directory.glob("*.json")):
            payload, parse_errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
            errors.extend(parse_errors)
            records = payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else []
            for record in records:
                if not isinstance(record, dict):
                    continue
                status = str(record.get("status_code") or "").upper()
                if status not in {"FAIL", "FAILED"}:
                    continue
                info = record.get("finding_info") or {}
                resources = record.get("resources") or []
                resource = resources[0] if resources and isinstance(resources[0], dict) else {}
                severity_id = safe_int(record.get("severity_id"), 0) or 0
                severity = {
                    1: "info",
                    2: "low",
                    3: "medium",
                    4: "high",
                    5: "critical",
                    6: "critical",
                }.get(severity_id, "unknown")
                title = str(info.get("title") or "Prowler check failed")
                findings.append(
                    ctx.finding(
                        title=f"Prowler: {title}",
                        severity=severity,
                        description=str(info.get("desc") or "")[:4000],
                        endpoint=str(resource.get("uid") or resource.get("name") or ctx.normalized_target),
                        remediation=str((record.get("remediation") or {}).get("desc") or "") or None,
                        attributes={
                            "check_id": info.get("uid"),
                            "resource": resource.get("uid"),
                            "resource_type": resource.get("type"),
                            "status": status,
                            "provider": ctx.params.get("provider") or "aws",
                        },
                    )
                )
        return AdapterOutput(findings=findings, errors=errors)


class KubeBenchAdapter(CLIAdapter):
    spec = ToolSpec(
        key="kube_bench",
        name="kube-bench",
        module="cloud",
        description="CIS Kubernetes benchmark checks using kube-bench.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="kube-bench",
        version_args=("version",),
        install_hint="https://github.com/aquasecurity/kube-bench#installation",
        docs_url="https://github.com/aquasecurity/kube-bench",
        license="Apache-2.0",
        verification="template",
        target_kinds=("other",),
        operations={
            "benchmark_scan": OperationSpec(
                name="benchmark_scan",
                description="Run read-only CIS benchmark checks against a Kubernetes node or cluster.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding", "cloud_resource"),
                network=False,
                requires_approval=True,
                timeout_seconds=1800,
                target_kinds=("other",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        argv = [
            self.binary_path or "kube-bench",
            "--json",
            "--outputfile",
            str(ctx.workdir / "kube-bench.json"),
        ]
        if ctx.params.get("benchmark"):
            benchmark = validate_cli_token(
                ctx.params["benchmark"],
                "benchmark",
                pattern=re.compile(r"[A-Za-z0-9._-]+"),
                max_length=50,
            )
            argv += ["--benchmark", benchmark]
        if ctx.params.get("job"):
            argv.append("--job")
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        path = ctx.workdir / "kube-bench.json"
        if not path.exists():
            return AdapterOutput(errors=["kube-bench did not produce its JSON report"])
        payload, errors = parse_json_document(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected kube-bench JSON shape"])
        findings = []
        for control in payload.get("Controls") or []:
            for test in (control or {}).get("tests") or []:
                for result in (test or {}).get("results") or []:
                    if not isinstance(result, dict) or str(result.get("status", "")).upper() != "FAIL":
                        continue
                    findings.append(
                        ctx.finding(
                            title=f"kube-bench: {result.get('test_number')} {result.get('test_desc') or ''}".strip(),
                            severity="unknown",
                            description=str(result.get("test_desc") or "")[:4000],
                            endpoint=result.get("test_number"),
                            remediation=str(result.get("remediation") or "") or None,
                            attributes={
                                "section": (control or {}).get("id"),
                                "test_number": result.get("test_number"),
                                "status": result.get("status"),
                                "scored": result.get("scored"),
                            },
                        )
                    )
        return AdapterOutput(findings=findings, errors=errors)
