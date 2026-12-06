"""Supply-chain security adapters: Syft, Grype, OSV-Scanner, Dependency-Check and Dockle."""

from __future__ import annotations

import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import CONTAINER_SCAN, SOURCE_SCAN
from wirefox.integrations.adapters._util import (
    parse_json_document,
    safe_float,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, Artifact, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,300}$", re.IGNORECASE)


def _best_cvss(entries: Any) -> tuple[float | None, str | None]:
    if not isinstance(entries, list):
        return None, None
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        metrics = entry.get("metrics") or {}
        score = safe_float(metrics.get("baseScore"))
        vector = entry.get("vector")
        if score is not None:
            return score, str(vector) if vector else None
    return None, None


class SyftAdapter(CLIAdapter):
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="syft",
        name="Syft",
        module="code",
        description="Generate CycloneDX or SPDX Software Bill of Materials (SBOM) from paths or images.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="syft",
        version_args=("version",),
        install_hint="curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin",
        docs_url="https://github.com/anchore/syft",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path", "image"),
        operations={
            "dir_sbom": OperationSpec(
                name="dir_sbom",
                description="Generate an SBOM from an authorized local directory or archive.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("sbom_package", "dependency"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            ),
            "image_sbom": OperationSpec(
                name="image_sbom",
                description="Generate an SBOM from a container image reference.",
                method=CONTAINER_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("sbom_package", "container"),
                network=False,
                timeout_seconds=1200,
                target_kinds=("image",),
            ),
        },
    )

    def _sbom_format(self, ctx: ExecutionContext) -> str:
        fmt = str(ctx.params.get("format") or "cyclonedx-json").lower()
        if fmt in {"cyclonedx", "cyclonedx-json"}:
            return "cyclonedx-json"
        if fmt in {"spdx", "spdx-json"}:
            return "spdx-json"
        raise InputValidationError(
            f"unsupported Syft SBOM format: {fmt!r}; expected cyclonedx-json or spdx-json"
        )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        fmt = self._sbom_format(ctx)
        out_path = ctx.workdir / "sbom.json"
        if ctx.operation == "image_sbom":
            if not _IMAGE_RE.match(ctx.normalized_target):
                raise InputValidationError("invalid container image reference")
            source = ctx.normalized_target
        else:
            local_path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
            source = f"dir:{local_path}" if local_path.is_dir() else str(local_path)
        return [
            self.binary_path or "syft",
            "scan",
            source,
            "-o",
            f"{fmt}={out_path}",
            "-q",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        sbom_path = ctx.workdir / "sbom.json"
        if not sbom_path.exists():
            return AdapterOutput(errors=["syft did not produce an SBOM output file"])
        raw_bytes = sbom_path.read_bytes()
        payload, errors = parse_json_document(raw_bytes.decode("utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Syft SBOM JSON shape"])

        fmt = self._sbom_format(ctx)
        artifact_name = "sbom.spdx.json" if fmt == "spdx-json" else "sbom.cyclonedx.json"
        items = []
        parent_attr = (
            {"container": ctx.normalized_target}
            if ctx.operation == "image_sbom"
            else {"repository": ctx.normalized_target}
        )
        if ctx.operation == "image_sbom":
            items.append(ctx.item("container", ctx.normalized_target, "syft"))

        components = payload.get("components") if fmt == "cyclonedx-json" else payload.get("packages")
        for entry in (components or [])[:5000]:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            if not name:
                continue
            version = str(entry.get("version") or entry.get("versionInfo") or "").strip()
            purl = entry.get("purl")
            if not purl:
                for ref in entry.get("externalRefs") or []:
                    if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                        purl = ref.get("referenceLocator")
                        break
            value = str(purl) if purl else (f"{name}@{version}" if version else name)
            items.append(
                ctx.item(
                    "sbom_package",
                    value,
                    "syft",
                    attributes={
                        "name": name,
                        "version": version or None,
                        "purl": purl,
                        "type": entry.get("type"),
                        "format": fmt,
                        **parent_attr,
                    },
                )
            )

        return AdapterOutput(
            items=items,
            artifacts=[
                Artifact(
                    filename=artifact_name,
                    data=raw_bytes,
                    description=f"Syft {fmt} SBOM for {ctx.normalized_target}",
                )
            ],
            errors=errors,
            metadata={"sbom_format": fmt, "packages": len(items)},
        )


class GrypeAdapter(CLIAdapter):
    scoped_path_params = (("path", "path"), ("sbom_path", "path"))
    spec = ToolSpec(
        key="grype",
        name="Grype",
        module="code",
        description="Vulnerability scanner for SBOMs, filesystems and container images.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="grype",
        version_args=("version",),
        install_hint="curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin",
        docs_url="https://github.com/anchore/grype",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path", "image"),
        operations={
            "sbom_scan": OperationSpec(
                name="sbom_scan",
                description="Scan a CycloneDX/SPDX SBOM file (or verified SBOM evidence) for vulnerabilities.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "vulnerability", "cve", "sbom_package"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            ),
            "dir_scan": OperationSpec(
                name="dir_scan",
                description="Scan a local directory (or staged SBOM evidence) for package vulnerabilities.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "vulnerability", "cve", "sbom_package"),
                network=False,
                timeout_seconds=1200,
                target_kinds=("path",),
            ),
            "image_scan": OperationSpec(
                name="image_scan",
                description="Scan a container image (or staged SBOM evidence) for vulnerabilities.",
                method=CONTAINER_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("finding", "vulnerability", "cve", "sbom_package"),
                network=False,
                timeout_seconds=1800,
                target_kinds=("image",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        staged_sbom = ctx.workdir / "input.sbom.json"
        if ctx.params.get("sbom_evidence_id") and staged_sbom.is_file():
            target_arg = f"sbom:{staged_sbom}"
        elif ctx.operation == "sbom_scan":
            sbom_file = validated_local_path(ctx.params.get("sbom_path") or ctx.normalized_target)
            if not sbom_file.is_file():
                raise InputValidationError(f"SBOM file must be a file: {sbom_file}")
            target_arg = f"sbom:{sbom_file}"
        elif ctx.operation == "image_scan":
            if not _IMAGE_RE.match(ctx.normalized_target):
                raise InputValidationError("invalid container image reference")
            target_arg = ctx.normalized_target
        else:
            local_path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
            target_arg = f"dir:{local_path}" if local_path.is_dir() else str(local_path)

        return [
            self.binary_path or "grype",
            target_arg,
            "-o",
            "json",
            "--file",
            str(ctx.workdir / "grype.json"),
            "-q",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "grype.json"
        if not report_path.exists():
            return AdapterOutput(errors=["grype did not produce its JSON report"])
        payload, errors = parse_json_document(report_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Grype JSON shape"])

        items = []
        findings = []
        for match in (payload.get("matches") or [])[:5000]:
            if not isinstance(match, dict):
                continue
            vuln = match.get("vulnerability") or {}
            artifact = match.get("artifact") or {}
            vuln_id = str(vuln.get("id") or "unknown")
            pkg_name = str(artifact.get("name") or "unknown")
            pkg_version = str(artifact.get("version") or "")
            purl = artifact.get("purl")
            severity = normalize_severity(vuln.get("severity"))
            cvss_score, cvss_vector = _best_cvss(vuln.get("cvss"))
            fix_versions = (vuln.get("fix") or {}).get("versions") or []
            fixed = ", ".join(str(v) for v in fix_versions if v) or None

            items.append(
                ctx.item(
                    "sbom_package",
                    str(purl) if purl else f"{pkg_name}@{pkg_version}",
                    "grype",
                    attributes={"name": pkg_name, "version": pkg_version, "purl": purl},
                )
            )
            items.append(
                ctx.item(
                    "vulnerability",
                    f"{vuln_id} in {pkg_name} {pkg_version}".strip(),
                    "grype",
                    attributes={
                        "id": vuln_id,
                        "package": pkg_name,
                        "version": pkg_version,
                        "fixed": fixed,
                        "severity": severity.value,
                        "cvss_score": cvss_score,
                    },
                )
            )
            cves = [vuln_id.upper()] if vuln_id.upper().startswith("CVE-") else []
            for related in vuln.get("relatedVulnerabilities") or []:
                if isinstance(related, dict) and str(related.get("id") or "").upper().startswith("CVE-"):
                    cves.append(str(related["id"]).upper())
            cves = sorted(set(cves))
            for cve in cves:
                items.append(
                    ctx.item(
                        "cve",
                        cve,
                        "grype",
                        attributes={"cvss_score": cvss_score, "cvss_vector": cvss_vector},
                    )
                )

            findings.append(
                ctx.finding(
                    title=f"Vulnerable package: {pkg_name} {pkg_version} ({vuln_id})".strip(),
                    severity=severity,
                    description=str(vuln.get("description") or "")[:4000],
                    endpoint=str(purl or f"{pkg_name}@{pkg_version}"),
                    cve_ids=cves,
                    cvss_score=cvss_score,
                    cvss_vector=cvss_vector,
                    remediation=f"Upgrade {pkg_name} to {fixed}" if fixed else None,
                    attributes={
                        "package": pkg_name,
                        "installed_version": pkg_version,
                        "fixed_versions": fix_versions,
                        "data_source": vuln.get("dataSource"),
                    },
                )
            )

        return AdapterOutput(items=items, findings=findings, errors=errors)


class OsvScannerAdapter(CLIAdapter):
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="osv_scanner",
        name="OSV-Scanner",
        module="code",
        description="Google OSV-Scanner for package lockfiles, manifests, directories and SBOMs.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="osv-scanner",
        version_args=("--version",),
        install_hint="go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest",
        docs_url="https://google.github.io/osv-scanner/",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "dependency_scan": OperationSpec(
                name="dependency_scan",
                description="Scan local lockfiles and manifests using OSV-Scanner.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "vulnerability", "cve", "dependency"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            ),
            "sbom_scan": OperationSpec(
                name="sbom_scan",
                description="Scan an SPDX or CycloneDX SBOM using OSV-Scanner.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "vulnerability", "cve", "sbom_package"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        staged_sbom = ctx.workdir / "input.sbom.json"
        if ctx.params.get("sbom_evidence_id") and staged_sbom.is_file():
            return [
                self.binary_path or "osv-scanner",
                "scan",
                "source",
                "--sbom",
                str(staged_sbom),
                "--format",
                "json",
                "--output",
                str(ctx.workdir / "osv.json"),
            ]
        local_path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        if ctx.operation == "sbom_scan":
            return [
                self.binary_path or "osv-scanner",
                "scan",
                "source",
                "--sbom",
                str(local_path),
                "--format",
                "json",
                "--output",
                str(ctx.workdir / "osv.json"),
            ]
        return [
            self.binary_path or "osv-scanner",
            "scan",
            "source",
            "-r",
            str(local_path),
            "--format",
            "json",
            "--output",
            str(ctx.workdir / "osv.json"),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "osv.json"
        raw = (
            report_path.read_text(encoding="utf-8", errors="replace")
            if report_path.exists()
            else output.stdout
        )
        if not raw.strip():
            return AdapterOutput(errors=["osv-scanner produced no JSON output"])
        payload, errors = parse_json_document(raw)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected osv-scanner JSON shape"])

        items = []
        findings = []
        for res in payload.get("results") or []:
            if not isinstance(res, dict):
                continue
            source_path = str((res.get("source") or {}).get("path") or ctx.normalized_target)
            for pkg_entry in res.get("packages") or []:
                if not isinstance(pkg_entry, dict):
                    continue
                pkg = pkg_entry.get("package") or {}
                pkg_name = str(pkg.get("name") or "unknown")
                pkg_version = str(pkg.get("version") or "")
                ecosystem = str(pkg.get("ecosystem") or "")
                dep_val = f"{ecosystem}:{pkg_name}@{pkg_version}" if ecosystem else f"{pkg_name}@{pkg_version}"
                items.append(
                    ctx.item(
                        "dependency",
                        dep_val,
                        "osv_scanner",
                        attributes={
                            "name": pkg_name,
                            "version": pkg_version,
                            "ecosystem": ecosystem,
                            "repository": ctx.normalized_target,
                        },
                    )
                )
                for vuln in pkg_entry.get("vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
                    aliases = [str(a).upper() for a in vuln.get("aliases") or [] if a]
                    cves = sorted({a for a in [vuln_id.upper(), *aliases] if a.startswith("CVE-")})
                    severity = normalize_severity(
                        (vuln.get("database_specific") or {}).get("severity")
                    )
                    for cve in cves:
                        items.append(ctx.item("cve", cve, "osv_scanner"))
                    items.append(
                        ctx.item(
                            "vulnerability",
                            f"{vuln_id} in {pkg_name} {pkg_version}".strip(),
                            "osv_scanner",
                            attributes={"ecosystem": ecosystem, "aliases": aliases, "source": source_path},
                        )
                    )
                    findings.append(
                        ctx.finding(
                            title=f"OSV: {vuln_id} in {pkg_name} {pkg_version}".strip(),
                            severity=severity,
                            description=str(vuln.get("summary") or vuln.get("details") or "")[:4000],
                            endpoint=f"{source_path}:{pkg_name}",
                            cve_ids=cves,
                            attributes={
                                "osv_id": vuln_id,
                                "aliases": aliases,
                                "ecosystem": ecosystem,
                                "package": pkg_name,
                                "version": pkg_version,
                            },
                        )
                    )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class DependencyCheckAdapter(CLIAdapter):
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="dependency_check",
        name="OWASP Dependency-Check",
        module="code",
        description="OWASP Dependency-Check software composition analysis with JSON output.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="dependency-check",
        binary_aliases=("dependency-check.sh", "dependency-check.bat"),
        required_binaries=("java",),
        version_args=("--version",),
        install_hint="https://jeremylong.github.io/DependencyCheck/dependency-check-cli/",
        docs_url="https://dependency-check.github.io/DependencyCheck/",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "dependency_scan": OperationSpec(
                name="dependency_scan",
                description="Analyze project dependencies for known CVEs.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "vulnerability", "cve", "dependency"),
                network=False,
                timeout_seconds=1800,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        local_path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        argv = [
            self.binary_path or "dependency-check",
            "--scan",
            str(local_path),
            "--format",
            "JSON",
            "--out",
            str(ctx.workdir),
        ]
        if not ctx.params.get("allow_update", False):
            argv.append("--noupdate")
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "dependency-check-report.json"
        if not report_path.exists():
            return AdapterOutput(errors=["dependency-check did not produce dependency-check-report.json"])
        payload, errors = parse_json_document(report_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Dependency-Check JSON shape"])

        items = []
        findings = []
        for dep in (payload.get("dependencies") or [])[:5000]:
            if not isinstance(dep, dict):
                continue
            file_name = str(dep.get("fileName") or "dependency")
            file_path = str(dep.get("filePath") or file_name)
            items.append(
                ctx.item(
                    "dependency",
                    file_name,
                    "dependency_check",
                    attributes={"file_path": file_path, "sha256": dep.get("sha256")},
                )
            )
            for vuln in dep.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                name = str(vuln.get("name") or "unknown")
                severity = normalize_severity(vuln.get("severity"))
                cvss3 = vuln.get("cvssv3") or {}
                cvss2 = vuln.get("cvssv2") or {}
                score = safe_float(cvss3.get("baseScore")) or safe_float(cvss2.get("score"))
                cwes = [str(c).upper() for c in (vuln.get("cwes") or []) if str(c).upper().startswith("CWE-")]
                cves = [name.upper()] if name.upper().startswith("CVE-") else []
                for cve in cves:
                    items.append(
                        ctx.item("cve", cve, "dependency_check", attributes={"cvss_score": score})
                    )
                findings.append(
                    ctx.finding(
                        title=f"Dependency-Check: {name} in {file_name}",
                        severity=severity,
                        description=str(vuln.get("description") or "")[:4000],
                        endpoint=file_path,
                        cve_ids=cves,
                        cwe_ids=cwes,
                        cvss_score=score,
                        attributes={"dependency": file_name, "source": vuln.get("source")},
                    )
                )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class DockleAdapter(CLIAdapter):
    spec = ToolSpec(
        key="dockle",
        name="Dockle",
        module="code",
        description="Container image linter for CIS Docker Benchmark and security best practices.",
        execution="cli",
        safety=SafetyClass.ACTIVE,
        binary="dockle",
        version_args=("--version",),
        install_hint="https://github.com/goodwithtech/dockle#installation",
        docs_url="https://github.com/goodwithtech/dockle",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("image",),
        os_support=("linux", "macos"),
        operations={
            "image_audit": OperationSpec(
                name="image_audit",
                description="Audit a container image for CIS and Dockerfile best-practice issues.",
                method=CONTAINER_SCAN,
                safety=SafetyClass.ACTIVE,
                result_types=("finding", "container"),
                network=False,
                timeout_seconds=600,
                target_kinds=("image",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        if not _IMAGE_RE.match(ctx.normalized_target):
            raise InputValidationError("invalid container image reference")
        return [
            self.binary_path or "dockle",
            "-f",
            "json",
            "-o",
            str(ctx.workdir / "dockle.json"),
            ctx.normalized_target,
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "dockle.json"
        if not report_path.exists():
            return AdapterOutput(errors=["dockle did not produce its JSON report"])
        payload, errors = parse_json_document(report_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Dockle JSON shape"])

        items = [ctx.item("container", ctx.normalized_target, "dockle")]
        findings = []
        level_map = {"FATAL": "critical", "WARN": "medium", "INFO": "info", "PASS": "info"}
        for detail in payload.get("details") or []:
            if not isinstance(detail, dict):
                continue
            level = str(detail.get("level") or "").upper()
            if level in {"PASS", "IGNORE", "SKIP"}:
                continue
            code = str(detail.get("code") or "DOCKLE")
            title = str(detail.get("title") or code)
            alerts = [str(a) for a in detail.get("alerts") or [] if a]
            findings.append(
                ctx.finding(
                    title=f"Dockle {code}: {title}",
                    severity=normalize_severity(level_map.get(level, "unknown")),
                    description="\n".join(alerts)[:4000] or title,
                    endpoint=ctx.normalized_target,
                    attributes={"code": code, "level": level, "alerts": alerts[:25]},
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)
