"""Read-only cloud posture and identity adapters (approval-gated)."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import CLOUD_READ
from wirefox.core.sanitization import redact_value
from wirefox.integrations.adapters._util import (
    parse_json_document,
    parse_json_flexible,
    validate_cli_token,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, Artifact, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_STEAMPIPE_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|attach|call|execute|"
    r"into|set_config|current_setting)\b|\b(pg_|lo_|dblink)\w*",
    re.IGNORECASE,
)
_BENCHMARK_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,119}$")
_MICROBURST_CMDS = frozenset({"Get-AzDomainInfo", "Invoke-EnumerateAzureBlobs"})


class CloudSplainingAdapter(CLIAdapter):
    scoped_path_params = (("input_file", "path"),)
    spec = ToolSpec(
        key="cloudsplaining",
        name="CloudSplaining",
        module="cloud",
        description="AWS IAM security posture analyzer identifying over-privileged policies (read-only).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="cloudsplaining",
        version_args=("--version",),
        install_hint="pipx install cloudsplaining",
        docs_url="https://cloudsplaining.readthedocs.io/",
        license="BSD-3-Clause",
        verification="fixture_tested",
        target_kinds=("path", "account"),
        operations={
            "iam_scan": OperationSpec(
                name="iam_scan",
                description="Analyze an AWS IAM authorization-details or policy JSON file offline.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding", "cloud_resource"),
                network=False,
                requires_approval=True,
                timeout_seconds=600,
                target_kinds=("path", "account"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        input_path = validated_local_path(ctx.params.get("input_file") or ctx.normalized_target)
        subcmd = "scan-policy-file" if ctx.params.get("single_policy") else "scan"
        return [
            self.binary_path or "cloudsplaining",
            subcmd,
            "--input-file",
            str(input_path),
            "--output",
            str(ctx.workdir),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        json_files = sorted(ctx.workdir.glob("*.json"))
        if not json_files:
            return AdapterOutput(errors=["cloudsplaining did not produce a JSON report"])
        payload, errors = parse_json_document(json_files[0].read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected CloudSplaining JSON shape"])

        items = []
        findings = []
        for principal_kind in ("users", "groups", "roles"):
            for name, details in (payload.get(principal_kind) or {}).items():
                if not isinstance(details, dict):
                    continue
                arn = str(details.get("arn") or name)
                items.append(
                    ctx.item(
                        "cloud_resource",
                        arn,
                        "cloudsplaining",
                        attributes={"provider": "aws", "principal_kind": principal_kind},
                    )
                )
        for group_key in ("inline_policies", "customer_managed_policies"):
            for policy_id, policy in (payload.get(group_key) or {}).items():
                if not isinstance(policy, dict):
                    continue
                for risk in ("PrivilegeEscalation", "DataExfiltration", "ResourceExposure", "CredentialsExposure"):
                    if policy.get(risk):
                        findings.append(
                            ctx.finding(
                                title=f"CloudSplaining {risk}: {policy.get('PolicyName') or policy_id}",
                                severity="high" if risk in {"PrivilegeEscalation", "CredentialsExposure"} else "medium",
                                description=f"IAM policy {policy.get('PolicyName') or policy_id} exposes {risk}.",
                                endpoint=str(policy.get("Arn") or policy_id),
                                cwe_ids=["CWE-269"],
                                attributes={"risk": risk, "actions": policy.get(risk), "policy_scope": group_key},
                            )
                        )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class SteampipeAdapter(CLIAdapter):
    spec = ToolSpec(
        key="steampipe",
        name="Steampipe",
        module="cloud",
        description="Read-only SQL cloud inventory and compliance benchmark checks via Steampipe.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="steampipe",
        version_args=("--version",),
        install_hint="https://steampipe.io/downloads",
        docs_url="https://steampipe.io/docs",
        license="AGPL-3.0",
        verification="fixture_tested",
        target_kinds=("account", "cloud_tenant", "cloud_resource"),
        operations={
            "cloud_query": OperationSpec(
                name="cloud_query",
                description="Run a read-only SELECT query through Steampipe with JSON output.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("cloud_resource",),
                requires_approval=True,
                timeout_seconds=600,
            ),
            "compliance_check": OperationSpec(
                name="compliance_check",
                description="Execute a Steampipe compliance benchmark and export JSON results.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding", "cloud_resource"),
                requires_approval=True,
                timeout_seconds=1200,
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "steampipe"
        if ctx.operation == "compliance_check":
            benchmark = str(ctx.params.get("benchmark") or "").strip()
            if not _BENCHMARK_RE.match(benchmark):
                raise InputValidationError("compliance_check requires a valid 'benchmark' identifier")
            return [
                binary,
                "check",
                benchmark,
                "--export",
                str(ctx.workdir / "steampipe-check.json"),
            ]
        sql = str(ctx.params.get("query") or "").strip()
        if not sql or ";" in sql or "--" in sql or "/*" in sql:
            raise InputValidationError("Steampipe query must be a single SQL SELECT statement without comments")
        if not sql.lower().startswith("select ") or _STEAMPIPE_FORBIDDEN.search(sql):
            raise InputValidationError("only read-only SELECT queries are permitted for Steampipe")
        return [binary, "query", "--output", "json", sql]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        if ctx.operation == "compliance_check":
            report = ctx.workdir / "steampipe-check.json"
            if not report.exists():
                return AdapterOutput(errors=["steampipe did not produce steampipe-check.json"])
            payload, errors = parse_json_document(report.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(payload, dict):
                return AdapterOutput(errors=errors or ["unexpected Steampipe check JSON shape"])
            findings = []
            items = []
            for group in payload.get("groups") or []:
                for ctrl in (group or {}).get("controls") or []:
                    for res in (ctrl or {}).get("results") or []:
                        if not isinstance(res, dict) or res.get("status") != "alarm":
                            continue
                        resource = str(res.get("resource") or ctx.normalized_target)
                        items.append(ctx.item("cloud_resource", resource, "steampipe", attributes={"account": ctx.normalized_target}))
                        findings.append(
                            ctx.finding(
                                title=f"Steampipe {ctrl.get('title') or ctrl.get('control_id')}",
                                severity=normalize_severity(ctrl.get("severity") or "medium"),
                                description=str(res.get("reason") or ctrl.get("description") or "")[:4000],
                                endpoint=resource,
                                attributes={"control_id": ctrl.get("control_id"), "status": res.get("status")},
                            )
                        )
            return AdapterOutput(items=items, findings=findings, errors=errors)

        payload, errors = parse_json_flexible(output.stdout)
        rows = payload if isinstance(payload, list) else (payload.get("rows") if isinstance(payload, dict) else [])
        items = []
        for row in (rows or [])[:2000]:
            if not isinstance(row, dict):
                continue
            val = str(row.get("arn") or row.get("id") or row.get("name") or json.dumps(row, default=str)[:120])
            items.append(
                ctx.item(
                    "cloud_resource",
                    val,
                    "steampipe",
                    attributes={"account": ctx.normalized_target, **redact_value(row)},
                )
            )
        return AdapterOutput(items=items, errors=errors)


class RoadtoolsAdapter(CLIAdapter):
    scoped_path_params = (("token_file", "path"),)
    spec = ToolSpec(
        key="roadtools",
        name="ROADtools",
        module="cloud",
        description="Read-only Microsoft Entra ID (Azure AD) tenant inventory via roadrecon.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="roadrecon",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install roadrecon",
        docs_url="https://github.com/dirkjanm/ROADtools",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("cloud_tenant", "account"),
        known_limitations="Read-only gather/dump with operator-provided token file; credential auth flows remain manual.",
        operations={
            "entra_gather": OperationSpec(
                name="entra_gather",
                description="Collect read-only Entra ID directory inventory and export summary JSON.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("cloud_account", "cloud_resource"),
                requires_approval=True,
                timeout_seconds=1200,
                target_kinds=("cloud_tenant", "account"),
            )
        },
    )

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        return redact_value(params)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        argv = [self.binary_path or "roadrecon", "gather", "--database", str(ctx.workdir / "roadrecon.db")]
        if ctx.params.get("token_file"):
            argv += ["-f", str(validated_local_path(ctx.params["token_file"]))]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = [ctx.item("cloud_tenant", ctx.normalized_target, "roadtools")]
        json_file = ctx.workdir / "roadrecon.json"
        if json_file.exists():
            payload, errors = parse_json_document(json_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(payload, dict):
                for key in ("users", "applications", "servicePrincipals"):
                    for entry in (payload.get(key) or [])[:1000]:
                        if isinstance(entry, dict):
                            label = str(entry.get("userPrincipalName") or entry.get("displayName") or entry.get("objectId") or "")
                            if label:
                                items.append(
                                    ctx.item(
                                        "cloud_resource",
                                        label,
                                        "roadtools",
                                        attributes={"provider": "azure", "kind": key, "account": ctx.normalized_target},
                                    )
                                )
            return AdapterOutput(items=items, errors=errors)
        db_file = ctx.workdir / "roadrecon.db"
        if db_file.exists():
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(f"file:{db_file.resolve()}?mode=ro", uri=True)
                conn.row_factory = sqlite3.Row
                tables = {
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                for tbl, kind, cols in (
                    ("Users", "users", ("userPrincipalName", "displayName", "objectId")),
                    ("Applications", "applications", ("displayName", "appId", "objectId")),
                    ("ServicePrincipals", "servicePrincipals", ("displayName", "appId", "objectId")),
                ):
                    actual_tbl = next((t for t in tables if t.lower() == tbl.lower()), None)
                    if not actual_tbl:
                        continue
                    existing_cols = {
                        r[1] for r in conn.execute(f'PRAGMA table_info("{actual_tbl}")').fetchall()
                    }
                    sel = [c for c in cols if c in existing_cols]
                    if not sel:
                        continue
                    col_sql = ", ".join(f'"{c}"' for c in sel)
                    for row in conn.execute(f'SELECT {col_sql} FROM "{actual_tbl}" LIMIT 1000'):
                        label = next((str(row[c]) for c in sel if row[c]), "")
                        if label:
                            items.append(
                                ctx.item(
                                    "cloud_resource",
                                    label,
                                    "roadtools",
                                    attributes={"provider": "azure", "kind": kind, "account": ctx.normalized_target},
                                )
                            )
            except sqlite3.Error as exc:
                return AdapterOutput(items=items, errors=[f"failed to read roadrecon.db: {exc}"])
            finally:
                if conn is not None:
                    conn.close()
        return AdapterOutput(items=items)


class AzureHoundAdapter(CLIAdapter):
    spec = ToolSpec(
        key="azurehound",
        name="AzureHound",
        module="cloud",
        description="Read-only Azure & Entra ID collector for BloodHound Enterprise/CE.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="azurehound",
        version_args=("--version",),
        install_hint="https://github.com/SpecterOps/AzureHound/releases",
        docs_url="https://github.com/SpecterOps/AzureHound",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("cloud_tenant", "account"),
        operations={
            "azure_collect": OperationSpec(
                name="azure_collect",
                description="Collect read-only Azure RM and Entra ID objects to BloodHound JSON.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("cloud_resource", "cloud_account"),
                requires_approval=True,
                timeout_seconds=1800,
                target_kinds=("cloud_tenant", "account"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        tenant = ctx.normalized_target.split(":", 1)[-1]
        return [
            self.binary_path or "azurehound",
            "list",
            "--tenant",
            tenant,
            "-o",
            str(ctx.workdir / "azurehound.json"),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "azurehound.json"
        if not report.exists():
            return AdapterOutput(errors=["azurehound did not produce azurehound.json"])
        raw_bytes = report.read_bytes()
        payload, errors = parse_json_document(raw_bytes.decode("utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected AzureHound JSON shape"])
        items = [ctx.item("cloud_tenant", ctx.normalized_target, "azurehound")]
        for entry in (payload.get("data") or [])[:3000]:
            if not isinstance(entry, dict):
                continue
            data = entry.get("data") or {}
            name = str(data.get("displayName") or data.get("userPrincipalName") or data.get("id") or "")
            if name:
                items.append(
                    ctx.item(
                        "cloud_resource",
                        name,
                        "azurehound",
                        attributes={"provider": "azure", "kind": entry.get("kind"), "account": ctx.normalized_target},
                    )
                )
        return AdapterOutput(
            items=items,
            artifacts=[Artifact(filename="azurehound.json", data=raw_bytes, description="AzureHound BloodHound export")],
            errors=errors,
        )


class GcpBucketBruteAdapter(CLIAdapter):
    spec = ToolSpec(
        key="gcpbucketbrute",
        name="GCPBucketBrute",
        module="cloud",
        description="Enumerate Google Cloud Storage bucket permissions for an authorized keyword/domain.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="gcpbucketbrute",
        version_args=("--help",),
        install_hint="pipx install git+https://github.com/RhinoSecurityLabs/GCPBucketBrute",
        docs_url="https://github.com/RhinoSecurityLabs/GCPBucketBrute",
        license="BSD-3-Clause",
        verification="fixture_tested",
        target_kinds=("cloud_resource", "domain", "other"),
        operations={
            "bucket_enum": OperationSpec(
                name="bucket_enum",
                description="Check public/authenticated access posture for candidate GCP buckets.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("cloud_resource", "finding"),
                requires_approval=True,
                timeout_seconds=600,
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        keyword = str(ctx.params.get("keyword") or ctx.normalized_target.split(":", 1)[-1]).strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,80}", keyword):
            raise InputValidationError("invalid GCPBucketBrute keyword")
        argv = [
            self.binary_path or "gcpbucketbrute",
            "-k",
            keyword,
            "-o",
            str(ctx.workdir / "buckets.json"),
        ]
        if ctx.params.get("unauthenticated", True):
            argv.append("-u")
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "buckets.json"
        raw = report.read_text(encoding="utf-8", errors="replace") if report.exists() else output.stdout
        payload, errors = parse_json_flexible(raw)
        items = []
        findings = []
        if isinstance(payload, dict):
            for bucket, info in payload.items():
                if not isinstance(info, dict):
                    continue
                items.append(
                    ctx.item(
                        "cloud_resource",
                        f"gs://{bucket}",
                        "gcpbucketbrute",
                        attributes={"provider": "gcp", **info},
                    )
                )
                perms = info.get("permissions") or []
                if perms:
                    findings.append(
                        ctx.finding(
                            title=f"Public/accessible GCP bucket: {bucket}",
                            severity="high" if any("create" in str(p).lower() or "delete" in str(p).lower() for p in perms) else "medium",
                            description=f"GCPBucketBrute observed permissions {perms} on gs://{bucket}.",
                            endpoint=f"gs://{bucket}",
                            cwe_ids=["CWE-732"],
                        )
                    )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class MicroBurstAdapter(CLIAdapter):
    spec = ToolSpec(
        key="microburst",
        name="MicroBurst",
        module="cloud",
        description="Read-only Azure assessment via isolated PowerShell worker (approval required).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="pwsh",
        version_args=("-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"),
        install_hint="https://github.com/NetSPI/MicroBurst",
        docs_url="https://github.com/NetSPI/MicroBurst",
        license="BSD-3-Clause",
        verification="fixture_tested",
        target_kinds=("cloud_tenant", "account", "domain"),
        required_runtime="PowerShell (pwsh) + MicroBurst module",
        known_limitations="Executes strictly allowlisted read-only cmdlets inside an isolated pwsh worker.",
        operations={
            "azure_enum": OperationSpec(
                name="azure_enum",
                description="Run a read-only allowlisted MicroBurst enumeration cmdlet with JSON output.",
                method=CLOUD_READ,
                safety=SafetyClass.SENSITIVE,
                result_types=("cloud_resource", "subdomain"),
                requires_approval=True,
                timeout_seconds=900,
            )
        },
    )

    @staticmethod
    def _is_unusable_windowsapps_pwsh(raw_path: str | None) -> bool:
        if not raw_path or os.name != "nt":
            return False
        path = Path(raw_path)
        if "windowsapps" not in {p.lower() for p in path.parts}:
            return False
        try:
            return path.stat().st_size == 0
        except OSError:
            return True

    def discover_candidates(self) -> list[Any]:
        candidates = super().discover_candidates()
        return [c for c in candidates if not self._is_unusable_windowsapps_pwsh(c.binary_path)]

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        candidates = self.discover_candidates()
        if not candidates:
            self.binary_path = None
            self._last_health = {
                "installed": False,
                "dependencies_ok": False,
                "missing_dependencies": ["pwsh"],
                "health_ok": False,
                "compatible": False,
                "configured": True,
            }
            return False, "usable pwsh binary not found on PATH", None

        first = candidates[0]
        if first.config_error:
            self.binary_path = None
            self._last_health = {
                "installed": False,
                "configured": False,
                "config_error": first.config_error,
                "health_ok": False,
                "compatible": False,
            }
            return False, first.config_error, None

        self.binary_path = first.binary_path
        if not first.executable:
            reason = f"configured pwsh binary is not executable: {first.binary_path}"
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": True,
                "missing_dependencies": [],
                "health_ok": False,
                "compatible": False,
                "configured": True,
            }
            return False, reason, None

        if not deep or self.runner is None:
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": True,
                "missing_dependencies": [],
                "health_ok": None,
                "compatible": None,
                "compatibility_notes": "pwsh binary present; MicroBurst module verified on deep check",
                "configured": True,
            }
            return True, "pwsh binary present; MicroBurst module verified on deep check", None
        try:
            result = await self.runner.run(
                [
                    self.binary_path,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "if (-not (Get-Module -ListAvailable MicroBurst)) { Write-Error 'MicroBurst module missing'; exit 2 }; $PSVersionTable.PSVersion.ToString()",
                ],
                job_id=f"health:{self.spec.key}",
                timeout=15,
                max_output_bytes=64 * 1024,
            )
        except Exception as exc:
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": False,
                "missing_dependencies": ["PowerShell module MicroBurst"],
                "health_ok": False,
                "compatible": False,
                "configured": True,
            }
            return False, f"MicroBurst check failed: {exc}", None
        line = (result.stdout or result.stderr).strip().splitlines()
        version = line[0][:200] if line else None
        if result.returncode != 0:
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": False,
                "missing_dependencies": ["PowerShell module MicroBurst"],
                "health_ok": False,
                "compatible": True,
                "compatibility_notes": "pwsh present, but MicroBurst PowerShell module is not installed",
                "configured": True,
                "version": version,
            }
            return False, f"MicroBurst module unavailable or check returned {result.returncode}", version
        self._last_health = {
            "installed": True,
            "binary_path": first.binary_path,
            "resolved_path": first.resolved_path,
            "discovery_source": first.discovery_source,
            "dependencies_ok": True,
            "missing_dependencies": [],
            "health_ok": True,
            "compatible": True,
            "compatibility_notes": "pwsh and MicroBurst module verified",
            "configured": True,
            "version": version,
        }
        return True, "pwsh and MicroBurst module verified", version

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        if ctx.params.get("module_path"):
            raise InputValidationError(
                "arbitrary PowerShell module_path loading is disabled; install MicroBurst in PSModulePath"
            )
        cmdlet = str(ctx.params.get("cmdlet") or "Get-AzDomainInfo")
        if cmdlet not in _MICROBURST_CMDS:
            raise InputValidationError(
                f"MicroBurst cmdlet {cmdlet!r} is not in WireFox's read-only allowlist: {sorted(_MICROBURST_CMDS)}"
            )
        base = validate_cli_token(
            ctx.normalized_target.split(":", 1)[-1],
            "target",
            pattern=re.compile(r"[A-Za-z0-9._-]+"),
            max_length=128,
        )
        if cmdlet == "Get-AzDomainInfo":
            ps_script = f"Import-Module MicroBurst -ErrorAction Stop; Get-AzDomainInfo -Domain '{base}' | ConvertTo-Json -Depth 4"
        else:
            ps_script = (
                f"Import-Module MicroBurst -ErrorAction Stop; "
                f"Invoke-EnumerateAzureBlobs -Base '{base}' | ConvertTo-Json -Depth 4"
            )
        return [
            self.binary_path or "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps_script,
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        payload, errors = parse_json_flexible(output.stdout)
        records = payload if isinstance(payload, list) else ([payload] if isinstance(payload, dict) else [])
        items = []
        for record in records[:1000]:
            if not isinstance(record, dict):
                continue
            val = str(record.get("URL") or record.get("Domain") or record.get("Name") or ctx.normalized_target)
            items.append(
                ctx.item(
                    "cloud_resource",
                    val,
                    "microburst",
                    attributes={"provider": "azure", "account": ctx.normalized_target, **redact_value(record)},
                )
            )
        return AdapterOutput(items=items, errors=errors)
