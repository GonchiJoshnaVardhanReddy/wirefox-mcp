"""Asset mapping (Cartography on existing Neo4j) and vulnerability reporting (Faraday, Dradis)."""

from __future__ import annotations

import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import ConfigurationError, InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import GRAPH_WRITE, REPORT_WRITE
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.integrations.adapters._util import (
    bounded_int,
    parse_json_document,
    validate_cli_token,
)
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter, HttpAdapter
from wirefox.schemas.common import SafetyClass

_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")


def _escape_dradis_markup(text: str) -> str:
    return text.replace("#[", "# [").replace("]#", "] #")


class CartographyAdapter(CLIAdapter):
    success_return_codes = (0,)
    spec = ToolSpec(
        key="cartography",
        name="Cartography",
        module="inventory",
        description=(
            "Infrastructure and cloud asset mapping via Lyft Cartography using WireFox's "
            "authoritative Neo4j configuration (never creates a competing graph database)."
        ),
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="cartography",
        version_args=("--version",),
        install_hint="pipx install cartography",
        docs_url="https://cartography-cncf.github.io/cartography/",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("account", "cloud_tenant", "domain", "other"),
        known_limitations="Requires WIREFOX_NEO4J_URI and an explicit human approval.",
        operations={
            "graph_sync": OperationSpec(
                name="graph_sync",
                description="Run Cartography into WireFox's configured Neo4j database.",
                method=GRAPH_WRITE,
                safety=SafetyClass.SENSITIVE,
                result_types=("cloud_resource",),
                network=False,
                requires_approval=True,
                timeout_seconds=1800,
            )
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        if not self.settings.neo4j_uri:
            errors.append("missing configuration: WIREFOX_NEO4J_URI (required so Cartography reuses WireFox Neo4j)")
        return errors

    def build_env(self, ctx: ExecutionContext) -> dict[str, str] | None:
        env = dict(self.settings.tool_environment())
        if self.settings.neo4j_uri:
            env["WIREFOX_NEO4J_URI"] = self.settings.neo4j_uri
            env["NEO4J_USER"] = self.settings.neo4j_username
            env["WIREFOX_NEO4J_PASSWORD"] = self.settings.secret_value("neo4j_password") or ""
        return env

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        if not self.settings.neo4j_uri:
            raise ConfigurationError("WIREFOX_NEO4J_URI must be configured before running Cartography")
        argv = [
            self.binary_path or "cartography",
            "--neo4j-uri-env-var",
            "WIREFOX_NEO4J_URI",
            "--neo4j-user",
            self.settings.neo4j_username,
            "--neo4j-password-env-var",
            "WIREFOX_NEO4J_PASSWORD",
            "--neo4j-database",
            self.settings.neo4j_database,
        ]
        modules = ctx.params.get("selected_modules")
        if modules:
            cleaned = validate_cli_token(
                modules,
                "selected_modules",
                pattern=re.compile(r"[A-Za-z0-9][A-Za-z0-9,_-]{0,199}"),
                max_length=200,
            )
            argv += ["--selected-modules", cleaned]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        synced = getattr(output, "returncode", 0) in self.success_return_codes
        return AdapterOutput(
            items=[
                ctx.item(
                    "cloud_resource",
                    ctx.normalized_target,
                    "cartography",
                    attributes={"neo4j_database": self.settings.neo4j_database, "synced": synced},
                )
            ],
            metadata={"neo4j_database": self.settings.neo4j_database, "synced": synced},
        )


class FaradayAdapter(HttpAdapter):
    spec = ToolSpec(
        key="faraday",
        name="Faraday",
        module="vuln_management",
        description="Synchronize and query findings with an authorized Faraday workspace REST API.",
        execution="api",
        safety=SafetyClass.SENSITIVE,
        credentials=("faraday_token",),
        docs_url="https://docs.faradaysec.com/API-Overview/",
        license="GPL-3.0 / Commercial",
        verification="fixture_tested",
        target_kinds=("other", "domain"),
        operations={
            "workspace_vulns_list": OperationSpec(
                name="workspace_vulns_list",
                description="Read vulnerabilities from a Faraday workspace without modifying it.",
                method=REPORT_WRITE,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "vulnerability"),
                network=False,
                target_kinds=("other", "domain"),
            ),
            "finding_sync": OperationSpec(
                name="finding_sync",
                description="Push a normalized finding to a Faraday workspace (approval required).",
                method=REPORT_WRITE,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding",),
                network=False,
                requires_approval=True,
                target_kinds=("other", "domain"),
            ),
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        errors.extend(self.validate_service_url(self.settings.faraday_url, "FARADAY_URL"))
        return errors

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Token {self.credential('faraday_token') or ''}",
            "Accept": "application/json",
        }

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        url_errors = self.validate_service_url(self.settings.faraday_url, "FARADAY_URL")
        if url_errors:
            raise ConfigurationError("; ".join(url_errors))
        workspace = str(ctx.params.get("workspace") or ctx.normalized_target).strip()
        if not _SAFE_SLUG_RE.match(workspace) or ".." in workspace:
            raise InputValidationError("invalid Faraday workspace name")
        base = self.settings.faraday_url.rstrip("/")

        if ctx.operation == "finding_sync":
            title = str(ctx.params.get("title") or "").strip()
            if not title:
                raise InputValidationError("finding_sync requires 'title'")
            body = {
                "name": redact_text(title)[:250],
                "desc": redact_text(str(ctx.params.get("description") or title))[:4000],
                "severity": normalize_severity(ctx.params.get("severity") or "info").value,
                "type": "Vulnerability",
            }
            resp = await self.http.request(
                "POST",
                f"{base}/_api/v3/ws/{workspace}/vulns",
                json_body=body,
                headers=self._headers(),
                expected_status=(200, 201),
            )
            payload, errs = parse_json_document(resp.text)
            return AdapterOutput(
                items=[ctx.item("finding", str((payload or {}).get("id") or redact_text(title)), "faraday", attributes=redact_value(payload or {}))],
                errors=errs,
            )

        page_size = bounded_int(ctx.params.get("limit"), "limit", default=50, minimum=1, maximum=200)
        resp = await self.http.request(
            "GET",
            f"{base}/_api/v3/ws/{workspace}/vulns",
            params={"page": 1, "page_size": page_size},
            headers=self._headers(),
            expected_status=(200,),
        )
        payload, errs = parse_json_document(resp.text)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errs or ["unexpected Faraday JSON shape"])
        findings = []
        for entry in payload.get("vulnerabilities") or payload.get("data") or []:
            if not isinstance(entry, dict):
                continue
            raw_val = entry.get("value")
            val: dict[str, Any] = raw_val if isinstance(raw_val, dict) else entry
            findings.append(
                ctx.finding(
                    title=f"Faraday: {redact_text(str(val.get('name') or 'Vulnerability'))}",
                    severity=normalize_severity(val.get("severity")),
                    description=redact_text(str(val.get("desc") or val.get("description") or ""))[:4000],
                    endpoint=redact_text(str(val.get("target") or workspace)),
                    cve_ids=[str(c).upper() for c in val.get("cve") or [] if c],
                )
            )
        return AdapterOutput(findings=findings, errors=errs)


class DradisAdapter(HttpAdapter):
    spec = ToolSpec(
        key="dradis",
        name="Dradis",
        module="vuln_management",
        description="Read and synchronize issues with a Dradis Pro/CE API project.",
        execution="api",
        safety=SafetyClass.SENSITIVE,
        credentials=("dradis_api_token",),
        docs_url="https://dradis.com/support/guides/rest_api/",
        license="GPL-2.0 / Commercial",
        verification="fixture_tested",
        target_kinds=("other", "domain"),
        operations={
            "project_issues_list": OperationSpec(
                name="project_issues_list",
                description="List existing issues from a Dradis project.",
                method=REPORT_WRITE,
                safety=SafetyClass.PASSIVE,
                result_types=("finding",),
                network=False,
                target_kinds=("other", "domain"),
            ),
            "finding_sync": OperationSpec(
                name="finding_sync",
                description="Create an issue in a Dradis project (approval required).",
                method=REPORT_WRITE,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding",),
                network=False,
                requires_approval=True,
                target_kinds=("other", "domain"),
            ),
        },
    )

    async def validate_configuration(self) -> list[str]:
        errors = await super().validate_configuration()
        errors.extend(self.validate_service_url(self.settings.dradis_url, "DRADIS_URL"))
        return errors

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Token token={self.credential('dradis_api_token') or ''}",
            "Accept": "application/json",
        }

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        self.require_credentials()
        url_errors = self.validate_service_url(self.settings.dradis_url, "DRADIS_URL")
        if url_errors:
            raise ConfigurationError("; ".join(url_errors))
        base = self.settings.dradis_url.rstrip("/")
        if ctx.operation == "finding_sync":
            title = str(ctx.params.get("title") or "").strip()
            if not title:
                raise InputValidationError("finding_sync requires 'title'")
            safe_title = _escape_dradis_markup(redact_text(title))[:250]
            safe_desc = _escape_dradis_markup(redact_text(str(ctx.params.get("description") or title)))[:4000]
            text = f"#[Title]#\n{safe_title}\n\n#[Description]#\n{safe_desc}\n"
            resp = await self.http.request(
                "POST",
                f"{base}/pro/api/issues",
                json_body={"issue": {"text": text}},
                headers=self._headers(),
                expected_status=(200, 201),
            )
            payload, errs = parse_json_document(resp.text)
            return AdapterOutput(
                items=[ctx.item("finding", str((payload or {}).get("id") or safe_title), "dradis")],
                errors=errs,
            )

        resp = await self.http.request(
            "GET",
            f"{base}/pro/api/issues",
            headers=self._headers(),
            expected_status=(200,),
        )
        payload, errs = parse_json_document(resp.text)
        records = (
            payload
            if isinstance(payload, list)
            else (payload.get("issues") or payload.get("data") or [])
            if isinstance(payload, dict)
            else []
        )
        findings = []
        for entry in records[:500]:
            if not isinstance(entry, dict):
                continue
            raw_fields = entry.get("fields")
            fields: dict[str, Any] = raw_fields if isinstance(raw_fields, dict) else {}
            title = redact_text(str(entry.get("title") or fields.get("Title") or "Dradis Issue"))
            findings.append(
                ctx.finding(
                    title=f"Dradis: {title}",
                    severity=normalize_severity(fields.get("Severity")),
                    description=redact_text(str(fields.get("Description") or entry.get("text") or ""))[:4000],
                    endpoint=ctx.normalized_target,
                )
            )
        return AdapterOutput(findings=findings, errors=errs)
