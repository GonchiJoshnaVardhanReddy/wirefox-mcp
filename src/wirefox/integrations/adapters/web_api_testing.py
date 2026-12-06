"""Phase 3 web/API testing adapters: mitmproxy, Dalfox, JWT Tool, Schemathesis, RESTler and Postman."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import TRAFFIC_ANALYSIS, VULN_SCAN
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.core.standards import parse_openapi_spec
from wirefox.integrations.adapters._util import (
    bounded_int,
    parse_json_document,
    parse_json_flexible,
    parse_json_lines,
    parse_xml_document,
    safe_int,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, Artifact, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter, MultiStepCLIAdapter
from wirefox.schemas.common import SafetyClass

_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
_ADDON_PATH = Path(__file__).resolve().parents[1] / "addons" / "mitm_export.py"


class MitmproxyAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("flow_file", "pcap"),)
    spec = ToolSpec(
        key="mitmproxy",
        name="mitmproxy",
        module="dast",
        description=(
            "Offline HTTP/WebSocket flow inspection and bounded mitmdump capture. "
            "Certificate trust and system proxy configuration remain operator-controlled."
        ),
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="mitmdump",
        version_args=("--version",),
        install_hint="pipx install mitmproxy",
        docs_url="https://docs.mitmproxy.org/stable/",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("pcap", "other"),
        known_limitations="Does not install CA certificates or alter system proxy settings.",
        operations={
            "flow_inspect": OperationSpec(
                name="flow_inspect",
                description="Inspect an existing .mitm flow capture file using WireFox's redacting export addon.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("endpoint", "url"),
                network=False,
                timeout_seconds=300,
                target_kinds=("pcap",),
            ),
            "traffic_observe": OperationSpec(
                name="traffic_observe",
                description="Run a bounded local mitmdump listener on loopback (human approval required).",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.SENSITIVE,
                result_types=("endpoint", "pcap_reference"),
                network=False,
                requires_approval=True,
                timeout_seconds=300,
                target_kinds=("other",),
            ),
        },
    )

    async def validate_dependencies(self) -> list[str]:
        missing = await super().validate_dependencies()
        if not _ADDON_PATH.is_file():
            missing.append(f"missing WireFox mitmproxy redaction addon: {_ADDON_PATH}")
        return missing

    def build_env(self, ctx: ExecutionContext) -> dict[str, str] | None:
        env = dict(self.settings.tool_environment())
        env["WIREFOX_MITM_OUT"] = str(ctx.workdir / "flows.jsonl")
        env["WIREFOX_MITM_MAX_FLOWS"] = str(max(1, min(int(ctx.params.get("max_flows") or 500), 5000)))
        return env

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "mitmdump"
        if ctx.operation == "flow_inspect":
            flow_file = validated_local_path(ctx.params.get("flow_file") or ctx.normalized_target)
            return [binary, "-q", "-nr", str(flow_file), "-s", str(_ADDON_PATH)]
        port = safe_int(ctx.params.get("listen_port"), 8082) or 8082
        if not 1024 <= port <= 65535:
            raise InputValidationError("mitmdump listen_port must be between 1024 and 65535")
        return [
            binary,
            "-q",
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            str(port),
            "-s",
            str(_ADDON_PATH),
            "-w",
            str(ctx.workdir / "capture.mitm"),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        flows_path = ctx.workdir / "flows.jsonl"
        items = []
        errors: list[str] = []
        artifacts: list[Artifact] = []
        if flows_path.exists():
            raw_flows = flows_path.read_text(encoding="utf-8", errors="replace")
            records, errors = parse_json_lines(raw_flows)
            for record in records[:2000]:
                url = record.get("url")
                if not url:
                    continue
                items.append(
                    ctx.item(
                        "endpoint",
                        redact_text(str(url)),
                        "mitmproxy",
                        attributes=redact_value(
                            {
                                "method": record.get("method"),
                                "status_code": record.get("status_code"),
                                "websocket": record.get("websocket"),
                                "content_length": record.get("content_length"),
                            }
                        ),
                    )
                )
            artifacts.append(
                Artifact(
                    filename="flows.jsonl",
                    data=redact_text(raw_flows).encode("utf-8"),
                    description="Redacted mitmproxy HTTP/WebSocket flow summary",
                )
            )
        return AdapterOutput(items=items, artifacts=artifacts, errors=errors)


class DalfoxAdapter(CLIAdapter):
    spec = ToolSpec(
        key="dalfox",
        name="Dalfox",
        module="vulnerability",
        description="Automated XSS parameter analysis with JSON output (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="dalfox",
        version_args=("version",),
        install_hint="go install github.com/hahwul/dalfox/v2@latest",
        docs_url="https://dalfox.hahwul.com/",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "xss_scan": OperationSpec(
                name="xss_scan",
                description="Run bounded Dalfox XSS scanning on an authorized URL.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("finding", "endpoint", "cwe"),
                requires_approval=True,
                timeout_seconds=900,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        worker = max(1, min(int(ctx.params.get("worker") or 5), 20))
        delay_ms = max(0, min(int(ctx.params.get("delay_ms") or 100), 5000))
        return [
            self.binary_path or "dalfox",
            "url",
            ctx.normalized_target,
            "--format",
            "json",
            "--silence",
            "--no-color",
            "--worker",
            str(worker),
            "--delay",
            str(delay_ms),
            "-o",
            str(ctx.workdir / "dalfox.json"),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "dalfox.json"
        raw = report.read_text(encoding="utf-8", errors="replace") if report.exists() else output.stdout
        if not raw.strip():
            return AdapterOutput()
        records, errors = parse_json_lines(raw)
        if not records:
            payload, doc_errs = parse_json_flexible(raw)
            if isinstance(payload, list):
                records = [r for r in payload if isinstance(r, dict)]
                errors = doc_errs
            elif isinstance(payload, dict):
                records = [payload]
                errors = doc_errs
        items = []
        findings = []
        for record in records[:1000]:
            endpoint = str(record.get("data") or record.get("url") or ctx.normalized_target)
            param = str(record.get("param") or "") or None
            sev = normalize_severity(record.get("severity") or "high")
            items.append(
                ctx.item(
                    "endpoint",
                    endpoint,
                    "dalfox",
                    attributes={"param": param, "type": record.get("type"), "cwe": record.get("cwe")},
                )
            )
            findings.append(
                ctx.finding(
                    title=f"Dalfox XSS ({record.get('type') or 'reflected'}): {param or endpoint}",
                    severity=sev,
                    description=redact_text(str(record.get("message") or record.get("evidence") or ""))[:4000],
                    endpoint=endpoint,
                    parameter=param,
                    cwe_ids=[str(record["cwe"]).upper()] if record.get("cwe") else ["CWE-79"],
                    attributes={"method": record.get("method"), "inject_type": record.get("inject_type")},
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class JwtToolAdapter(CLIAdapter):
    retain_raw_output = False
    spec = ToolSpec(
        key="jwt_tool",
        name="JWT Tool",
        module="web",
        description=(
            "Read-only JSON Web Token header and claim inspection via jwt_tool. "
            "Brute-force cracking and token tampering are disabled."
        ),
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="jwt_tool",
        binary_aliases=("jwt_tool.py",),
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install jwt-tool",
        docs_url="https://github.com/ticarpi/jwt_tool/wiki",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("other",),
        known_limitations="Read-only local inspection only; cracking and tampering flags are excluded.",
        operations={
            "jwt_audit": OperationSpec(
                name="jwt_audit",
                description="Decode a JWT header/claims and flag weak algorithm/expiry metadata locally.",
                method=TRAFFIC_ANALYSIS,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "jwt_claim"),
                network=False,
                timeout_seconds=60,
                target_kinds=("other",),
            )
        },
    )

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        return redact_value(params)

    @staticmethod
    def _decode_segment(segment: str) -> dict[str, Any]:
        try:
            padded = segment + "=" * (-len(segment) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            obj = json.loads(decoded.decode("utf-8", errors="replace"))
            return obj if isinstance(obj, dict) else {}
        except (binascii.Error, ValueError, json.JSONDecodeError) as exc:
            raise InputValidationError("malformed JWT base64url/JSON segment") from exc

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        output = await super().execute(ctx)
        if output.command:
            output.command = [str(redact_value(part)) for part in output.command]
        return output

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        token = str(ctx.params.get("token") or ctx.normalized_target).strip()
        if not _JWT_RE.match(token):
            raise InputValidationError("expected a JWT formatted as header.payload.signature")
        parts = token.split(".")
        self._decode_segment(parts[0])
        self._decode_segment(parts[1])
        # Strictly read-only inspection flags: no cracking (-C), no tampering (-X/-T), no live HTTP.
        return [self.binary_path or "jwt_tool", token, "-Q"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        token = str(ctx.params.get("token") or ctx.normalized_target).strip()
        parts = token.split(".")
        header = self._decode_segment(parts[0])
        claims = self._decode_segment(parts[1])
        alg = str(header.get("alg") or "")
        safe_claims = sorted(str(k) for k in claims)
        items = [
            ctx.item(
                "jwt_claim",
                f"alg={alg or 'missing'}",
                "jwt_tool",
                attributes={"header": redact_value(header), "claim_keys": safe_claims},
            )
        ]
        findings = []
        if alg.lower() == "none":
            findings.append(
                ctx.finding(
                    title="JWT uses insecure 'none' algorithm",
                    severity="high",
                    description="The inspected JWT header declares alg='none', disabling signature verification.",
                    endpoint="jwt",
                    cwe_ids=["CWE-347"],
                )
            )
        if "exp" not in claims:
            findings.append(
                ctx.finding(
                    title="JWT missing 'exp' expiration claim",
                    severity="medium",
                    description="The inspected JWT payload has no 'exp' claim.",
                    endpoint="jwt",
                    cwe_ids=["CWE-613"],
                )
            )
        return AdapterOutput(items=items, findings=findings, metadata={"alg": alg, "claim_keys": safe_claims})


class SchemathesisAdapter(CLIAdapter):
    scoped_path_params = (("schema_path", "path"),)
    spec = ToolSpec(
        key="schemathesis",
        name="Schemathesis",
        module="dast",
        description="OpenAPI/GraphQL schema-driven property-based API testing (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="schemathesis",
        version_args=("--version",),
        install_hint="pipx install schemathesis",
        docs_url="https://schemathesis.readthedocs.io/",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "api_schema_test": OperationSpec(
                name="api_schema_test",
                description="Run bounded Schemathesis checks against an authorized API using a validated OpenAPI spec.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("finding", "api", "endpoint"),
                requires_approval=True,
                timeout_seconds=1200,
                target_kinds=("url",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        schema_path = validated_local_path(ctx.params.get("schema_path"))
        parse_openapi_spec(schema_path.read_text(encoding="utf-8", errors="replace"))
        max_examples = max(1, min(int(ctx.params.get("max_examples") or 10), 50))
        workers = max(1, min(int(ctx.params.get("workers") or 2), 8))
        return [
            self.binary_path or "schemathesis",
            "run",
            str(schema_path),
            "--url",
            ctx.normalized_target,
            "--max-examples",
            str(max_examples),
            "--workers",
            str(workers),
            "--junit-xml",
            str(ctx.workdir / "schemathesis-junit.xml"),
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        xml_path = ctx.workdir / "schemathesis-junit.xml"
        if not xml_path.exists():
            return AdapterOutput(errors=["schemathesis did not produce schemathesis-junit.xml"])
        root, errors = parse_xml_document(xml_path.read_text(encoding="utf-8", errors="replace"))
        if root is None:
            return AdapterOutput(errors=errors)
        items = []
        findings = []
        for tc in root.findall(".//testcase"):
            name = str(tc.get("name") or "API check")
            failure = tc.find("failure")
            error_el = tc.find("error")
            items.append(ctx.item("api", name, "schemathesis", attributes={"failed": failure is not None}))
            if failure is not None or error_el is not None:
                detail = failure if failure is not None else error_el
                msg = (detail.get("message") if detail is not None else "") or ""
                detail_text = (detail.text or "").strip() if detail is not None else ""
                combined = "\n".join(part for part in (msg, detail_text) if part).strip() or name
                findings.append(
                    ctx.finding(
                        title=f"Schemathesis check failure: {name}",
                        severity="medium",
                        description=redact_text(combined)[:4000],
                        endpoint=ctx.normalized_target,
                    )
                )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class RestlerAdapter(MultiStepCLIAdapter):
    scoped_path_params = (("schema_path", "path"),)
    success_return_codes = (0,)
    spec = ToolSpec(
        key="restler",
        name="RESTler",
        module="dast",
        description="Stateful REST API fuzzer for isolated authorized test environments (approval required).",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="restler",
        version_args=("--help",),
        health_return_codes=(0, 1, 2),
        install_hint="https://github.com/microsoft/restler-fuzzer",
        docs_url="https://github.com/microsoft/restler-fuzzer/blob/main/docs/user-guide/Tutorial.md",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("url",),
        operations={
            "stateful_api_fuzz": OperationSpec(
                name="stateful_api_fuzz",
                description="Compile an OpenAPI spec and run bounded RESTler fuzz-lean checks.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("finding", "api"),
                requires_approval=True,
                timeout_seconds=1800,
                target_kinds=("url",),
            )
        },
    )

    def build_commands(self, ctx: ExecutionContext) -> list[list[str]]:
        schema_path = validated_local_path(ctx.params.get("schema_path"))
        parse_openapi_spec(schema_path.read_text(encoding="utf-8", errors="replace"))
        binary = self.binary_path or "restler"
        compile_dir = ctx.workdir / "Compile"
        parts = urlsplit(ctx.normalized_target)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        engine_settings = {
            "host": host,
            "target_ip": host,
            "target_port": port,
            "use_ssl": parts.scheme == "https",
        }
        settings_path = ctx.workdir / "engine_settings.json"
        settings_path.write_text(json.dumps(engine_settings), encoding="utf-8")
        budget_hours = max(0.05, min(float(ctx.params.get("time_budget_hours") or 0.1), 0.5))
        return [
            [binary, "compile", "--api_spec", str(schema_path)],
            [
                binary,
                "fuzz-lean",
                "--grammar_file",
                str(compile_dir / "grammar.py"),
                "--dictionary_file",
                str(compile_dir / "dict.json"),
                "--settings",
                str(settings_path),
                "--time_budget",
                str(budget_hours),
            ],
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        findings = []
        items = []
        for bucket_file in sorted(ctx.workdir.rglob("bug_buckets.json")):
            payload, _ = parse_json_document(bucket_file.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(payload, dict):
                continue
            for bucket_id, details in payload.items():
                if not isinstance(details, dict):
                    continue
                endpoint = str(details.get("endpoint") or ctx.normalized_target)
                items.append(ctx.item("api", endpoint, "restler", attributes={"bucket": bucket_id}))
                findings.append(
                    ctx.finding(
                        title=f"RESTler bug bucket: {bucket_id}",
                        severity="medium",
                        description=redact_text(str(details.get("reproducible") or details))[:4000],
                        endpoint=endpoint,
                        attributes={"bucket_id": bucket_id},
                    )
                )
        return AdapterOutput(items=items, findings=findings)


class PostmanAdapter(CLIAdapter):
    scoped_path_params = (("collection_path", "path"), ("environment_path", "path"))
    spec = ToolSpec(
        key="postman",
        name="Postman CLI",
        module="dast",
        description="Execute approved local Postman API collections with JSON report output.",
        execution="cli",
        safety=SafetyClass.INTRUSIVE,
        binary="postman",
        version_args=("--version",),
        install_hint="https://learning.postman.com/docs/postman-cli/postman-cli-installation/",
        docs_url="https://learning.postman.com/docs/postman-cli/postman-cli-overview/",
        license="Postman Terms",
        verification="fixture_tested",
        target_kinds=("url", "domain"),
        operations={
            "collection_run": OperationSpec(
                name="collection_run",
                description="Run an approved local Postman collection JSON against in-scope endpoints.",
                method=VULN_SCAN,
                safety=SafetyClass.INTRUSIVE,
                result_types=("api", "endpoint", "finding"),
                requires_approval=True,
                timeout_seconds=900,
            )
        },
    )

    @staticmethod
    def _collection_urls(node: Any) -> list[str]:
        urls: list[str] = []
        if isinstance(node, dict):
            if node.get("event"):
                raise InputValidationError(
                    "Postman collections containing 'event' pre-request or test scripts are disallowed"
                )
            req = node.get("request")
            if isinstance(req, dict):
                raw_url = req.get("url")
                if isinstance(raw_url, str):
                    urls.append(raw_url)
                elif isinstance(raw_url, dict):
                    if isinstance(raw_url.get("raw"), str) and raw_url["raw"].strip():
                        urls.append(raw_url["raw"])
                    host_parts = raw_url.get("host")
                    if host_parts:
                        if isinstance(host_parts, list):
                            host = ".".join(str(p).strip() for p in host_parts if str(p).strip())
                        else:
                            host = str(host_parts).strip()
                        proto = str(raw_url.get("protocol") or "https").strip() or "https"
                        path_parts = raw_url.get("path") or []
                        path = (
                            "/".join(str(p).strip("/") for p in path_parts)
                            if isinstance(path_parts, list)
                            else str(path_parts).strip("/")
                        )
                        port = f":{raw_url['port']}" if raw_url.get("port") else ""
                        if host:
                            urls.append(f"{proto}://{host}{port}/{path}" if path else f"{proto}://{host}{port}")
            for child in node.get("item") or []:
                urls.extend(PostmanAdapter._collection_urls(child))
        return urls

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        await self.validate_execution(ctx)
        col_path = validated_local_path(ctx.params.get("collection_path"), require_file=True)
        raw = await asyncio.to_thread(col_path.read_text, encoding="utf-8", errors="replace")
        payload, errs = parse_json_document(raw)
        if not isinstance(payload, dict):
            raise InputValidationError("; ".join(errs) or "Postman collection must be valid JSON")
        urls = self._collection_urls(payload)
        if not urls:
            raise InputValidationError("Postman collection contains no request URLs")
        for url in urls:
            if "{{" in url or "}}" in url:
                raise InputValidationError(
                    "Postman collections with unexpanded template variables in URLs are disallowed"
                )
            if ctx.scope is not None:
                await ctx.scope.assert_allowed(ctx.engagement.id, url, VULN_SCAN, network=True, resolve=True)
        return await super().execute(ctx)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        col_path = validated_local_path(ctx.params.get("collection_path"), require_file=True)
        timeout_req = bounded_int(
            ctx.params.get("request_timeout_ms"), "request_timeout_ms", default=10000, minimum=1000, maximum=60000
        )
        argv = [
            self.binary_path or "postman",
            "collection",
            "run",
            str(col_path),
            "--reporters",
            "json",
            "--reporter-json-export",
            str(ctx.workdir / "postman.json"),
            "--timeout-request",
            str(timeout_req),
        ]
        if ctx.params.get("environment_path"):
            argv += ["-e", str(validated_local_path(ctx.params["environment_path"], require_file=True))]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "postman.json"
        if not report.exists():
            return AdapterOutput(errors=["postman did not produce postman.json"])
        payload, errors = parse_json_document(report.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Postman JSON shape"])
        run_data = payload.get("run") or {}
        items = []
        findings = []
        for exec_entry in run_data.get("executions") or []:
            if not isinstance(exec_entry, dict):
                continue
            item_name = str((exec_entry.get("item") or {}).get("name") or "request")
            resp = exec_entry.get("response") or {}
            items.append(
                ctx.item(
                    "api",
                    item_name,
                    "postman",
                    attributes={"code": resp.get("code"), "response_time": resp.get("responseTime")},
                )
            )
            for assertion in exec_entry.get("assertions") or []:
                if isinstance(assertion, dict) and assertion.get("error"):
                    findings.append(
                        ctx.finding(
                            title=f"Postman assertion failed: {assertion.get('assertion') or item_name}",
                            severity="low",
                            description=redact_text(str((assertion.get("error") or {}).get("message") or ""))[:4000],
                            endpoint=item_name,
                        )
                    )
        return AdapterOutput(items=items, findings=findings, errors=errors)
