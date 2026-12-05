"""Shared security standards, scoring helpers and schema parsers.

Standards such as CVSS, OpenAPI parsers, OWASP WSTG, OWASP ASVS, OWASP API
Security Top 10 and OWASP CRS are shared components and reference resources,
never fake executable scanner entries.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from wirefox.core.errors import InputValidationError
from wirefox.schemas.common import Severity

_CVSS_V3_RE = re.compile(r"^CVSS:3\.[01]/(?:[A-Z]{1,3}:[A-Z0-9]+/?)+$")
_CVSS_V4_RE = re.compile(r"^CVSS:4\.0/(?:[A-Z]{1,4}:[A-Z0-9]+/?)+$")
_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


@dataclass(frozen=True)
class CvssInfo:
    """Parsed CVSS vector metadata without inventing unprovided scores."""

    version: str
    vector: str
    metrics: dict[str, str]
    score: float | None = None
    severity: Severity = Severity.UNKNOWN


def severity_from_cvss_score(score: float | None) -> Severity:
    """Map a numeric CVSS v3/v4 base score to its standard qualitative severity."""

    if score is None or not 0.0 <= score <= 10.0:
        return Severity.UNKNOWN
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def parse_cvss_vector(vector: str, *, score: float | None = None) -> CvssInfo:
    """Parse and validate a CVSS v3.0, v3.1 or v4.0 vector string."""

    raw = vector.strip()
    if _CVSS_V3_RE.match(raw):
        version = raw.split("/", 1)[0].split(":", 1)[1]
    elif _CVSS_V4_RE.match(raw):
        version = "4.0"
    else:
        raise InputValidationError(f"invalid CVSS vector string: {vector!r}")

    metrics: dict[str, str] = {}
    for part in raw.split("/")[1:]:
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        metrics[key] = value
    return CvssInfo(
        version=version,
        vector=raw,
        metrics=metrics,
        score=score if score is not None and 0.0 <= score <= 10.0 else None,
        severity=severity_from_cvss_score(score),
    )


@dataclass(frozen=True)
class OpenApiOperation:
    method: str
    path: str
    operation_id: str | None = None
    summary: str | None = None
    parameters: tuple[str, ...] = ()
    requires_auth: bool = False


@dataclass(frozen=True)
class OpenApiSummary:
    spec_version: str
    title: str
    version: str
    servers: tuple[str, ...] = ()
    security_schemes: tuple[str, ...] = ()
    operations: tuple[OpenApiOperation, ...] = field(default_factory=tuple)


def parse_openapi_spec(raw_text: str) -> OpenApiSummary:
    """Parse an OpenAPI 3.x or Swagger 2.0 JSON/YAML specification safely."""

    if not raw_text or not raw_text.strip():
        raise InputValidationError("OpenAPI specification is empty")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise InputValidationError(f"invalid OpenAPI JSON/YAML document: {exc}") from exc
    if not isinstance(data, dict):
        raise InputValidationError("OpenAPI document must be a mapping/object")

    openapi_ver = str(data.get("openapi") or data.get("swagger") or "").strip()
    if not openapi_ver:
        raise InputValidationError("document does not declare an 'openapi' or 'swagger' version")

    raw_info = data.get("info")
    info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
    title = str(info.get("title") or "Untitled API")
    version = str(info.get("version") or "unknown")

    servers: list[str] = []
    raw_servers = data.get("servers")
    if isinstance(raw_servers, list):
        for entry in raw_servers:
            if isinstance(entry, dict) and entry.get("url"):
                servers.append(str(entry["url"]))
    elif data.get("host"):
        raw_schemes = data.get("schemes")
        schemes: list[Any] = raw_schemes if isinstance(raw_schemes, list) else ["https"]
        base_path = str(data.get("basePath") or "")
        for scheme in schemes:
            servers.append(f"{scheme}://{data['host']}{base_path}")

    schemes_dict: dict[str, Any] = {}
    components = data.get("components")
    raw_sec_defs = data.get("securityDefinitions")
    if isinstance(components, dict) and isinstance(components.get("securitySchemes"), dict):
        schemes_dict = components["securitySchemes"]
    elif isinstance(raw_sec_defs, dict):
        schemes_dict = raw_sec_defs
    security_schemes = tuple(sorted(str(name) for name in schemes_dict))

    global_security = bool(data.get("security"))
    operations: list[OpenApiOperation] = []
    raw_paths = data.get("paths")
    paths: dict[str, Any] = raw_paths if isinstance(raw_paths, dict) else {}
    for path_key, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_params = [
            str(p.get("name"))
            for p in (path_item.get("parameters") or [])
            if isinstance(p, dict) and p.get("name")
        ]
        for method in _HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            op_params = list(path_params)
            for param in op.get("parameters") or []:
                if isinstance(param, dict) and param.get("name"):
                    op_params.append(str(param["name"]))
            op_security = op.get("security")
            requires_auth = bool(op_security) if op_security is not None else global_security
            operations.append(
                OpenApiOperation(
                    method=method.upper(),
                    path=str(path_key),
                    operation_id=str(op["operationId"]) if op.get("operationId") else None,
                    summary=str(op["summary"])[:200] if op.get("summary") else None,
                    parameters=tuple(dict.fromkeys(op_params)),
                    requires_auth=requires_auth,
                )
            )
    return OpenApiSummary(
        spec_version=openapi_ver,
        title=title,
        version=version,
        servers=tuple(servers),
        security_schemes=security_schemes,
        operations=tuple(operations),
    )


OWASP_STANDARDS: dict[str, dict[str, Any]] = {
    "owasp_wstg": {
        "name": "OWASP Web Security Testing Guide (WSTG v4.2)",
        "url": "https://owasp.org/www-project-web-security-testing-guide/",
        "categories": {
            "WSTG-INFO": "Information Gathering",
            "WSTG-CONF": "Configuration and Deployment Management Testing",
            "WSTG-IDNT": "Identity Management Testing",
            "WSTG-ATHN": "Authentication Testing",
            "WSTG-ATHZ": "Authorization Testing",
            "WSTG-SESS": "Session Management Testing",
            "WSTG-INPV": "Input Validation Testing",
            "WSTG-ERRH": "Testing for Error Handling",
            "WSTG-CRYP": "Testing for Weak Cryptography",
            "WSTG-BUSL": "Business Logic Testing",
            "WSTG-CLNT": "Client-side Testing",
            "WSTG-APIT": "API Testing",
        },
    },
    "owasp_asvs": {
        "name": "OWASP Application Security Verification Standard (ASVS 4.0)",
        "url": "https://owasp.org/www-project-application-security-verification-standard/",
        "chapters": {
            "V1": "Architecture, Design and Threat Modeling",
            "V2": "Authentication",
            "V3": "Session Management",
            "V4": "Access Control",
            "V5": "Validation, Sanitization and Encoding",
            "V6": "Stored Cryptography",
            "V7": "Error Handling and Logging",
            "V8": "Data Protection",
            "V9": "Communication",
            "V10": "Malicious Code",
            "V11": "Business Logic",
            "V12": "Files and Resources",
            "V13": "API and Web Service",
            "V14": "Configuration",
        },
    },
    "owasp_api_top10": {
        "name": "OWASP API Security Top 10 (2023)",
        "url": "https://owasp.org/API-Security/",
        "items": {
            "API1:2023": "Broken Object Level Authorization",
            "API2:2023": "Broken Authentication",
            "API3:2023": "Broken Object Property Level Authorization",
            "API4:2023": "Unrestricted Resource Consumption",
            "API5:2023": "Broken Function Level Authorization",
            "API6:2023": "Unrestricted Access to Sensitive Business Flows",
            "API7:2023": "Server Side Request Forgery",
            "API8:2023": "Security Misconfiguration",
            "API9:2023": "Improper Inventory Management",
            "API10:2023": "Unsafe Consumption of APIs",
        },
    },
    "owasp_crs": {
        "name": "OWASP ModSecurity Core Rule Set (CRS v4)",
        "url": "https://coreruleset.org/",
        "rule_groups": {
            "911": "Method Enforcement",
            "913": "Scanner Detection",
            "920": "Protocol Enforcement",
            "921": "Protocol Attack",
            "930": "Application Attack LFI",
            "931": "Application Attack RFI",
            "932": "Application Attack RCE",
            "933": "Application Attack PHP",
            "934": "Application Attack Generic/SSRF/NodeJS",
            "941": "Application Attack XSS",
            "942": "Application Attack SQLi",
            "943": "Application Attack Session Fixation",
            "944": "Application Attack Java",
        },
    },
}


def standards_catalog() -> dict[str, Any]:
    """Return the read-only standards and methodology reference bundle."""

    return {
        "standards": OWASP_STANDARDS,
        "cvss_versions": ["3.0", "3.1", "4.0"],
        "openapi_versions": ["2.0", "3.0", "3.1"],
    }
