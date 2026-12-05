"""Tests for shared standards, SARIF parser, adapters _util helpers and correlation."""

from __future__ import annotations

from wirefox.core.correlation import correlate_findings, enrich_findings_from_items, prioritize_findings
from wirefox.core.normalizer import make_finding, result_item
from wirefox.core.standards import (
    parse_cvss_vector,
    parse_openapi_spec,
    severity_from_cvss_score,
    standards_catalog,
)
from wirefox.integrations.adapters._util import (
    filter_in_scope_domains,
    parse_csv_records,
    parse_json_flexible,
    parse_ldif_records,
    parse_xml_document,
    validate_service_url,
)
from wirefox.integrations.sarif import parse_sarif
from wirefox.schemas.common import Severity


def test_standards_cvss_openapi_and_owasp_catalog() -> None:
    cvss = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score=9.8)
    assert cvss.version == "3.1"
    assert cvss.severity is Severity.CRITICAL
    assert cvss.metrics["AV"] == "N"
    assert severity_from_cvss_score(None) is Severity.UNKNOWN

    spec = parse_openapi_spec(
        """
        openapi: 3.0.3
        info:
          title: Demo API
          version: "1.0"
        servers:
          - url: https://api.example.com/v1
        components:
          securitySchemes:
            bearerAuth:
              type: http
              scheme: bearer
        paths:
          /users/{id}:
            get:
              operationId: getUser
              security:
                - bearerAuth: []
              parameters:
                - name: id
                  in: path
        """
    )
    assert spec.title == "Demo API"
    assert spec.security_schemes == ("bearerAuth",)
    assert len(spec.operations) == 1
    assert spec.operations[0].method == "GET"
    assert spec.operations[0].requires_auth is True

    catalog = standards_catalog()
    assert {"owasp_wstg", "owasp_asvs", "owasp_api_top10", "owasp_crs"} <= set(catalog["standards"])


def test_sarif_parser_and_correlation_enrichment() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "name": "SQL injection",
                                "shortDescription": {"text": "Query built from user input"},
                                "helpUri": "https://codeql.github.com/",
                                "properties": {
                                    "security-severity": "8.8",
                                    "tags": ["security", "external/cwe/cwe-089"],
                                },
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "level": "error",
                        "message": {"text": "Unsanitized input reaches SQL execute"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///app/views.py"},
                                    "region": {"startLine": 42, "endLine": 45},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    records, errors = parse_sarif(sarif)
    assert not errors
    assert len(records) == 1
    assert records[0].cwe_ids == ["CWE-89"]
    assert records[0].severity is Severity.HIGH

    finding_a = make_finding(
        engagement_id="eng_1",
        tool="grype",
        title="Vulnerable requests",
        target="repo",
        cve_ids=["CVE-2024-1111"],
    )
    finding_b = make_finding(
        engagement_id="eng_1",
        tool="trivy",
        title="Low info",
        target="repo",
        severity="low",
    )
    items = [
        result_item(
            "cve",
            "CVE-2024-1111",
            "nvd",
            attributes={"cvss_score": 9.1, "cwe_ids": ["CWE-79"]},
        ),
        result_item("epss", "CVE-2024-1111", "epss", attributes={"epss": 0.72}),
        result_item("kev", "CVE-2024-1111", "cisa_kev", attributes={"kev": True}),
    ]
    enriched = enrich_findings_from_items([finding_b, finding_a], items)
    prioritized = prioritize_findings(enriched)
    assert prioritized[0].cve_ids == ["CVE-2024-1111"]
    assert prioritized[0].kev is True
    assert prioritized[0].cvss_score == 9.1
    assert prioritized[0].epss_score == 0.72
    assert prioritized[0].severity is Severity.CRITICAL

    correlated = correlate_findings(prioritized)
    assert "CVE-2024-1111" in correlated["cve_clusters"]
    assert correlated["kev_findings"] == [prioritized[0].id]


def test_util_parsers_and_url_validation() -> None:
    payload, errs = parse_json_flexible("banner line\n{\"ok\": true, \"count\": 2}\ntrailer")
    assert not errs
    assert payload == {"ok": True, "count": 2}

    csv_rows, csv_errs = parse_csv_records("host,ip\na.example.com,203.0.113.1\n")
    assert not csv_errs
    assert csv_rows == [{"host": "a.example.com", "ip": "203.0.113.1"}]

    xml_root, xml_errs = parse_xml_document("<root><item name='x'/></root>")
    assert not xml_errs
    assert xml_root is not None and xml_root.tag == "root"

    ldif = parse_ldif_records("dn: CN=Users,DC=corp,DC=local\nsAMAccountName: alice\n\n")
    assert ldif == [{"dn": ["CN=Users,DC=corp,DC=local"], "sAMAccountName": ["alice"]}]

    kept, dropped = filter_in_scope_domains(
        ["api.example.com", "secret.example.com", "evil.org"],
        ["example.com"],
        ["secret.example.com"],
    )
    assert kept == ["api.example.com"]
    assert dropped == 2

    assert validate_service_url("https://faraday.example.com", "FARADAY_URL") == []
    assert validate_service_url("http://127.0.0.1:5985", "FARADAY_URL") == []
    assert validate_service_url("http://faraday.example.com", "FARADAY_URL")
    assert validate_service_url("https://user:pass@127.0.0.1", "FARADAY_URL")
