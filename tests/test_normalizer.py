"""Normalization never invents severity, confidence or target identity."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from wirefox.core.errors import InputValidationError
from wirefox.core.normalizer import build_result, normalize_severity, result_item
from wirefox.core.validation import normalize_target, validate_port_spec


def test_severity_unknown_stays_unknown() -> None:
    assert normalize_severity("critical").value == "critical"
    assert normalize_severity("n/a").value == "unknown"
    assert normalize_severity(None).value == "unknown"
    assert normalize_severity("").value == "unknown"


def test_target_normalization() -> None:
    url = normalize_target("https://Example.COM:8443/login?next=/")
    assert url.kind == "url"
    assert url.normalized == "https://example.com:8443/login?next=/"
    assert url.host == "example.com"

    domain = normalize_target("Example.COM.")
    assert domain.kind == "domain"
    assert domain.normalized == "example.com"

    ip = normalize_target("203.0.113.9")
    assert ip.kind == "ip"

    cidr = normalize_target("203.0.113.0/24")
    assert cidr.kind == "cidr"
    assert cidr.normalized == "203.0.113.0/24"

    image = normalize_target("ghcr.io/example/app:1.2.3", kind_hint="image")
    assert image.kind == "image"

    cve = normalize_target("CVE-2024-3400", kind_hint="other")
    assert cve.kind == "other"

    email = normalize_target("Analyst@Example.com", kind_hint="email")
    assert email.kind == "email"
    assert email.normalized == "analyst@example.com"

    username = normalize_target("wirefox_user", kind_hint="username")
    assert username.kind == "username"


def test_invalid_targets_rejected() -> None:
    with pytest.raises(InputValidationError):
        normalize_target("not a domain")
    with pytest.raises(InputValidationError):
        normalize_target("ftp://example.com/file")
    with pytest.raises(InputValidationError):
        normalize_target("https://user:pass@example.com/")
    with pytest.raises(InputValidationError):
        normalize_target("does-not-exist", kind_hint="path")


def test_port_spec_validation() -> None:
    assert validate_port_spec("80,443,8000-8100") == "80,443,8000-8100"
    with pytest.raises(InputValidationError):
        validate_port_spec("0")
    with pytest.raises(InputValidationError):
        validate_port_spec("80; rm -rf /")


def test_result_item_omits_unprovided_confidence() -> None:
    item = result_item("subdomain", "api.example.com", "test")
    assert item.confidence is None
    provided = result_item("subdomain", "api.example.com", "test", confidence=0.5)
    assert provided.confidence == 0.5


def test_build_result_success_follows_errors() -> None:
    common = {
        "tool": "test",
        "module": "test",
        "operation": "probe",
        "target": "example.com",
        "scan_id": "scan_test",
        "started_at": datetime.now(UTC),
        "execution_mode": "passive",
        "scope_validated": True,
    }
    ok = build_result(**common, items=[result_item("domain", "example.com", "test")])
    assert ok.success is True
    assert ok.summary["total_results"] == 1

    failed = build_result(**common, errors=["adapter failed"])
    assert failed.success is False
