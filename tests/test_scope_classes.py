"""Scope tests for all 19 target kinds, mandatory interface/device auth and revalidation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings
from wirefox.core.engagement import create_engagement
from wirefox.core.errors import InputValidationError
from wirefox.core.evidence import EvidenceStore
from wirefox.core.execution import ExecutionService
from wirefox.core.process_manager import ProcessManager
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.scope import ScopeEngine
from wirefox.core.validation import is_domain_within_scope, normalize_target
from wirefox.integrations.base import AdapterOutput, BaseAdapter, OperationSpec, ToolSpec
from wirefox.schemas.common import SafetyClass
from wirefox.storage.db import SqlAlchemyStore
from wirefox.storage.graph import GraphService


def test_extended_target_kinds_normalization(tmp_path: Path) -> None:
    local_dir = tmp_path / "repo"
    local_dir.mkdir()
    pcap_file = tmp_path / "capture.pcap"
    pcap_file.write_bytes(b"\xd4\xc3\xb2\xa1")

    assert normalize_target("https://github.com/Acme/App.git", kind_hint="repository").normalized == "github.com/acme/app"
    assert normalize_target("acme/app", kind_hint="repository").normalized == "github.com/acme/app"
    assert normalize_target("pypi:requests@2.31.0", kind_hint="package").normalized == "pypi:requests@2.31.0"
    assert normalize_target("eks-prod-us-east-1", kind_hint="cluster").normalized == "eks-prod-us-east-1"
    assert normalize_target("emulator-5554", kind_hint="device").normalized == "emulator-5554"
    assert normalize_target("eth0", kind_hint="interface").normalized == "eth0"
    assert normalize_target(str(pcap_file), kind_hint="pcap").normalized == str(pcap_file.resolve())
    assert normalize_target("CORP.LOCAL.", kind_hint="ad_domain").normalized == "corp.local"
    assert normalize_target("azure:tenant-123", kind_hint="cloud_tenant").normalized == "azure:tenant-123"
    assert normalize_target("aws:s3/my-bucket", kind_hint="cloud_resource").normalized == "aws:s3/my-bucket"
    assert normalize_target(str(local_dir), kind_hint="path").normalized == str(local_dir.resolve())

    with pytest.raises(InputValidationError):
        normalize_target("eth*", kind_hint="interface")
    with pytest.raises(InputValidationError):
        normalize_target("dev?", kind_hint="device")


async def test_mandatory_explicit_authorization_for_interface_and_device(
    settings: Settings, store: SqlAlchemyStore
) -> None:
    # Even when require_explicit_target_authorization is False, interface and device
    # must fail closed without explicit --authorize entries.
    assert settings.require_explicit_target_authorization is False
    engagement = await create_engagement(
        store,
        organization="Scoped Org",
        domains=["example.com"],
        ip_ranges=["203.0.113.0/24"],
    )
    scope = ScopeEngine(settings, store)

    iface_decision = await scope.validate(
        engagement.id, "eth0", "traffic_analysis", network=False, kind_hint="interface"
    )
    assert not iface_decision.allowed
    assert iface_decision.matched_rule == "no_class_authorization"

    dev_decision = await scope.validate(
        engagement.id, "emulator-5554", "mobile_scan", network=False, kind_hint="device"
    )
    assert not dev_decision.allowed
    assert dev_decision.matched_rule == "no_class_authorization"

    with pytest.raises(InputValidationError):
        await create_engagement(
            store,
            organization="Wildcard Reject",
            authorized_targets={"interface": ["eth*"]},
        )

    authorized = await create_engagement(
        store,
        organization="Lab Hardware",
        authorized_targets={"interface": ["eth0"], "device": ["emulator-5554"]},
    )
    assert (
        await scope.validate(
            authorized.id, "eth0", "traffic_analysis", network=False, kind_hint="interface"
        )
    ).allowed
    assert not (
        await scope.validate(
            authorized.id, "wlan0", "traffic_analysis", network=False, kind_hint="interface"
        )
    ).allowed
    assert (
        await scope.validate(
            authorized.id, "emulator-5554", "mobile_scan", network=False, kind_hint="device"
        )
    ).allowed
    assert not (
        await scope.validate(
            authorized.id, "pixel-9", "mobile_scan", network=False, kind_hint="device"
        )
    ).allowed


async def test_cross_class_isolation_and_strict_mode(
    settings: Settings, store: SqlAlchemyStore, tmp_path: Path
) -> None:
    strict_settings = settings.model_copy(update={"require_explicit_target_authorization": True})
    repo_dir = tmp_path / "app"
    repo_dir.mkdir()
    other_dir = tmp_path / "other"
    other_dir.mkdir()

    engagement = await create_engagement(
        store,
        organization="Strict Org",
        domains=["example.com"],
        authorized_targets={
            "path": [str(repo_dir)],
            "ad_domain": ["corp.local"],
            "cloud_tenant": ["azure:tenant-1"],
        },
    )
    scope = ScopeEngine(strict_settings, store)

    assert (
        await scope.validate(engagement.id, str(repo_dir), "source_scan", network=False, kind_hint="path")
    ).allowed
    assert not (
        await scope.validate(engagement.id, str(other_dir), "source_scan", network=False, kind_hint="path")
    ).allowed
    assert not (
        await scope.validate(
            engagement.id, "github.com/acme/app", "source_scan", network=False, kind_hint="repository"
        )
    ).allowed
    assert not (
        await scope.validate(
            engagement.id, "example.com", "ad_collection", network=False, kind_hint="ad_domain"
        )
    ).allowed
    assert (
        await scope.validate(
            engagement.id, "sub.corp.local", "ad_collection", network=False, kind_hint="ad_domain"
        )
    ).allowed
    assert (
        await scope.validate(
            engagement.id, "azure:tenant-1", "cloud_read", network=False, kind_hint="cloud_tenant"
        )
    ).allowed


class _IfaceDummy(BaseAdapter):
    spec = ToolSpec(
        key="iface_dummy",
        name="Iface Dummy",
        module="network",
        description="Test interface adapter",
        execution="library",
        safety=SafetyClass.SENSITIVE,
        target_kinds=("interface",),
        operations={
            "capture": OperationSpec(
                name="capture",
                description="Capture",
                method="traffic_analysis",
                safety=SafetyClass.SENSITIVE,
                network=False,
                requires_approval=True,
                target_kinds=("interface",),
            )
        },
        verification="tested",
    )

    def __init__(self, settings: Settings, store: SqlAlchemyStore) -> None:
        super().__init__(settings)
        self._store = store
        self.called = False

    async def execute(self, ctx: Any) -> AdapterOutput:  # pragma: no cover - denied before run
        self.called = True
        return AdapterOutput()


async def test_execution_rejects_mismatched_kind_and_revalidates_before_run(
    settings: Settings, store: SqlAlchemyStore
) -> None:
    engagement = await create_engagement(
        store,
        organization="Iface Exec",
        domains=["example.com"],
        authorized_targets={"interface": ["eth0"]},
    )
    adapter = _IfaceDummy(settings, store)
    registry = IntegrationRegistry(settings)
    registry.register(adapter, adapter.spec)
    scope = ScopeEngine(settings, store)
    approvals = ApprovalService(settings, store)
    execution = ExecutionService(
        settings=settings,
        store=store,
        registry=registry,
        scope=scope,
        approvals=approvals,
        evidence=EvidenceStore(settings),
        audit=AuditService(store),
        graph=GraphService(settings),
        runner=ProcessManager(settings),
        http=None,
    )
    try:
        # Attempt to spoof target kind with domain hint against interface-only op.
        mismatch = await execution.execute(
            tool="iface_dummy",
            operation="capture",
            target="example.com",
            engagement_id=engagement.id,
            kind_hint="domain",
        )
        assert mismatch.success is False
        assert mismatch.metadata["error_code"] == "SCOPE_DENIED"
        assert adapter.called is False

        record = await approvals.request(
            engagement_id=engagement.id,
            tool="iface_dummy",
            operation="capture",
            target="eth0",
            params={},
            safety=SafetyClass.SENSITIVE,
            scope={"method": "traffic_analysis"},
        )
        await approvals.approve(record.id, "Operator")
        # Close engagement right before execution to verify pre-execution revalidation
        # (even with a valid approval already issued).
        await store.set_engagement_active(engagement.id, False)
        denied = await execution.execute(
            tool="iface_dummy",
            operation="capture",
            target="eth0",
            engagement_id=engagement.id,
            approval_id=record.id,
            kind_hint="interface",
        )
        assert denied.success is False
        assert denied.metadata["error_code"] == "SCOPE_DENIED"
        assert adapter.called is False
    finally:
        await registry.close()


def test_domain_scope_filter_blocks_wildcards_and_exclusions() -> None:
    assert is_domain_within_scope("api.example.com", ["example.com"], ["secret.example.com"])
    assert not is_domain_within_scope("secret.example.com", ["example.com"], ["secret.example.com"])
    assert not is_domain_within_scope("evil-example.com", ["example.com"], [])
    assert not is_domain_within_scope("*.example.com", ["example.com"], [])
