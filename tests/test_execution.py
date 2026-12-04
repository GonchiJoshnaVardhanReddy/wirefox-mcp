"""Execution pipeline: scope, approval gate, evidence and manual handoff."""

from __future__ import annotations

from typing import Any

from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings
from wirefox.core.evidence import EvidenceStore
from wirefox.core.execution import ExecutionService
from wirefox.core.process_manager import ProcessManager
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.scope import ScopeEngine
from wirefox.integrations.base import AdapterOutput, Artifact, BaseAdapter, OperationSpec, ToolSpec
from wirefox.schemas.common import ApprovalStatus, SafetyClass
from wirefox.schemas.scopes import Engagement
from wirefox.storage.db import SqlAlchemyStore
from wirefox.storage.graph import GraphService


class PassiveFake(BaseAdapter):
    spec = ToolSpec(
        key="fake_passive",
        name="Fake Passive",
        module="test",
        description="Test adapter",
        execution="library",
        safety=SafetyClass.PASSIVE,
        operations={
            "probe": OperationSpec(
                name="probe",
                description="Return one observation",
                method="passive_osint",
                safety=SafetyClass.PASSIVE,
                network=True,
                target_kinds=("domain",),
            )
        },
        target_kinds=("domain",),
        verification="tested",
    )

    async def execute(self, ctx: Any) -> AdapterOutput:
        return AdapterOutput(
            items=[ctx.item("domain", "api.example.com", "fake_passive")],
            raw_stdout="fake stdout\n",
            artifacts=[Artifact(filename="report.json", data=b"{}", description="fake artifact")],
        )


class IntrusiveFake(BaseAdapter):
    spec = ToolSpec(
        key="fake_intrusive",
        name="Fake Intrusive",
        module="test",
        description="Test intrusive adapter",
        execution="library",
        safety=SafetyClass.INTRUSIVE,
        operations={
            "validate": OperationSpec(
                name="validate",
                description="Simulated validation",
                method="intrusive_validation",
                safety=SafetyClass.INTRUSIVE,
                network=False,
                requires_approval=True,
                target_kinds=("domain",),
            )
        },
        target_kinds=("domain",),
        verification="tested",
    )

    async def execute(self, ctx: Any) -> AdapterOutput:
        return AdapterOutput(items=[ctx.item("finding_hint", "validated", "fake_intrusive")])


class ManualFake(BaseAdapter):
    spec = ToolSpec(
        key="fake_manual",
        name="Fake Manual",
        module="test",
        description="Manual handoff",
        execution="manual",
        safety=SafetyClass.MANUAL,
        operations={
            "exploit": OperationSpec(
                name="exploit",
                description="Manual exploitation",
                method="intrusive_validation",
                safety=SafetyClass.MANUAL,
                network=False,
                target_kinds=("domain",),
            )
        },
        target_kinds=("domain",),
        verification="manual",
    )

    async def execute(self, ctx: Any) -> AdapterOutput:  # pragma: no cover - never called
        raise AssertionError("manual adapters must never execute")


def _build_execution(
    settings: Settings,
    store: SqlAlchemyStore,
    adapters: list[BaseAdapter],
) -> tuple[ExecutionService, IntegrationRegistry, ApprovalService]:
    registry = IntegrationRegistry(settings)
    for adapter in adapters:
        registry.register(adapter, adapter.spec)
    graph = GraphService(settings)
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
        graph=graph,
        runner=ProcessManager(settings),
        http=None,
    )
    return execution, registry, approvals


async def test_passive_execution_persists_results_and_evidence(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    execution, registry, _ = _build_execution(settings, store, [PassiveFake(settings)])
    try:
        result = await execution.execute(
            tool="fake_passive",
            operation="probe",
            target="example.com",
            engagement_id=engagement.id,
        )
        assert result.success is True
        assert len(result.results) == 1
        assert result.results[0].value == "api.example.com"
        assert result.metadata["graph_updated"] is False
        evidence = await store.list_evidence(engagement.id)
        assert len(evidence) == 2
        assert all(item.sha256 for item in evidence)
        scan = await store.get_scan(result.scan_id)
        assert scan is not None and scan.status.value == "completed"
        audit = await store.list_audit(engagement.id)
        assert len(audit) == 1 and audit[0].scope_allowed is True
    finally:
        await registry.close()


async def test_out_of_scope_target_denied_before_adapter(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    execution, registry, _ = _build_execution(settings, store, [PassiveFake(settings)])
    try:
        result = await execution.execute(
            tool="fake_passive",
            operation="probe",
            target="unrelated.example",
            engagement_id=engagement.id,
        )
        assert result.success is False
        assert result.metadata["error_code"] == "SCOPE_DENIED"
        assert await store.list_evidence(engagement.id) == []
    finally:
        await registry.close()


async def test_intrusive_execution_requires_human_approval_and_is_single_use(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    execution, registry, approvals = _build_execution(settings, store, [IntrusiveFake(settings)])
    try:
        blocked = await execution.execute(
            tool="fake_intrusive",
            operation="validate",
            target="example.com",
            engagement_id=engagement.id,
        )
        assert blocked.success is False
        assert blocked.metadata["error_code"] == "APPROVAL_REQUIRED"
        assert blocked.metadata["approval_required"] is True

        record = await approvals.request(
            engagement_id=engagement.id,
            tool="fake_intrusive",
            operation="validate",
            target="example.com",
            params={},
            safety=SafetyClass.INTRUSIVE,
            scope={"method": "intrusive_validation"},
        )
        approved = await approvals.approve(record.id, "Jane Operator")
        assert approved.status is ApprovalStatus.APPROVED

        allowed = await execution.execute(
            tool="fake_intrusive",
            operation="validate",
            target="example.com",
            engagement_id=engagement.id,
            approval_id=record.id,
        )
        assert allowed.success is True
        consumed = await approvals.get(record.id)
        assert consumed is not None and consumed.status is ApprovalStatus.CONSUMED

        replay = await execution.execute(
            tool="fake_intrusive",
            operation="validate",
            target="example.com",
            engagement_id=engagement.id,
            approval_id=record.id,
        )
        assert replay.success is False
        assert replay.metadata["error_code"] == "APPROVAL_INVALID"
    finally:
        await registry.close()


async def test_approval_for_different_parameters_rejected(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    execution, registry, approvals = _build_execution(settings, store, [IntrusiveFake(settings)])
    try:
        record = await approvals.request(
            engagement_id=engagement.id,
            tool="fake_intrusive",
            operation="validate",
            target="example.com",
            params={"intensity": "low"},
            safety=SafetyClass.INTRUSIVE,
            scope={"method": "intrusive_validation"},
        )
        await approvals.approve(record.id, "Jane Operator")
        result = await execution.execute(
            tool="fake_intrusive",
            operation="validate",
            target="example.com",
            engagement_id=engagement.id,
            params={"intensity": "high"},
            approval_id=record.id,
        )
        assert result.success is False
        assert result.metadata["error_code"] == "APPROVAL_INVALID"
        still_approved = await approvals.get(record.id)
        assert still_approved is not None and still_approved.status is ApprovalStatus.APPROVED
    finally:
        await registry.close()


async def test_manual_integration_returns_handoff_failure(
    settings: Settings, store: SqlAlchemyStore, engagement: Engagement
) -> None:
    registry = IntegrationRegistry(settings)
    registry.register(None, ManualFake.spec)
    execution = ExecutionService(
        settings=settings,
        store=store,
        registry=registry,
        scope=ScopeEngine(settings, store),
        approvals=ApprovalService(settings, store),
        evidence=EvidenceStore(settings),
        audit=AuditService(store),
        graph=GraphService(settings),
        runner=ProcessManager(settings),
        http=None,
    )
    try:
        result = await execution.execute(
            tool="fake_manual",
            operation="exploit",
            target="example.com",
            engagement_id=engagement.id,
        )
        assert result.success is False
        assert result.metadata["error_code"] == "MANUAL_HANDOFF"
        assert result.metadata["manual_handoff"]["tool"] == "Fake Manual"
        assert any("manual operator handoff" in error for error in result.errors)
    finally:
        await registry.close()
