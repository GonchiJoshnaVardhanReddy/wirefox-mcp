"""Scope-gated execution pipeline: validate, approve, run, normalize, persist, audit."""

from __future__ import annotations

import asyncio
import json
import shutil
from datetime import datetime
from typing import Any

from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.correlation import enrich_findings_from_items
from wirefox.core.errors import (
    ApprovalInvalidError,
    ConfigurationError,
    ExecutionError,
    ExecutionTimeoutError,
    InputValidationError,
    ToolNotReadyError,
    UnsupportedOperationError,
)
from wirefox.core.evidence import EvidenceStore
from wirefox.core.graph_builder import build_graph
from wirefox.core.normalizer import build_result
from wirefox.core.permissions import approval_required
from wirefox.core.rate_limit import RateLimiterRegistry
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.sanitization import redact_text, redact_value, safe_filename
from wirefox.core.scope import ScopeEngine
from wirefox.core.validation import TargetKind
from wirefox.schemas.common import (
    NormalizedResult,
    SafetyClass,
    ScanRecord,
    ScanStatus,
    ToolExecutionMode,
    ToolState,
    stable_id,
    utcnow,
)
from wirefox.schemas.scopes import ScopeDecision
from wirefox.storage.base import Store
from wirefox.storage.graph import GraphService
from wirefox.utils.logging import get_logger

log = get_logger(__name__)


class ExecutionService:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        registry: IntegrationRegistry,
        scope: ScopeEngine,
        approvals: ApprovalService,
        evidence: EvidenceStore,
        audit: AuditService,
        graph: GraphService,
        runner: Any,
        http: Any,
    ) -> None:
        self.settings = settings
        self.store = store
        self.registry = registry
        self.scope = scope
        self.approvals = approvals
        self.evidence = evidence
        self.audit = audit
        self.graph = graph
        self.runner = runner
        self.http = http
        self._global_sem = asyncio.Semaphore(settings.max_concurrency)
        self._engagement_sems: dict[str, asyncio.Semaphore] = {}
        self._rate_limits = RateLimiterRegistry()
        self._active: dict[str, asyncio.Task[Any]] = {}
        self._lock = asyncio.Lock()

    async def execute(
        self,
        *,
        tool: str,
        operation: str,
        target: str,
        engagement_id: str,
        params: dict[str, Any] | None = None,
        approval_id: str | None = None,
        session_id: str | None = None,
        kind_hint: TargetKind | None = None,
    ) -> NormalizedResult:
        started_at = utcnow()
        params = dict(params or {})
        try:
            json.dumps(params, default=str)
        except (TypeError, ValueError) as exc:
            raise ExecutionError(f"parameters are not JSON serializable: {exc}") from exc

        scan_id = stable_id(
            "scan", engagement_id, tool, operation, target, started_at.isoformat(), params
        )
        spec = self.registry.spec(tool)
        if spec is None:
            return self._bare_failure(
                tool=tool,
                module="unknown",
                operation=operation,
                target=target,
                scan_id=scan_id,
                started_at=started_at,
                message=f"unknown integration: {tool}",
                code="UNKNOWN_INTEGRATION",
            )
        op = spec.operations.get(operation)
        if op is None:
            return self._bare_failure(
                tool=tool,
                module=spec.module,
                operation=operation,
                target=target,
                scan_id=scan_id,
                started_at=started_at,
                message=f"{spec.name} does not support operation {operation!r}",
                code="UNSUPPORTED_OPERATION",
                metadata={"supported_operations": sorted(spec.operations)},
            )

        adapter = self.registry.get(tool)
        safe_params = redact_value(params)
        if adapter is not None:
            try:
                safe_params = adapter.redact_params(params)
            except Exception:
                log.warning("adapter_redaction_failed", extra={"tool": tool})

        engagement = await self.store.get_engagement(engagement_id)
        if engagement is None:
            await self.audit.record(
                tool=tool,
                operation=operation,
                engagement_id=engagement_id,
                target=target,
                params=safe_params,
                session_id=session_id,
                scope_allowed=False,
                scope_reason="engagement not found",
                error="engagement not found",
            )
            return self._bare_failure(
                tool=tool,
                module=spec.module,
                operation=operation,
                target=target,
                scan_id=scan_id,
                started_at=started_at,
                message=f"engagement not found: {engagement_id}",
                code="NOT_FOUND",
            )

        scan = ScanRecord(
            id=scan_id,
            engagement_id=engagement.id,
            tool=tool,
            module=spec.module,
            operation=operation,
            target=target,
            status=ScanStatus.RUNNING,
            execution_mode=ToolExecutionMode(spec.safety.value),
            scope_validated=False,
            started_at=started_at,
            params=safe_params,
            summary={},
        )
        await self.store.create_scan(scan)

        async def finish_failure(
            message: str,
            code: str,
            *,
            status: ScanStatus,
            decision: ScopeDecision | None = None,
            metadata: dict[str, Any] | None = None,
            extra_errors: list[str] | None = None,
        ) -> NormalizedResult:
            result = build_result(
                tool=tool,
                module=spec.module,
                operation=operation,
                target=target,
                scan_id=scan_id,
                started_at=started_at,
                execution_mode=spec.safety.value,
                scope_validated=bool(decision and decision.allowed),
                items=[],
                findings=[],
                errors=[message, *(extra_errors or [])],
                metadata={
                    "error_code": code,
                    "tool_status": (await self.registry.status(tool)).model_dump(mode="json"),
                    "scope_decision": decision.model_dump(mode="json") if decision else None,
                    **(metadata or {}),
                },
                success=False,
            )
            await self.store.update_scan(
                scan_id,
                status=status.value,
                completed_at=result.completed_at,
                summary=result.summary,
                error=message,
            )
            await self.audit.record(
                tool=tool,
                operation=operation,
                engagement_id=engagement.id,
                target=target,
                params=safe_params,
                session_id=session_id,
                scope_allowed=decision.allowed if decision else None,
                scope_reason=decision.reason if decision else None,
                approval_id=approval_id,
                error=message,
            )
            return result

        # Manual-only integrations are never executed.
        if spec.execution == "manual" or adapter is None:
            decision = await self.scope.validate(
                engagement.id, target, op.method, network=op.network, resolve=False, kind_hint=kind_hint
            )
            if not decision.allowed:
                return await finish_failure(
                    decision.reason, "SCOPE_DENIED", status=ScanStatus.DENIED, decision=decision
                )
            return await finish_failure(
                f"{spec.name} is a manual operator handoff; no autonomous execution is implemented",
                "MANUAL_HANDOFF",
                status=ScanStatus.FAILED,
                decision=decision,
                metadata={
                    "manual_handoff": {
                        "tool": spec.name,
                        "safety": spec.safety.value,
                        "install_hint": spec.install_hint,
                        "docs_url": spec.docs_url,
                        "operator_steps": [
                            "Confirm written authorization for this exact target and time window.",
                            "Run the tool manually from an approved operator workstation.",
                            "Import the resulting evidence/report through report or finding tools.",
                        ],
                    }
                },
            )

        try:
            decision = await self.scope.validate(
                engagement.id,
                target,
                op.method,
                network=op.network,
                resolve=op.network and op.safety in {SafetyClass.ACTIVE, SafetyClass.INTRUSIVE, SafetyClass.SENSITIVE},
                kind_hint=kind_hint,
            )
        except InputValidationError as exc:
            return await finish_failure(redact_text(str(exc)), exc.code, status=ScanStatus.DENIED)
        if not decision.allowed:
            await self.audit.record(
                tool=tool,
                operation=operation,
                engagement_id=engagement.id,
                target=redact_text(target) if decision.target_kind == "other" else target,
                params=safe_params,
                session_id=session_id,
                scope_allowed=False,
                scope_reason=decision.reason,
                approval_id=approval_id,
            )
            return await finish_failure(
                decision.reason, "SCOPE_DENIED", status=ScanStatus.DENIED, decision=decision
            )

        if (
            self.settings.scope_required
            and op.target_kinds
            and decision.target_kind not in op.target_kinds
            and "other" not in op.target_kinds
        ):
            denied = ScopeDecision(
                allowed=False,
                reason=(
                    f"target kind {decision.target_kind!r} is not supported by {spec.key}/{op.name}; "
                    f"expected {', '.join(op.target_kinds)}"
                ),
                engagement_id=engagement.id,
                normalized_target=decision.normalized_target,
                target_kind=decision.target_kind,
                matched_rule="target_kind_mismatch",
            )
            return await finish_failure(
                denied.reason, "SCOPE_DENIED", status=ScanStatus.DENIED, decision=denied
            )

        needs_approval = (
            op.requires_approval
            or op.safety is SafetyClass.INTRUSIVE
            or approval_required(op.safety, op.method, engagement.approval_policy.value)
        )
        if needs_approval:
            if not approval_id:
                return await finish_failure(
                    "human approval is required for this operation",
                    "APPROVAL_REQUIRED",
                    status=ScanStatus.DENIED,
                    decision=decision,
                    metadata={
                        "approval_required": True,
                        "next_step": (
                            "Create a plan with exploit_validation_plan (or the matching planning tool), "
                            "then have a human approve it with `wirefox approvals approve <id> --by <name>`."
                        ),
                        "tool": tool,
                        "operation": operation,
                        "target": target,
                    },
                )
            try:
                await self.approvals.verify_only(
                    approval_id,
                    engagement_id=engagement.id,
                    tool=tool,
                    operation=operation,
                    target=target,
                    params=params,
                )
            except ApprovalInvalidError as exc:
                return await finish_failure(
                    str(exc), "APPROVAL_INVALID", status=ScanStatus.DENIED, decision=decision
                )

        report = await self.registry.status(tool)
        if report.status is not ToolState.READY:
            return await finish_failure(
                f"{report.name} is not ready: {report.status.value} ({report.reason})",
                "TOOL_NOT_READY",
                status=ScanStatus.FAILED,
                decision=decision,
                metadata={"tool_status": report.model_dump(mode="json")},
            )

        raw_rate = params.get("rate_limit")
        if raw_rate is None or raw_rate == "":
            rate = float(engagement.max_rps)
        else:
            try:
                parsed_rate = float(raw_rate)
            except (TypeError, ValueError):
                return await finish_failure(
                    "rate_limit must be a positive number",
                    "INPUT_VALIDATION_ERROR",
                    status=ScanStatus.DENIED,
                    decision=decision,
                )
            if parsed_rate <= 0:
                return await finish_failure(
                    "rate_limit must be greater than zero",
                    "INPUT_VALIDATION_ERROR",
                    status=ScanStatus.DENIED,
                    decision=decision,
                )
            rate = min(float(engagement.max_rps), parsed_rate)
        try:
            await self._rate_limits.acquire(engagement.id, max(0.01, rate))
        except TimeoutError:
            return await finish_failure(
                "rate-limit wait exceeded the allowed time",
                "RATE_LIMITED",
                status=ScanStatus.FAILED,
                decision=decision,
            )

        sem = self._engagement_sems.get(engagement.id)
        if sem is None:
            sem = asyncio.Semaphore(max(1, min(engagement.max_concurrency, self.settings.max_concurrency)))
            self._engagement_sems[engagement.id] = sem

        await self._global_sem.acquire()
        try:
            await sem.acquire()
            try:
                return await self._run_adapter(
                    adapter=adapter,
                    spec=spec,
                    op=op,
                    scan=scan,
                    engagement=engagement,
                    decision=decision,
                    target=target,
                    params=params,
                    safe_params=safe_params,
                    approval_id=approval_id,
                    needs_approval=needs_approval,
                    session_id=session_id,
                    kind_hint=kind_hint,
                )
            finally:
                sem.release()
        finally:
            self._global_sem.release()

    async def _run_adapter(
        self,
        *,
        adapter: Any,
        spec: Any,
        op: Any,
        scan: ScanRecord,
        engagement: Any,
        decision: ScopeDecision,
        target: str,
        params: dict[str, Any],
        safe_params: dict[str, Any],
        approval_id: str | None,
        needs_approval: bool = False,
        session_id: str | None,
        kind_hint: TargetKind | None,
    ) -> NormalizedResult:
        try:
            rechecked = await self.scope.validate(
                engagement.id,
                target,
                op.method,
                network=op.network,
                resolve=op.network and op.safety in {SafetyClass.ACTIVE, SafetyClass.INTRUSIVE, SafetyClass.SENSITIVE},
                kind_hint=kind_hint,
            )
        except InputValidationError as exc:
            return await self._failed_after_start(
                spec=spec,
                op=op,
                scan=scan,
                engagement=engagement,
                decision=decision,
                target=target,
                params=safe_params,
                approval_id=approval_id,
                session_id=session_id,
                message=redact_text(str(exc)),
                code=exc.code,
            )
        if not rechecked.allowed:
            return await self._failed_after_start(
                spec=spec,
                op=op,
                scan=scan,
                engagement=engagement,
                decision=rechecked,
                target=target,
                params=safe_params,
                approval_id=approval_id,
                session_id=session_id,
                message=rechecked.reason,
                code="SCOPE_DENIED",
            )
        if needs_approval and approval_id:
            try:
                await self.approvals.verify_and_consume(
                    approval_id,
                    engagement_id=engagement.id,
                    tool=spec.key,
                    operation=op.name,
                    target=target,
                    params=params,
                )
            except ApprovalInvalidError as exc:
                return await self._failed_after_start(
                    spec=spec,
                    op=op,
                    scan=scan,
                    engagement=engagement,
                    decision=rechecked,
                    target=target,
                    params=safe_params,
                    approval_id=approval_id,
                    session_id=session_id,
                    message=str(exc),
                    code="APPROVAL_INVALID",
                )
        workdir = self.settings.data_dir / "artifacts" / safe_filename(engagement.id) / scan.id
        workdir.mkdir(parents=True, exist_ok=True)
        if spec.key in {"grype", "osv_scanner"} and params.get("sbom_evidence_id"):
            evidence_id = str(params["sbom_evidence_id"])
            engagement_evidence = await self.store.list_evidence(engagement.id, limit=1000)
            ref = next((item for item in engagement_evidence if item.id == evidence_id), None)
            if ref is None:
                return await self._failed_after_start(
                    spec=spec,
                    op=op,
                    scan=scan,
                    engagement=engagement,
                    decision=rechecked,
                    target=target,
                    params=safe_params,
                    approval_id=approval_id,
                    session_id=session_id,
                    message=f"SBOM evidence not found in this engagement: {evidence_id}",
                    code="NOT_FOUND",
                )
            if not await self.evidence.verify(ref):
                return await self._failed_after_start(
                    spec=spec,
                    op=op,
                    scan=scan,
                    engagement=engagement,
                    decision=rechecked,
                    target=target,
                    params=safe_params,
                    approval_id=approval_id,
                    session_id=session_id,
                    message=f"SBOM evidence failed SHA-256 verification: {evidence_id}",
                    code="EXECUTION_ERROR",
                )
            try:
                sbom_bytes = await self.evidence.read(ref)
            except Exception as exc:
                return await self._failed_after_start(
                    spec=spec,
                    op=op,
                    scan=scan,
                    engagement=engagement,
                    decision=rechecked,
                    target=target,
                    params=safe_params,
                    approval_id=approval_id,
                    session_id=session_id,
                    message=redact_text(str(exc)),
                    code="EXECUTION_ERROR",
                )
            (workdir / "input.sbom.json").write_bytes(sbom_bytes)
        ctx = ExecutionContext(
            settings=self.settings,
            engagement=engagement,
            scope_decision=rechecked,
            tool=spec.key,
            operation=op.name,
            target=target,
            normalized_target=rechecked.normalized_target,
            params=params,
            scan_id=scan.id,
            workdir=workdir,
            runner=self.runner,
            http=self.http,
            scope=self.scope,
            session_id=session_id,
        )
        started_monotonic = asyncio.get_running_loop().time()
        task = asyncio.current_task()
        if task is not None:
            async with self._lock:
                self._active[scan.id] = task
        try:
            try:
                output = await asyncio.wait_for(
                    adapter.execute(ctx), timeout=ctx.timeout_seconds + 60
                )
            except asyncio.CancelledError:
                await self.store.update_scan(
                    scan.id,
                    status=ScanStatus.CANCELLED.value,
                    completed_at=utcnow(),
                    error="cancelled by operator",
                )
                await self.audit.record(
                    tool=spec.key,
                    operation=op.name,
                    engagement_id=engagement.id,
                    target=target,
                    params=safe_params,
                    session_id=session_id,
                    scope_allowed=True,
                    scope_reason=decision.reason,
                    approval_id=approval_id,
                    error="cancelled",
                )
                raise
            except (ExecutionTimeoutError, ExecutionError, ToolNotReadyError, ConfigurationError, UnsupportedOperationError) as exc:
                return await self._failed_after_start(
                    spec=spec, op=op, scan=scan, engagement=engagement, decision=decision,
                    target=target, params=safe_params, approval_id=approval_id, session_id=session_id,
                    message=str(exc), code=getattr(exc, "code", "EXECUTION_ERROR"),
                )
            except Exception as exc:
                log.exception("adapter_failed", extra={"tool": spec.key, "scan_id": scan.id})
                return await self._failed_after_start(
                    spec=spec, op=op, scan=scan, engagement=engagement, decision=decision,
                    target=target, params=safe_params, approval_id=approval_id, session_id=session_id,
                    message=f"unexpected adapter error: {type(exc).__name__}: {exc}",
                    code="INTERNAL_ERROR",
                )

            output = await adapter.normalize_result(ctx, output)
            output.findings = enrich_findings_from_items(output.findings, output.items)
            evidence_refs = []
            if output.raw_stdout or output.raw_stderr:
                raw = (
                    f"$ {' '.join(redact_value(output.command or []))}\n\n"
                    f"--- stdout ---\n{output.raw_stdout}\n\n--- stderr ---\n{output.raw_stderr}"
                )
                evidence_refs.append(
                    await self.evidence.save_text(
                        raw,
                        kind="raw_output",
                        engagement_id=engagement.id,
                        scan_id=scan.id,
                        description=f"{spec.name} raw output",
                        filename="raw.txt",
                    )
                )
            for artifact in output.artifacts:
                evidence_refs.append(
                    await self.evidence.save_bytes(
                        artifact.data,
                        kind="tool_artifact",
                        engagement_id=engagement.id,
                        scan_id=scan.id,
                        description=artifact.description or artifact.filename,
                        filename=artifact.filename,
                    )
                )

            for finding in output.findings:
                if not finding.evidence_ids and evidence_refs:
                    finding.evidence_ids = [ref.id for ref in evidence_refs]

            duration_ms = int((asyncio.get_running_loop().time() - started_monotonic) * 1000)
            result = build_result(
                tool=spec.key,
                module=spec.module,
                operation=op.name,
                target=redact_text(target) if rechecked.target_kind == "other" else target,
                scan_id=scan.id,
                started_at=scan.started_at,
                execution_mode=spec.safety.value,
                scope_validated=True,
                items=output.items,
                findings=output.findings,
                errors=[redact_text(e) for e in output.errors],
                evidence=evidence_refs,
                metadata={
                    **output.metadata,
                    "adapter_verification": spec.verification,
                    "duration_ms": duration_ms,
                    "return_code": output.return_code,
                    "command": redact_value(output.command) if output.command else None,
                    "scope_decision": rechecked.model_dump(mode="json"),
                    "approval_id": approval_id,
                },
            )

            # Persist evidence before findings so evidence references are resolvable.
            for ref in evidence_refs:
                await self.store.add_evidence(ref, engagement_id=engagement.id, scan_id=scan.id)
            await self.store.add_results(scan.id, engagement.id, result.results)
            result.findings = await self.store.upsert_findings(engagement.id, scan.id, result.findings)

            graph_updated = False
            try:
                assets, relations = build_graph(engagement, result)
                await self.store.upsert_assets(engagement.id, assets, relations)
                graph_updated = await self.graph.upsert(engagement.id, assets, relations)
            except Exception as exc:  # graph failures must not hide scan results
                log.warning("graph_update_failed", extra={"error": str(exc), "scan_id": scan.id})
                result.errors.append(f"graph update failed: {exc}")

            raw_path = evidence_refs[0].path if evidence_refs else None
            status = ScanStatus.COMPLETED if result.success else ScanStatus.PARTIAL
            await self.store.update_scan(
                scan.id,
                status=status.value,
                completed_at=result.completed_at,
                summary=result.summary,
                raw_path=raw_path,
                error="; ".join(result.errors)[:4000] if result.errors else None,
            )
            await self.audit.record(
                tool=spec.key,
                operation=op.name,
                engagement_id=engagement.id,
                target=redact_text(target) if rechecked.target_kind == "other" else target,
                params=safe_params,
                session_id=session_id,
                scope_allowed=True,
                scope_reason=rechecked.reason,
                approval_id=approval_id,
                return_code=output.return_code,
                duration_ms=duration_ms,
            )
            result.metadata["graph_updated"] = graph_updated
            return result
        finally:
            async with self._lock:
                self._active.pop(scan.id, None)
            shutil.rmtree(workdir, ignore_errors=True)

    async def _failed_after_start(
        self,
        *,
        spec: Any,
        op: Any,
        scan: ScanRecord,
        engagement: Any,
        decision: ScopeDecision,
        target: str,
        params: dict[str, Any],
        approval_id: str | None,
        session_id: str | None,
        message: str,
        code: str,
    ) -> NormalizedResult:
        safe_msg = redact_text(message)
        safe_target = redact_text(target) if decision.target_kind == "other" else target
        result = build_result(
            tool=spec.key,
            module=spec.module,
            operation=op.name,
            target=safe_target,
            scan_id=scan.id,
            started_at=scan.started_at,
            execution_mode=spec.safety.value,
            scope_validated=True,
            items=[],
            findings=[],
            errors=[safe_msg],
            metadata={"error_code": code, "scope_decision": decision.model_dump(mode="json")},
            success=False,
        )
        await self.store.update_scan(
            scan.id,
            status=ScanStatus.FAILED.value,
            completed_at=result.completed_at,
            summary=result.summary,
            error=safe_msg[:4000],
        )
        await self.audit.record(
            tool=spec.key,
            operation=op.name,
            engagement_id=engagement.id,
            target=safe_target,
            params=params,
            session_id=session_id,
            scope_allowed=True,
            scope_reason=decision.reason,
            approval_id=approval_id,
            error=safe_msg[:4000],
        )
        return result

    def _bare_failure(
        self,
        *,
        tool: str,
        module: str,
        operation: str,
        target: str,
        scan_id: str,
        started_at: datetime,
        message: str,
        code: str,
        metadata: dict[str, Any] | None = None,
    ) -> NormalizedResult:
        return build_result(
            tool=tool,
            module=module,
            operation=operation,
            target=target,
            scan_id=scan_id,
            started_at=started_at,
            execution_mode="active",
            scope_validated=False,
            items=[],
            findings=[],
            errors=[message],
            metadata={"error_code": code, **(metadata or {})},
            success=False,
        )

    async def cancel_scan(self, scan_id: str) -> bool:
        cancelled = await self.runner.cancel(scan_id)
        async with self._lock:
            task = self._active.get(scan_id)
        if task is not None:
            task.cancel()
            cancelled = True
        scan = await self.store.get_scan(scan_id)
        if scan and scan.status is ScanStatus.RUNNING:
            await self.store.update_scan(
                scan_id,
                status=ScanStatus.CANCELLED.value,
                completed_at=utcnow(),
                error="cancelled by operator",
            )
            cancelled = True
        return cancelled

    async def active_scans(self) -> list[str]:
        async with self._lock:
            return sorted(self._active)

    async def emergency_stop(self) -> int:
        await self.scope.set_emergency_stop(True)
        async with self._lock:
            tasks = list(self._active.items())
        for scan_id, task in tasks:
            await self.runner.cancel(scan_id)
            task.cancel()
        await self.runner.cancel_all()
        return len(tasks)

    async def clear_emergency_stop(self) -> None:
        await self.scope.set_emergency_stop(False)
