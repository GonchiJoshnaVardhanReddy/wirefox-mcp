"""Background workflow engine with approval pauses and bounded fan-out."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, cast

from wirefox.core.approval import ApprovalService
from wirefox.core.config import Settings
from wirefox.core.errors import NotFoundError
from wirefox.core.execution import ExecutionService
from wirefox.core.permissions import approval_required
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.core.validation import TargetKind
from wirefox.schemas.common import ApprovalStatus, stable_id, utcnow
from wirefox.schemas.workflows import (
    StepStatus,
    WorkflowRun,
    WorkflowStatus,
    WorkflowStepState,
)
from wirefox.storage.base import Store
from wirefox.utils.logging import get_logger

log = get_logger(__name__)


@dataclass(frozen=True)
class WorkflowStep:
    name: str
    tool: str
    operation: str
    params: dict[str, Any] = field(default_factory=dict)
    input_type: str | None = None
    max_inputs: int = 10


@dataclass(frozen=True)
class WorkflowDefinition:
    name: str
    description: str
    steps: tuple[WorkflowStep, ...]


WORKFLOWS: dict[str, WorkflowDefinition] = {
    "passive_recon": WorkflowDefinition(
        name="passive_recon",
        description=(
            "Passive subdomain, certificate, DNS and historical-URL collection. "
            "No intrusive steps; missing optional tools are skipped and reported."
        ),
        steps=(
            WorkflowStep("subdomains", "subfinder", "subdomain_discovery"),
            WorkflowStep("certificates", "crtsh", "certificate_search"),
            WorkflowStep("historical_urls", "wayback", "historical_urls"),
            WorkflowStep(
                "dns",
                "dns",
                "dns_lookup",
                input_type="subdomain",
                max_inputs=20,
            ),
            WorkflowStep(
                "http_probe",
                "httpx",
                "http_probe",
                input_type="subdomain",
                max_inputs=20,
            ),
        ),
    ),
    "web_assessment": WorkflowDefinition(
        name="web_assessment",
        description=(
            "HTTP fingerprinting, crawling, TLS review and a Nuclei scan. "
            "The Nuclei step pauses for human approval before execution."
        ),
        steps=(
            WorkflowStep("http_probe", "httpx", "http_probe"),
            WorkflowStep("crawl", "katana", "crawl"),
            WorkflowStep("tls", "testssl", "tls_assessment"),
            WorkflowStep("vulnerabilities", "nuclei", "vulnerability_scan"),
        ),
    ),
    "web_content": WorkflowDefinition(
        name="web_content",
        description=(
            "HTTP probing, technology fingerprinting and bounded content discovery. "
            "Content discovery is intrusive and pauses for approval."
        ),
        steps=(
            WorkflowStep("http_probe", "httpx", "http_probe"),
            WorkflowStep("fingerprint", "whatweb", "fingerprint"),
            WorkflowStep("content", "ffuf", "directory_fuzz"),
        ),
    ),
    "sbom_supply_chain": WorkflowDefinition(
        name="sbom_supply_chain",
        description=(
            "Generate a CycloneDX SBOM with Syft, verify its SHA-256 evidence, "
            "scan it with Grype, check dependencies with OSV-Scanner and scan for secrets."
        ),
        steps=(
            WorkflowStep("sbom", "syft", "dir_sbom", params={"format": "cyclonedx-json"}),
            WorkflowStep(
                "grype_scan",
                "grype",
                "dir_scan",
                params={"use_workflow_sbom": True},
            ),
            WorkflowStep("osv_scan", "osv_scanner", "dependency_scan"),
            WorkflowStep("secrets", "detect_secrets", "secret_scan"),
        ),
    ),
}


class WorkflowService:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        registry: IntegrationRegistry,
        execution: ExecutionService,
        approvals: ApprovalService,
    ) -> None:
        self.settings = settings
        self.store = store
        self.registry = registry
        self.execution = execution
        self.approvals = approvals
        self._tasks: dict[str, asyncio.Task[Any]] = {}
        self._lock = asyncio.Lock()

    def definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": definition.name,
                "description": definition.description,
                "steps": [
                    {
                        "name": step.name,
                        "tool": step.tool,
                        "operation": step.operation,
                        "input_type": step.input_type,
                        "max_inputs": step.max_inputs,
                    }
                    for step in definition.steps
                ],
            }
            for definition in WORKFLOWS.values()
        ]

    async def start(
        self,
        *,
        engagement_id: str,
        name: str,
        target: str,
        params: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> WorkflowRun:
        definition = WORKFLOWS.get(name)
        if definition is None:
            raise NotFoundError(
                f"unknown workflow: {name}", details={"available": sorted(WORKFLOWS)}
            )
        engagement = await self.store.require_engagement(engagement_id)
        run = WorkflowRun(
            id=stable_id("wf", engagement.id, name, target, utcnow().isoformat()),
            engagement_id=engagement.id,
            name=name,
            status=WorkflowStatus.PENDING,
            steps=[
                WorkflowStepState(name=step.name, tool=step.tool, status=StepStatus.PENDING)
                for step in definition.steps
            ],
            context={
                "target": target,
                "params": redact_value(params or {}),
                "session_id": session_id,
                "definition": definition.name,
            },
        )
        await self.store.create_workflow(run)
        task = asyncio.create_task(self._run(run.id))
        async with self._lock:
            self._tasks[run.id] = task
        task.add_done_callback(lambda _: asyncio.create_task(self._forget(run.id)))
        return run

    async def _forget(self, workflow_id: str) -> None:
        async with self._lock:
            self._tasks.pop(workflow_id, None)

    async def _run(self, workflow_id: str, *, resume_approval: str | None = None) -> None:
        run = await self.store.get_workflow(workflow_id)
        if run is None:
            return
        definition = WORKFLOWS.get(run.name)
        if definition is None:
            run.status = WorkflowStatus.FAILED
            run.error = f"workflow definition missing: {run.name}"
            await self.store.update_workflow(run)
            return
        target = str(run.context.get("target") or "")
        base_params = dict(run.context.get("params") or {})
        session_id = run.context.get("session_id")
        run.status = WorkflowStatus.RUNNING
        run.error = None
        await self.store.update_workflow(run)

        try:
            while run.current_step < len(definition.steps):
                step = definition.steps[run.current_step]
                state = run.steps[run.current_step]
                if state.status is StepStatus.COMPLETED or state.status is StepStatus.SKIPPED:
                    run.current_step += 1
                    continue
                state.status = StepStatus.RUNNING
                state.started_at = utcnow()
                state.attempts += 1
                await self.store.update_workflow(run)

                targets = await self._targets_for_step(run, step, target)
                if not targets:
                    state.status = StepStatus.SKIPPED
                    state.completed_at = utcnow()
                    state.error = "no inputs available from previous steps"
                    run.current_step += 1
                    await self.store.update_workflow(run)
                    continue

                spec = self.registry.spec(step.tool)
                report = await self.registry.status(step.tool)
                if spec is None or report.status.value != "READY":
                    state.status = StepStatus.SKIPPED
                    state.completed_at = utcnow()
                    state.error = f"{step.tool} not ready: {report.reason}"
                    run.current_step += 1
                    await self.store.update_workflow(run)
                    continue

                operation = spec.operations.get(step.operation)
                step_kind_hint: TargetKind | None = (
                    cast(TargetKind, operation.target_kinds[0])
                    if operation and len(operation.target_kinds) == 1
                    else None
                )
                step_params = {**step.params, **base_params}
                engagement = await self.store.get_engagement(run.engagement_id)
                policy = engagement.approval_policy.value if engagement is not None else "manual_for_intrusive"
                needs_approval = bool(
                    operation
                    and (
                        operation.requires_approval
                        or operation.safety.value == "intrusive"
                        or approval_required(operation.safety, operation.method, policy)
                    )
                )
                approval_id = resume_approval
                resume_approval = None
                if needs_approval and not approval_id:
                    decision = await self.execution.scope.validate(
                        run.engagement_id,
                        targets[0],
                        operation.method if operation else "passive_osint",
                        network=bool(operation.network) if operation else True,
                        resolve=False,
                        kind_hint=step_kind_hint,
                    )
                    if not decision.allowed:
                        state.status = StepStatus.FAILED
                        state.error = decision.reason
                        run.status = WorkflowStatus.FAILED
                        run.error = decision.reason
                        await self.store.update_workflow(run)
                        return
                    approval = await self.approvals.request(
                        engagement_id=run.engagement_id,
                        tool=step.tool,
                        operation=step.operation,
                        target=targets[0],
                        params=step_params,
                        safety=operation.safety if operation else spec.safety,
                        scope={"workflow_id": run.id, "workflow_step": step.name},
                    )
                    state.status = StepStatus.WAITING_APPROVAL
                    state.error = f"approval required: {approval.id}"
                    run.status = WorkflowStatus.WAITING_APPROVAL
                    run.context.setdefault("approvals", {})[str(run.current_step)] = approval.id
                    await self.store.update_workflow(run)
                    return
                if needs_approval and approval_id:
                    record = await self.approvals.get(approval_id)
                    if record is None or record.status is not ApprovalStatus.APPROVED:
                        state.status = StepStatus.FAILED
                        state.error = f"approval is not approved: {approval_id}"
                        run.status = WorkflowStatus.FAILED
                        run.error = state.error
                        await self.store.update_workflow(run)
                        return

                if needs_approval:
                    # Human approval is bound to one exact target; fan-out would
                    # require a separate approval for every additional target.
                    targets = targets[:1]
                aggregated: dict[str, Any] = {"targets": len(targets), "scans": []}
                errors: list[str] = []
                if step_params.pop("use_workflow_sbom", False) and run.context.get("sbom_evidence_id"):
                    step_params["sbom_evidence_id"] = run.context["sbom_evidence_id"]
                for item_target in targets:
                    result = await self.execution.execute(
                        tool=step.tool,
                        operation=step.operation,
                        target=item_target,
                        engagement_id=run.engagement_id,
                        params=step_params,
                        approval_id=approval_id if needs_approval else None,
                        session_id=session_id,
                        kind_hint=step_kind_hint,
                    )
                    aggregated["scans"].append(result.scan_id)
                    aggregated["results"] = aggregated.get("results", 0) + len(result.results)
                    aggregated["findings"] = aggregated.get("findings", 0) + len(result.findings)
                    errors.extend(result.errors)
                    if result.scan_id:
                        state.scan_id = result.scan_id
                    for ev in result.evidence:
                        if "sbom" in ev.path.lower() and ev.kind == "tool_artifact":
                            run.context["sbom_evidence_id"] = ev.id
                    collected = run.context.setdefault("collected", {})
                    for item in result.results:
                        if item.type not in {
                            "subdomain",
                            "url",
                            "endpoint",
                            "ip",
                            "domain",
                            "web_application",
                        }:
                            continue
                        bucket = collected.setdefault(item.type, [])
                        if item.value not in bucket and len(bucket) < 200:
                            bucket.append(item.value)
                    await self.store.update_workflow(run)
                state.summary = aggregated
                state.completed_at = utcnow()
                if errors and not aggregated.get("results") and not aggregated.get("findings"):
                    state.status = StepStatus.FAILED
                    state.error = "; ".join(errors)[:2000]
                else:
                    state.status = StepStatus.COMPLETED
                    state.error = "; ".join(errors)[:2000] if errors else None
                run.current_step += 1
                await self.store.update_workflow(run)

            run.status = WorkflowStatus.COMPLETED
            run.error = None
            await self.store.update_workflow(run)
        except asyncio.CancelledError:
            run = await self.store.get_workflow(workflow_id)
            if run is not None:
                run.status = WorkflowStatus.CANCELLED
                run.error = "cancelled by operator"
                if run.current_step < len(run.steps):
                    run.steps[run.current_step].status = StepStatus.FAILED
                    run.steps[run.current_step].error = "cancelled"
                await self.store.update_workflow(run)
            raise
        except Exception as exc:  # pragma: no cover - defensive boundary
            log.exception("workflow_failed", extra={"workflow_id": workflow_id})
            run = await self.store.get_workflow(workflow_id)
            if run is not None:
                run.status = WorkflowStatus.FAILED
                run.error = redact_text(f"{type(exc).__name__}: {exc}")
                if run.current_step < len(run.steps):
                    run.steps[run.current_step].status = StepStatus.FAILED
                    run.steps[run.current_step].error = run.error
                await self.store.update_workflow(run)

    async def _targets_for_step(
        self, run: WorkflowRun, step: WorkflowStep, default_target: str
    ) -> list[str]:
        if not step.input_type:
            return [default_target]
        values: list[str] = []
        seen: set[str] = set()
        for value in run.context.get("collected", {}).get(step.input_type, []):
            text = str(value)
            if text and text not in seen:
                seen.add(text)
                values.append(text)
        return values[: step.max_inputs]

    async def status(self, workflow_id: str) -> WorkflowRun:
        run = await self.store.get_workflow(workflow_id)
        if run is None:
            raise NotFoundError(f"workflow not found: {workflow_id}")
        return run

    async def cancel(self, workflow_id: str) -> WorkflowRun:
        run = await self.status(workflow_id)
        async with self._lock:
            task = self._tasks.get(workflow_id)
        if task is not None:
            task.cancel()
        if run.current_step < len(run.steps):
            scan_id = run.steps[run.current_step].scan_id
            if scan_id:
                await self.execution.cancel_scan(scan_id)
        run.status = WorkflowStatus.CANCELLED
        run.error = "cancelled by operator"
        await self.store.update_workflow(run)
        return run

    async def resume(self, workflow_id: str, *, approval_id: str | None = None) -> WorkflowRun:
        async with self._lock:
            if workflow_id in self._tasks:
                raise NotFoundError("workflow is already running")
            run = await self.status(workflow_id)
            if run.status is not WorkflowStatus.WAITING_APPROVAL:
                raise NotFoundError(f"workflow is not waiting for approval: {run.status.value}")
            if not approval_id:
                stored = (run.context.get("approvals") or {}).get(str(run.current_step))
                if not stored:
                    raise NotFoundError("no approval id is recorded for the waiting step")
                approval_id = stored
            run.status = WorkflowStatus.RUNNING
            run.error = None
            await self.store.update_workflow(run)
            task = asyncio.create_task(self._run(workflow_id, resume_approval=approval_id))
            self._tasks[workflow_id] = task
            task.add_done_callback(lambda _: asyncio.create_task(self._forget(workflow_id)))
            return run

    async def close(self) -> None:
        async with self._lock:
            tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
