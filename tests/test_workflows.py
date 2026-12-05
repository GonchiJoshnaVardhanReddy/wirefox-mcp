"""Workflow definitions must only reference real integrations and operations."""

from __future__ import annotations

from wirefox.core.config import Settings
from wirefox.core.workflows import WORKFLOWS
from wirefox.integrations.catalogue import build_registry


async def test_workflow_steps_reference_registered_operations(settings: Settings) -> None:
    registry = build_registry(settings)
    try:
        for name, definition in WORKFLOWS.items():
            assert definition.steps, f"{name} has no steps"
            for step in definition.steps:
                spec = registry.spec(step.tool)
                assert spec is not None, f"{name} references unknown tool {step.tool}"
                assert step.operation in spec.operations, (
                    f"{name} references unknown operation {step.tool}/{step.operation}"
                )
    finally:
        await registry.close()


def test_expected_workflows_exist() -> None:
    assert set(WORKFLOWS) == {"passive_recon", "web_assessment", "web_content", "sbom_supply_chain"}
    for definition in WORKFLOWS.values():
        assert definition.description
