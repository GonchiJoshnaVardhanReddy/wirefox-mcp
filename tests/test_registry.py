"""Catalogue truthfulness: manual entries are never executable."""

from __future__ import annotations

from wirefox.core.config import Settings
from wirefox.core.registry import IntegrationRegistry
from wirefox.integrations.catalogue import build_registry
from wirefox.schemas.common import ToolState


async def test_catalogue_has_no_duplicates_and_truthful_manual_entries(settings: Settings) -> None:
    registry = build_registry(settings)
    try:
        await registry.initialize()
        specs = registry.specs()
        assert len(specs) >= 90
        keys = [spec.key for spec in specs]
        assert len(keys) == len(set(keys))

        manual = [spec for spec in specs if spec.execution == "manual"]
        assert len(manual) >= 40
        for spec in manual:
            assert registry.get(spec.key) is None
            report = await registry.status(spec.key)
            assert report.status is ToolState.MANUAL
            assert report.implementation_stage == "registered"
            assert "manual" in report.reason

        for spec in specs:
            assert spec.operations, f"{spec.key} has no operations"
            assert spec.target_kinds, f"{spec.key} has no target kinds"
            for operation in spec.operations.values():
                assert operation.method
                assert operation.safety.value in {
                    "passive",
                    "active",
                    "intrusive",
                    "sensitive",
                    "manual",
                }
                assert set(operation.target_kinds) <= set(spec.target_kinds), (
                    f"{spec.key}/{operation.name} declares target kinds outside the tool: "
                    f"{operation.target_kinds} vs {spec.target_kinds}"
                )
        by_key = {spec.key: spec for spec in specs}
        assert by_key["nvd"].operations["cve_lookup"].target_kinds == ("other",)
        assert by_key["hibp"].operations["breach_lookup"].target_kinds == ("email",)
        assert by_key["dnsx"].operations["dns_lookup"].target_kinds == ("domain",)
        assert by_key["maigret"].operations["username_footprint"].target_kinds == ("username",)
        assert by_key["nmap"].operations["port_scan"].target_kinds == ("domain", "ip", "cidr")
    finally:
        await registry.close()


async def test_disabled_tools_are_reported_not_hidden(settings: Settings) -> None:
    configured = settings.model_copy(update={"disabled_tools": "nmap"})
    registry = build_registry(configured)
    try:
        report = await registry.status("nmap")
        assert report.status is ToolState.DISABLED
        assert "disabled" in report.reason
    finally:
        await registry.close()


async def test_unknown_integration_status_raises(settings: Settings) -> None:
    registry = IntegrationRegistry(settings)
    try:
        try:
            await registry.status("does-not-exist")
        except KeyError:
            pass
        else:
            raise AssertionError("unknown key should raise KeyError")
    finally:
        await registry.close()
