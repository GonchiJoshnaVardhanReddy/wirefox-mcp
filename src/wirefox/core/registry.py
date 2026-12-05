"""Central integration registry with cached, truthful health statuses."""

from __future__ import annotations

import asyncio
import shutil
import time
from collections.abc import Iterable
from typing import Any

from wirefox.core.config import Settings
from wirefox.core.errors import ToolNotReadyError
from wirefox.integrations.base import BaseAdapter, ToolSpec
from wirefox.schemas.common import ToolState, ToolStatusReport
from wirefox.utils.logging import get_logger

log = get_logger(__name__)


class IntegrationRegistry:
    def __init__(self, settings: Settings, runner: Any = None, http: Any = None) -> None:
        self.settings = settings
        self.runner = runner
        self.http = http
        self._adapters: dict[str, BaseAdapter] = {}
        self._specs: dict[str, ToolSpec] = {}
        self._status_cache: dict[str, tuple[float, ToolStatusReport]] = {}
        self._initialized = False

    def register(self, adapter: BaseAdapter | None, spec: ToolSpec) -> None:
        if spec.key in self._specs:
            raise ValueError(f"duplicate integration key: {spec.key}")
        self._specs[spec.key] = spec
        if adapter is not None:
            self._adapters[spec.key] = adapter

    def get(self, key: str) -> BaseAdapter | None:
        return self._adapters.get(key)

    def spec(self, key: str) -> ToolSpec | None:
        return self._specs.get(key)

    def specs(self) -> list[ToolSpec]:
        return sorted(self._specs.values(), key=lambda item: (item.module, item.key))

    def keys(self) -> list[str]:
        return sorted(self._specs)

    async def initialize(self) -> None:
        if self._initialized:
            return
        for adapter in self._adapters.values():
            await adapter.initialize()
        self._initialized = True

    async def close(self) -> None:
        for adapter in self._adapters.values():
            try:
                await adapter.cleanup()
            except Exception:  # pragma: no cover - best effort cleanup
                log.exception("adapter_cleanup_failed", extra={"tool": adapter.spec.key})

    async def status(self, key: str, *, deep: bool = False, refresh: bool = False) -> ToolStatusReport:
        spec = self._specs.get(key)
        if spec is None:
            raise KeyError(key)
        now = time.monotonic()
        cached = self._status_cache.get(key)
        if cached and not refresh and not deep and now - cached[0] < self.settings.tool_health_cache_seconds:
            return cached[1]

        report = await self._compute_status(spec, deep=deep)
        self._status_cache[key] = (now, report)
        return report

    async def _compute_status(self, spec: ToolSpec, *, deep: bool) -> ToolStatusReport:
        adapter = self._adapters.get(spec.key)
        if spec.key in self.settings.disabled_tool_list:
            return self._report(spec, ToolState.DISABLED, "disabled by WIREFOX configuration")
        if spec.execution == "manual":
            return self._report(
                spec,
                ToolState.MANUAL,
                "manual operator handoff only; no autonomous wrapper is implemented",
                implementation_stage="registered",
            )
        if adapter is None or spec.verification == "unimplemented":
            return self._report(
                spec,
                ToolState.UNSUPPORTED,
                "integration capability is registered but has no executable adapter",
                implementation_stage="registered",
            )
        if spec.execution == "cli":
            resolver = getattr(adapter, "resolve_binary", None)
            binary_path = resolver() if callable(resolver) else shutil.which(spec.binary or "")
            if not binary_path:
                return self._report(
                    spec,
                    ToolState.NOT_INSTALLED,
                    f"binary not found on PATH: {spec.binary}",
                )
            try:
                ok, reason, version = await adapter.health_check(deep=deep)
            except Exception as exc:
                return self._report(spec, ToolState.HEALTH_CHECK_FAILED, f"health check error: {exc}", binary_path=binary_path)
            if not ok:
                return self._report(spec, ToolState.HEALTH_CHECK_FAILED, reason, binary_path=binary_path, version=version)
            return self._report(spec, ToolState.READY, reason, binary_path=binary_path, version=version)

        # API, library and MCP adapters
        if spec.execution == "mcp" and not getattr(adapter, "enabled", True):
            return self._report(spec, ToolState.DISABLED, "disabled by WIREFOX configuration")
        try:
            config_errors = await adapter.validate_configuration()
        except Exception as exc:
            return self._report(spec, ToolState.CONFIGURATION_ERROR, str(exc))
        if config_errors:
            missing = [name for name in spec.credentials if not self.settings.secret_value(name)]
            state = ToolState.API_KEY_REQUIRED if missing else ToolState.CONFIGURATION_ERROR
            return self._report(spec, state, "; ".join(config_errors), missing_credentials=missing)
        try:
            ok, reason, version = await adapter.health_check(deep=deep)
        except Exception as exc:
            return self._report(spec, ToolState.HEALTH_CHECK_FAILED, f"health check error: {exc}")
        if not ok:
            return self._report(spec, ToolState.HEALTH_CHECK_FAILED, reason, version=version)
        return self._report(spec, ToolState.READY, reason, version=version)

    def _report(self, spec: ToolSpec, state: ToolState, reason: str, **kwargs: Any) -> ToolStatusReport:
        health_command = (
            " ".join([spec.binary, *spec.version_args])
            if spec.binary and spec.version_args
            else None
        )
        return ToolStatusReport(
            key=spec.key,
            name=spec.name,
            module=spec.module,
            execution=spec.execution,
            status=state,
            reason=reason,
            capabilities=spec.capabilities,
            safety=spec.safety,
            install_hint=spec.install_hint,
            docs_url=spec.docs_url,
            license=spec.license,
            verification=spec.verification,
            os_support=spec.os_support,
            required_runtime=spec.required_runtime,
            health_command=health_command,
            known_limitations=spec.known_limitations,
            **kwargs,
        )

    async def list_statuses(
        self, keys: Iterable[str] | None = None, *, deep: bool = False, refresh: bool = False
    ) -> list[ToolStatusReport]:
        selected = list(keys) if keys else self.keys()
        semaphore = asyncio.Semaphore(8)

        async def one(key: str) -> ToolStatusReport | None:
            if key not in self._specs:
                return None
            async with semaphore:
                return await self.status(key, deep=deep, refresh=refresh)

        results = await asyncio.gather(*(one(key) for key in selected))
        return [item for item in results if item is not None]

    async def require_ready(self, key: str) -> BaseAdapter:
        adapter = self._adapters.get(key)
        if adapter is None:
            raise ToolNotReadyError(f"integration has no executable adapter: {key}")
        report = await self.status(key)
        if report.status is not ToolState.READY:
            raise ToolNotReadyError(
                f"{report.name} is not ready: {report.status.value} ({report.reason})",
                details=report.model_dump(mode="json"),
            )
        return adapter
