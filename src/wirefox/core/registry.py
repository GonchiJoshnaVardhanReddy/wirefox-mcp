"""Central integration registry with cached, truthful health statuses."""

from __future__ import annotations

import asyncio
import shutil
import time
from collections.abc import Iterable
from typing import Any

from wirefox.core.config import Settings
from wirefox.core.environment import (
    TOOL_PROFILES,
    EnvironmentInfo,
    InstallGuidance,
    detect_environment,
    get_install_guidance,
)
from wirefox.core.errors import ToolNotReadyError
from wirefox.integrations.base import BaseAdapter, ToolSpec
from wirefox.schemas.common import ToolState, ToolStatusReport
from wirefox.utils.logging import get_logger

log = get_logger(__name__)


class IntegrationRegistry:
    def __init__(
        self,
        settings: Settings,
        runner: Any = None,
        http: Any = None,
        environment_info: EnvironmentInfo | None = None,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.http = http
        self._adapters: dict[str, BaseAdapter] = {}
        self._specs: dict[str, ToolSpec] = {}
        self._status_cache: dict[str, tuple[float, bool, ToolStatusReport]] = {}
        self._environment_info = environment_info or detect_environment()
        self._initialized = False

    @property
    def environment_info(self) -> EnvironmentInfo:
        return self._environment_info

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
        if (
            cached
            and not refresh
            and (not deep or cached[1])
            and now - cached[0] < self.settings.tool_health_cache_seconds
        ):
            return cached[2]

        report = await self._compute_status(spec, deep=deep)
        self._status_cache[key] = (now, deep, report)
        return report

    def _custom_path_env(self, spec: ToolSpec) -> str | None:
        if spec.execution != "cli" and spec.execution != "mcp":
            return None
        return f"WIREFOX_BINARY_{spec.key.upper()}"

    def _install_guidance(self, spec: ToolSpec) -> InstallGuidance:
        return get_install_guidance(
            key=spec.key,
            binary=spec.binary,
            os_support=spec.os_support,
            fallback_hint=spec.install_hint,
            env_info=self._environment_info,
        )

    @staticmethod
    def _adapter_details(adapter: BaseAdapter) -> dict[str, Any]:
        getter = getattr(adapter, "health_details", None)
        if callable(getter):
            try:
                details = getter()
                if isinstance(details, dict):
                    return details
            except Exception:
                return {}
        return {}

    def install_instructions_for(self, key: str) -> str | None:
        spec = self._specs.get(key)
        if spec is None or spec.execution != "cli":
            return None
        return self._format_guidance(self._install_guidance(spec))

    @staticmethod
    def _format_guidance(guidance: InstallGuidance) -> str | None:
        if guidance.command and guidance.notes:
            return f"{guidance.command} — {guidance.notes}"
        return guidance.command or guidance.notes

    async def _compute_status(self, spec: ToolSpec, *, deep: bool) -> ToolStatusReport:
        adapter = self._adapters.get(spec.key)
        env = self._environment_info
        os_supported = not spec.os_support or env.os in spec.os_support

        if spec.key in self.settings.disabled_tool_list:
            return self._report(
                spec,
                ToolState.DISABLED,
                "disabled by WIREFOX configuration",
                enabled=False,
                configured=False,
                os_supported=os_supported,
            )
        if spec.execution == "manual":
            return self._report(
                spec,
                ToolState.MANUAL,
                "manual operator handoff only; no autonomous wrapper is implemented",
                implementation_stage="registered",
                os_supported=os_supported,
            )
        if adapter is None or spec.verification == "unimplemented":
            return self._report(
                spec,
                ToolState.UNSUPPORTED,
                "integration capability is registered but has no executable adapter",
                implementation_stage="registered",
                os_supported=os_supported,
            )
        if spec.execution == "cli":
            discover_fn = getattr(adapter, "discover_binary", None)
            if callable(discover_fn):
                discovery = discover_fn()
                config_error = discovery.config_error
                found = discovery.found
                binary_path = discovery.binary_path
                resolved_path = discovery.resolved_path
                discovery_source = discovery.discovery_source
            else:
                resolver = getattr(adapter, "resolve_binary", None)
                binary_path = resolver() if callable(resolver) else shutil.which(spec.binary or "")
                found = bool(binary_path)
                resolved_path = binary_path
                discovery_source = "path" if binary_path else None
                config_error = None

            if config_error:
                return self._report(
                    spec,
                    ToolState.CONFIGURATION_ERROR,
                    config_error,
                    installed=False,
                    configured=False,
                    health_ok=False,
                    compatible=False,
                    compatibility_notes=config_error,
                    os_supported=os_supported,
                )

            if not found or not binary_path:
                guidance = self._install_guidance(spec)
                return self._report(
                    spec,
                    ToolState.NOT_INSTALLED,
                    f"binary not found on PATH or platform search paths: {spec.binary}",
                    installed=False,
                    dependencies_ok=None,
                    health_ok=False,
                    compatible=None,
                    configured=True,
                    os_supported=os_supported,
                    install_instructions=self._format_guidance(guidance),
                )

            try:
                ok, reason, version = await adapter.health_check(deep=deep)
            except Exception as exc:
                return self._report(
                    spec,
                    ToolState.HEALTH_CHECK_FAILED,
                    f"health check error: {exc}",
                    installed=True,
                    binary_path=binary_path,
                    resolved_path=resolved_path,
                    discovery_source=discovery_source,
                    health_ok=False,
                    os_supported=os_supported,
                )

            details = self._adapter_details(adapter)
            effective_bin = details.get("binary_path") or binary_path
            effective_resolved = details.get("resolved_path") or resolved_path
            effective_source = details.get("discovery_source") or discovery_source
            deps_ok = details.get("dependencies_ok")
            missing_deps = list(details.get("missing_dependencies") or [])
            configured = details.get("configured", True)
            compat = details.get("compatible")
            compat_notes = details.get("compatibility_notes")
            health_ok = details.get("health_ok", ok if deep else None)

            if not ok:
                missing_creds = [name for name in spec.credentials if not self.settings.secret_value(name)]
                if configured is False:
                    state = ToolState.API_KEY_REQUIRED if missing_creds else ToolState.CONFIGURATION_ERROR
                    install_instructions = None
                elif deps_ok is False:
                    state = ToolState.MISSING_DEPENDENCY
                    install_instructions = self._format_guidance(self._install_guidance(spec))
                else:
                    state = ToolState.HEALTH_CHECK_FAILED
                    install_instructions = (
                        self._format_guidance(self._install_guidance(spec)) if compat is False else None
                    )
                return self._report(
                    spec,
                    state,
                    reason,
                    installed=bool(details.get("installed", True)),
                    binary_path=effective_bin,
                    resolved_path=effective_resolved,
                    discovery_source=effective_source,
                    version=version,
                    dependencies_ok=deps_ok,
                    missing_dependencies=missing_deps,
                    health_ok=False,
                    compatible=False if compat is False else compat,
                    compatibility_notes=compat_notes or reason,
                    configured=bool(configured),
                    missing_credentials=missing_creds,
                    os_supported=os_supported,
                    install_instructions=install_instructions,
                )

            return self._report(
                spec,
                ToolState.READY,
                reason,
                installed=True,
                binary_path=effective_bin,
                resolved_path=effective_resolved,
                discovery_source=effective_source,
                version=version,
                dependencies_ok=True if deps_ok is None else bool(deps_ok),
                missing_dependencies=missing_deps,
                health_ok=True if deep else health_ok,
                compatible=True if compat is None else bool(compat),
                compatibility_notes=compat_notes or (
                    "installed and compatible" if deep else "installed on system (compatibility probed on deep check)"
                ),
                configured=True,
                os_supported=os_supported,
                install_instructions=None,
            )

        # API, library and MCP adapters
        if spec.execution == "mcp" and not getattr(adapter, "enabled", True):
            return self._report(
                spec,
                ToolState.DISABLED,
                "disabled by WIREFOX configuration",
                enabled=False,
                configured=False,
                reachable=False if deep else None,
                os_supported=os_supported,
            )
        try:
            config_errors = await adapter.validate_configuration()
        except Exception as exc:
            return self._report(
                spec,
                ToolState.CONFIGURATION_ERROR,
                str(exc),
                configured=False,
                enabled=getattr(adapter, "enabled", True) if spec.execution == "mcp" else True,
                health_ok=False,
                os_supported=os_supported,
            )
        if config_errors:
            missing = [name for name in spec.credentials if not self.settings.secret_value(name)]
            state = ToolState.API_KEY_REQUIRED if missing else ToolState.CONFIGURATION_ERROR
            return self._report(
                spec,
                state,
                "; ".join(config_errors),
                missing_credentials=missing,
                configured=False,
                enabled=getattr(adapter, "enabled", True) if spec.execution == "mcp" else True,
                reachable=False if (spec.execution == "mcp" and deep) else None,
                health_ok=False,
                os_supported=os_supported,
            )
        try:
            ok, reason, version = await adapter.health_check(deep=deep)
        except Exception as exc:
            return self._report(
                spec,
                ToolState.HEALTH_CHECK_FAILED,
                f"health check error: {exc}",
                configured=True,
                enabled=getattr(adapter, "enabled", True) if spec.execution == "mcp" else True,
                reachable=False if spec.execution == "mcp" else None,
                health_ok=False,
                os_supported=os_supported,
            )
        details = self._adapter_details(adapter)
        enabled = details.get("enabled", getattr(adapter, "enabled", True) if spec.execution == "mcp" else True)
        configured = details.get("configured", True)
        reachable = details.get("reachable")
        missing_creds = list(details.get("missing_credentials") or [])
        health_ok = details.get("health_ok", ok if deep else None)
        if not ok:
            return self._report(
                spec,
                ToolState.HEALTH_CHECK_FAILED,
                reason,
                version=version,
                configured=configured,
                enabled=enabled,
                reachable=reachable,
                missing_credentials=missing_creds,
                health_ok=False,
                os_supported=os_supported,
            )
        return self._report(
            spec,
            ToolState.READY,
            reason,
            installed=True if spec.execution in {"library", "mcp"} else None,
            version=version,
            dependencies_ok=True,
            configured=configured,
            enabled=enabled,
            reachable=reachable,
            health_ok=True if deep else health_ok,
            compatible=True,
            os_supported=os_supported,
            install_instructions=None,
        )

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
            environment=self._environment_info.environment,
            custom_path_env=self._custom_path_env(spec),
            **kwargs,
        )

    async def readiness_summary(
        self,
        *,
        profile: str | None = None,
        deep: bool = True,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Return structured environment detection, existing-binary readiness, and missing-only guidance."""

        selected: list[str] | None = None
        if profile:
            normalized = profile.strip().lower()
            if normalized != "all":
                if normalized not in TOOL_PROFILES:
                    raise ValueError(
                        f"unknown installation profile {profile!r}; expected 'all' or one of {sorted(TOOL_PROFILES)}"
                    )
                selected = [key for key in TOOL_PROFILES[normalized] if key in self._specs]
        statuses = await self.list_statuses(selected, deep=deep, refresh=refresh)

        cli_ready: list[dict[str, Any]] = []
        cli_missing: list[dict[str, Any]] = []
        cli_attention: list[dict[str, Any]] = []
        api_items: list[dict[str, Any]] = []
        mcp_items: list[dict[str, Any]] = []
        library_items: list[dict[str, Any]] = []
        manual_count = 0

        for item in statuses:
            if item.execution == "manual":
                manual_count += 1
                continue
            if item.execution == "cli":
                if item.status is ToolState.READY:
                    cli_ready.append(
                        {
                            "key": item.key,
                            "name": item.name,
                            "status": item.status.value,
                            "binary_path": item.binary_path,
                            "resolved_path": item.resolved_path,
                            "discovery_source": item.discovery_source,
                            "version": item.version,
                            "compatible": item.compatible,
                            "dependencies_ok": item.dependencies_ok,
                            "action": "use_existing (do not reinstall or overwrite)",
                        }
                    )
                elif item.status is ToolState.NOT_INSTALLED:
                    guidance = self._install_guidance(self._specs[item.key])
                    cli_missing.append(
                        {
                            "key": item.key,
                            "name": item.name,
                            "status": item.status.value,
                            "os_supported": item.os_supported,
                            "package_manager": self._environment_info.package_manager,
                            "install_command": guidance.command,
                            "install_notes": guidance.notes,
                            "install_instructions": item.install_instructions or self._format_guidance(guidance),
                            "custom_path_env": item.custom_path_env,
                            "action": "install_only_with_operator_approval",
                        }
                    )
                else:
                    cli_attention.append(
                        {
                            "key": item.key,
                            "name": item.name,
                            "status": item.status.value,
                            "reason": item.reason,
                            "binary_path": item.binary_path,
                            "resolved_path": item.resolved_path,
                            "dependencies_ok": item.dependencies_ok,
                            "missing_dependencies": item.missing_dependencies,
                            "compatible": item.compatible,
                            "compatibility_notes": item.compatibility_notes,
                            "install_instructions": item.install_instructions,
                            "custom_path_env": item.custom_path_env,
                        }
                    )
            elif item.execution == "api":
                api_items.append(
                    {
                        "key": item.key,
                        "name": item.name,
                        "status": item.status.value,
                        "configured": item.configured,
                        "missing_credentials": item.missing_credentials,
                        "secrets_exposed": False,
                        "reason": item.reason,
                    }
                )
            elif item.execution == "mcp":
                mcp_items.append(
                    {
                        "key": item.key,
                        "name": item.name,
                        "status": item.status.value,
                        "enabled": item.enabled,
                        "configured": item.configured,
                        "reachable": item.reachable,
                        "version": item.version,
                        "reason": item.reason,
                        "custom_path_env": item.custom_path_env,
                    }
                )
            elif item.execution == "library":
                library_items.append(
                    {
                        "key": item.key,
                        "name": item.name,
                        "status": item.status.value,
                        "version": item.version,
                        "reason": item.reason,
                    }
                )

        return {
            "environment": self._environment_info.model_dump(mode="json"),
            "profile": profile or "all",
            "deep_checked": deep,
            "auto_install_enabled": False,
            "requires_operator_approval": True,
            "summary": {
                "cli_ready": len(cli_ready),
                "cli_missing": len(cli_missing),
                "cli_needs_attention": len(cli_attention),
                "api_ready": sum(1 for item in api_items if item["status"] == ToolState.READY.value),
                "api_total": len(api_items),
                "mcp_ready": sum(1 for item in mcp_items if item["status"] == ToolState.READY.value),
                "mcp_total": len(mcp_items),
                "library_ready": sum(1 for item in library_items if item["status"] == ToolState.READY.value),
                "manual_handoffs": manual_count,
            },
            "cli_ready": cli_ready,
            "cli_missing": cli_missing,
            "cli_needs_attention": cli_attention,
            "api_integrations": api_items,
            "mcp_integrations": mcp_items,
            "library_integrations": library_items,
        }

    async def install_plan(
        self,
        *,
        profile: str = "all",
        deep: bool = True,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Generate a non-mutating, approval-required installation plan for missing tools only."""

        readiness = await self.readiness_summary(profile=profile, deep=deep, refresh=refresh)
        env = self._environment_info
        helper_cmd_map = {
            "kali": f"bash scripts/install/kali.sh --profile {profile}",
            "debian": f"bash scripts/install/debian-ubuntu.sh --profile {profile}",
            "ubuntu": f"bash scripts/install/debian-ubuntu.sh --profile {profile}",
            "arch": f"bash scripts/install/arch.sh --profile {profile}",
            "windows": f"powershell -ExecutionPolicy Bypass -File scripts/install/windows.ps1 -Profile {profile}",
        }
        return {
            "environment": env.model_dump(mode="json"),
            "profile": profile,
            "auto_install": False,
            "requires_explicit_approval": True,
            "policy": (
                "Existing user-managed binaries are marked READY and skipped. "
                "WireFox never automatically installs, upgrades, replaces or removes tools."
            ),
            "already_installed_skipped": readiness["cli_ready"],
            "missing_to_install": readiness["cli_missing"],
            "needs_attention": readiness["cli_needs_attention"],
            "api_integrations": readiness["api_integrations"],
            "mcp_integrations": readiness["mcp_integrations"],
            "recommended_helper_command": helper_cmd_map.get(
                env.environment,
                "Review per-tool install_instructions above and approve each manual install",
            ),
        }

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
