"""Mobile security adapters: ADB (read-only), Drozer (strict batch inspection) and Ghidra."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError, ScopeDeniedError
from wirefox.core.permissions import MOBILE_SCAN
from wirefox.core.sanitization import redact_text
from wirefox.integrations.adapters._util import parse_json_flexible, validated_local_path
from wirefox.integrations.base import AdapterOutput, OperationSpec, ToolSpec
from wirefox.integrations.cli import (
    BinaryDiscovery,
    CLIAdapter,
    _which_in_paths,
    find_companion_binary,
)
from wirefox.schemas.common import SafetyClass

_ANDROID_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_DROZER_HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$")


class AdbAdapter(CLIAdapter):
    spec = ToolSpec(
        key="adb",
        name="Android Debug Bridge (ADB)",
        module="mobile",
        description=(
            "Read-only Android device and package inspection via ADB. Requires mandatory "
            "explicit device:<serial> engagement authorization and human approval; never "
            "installs agents or modifies device state."
        ),
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="adb",
        version_args=("version",),
        install_hint="apt install adb  # or Android Platform Tools",
        docs_url="https://developer.android.com/tools/adb",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("device",),
        operations={
            "device_info": OperationSpec(
                name="device_info",
                description="Inspect read-only device properties for an explicitly authorized Android serial.",
                method=MOBILE_SCAN,
                safety=SafetyClass.SENSITIVE,
                result_types=("mobile_app",),
                network=False,
                requires_approval=True,
                timeout_seconds=120,
                target_kinds=("device",),
            ),
            "packages_list": OperationSpec(
                name="packages_list",
                description="List installed packages on an authorized Android device (pm list packages).",
                method=MOBILE_SCAN,
                safety=SafetyClass.SENSITIVE,
                result_types=("mobile_app",),
                network=False,
                requires_approval=True,
                timeout_seconds=180,
                target_kinds=("device",),
            ),
            "package_info": OperationSpec(
                name="package_info",
                description="Inspect read-only package manifest/permissions via dumpsys package.",
                method=MOBILE_SCAN,
                safety=SafetyClass.SENSITIVE,
                result_types=("mobile_app",),
                network=False,
                requires_approval=True,
                timeout_seconds=180,
                target_kinds=("device",),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "adb"
        serial = ctx.normalized_target
        if ctx.operation == "device_info":
            return [binary, "-s", serial, "shell", "getprop", "ro.build.fingerprint"]
        if ctx.operation == "packages_list":
            return [binary, "-s", serial, "shell", "pm", "list", "packages"]
        pkg = str(ctx.params.get("package") or "").strip()
        if not _ANDROID_PKG_RE.match(pkg):
            raise InputValidationError("package_info requires a valid Android package name (e.g. com.example.app)")
        return [binary, "-s", serial, "shell", "dumpsys", "package", pkg]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        if ctx.operation == "device_info":
            return AdapterOutput(
                items=[
                    ctx.item(
                        "mobile_app",
                        ctx.normalized_target,
                        "adb",
                        attributes={"device": ctx.normalized_target, "build": output.stdout.strip()[:256]},
                    )
                ]
            )
        if ctx.operation == "packages_list":
            items = []
            for line in output.stdout.splitlines()[:2000]:
                pkg = line.strip().removeprefix("package:").strip()
                if pkg:
                    items.append(
                        ctx.item("mobile_app", pkg, "adb", attributes={"device": ctx.normalized_target})
                    )
            return AdapterOutput(items=items)
        pkg = str(ctx.params.get("package") or "")
        perms = sorted(
            {
                line.strip()
                for line in output.stdout.splitlines()
                if "android.permission." in line
            }
        )[:200]
        return AdapterOutput(
            items=[
                ctx.item(
                    "mobile_app",
                    pkg,
                    "adb",
                    attributes={"device": ctx.normalized_target, "permissions": perms},
                )
            ]
        )


class DrozerAdapter(CLIAdapter):
    stdin_from_target = True
    spec = ToolSpec(
        key="drozer",
        name="Drozer",
        module="mobile",
        description=(
            "Strictly allowlisted, read-only Drozer Android inspection via batch stdin. "
            "Assumes pre-installed agent and mandatory device:<serial> authorization + approval."
        ),
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="drozer",
        version_args=("--version",),
        install_hint="pipx install drozer",
        docs_url="https://github.com/ReversecLabs/drozer",
        license="BSD-3-Clause",
        verification="fixture_tested",
        target_kinds=("device",),
        known_limitations=(
            "Only app.package.list, app.package.info and app.package.attacksurface are exposed; "
            "requires pre-installed agent and forwarded port."
        ),
        operations={
            "packages_list": OperationSpec(
                name="packages_list",
                description="List Android packages via read-only Drozer batch command.",
                method=MOBILE_SCAN,
                safety=SafetyClass.SENSITIVE,
                result_types=("mobile_app",),
                network=False,
                requires_approval=True,
                timeout_seconds=180,
                target_kinds=("device",),
            ),
            "package_info": OperationSpec(
                name="package_info",
                description="Read package metadata and permissions via Drozer app.package.info.",
                method=MOBILE_SCAN,
                safety=SafetyClass.SENSITIVE,
                result_types=("mobile_app",),
                network=False,
                requires_approval=True,
                timeout_seconds=180,
                target_kinds=("device",),
            ),
            "attack_surface": OperationSpec(
                name="attack_surface",
                description="Inspect exported Android components via Drozer app.package.attacksurface.",
                method=MOBILE_SCAN,
                safety=SafetyClass.SENSITIVE,
                result_types=("mobile_app", "finding"),
                network=False,
                requires_approval=True,
                timeout_seconds=180,
                target_kinds=("device",),
            ),
        },
    )

    def _batch_commands(self, ctx: ExecutionContext) -> str:
        # Never accept arbitrary agent-supplied commands: construct strictly from fixed allowlist.
        if ctx.operation == "packages_list":
            return "run app.package.list\nexit\n"
        pkg = str(ctx.params.get("package") or "").strip()
        if not _ANDROID_PKG_RE.match(pkg):
            raise InputValidationError("Drozer package inspection requires a valid Android package name")
        if ctx.operation == "package_info":
            return f"run app.package.info -a {pkg}\nexit\n"
        return f"run app.package.attacksurface {pkg}\nexit\n"

    def build_stdin(self, ctx: ExecutionContext) -> str | None:
        return self._batch_commands(ctx)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        argv = [self.binary_path or "drozer", "console", "connect"]
        server = str(ctx.params.get("server") or "").strip()
        if server:
            match = _DROZER_HOST_RE.match(server)
            if not match:
                raise InputValidationError(
                    "Drozer server must point to a local adb-forwarded loopback endpoint "
                    "(127.0.0.1, localhost, or [::1])"
                )
            port_str = match.group(1)
            if port_str is not None and not (1 <= int(port_str) <= 65535):
                raise InputValidationError("Drozer server port must be between 1 and 65535")
            argv += ["--server", server]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        if ctx.operation == "packages_list":
            items = []
            for line in output.stdout.splitlines()[:2000]:
                stripped = line.strip()
                if stripped and " " in stripped and "." in stripped.split()[0]:
                    pkg = stripped.split()[0]
                    items.append(ctx.item("mobile_app", pkg, "drozer", attributes={"device": ctx.normalized_target}))
            return AdapterOutput(items=items)

        pkg = str(ctx.params.get("package") or ctx.normalized_target)
        if ctx.operation == "package_info":
            attrs: dict[str, Any] = {"device": ctx.normalized_target}
            permissions: list[str] = []
            for line in output.stdout.splitlines()[:500]:
                clean = line.strip()
                if clean.startswith("Version:"):
                    attrs["version"] = clean.split(":", 1)[1].strip()
                elif clean.startswith("Data Directory:"):
                    attrs["data_directory"] = clean.split(":", 1)[1].strip()
                elif clean.startswith("UID:"):
                    attrs["uid"] = clean.split(":", 1)[1].strip()
                elif clean.startswith("- "):
                    permissions.append(clean[2:].strip())
            if permissions:
                attrs["permissions"] = permissions[:200]
            return AdapterOutput(items=[ctx.item("mobile_app", pkg, "drozer", attributes=attrs)])

        findings = []
        exported_lines = [line.strip() for line in output.stdout.splitlines() if "exported" in line.lower()]
        for line in exported_lines:
            match = re.search(r"(\d+)\s+(activities|broadcast receivers|content providers|services)\s+exported", line, re.IGNORECASE)
            if match and int(match.group(1)) > 0:
                findings.append(
                    ctx.finding(
                        title=f"Drozer: {match.group(1)} exported {match.group(2)} in {pkg}",
                        severity="info",
                        description=redact_text(line),
                        endpoint=pkg,
                        attributes={"component_type": match.group(2), "count": int(match.group(1))},
                    )
                )
        return AdapterOutput(
            items=[ctx.item("mobile_app", pkg, "drozer", attributes={"device": ctx.normalized_target, "summary": exported_lines})],
            findings=findings,
        )


class GhidraAdapter(CLIAdapter):
    scoped_path_params = (("binary_path", "path"), ("post_script", "path"))
    spec = ToolSpec(
        key="ghidra",
        name="Ghidra (Headless)",
        module="mobile",
        description="Offline headless binary and DEX/ELF static analysis via Ghidra analyzeHeadless.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="analyzeHeadless",
        binary_aliases=("analyzeHeadless.bat", "ghidra-analyzeHeadless"),
        required_binaries=("java",),
        version_args=(),
        install_hint="https://ghidra-sre.org/",
        docs_url="https://ghidra-sre.org/InstallationGuide.html",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        required_runtime="JDK 17+ and Ghidra",
        operations={
            "binary_analyze": OperationSpec(
                name="binary_analyze",
                description="Run headless Ghidra static binary analysis on an authorized local file.",
                method=MOBILE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("code_reference", "mobile_app"),
                network=False,
                timeout_seconds=1800,
                target_kinds=("path",),
            )
        },
    )

    _GHIDRA_EXTRA_DIRS = [
        "/usr/share/ghidra/support",
        "/opt/ghidra/support",
        "/opt/homebrew/opt/ghidra/libexec/support",
    ]

    def discover_candidates(self) -> list[BinaryDiscovery]:
        candidates = super().discover_candidates()
        if candidates or self._custom_binary_override():
            return candidates
        for name in (self.spec.binary, *self.spec.binary_aliases):
            if not name:
                continue
            hit = _which_in_paths(name, self._GHIDRA_EXTRA_DIRS)
            if hit:
                path_obj = Path(hit)
                if self._usable_disk_path(path_obj):
                    return [
                        BinaryDiscovery(
                            found=True,
                            binary_path=hit,
                            resolved_path=str(path_obj.resolve()),
                            discovery_source="platform_search",
                        )
                    ]
        return candidates

    _binary = CLIAdapter.resolve_binary

    async def validate_configuration(self) -> list[str]:
        discovery = self.discover_binary()
        if discovery.config_error:
            return [discovery.config_error]
        if not discovery.found:
            return [
                "binary not found on PATH or platform search paths: analyzeHeadless "
                "(set WIREFOX_GHIDRA_HEADLESS_PATH or WIREFOX_BINARY_GHIDRA)"
            ]
        return []

    @staticmethod
    def _ghidra_version(binary_path: str) -> str | None:
        try:
            props = Path(binary_path).resolve().parent.parent / "Ghidra" / "application.properties"
            if not props.is_file():
                return None
            for line in props.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("application.version="):
                    return f"Ghidra {line.split('=', 1)[1].strip()}"
        except OSError:
            return None
        return None

    @staticmethod
    def _parse_java_major(output: str) -> int | None:
        match = re.search(r'version\s+"?(\d+)(?:\.(\d+))?', output)
        if not match:
            return None
        major = int(match.group(1))
        if major == 1 and match.group(2):
            return int(match.group(2))
        return major

    async def validate_execution(self, ctx: ExecutionContext) -> None:
        await super().validate_execution(ctx)
        if ctx.params.get("post_script"):
            entries = ctx.engagement.authorized_targets.get("path", [])
            if not entries:
                raise ScopeDeniedError(
                    "Ghidra post_script execution requires an explicitly authorized path in engagement.authorized_targets['path']"
                )

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        candidates = self.discover_candidates()
        if not candidates:
            self.binary_path = None
            self._last_health = {
                "installed": False,
                "dependencies_ok": None,
                "health_ok": False,
                "compatible": False,
                "configured": True,
            }
            return False, "binary not found: analyzeHeadless", None

        first = candidates[0]
        if first.config_error:
            self.binary_path = None
            self._last_health = {
                "installed": False,
                "configured": False,
                "config_error": first.config_error,
                "health_ok": False,
                "compatible": False,
            }
            return False, first.config_error, None

        self.binary_path = first.binary_path
        if not first.executable:
            reason = f"configured Ghidra binary is not executable: {first.binary_path}"
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": True,
                "missing_dependencies": [],
                "health_ok": False,
                "compatible": False,
                "configured": True,
            }
            return False, reason, None

        version = self._ghidra_version(first.resolved_path or first.binary_path or "")
        dep_errors = await self.validate_dependencies()
        if dep_errors:
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": False,
                "missing_dependencies": dep_errors,
                "health_ok": False,
                "compatible": False,
                "configured": True,
                "version": version,
            }
            return False, "; ".join(dep_errors), version

        if deep and self.runner is not None:
            java_bin = find_companion_binary("java")
            if java_bin:
                try:
                    res = await self.runner.run(
                        [java_bin, "-version"],
                        job_id="health:ghidra:java",
                        timeout=10,
                        max_output_bytes=32 * 1024,
                    )
                    java_out = f"{res.stdout}\n{res.stderr}"
                    major = self._parse_java_major(java_out)
                    if major is not None and major < 17:
                        msg = f"Ghidra requires JDK 17+, found Java {major}"
                        self._last_health = {
                            "installed": True,
                            "binary_path": first.binary_path,
                            "resolved_path": first.resolved_path,
                            "discovery_source": first.discovery_source,
                            "dependencies_ok": False,
                            "missing_dependencies": [msg],
                            "health_ok": False,
                            "compatible": False,
                            "configured": True,
                            "version": version,
                        }
                        return False, msg, version
                except Exception:
                    pass

        self._last_health = {
            "installed": True,
            "binary_path": first.binary_path,
            "resolved_path": first.resolved_path,
            "discovery_source": first.discovery_source,
            "dependencies_ok": True,
            "missing_dependencies": [],
            "health_ok": True if deep else None,
            "compatible": True,
            "compatibility_notes": "Ghidra headless executable and JDK dependency verified",
            "configured": True,
            "version": version,
        }
        return True, "Ghidra headless executable located", version

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        target_file = validated_local_path(ctx.params.get("binary_path") or ctx.normalized_target, require_file=True)
        proj_dir = ctx.workdir / "ghidra_proj"
        proj_dir.mkdir(parents=True, exist_ok=True)
        argv = [
            self.resolve_binary() or "analyzeHeadless",
            str(proj_dir),
            "wirefox_proj",
            "-import",
            str(target_file),
            "-deleteProject",
        ]
        if ctx.params.get("post_script"):
            script = validated_local_path(ctx.params["post_script"], require_file=True)
            argv += ["-postScript", script.name, "-scriptPath", str(script.parent)]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        summary_file = ctx.workdir / "ghidra-summary.json"
        items = []
        errors: list[str] = []
        if summary_file.exists():
            payload, errors = parse_json_flexible(summary_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(payload, dict):
                for fn in (payload.get("functions") or [])[:500]:
                    items.append(ctx.item("code_reference", str(fn), "ghidra"))
        if not items:
            items.append(
                ctx.item(
                    "mobile_app",
                    ctx.normalized_target,
                    "ghidra",
                    attributes={"analyzed": True, "output_lines": len(output.stdout.splitlines())},
                )
            )
        return AdapterOutput(items=items, errors=errors)
