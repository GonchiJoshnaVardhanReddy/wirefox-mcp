"""Base classes for CLI and HTTP API integrations."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal
from urllib.parse import urlsplit

from wirefox.core.context import ExecutionContext
from wirefox.core.environment import platform_search_directories
from wirefox.core.errors import (
    ConfigurationError,
    ExecutionError,
    InputValidationError,
    ScopeDeniedError,
    ToolNotReadyError,
)
from wirefox.core.validation import TargetKind
from wirefox.integrations.adapters._util import reject_unc_path, validate_service_url
from wirefox.integrations.base import AdapterOutput, BaseAdapter, ToolSpec
from wirefox.integrations.http import HttpClient

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_DEPENDENCY_ERROR_MARKERS = (
    "modulenotfounderror",
    "no module named",
    "importerror:",
    "error while loading shared libraries",
    "cannot open shared object file",
    "java runtime",
    "unable to locate a java runtime",
)
_BROKEN_EXEC_MARKERS = (
    "cannot execute binary file",
    "exec format error",
    "permission denied",
    "not recognized as an internal or external command",
)


@dataclass(frozen=True)
class BinaryDiscovery:
    """Result of non-destructive executable discovery for a CLI adapter."""

    found: bool
    binary_path: str | None = None
    resolved_path: str | None = None
    discovery_source: str | None = None
    config_error: str | None = None
    executable: bool = True


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _is_windows_store_zero_alias(path: Path) -> bool:
    if os.name != "nt":
        return False
    if "windowsapps" not in {part.lower() for part in path.parts}:
        return False
    try:
        return path.stat().st_size == 0
    except OSError:
        return False


def _which_in_paths(name: str, search_dirs: list[str]) -> str | None:
    if not search_dirs:
        return None
    joined = os.pathsep.join(search_dirs)
    try:
        return shutil.which(name, path=joined)
    except TypeError:
        return None


def find_companion_binary(name: str) -> str | None:
    """Locate a required companion runtime binary (e.g. `java`, `pwsh`) without modifying host state."""

    if name == "java":
        java_home = os.environ.get("JAVA_HOME", "").strip()
        if java_home:
            exe = "java.exe" if os.name == "nt" else "java"
            candidate = Path(java_home).expanduser() / "bin" / exe
            if candidate.is_file() and (os.name == "nt" or os.access(candidate, os.X_OK)):
                return str(candidate)
    direct = shutil.which(name)
    if direct:
        p = Path(direct)
        if not _is_windows_store_zero_alias(p):
            return direct
    os_family: Literal["linux", "windows", "macos"] = (
        "windows" if os.name == "nt" else ("macos" if sys.platform == "darwin" else "linux")
    )
    search_dirs = platform_search_directories(os_family=os_family)
    alt = _which_in_paths(name, search_dirs)
    if alt:
        p = Path(alt)
        if p.is_file() and not _is_windows_store_zero_alias(p):
            return alt
    return None


class CLIAdapter(BaseAdapter):
    spec: ToolSpec
    stdin_from_target = False
    # Secret scanners and tools that echo source snippets must opt out of raw
    # output evidence: the execution pipeline persists raw stdout/stderr as-is.
    retain_raw_output = True
    success_return_codes: tuple[int, ...] = (0, 1)
    scoped_path_params: tuple[tuple[str, TargetKind], ...] = ()
    scoped_host_params: tuple[str, ...] = ()

    def __init__(
        self,
        settings: Any,
        runner: Any = None,
        http: Any = None,
        mcp_clients: Any = None,
    ) -> None:
        super().__init__(settings, runner, http, mcp_clients)
        self._last_health: dict[str, Any] = {}
        self.binary_path: str | None = self.resolve_binary()

    def _custom_binary_override(self) -> str | None:
        getter = getattr(self.settings, "custom_binary_path", None)
        if callable(getter):
            return getter(self.spec.key)
        return None

    @staticmethod
    def _usable_disk_path(candidate: Path, *, require_exec: bool = True) -> bool:
        if not candidate.is_file():
            return False
        if _is_windows_store_zero_alias(candidate):
            return False
        return not (require_exec and os.name != "nt" and not os.access(candidate, os.X_OK))

    def discover_candidates(self) -> list[BinaryDiscovery]:
        """Discover all usable candidate binaries in precedence order.

        Precedence:
        1. Explicit operator custom binary path (`WIREFOX_BINARY_<KEY>`, `WIREFOX_TOOL_PATHS`, etc.)
        2. `PATH` lookup across `spec.binary` and `spec.binary_aliases`
        3. Platform-specific directories (`~/go/bin`, `~/.local/bin`, `/usr/sbin`, `/usr/share/...`, etc.)
        """

        custom_raw = self._custom_binary_override()
        if custom_raw:
            try:
                clean = reject_unc_path(custom_raw)
            except InputValidationError as exc:
                return [BinaryDiscovery(found=False, config_error=exc.message)]
            if any(ch in clean for ch in ("\r", "\n", "\x00")):
                return [BinaryDiscovery(found=False, config_error="configured custom binary path contains control characters")]
            candidate = Path(clean).expanduser()
            if not candidate.exists() or not candidate.is_file():
                return [BinaryDiscovery(found=False, config_error=f"configured custom binary path not found: {clean}")]
            if _is_windows_store_zero_alias(candidate):
                return [
                    BinaryDiscovery(
                        found=False,
                        config_error=f"configured custom binary path is an unusable Windows Store alias: {clean}",
                    )
                ]
            executable = os.name == "nt" or os.access(candidate, os.X_OK)
            return [
                BinaryDiscovery(
                    found=True,
                    binary_path=str(candidate),
                    resolved_path=str(candidate.resolve()),
                    discovery_source="custom_config",
                    executable=executable,
                )
            ]

        names = [item for item in (self.spec.binary, *self.spec.binary_aliases) if item]
        if not names:
            return []

        os_family: Any = (
            "windows" if os.name == "nt" else ("macos" if sys.platform == "darwin" else "linux")
        )
        search_dirs = platform_search_directories(os_family=os_family)
        found: list[BinaryDiscovery] = []
        seen: set[str] = set()

        def _record(raw_path: str | None, source: str, *, require_on_disk: bool) -> None:
            if not raw_path:
                return
            path_obj = Path(raw_path)
            exists_on_disk = path_obj.exists()
            if exists_on_disk:
                if not self._usable_disk_path(path_obj):
                    return
                resolved = str(path_obj.resolve())
            elif require_on_disk:
                return
            else:
                # Preserve compatibility with unit tests that monkeypatch `shutil.which`
                # to return synthetic paths like `/usr/bin/nmap`.
                resolved = raw_path
            dedupe_key = resolved.lower() if os.name == "nt" else resolved
            if dedupe_key in seen:
                return
            seen.add(dedupe_key)
            found.append(
                BinaryDiscovery(
                    found=True,
                    binary_path=raw_path,
                    resolved_path=resolved,
                    discovery_source=source,
                )
            )

        for name in names:
            _record(shutil.which(name), "path", require_on_disk=False)

        for name in names:
            _record(_which_in_paths(name, search_dirs), "platform_search", require_on_disk=True)

        return found

    def discover_binary(self) -> BinaryDiscovery:
        if not self.spec.binary and not self._custom_binary_override():
            return BinaryDiscovery(found=True)
        candidates = self.discover_candidates()
        if not candidates:
            return BinaryDiscovery(found=False)
        return candidates[0]

    def resolve_binary(self) -> str | None:
        discovery = self.discover_binary()
        return discovery.binary_path if discovery.found else None

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        raise NotImplementedError

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        raise NotImplementedError

    async def validate_dependencies(self) -> list[str]:
        missing: list[str] = []
        for dep in self.spec.required_binaries:
            if not find_companion_binary(dep):
                missing.append(f"missing required runtime dependency: {dep}")
        return missing

    async def validate_configuration(self) -> list[str]:
        discovery = self.discover_binary()
        if discovery.config_error:
            return [discovery.config_error]
        if self.spec.binary and not discovery.found:
            return [f"binary not found on PATH or platform search paths: {self.spec.binary}"]
        return []

    def health_details(self) -> dict[str, Any]:
        return dict(self._last_health)

    @staticmethod
    def _extract_version_line(stdout: str, stderr: str) -> str | None:
        combined = _strip_ansi((stdout or "") + "\n" + (stderr or ""))
        lines = [line.strip() for line in combined.splitlines() if line.strip()]
        if not lines:
            return None
        for line in lines:
            stripped = line.strip("-_=*# ")
            if not stripped:
                continue
            if re.search(r"\b(?:version|ver\.?)\b|\bv?\d+\.\d+(?:\.\d+)?", stripped, re.IGNORECASE):
                return stripped[:200]
        return lines[0][:200]

    def verify_compatibility(
        self,
        *,
        returncode: int | None,
        stdout: str,
        stderr: str,
        candidate: BinaryDiscovery,
    ) -> tuple[bool, str, bool]:
        """Verify version/help output matches the expected tool and has no dependency crash.

        Returns `(compatible, notes, dependencies_ok)`.
        """

        combined = _strip_ansi(f"{stdout}\n{stderr}").lower()
        for marker in _DEPENDENCY_ERROR_MARKERS:
            if marker in combined:
                return False, f"runtime dependency error in {candidate.binary_path}: {marker}", False
        for marker in _BROKEN_EXEC_MARKERS:
            if marker in combined:
                return False, f"executable failed to launch ({marker}): {candidate.binary_path}", True
        for bad in self.spec.incompatible_markers:
            if bad.lower() in combined:
                return (
                    False,
                    f"incompatible executable at {candidate.binary_path} (matched {bad!r})",
                    True,
                )
        allowed_codes = set(self.spec.health_return_codes) | {0}
        if returncode not in allowed_codes:
            return (
                False,
                f"health check exited with unexpected code {returncode}",
                True,
            )
        if self.spec.compatibility_markers:
            has_marker = any(marker.lower() in combined for marker in self.spec.compatibility_markers)
            has_semver = bool(re.search(r"\bv?\d+\.\d+\.\d+", combined))
            if not has_marker and not has_semver:
                return (
                    False,
                    f"output from {candidate.binary_path} did not match expected {self.spec.name} signature",
                    True,
                )
        return True, "adapter compatibility verified", True

    async def _probe_candidate(
        self, candidate: BinaryDiscovery
    ) -> tuple[bool, str, str | None, bool, bool]:
        """Run safe non-destructive version/help probe on one discovered binary.

        Returns `(ok, reason, version, compatible, dependencies_ok)`.
        """

        assert candidate.binary_path is not None
        arg_sets: list[tuple[str, ...]] = []
        if self.spec.version_args:
            arg_sets.append(self.spec.version_args)
        if self.spec.fallback_version_args:
            arg_sets.append(self.spec.fallback_version_args)
        if not arg_sets:
            return True, "binary present (no probe flags configured)", None, True, True

        last_reason = "health check failed"
        last_version: str | None = None
        last_compat = False
        last_deps_ok = True

        for args in arg_sets:
            try:
                result = await self.runner.run(
                    [candidate.binary_path, *args],
                    job_id=f"health:{self.spec.key}",
                    timeout=10,
                    max_output_bytes=64 * 1024,
                )
            except Exception as exc:
                last_reason = f"health check failed: {exc}"
                last_compat = False
                continue

            version = self._extract_version_line(result.stdout or "", result.stderr or "")
            compat_ok, compat_note, deps_ok = self.verify_compatibility(
                returncode=result.returncode,
                stdout=result.stdout or "",
                stderr=result.stderr or "",
                candidate=candidate,
            )
            if compat_ok and deps_ok:
                return True, "version, health and compatibility checks passed", version, True, True
            last_reason = compat_note
            last_version = version
            last_compat = compat_ok
            last_deps_ok = deps_ok
            if not deps_ok:
                break
            # If the binary explicitly matched an incompatible tool signature, don't retry fallback args on it.
            combined = _strip_ansi(f"{result.stdout or ''}\n{result.stderr or ''}").lower()
            if any(bad.lower() in combined for bad in self.spec.incompatible_markers):
                break

        return False, last_reason, last_version, last_compat, last_deps_ok

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        candidates = self.discover_candidates() if (self.spec.binary or self._custom_binary_override()) else []
        if not candidates:
            if not self.spec.binary and not self._custom_binary_override():
                self._last_health = {
                    "installed": True,
                    "dependencies_ok": True,
                    "health_ok": True,
                    "compatible": True,
                    "configured": True,
                }
                return True, "adapter initialized", None
            self.binary_path = None
            self._last_health = {
                "installed": False,
                "dependencies_ok": None,
                "health_ok": False,
                "compatible": False,
                "configured": True,
            }
            return False, f"binary not found on PATH or platform search paths: {self.spec.binary}", None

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
        if not first.executable:
            self.binary_path = first.binary_path
            reason = f"configured binary path is not executable: {first.binary_path}"
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": True,
                "missing_dependencies": [],
                "health_ok": False,
                "compatible": False,
                "compatibility_notes": reason,
                "configured": True,
            }
            return False, reason, None

        self.binary_path = first.binary_path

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
            }
            return False, "; ".join(dep_errors), None

        cfg_errors = await self.validate_configuration()
        if cfg_errors:
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": True,
                "missing_dependencies": [],
                "health_ok": False,
                "compatible": None,
                "configured": False,
                "config_error": "; ".join(cfg_errors),
            }
            return False, "; ".join(cfg_errors), None

        if not deep or self.runner is None:
            self._last_health = {
                "installed": True,
                "binary_path": first.binary_path,
                "resolved_path": first.resolved_path,
                "discovery_source": first.discovery_source,
                "dependencies_ok": True,
                "missing_dependencies": [],
                "health_ok": None,
                "compatible": None,
                "compatibility_notes": "probe skipped (fast check or runner unavailable)",
                "configured": True,
            }
            return True, "binary present", None

        chosen: BinaryDiscovery | None = None
        chosen_version: str | None = None
        failure_reason = "health check failed"
        failure_version: str | None = None
        failure_deps_ok = True
        failure_candidate = first

        for cand in candidates:
            ok, reason, version, compat_ok, deps_ok = await self._probe_candidate(cand)
            if ok:
                chosen = cand
                chosen_version = version
                break
            failure_reason = reason
            failure_version = version
            failure_deps_ok = deps_ok
            failure_candidate = cand

        if chosen is not None:
            self.binary_path = chosen.binary_path
            self._last_health = {
                "installed": True,
                "binary_path": chosen.binary_path,
                "resolved_path": chosen.resolved_path,
                "discovery_source": chosen.discovery_source,
                "dependencies_ok": True,
                "missing_dependencies": [],
                "health_ok": True,
                "compatible": True,
                "compatibility_notes": "verified",
                "configured": True,
                "version": chosen_version,
            }
            return True, "version and compatibility checks passed", chosen_version

        self._last_health = {
            "installed": True,
            "binary_path": failure_candidate.binary_path,
            "resolved_path": failure_candidate.resolved_path,
            "discovery_source": failure_candidate.discovery_source,
            "dependencies_ok": failure_deps_ok,
            "missing_dependencies": [failure_reason] if not failure_deps_ok else [],
            "health_ok": False,
            "compatible": False,
            "compatibility_notes": failure_reason,
            "configured": True,
            "version": failure_version,
        }
        return False, failure_reason, failure_version

    def build_env(self, ctx: ExecutionContext) -> dict[str, str] | None:
        """Child-process environment overrides.

        Adapters that need a credential must pass it through the environment
        rather than argv so it never reaches audit records or evidence.
        """

        return None

    def _capture_raw(self, output: AdapterOutput, result: Any) -> None:
        if self.retain_raw_output:
            output.raw_stdout = result.stdout
            output.raw_stderr = result.stderr
            return
        if result.stdout or result.stderr:
            output.raw_stdout = (
                "[raw output withheld by adapter policy: it may contain recovered secrets "
                "or source excerpts]"
            )
            output.raw_stderr = ""
        else:
            output.raw_stdout = ""
            output.raw_stderr = ""

    async def validate_execution(self, ctx: ExecutionContext) -> None:
        """Enforce scope checks on path or host overrides supplied via params."""

        for param_name, kind_hint in self.scoped_path_params:
            raw_val = ctx.params.get(param_name)
            if raw_val is None:
                continue
            values = raw_val if isinstance(raw_val, (list, tuple)) else [raw_val]
            for item in values:
                raw_str = str(item).strip()
                if not raw_str:
                    continue
                reject_unc_path(raw_str)
                if ctx.scope is not None:
                    await ctx.scope.assert_allowed(
                        ctx.engagement.id,
                        raw_str,
                        ctx.operation,
                        network=False,
                        resolve=False,
                        kind_hint=kind_hint,
                    )
                else:
                    entries = ctx.engagement.authorized_targets.get(kind_hint, [])
                    if entries:

                        def _resolve_candidate(raw_value: str = raw_str) -> str:
                            return str(Path(raw_value).expanduser().resolve(strict=False))

                        candidate = await asyncio.to_thread(_resolve_candidate)
                        if kind_hint == "path":
                            target_path = Path(os.path.normcase(candidate))
                            if not any(
                                target_path == Path(os.path.normcase(entry))
                                or Path(os.path.normcase(entry)) in target_path.parents
                                for entry in entries
                            ):
                                raise ScopeDeniedError(
                                    f"parameter '{param_name}' path is outside authorized scope"
                                )
                        elif os.path.normcase(candidate) not in {os.path.normcase(e) for e in entries}:
                            raise ScopeDeniedError(
                                f"parameter '{param_name}' target is outside authorized scope"
                            )

        for param_name in self.scoped_host_params:
            raw_host = ctx.params.get(param_name)
            if raw_host is None:
                continue
            raw_str = str(raw_host).strip()
            if not raw_str:
                continue
            if any(ch in raw_str for ch in ("\r", "\n", "\x00")) or raw_str.startswith("-"):
                raise InputValidationError(f"{param_name} has invalid host format")
            host_candidate = raw_str
            if "://" in raw_str:
                parts = urlsplit(raw_str)
                if not parts.hostname:
                    raise InputValidationError(f"{param_name} must include a valid host")
                host_candidate = parts.hostname
            elif raw_str.startswith("[") and "]" in raw_str:
                host_candidate = raw_str[1 : raw_str.index("]")]
            elif raw_str.count(":") == 1:
                host_candidate = raw_str.split(":", 1)[0]
            if ctx.scope is not None:
                await ctx.scope.assert_allowed(
                    ctx.engagement.id,
                    host_candidate,
                    ctx.operation,
                    network=True,
                    resolve=True,
                )

    def build_stdin(self, ctx: ExecutionContext) -> str | None:
        return ctx.normalized_target if self.stdin_from_target else None

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        await self.validate_execution(ctx)
        if not self.binary_path:
            self.binary_path = self.resolve_binary()
        if not self.binary_path:
            raise ToolNotReadyError(f"{self.spec.name} is not installed ({self.spec.binary})")
        argv = self.build_argv(ctx)
        if not argv:
            raise ExecutionError("adapter produced an empty command")
        result = await self.runner.run(
            argv,
            job_id=ctx.scan_id,
            timeout=ctx.timeout_seconds,
            cwd=ctx.workdir,
            env=self.build_env(ctx),
            max_output_bytes=self.settings.max_output_bytes,
            input_text=self.build_stdin(ctx),
        )
        output = self.parse(ctx, result)
        self._capture_raw(output, result)
        output.return_code = result.returncode
        output.command = argv
        if result.truncated:
            output.errors.append("tool output was truncated at the configured limit")
        if result.returncode not in self.success_return_codes and not output.errors:
            output.errors.append(f"{self.spec.name} exited with code {result.returncode}")
        return output

    def read_artifact(self, ctx: ExecutionContext, filename: str, *, description: str = "") -> Any:
        from wirefox.integrations.base import Artifact

        path = (ctx.workdir / filename).resolve()
        if ctx.workdir.resolve() not in path.parents:
            raise ExecutionError("adapter attempted to read outside its work directory")
        if not path.exists() or not path.is_file():
            return None
        if path.stat().st_size > 256 * 1024 * 1024:
            raise ExecutionError(f"artifact too large: {filename}")
        return Artifact(filename=filename, data=path.read_bytes(), description=description)

    def workdir_artifacts(self, ctx: ExecutionContext, *, pattern: str = "*", description: str = "") -> list[Any]:
        from wirefox.integrations.base import Artifact

        artifacts: list[Artifact] = []
        for path in sorted(ctx.workdir.glob(pattern)):
            if not path.is_file() or path.stat().st_size > 256 * 1024 * 1024:
                continue
            artifacts.append(
                Artifact(filename=path.name, data=path.read_bytes(), description=description or path.name)
            )
        return artifacts


class MultiStepCLIAdapter(CLIAdapter):
    """CLI adapter that runs a deterministic sequence of commands.

    CodeQL is the first user: database creation and analysis are separate
    invocations and both must succeed before the report is parsed. Secrets are
    still passed only through ``build_env``.
    """

    success_return_codes: tuple[int, ...] = (0,)

    def build_commands(self, ctx: ExecutionContext) -> list[list[str]]:
        raise NotImplementedError

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        await self.validate_execution(ctx)
        if not self.binary_path:
            self.binary_path = self.resolve_binary()
        if not self.binary_path:
            raise ToolNotReadyError(f"{self.spec.name} is not installed ({self.spec.binary})")
        commands = self.build_commands(ctx)
        if not commands or any(not command for command in commands):
            raise ExecutionError("adapter produced an empty command sequence")
        env = self.build_env(ctx)
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        truncated = False
        last_result: Any = None
        for index, argv in enumerate(commands, start=1):
            result = await self.runner.run(
                argv,
                job_id=f"{ctx.scan_id}:step{index}",
                timeout=ctx.timeout_seconds,
                cwd=ctx.workdir,
                env=env,
                max_output_bytes=self.settings.max_output_bytes,
            )
            stdout_parts.append(result.stdout)
            stderr_parts.append(result.stderr)
            truncated = truncated or bool(result.truncated)
            last_result = result
            if result.returncode not in self.success_return_codes:
                output = AdapterOutput(
                    errors=[
                        f"{self.spec.name} step {index} exited with code {result.returncode}: "
                        f"{(result.stderr or result.stdout).strip()[:500]}"
                    ]
                )
                combined = SimpleNamespace(
                    stdout="\n".join(stdout_parts), stderr="\n".join(stderr_parts)
                )
                self._capture_raw(output, combined)
                output.return_code = result.returncode
                output.command = argv
                return output
        assert last_result is not None
        output = self.parse(ctx, last_result)
        combined = SimpleNamespace(stdout="\n".join(stdout_parts), stderr="\n".join(stderr_parts))
        self._capture_raw(output, combined)
        output.return_code = last_result.returncode
        output.command = commands[-1]
        output.metadata.setdefault("steps", len(commands))
        if truncated:
            output.errors.append("tool output was truncated at the configured limit")
        return output


class HttpAdapter(BaseAdapter):
    """API adapter with explicit credential validation."""

    spec: ToolSpec

    async def initialize(self) -> None:
        self._last_health: dict[str, Any] = {}
        if self.http is None:
            self.http = HttpClient(self.settings)

    async def cleanup(self) -> None:
        return None

    def credential(self, field_name: str) -> str | None:
        value = self.settings.secret_value(field_name)
        return value

    def require_credentials(self) -> None:
        missing = [name for name in self.spec.credentials if not self.settings.secret_value(name)]
        if missing:
            raise ConfigurationError(
                f"{self.spec.name} requires credentials: {', '.join(missing)}",
                details={"missing_credentials": missing},
            )

    def _credential_summary(self) -> dict[str, Any]:
        missing = [name for name in self.spec.credentials if not self.settings.secret_value(name)]
        configured_fields = [name for name in self.spec.credentials if self.settings.secret_value(name)]
        return {
            "configured": not missing,
            "missing_credentials": missing,
            "configured_credential_fields": configured_fields,
            "secrets_exposed": False,
        }

    async def validate_configuration(self) -> list[str]:
        return [f"missing credential: {name}" for name in self.spec.credentials if not self.settings.secret_value(name)]

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        missing = await self.validate_configuration()
        summary = self._credential_summary()
        if missing:
            self._last_health = {**summary, "configured": False, "health_ok": False}
            return False, "; ".join(missing), None
        self._last_health = {**summary, "configured": True, "health_ok": True}
        if not deep:
            return True, "credentials configured (no network call)", None
        return True, "configuration valid; adapter-specific health not implemented", None

    def health_details(self) -> dict[str, Any]:
        base = self._credential_summary()
        last = getattr(self, "_last_health", None)
        if isinstance(last, dict):
            base.update(last)
        return base

    async def get_json(self, url: str, **kwargs: Any) -> Any:
        if self.http is None:
            self.http = HttpClient(self.settings)
        return await self.http.get_json(url, **kwargs)

    async def post_json(self, url: str, **kwargs: Any) -> Any:
        if self.http is None:
            self.http = HttpClient(self.settings)
        return await self.http.post_json(url, **kwargs)

    @staticmethod
    def validate_service_url(url: str, label: str) -> list[str]:
        return validate_service_url(url, label)

    async def paginate_pages(
        self,
        fetch_page: Callable[[int], Any],
        *,
        max_pages: int = 5,
    ) -> list[Any]:
        """Collect bounded pages from an async page-fetching callback."""

        pages: list[Any] = []
        for page in range(1, max(1, min(max_pages, 50)) + 1):
            payload = await fetch_page(page)
            if not payload:
                break
            pages.append(payload)
        return pages

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        raise NotImplementedError
