"""Base classes for CLI and HTTP API integrations."""

from __future__ import annotations

import asyncio
import os
import shutil
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from wirefox.core.context import ExecutionContext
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
        self.binary_path: str | None = self.resolve_binary()

    def resolve_binary(self) -> str | None:
        return shutil.which(self.spec.binary or "") if self.spec.binary else None

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        raise NotImplementedError

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        raise NotImplementedError

    async def validate_configuration(self) -> list[str]:
        if self.spec.binary and not self.resolve_binary():
            return [f"binary not found on PATH: {self.spec.binary}"]
        return []

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        self.binary_path = self.resolve_binary()
        if self.spec.binary and not self.binary_path:
            return False, f"binary not found on PATH: {self.spec.binary}", None
        if not deep or not self.spec.version_args or self.runner is None or self.binary_path is None:
            return True, "binary present", None
        try:
            result = await self.runner.run(
                [self.binary_path, *self.spec.version_args],
                job_id=f"health:{self.spec.key}",
                timeout=10,
                max_output_bytes=64 * 1024,
            )
        except Exception as exc:
            return False, f"version check failed: {exc}", None
        first_line = (result.stdout or result.stderr).strip().splitlines()
        version = first_line[0][:200] if first_line else None
        if result.returncode not in self.success_return_codes:
            return False, f"version check returned {result.returncode}", version
        return True, "version check passed", version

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

    async def validate_configuration(self) -> list[str]:
        return [f"missing credential: {name}" for name in self.spec.credentials if not self.settings.secret_value(name)]

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        missing = await self.validate_configuration()
        if missing:
            return False, "; ".join(missing), None
        if not deep:
            return True, "credentials configured (no network call)", None
        return True, "configuration valid; adapter-specific health not implemented", None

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
