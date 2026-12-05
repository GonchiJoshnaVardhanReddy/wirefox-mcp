"""Base classes for CLI and HTTP API integrations."""

from __future__ import annotations

import shutil
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import ConfigurationError, ExecutionError, ToolNotReadyError
from wirefox.integrations.base import AdapterOutput, BaseAdapter, ToolSpec
from wirefox.integrations.http import HttpClient


class CLIAdapter(BaseAdapter):
    spec: ToolSpec
    stdin_from_target = False

    def __init__(
        self,
        settings: Any,
        runner: Any = None,
        http: Any = None,
        mcp_clients: Any = None,
    ) -> None:
        super().__init__(settings, runner, http, mcp_clients)
        self.binary_path: str | None = shutil.which(self.spec.binary or "") if self.spec.binary else None

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        raise NotImplementedError

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        raise NotImplementedError

    async def validate_configuration(self) -> list[str]:
        if self.spec.binary and not shutil.which(self.spec.binary):
            return [f"binary not found on PATH: {self.spec.binary}"]
        return []

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        self.binary_path = shutil.which(self.spec.binary or "") if self.spec.binary else None
        if not self.binary_path:
            return False, f"binary not found on PATH: {self.spec.binary}", None
        if not deep:
            return True, "binary present", None
        if not self.spec.version_args:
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
        if result.returncode not in (0, 1):
            return False, f"version check returned {result.returncode}", version
        return True, "version check passed", version

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        if not self.binary_path:
            self.binary_path = shutil.which(self.spec.binary or "")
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
            max_output_bytes=self.settings.max_output_bytes,
            input_text=ctx.normalized_target if self.stdin_from_target else None,
        )
        output = self.parse(ctx, result)
        output.raw_stdout = result.stdout
        output.raw_stderr = result.stderr
        output.return_code = result.returncode
        output.command = argv
        if result.truncated:
            output.errors.append("tool output was truncated at the configured limit")
        if result.returncode not in (0, 1) and not output.errors:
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

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        raise NotImplementedError
