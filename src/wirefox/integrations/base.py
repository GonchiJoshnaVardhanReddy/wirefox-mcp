"""Consistent integration adapter interface and declarative tool metadata."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from wirefox.core.config import Settings
from wirefox.core.errors import UnsupportedOperationError
from wirefox.core.sanitization import redact_value
from wirefox.schemas.common import Finding, ResultItem, SafetyClass, ToolStatusReport, VerificationLevel


@dataclass(frozen=True)
class OperationSpec:
    name: str
    description: str
    method: str
    safety: SafetyClass
    result_types: tuple[str, ...] = ()
    network: bool = True
    requires_approval: bool = False
    timeout_seconds: int = 300
    target_kinds: tuple[str, ...] = ("domain", "url", "ip", "cidr")


DEFAULT_TARGET_KINDS = ("domain", "url", "ip", "cidr")


@dataclass(frozen=True)
class ToolSpec:
    key: str
    name: str
    module: str
    description: str
    execution: Literal["cli", "api", "library", "manual", "mcp"]
    safety: SafetyClass
    operations: dict[str, OperationSpec]
    binary: str | None = None
    binary_aliases: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("--version",)
    fallback_version_args: tuple[str, ...] = ()
    health_return_codes: tuple[int, ...] = (0,)
    compatibility_markers: tuple[str, ...] = ()
    incompatible_markers: tuple[str, ...] = ()
    required_binaries: tuple[str, ...] = ()
    credentials: tuple[str, ...] = ()
    install_hint: str | None = None
    docs_url: str | None = None
    license: str | None = None
    verification: VerificationLevel = "template"
    target_kinds: tuple[str, ...] = ("domain", "url", "ip", "cidr")
    os_support: tuple[str, ...] = ("linux", "macos", "windows")
    required_runtime: str | None = None
    known_limitations: str | None = None

    def __post_init__(self) -> None:
        if tuple(self.target_kinds) == DEFAULT_TARGET_KINDS:
            return
        adjusted: dict[str, OperationSpec] = {}
        for name, operation in self.operations.items():
            if operation.target_kinds == DEFAULT_TARGET_KINDS:
                adjusted[name] = replace(operation, target_kinds=self.target_kinds)
            else:
                adjusted[name] = operation
        object.__setattr__(self, "operations", adjusted)

    @property
    def capabilities(self) -> list[str]:
        return sorted(self.operations)


@dataclass
class Artifact:
    filename: str
    data: bytes
    description: str = ""


@dataclass
class AdapterOutput:
    items: list[ResultItem] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    raw_stdout: str = ""
    raw_stderr: str = ""
    artifacts: list[Artifact] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    return_code: int | None = None
    command: list[str] | None = None


class BaseAdapter(ABC):
    """Every integration implements this surface.

    `initialize`, `health_check`, `get_capabilities`, `validate_configuration`,
    `execute`, `normalize_result` and `cleanup` are deliberately separate so an
    adapter can be inspected without being executed.
    """

    spec: ToolSpec

    def __init__(
        self,
        settings: Settings,
        runner: Any = None,
        http: Any = None,
        mcp_clients: Any = None,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.http = http
        self.mcp_clients = mcp_clients

    @property
    def enabled(self) -> bool:
        """Whether the adapter is enabled by configuration. MCP adapters override this."""

        return True

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        """Return an audit/scan-safe view of execution parameters.

        The execution pipeline keeps the original parameters for approval
        fingerprinting and passes this redacted view to the scan record and
        audit trail. Adapters that handle raw protocol data must override it.
        """

        return redact_value(params)

    async def initialize(self) -> None:
        return None

    async def validate_configuration(self) -> list[str]:
        return []

    async def validate_dependencies(self) -> list[str]:
        return []

    def health_details(self) -> dict[str, Any]:
        return {}

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        return True, "adapter initialized", None

    async def get_capabilities(self) -> list[str]:
        return self.spec.capabilities

    @abstractmethod
    async def execute(self, ctx: Any) -> AdapterOutput:
        raise NotImplementedError

    async def normalize_result(self, ctx: Any, output: AdapterOutput) -> AdapterOutput:
        return output

    async def cleanup(self) -> None:
        return None

    def require_operation(self, operation: str) -> OperationSpec:
        spec = self.spec.operations.get(operation)
        if spec is None:
            raise UnsupportedOperationError(
                f"{self.spec.key} does not support operation {operation!r}",
                details={"supported": sorted(self.spec.operations)},
            )
        return spec

    def status(
        self,
        state: Any,
        *,
        reason: str = "",
        binary_path: str | None = None,
        version: str | None = None,
        missing_credentials: list[str] | None = None,
    ) -> ToolStatusReport:
        return ToolStatusReport(
            key=self.spec.key,
            name=self.spec.name,
            module=self.spec.module,
            execution=self.spec.execution,
            status=state,
            reason=reason,
            binary_path=binary_path,
            version=version,
            missing_credentials=missing_credentials or [],
            capabilities=self.spec.capabilities,
            safety=self.spec.safety,
            install_hint=self.spec.install_hint,
            docs_url=self.spec.docs_url,
            license=self.spec.license,
            verification=self.spec.verification,
            os_support=self.spec.os_support,
            required_runtime=self.spec.required_runtime,
            health_command=" ".join([self.spec.binary, *self.spec.version_args])
            if self.spec.binary and self.spec.version_args
            else None,
            known_limitations=self.spec.known_limitations,
        )
