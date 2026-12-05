"""Typed errors that map cleanly onto MCP tool responses."""

from __future__ import annotations

from typing import Any


class WireFoxError(Exception):
    code = "WIREFOX_ERROR"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": self.message, "details": self.details}


class ScopeDeniedError(WireFoxError):
    code = "SCOPE_DENIED"


class ApprovalRequiredError(WireFoxError):
    code = "APPROVAL_REQUIRED"


class ApprovalInvalidError(WireFoxError):
    code = "APPROVAL_INVALID"


class ToolNotReadyError(WireFoxError):
    code = "TOOL_NOT_READY"


class ConfigurationError(WireFoxError):
    code = "CONFIGURATION_ERROR"


class ExecutionError(WireFoxError):
    code = "EXECUTION_ERROR"


class ExecutionTimeoutError(ExecutionError):
    code = "EXECUTION_TIMEOUT"


class McpClientError(ExecutionError):
    code = "MCP_CLIENT_ERROR"


class McpTimeoutError(ExecutionTimeoutError):
    code = "MCP_TIMEOUT"


class InputValidationError(WireFoxError):
    code = "INPUT_VALIDATION_ERROR"


class EmergencyStopError(WireFoxError):
    code = "EMERGENCY_STOP_ACTIVE"


class NotFoundError(WireFoxError):
    code = "NOT_FOUND"


class UnsupportedOperationError(WireFoxError):
    code = "UNSUPPORTED_OPERATION"
