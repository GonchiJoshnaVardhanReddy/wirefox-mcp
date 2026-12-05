"""Execution context handed to adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wirefox.core.config import Settings
from wirefox.core.normalizer import make_finding, result_item
from wirefox.schemas.common import Finding, ResultItem
from wirefox.schemas.scopes import Engagement, ScopeDecision


@dataclass
class ExecutionContext:
    settings: Settings
    engagement: Engagement
    scope_decision: ScopeDecision
    tool: str
    operation: str
    target: str
    normalized_target: str
    params: dict[str, Any]
    scan_id: str
    workdir: Path
    runner: Any
    http: Any
    scope: Any = None
    session_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def timeout_seconds(self) -> int:
        requested = int(self.params.get("timeout_seconds") or self.settings.default_timeout_seconds)
        return max(5, min(requested, 86400))

    def item(self, result_type: str, value: str, source: str, **kwargs: Any) -> ResultItem:
        return result_item(result_type, value, source, **kwargs)

    def finding(self, *, title: str, severity: Any = "unknown", **kwargs: Any) -> Finding:
        kwargs.setdefault("target", self.normalized_target)
        return make_finding(
            engagement_id=self.engagement.id,
            tool=self.tool,
            title=title,
            severity=severity,
            **kwargs,
        )
