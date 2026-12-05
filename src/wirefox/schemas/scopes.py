"""Engagement scope models and validation decisions."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ApprovalPolicy(StrEnum):
    MANUAL_FOR_INTRUSIVE = "manual_for_intrusive"
    MANUAL_FOR_ACTIVE = "manual_for_active"
    MANUAL_FOR_ALL = "manual_for_all"


class Engagement(BaseModel):
    id: str
    organization: str
    domains: list[str] = Field(default_factory=list)
    ip_ranges: list[str] = Field(default_factory=list)
    excluded_domains: list[str] = Field(default_factory=list)
    excluded_ip_ranges: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=list)
    disallowed_methods: list[str] = Field(default_factory=list)
    # Explicit per-class authorization for non-network targets: paths,
    # repositories, images, packages, clusters, devices, interfaces, PCAPs,
    # cloud accounts and AD domains. An empty list means "no restriction for
    # this class" unless WIREFOX_REQUIRE_EXPLICIT_TARGET_AUTHORIZATION is set.
    authorized_targets: dict[str, list[str]] = Field(default_factory=dict)
    max_concurrency: int = Field(default=2, ge=1, le=32)
    max_rps: float = Field(default=5.0, gt=0, le=1000)
    window_start: datetime | None = None
    window_end: datetime | None = None
    expires_at: datetime
    approval_policy: ApprovalPolicy = ApprovalPolicy.MANUAL_FOR_INTRUSIVE
    allow_private_ips: bool = False
    active: bool = True
    notes: str = ""
    created_at: datetime = Field(default_factory=_utcnow)

    @field_validator("domains", "excluded_domains")
    @classmethod
    def _clean_domains(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for value in values:
            item = value.strip().lower().rstrip(".")
            if not item:
                continue
            if "://" in item or "/" in item or "*" in item:
                raise ValueError(f"domain scope entries must be bare domains: {value!r}")
            cleaned.append(item)
        return sorted(set(cleaned))

    @field_validator("authorized_targets")
    @classmethod
    def _clean_authorized_targets(cls, values: dict[str, list[str]]) -> dict[str, list[str]]:
        cleaned: dict[str, list[str]] = {}
        for kind, entries in (values or {}).items():
            key = str(kind).strip().lower()
            if not key:
                continue
            items = [str(entry).strip() for entry in (entries or []) if str(entry).strip()]
            if items:
                cleaned[key] = sorted(set(items))
        return cleaned

    @model_validator(mode="after")
    def _check_window(self) -> Engagement:
        if self.window_start and self.window_end and self.window_start >= self.window_end:
            raise ValueError("window_start must precede window_end")
        return self


class ScopeDecision(BaseModel):
    allowed: bool
    reason: str
    engagement_id: str
    normalized_target: str
    target_kind: str
    matched_rule: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    checked_at: datetime = Field(default_factory=_utcnow)
    details: dict[str, Any] = Field(default_factory=dict)
