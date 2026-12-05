"""Asset-graph entities and typed relationships."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AssetType(StrEnum):
    ORGANIZATION = "Organization"
    DOMAIN = "Domain"
    SUBDOMAIN = "Subdomain"
    IP_ADDRESS = "IPAddress"
    ASN = "ASN"
    DNS_RECORD = "DNSRecord"
    CERTIFICATE = "Certificate"
    PORT = "Port"
    SERVICE = "Service"
    WEB_APPLICATION = "WebApplication"
    ENDPOINT = "Endpoint"
    TECHNOLOGY = "Technology"
    API = "API"
    REPOSITORY = "Repository"
    DEPENDENCY = "Dependency"
    SBOM_PACKAGE = "SBOMPackage"
    CLOUD_ACCOUNT = "CloudAccount"
    CLOUD_RESOURCE = "CloudResource"
    CONTAINER = "Container"
    AD_DOMAIN = "ADDomain"
    AD_ACCOUNT = "ADAccount"
    AD_GROUP = "ADGroup"
    AD_COMPUTER = "ADComputer"
    MOBILE_APPLICATION = "MobileApplication"
    NETWORK_INTERFACE = "NetworkInterface"
    PCAP_CAPTURE = "PCAPCapture"
    VULNERABILITY = "Vulnerability"
    CVE = "CVE"
    FINDING = "Finding"
    EVIDENCE = "Evidence"


class RelationType(StrEnum):
    OWNS = "OWNS"
    RESOLVES_TO = "RESOLVES_TO"
    HOSTS = "HOSTS"
    EXPOSES = "EXPOSES"
    EXPOSES_API = "EXPOSES_API"
    USES = "USES"
    ISSUED_FOR = "ISSUED_FOR"
    REFERENCES = "REFERENCES"
    CONTAINS = "CONTAINS"
    DEPENDS_ON = "DEPENDS_ON"
    HAS_PACKAGE = "HAS_PACKAGE"
    RUNS_ON = "RUNS_ON"
    MEMBER_OF = "MEMBER_OF"
    AUTHENTICATES_TO = "AUTHENTICATES_TO"
    ADMIN_TO = "ADMIN_TO"
    COMMUNICATES_WITH = "COMMUNICATES_WITH"
    DEPLOYED_IN = "DEPLOYED_IN"
    DERIVED_FROM = "DERIVED_FROM"
    HAS_VULNERABILITY = "HAS_VULNERABILITY"
    VERIFIED_BY = "VERIFIED_BY"
    AFFECTED_BY = "AFFECTED_BY"


class Asset(BaseModel):
    key: str
    type: AssetType
    name: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    sources: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    first_seen: datetime = Field(default_factory=_utcnow)
    last_seen: datetime = Field(default_factory=_utcnow)


class AssetRelation(BaseModel):
    source_key: str
    target_key: str
    type: RelationType
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    sources: list[str] = Field(default_factory=list)
    attributes: dict[str, Any] = Field(default_factory=dict)
    first_seen: datetime = Field(default_factory=_utcnow)
    last_seen: datetime = Field(default_factory=_utcnow)


class GraphExport(BaseModel):
    format: Literal["json", "graphml"]
    generated_at: datetime = Field(default_factory=_utcnow)
    engagement_id: str
    nodes: list[Asset] = Field(default_factory=list)
    edges: list[AssetRelation] = Field(default_factory=list)
    content: str | None = None
