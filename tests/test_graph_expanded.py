"""Tests for expanded AssetType, RelationType and graph projection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from wirefox.core.graph_builder import build_graph
from wirefox.core.normalizer import build_result, result_item
from wirefox.schemas.assets import AssetType, RelationType
from wirefox.schemas.scopes import Engagement


def test_expanded_graph_builder_maps_supply_chain_ad_cloud_mobile_network() -> None:
    engagement = Engagement(
        id="eng_graph",
        organization="Graph Corp",
        domains=["example.com"],
        expires_at=datetime.now(UTC) + timedelta(days=7),
    )
    items = [
        result_item(
            "sbom_package",
            "pkg:pypi/requests@2.31.0",
            "syft",
            attributes={"container": "ghcr.io/acme/api:1.0"},
        ),
        result_item("api", "https://api.example.com/v1/users", "kiterunner"),
        result_item(
            "cloud_resource",
            "arn:aws:s3:::public-bucket",
            "prowler",
            attributes={"provider": "aws", "account": "aws:123456789012"},
        ),
        result_item(
            "ad_account",
            "alice@corp.local",
            "bloodhound_python",
            attributes={"ad_domain": "corp.local", "member_of": ["Domain Admins"]},
        ),
        result_item("mobile_app", "com.example.wallet", "adb"),
        result_item("interface", "eth0", "tshark"),
        result_item("pcap_reference", "/tmp/sample.pcap", "zeek"),
    ]
    result = build_result(
        tool="test",
        module="test",
        operation="op",
        target="example.com",
        scan_id="scan_graph",
        started_at=datetime.now(UTC),
        execution_mode="passive",
        scope_validated=True,
        items=items,
    )
    assets, relations = build_graph(engagement, result)
    asset_types = {asset.type for asset in assets}
    rel_types = {rel.type for rel in relations}

    assert AssetType.SBOM_PACKAGE in asset_types
    assert AssetType.CONTAINER in asset_types
    assert AssetType.API in asset_types
    assert AssetType.CLOUD_ACCOUNT in asset_types
    assert AssetType.CLOUD_RESOURCE in asset_types
    assert AssetType.AD_DOMAIN in asset_types
    assert AssetType.AD_ACCOUNT in asset_types
    assert AssetType.AD_GROUP in asset_types
    assert AssetType.MOBILE_APPLICATION in asset_types
    assert AssetType.NETWORK_INTERFACE in asset_types
    assert AssetType.PCAP_CAPTURE in asset_types

    assert RelationType.HAS_PACKAGE in rel_types
    assert RelationType.EXPOSES_API in rel_types
    assert RelationType.MEMBER_OF in rel_types
    assert RelationType.CONTAINS in rel_types
