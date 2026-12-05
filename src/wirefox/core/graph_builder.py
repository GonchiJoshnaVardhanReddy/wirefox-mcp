"""Convert normalized observations into attributed graph entities."""

from __future__ import annotations

from urllib.parse import urlsplit

from wirefox.schemas.assets import Asset, AssetRelation, AssetType, RelationType
from wirefox.schemas.common import Finding, NormalizedResult, ResultItem
from wirefox.schemas.scopes import Engagement


def _asset(
    key: str, asset_type: AssetType, name: str, source: str, *, attributes: dict | None = None
) -> Asset:
    return Asset(
        key=key,
        type=asset_type,
        name=name,
        attributes=attributes or {},
        sources=[source],
    )


def _edge(
    source: str, target: str, rel: RelationType, source_name: str, *, attributes: dict | None = None
) -> AssetRelation:
    return AssetRelation(
        source_key=source,
        target_key=target,
        type=rel,
        sources=[source_name],
        attributes=attributes or {},
    )


def build_graph(engagement: Engagement, result: NormalizedResult) -> tuple[list[Asset], list[AssetRelation]]:
    """Build nodes/edges without merging unrelated organizations or co-hosted assets.

    Keys are engagement-scoped by the store, so an IP shared by two engagements
    never merges their ownership.
    """
    assets: dict[str, Asset] = {}
    edges: dict[tuple[str, str, str], AssetRelation] = {}

    org_key = f"org:{engagement.id}"
    assets[org_key] = _asset(org_key, AssetType.ORGANIZATION, engagement.organization, "engagement")

    root_domain = None
    if engagement.domains:
        root_domain = f"domain:{engagement.domains[0]}"
        assets[root_domain] = _asset(root_domain, AssetType.DOMAIN, engagement.domains[0], "engagement")
        edges[(org_key, root_domain, RelationType.OWNS.value)] = _edge(
            org_key, root_domain, RelationType.OWNS, "engagement"
        )

    def add(asset: Asset) -> None:
        existing = assets.get(asset.key)
        if existing:
            existing.sources = sorted(set(existing.sources) | set(asset.sources))
            existing.attributes.update(asset.attributes)
        else:
            assets[asset.key] = asset

    def link(rel: AssetRelation) -> None:
        edges[(rel.source_key, rel.target_key, rel.type.value)] = rel

    for item in result.results:
        _consume_item(item, result.tool, add, link, root_domain)

    for finding in result.findings:
        _consume_finding(finding, result.tool, add, link, org_key)

    return list(assets.values()), list(edges.values())


def _consume_item(item: ResultItem, tool: str, add, link, root_domain: str | None) -> None:
    value = item.value
    source = item.source or tool
    if item.type in {"subdomain", "domain"}:
        key = f"domain:{value.lower().rstrip('.')}"
        add(_asset(key, AssetType.SUBDOMAIN if item.type == "subdomain" else AssetType.DOMAIN, value, source))
        if root_domain and key != root_domain and value.endswith(root_domain.split(":", 1)[1]):
            link(_edge(root_domain, key, RelationType.CONTAINS, source))
    elif item.type == "ip":
        key = f"ip:{value}"
        add(_asset(key, AssetType.IP_ADDRESS, value, source))
        for related in item.attributes.get("resolved_from", []) or []:
            link(_edge(f"domain:{related}", key, RelationType.RESOLVES_TO, source))
    elif item.type == "port":
        host = item.attributes.get("host") or item.attributes.get("ip")
        port = item.attributes.get("port")
        if host and port:
            port_key = f"port:{host}:{port}"
            add(_asset(port_key, AssetType.PORT, f"{host}:{port}", source, attributes={"port": port}))
            link(_edge(f"ip:{host}", port_key, RelationType.EXPOSES, source))
    elif item.type == "service":
        host = item.attributes.get("host")
        port = item.attributes.get("port")
        if host and port:
            service_key = f"service:{host}:{port}:{item.attributes.get('name', 'unknown')}"
            add(
                _asset(
                    service_key,
                    AssetType.SERVICE,
                    f"{item.attributes.get('name', 'unknown')} on {host}:{port}",
                    source,
                    attributes={"product": item.attributes.get("product"), "version": item.attributes.get("version")},
                )
            )
            link(_edge(f"port:{host}:{port}", service_key, RelationType.HOSTS, source))
    elif item.type in {"url", "web_application"}:
        parts = urlsplit(value)
        key = f"webapp:{parts.scheme}://{parts.netloc}"
        add(_asset(key, AssetType.WEB_APPLICATION, f"{parts.scheme}://{parts.netloc}", source))
        if parts.hostname:
            link(_edge(f"domain:{parts.hostname}", key, RelationType.HOSTS, source))
    elif item.type == "endpoint":
        parts = urlsplit(value)
        key = f"endpoint:{value}"
        add(_asset(key, AssetType.ENDPOINT, value, source))
        if parts.hostname:
            link(_edge(f"webapp:{parts.scheme}://{parts.netloc}", key, RelationType.CONTAINS, source))
    elif item.type == "technology":
        key = f"tech:{value.lower()}"
        add(_asset(key, AssetType.TECHNOLOGY, value, source))
        target = item.attributes.get("url")
        if target:
            parts = urlsplit(target)
            link(_edge(f"webapp:{parts.scheme}://{parts.netloc}", key, RelationType.USES, source))
    elif item.type == "certificate":
        fingerprint = item.attributes.get("fingerprint_sha256") or value
        key = f"cert:{fingerprint}"
        add(_asset(key, AssetType.CERTIFICATE, value, source, attributes=item.attributes))
        for domain in item.attributes.get("names", []) or []:
            link(_edge(key, f"domain:{domain}", RelationType.ISSUED_FOR, source))
    elif item.type == "dns_record":
        record_type = item.attributes.get("record_type", "UNKNOWN")
        key = f"dns:{record_type}:{value}"
        add(_asset(key, AssetType.DNS_RECORD, value, source, attributes=item.attributes))
        owner = item.attributes.get("name")
        if owner:
            link(_edge(f"domain:{owner}", key, RelationType.CONTAINS, source))
    elif item.type == "cve":
        key = f"cve:{value.upper()}"
        add(_asset(key, AssetType.CVE, value.upper(), source))
    elif item.type == "cloud_resource":
        key = f"cloud:{item.attributes.get('provider', 'unknown')}:{value}"
        add(_asset(key, AssetType.CLOUD_RESOURCE, value, source, attributes=item.attributes))
        account_id = item.attributes.get("account") or item.attributes.get("tenant")
        if account_id:
            acc_key = f"cloud_account:{account_id}"
            add(_asset(acc_key, AssetType.CLOUD_ACCOUNT, str(account_id), source))
            link(_edge(acc_key, key, RelationType.CONTAINS, source))
    elif item.type in {"cloud_account", "cloud_tenant"}:
        key = f"cloud_account:{value}"
        add(_asset(key, AssetType.CLOUD_ACCOUNT, value, source, attributes=item.attributes))
    elif item.type == "container":
        key = f"container:{value}"
        add(_asset(key, AssetType.CONTAINER, value, source, attributes=item.attributes))
    elif item.type == "repository":
        key = f"repo:{value}"
        add(_asset(key, AssetType.REPOSITORY, value, source, attributes=item.attributes))
    elif item.type in {"package", "dependency", "sbom_package"}:
        asset_type = AssetType.SBOM_PACKAGE if item.type == "sbom_package" else AssetType.DEPENDENCY
        key = f"pkg:{value}"
        add(_asset(key, asset_type, value, source, attributes=item.attributes))
        parent = item.attributes.get("target") or item.attributes.get("container") or item.attributes.get("repository")
        if parent:
            parent_str = str(parent)
            if item.attributes.get("container"):
                parent_key = f"container:{parent_str}"
                add(_asset(parent_key, AssetType.CONTAINER, parent_str, source))
                link(_edge(parent_key, key, RelationType.HAS_PACKAGE, source))
            elif item.attributes.get("repository"):
                parent_key = f"repo:{parent_str}"
                add(_asset(parent_key, AssetType.REPOSITORY, parent_str, source))
                link(_edge(parent_key, key, RelationType.DEPENDS_ON, source))
    elif item.type == "api":
        key = f"api:{value}"
        add(_asset(key, AssetType.API, value, source, attributes=item.attributes))
        parts = urlsplit(value)
        if parts.scheme and parts.netloc:
            webapp_key = f"webapp:{parts.scheme}://{parts.netloc}"
            add(_asset(webapp_key, AssetType.WEB_APPLICATION, f"{parts.scheme}://{parts.netloc}", source))
            link(_edge(webapp_key, key, RelationType.EXPOSES_API, source))
    elif item.type == "ad_domain":
        key = f"ad_domain:{value.lower()}"
        add(_asset(key, AssetType.AD_DOMAIN, value.lower(), source, attributes=item.attributes))
    elif item.type == "ad_account":
        key = f"ad_account:{value.lower()}"
        add(_asset(key, AssetType.AD_ACCOUNT, value, source, attributes=item.attributes))
        domain_name = item.attributes.get("ad_domain")
        if domain_name:
            dom_key = f"ad_domain:{str(domain_name).lower()}"
            add(_asset(dom_key, AssetType.AD_DOMAIN, str(domain_name).lower(), source))
            link(_edge(dom_key, key, RelationType.CONTAINS, source))
        for group in item.attributes.get("member_of") or []:
            grp_key = f"ad_group:{str(group).lower()}"
            add(_asset(grp_key, AssetType.AD_GROUP, str(group), source))
            link(_edge(key, grp_key, RelationType.MEMBER_OF, source))
    elif item.type == "ad_group":
        key = f"ad_group:{value.lower()}"
        add(_asset(key, AssetType.AD_GROUP, value, source, attributes=item.attributes))
        domain_name = item.attributes.get("ad_domain")
        if domain_name:
            dom_key = f"ad_domain:{str(domain_name).lower()}"
            add(_asset(dom_key, AssetType.AD_DOMAIN, str(domain_name).lower(), source))
            link(_edge(dom_key, key, RelationType.CONTAINS, source))
    elif item.type == "ad_computer":
        key = f"ad_computer:{value.lower()}"
        add(_asset(key, AssetType.AD_COMPUTER, value, source, attributes=item.attributes))
        domain_name = item.attributes.get("ad_domain")
        if domain_name:
            dom_key = f"ad_domain:{str(domain_name).lower()}"
            add(_asset(dom_key, AssetType.AD_DOMAIN, str(domain_name).lower(), source))
            link(_edge(dom_key, key, RelationType.CONTAINS, source))
    elif item.type == "mobile_app":
        key = f"mobile:{value}"
        add(_asset(key, AssetType.MOBILE_APPLICATION, value, source, attributes=item.attributes))
    elif item.type == "interface":
        key = f"iface:{value}"
        add(_asset(key, AssetType.NETWORK_INTERFACE, value, source, attributes=item.attributes))
    elif item.type == "pcap_reference":
        key = f"pcap:{value}"
        add(_asset(key, AssetType.PCAP_CAPTURE, value, source, attributes=item.attributes))


def _consume_finding(finding: Finding, tool: str, add, link, org_key: str) -> None:
    key = f"finding:{finding.id}"
    add(
        _asset(
            key,
            AssetType.FINDING,
            finding.title,
            finding.source or tool,
            attributes={"severity": finding.severity.value, "fingerprint": finding.fingerprint},
        )
    )
    if finding.endpoint:
        endpoint_key = f"endpoint:{finding.endpoint}"
        add(_asset(endpoint_key, AssetType.ENDPOINT, finding.endpoint, finding.source or tool))
        link(_edge(endpoint_key, key, RelationType.HAS_VULNERABILITY, finding.source or tool))
    else:
        link(_edge(org_key, key, RelationType.HAS_VULNERABILITY, tool))
    for cve in finding.cve_ids:
        cve_key = f"cve:{cve.upper()}"
        add(_asset(cve_key, AssetType.CVE, cve.upper(), finding.source or tool))
        link(_edge(key, cve_key, RelationType.AFFECTED_BY, finding.source or tool))
    for evidence_id in finding.evidence_ids:
        evidence_key = f"evidence:{evidence_id}"
        add(_asset(evidence_key, AssetType.EVIDENCE, evidence_id, finding.source or tool))
        link(_edge(key, evidence_key, RelationType.VERIFIED_BY, finding.source or tool))
