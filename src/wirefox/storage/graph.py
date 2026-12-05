"""Neo4j asset graph with a graceful SQL-backed fallback."""

from __future__ import annotations

import json
from typing import Any

from neo4j import AsyncDriver, AsyncGraphDatabase

from wirefox.core.config import Settings
from wirefox.core.errors import ConfigurationError
from wirefox.schemas.assets import Asset, AssetRelation, AssetType, RelationType
from wirefox.utils.logging import get_logger

log = get_logger(__name__)

_ALLOWED_LABELS = {item.value for item in AssetType}
_ALLOWED_RELATIONSHIPS = {item.value for item in RelationType}


class GraphService:
    """Primary graph is Neo4j; SQLite/PostgreSQL always keeps a durable copy."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.driver: AsyncDriver | None = None
        self._connected = False
        self._last_error: str | None = None

    @property
    def enabled(self) -> bool:
        return bool(self.settings.neo4j_uri)

    async def initialize(self) -> None:
        if not self.enabled:
            return
        try:
            self.driver = AsyncGraphDatabase.driver(
                self.settings.neo4j_uri,
                auth=(self.settings.neo4j_username, self.settings.neo4j_password.get_secret_value()),
            )
            await self.driver.verify_connectivity()
            await self._ensure_schema()
            self._connected = True
            self._last_error = None
            log.info("neo4j_connected", extra={"uri": self.settings.neo4j_uri})
        except Exception as exc:  # pragma: no cover - depends on external service
            self._connected = False
            self._last_error = str(exc)
            log.warning("neo4j_unavailable", extra={"error": str(exc)})
            if self.driver:
                await self.driver.close()
                self.driver = None

    async def _ensure_schema(self) -> None:
        assert self.driver is not None
        async with self.driver.session(database=self.settings.neo4j_database) as session:
            await session.run(
                "CREATE CONSTRAINT wirefox_asset_unique IF NOT EXISTS "
                "FOR (a:Asset) REQUIRE (a.engagement_id, a.key) IS UNIQUE"
            )
            await session.run(
                "CREATE INDEX wirefox_asset_engagement IF NOT EXISTS FOR (a:Asset) ON (a.engagement_id)"
            )

    async def close(self) -> None:
        if self.driver:
            await self.driver.close()
            self.driver = None
        self._connected = False

    async def health(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, "NEO4J_URI is not configured; graph operations use the SQL fallback"
        if not self.driver:
            await self.initialize()
        if not self.driver:
            return False, f"Neo4j unreachable: {self._last_error or 'unknown error'}"
        try:
            await self.driver.verify_connectivity()
            self._connected = True
            return True, "connected"
        except Exception as exc:  # pragma: no cover
            self._connected = False
            self._last_error = str(exc)
            return False, f"Neo4j health check failed: {exc}"

    async def upsert(self, engagement_id: str, assets: list[Asset], relations: list[AssetRelation]) -> bool:
        if not self.enabled or not self.driver or not self._connected:
            return False
        try:
            async with self.driver.session(database=self.settings.neo4j_database) as session:
                for asset in assets:
                    label = asset.type.value if asset.type.value in _ALLOWED_LABELS else "Asset"
                    await session.run(
                        f"MERGE (a:Asset:{label} {{engagement_id: $engagement_id, key: $key}}) "
                        "SET a.type = $type, a.name = $name, "
                        "a.attributes = $attributes, a.sources = $sources, "
                        "a.confidence = $confidence, "
                        "a.first_seen = CASE WHEN a.first_seen IS NULL THEN $first_seen ELSE a.first_seen END, "
                        "a.last_seen = $last_seen",
                        engagement_id=engagement_id,
                        key=asset.key,
                        type=asset.type.value,
                        name=asset.name,
                        attributes=json.dumps(asset.attributes or {}, default=str),
                        sources=asset.sources,
                        confidence=asset.confidence,
                        first_seen=asset.first_seen.isoformat(),
                        last_seen=asset.last_seen.isoformat(),
                    )
                for rel in relations:
                    rel_type = rel.type.value if rel.type.value in _ALLOWED_RELATIONSHIPS else "REFERENCES"
                    await session.run(
                        "MATCH (s:Asset {engagement_id: $engagement_id, key: $source_key}) "
                        "MATCH (t:Asset {engagement_id: $engagement_id, key: $target_key}) "
                        f"MERGE (s)-[r:{rel_type}]->(t) "
                        "SET r.confidence = $confidence, r.sources = $sources, r.attributes = $attributes, "
                        "r.last_seen = $last_seen",
                        engagement_id=engagement_id,
                        source_key=rel.source_key,
                        target_key=rel.target_key,
                        confidence=rel.confidence,
                        sources=rel.sources,
                        attributes=json.dumps(rel.attributes or {}, default=str),
                        last_seen=rel.last_seen.isoformat(),
                    )
            return True
        except Exception as exc:  # pragma: no cover
            self._last_error = str(exc)
            log.warning("neo4j_write_failed", extra={"error": str(exc)})
            return False

    async def attack_paths(self, engagement_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        if not self.enabled or not self.driver:
            raise ConfigurationError("Neo4j is required for attack-path queries")
        query = (
            "MATCH path = (start:Asset {engagement_id: $engagement_id})"
            "-[*1..4]->(finding:Finding {engagement_id: $engagement_id}) "
            "WHERE start.type IN ['Domain','Subdomain','IPAddress','WebApplication',"
            "'CloudAccount','ADDomain','Repository','Container','MobileApplication'] "
            "RETURN [n IN nodes(path) | {key: n.key, type: n.type, name: n.name}] AS nodes, "
            "[r IN relationships(path) | type(r)] AS relationships "
            "LIMIT $limit"
        )
        async with self.driver.session(database=self.settings.neo4j_database) as session:
            result = await session.run(query, engagement_id=engagement_id, limit=limit)
            return [record.data() async for record in result]

    async def topology(self, engagement_id: str) -> dict[str, Any]:
        if not self.enabled or not self.driver:
            raise ConfigurationError("Neo4j is required for topology queries")
        query = (
            "MATCH (a:Asset {engagement_id: $engagement_id}) "
            "WHERE a.type IN ['Domain','Subdomain','IPAddress','Port','Service','WebApplication',"
            "'API','Repository','Dependency','SBOMPackage','Container','CloudAccount','CloudResource',"
            "'ADDomain','ADAccount','ADGroup','ADComputer','MobileApplication','NetworkInterface','PCAPCapture'] "
            "OPTIONAL MATCH (a)-[r]->(b:Asset {engagement_id: $engagement_id}) "
            "WHERE b.type IN ['Domain','Subdomain','IPAddress','Port','Service','WebApplication',"
            "'API','Repository','Dependency','SBOMPackage','Container','CloudAccount','CloudResource',"
            "'ADDomain','ADAccount','ADGroup','ADComputer','MobileApplication','NetworkInterface','PCAPCapture'] "
            "RETURN collect(DISTINCT {key:a.key, type:a.type, name:a.name}) AS nodes, "
            "collect(DISTINCT CASE WHEN b IS NULL THEN null ELSE "
            "{source:a.key, target:b.key, type:type(r)} END) AS edges"
        )
        async with self.driver.session(database=self.settings.neo4j_database) as session:
            record = await (await session.run(query, engagement_id=engagement_id)).single()
        data = record.data() if record else {"nodes": [], "edges": []}
        data["edges"] = [edge for edge in data.get("edges", []) if edge]
        return data

    async def relationships(self, engagement_id: str, *, asset_key: str | None = None) -> list[dict[str, Any]]:
        if not self.enabled or not self.driver:
            raise ConfigurationError("Neo4j is required for relationship queries")
        query = (
            "MATCH (s:Asset {engagement_id: $engagement_id})-[r]->(t:Asset {engagement_id: $engagement_id}) "
            "WHERE $asset_key IS NULL OR s.key = $asset_key OR t.key = $asset_key "
            "RETURN s.key AS source, t.key AS target, type(r) AS relationship, "
            "r.confidence AS confidence, r.sources AS sources LIMIT 500"
        )
        async with self.driver.session(database=self.settings.neo4j_database) as session:
            result = await session.run(query, engagement_id=engagement_id, asset_key=asset_key)
            return [record.data() async for record in result]
