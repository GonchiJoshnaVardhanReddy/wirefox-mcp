"""Shared fixtures. Tests never touch external services or installed security tools."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from wirefox.core.config import Settings
from wirefox.core.engagement import create_engagement
from wirefox.schemas.scopes import Engagement
from wirefox.storage.db import SqlAlchemyStore


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test",
        data_dir=tmp_path / "data",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'wirefox.db').as_posix()}",
        log_json=False,
        tool_health_cache_seconds=5,
    )


@pytest.fixture
async def store(settings: Settings) -> AsyncIterator[SqlAlchemyStore]:
    store = SqlAlchemyStore(settings.database_url)
    await store.initialize()
    try:
        yield store
    finally:
        await store.close()


@pytest.fixture
async def engagement(store: SqlAlchemyStore) -> Engagement:
    return await create_engagement(
        store,
        organization="Acme Example",
        domains=["example.com"],
        excluded_domains=["secret.example.com"],
        expires_in_days=7,
        max_rps=50,
    )
