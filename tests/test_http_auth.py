"""Streamable HTTP refuses to start unauthenticated and rejects bad tokens."""

from __future__ import annotations

import pytest
from pydantic import SecretStr
from starlette.testclient import TestClient

from wirefox.core.config import Settings
from wirefox.core.errors import ConfigurationError
from wirefox.server.http import create_http_app


def test_http_requires_token_by_default(settings: Settings) -> None:
    with pytest.raises(ConfigurationError, match="AUTH_TOKEN"):
        create_http_app(settings)


def test_http_allows_explicit_insecure_mode(settings: Settings) -> None:
    insecure = settings.model_copy(update={"allow_insecure_http": True})
    app = create_http_app(insecure)
    assert app is not None


def test_http_rejects_missing_or_wrong_bearer(settings: Settings) -> None:
    secured = settings.model_copy(update={"mcp_http_auth_token": SecretStr("test-token")})
    app = create_http_app(secured)
    client = TestClient(app)
    missing = client.post("/mcp", json={})
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == "Bearer"
    wrong = client.post("/mcp", json={}, headers={"Authorization": "Bearer wrong"})
    assert wrong.status_code == 401
