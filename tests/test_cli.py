"""Operator CLI: version, redacted configuration and engagement creation."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from wirefox.cli import app
from wirefox.core.config import reset_settings_cache


def test_version() -> None:
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert "WireFox MCP" in result.stdout


def test_config_redacts_secrets(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("WIREFOX_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("WIREFOX_DATABASE_URL", f"sqlite+aiosqlite:///{(tmp_path / 'db.sqlite').as_posix()}")
    monkeypatch.setenv("WIREFOX_SHODAN_API_KEY", "super-secret-value")
    reset_settings_cache()
    try:
        result = CliRunner().invoke(app, ["config"])
        assert result.exit_code == 0
        assert "super-secret-value" not in result.stdout
        assert "***" in result.stdout
    finally:
        reset_settings_cache()


def test_engagement_create_and_list(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("WIREFOX_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("WIREFOX_DATABASE_URL", f"sqlite+aiosqlite:///{(tmp_path / 'db.sqlite').as_posix()}")
    reset_settings_cache()
    runner = CliRunner()
    try:
        created = runner.invoke(
            app,
            [
                "engagement",
                "create",
                "--org",
                "CLI Test Corp",
                "--domain",
                "cli.example",
                "--days",
                "2",
            ],
        )
        assert created.exit_code == 0, created.stdout
        assert "eng_" in created.stdout
        assert "cli.example" in created.stdout

        listed = runner.invoke(app, ["engagement", "list"])
        assert listed.exit_code == 0, listed.stdout
        assert "CLI Test Corp" in listed.stdout
    finally:
        reset_settings_cache()
