"""Environment-driven configuration with validation and secret redaction."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

SECRET_FIELDS = (
    "shodan_api_key",
    "censys_api_secret",
    "virustotal_api_key",
    "urlscan_api_key",
    "securitytrails_api_key",
    "fofa_api_key",
    "zoomeye_api_key",
    "greynoise_api_key",
    "alienvault_otx_api_key",
    "github_token",
    "hibp_api_key",
    "vulners_api_key",
    "nvd_api_key",
    "neo4j_password",
    "mcp_http_auth_token",
    "defectdojo_api_key",
    "sonarqube_token",
    "mobsf_api_key",
    "zap_api_key",
    "burp_enterprise_api_key",
    "censys_api_id",
    "netbox_token",
    "dependency_track_api_key",
    "wappalyzer_api_key",
    "interactsh_token",
    "caido_access_token",
    "faraday_token",
    "dradis_api_token",
    "packetstorm_api_key",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env",),
        env_file_encoding="utf-8",
        env_prefix="WIREFOX_",
        extra="ignore",
        case_sensitive=False,
        validate_default=True,
    )

    app_name: str = "WireFox MCP"
    app_version: str = "0.1.0"
    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    log_json: bool = True

    # Storage
    data_dir: Path = Path("./data")
    database_url: str = "sqlite+aiosqlite:///./data/wirefox.db"
    neo4j_uri: str = ""
    neo4j_username: str = "neo4j"
    neo4j_password: SecretStr = SecretStr("")
    neo4j_database: str = "neo4j"
    retention_days: int = Field(default=30, ge=1, le=3650)

    # MCP transports
    transport: Literal["stdio", "streamable-http"] = "stdio"
    mcp_http_host: str = "127.0.0.1"
    mcp_http_port: int = Field(default=8765, ge=1, le=65535)
    mcp_http_path: str = "/mcp"
    mcp_http_auth_token: SecretStr = SecretStr("")
    allow_insecure_http: bool = False
    allowed_hosts: str = "127.0.0.1,localhost"
    mcp_allowed_origins: str = "http://localhost:*,http://127.0.0.1:*"
    http_rate_limit_per_minute: int = Field(default=120, ge=1, le=100000)

    # Burp Suite MCP (Community Edition integration endpoint)
    burp_suite_enabled: bool = False
    burp_suite_transport: Literal["sse", "stdio", "streamable-http"] = "sse"
    burp_suite_url: str = "http://127.0.0.1:9876"
    burp_suite_stdio_command: str = ""
    burp_suite_stdio_args: str = ""
    burp_suite_connect_timeout_seconds: int = Field(default=10, ge=1, le=120)
    burp_suite_call_timeout_seconds: int = Field(default=60, ge=5, le=600)
    burp_suite_max_output_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    burp_suite_max_request_bytes: int = Field(default=1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    burp_suite_max_history_items: int = Field(default=100, ge=1, le=1000)
    burp_suite_allow_remote_endpoint: bool = False

    # Caido MCP (third-party community server c0tton-fluff/caido-mcp-server, disabled by default)
    caido_mcp_enabled: bool = False
    caido_mcp_transport: Literal["stdio", "sse", "streamable-http"] = "stdio"
    caido_mcp_command: str = "caido-mcp-server"
    caido_mcp_args: str = "serve"
    caido_mcp_url: str = ""
    caido_url: str = "http://127.0.0.1:8080"
    caido_access_token: SecretStr = SecretStr("")
    caido_mcp_connect_timeout_seconds: int = Field(default=10, ge=1, le=120)
    caido_mcp_call_timeout_seconds: int = Field(default=60, ge=5, le=600)
    caido_mcp_max_output_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    caido_mcp_max_history_items: int = Field(default=100, ge=1, le=1000)
    caido_mcp_allow_remote_endpoint: bool = False

    # Execution limits
    max_concurrency: int = Field(default=4, ge=1, le=64)
    max_targets: int = Field(default=256, ge=1, le=10000)
    default_timeout_seconds: int = Field(default=300, ge=5, le=86400)
    max_output_bytes: int = Field(default=8 * 1024 * 1024, ge=1024, le=512 * 1024 * 1024)
    default_rps: float = Field(default=5.0, gt=0, le=1000)
    http_timeout_seconds: int = Field(default=30, ge=1, le=300)
    http_max_retries: int = Field(default=3, ge=0, le=10)
    http_max_response_bytes: int = Field(default=20 * 1024 * 1024, ge=1024)
    http_verify_tls: bool = True
    http_trust_env: bool = False
    tool_health_cache_seconds: int = Field(default=120, ge=5, le=3600)
    passthrough_env: str = ""
    disabled_tools: str = ""
    tool_paths: Annotated[dict[str, str], NoDecode] = Field(default_factory=dict)

    # Governance
    scope_required: bool = True
    block_private_ips: bool = True
    lab_mode: bool = False
    allow_agent_scope_creation: bool = False
    require_explicit_target_authorization: bool = False
    max_redirects: int = Field(default=5, ge=0, le=20)

    # Credentials / APIs
    shodan_api_key: SecretStr = SecretStr("")
    censys_api_id: SecretStr = SecretStr("")
    censys_api_secret: SecretStr = SecretStr("")
    censys_base_url: str = "https://search.censys.io/api/v2"
    virustotal_api_key: SecretStr = SecretStr("")
    urlscan_api_key: SecretStr = SecretStr("")
    securitytrails_api_key: SecretStr = SecretStr("")
    fofa_api_key: SecretStr = SecretStr("")
    fofa_email: str = ""
    zoomeye_api_key: SecretStr = SecretStr("")
    greynoise_api_key: SecretStr = SecretStr("")
    alienvault_otx_api_key: SecretStr = SecretStr("")
    github_token: SecretStr = SecretStr("")
    hibp_api_key: SecretStr = SecretStr("")
    vulners_api_key: SecretStr = SecretStr("")
    nvd_api_key: SecretStr = SecretStr("")
    defectdojo_url: str = ""
    defectdojo_api_key: SecretStr = SecretStr("")
    sonarqube_url: str = ""
    sonarqube_token: SecretStr = SecretStr("")
    mobsf_url: str = ""
    mobsf_api_key: SecretStr = SecretStr("")
    zap_url: str = ""
    zap_api_key: SecretStr = SecretStr("")
    burp_enterprise_url: str = ""
    burp_enterprise_api_key: SecretStr = SecretStr("")
    netbox_url: str = ""
    netbox_token: SecretStr = SecretStr("")
    dependency_track_url: str = ""
    dependency_track_api_key: SecretStr = SecretStr("")
    osv_api_url: str = "https://api.osv.dev"
    wappalyzer_api_key: SecretStr = SecretStr("")
    wappalyzer_api_url: str = "https://api.wappalyzer.com/v2/lookup/"
    interactsh_server: str = ""
    interactsh_token: SecretStr = SecretStr("")
    ghidra_headless_path: str = ""
    faraday_url: str = ""
    faraday_token: SecretStr = SecretStr("")
    dradis_url: str = ""
    dradis_api_token: SecretStr = SecretStr("")
    packetstorm_api_key: SecretStr = SecretStr("")
    packetstorm_api_url: str = "https://packetstorm.news/api"
    user_agent: str = "WireFox-MCP/0.1 (authorized security assessment)"

    @field_validator("log_level")
    @classmethod
    def _valid_log_level(cls, value: str) -> str:
        level = value.upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("log_level must be a standard logging level")
        return level

    @field_validator("tool_paths", mode="before")
    @classmethod
    def _parse_tool_paths(cls, value: Any) -> dict[str, str]:
        if value is None or value == "":
            return {}
        if isinstance(value, dict):
            return {
                str(k).strip().lower(): str(v).strip()
                for k, v in value.items()
                if str(k).strip() and str(v).strip()
            }
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return {}
            if raw.startswith("{"):
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    raise ValueError("WIREFOX_TOOL_PATHS JSON must be an object mapping tool keys to paths")
                return {
                    str(k).strip().lower(): str(v).strip()
                    for k, v in parsed.items()
                    if str(k).strip() and str(v).strip()
                }
            mapping: dict[str, str] = {}
            for chunk in raw.replace(";", ",").split(","):
                entry = chunk.strip()
                if not entry:
                    continue
                if "=" not in entry:
                    raise ValueError(
                        f"invalid WIREFOX_TOOL_PATHS entry {entry!r}; expected key=path or JSON object"
                    )
                key, path = entry.split("=", 1)
                if key.strip() and path.strip():
                    mapping[key.strip().lower()] = path.strip()
            return mapping
        raise ValueError("tool_paths must be a mapping or string")

    @model_validator(mode="after")
    def _normalize(self) -> Settings:
        if self.database_url.startswith("sqlite:///"):
            self.database_url = self.database_url.replace("sqlite:///", "sqlite+aiosqlite:///", 1)
        elif self.database_url.startswith("postgresql://"):
            self.database_url = self.database_url.replace("postgresql://", "postgresql+asyncpg://", 1)
        elif self.database_url.startswith("postgres://"):
            self.database_url = self.database_url.replace("postgres://", "postgresql+asyncpg://", 1)
        if self.lab_mode:
            self.block_private_ips = False
        return self

    @property
    def allowed_host_list(self) -> list[str]:
        return [item.strip() for item in self.allowed_hosts.split(",") if item.strip()]

    @property
    def passthrough_env_list(self) -> list[str]:
        return [item.strip() for item in self.passthrough_env.split(",") if item.strip()]

    @property
    def disabled_tool_list(self) -> list[str]:
        return [item.strip() for item in self.disabled_tools.split(",") if item.strip()]

    @property
    def database_path(self) -> Path | None:
        if self.database_url.startswith("sqlite"):
            raw = self.database_url.split("///", 1)[-1]
            if raw in {"", ":memory:"}:
                return None
            return Path(raw)
        return None

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "artifacts").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "reports").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "evidence").mkdir(parents=True, exist_ok=True)
        db_path = self.database_path
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True)

    def custom_binary_path(self, key: str) -> str | None:
        """Return an operator-configured custom binary path for an integration, if any."""

        normalized = key.strip().lower()
        env_key = f"WIREFOX_BINARY_{normalized.upper()}"
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            return env_val
        mapped = self.tool_paths.get(normalized, "").strip()
        if mapped:
            return mapped
        if normalized == "ghidra" and self.ghidra_headless_path.strip():
            return self.ghidra_headless_path.strip()
        return None

    def secret_value(self, field_name: str) -> str | None:
        value = getattr(self, field_name, None)
        if isinstance(value, SecretStr):
            raw = value.get_secret_value()
            return raw or None
        if isinstance(value, str) and value:
            return value
        return None

    def credential_status(self) -> dict[str, bool]:
        return {name: bool(self.secret_value(name)) for name in SECRET_FIELDS}

    def redacted(self) -> dict[str, object]:
        result: dict[str, object] = {}
        for name, value in self.model_dump().items():
            if name in SECRET_FIELDS:
                result[name] = "***" if self.secret_value(name) else None
            elif isinstance(value, Path):
                result[name] = str(value)
            else:
                result[name] = value
        return result

    def tool_environment(self) -> dict[str, str]:
        """Minimal environment for child processes, with explicit opt-in passthrough."""
        keep = {
            "PATH",
            "HOME",
            "USERPROFILE",
            "LANG",
            "LC_ALL",
            "TMPDIR",
            "TEMP",
            "TMP",
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "JAVA_HOME",
            "GOPATH",
            "GOBIN",
        }
        env = {k: v for k, v in os.environ.items() if k.upper() in keep}
        for key in self.passthrough_env_list:
            if key in os.environ:
                env[key] = os.environ[key]
        return env


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_dirs()
    return settings


def reset_settings_cache() -> None:
    get_settings.cache_clear()
