"""Environment detection, binary discovery, Kali compatibility and readiness reporting tests."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from wirefox.cli import app
from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings, reset_settings_cache
from wirefox.core.engagement import create_engagement
from wirefox.core.environment import (
    detect_environment,
    get_install_guidance,
    platform_search_directories,
)
from wirefox.core.evidence import EvidenceStore
from wirefox.core.execution import ExecutionService
from wirefox.core.process_manager import CommandOutput
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.scope import ScopeEngine
from wirefox.integrations.adapters.active_scan import HttpxAdapter
from wirefox.integrations.catalogue import build_registry
from wirefox.schemas.common import ToolState
from wirefox.server.app import create_server
from wirefox.storage.db import SqlAlchemyStore
from wirefox.storage.graph import GraphService


def _make_fake_exec(path: Path, content: str = "#!/bin/sh\necho ok\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if os.name != "nt":
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_detect_environment_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in {"apt-get", "dpkg", "pipx"} else None

    kali = detect_environment(
        os_name="posix",
        platform_system="Linux",
        machine="x86_64",
        os_release_text='ID=kali\nID_LIKE=debian\nPRETTY_NAME="Kali GNU/Linux Rolling"\n',
        dockerenv_exists=False,
        containerenv_exists=False,
        cgroup_text="",
        environ={"HOME": "/home/kali", "PATH": "/usr/bin"},
        which_fn=fake_which,
    )
    assert kali.environment == "kali"
    assert kali.os == "linux"
    assert kali.distro == "kali"
    assert kali.package_manager == "apt"
    assert not kali.is_docker

    arch = detect_environment(
        os_name="posix",
        platform_system="Linux",
        machine="x86_64",
        os_release_text='ID=arch\nPRETTY_NAME="Arch Linux"\n',
        dockerenv_exists=False,
        containerenv_exists=False,
        cgroup_text="",
        environ={"HOME": "/home/arch", "PATH": "/usr/bin"},
        which_fn=lambda n: "/usr/bin/pacman" if n == "pacman" else None,
    )
    assert arch.environment == "arch"
    assert arch.package_manager == "pacman"

    debian = detect_environment(
        os_name="posix",
        platform_system="Linux",
        machine="aarch64",
        os_release_text='ID=debian\nPRETTY_NAME="Debian GNU/Linux 12"\n',
        dockerenv_exists=False,
        containerenv_exists=False,
        cgroup_text="",
        environ={"HOME": "/home/user", "PATH": "/usr/bin"},
        which_fn=fake_which,
    )
    assert debian.environment == "debian"

    ubuntu = detect_environment(
        os_name="posix",
        platform_system="Linux",
        machine="x86_64",
        os_release_text='ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04 LTS"\n',
        dockerenv_exists=False,
        containerenv_exists=False,
        cgroup_text="",
        environ={"HOME": "/home/user", "PATH": "/usr/bin"},
        which_fn=fake_which,
    )
    assert ubuntu.environment == "ubuntu"

    windows = detect_environment(
        os_name="nt",
        platform_system="Windows",
        machine="AMD64",
        os_release_text="",
        dockerenv_exists=False,
        containerenv_exists=False,
        cgroup_text="",
        environ={"USERPROFILE": r"C:\Users\analyst", "PATH": r"C:\Windows\System32"},
        which_fn=lambda n: r"C:\Users\analyst\AppData\Local\Microsoft\WinGet\Links\winget.exe" if n == "winget" else None,
    )
    assert windows.environment == "windows"
    assert windows.os == "windows"
    assert windows.package_manager == "winget"

    docker = detect_environment(
        os_name="posix",
        platform_system="Linux",
        machine="x86_64",
        os_release_text='ID=kali\nPRETTY_NAME="Kali GNU/Linux Rolling"\n',
        dockerenv_exists=True,
        containerenv_exists=False,
        cgroup_text="1:name=systemd:/docker/abc123\n",
        environ={"HOME": "/root", "PATH": "/usr/bin"},
        which_fn=fake_which,
    )
    assert docker.environment == "docker"
    assert docker.is_docker is True
    assert docker.distro == "kali"

    # Unknown Linux distributions (e.g. Fedora, Alpine, missing os-release) fall back to generic Linux
    # and discovery never depends on a specific package manager being present.
    for os_rel, expected_distro in (
        ('ID=fedora\nPRETTY_NAME="Fedora Linux 41"\n', "fedora"),
        ('ID=alpine\nPRETTY_NAME="Alpine Linux v3.20"\n', "alpine"),
        ("", None),
    ):
        generic = detect_environment(
            os_name="posix",
            platform_system="Linux",
            machine="x86_64",
            os_release_text=os_rel,
            dockerenv_exists=False,
            containerenv_exists=False,
            cgroup_text="",
            environ={"HOME": "/home/user", "PATH": "/usr/local/bin:/usr/bin"},
            which_fn=lambda _n: None,
        )
        assert generic.environment == "linux"
        assert generic.os == "linux"
        assert generic.distro == expected_distro
        assert generic.package_manager is None
        assert generic.available_managers == []

    # OS-specific guidance for Kali distinguishes httpx-toolkit & skips assumptions
    httpx_kali = get_install_guidance(
        key="httpx",
        binary="httpx",
        os_support=(),
        fallback_hint="go install ...",
        env_info=kali,
    )
    assert "httpx-toolkit" in (httpx_kali.command or "")
    assert "python3-httpx" in (httpx_kali.notes or "")

    # Unsupported OS guidance (Windows-only binary on Kali Linux)
    sharp_kali = get_install_guidance(
        key="sharphound",
        binary="SharpHound.exe",
        os_support=("windows",),
        fallback_hint="https://github.com/SpecterOps/SharpHound/releases",
        env_info=kali,
    )
    assert sharp_kali.os_supported is False
    assert sharp_kali.command is None
    assert "WIREFOX_BINARY_SHARPHOUND" in (sharp_kali.notes or "")

    # Arch guidance
    nmap_arch = get_install_guidance(
        key="nmap",
        binary="nmap",
        os_support=(),
        fallback_hint="pacman -S nmap",
        env_info=arch,
    )
    assert "pacman -S --needed nmap" in (nmap_arch.command or "")

    # Docker guidance omits sudo and shows Dockerfile instruction
    nmap_docker = get_install_guidance(
        key="nmap",
        binary="nmap",
        os_support=(),
        fallback_hint="apt install nmap",
        env_info=docker,
    )
    assert "Dockerfile" in (nmap_docker.notes or "")
    assert not (nmap_docker.command or "").startswith("sudo ")


def test_settings_custom_binary_paths_and_tool_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tool_json = json.dumps({"subfinder": str(tmp_path / "custom-subfinder")})
    monkeypatch.setenv("WIREFOX_TOOL_PATHS", tool_json)
    monkeypatch.setenv("WIREFOX_BINARY_NMAP", str(tmp_path / "custom-nmap"))
    monkeypatch.setenv("WIREFOX_GOPATH", str(tmp_path / "go"))  # ignored unless GOPATH
    monkeypatch.setenv("GOPATH", str(tmp_path / "gopath"))
    reset_settings_cache()
    try:
        cfg = Settings(
            data_dir=tmp_path / "data",
            database_url=f"sqlite+aiosqlite:///{(tmp_path / 'db.sqlite').as_posix()}",
        )
        assert cfg.custom_binary_path("nmap") == str(tmp_path / "custom-nmap")
        assert cfg.custom_binary_path("subfinder") == str(tmp_path / "custom-subfinder")
        child_env = cfg.tool_environment()
        assert "GOPATH" in child_env
    finally:
        reset_settings_cache()

    kv_cfg = Settings(
        data_dir=tmp_path / "data",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'db2.sqlite').as_posix()}",
        tool_paths="httpx=/opt/httpx-toolkit, nuclei=/opt/nuclei",  # type: ignore[arg-type]
    )
    assert kv_cfg.custom_binary_path("httpx") == "/opt/httpx-toolkit"
    assert kv_cfg.custom_binary_path("nuclei") == "/opt/nuclei"


async def test_kali_httpx_python_collision_and_custom_path_precedence(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    py_httpx = _make_fake_exec(
        tmp_path / "bin" / "httpx",
        "#!/usr/bin/python3\nfrom httpx._main import main\nmain()\n",
    )
    kali_httpx = _make_fake_exec(
        tmp_path / "bin" / "httpx-toolkit",
        "#!/bin/sh\necho '[INF] Current Version: v1.6.9'\n",
    )

    def fake_which(name: str, path: str | None = None) -> str | None:
        if name == "httpx":
            return str(py_httpx)
        if name == "httpx-toolkit":
            return str(kali_httpx)
        return None

    monkeypatch.setattr("shutil.which", fake_which)

    class _Runner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            assert Path(argv[0]).name == "httpx-toolkit"
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout="",
                stderr="[INF] Current Version: v1.6.9\n",
                duration_ms=5,
            )

    registry = build_registry(settings, runner=_Runner())
    try:
        report = await registry.status("httpx", deep=True, refresh=True)
        assert report.status is ToolState.READY
        assert report.binary_path == str(kali_httpx)
        assert report.resolved_path == str(kali_httpx.resolve())
        assert report.compatible is True
        assert report.dependencies_ok is True
        assert report.install_instructions is None
        assert "v1.6.9" in (report.version or "")
    finally:
        await registry.close()

    # If ONLY an incompatible Python httpx wrapper is found, deep check rejects it.
    monkeypatch.setattr("shutil.which", lambda name, path=None: "/opt/fake/httpx" if name == "httpx" else None)

    class _PyHttpxRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(
                argv=argv,
                returncode=2,
                stdout="",
                stderr="Usage: httpx [OPTIONS] URL\nError: No such option: -version\n",
                duration_ms=5,
            )

    incompatible = HttpxAdapter(settings, runner=_PyHttpxRunner())
    ok, reason, _ = await incompatible.health_check(deep=True)
    assert ok is False
    assert "incompatible" in reason.lower() or "no such option" in reason.lower()


async def test_custom_binary_paths_validation_and_execution_reuse(
    settings: Settings,
    store: SqlAlchemyStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    ip_engagement = await create_engagement(
        store,
        organization="Offline IP Corp",
        ip_ranges=["93.184.216.34/32"],
        expires_in_days=7,
        max_rps=50,
    )

    # Valid custom binary outside PATH reports READY and is executed directly
    custom_nmap = _make_fake_exec(tmp_path / "opt" / "nmap.exe", "#!/bin/sh\n")
    custom_settings = settings.model_copy(update={"tool_paths": {"nmap": str(custom_nmap)}})
    executed_argvs: list[list[str]] = []

    class _Runner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            executed_argvs.append(list(argv))
            if "--version" in argv:
                return CommandOutput(argv=argv, returncode=0, stdout="Nmap version 7.95\n", stderr="", duration_ms=4)
            xml = (
                '<nmaprun><host><status state="up"/><address addr="93.184.216.34" addrtype="ipv4"/></host></nmaprun>'
            )
            return CommandOutput(argv=argv, returncode=0, stdout=xml, stderr="", duration_ms=10)

    runner = _Runner()
    registry = build_registry(custom_settings, runner=runner)
    try:
        report = await registry.status("nmap", deep=True, refresh=True)
        assert report.status is ToolState.READY
        assert report.binary_path == str(custom_nmap)
        assert report.discovery_source == "custom_config"
        assert report.install_instructions is None

        service = ExecutionService(
            settings=custom_settings,
            store=store,
            registry=registry,
            scope=ScopeEngine(custom_settings, store),
            approvals=ApprovalService(custom_settings, store),
            evidence=EvidenceStore(custom_settings),
            audit=AuditService(store),
            graph=GraphService(custom_settings),
            runner=runner,  # type: ignore[arg-type]
            http=None,
        )
        result = await service.execute(
            tool="nmap",
            operation="host_discovery",
            target="93.184.216.34",
            engagement_id=ip_engagement.id,
            kind_hint="ip",
        )
        assert result.success is True, (result.errors, result.metadata)
        assert any(argv[0] == str(custom_nmap) for argv in executed_argvs)
    finally:
        await registry.close()

    # Nonexistent custom path -> CONFIGURATION_ERROR (never silently falls back or reinstalls)
    bad_settings = settings.model_copy(update={"tool_paths": {"nmap": str(tmp_path / "missing-nmap")}})
    bad_registry = build_registry(bad_settings, runner=_Runner())
    try:
        bad_report = await bad_registry.status("nmap", deep=True, refresh=True)
        assert bad_report.status is ToolState.CONFIGURATION_ERROR
        assert "not found" in bad_report.reason.lower()
    finally:
        await bad_registry.close()

    # UNC custom path -> CONFIGURATION_ERROR
    unc_settings = settings.model_copy(update={"tool_paths": {"nmap": r"\\evil-smb\share\nmap.exe"}})
    unc_registry = build_registry(unc_settings, runner=_Runner())
    try:
        unc_report = await unc_registry.status("nmap", deep=True, refresh=True)
        assert unc_report.status is ToolState.CONFIGURATION_ERROR
        assert "unc" in unc_report.reason.lower()
    finally:
        await unc_registry.close()


async def test_platform_search_directories_discovery_without_path(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    go_bin = fake_home / "go" / "bin"
    subfinder_bin = _make_fake_exec(go_bin / ("subfinder.exe" if os.name == "nt" else "subfinder"))

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    dirs = platform_search_directories(os_family="windows" if os.name == "nt" else "linux")
    assert str(go_bin) in dirs

    def fake_which(name: str, path: str | None = None) -> str | None:
        if path is None:
            return None
        for entry in path.split(os.pathsep):
            cand = Path(entry) / (f"{name}.exe" if os.name == "nt" and not name.endswith(".exe") else name)
            if cand.is_file():
                return str(cand)
        return None

    monkeypatch.setattr("shutil.which", fake_which)

    class _SubfinderRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            assert argv[0] == str(subfinder_bin)
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="Current Version: v2.6.7\n", duration_ms=3)

    registry = build_registry(settings, runner=_SubfinderRunner())
    try:
        report = await registry.status("subfinder", deep=True, refresh=True)
        assert report.status is ToolState.READY
        assert report.discovery_source == "platform_search"
        assert report.resolved_path == str(subfinder_bin.resolve())
        assert "v2.6.7" in (report.version or "")
    finally:
        await registry.close()


async def test_generic_linux_cross_distro_discovery_independent_of_package_manager(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "linuxhome"
    user_local_bin = fake_home / ".local" / "bin"
    user_go_bin = fake_home / "go" / "bin"
    user_cargo_bin = fake_home / ".cargo" / "bin"
    ferox_bin = _make_fake_exec(user_local_bin / "feroxbuster")

    linux_dirs = platform_search_directories(
        os_family="linux",
        environ={"HOME": str(fake_home)},
        include_missing=True,
    )
    # Common Linux executable directories & user-managed binary directories are both present
    for expected_dir in (
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        str(user_go_bin),
        str(user_local_bin),
        str(user_cargo_bin),
    ):
        assert any(os.path.normcase(p) == os.path.normcase(expected_dir) for p in linux_dirs)

    monkeypatch.setenv("HOME", str(fake_home))
    # Force POSIX directory discovery even when test suite runs on Windows
    monkeypatch.setattr(
        "wirefox.integrations.cli.platform_search_directories",
        lambda os_family="linux": platform_search_directories(os_family="linux", environ={"HOME": str(fake_home)}),
    )

    def fake_which(name: str, path: str | None = None) -> str | None:
        if path is None:
            return str(tmp_path / "common" / "nmap") if name == "nmap" else None
        for entry in path.split(os.pathsep):
            cand = Path(entry) / name
            if cand.is_file():
                return str(cand)
        return None

    _make_fake_exec(tmp_path / "common" / "nmap")
    custom_jq_like_trivy = _make_fake_exec(tmp_path / "opt" / "trivy-custom")
    monkeypatch.setattr("shutil.which", fake_which)

    class _MultiRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            exe = Path(argv[0]).name
            if exe == "feroxbuster":
                return CommandOutput(argv=argv, returncode=0, stdout="feroxbuster 2.11.0\n", stderr="", duration_ms=2)
            if exe == "nmap":
                return CommandOutput(argv=argv, returncode=0, stdout="Nmap version 7.95\n", stderr="", duration_ms=2)
            if exe == "trivy-custom":
                return CommandOutput(argv=argv, returncode=0, stdout="Version: 0.58.0\n", stderr="", duration_ms=2)
            raise AssertionError(f"unexpected subprocess execution during discovery: {argv}")

    fedora_no_pkg_env = detect_environment(
        os_name="posix",
        platform_system="Linux",
        machine="x86_64",
        os_release_text='ID=fedora\nPRETTY_NAME="Fedora Linux 41"\n',
        dockerenv_exists=False,
        containerenv_exists=False,
        cgroup_text="",
        environ={"HOME": str(fake_home), "PATH": "/usr/bin"},
        which_fn=lambda _n: None,
    )
    assert fedora_no_pkg_env.environment == "linux"
    assert fedora_no_pkg_env.package_manager is None

    custom_settings = settings.model_copy(update={"tool_paths": {"trivy": str(custom_jq_like_trivy)}})
    reg = build_registry(custom_settings, runner=_MultiRunner())
    reg._environment_info = fedora_no_pkg_env
    try:
        ferox_rep = await reg.status("feroxbuster", deep=True, refresh=True)
        assert ferox_rep.status is ToolState.READY
        assert ferox_rep.resolved_path == str(ferox_bin.resolve())
        assert ferox_rep.install_instructions is None

        nmap_rep = await reg.status("nmap", deep=True, refresh=True)
        assert nmap_rep.status is ToolState.READY
        assert nmap_rep.discovery_source == "path"
        assert nmap_rep.install_instructions is None

        trivy_rep = await reg.status("trivy", deep=True, refresh=True)
        assert trivy_rep.status is ToolState.READY
        assert trivy_rep.discovery_source == "custom_config"
        assert trivy_rep.install_instructions is None

        plan = await reg.install_plan(profile="minimal", deep=True, refresh=True)
        ready_keys = {item["key"] for item in plan["already_installed_skipped"]}
        missing_keys = {item["key"] for item in plan["missing_to_install"]}
        assert "nmap" in ready_keys
        assert "nmap" not in missing_keys
        assert plan["auto_install"] is False
    finally:
        await reg.close()


async def test_dependency_validation_for_ghidra_codeql_and_cartography(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ghidra reads application.properties and checks Java 17+
    ghidra_root = tmp_path / "ghidra_11"
    (ghidra_root / "Ghidra").mkdir(parents=True)
    (ghidra_root / "Ghidra" / "application.properties").write_text("application.version=11.1.2\n", encoding="utf-8")
    headless = _make_fake_exec(ghidra_root / "support" / "analyzeHeadless")
    java_exe = _make_fake_exec(tmp_path / "jdk" / ("java.exe" if os.name == "nt" else "java"))

    monkeypatch.setattr(
        "wirefox.integrations.adapters.mobile_security.find_companion_binary",
        lambda name: str(java_exe) if name == "java" else None,
    )
    monkeypatch.setattr(
        "wirefox.integrations.cli.find_companion_binary",
        lambda name: str(java_exe) if name == "java" else None,
    )

    class _OldJavaRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr='openjdk version "11.0.22"\n', duration_ms=2)

    gh_settings = settings.model_copy(update={"ghidra_headless_path": str(headless)})
    reg_old = build_registry(gh_settings, runner=_OldJavaRunner())
    try:
        rep_old = await reg_old.status("ghidra", deep=True, refresh=True)
        assert rep_old.status is ToolState.MISSING_DEPENDENCY
        assert rep_old.dependencies_ok is False
        assert "11.1.2" in (rep_old.version or "")
        assert "17+" in rep_old.reason
    finally:
        await reg_old.close()

    class _Java21Runner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr='openjdk version "21.0.3"\n', duration_ms=2)

    reg_ok = build_registry(gh_settings, runner=_Java21Runner())
    try:
        rep_ok = await reg_ok.status("ghidra", deep=True, refresh=True)
        assert rep_ok.status is ToolState.READY
        assert rep_ok.dependencies_ok is True
        assert "11.1.2" in (rep_ok.version or "")
    finally:
        await reg_ok.close()

    # CodeQL with zero extractor packs reports MISSING_DEPENDENCY
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"/usr/bin/{name}" if name == "codeql" else None)

    class _EmptyCodeQLRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            if "resolve" in argv:
                return CommandOutput(argv=argv, returncode=0, stdout="{}", stderr="", duration_ms=2)
            return CommandOutput(argv=argv, returncode=0, stdout="2.17.0\n", stderr="", duration_ms=2)

    cql_reg = build_registry(settings, runner=_EmptyCodeQLRunner())
    try:
        cql_rep = await cql_reg.status("codeql", deep=True, refresh=True)
        assert cql_rep.status is ToolState.MISSING_DEPENDENCY
        assert cql_rep.dependencies_ok is False
    finally:
        await cql_reg.close()

    # Cartography installed on PATH without WIREFOX_NEO4J_URI -> CONFIGURATION_ERROR
    monkeypatch.setattr("shutil.which", lambda name, path=None: f"/usr/bin/{name}" if name == "cartography" else None)
    cart_reg = build_registry(settings)
    try:
        cart_rep = await cart_reg.status("cartography", deep=False, refresh=True)
        assert cart_rep.status is ToolState.CONFIGURATION_ERROR
        assert "WIREFOX_NEO4J_URI" in cart_rep.reason
    finally:
        await cart_reg.close()


async def test_api_secret_safe_and_mcp_configured_enabled_reachable_checks(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_val = "sk_secret_do_not_expose_987654"
    cfg = settings.model_copy(
        update={
            "shodan_api_key": secret_val,
            "burp_suite_enabled": True,
            "burp_suite_transport": "sse",
            "burp_suite_url": "http://127.0.0.1:9876",
            "caido_mcp_enabled": True,
            "caido_mcp_transport": "sse",
            "caido_mcp_url": "http://127.0.0.1:4100/sse",
            "caido_access_token": "caido_secret_tok_999",
        }
    )
    registry: IntegrationRegistry = build_registry(cfg)
    await registry.initialize()
    try:
        shodan = await registry.status("shodan", deep=True, refresh=True)
        assert shodan.status is ToolState.READY
        assert shodan.configured is True
        assert shodan.missing_credentials == []

        vt = await registry.status("virustotal", deep=False, refresh=True)
        assert vt.status is ToolState.API_KEY_REQUIRED
        assert vt.configured is False
        assert "virustotal_api_key" in vt.missing_credentials

        # Unreachable Burp MCP server returns HEALTH_CHECK_FAILED with enabled=True, configured=True, reachable=False
        burp_adapter = registry.get("burp_suite")
        assert burp_adapter is not None

        async def _fail_conn() -> Any:
            raise ConnectionRefusedError("connection refused to 127.0.0.1:9876")

        monkeypatch.setattr(burp_adapter, "_connection", _fail_conn)
        burp_rep = await registry.status("burp_suite", deep=True, refresh=True)
        assert burp_rep.status is ToolState.HEALTH_CHECK_FAILED
        assert burp_rep.enabled is True
        assert burp_rep.configured is True
        assert burp_rep.reachable is False

        # Reachable Burp MCP returns READY with reachable=True
        fake_tool = SimpleNamespace(name_valid=True, schema_valid=True)
        fake_conn = SimpleNamespace(
            state="connected",
            server=SimpleNamespace(name="Burp MCP", version="1.2.3", protocol_version="2025-11-25", public=lambda: {"name": "Burp MCP", "version": "1.2.3"}),
            refresh_tools=lambda: _async_val({"get_proxy_http_history": fake_tool}),
        )

        async def _ok_conn() -> Any:
            return fake_conn

        monkeypatch.setattr(burp_adapter, "_connection", _ok_conn)
        burp_ok = await registry.status("burp_suite", deep=True, refresh=True)
        assert burp_ok.status is ToolState.READY
        assert burp_ok.enabled is True
        assert burp_ok.configured is True
        assert burp_ok.reachable is True

        # Disabled Caido when disabled returns DISABLED with enabled=False
        disabled_reg = build_registry(settings)
        caido_dis = await disabled_reg.status("caido_mcp", deep=False, refresh=True)
        assert caido_dis.status is ToolState.DISABLED
        assert caido_dis.enabled is False
        await disabled_reg.close()

        # Verify zero secret exposure across readiness_summary & install_plan
        summary = await registry.readiness_summary(deep=False, refresh=True)
        plan = await registry.install_plan(profile="minimal", deep=False, refresh=True)
        dumped = json.dumps({"summary": summary, "plan": plan})
        assert secret_val not in dumped
        assert "caido_secret_tok_999" not in dumped
        assert plan["auto_install"] is False
        assert plan["requires_explicit_approval"] is True
    finally:
        await registry.close()


async def _async_val(val: Any) -> Any:
    return val


async def test_install_plan_skips_ready_tools_and_lists_only_missing(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nmap_bin = _make_fake_exec(tmp_path / "nmap")

    def fake_which(name: str, path: str | None = None) -> str | None:
        return str(nmap_bin) if name == "nmap" else None

    monkeypatch.setattr("shutil.which", fake_which)

    class _NmapOnlyRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(argv=argv, returncode=0, stdout="Nmap version 7.95\n", stderr="", duration_ms=2)

    kali_env = detect_environment(
        os_name="posix",
        platform_system="Linux",
        machine="x86_64",
        os_release_text='ID=kali\nPRETTY_NAME="Kali GNU/Linux Rolling"\n',
        dockerenv_exists=False,
        containerenv_exists=False,
        cgroup_text="",
        environ={"HOME": "/home/kali", "PATH": "/usr/bin"},
        which_fn=lambda n: f"/usr/bin/{n}" if n == "apt-get" else None,
    )
    reg = build_registry(settings, runner=_NmapOnlyRunner())
    reg._environment_info = kali_env
    try:
        plan = await reg.install_plan(profile="minimal", deep=True, refresh=True)
        assert plan["environment"]["environment"] == "kali"
        assert plan["auto_install"] is False
        assert plan["requires_explicit_approval"] is True
        ready_keys = {item["key"] for item in plan["already_installed_skipped"]}
        missing_keys = {item["key"] for item in plan["missing_to_install"]}
        assert "nmap" in ready_keys
        assert "nmap" not in missing_keys
        assert {"whois", "tshark"} <= missing_keys
        for missing in plan["missing_to_install"]:
            assert "apt-get" in (missing["install_instructions"] or "")
        assert "kali.sh" in plan["recommended_helper_command"]
    finally:
        await reg.close()


def test_cli_discovery_and_mcp_readiness_surface(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("WIREFOX_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("WIREFOX_DATABASE_URL", f"sqlite+aiosqlite:///{(tmp_path / 'cli.db').as_posix()}")
    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    reset_settings_cache()
    runner = CliRunner()
    try:
        init_res = runner.invoke(app, ["db", "init"])
        assert init_res.exit_code == 0, init_res.stdout

        discover_res = runner.invoke(app, ["tools", "discover", "--profile", "minimal", "--no-deep"])
        assert discover_res.exit_code == 0, discover_res.stdout
        discover_data = json.loads(discover_res.stdout)
        assert discover_data["auto_install_enabled"] is False
        assert discover_data["requires_operator_approval"] is True
        assert "environment" in discover_data

        plan_res = runner.invoke(app, ["tools", "install-plan", "--profile", "minimal", "--no-deep"])
        assert plan_res.exit_code == 0, plan_res.stdout
        plan_data = json.loads(plan_res.stdout)
        assert plan_data["auto_install"] is False
        assert plan_data["requires_explicit_approval"] is True
        assert len(plan_data["missing_to_install"]) >= 1

        doc_res = runner.invoke(app, ["doctor", "--no-deep"])
        assert doc_res.exit_code == 0, doc_res.stdout
        doc_data = json.loads(doc_res.stdout)
        assert "environment" in doc_data
        assert "mcp_integrations" in doc_data
    finally:
        reset_settings_cache()

    server = create_server()
    tools = asyncio.run(server.list_tools())
    tool_names = {t.name for t in tools}
    assert "integration_readiness" in tool_names
    assert len(tools) >= 41
    resources = asyncio.run(server.list_resources())
    assert "wirefox://environment" in {str(r.uri) for r in resources}
