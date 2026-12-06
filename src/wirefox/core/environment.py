"""Platform environment detection, binary search paths and OS-specific install guidance.

WireFox never installs, upgrades, replaces or removes external tools on its own.
This module only detects the host environment, locates existing user-managed
binaries, and generates tailored manual installation instructions for missing
dependencies.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

EnvironmentKind = Literal[
    "kali",
    "arch",
    "debian",
    "ubuntu",
    "windows",
    "docker",
    "macos",
    "linux",
]

_KNOWN_MANAGERS = (
    "apt-get",
    "dpkg",
    "pacman",
    "winget",
    "brew",
    "pipx",
    "go",
    "cargo",
    "gem",
    "npm",
    "npx",
    "java",
    "pwsh",
    "docker",
)

# Profile membership used by `wirefox tools install-plan` and install helper docs.
TOOL_PROFILES: dict[str, tuple[str, ...]] = {
    "minimal": ("nmap", "whois", "tshark"),
    "recon": (
        "ffuf",
        "gobuster",
        "subfinder",
        "httpx",
        "dnsx",
        "naabu",
        "gowitness",
        "eyewitness",
        "fierce",
        "dnsrecon",
        "dirsearch",
        "dnsgen",
        "feroxbuster",
        "massdns",
        "amass",
        "theharvester",
        "gau",
        "waybackurls",
        "gotator",
        "masscan",
        "rustscan",
        "paramspider",
        "maigret",
        "sherlock",
    ),
    "web": (
        "nuclei",
        "katana",
        "dalfox",
        "arjun",
        "sslyze",
        "mitmproxy",
        "schemathesis",
        "hakrawler",
        "gospider",
        "nikto",
        "wpscan",
        "testssl",
        "wafw00f",
        "whatweb",
        "kiterunner",
        "linkfinder",
        "xnlinkfinder",
        "secretfinder",
        "subjs",
        "jwt_tool",
        "postman",
        "restler",
        "interactsh",
    ),
    "code": (
        "bandit",
        "semgrep",
        "checkov",
        "detect_secrets",
        "gosec",
        "trivy",
        "gitleaks",
        "syft",
        "grype",
        "osv_scanner",
        "dependency_check",
        "dockle",
        "codeql",
        "brakeman",
        "trufflehog",
        "openssf_scorecard",
        "kics",
    ),
    "cloud": (
        "prowler",
        "cloudsplaining",
        "roadtools",
        "bloodhound_python",
        "azurehound",
        "gcpbucketbrute",
        "kubescape",
        "kube_bench",
        "lynis",
        "steampipe",
        "microburst",
        "sharphound",
        "enum4linux_ng",
        "ldapsearch",
        "smbclient",
        "smbmap",
    ),
    "net": (
        "tshark",
        "tcpdump",
        "zeek",
        "suricata",
        "snort",
        "netdiscover",
        "arp_scan",
        "adb",
        "drozer",
        "ghidra",
        "searchsploit",
        "cartography",
    ),
}


class EnvironmentInfo(BaseModel):
    """Detected operating system, distribution, container context and tool managers."""

    environment: EnvironmentKind
    os: Literal["linux", "windows", "macos"]
    distro: str | None = None
    distro_like: list[str] = Field(default_factory=list)
    pretty_name: str | None = None
    is_docker: bool = False
    in_container: bool = False
    arch: str = ""
    package_manager: str | None = None
    available_managers: list[str] = Field(default_factory=list)
    search_paths: list[str] = Field(default_factory=list)


class InstallGuidance(BaseModel):
    """OS-tailored manual installation guidance for an integration."""

    environment: EnvironmentKind
    os_supported: bool = True
    command: str | None = None
    notes: str | None = None
    custom_path_env: str | None = None


def parse_os_release(text: str) -> dict[str, str]:
    """Parse `/etc/os-release` key=value lines into a lowercase-key dict."""

    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
            val = val[1:-1]
        values[key.strip().upper()] = val
    return values


def _read_text_if_exists(path: Path) -> str:
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    return ""


def _resolve_command_path(
    name: str,
    *,
    which_fn: Callable[[str], str | None],
    search_paths: list[str],
) -> str | None:
    found = which_fn(name)
    if found:
        return found
    if not search_paths:
        return None
    joined = os.pathsep.join(search_paths)
    try:
        return shutil.which(name, path=joined)
    except TypeError:
        return None


def platform_search_directories(
    *,
    os_family: Literal["linux", "windows", "macos"],
    environ: Mapping[str, str] | None = None,
    include_missing: bool = False,
) -> list[str]:
    """Return platform-specific directories where security tools commonly reside."""

    env = os.environ if environ is None else environ
    candidates: list[Path] = []
    home = Path(env.get("HOME") or env.get("USERPROFILE") or str(Path.home())).expanduser()

    gopath = env.get("GOPATH", "").strip()
    gobin = env.get("GOBIN", "").strip()
    java_home = env.get("JAVA_HOME", "").strip()

    if gobin:
        candidates.append(Path(gobin).expanduser())
    if gopath:
        for entry in gopath.split(os.pathsep):
            if entry.strip():
                candidates.append(Path(entry.strip()).expanduser() / "bin")
    candidates.append(home / "go" / "bin")
    candidates.append(home / ".local" / "bin")
    candidates.append(home / ".cargo" / "bin")
    if java_home:
        candidates.append(Path(java_home).expanduser() / "bin")

    if os_family == "windows":
        local_app = Path(env.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
        roaming_app = Path(env.get("APPDATA") or (home / "AppData" / "Roaming"))
        program_files = Path(env.get("ProgramFiles") or r"C:\Program Files")
        program_files_x86 = Path(env.get("ProgramFiles(x86)") or r"C:\Program Files (x86)")
        candidates.extend(
            [
                local_app / "Microsoft" / "WinGet" / "Links",
                local_app / "Android" / "Sdk" / "platform-tools",
                program_files / "Nmap",
                program_files_x86 / "Nmap",
                program_files / "Wireshark",
                program_files / "Git" / "usr" / "bin",
                program_files / "Git" / "mingw64" / "bin",
                roaming_app / "Python" / "Scripts",
            ]
        )
        python_root = roaming_app / "Python"
        if python_root.is_dir():
            for child in sorted(python_root.iterdir()):
                scripts = child / "Scripts"
                if scripts.is_dir():
                    candidates.append(scripts)
    else:
        candidates.extend(
            [
                Path("/usr/local/sbin"),
                Path("/usr/local/bin"),
                Path("/usr/sbin"),
                Path("/usr/bin"),
                Path("/sbin"),
                Path("/bin"),
                Path("/usr/local/go/bin"),
                Path("/opt/zeek/bin"),
                Path("/usr/local/zeek/bin"),
                Path("/usr/share/ghidra/support"),
                Path("/opt/ghidra/support"),
                Path("/opt/codeql"),
                Path("/opt/dependency-check/bin"),
                Path("/usr/share/dependency-check/bin"),
                Path("/usr/share/exploitdb"),
                Path("/usr/share/testssl.sh"),
                Path("/usr/share/secretfinder"),
                Path("/usr/share/linkfinder"),
                Path("/usr/share/jwt_tool"),
            ]
        )
        if os_family == "macos":
            candidates.extend(
                [
                    Path("/opt/homebrew/bin"),
                    Path("/opt/homebrew/sbin"),
                    Path("/usr/local/opt/openldap/bin"),
                ]
            )
        gem_root = home / ".local" / "share" / "gem" / "ruby"
        if gem_root.is_dir():
            for child in sorted(gem_root.iterdir()):
                bin_dir = child / "bin"
                if bin_dir.is_dir():
                    candidates.append(bin_dir)

    seen: set[str] = set()
    ordered: list[str] = []
    for path in candidates:
        raw = str(path)
        norm = raw.lower() if os_family == "windows" else raw
        if norm in seen:
            continue
        if include_missing or path.is_dir():
            seen.add(norm)
            ordered.append(raw)
    return ordered


def detect_environment(
    *,
    os_name: str | None = None,
    platform_system: str | None = None,
    machine: str | None = None,
    os_release_text: str | None = None,
    dockerenv_exists: bool | None = None,
    containerenv_exists: bool | None = None,
    cgroup_text: str | None = None,
    environ: Mapping[str, str] | None = None,
    which_fn: Callable[[str], str | None] | None = None,
) -> EnvironmentInfo:
    """Detect host OS/distro/container environment without modifying the system."""

    env = os.environ if environ is None else environ
    actual_os_name = os_name if os_name is not None else os.name
    sys_name = (platform_system or platform.system() or "").strip().lower()
    if not sys_name:
        sys_name = "windows" if actual_os_name == "nt" else ("darwin" if sys.platform == "darwin" else "linux")

    if sys_name == "windows" or actual_os_name == "nt":
        os_family: Literal["linux", "windows", "macos"] = "windows"
    elif sys_name == "darwin":
        os_family = "macos"
    else:
        os_family = "linux"

    arch = machine or platform.machine() or ""
    search_paths = platform_search_directories(os_family=os_family, environ=env)
    which = which_fn or shutil.which
    available_managers = [
        mgr
        for mgr in _KNOWN_MANAGERS
        if _resolve_command_path(mgr, which_fn=which, search_paths=search_paths)
    ]

    if os_family == "windows":
        return EnvironmentInfo(
            environment="windows",
            os="windows",
            distro="windows",
            pretty_name="Windows",
            is_docker=False,
            in_container=False,
            arch=arch,
            package_manager="winget" if "winget" in available_managers else None,
            available_managers=available_managers,
            search_paths=search_paths,
        )

    if os_family == "macos":
        return EnvironmentInfo(
            environment="macos",
            os="macos",
            distro="macos",
            pretty_name="macOS",
            is_docker=False,
            in_container=False,
            arch=arch,
            package_manager="brew" if "brew" in available_managers else None,
            available_managers=available_managers,
            search_paths=search_paths,
        )

    # Linux & container inspection
    release_raw = (
        os_release_text
        if os_release_text is not None
        else (_read_text_if_exists(Path("/etc/os-release")) or _read_text_if_exists(Path("/usr/lib/os-release")))
    )
    release = parse_os_release(release_raw)
    distro_id = release.get("ID", "").strip().lower() or None
    distro_like = [
        item.strip().lower()
        for item in release.get("ID_LIKE", "").replace(",", " ").split()
        if item.strip()
    ]
    pretty_name = release.get("PRETTY_NAME") or release.get("NAME")

    if distro_id in {"archlinux", "manjaro", "endeavouros", "garuda"} or (
        distro_id is None and "arch" in distro_like
    ):
        normalized_distro: str | None = "arch"
    elif distro_id == "kali" or (pretty_name and "kali" in pretty_name.lower()):
        normalized_distro = "kali"
    elif distro_id == "ubuntu":
        normalized_distro = "ubuntu"
    elif distro_id == "debian":
        normalized_distro = "debian"
    else:
        normalized_distro = distro_id

    has_dockerenv = dockerenv_exists if dockerenv_exists is not None else Path("/.dockerenv").exists()
    has_containerenv = (
        containerenv_exists if containerenv_exists is not None else Path("/run/.containerenv").exists()
    )
    cgroup_raw = (
        cgroup_text
        if cgroup_text is not None
        else _read_text_if_exists(Path("/proc/1/cgroup"))
    )
    cgroup_lower = cgroup_raw.lower()
    container_env = env.get("container", "").strip().lower()
    wirefox_docker = env.get("WIREFOX_DOCKER", "").strip().lower() in {"1", "true", "yes"}

    is_docker = bool(
        has_dockerenv
        or wirefox_docker
        or container_env == "docker"
        or any(marker in cgroup_lower for marker in ("docker", "containerd", "kubepods"))
    )
    in_container = bool(is_docker or has_containerenv or bool(container_env) or "lxc" in cgroup_lower)

    if is_docker:
        detected_env: EnvironmentKind = "docker"
    elif normalized_distro in {"kali", "arch", "debian", "ubuntu"}:
        detected_env = normalized_distro  # type: ignore[assignment]
    else:
        detected_env = "linux"

    pkg_mgr: str | None = None
    if normalized_distro == "arch" or "pacman" in available_managers:
        pkg_mgr = "pacman"
    elif normalized_distro in {"kali", "debian", "ubuntu"} or "apt-get" in available_managers or "debian" in distro_like:
        pkg_mgr = "apt"

    return EnvironmentInfo(
        environment=detected_env,
        os="linux",
        distro=normalized_distro,
        distro_like=distro_like,
        pretty_name=pretty_name,
        is_docker=is_docker,
        in_container=in_container,
        arch=arch,
        package_manager=pkg_mgr,
        available_managers=available_managers,
        search_paths=search_paths,
    )


# --------------------------------------------------------------------------- OS install guidance

_GO_INSTALL: dict[str, str] = {
    "amass": "go install -v github.com/owasp-amass/amass/v4/...@master",
    "dalfox": "go install github.com/hahwul/dalfox/v2@latest",
    "dnsx": "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
    "gau": "go install github.com/lc/gau/v2/cmd/gau@latest",
    "gitleaks": "go install github.com/gitleaks/gitleaks/v8@latest",
    "gobuster": "go install github.com/OJ/gobuster/v3@latest",
    "gosec": "go install github.com/securego/gosec/v2/cmd/gosec@latest",
    "gospider": "go install github.com/jaeles-project/gospider@latest",
    "gotator": "go install github.com/Josue87/gotator@latest",
    "gowitness": "go install github.com/sensepost/gowitness@latest",
    "hakrawler": "go install github.com/hakluke/hakrawler@latest",
    "httpx": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "interactsh": "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "naabu": "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "openssf_scorecard": "go install github.com/ossf/scorecard/v5@latest",
    "osv_scanner": "go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest",
    "subfinder": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "subjs": "go install github.com/lc/subjs@latest",
    "waybackurls": "go install github.com/tomnomnom/waybackurls@latest",
}

_PIPX_INSTALL: dict[str, str] = {
    "arjun": "pipx install arjun",
    "bandit": "pipx install bandit",
    "bloodhound_python": "pipx install bloodhound",
    "cartography": "pipx install cartography",
    "checkov": "pipx install checkov",
    "cloudsplaining": "pipx install cloudsplaining",
    "detect_secrets": "pipx install detect-secrets",
    "dirsearch": "pipx install dirsearch",
    "dnsgen": "pipx install dnsgen",
    "dnsrecon": "pipx install dnsrecon",
    "drozer": "pipx install drozer",
    "enum4linux_ng": "pipx install enum4linux-ng",
    "fierce": "pipx install fierce",
    "gcpbucketbrute": "pipx install git+https://github.com/RhinoSecurityLabs/GCPBucketBrute",
    "jwt_tool": "pipx install jwt-tool",
    "linkfinder": "pipx install git+https://github.com/GerbenJavado/LinkFinder.git",
    "maigret": "pipx install maigret",
    "mitmproxy": "pipx install mitmproxy",
    "paramspider": "pipx install git+https://github.com/devanshbatham/ParamSpider",
    "prowler": "pipx install prowler",
    "roadtools": "pipx install roadrecon",
    "schemathesis": "pipx install schemathesis",
    "semgrep": "pipx install semgrep",
    "sherlock": "pipx install sherlock-project",
    "smbmap": "pipx install smbmap",
    "sslyze": "pipx install sslyze",
    "theharvester": "pipx install theHarvester",
    "wafw00f": "pipx install wafw00f",
    "xnlinkfinder": "pipx install xnlinkfinder",
}

# Verified Kali Linux apt package names (never blindly assume; scripts also verify `apt-cache show`).
_KALI_APT_PACKAGES: dict[str, str] = {
    "adb": "adb",
    "amass": "amass",
    "arjun": "arjun",
    "arp_scan": "arp-scan",
    "bandit": "bandit",
    "bloodhound_python": "bloodhound.py",
    "dalfox": "dalfox",
    "dirsearch": "dirsearch",
    "dnsrecon": "dnsrecon",
    "dnsx": "dnsx",
    "enum4linux_ng": "enum4linux-ng",
    "eyewitness": "eyewitness",
    "feroxbuster": "feroxbuster",
    "ffuf": "ffuf",
    "fierce": "fierce",
    "gau": "gau",
    "ghidra": "ghidra",
    "gitleaks": "gitleaks",
    "gobuster": "gobuster",
    "gospider": "gospider",
    "gowitness": "gowitness",
    "hakrawler": "hakrawler",
    "httpx": "httpx-toolkit",
    "jwt_tool": "jwt-tool",
    "katana": "katana",
    "ldapsearch": "ldap-utils",
    "lynis": "lynis",
    "masscan": "masscan",
    "massdns": "massdns",
    "microburst": "powershell",
    "mitmproxy": "mitmproxy",
    "naabu": "naabu",
    "netdiscover": "netdiscover",
    "nikto": "nikto",
    "nmap": "nmap",
    "nuclei": "nuclei",
    "searchsploit": "exploitdb",
    "semgrep": "semgrep",
    "sherlock": "sherlock",
    "smbclient": "smbclient",
    "smbmap": "smbmap",
    "snort": "snort",
    "sslyze": "sslyze",
    "subfinder": "subfinder",
    "suricata": "suricata",
    "tcpdump": "tcpdump",
    "testssl": "testssl.sh",
    "theharvester": "theharvester",
    "tshark": "tshark",
    "wafw00f": "wafw00f",
    "waybackurls": "waybackurls",
    "whatweb": "whatweb",
    "whois": "whois",
    "wpscan": "wpscan",
}

_DEBIAN_UBUNTU_APT_PACKAGES: dict[str, str] = {
    "adb": "adb",
    "arp_scan": "arp-scan",
    "ldapsearch": "ldap-utils",
    "lynis": "lynis",
    "masscan": "masscan",
    "netdiscover": "netdiscover",
    "nikto": "nikto",
    "nmap": "nmap",
    "smbclient": "smbclient",
    "snort": "snort",
    "suricata": "suricata",
    "tcpdump": "tcpdump",
    "tshark": "tshark",
    "whois": "whois",
}

_ARCH_PACMAN_PACKAGES: dict[str, str] = {
    "adb": "android-tools",
    "arp_scan": "arp-scan",
    "bandit": "bandit",
    "gitleaks": "gitleaks",
    "ldapsearch": "openldap",
    "lynis": "lynis",
    "masscan": "masscan",
    "mitmproxy": "mitmproxy",
    "nmap": "nmap",
    "smbclient": "smbclient",
    "suricata": "suricata",
    "tcpdump": "tcpdump",
    "trivy": "trivy",
    "tshark": "wireshark-cli",
    "whois": "whois",
    "zeek": "zeek",
}

_WINDOWS_WINGET_PACKAGES: dict[str, str] = {
    "adb": "Google.PlatformTools",
    "nmap": "Insecure.Nmap",
    "trivy": "AquaSecurity.Trivy",
    "tshark": "WiresharkFoundation.Wireshark",
}


def get_install_guidance(
    *,
    key: str,
    binary: str | None,
    os_support: tuple[str, ...],
    fallback_hint: str | None,
    env_info: EnvironmentInfo,
) -> InstallGuidance:
    """Return accurate, OS-specific manual install guidance without mutating the host."""

    custom_env = f"WIREFOX_BINARY_{key.upper()}"
    target_os = env_info.os
    os_supported = not os_support or target_os in os_support

    if not os_supported:
        supported_list = ", ".join(os_support)
        return InstallGuidance(
            environment=env_info.environment,
            os_supported=False,
            command=None,
            notes=(
                f"{key} targets {supported_list}; it is not natively supported on {env_info.environment}. "
                f"Run WireFox on {supported_list} (or WSL2/container for Linux tools), or point {custom_env} to a compatible wrapper."
            ),
            custom_path_env=custom_env,
        )

    effective_distro = env_info.distro if env_info.is_docker and env_info.distro else env_info.environment
    command: str | None = None
    notes: str | None = None

    if effective_distro == "kali":
        pkg = _KALI_APT_PACKAGES.get(key)
        fallback = _GO_INSTALL.get(key) or _PIPX_INSTALL.get(key) or fallback_hint
        if pkg:
            command = f"sudo apt-get update && sudo apt-get install -y --no-upgrade {pkg}"
            if key == "httpx":
                notes = (
                    "Kali packages ProjectDiscovery httpx as 'httpx-toolkit' to avoid colliding with python3-httpx. "
                    f"Fallback: {fallback}"
                )
            elif key == "ghidra":
                notes = (
                    "Kali's ghidra package installs analyzeHeadless at /usr/share/ghidra/support/analyzeHeadless "
                    "(requires JDK 17+). You can also set WIREFOX_GHIDRA_HEADLESS_PATH."
                )
            elif key == "microburst":
                notes = (
                    "After installing PowerShell (pwsh), install the MicroBurst module via "
                    "`pwsh -Command \"Install-Module MicroBurst -Scope CurrentUser\"`."
                )
            elif fallback and fallback != command:
                notes = f"Verify package availability with `apt-cache show {pkg}`. Upstream alternative: {fallback}"
        else:
            command = fallback
            notes = "Not guaranteed in default Kali apt repositories; install via upstream runtime or set custom binary path."

    elif effective_distro in {"debian", "ubuntu"}:
        pkg = _DEBIAN_UBUNTU_APT_PACKAGES.get(key)
        if pkg:
            command = f"sudo apt-get update && sudo apt-get install -y --no-upgrade {pkg}"
        else:
            command = _GO_INSTALL.get(key) or _PIPX_INSTALL.get(key) or fallback_hint

    elif effective_distro == "arch":
        pkg = _ARCH_PACMAN_PACKAGES.get(key)
        if pkg:
            command = f"sudo pacman -S --needed {pkg}"
        else:
            command = _GO_INSTALL.get(key) or _PIPX_INSTALL.get(key) or fallback_hint

    elif env_info.environment == "windows":
        winget_id = _WINDOWS_WINGET_PACKAGES.get(key)
        if winget_id:
            command = f"winget install --id {winget_id} -e --accept-package-agreements --accept-source-agreements"
        elif key in _GO_INSTALL:
            command = _GO_INSTALL[key]
        elif key in _PIPX_INSTALL:
            command = _PIPX_INSTALL[key]
        else:
            command = fallback_hint
        if key in {"masscan", "snort", "suricata", "testssl", "whois"}:
            notes = "Windows support may require official release binaries or WSL2; verify PATH or set custom binary path."

    elif env_info.environment == "macos":
        command = _GO_INSTALL.get(key) or _PIPX_INSTALL.get(key) or fallback_hint

    else:
        command = _GO_INSTALL.get(key) or _PIPX_INSTALL.get(key) or fallback_hint

    if env_info.is_docker:
        docker_cmd = command.removeprefix("sudo ") if command else None
        if docker_cmd and "apt-get install -y --no-upgrade " in docker_cmd:
            docker_cmd = docker_cmd.replace(
                "apt-get install -y --no-upgrade ",
                "apt-get install -y --no-install-recommends ",
            )
        base_note = (
            f"Running inside Docker ({effective_distro}). Extend your Dockerfile rather than installing into a running container"
        )
        if docker_cmd:
            command = docker_cmd
            notes = f"{base_note}. Suggested Dockerfile step: `RUN {docker_cmd}`" + (
                f" ({notes})" if notes else ""
            )
        else:
            notes = base_note

    if not notes and binary:
        notes = f"Or configure an existing installation via {custom_env} or WIREFOX_TOOL_PATHS."

    return InstallGuidance(
        environment=env_info.environment,
        os_supported=True,
        command=command,
        notes=notes,
        custom_path_env=custom_env,
    )
