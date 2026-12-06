# Installation Guide

WireFox MCP requires **Python 3.12+**. External security binaries and third-party APIs are **not** bundled inside the package; adapters report `NOT_INSTALLED`, `API_KEY_REQUIRED` or `CONFIGURATION_ERROR` honestly until their dependency is present.

## 1. Core Python Environment

```bash
git clone https://github.com/GonchiJoshnaVardhanReddy/wirefox-mcp.git
cd wirefox-mcp
python -m venv .venv

# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

Optional PostgreSQL support:

```bash
pip install -e ".[postgres]"
```

Initialize persistence, detect your host environment, and audit existing integrations:

```bash
cp .env.example .env
wirefox db init
wirefox tools discover
wirefox doctor
wirefox tools install-plan --profile all
```

WireFox automatically detects whether it is running on **Kali Linux**, **Arch Linux**, **Debian**, **Ubuntu**, **Windows**, **macOS**, or inside **Docker**:

- **Existing binaries are preserved (`READY`)**: Before recommending any installation, WireFox resolves custom overrides, `PATH`, and platform-specific directories (`~/go/bin`, `~/.local/bin`, `/usr/sbin`, `/usr/share/ghidra/support`, etc.), checks the binary version, validates runtime dependencies, executes a non-destructive health probe, and checks adapter compatibility. Compatible installations report `READY` and are never reinstalled, upgraded, replaced, or overwritten.
- **Missing tools (`NOT_INSTALLED`)**: Only genuinely missing integrations report `NOT_INSTALLED` with OS-tailored manual installation commands.
- **No automatic installs**: WireFox never automatically installs, upgrades, replaces, or removes external security tools. Explicit operator approval is always required.
- **API & MCP checks**: API adapters validate credentials/configuration without exposing secrets; MCP integrations (`burp_suite`, `caido_mcp`) report configured, enabled, and reachability state honestly.

### Platform Support vs. Verified Testing Status

| Category | Platforms | Current Status |
| --- | --- | --- |
| **Verified in build environment** | Windows 11 (`AMD64`, Python 3.15) | Live-verified via full `pytest` suite, `ruff`, `mypy`, `wirefox.exe` readiness commands, STDIO handshake, and `windows.ps1 -DryRun`. |
| **Generally supported (portable Linux & POSIX logic)** | Kali Linux, Debian, Ubuntu, Arch Linux, generic Linux (e.g., Fedora/Alpine fallback to `linux`), macOS, Docker | Cross-distribution detection, fallback to generic `linux`, path discovery, and install guidance are implemented and verified in automated unit/integration tests with mocks; not yet live-executed on native Linux/macOS hosts in this workspace. |

On unknown or non-Debian/non-Arch Linux distributions, WireFox automatically falls back to `environment="linux"` (`os="linux"`) and discovers existing binaries via `WIREFOX_BINARY_<KEY>`, `WIREFOX_TOOL_PATHS`, `PATH`, `/usr/local/bin`, `/usr/bin`, `/usr/sbin`, `/sbin`, `~/.local/bin`, `~/go/bin`, and `~/.cargo/bin` without requiring any specific package manager.

## 2. Opt-In External Tool Installers (Missing Tools Only)

WireFox never downloads or executes package managers automatically. Curated, profile-based opt-in helper scripts live under [`scripts/install/`](../scripts/install/README.md). Each script checks for existing binaries first, skips ready tools without upgrading (`--no-upgrade` / `--needed`), verifies package existence (e.g. `apt-cache show` on Kali rather than assuming a package exists), and requires explicit operator approval (`--yes` / `-Yes` or confirmation prompt):

| Platform | Script | Package / Runtime Managers |
| --- | --- | --- |
| Kali Linux | [`scripts/install/kali.sh`](../scripts/install/kali.sh) | `apt-get --no-upgrade`, `pipx`, `go install` |
| Debian / Ubuntu | [`scripts/install/debian-ubuntu.sh`](../scripts/install/debian-ubuntu.sh) | `apt-get --no-upgrade` (delegates to `kali.sh` on Kali), `pipx`, `go install` |
| Arch Linux | [`scripts/install/arch.sh`](../scripts/install/arch.sh) | `pacman -S --needed`, `pipx`, `go install` |
| Windows | [`scripts/install/windows.ps1`](../scripts/install/windows.ps1) | `winget`, `pipx`, `go install` |

Always preview missing tools before approving installation:

```bash
# Kali Linux / Debian / Ubuntu
bash scripts/install/kali.sh --profile recon --dry-run
# Approve explicitly when ready:
# bash scripts/install/kali.sh --profile recon --yes

# Windows PowerShell
.\scripts\install\windows.ps1 -Profile recon -DryRun
```

Profiles: `minimal`, `recon`, `web`, `code`, `cloud`, `net`, and `all`.

### Kali Linux Specifics & Custom Binary Paths

- **`httpx` vs `httpx-toolkit`**: Kali packages ProjectDiscovery's `httpx` as `httpx-toolkit` so it does not conflict with Python's `python3-httpx` (`/usr/bin/httpx`). WireFox automatically detects and avoids Python's `httpx` wrapper and uses `httpx-toolkit` when present.
- **`testssl` & `ghidra`**: Kali installs `testssl.sh` as `/usr/bin/testssl` and Ghidra's headless runner under `/usr/share/ghidra/support/analyzeHeadless`; both are discovered automatically without duplicating binaries.
- **Manually configured / non-standard paths**: Point WireFox at any existing user-managed binary without modifying system config or `PATH`:

```bash
export WIREFOX_BINARY_HTTPX=/opt/tools/httpx
export WIREFOX_BINARY_GHIDRA=/opt/ghidra/support/analyzeHeadless
# Or set multiple overrides at once (JSON object or comma-separated key=path):
export WIREFOX_TOOL_PATHS='{"nuclei":"/usr/local/bin/nuclei","subfinder":"/home/kali/go/bin/subfinder"}'
```

## 3. External Runtimes & Platform Notes

- **Go (`1.22+`)**: Required if installing ProjectDiscovery (`subfinder`, `httpx`, `dnsx`, `naabu`, `nuclei`, `katana`), `dalfox`, `hakrawler`, `gospider`, `gowitness`, `gosec`, etc. via `go install`. Ensure `$GOPATH/bin` (`~/go/bin` or `%USERPROFILE%\go\bin`) is on `PATH`.
- **Python `pipx`**: Recommended for isolated CLI tools (`bandit`, `checkov`, `detect-secrets`, `dirsearch`, `dnsgen`, `mitmproxy`, `schemathesis`, `sslyze`, `arjun`, `prowler`, `cloudsplaining`, `roadtools`, `drozer`).
- **Node.js (`20+`)**: Optional, needed only for JS tooling or `npx` STDIO MCP servers such as Caido MCP.
- **JDK (`17+`)**: Required by OWASP Dependency-Check (`dependency_check`), Ghidra (`analyzeHeadless` / `WIREFOX_GHIDRA_HEADLESS_PATH`) and Java-based Burp STDIO proxies.
- **Linux / macOS-only tools**: `tcpdump`, `netdiscover`, `arp-scan` and `lynis` primarily target Unix/Linux systems. On Windows, WireFox keeps `netdiscover`/`arp-scan`/`tcpdump` as `NOT_INSTALLED` unless available via WSL/compatible wrappers, and surfaces OS compatibility in `os_support` metadata.
- **TShark / Wireshark & ADB**: Cross-platform (`apt install tshark adb`, `pacman -S wireshark-cli android-tools`, or `winget install WiresharkFoundation.Wireshark`). Live network captures and mobile device inspection require mandatory explicit `--authorize interface:<name>` or `--authorize device:<serial>` scope entries.

## 4. Docker Deployment

The provided [`Dockerfile`](../Dockerfile) installs WireFox on `python:3.12-slim` with PostgreSQL support and an unprivileged `wirefox` user. No external security tools are installed inside the base image; extend it in your own `Dockerfile` if containerized tool execution is required. See [Deployment](deployment.md).
