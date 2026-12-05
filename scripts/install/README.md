# Opt-in External Security Tool Installers

WireFox never auto-installs third-party binaries or packages at runtime.
The helper scripts in this directory are strictly **opt-in** utilities for
operators preparing a workstation or container image.

## Available Scripts

- [`arch.sh`](arch.sh) — Arch Linux (`pacman`, `pipx`, `go install`, npm helpers)
- [`debian-ubuntu.sh`](debian-ubuntu.sh) — Debian / Ubuntu (`apt`, `pipx`, `go install`, npm helpers)
- [`windows.ps1`](windows.ps1) — Windows PowerShell (`winget`, `pipx`, `go install`, npm helpers)

## Safety & Support Guidelines

1. Inspect any script and run with `--dry-run` (or `-DryRun` on Windows) before executing it.
2. Some tools require external runtimes (Go 1.22+, Python 3.12+ / `pipx`, Node.js 20+, JDK 17+ for Ghidra, Docker).
3. Some tools have platform constraints: e.g. `netdiscover`, `arp-scan`, `tcpdump`, and `lynis` primarily target Linux/macOS hosts, while `zeek` and `suricata` are native on Linux. WireFox's `tools_status` reports `NOT_INSTALLED` or OS compatibility notes cleanly when a binary is unavailable.
4. Keep credentials and tokens out of shell history; store them in WireFox's `.env` or secret store instead.
