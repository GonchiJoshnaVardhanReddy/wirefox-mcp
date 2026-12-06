# Opt-in External Security Tool Installers

WireFox **never** automatically installs, upgrades, replaces, or removes third-party
binaries or user-managed tool configurations. All scripts in this directory are strictly
**opt-in** helpers for operators preparing a host or container image.

Before proposing any installation, every helper script discovers already-installed
binaries on `PATH` and platform-specific directories (`~/go/bin`, `~/.local/bin`,
`/usr/sbin`, `/usr/share/ghidra/support`, Windows `Program Files`, etc.), skips ready
tools (`--no-upgrade` / `--needed`), and requires explicit operator approval (`--yes` / `-Yes`
or interactive confirmation).

For a full audit of what WireFox sees on your machine right now, run:

```bash
wirefox tools discover
wirefox tools install-plan --profile all
```

## Available Scripts

- [`kali.sh`](kali.sh) — Kali Linux (`apt-get install -y --no-upgrade` verified via `apt-cache show`, `httpx-toolkit` collision handling, plus `pipx`/`go install` fallbacks only for genuinely missing tools)
- [`debian-ubuntu.sh`](debian-ubuntu.sh) — Debian / Ubuntu (delegates to `kali.sh` when `ID=kali`, uses `--no-upgrade`, skips installed binaries)
- [`arch.sh`](arch.sh) — Arch Linux (`pacman -S --needed`, `pipx`, `go install`, skips installed binaries)
- [`windows.ps1`](windows.ps1) — Windows PowerShell (`winget`, `pipx`, `go install`, skips installed binaries & ignores zero-byte Store aliases)

## Safety & Support Guidelines

1. Always preview changes first with `--dry-run` (or `-DryRun` on Windows).
2. Existing installations are never reinstalled or overwritten. If a tool lives outside `PATH`, configure `WIREFOX_BINARY_<TOOL_KEY>` or `WIREFOX_TOOL_PATHS` instead of installing a duplicate copy.
3. Some tools require external runtimes (Go 1.22+, Python 3.12+ / `pipx`, Node.js 20+, JDK 17+ for Ghidra, PowerShell + MicroBurst module, Docker).
4. Keep API keys and tokens out of shell history; store them in WireFox's `.env` or secret store instead.
