#!/usr/bin/env bash
set -euo pipefail

# Opt-in helper installer for WireFox external tools on Debian/Ubuntu.
# Never invoked automatically by WireFox. Review before running.

PROFILE="minimal"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: debian-ubuntu.sh [--profile minimal|recon|web|code|cloud|net|all] [--dry-run]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:?missing profile}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

run_cmd() {
  echo "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

has_group() {
  [[ "$PROFILE" == "all" || "$PROFILE" == "$1" ]]
}

echo "[wirefox-install:debian-ubuntu] profile=$PROFILE dry_run=$DRY_RUN"

if has_group "minimal"; then
  run_cmd sudo apt-get update
  run_cmd sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nmap dnsutils whois jq pipx golang-go tshark
  echo "# Note: ProjectDiscovery v2/v3 Go tools require Go 1.22+; install upstream Go tarball if distro golang-go is older."
fi

if has_group "recon"; then
  run_cmd go install -v github.com/ffuf/ffuf/v2@latest
  run_cmd go install -v github.com/OJ/gobuster/v3@latest
  run_cmd go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  run_cmd go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
  run_cmd go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
  run_cmd go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
  run_cmd go install -v github.com/sensepost/gowitness@latest
  run_cmd pipx install fierce
  run_cmd pipx install dnsrecon
  run_cmd pipx install dirsearch
  run_cmd pipx install dnsgen
  echo "# Optional native packages (Kali apt, Cargo, or source build): feroxbuster, massdns"
fi

if has_group "web"; then
  run_cmd go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  run_cmd go install -v github.com/projectdiscovery/katana/cmd/katana@latest
  run_cmd go install -v github.com/hahwul/dalfox/v2@latest
  run_cmd pipx install arjun
  run_cmd pipx install sslyze
  run_cmd pipx install mitmproxy
  run_cmd pipx install schemathesis
fi

if has_group "code"; then
  run_cmd pipx install bandit
  run_cmd pipx install semgrep
  run_cmd pipx install checkov
  run_cmd pipx install detect-secrets
  run_cmd go install -v github.com/securego/gosec/v2/cmd/gosec@latest
fi

if has_group "cloud"; then
  run_cmd pipx install prowler
  run_cmd pipx install cloudsplaining
  run_cmd pipx install roadrecon
  run_cmd pipx install bloodhound
fi

if has_group "net"; then
  run_cmd sudo DEBIAN_FRONTEND=noninteractive apt-get install -y tshark tcpdump suricata snort netdiscover arp-scan adb
fi

echo "[wirefox-install:debian-ubuntu] Ensure \"\$HOME/go/bin\" and \"\$HOME/.local/bin\" are in PATH (run 'pipx ensurepath')."
echo "[wirefox-install:debian-ubuntu] finished. Run 'wirefox doctor' to verify discovered binaries."
