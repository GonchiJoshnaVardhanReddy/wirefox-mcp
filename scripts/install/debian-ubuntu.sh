#!/usr/bin/env bash
set -euo pipefail

# Opt-in helper installer for WireFox external tools on Debian/Ubuntu.
# Automatically delegates to kali.sh when running on Kali Linux.
# Never invoked automatically by WireFox. Requires explicit operator approval.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ -r /etc/os-release ]]; then
  if grep -qiE '^ID=kali$' /etc/os-release; then
    exec bash "${SCRIPT_DIR}/kali.sh" "$@"
  fi
fi

PROFILE="minimal"
DRY_RUN=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: debian-ubuntu.sh [--profile minimal|recon|web|code|cloud|net|all] [--dry-run] [--yes]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:?missing profile}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin:${HOME}/go/bin:${HOME}/.local/bin"

has_group() {
  [[ "$PROFILE" == "all" || "$PROFILE" == "$1" ]]
}

binary_exists() {
  local name="$1"
  command -v "$name" >/dev/null 2>&1
}

SKIPPED_TOOLS=()
APT_PACKAGES=()
PIPX_PACKAGES=()
GO_PACKAGES=()

queue_apt_if_missing() {
  local bin="$1"
  local pkg="$2"
  if binary_exists "$bin"; then
    SKIPPED_TOOLS+=("${bin} ($(command -v "$bin"))")
  else
    APT_PACKAGES+=("$pkg")
  fi
}

queue_go_if_missing() {
  local bin="$1"
  local mod="$2"
  if binary_exists "$bin"; then
    SKIPPED_TOOLS+=("${bin} ($(command -v "$bin"))")
  else
    GO_PACKAGES+=("$mod")
  fi
}

queue_pipx_if_missing() {
  local bin="$1"
  local pkg="$2"
  if binary_exists "$bin"; then
    SKIPPED_TOOLS+=("${bin} ($(command -v "$bin"))")
  else
    PIPX_PACKAGES+=("$pkg")
  fi
}

echo "[wirefox-install:debian-ubuntu] profile=$PROFILE dry_run=$DRY_RUN"

if has_group "minimal"; then
  queue_apt_if_missing nmap nmap
  queue_apt_if_missing dig dnsutils
  queue_apt_if_missing whois whois
  queue_apt_if_missing jq jq
  queue_apt_if_missing pipx pipx
  queue_apt_if_missing go golang-go
  queue_apt_if_missing tshark tshark
fi

if has_group "recon"; then
  queue_go_if_missing ffuf github.com/ffuf/ffuf/v2@latest
  queue_go_if_missing gobuster github.com/OJ/gobuster/v3@latest
  queue_go_if_missing subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  queue_go_if_missing httpx github.com/projectdiscovery/httpx/cmd/httpx@latest
  queue_go_if_missing dnsx github.com/projectdiscovery/dnsx/cmd/dnsx@latest
  queue_go_if_missing naabu github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
  queue_go_if_missing gowitness github.com/sensepost/gowitness@latest
  queue_pipx_if_missing fierce fierce
  queue_pipx_if_missing dnsrecon dnsrecon
  queue_pipx_if_missing dirsearch dirsearch
  queue_pipx_if_missing dnsgen dnsgen
fi

if has_group "web"; then
  queue_go_if_missing nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  queue_go_if_missing katana github.com/projectdiscovery/katana/cmd/katana@latest
  queue_go_if_missing dalfox github.com/hahwul/dalfox/v2@latest
  queue_pipx_if_missing arjun arjun
  queue_pipx_if_missing sslyze sslyze
  queue_pipx_if_missing mitmdump mitmproxy
  queue_pipx_if_missing schemathesis schemathesis
fi

if has_group "code"; then
  queue_pipx_if_missing bandit bandit
  queue_pipx_if_missing semgrep semgrep
  queue_pipx_if_missing checkov checkov
  queue_pipx_if_missing detect-secrets detect-secrets
  queue_go_if_missing gosec github.com/securego/gosec/v2/cmd/gosec@latest
fi

if has_group "cloud"; then
  queue_pipx_if_missing prowler prowler
  queue_pipx_if_missing cloudsplaining cloudsplaining
  queue_pipx_if_missing roadrecon roadrecon
  queue_pipx_if_missing bloodhound-python bloodhound
fi

if has_group "net"; then
  queue_apt_if_missing tshark tshark
  queue_apt_if_missing tcpdump tcpdump
  queue_apt_if_missing suricata suricata
  queue_apt_if_missing snort snort
  queue_apt_if_missing netdiscover netdiscover
  queue_apt_if_missing arp-scan arp-scan
  queue_apt_if_missing adb adb
fi

echo "Already installed & skipped (${#SKIPPED_TOOLS[@]}):"
if [[ "${#SKIPPED_TOOLS[@]}" -gt 0 ]]; then
  for item in "${SKIPPED_TOOLS[@]}"; do
    echo "  [READY/SKIP] $item"
  done
fi

echo "Missing to install:"
echo "  APT (--no-upgrade): ${APT_PACKAGES[*]:-none}"
echo "  pipx:               ${PIPX_PACKAGES[*]:-none}"
echo "  go install:         ${GO_PACKAGES[*]:-none}"

if [[ "${#APT_PACKAGES[@]}" -eq 0 && "${#PIPX_PACKAGES[@]}" -eq 0 && "${#GO_PACKAGES[@]}" -eq 0 ]]; then
  echo "[wirefox-install:debian-ubuntu] Nothing missing to install."
  exit 0
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[wirefox-install:debian-ubuntu] Dry run complete; no changes were made."
  exit 0
fi

if [[ "$ASSUME_YES" -ne 1 ]]; then
  if [[ -t 0 ]]; then
    read -r -p "Approve installing only missing packages without upgrading existing tools? [y/N] " reply
    case "${reply,,}" in
      y|yes) ;;
      *) echo "Aborted: operator approval not granted." >&2; exit 1 ;;
    esac
  else
    echo "Refusing non-interactive install without explicit approval (--yes)." >&2
    exit 1
  fi
fi

if [[ "${#APT_PACKAGES[@]}" -gt 0 ]]; then
  mapfile -t DEDUP_APT < <(printf '%s\n' "${APT_PACKAGES[@]}" | awk '!seen[$0]++')
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-upgrade "${DEDUP_APT[@]}"
fi

for pkg in "${PIPX_PACKAGES[@]}"; do
  pipx install "$pkg"
done

for mod in "${GO_PACKAGES[@]}"; do
  go install -v "$mod"
done

echo "[wirefox-install:debian-ubuntu] Ensure \"\$HOME/go/bin\" and \"\$HOME/.local/bin\" are in PATH (run 'pipx ensurepath')."
echo "[wirefox-install:debian-ubuntu] finished. Run 'wirefox tools discover' to verify discovered binaries."
