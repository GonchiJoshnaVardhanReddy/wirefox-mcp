#!/usr/bin/env bash
set -euo pipefail

# Opt-in helper installer for WireFox external tools on Kali Linux.
# Never invoked automatically by WireFox.
#
# Behavior guarantees:
# - Discovers existing binaries on PATH and standard system/user directories first.
# - Skips all already-installed tools without reinstalling, upgrading, or overwriting configs.
# - Verifies Kali APT package availability via `apt-cache show` before queueing apt installs.
# - Distinguishes Kali `httpx-toolkit` from Python's `python3-httpx` `/usr/bin/httpx`.
# - Requires explicit operator approval (--yes or interactive confirmation) before any change.

PROFILE="minimal"
DRY_RUN=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: kali.sh [--profile minimal|recon|web|code|cloud|net|all] [--dry-run] [--yes]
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
  if command -v "$name" >/dev/null 2>&1; then
    return 0
  fi
  local dir
  for dir in "/usr/share/ghidra/support" "/opt/ghidra/support" "${HOME}/.pdtm/go/bin" "${HOME}/.cargo/bin"; do
    if [[ -x "${dir}/${name}" ]]; then
      return 0
    fi
  done
  return 1
}

is_python_httpx_wrapper() {
  local bin_path="$1"
  [[ -f "$bin_path" ]] || return 1
  local head
  head="$(head -c 512 "$bin_path" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  [[ "$head" == "#!"* && "$head" == *"python"* && "$head" == *"httpx"* && "$head" != *"httpx-toolkit"* ]]
}

httpx_toolkit_installed() {
  if command -v httpx-toolkit >/dev/null 2>&1; then
    return 0
  fi
  if command -v httpx >/dev/null 2>&1; then
    local resolved
    resolved="$(command -v httpx)"
    if ! is_python_httpx_wrapper "$resolved"; then
      return 0
    fi
  fi
  return 1
}

SKIPPED_TOOLS=()
APT_PACKAGES=()
GO_PACKAGES=()
PIPX_PACKAGES=()
MANUAL_NOTES=()

add_apt_if_available() {
  local label="$1"
  local pkg="$2"
  local fallback="${3:-}"
  if apt-cache show "$pkg" >/dev/null 2>&1; then
    APT_PACKAGES+=("$pkg")
    return 0
  fi
  if [[ -n "$fallback" ]]; then
    MANUAL_NOTES+=("${label}: Kali apt package '${pkg}' not found in cache; fallback: ${fallback}")
  else
    MANUAL_NOTES+=("${label}: Kali apt package '${pkg}' not found in cache; install manually or configure WIREFOX_BINARY_<KEY>.")
  fi
  return 1
}

check_apt_tool() {
  local label="$1"
  local pkg="$2"
  shift 2
  local bin
  for bin in "$@"; do
    if binary_exists "$bin"; then
      SKIPPED_TOOLS+=("${label} ($(command -v "$bin" 2>/dev/null || echo "$bin"))")
      return 0
    fi
  done
  add_apt_if_available "$label" "$pkg" || true
}

check_go_or_apt() {
  local label="$1"
  local pkg="$2"
  local go_mod="$3"
  shift 3
  local bin
  for bin in "$@"; do
    if binary_exists "$bin"; then
      SKIPPED_TOOLS+=("${label} ($(command -v "$bin" 2>/dev/null || echo "$bin"))")
      return 0
    fi
  done
  if [[ -n "$pkg" ]] && apt-cache show "$pkg" >/dev/null 2>&1; then
    APT_PACKAGES+=("$pkg")
  else
    GO_PACKAGES+=("$go_mod")
  fi
}

check_pipx_or_apt() {
  local label="$1"
  local pkg="$2"
  local pipx_pkg="$3"
  shift 3
  local bin
  for bin in "$@"; do
    if binary_exists "$bin"; then
      SKIPPED_TOOLS+=("${label} ($(command -v "$bin" 2>/dev/null || echo "$bin"))")
      return 0
    fi
  done
  if [[ -n "$pkg" ]] && apt-cache show "$pkg" >/dev/null 2>&1; then
    APT_PACKAGES+=("$pkg")
  else
    PIPX_PACKAGES+=("$pipx_pkg")
  fi
}

echo "[wirefox-install:kali] profile=$PROFILE dry_run=$DRY_RUN"

if has_group "minimal"; then
  check_apt_tool "nmap" "nmap" "nmap"
  check_apt_tool "whois" "whois" "whois"
  check_apt_tool "tshark" "tshark" "tshark"
  check_apt_tool "pipx" "pipx" "pipx"
  check_apt_tool "go" "golang" "go"
fi

if has_group "recon"; then
  check_apt_tool "ffuf" "ffuf" "ffuf"
  check_apt_tool "gobuster" "gobuster" "gobuster"
  check_apt_tool "subfinder" "subfinder" "subfinder"
  if httpx_toolkit_installed; then
    SKIPPED_TOOLS+=("httpx ($(command -v httpx-toolkit 2>/dev/null || command -v httpx))")
  else
    add_apt_if_available "httpx" "httpx-toolkit" "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest" || true
  fi
  check_go_or_apt "dnsx" "dnsx" "github.com/projectdiscovery/dnsx/cmd/dnsx@latest" "dnsx"
  check_go_or_apt "naabu" "naabu" "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" "naabu"
  check_apt_tool "gowitness" "gowitness" "gowitness"
  check_apt_tool "eyewitness" "eyewitness" "eyewitness" "EyeWitness" "EyeWitness.py"
  check_apt_tool "fierce" "fierce" "fierce"
  check_apt_tool "dnsrecon" "dnsrecon" "dnsrecon"
  check_apt_tool "dirsearch" "dirsearch" "dirsearch"
  check_pipx_or_apt "dnsgen" "" "dnsgen" "dnsgen"
  check_apt_tool "feroxbuster" "feroxbuster" "feroxbuster"
  check_apt_tool "massdns" "massdns" "massdns"
  check_apt_tool "amass" "amass" "amass"
  check_apt_tool "theharvester" "theharvester" "theHarvester" "theharvester"
  check_go_or_apt "gau" "" "github.com/lc/gau/v2/cmd/gau@latest" "gau"
  check_go_or_apt "waybackurls" "" "github.com/tomnomnom/waybackurls@latest" "waybackurls"
  check_go_or_apt "gotator" "" "github.com/Josue87/gotator@latest" "gotator"
  check_apt_tool "masscan" "masscan" "masscan"
fi

if has_group "web"; then
  check_apt_tool "nuclei" "nuclei" "nuclei"
  check_go_or_apt "katana" "katana" "github.com/projectdiscovery/katana/cmd/katana@latest" "katana"
  check_go_or_apt "dalfox" "dalfox" "github.com/hahwul/dalfox/v2@latest" "dalfox"
  check_apt_tool "arjun" "arjun" "arjun"
  check_apt_tool "sslyze" "sslyze" "sslyze"
  check_apt_tool "mitmproxy" "mitmproxy" "mitmdump"
  check_pipx_or_apt "schemathesis" "" "schemathesis" "schemathesis"
  check_apt_tool "nikto" "nikto" "nikto"
  check_apt_tool "wpscan" "wpscan" "wpscan"
  check_apt_tool "testssl" "testssl.sh" "testssl" "testssl.sh"
  check_apt_tool "wafw00f" "wafw00f" "wafw00f"
  check_apt_tool "whatweb" "whatweb" "whatweb"
  check_go_or_apt "hakrawler" "hakrawler" "github.com/hakluke/hakrawler@latest" "hakrawler"
  check_go_or_apt "gospider" "gospider" "github.com/jaeles-project/gospider@latest" "gospider"
  check_pipx_or_apt "jwt_tool" "jwt-tool" "jwt-tool" "jwt_tool" "jwt_tool.py"
fi

if has_group "code"; then
  check_pipx_or_apt "bandit" "bandit" "bandit" "bandit"
  check_pipx_or_apt "semgrep" "" "semgrep" "semgrep"
  check_pipx_or_apt "checkov" "" "checkov" "checkov"
  check_pipx_or_apt "detect_secrets" "" "detect-secrets" "detect-secrets"
  check_go_or_apt "gosec" "" "github.com/securego/gosec/v2/cmd/gosec@latest" "gosec"
  check_go_or_apt "gitleaks" "gitleaks" "github.com/gitleaks/gitleaks/v8@latest" "gitleaks"
  check_apt_tool "trivy" "trivy" "trivy"
fi

if has_group "cloud"; then
  check_pipx_or_apt "prowler" "" "prowler" "prowler"
  check_pipx_or_apt "cloudsplaining" "" "cloudsplaining" "cloudsplaining"
  check_pipx_or_apt "roadtools" "" "roadrecon" "roadrecon"
  check_pipx_or_apt "bloodhound_python" "bloodhound.py" "bloodhound" "bloodhound-python"
  check_apt_tool "enum4linux_ng" "enum4linux-ng" "enum4linux-ng"
  check_apt_tool "ldapsearch" "ldap-utils" "ldapsearch"
  check_apt_tool "smbclient" "smbclient" "smbclient"
  check_apt_tool "smbmap" "smbmap" "smbmap"
fi

if has_group "net"; then
  check_apt_tool "tshark" "tshark" "tshark"
  check_apt_tool "tcpdump" "tcpdump" "tcpdump"
  check_apt_tool "suricata" "suricata" "suricata"
  check_apt_tool "snort" "snort" "snort"
  check_apt_tool "netdiscover" "netdiscover" "netdiscover"
  check_apt_tool "arp_scan" "arp-scan" "arp-scan"
  check_apt_tool "adb" "adb" "adb"
  check_apt_tool "searchsploit" "exploitdb" "searchsploit"
  check_apt_tool "ghidra" "ghidra" "analyzeHeadless" "ghidra-analyzeHeadless"
fi

echo ""
echo "Already installed & preserved (${#SKIPPED_TOOLS[@]}):"
if [[ "${#SKIPPED_TOOLS[@]}" -gt 0 ]]; then
  for item in "${SKIPPED_TOOLS[@]}"; do
    echo "  [READY/SKIP] $item"
  done
fi

echo ""
echo "Planned installations for missing tools ONLY:"
echo "  APT (--no-upgrade): ${APT_PACKAGES[*]:-none}"
echo "  pipx installs:      ${PIPX_PACKAGES[*]:-none}"
echo "  go installs:        ${GO_PACKAGES[*]:-none}"
if [[ "${#MANUAL_NOTES[@]}" -gt 0 ]]; then
  for note in "${MANUAL_NOTES[@]}"; do
    echo "  [NOTE] $note"
  done
fi

if [[ "${#APT_PACKAGES[@]}" -eq 0 && "${#PIPX_PACKAGES[@]}" -eq 0 && "${#GO_PACKAGES[@]}" -eq 0 ]]; then
  echo "[wirefox-install:kali] Nothing missing to install. Exiting cleanly."
  exit 0
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[wirefox-install:kali] Dry run complete; no changes were made."
  exit 0
fi

if [[ "$ASSUME_YES" -ne 1 ]]; then
  if [[ -t 0 ]]; then
    read -r -p "Approve installing the missing packages listed above without upgrading existing tools? [y/N] " reply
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
  # Deduplicate preserving order
  mapfile -t DEDUP_APT < <(printf '%s\n' "${APT_PACKAGES[@]}" | awk '!seen[$0]++')
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-upgrade "${DEDUP_APT[@]}"
fi

for pkg in "${PIPX_PACKAGES[@]}"; do
  if ! binary_exists pipx; then
    echo "pipx is required to install ${pkg}; install pipx first." >&2
    exit 1
  fi
  pipx install "$pkg"
done

for mod in "${GO_PACKAGES[@]}"; do
  if ! binary_exists go; then
    echo "Go toolchain is required for ${mod}; install golang first." >&2
    exit 1
  fi
  go install -v "$mod"
done

echo "[wirefox-install:kali] Done. Run 'wirefox tools discover' or 'wirefox doctor' to verify readiness."
