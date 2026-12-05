<#
.SYNOPSIS
Opt-in helper installer for WireFox external tools on Windows.
Never invoked automatically by WireFox. Inspect and test with -DryRun first.
#>
[CmdletBinding()]
param(
    [ValidateSet("minimal", "recon", "web", "code", "cloud", "net", "all")]
    [string]$Profile = "minimal",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Step {
    param([string]$Command, [string[]]$Arguments)
    Write-Host ("+ " + $Command + " " + ($Arguments -join " "))
    if (-not $DryRun) {
        $global:LASTEXITCODE = 0
        & $Command @Arguments
        $code = $LASTEXITCODE
        # winget returns -1978335189 (0x8A15002B) when package is already installed/no update available.
        if ($Command -eq "winget" -and $code -eq -1978335189) {
            Write-Host "[wirefox-install:windows] winget reports package already up to date."
            return
        }
        if ($code -ne 0) {
            throw "Command failed with exit code ${code}: $Command $($Arguments -join ' ')"
        }
    }
}

function Refresh-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $goBin = Join-Path $env:USERPROFILE "go\bin"
    $localBin = Join-Path $env:USERPROFILE ".local\bin"
    $env:PATH = "$machine;$user;$goBin;$localBin"
}

function Has-Group {
    param([string]$Name)
    return ($Profile -eq "all" -or $Profile -eq $Name)
}

Write-Host "[wirefox-install:windows] Profile=$Profile DryRun=$DryRun"

if (Has-Group "minimal") {
    Invoke-Step "winget" @("install", "--id", "Insecure.Nmap", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Invoke-Step "winget" @("install", "--id", "WiresharkFoundation.Wireshark", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Invoke-Step "winget" @("install", "--id", "GoLang.Go", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Invoke-Step "python" @("-m", "pip", "install", "--user", "--upgrade", "pipx")
    if (-not $DryRun) {
        Refresh-SessionPath
    }
}

if (Has-Group "recon") {
    Invoke-Step "go" @("install", "-v", "github.com/ffuf/ffuf/v2@latest")
    Invoke-Step "go" @("install", "-v", "github.com/OJ/gobuster/v3@latest")
    Invoke-Step "go" @("install", "-v", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
    Invoke-Step "go" @("install", "-v", "github.com/projectdiscovery/httpx/cmd/httpx@latest")
    Invoke-Step "go" @("install", "-v", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest")
    Invoke-Step "go" @("install", "-v", "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest")
    Invoke-Step "go" @("install", "-v", "github.com/sensepost/gowitness@latest")
    Invoke-Step "pipx" @("install", "dirsearch")
    Invoke-Step "pipx" @("install", "dnsgen")
}

if (Has-Group "web") {
    Invoke-Step "go" @("install", "-v", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
    Invoke-Step "go" @("install", "-v", "github.com/projectdiscovery/katana/cmd/katana@latest")
    Invoke-Step "go" @("install", "-v", "github.com/hahwul/dalfox/v2@latest")
    Invoke-Step "pipx" @("install", "arjun")
    Invoke-Step "pipx" @("install", "sslyze")
    Invoke-Step "pipx" @("install", "mitmproxy")
    Invoke-Step "pipx" @("install", "schemathesis")
}

if (Has-Group "code") {
    Invoke-Step "winget" @("install", "--id", "AquaSecurity.Trivy", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Invoke-Step "pipx" @("install", "bandit")
    Invoke-Step "pipx" @("install", "checkov")
    Invoke-Step "pipx" @("install", "detect-secrets")
    Invoke-Step "go" @("install", "-v", "github.com/securego/gosec/v2/cmd/gosec@latest")
}

if (Has-Group "cloud") {
    Invoke-Step "pipx" @("install", "prowler")
    Invoke-Step "pipx" @("install", "cloudsplaining")
    Invoke-Step "pipx" @("install", "roadrecon")
}

if (Has-Group "net") {
    Invoke-Step "winget" @("install", "--id", "WiresharkFoundation.Wireshark", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Invoke-Step "winget" @("install", "--id", "Google.PlatformTools", "-e", "--accept-package-agreements", "--accept-source-agreements")
}

Write-Host "[wirefox-install:windows] finished. Note: Linux-only tools (netdiscover, arp-scan, tcpdump) require WSL/Linux."
Write-Host "Run 'wirefox doctor' to verify discovered binaries."
