<#
.SYNOPSIS
Opt-in helper installer for WireFox external tools on Windows.
Never invoked automatically by WireFox. Discovers existing binaries first, skips
already-installed tools without overwriting/upgrading them, and requires operator approval.
#>
[CmdletBinding()]
param(
    [ValidateSet("minimal", "recon", "web", "code", "cloud", "net", "all")]
    [string]$Profile = "minimal",
    [switch]$DryRun,
    [switch]$Yes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script:SkippedTools = [System.Collections.Generic.List[string]]::new()
$script:PlannedSteps = [System.Collections.Generic.List[pscustomobject]]::new()

function Refresh-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $goBin = Join-Path $env:USERPROFILE "go\bin"
    $localBin = Join-Path $env:USERPROFILE ".local\bin"
    $nmapDir = Join-Path $env:ProgramFiles "Nmap"
    $wiresharkDir = Join-Path $env:ProgramFiles "Wireshark"
    $env:PATH = "$machine;$user;$goBin;$localBin;$nmapDir;$wiresharkDir"
}

Refresh-SessionPath

function Find-ExistingTool {
    param([string[]]$CandidateNames)
    foreach ($name in $CandidateNames) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) {
            $source = $cmd.Source
            if ($source -and $source -match "WindowsApps" -and (Test-Path $source)) {
                if ((Get-Item $source).Length -eq 0) {
                    continue
                }
            }
            return $source
        }
    }
    return $null
}

function Add-InstallStepIfMissing {
    param(
        [string]$Label,
        [string[]]$CheckBinaries,
        [string]$Command,
        [string[]]$Arguments
    )
    $existing = Find-ExistingTool $CheckBinaries
    if ($existing) {
        $script:SkippedTools.Add("$Label ($existing)")
        return
    }
    foreach ($planned in $script:PlannedSteps) {
        if ($planned.Label -eq $Label) {
            return
        }
    }
    $script:PlannedSteps.Add([pscustomobject]@{
        Label = $Label
        Command = $Command
        Arguments = $Arguments
    })
}

function Invoke-Step {
    param([string]$Command, [string[]]$Arguments)
    Write-Host ("+ " + $Command + " " + ($Arguments -join " "))
    $global:LASTEXITCODE = 0
    & $Command @Arguments
    $code = $LASTEXITCODE
    # winget returns -1978335189 (0x8A15002B) when package is already installed/no update available.
    if ($Command -eq "winget" -and $code -eq -1978335189) {
        Write-Host "[wirefox-install:windows] winget reports package already present."
        return
    }
    if ($code -ne 0) {
        throw "Command failed with exit code ${code}: $Command $($Arguments -join ' ')"
    }
}

function Has-Group {
    param([string]$Name)
    return ($Profile -eq "all" -or $Profile -eq $Name)
}

Write-Host "[wirefox-install:windows] Profile=$Profile DryRun=$DryRun"

if (Has-Group "minimal") {
    Add-InstallStepIfMissing "nmap" @("nmap.exe", "nmap") "winget" @("install", "--id", "Insecure.Nmap", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Add-InstallStepIfMissing "tshark" @("tshark.exe", "tshark") "winget" @("install", "--id", "WiresharkFoundation.Wireshark", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Add-InstallStepIfMissing "go" @("go.exe", "go") "winget" @("install", "--id", "GoLang.Go", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Add-InstallStepIfMissing "pipx" @("pipx.exe", "pipx") "python" @("-m", "pip", "install", "--user", "pipx")
}

if (Has-Group "recon") {
    Add-InstallStepIfMissing "ffuf" @("ffuf.exe", "ffuf") "go" @("install", "-v", "github.com/ffuf/ffuf/v2@latest")
    Add-InstallStepIfMissing "gobuster" @("gobuster.exe", "gobuster") "go" @("install", "-v", "github.com/OJ/gobuster/v3@latest")
    Add-InstallStepIfMissing "subfinder" @("subfinder.exe", "subfinder") "go" @("install", "-v", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
    Add-InstallStepIfMissing "httpx" @("httpx.exe", "httpx") "go" @("install", "-v", "github.com/projectdiscovery/httpx/cmd/httpx@latest")
    Add-InstallStepIfMissing "dnsx" @("dnsx.exe", "dnsx") "go" @("install", "-v", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest")
    Add-InstallStepIfMissing "naabu" @("naabu.exe", "naabu") "go" @("install", "-v", "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest")
    Add-InstallStepIfMissing "gowitness" @("gowitness.exe", "gowitness") "go" @("install", "-v", "github.com/sensepost/gowitness@latest")
    Add-InstallStepIfMissing "dirsearch" @("dirsearch.exe", "dirsearch") "pipx" @("install", "dirsearch")
    Add-InstallStepIfMissing "dnsgen" @("dnsgen.exe", "dnsgen") "pipx" @("install", "dnsgen")
}

if (Has-Group "web") {
    Add-InstallStepIfMissing "nuclei" @("nuclei.exe", "nuclei") "go" @("install", "-v", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
    Add-InstallStepIfMissing "katana" @("katana.exe", "katana") "go" @("install", "-v", "github.com/projectdiscovery/katana/cmd/katana@latest")
    Add-InstallStepIfMissing "dalfox" @("dalfox.exe", "dalfox") "go" @("install", "-v", "github.com/hahwul/dalfox/v2@latest")
    Add-InstallStepIfMissing "arjun" @("arjun.exe", "arjun") "pipx" @("install", "arjun")
    Add-InstallStepIfMissing "sslyze" @("sslyze.exe", "sslyze") "pipx" @("install", "sslyze")
    Add-InstallStepIfMissing "mitmproxy" @("mitmdump.exe", "mitmdump") "pipx" @("install", "mitmproxy")
    Add-InstallStepIfMissing "schemathesis" @("schemathesis.exe", "schemathesis") "pipx" @("install", "schemathesis")
}

if (Has-Group "code") {
    Add-InstallStepIfMissing "trivy" @("trivy.exe", "trivy") "winget" @("install", "--id", "AquaSecurity.Trivy", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Add-InstallStepIfMissing "bandit" @("bandit.exe", "bandit") "pipx" @("install", "bandit")
    Add-InstallStepIfMissing "checkov" @("checkov.exe", "checkov") "pipx" @("install", "checkov")
    Add-InstallStepIfMissing "detect_secrets" @("detect-secrets.exe", "detect-secrets") "pipx" @("install", "detect-secrets")
    Add-InstallStepIfMissing "gosec" @("gosec.exe", "gosec") "go" @("install", "-v", "github.com/securego/gosec/v2/cmd/gosec@latest")
}

if (Has-Group "cloud") {
    Add-InstallStepIfMissing "prowler" @("prowler.exe", "prowler") "pipx" @("install", "prowler")
    Add-InstallStepIfMissing "cloudsplaining" @("cloudsplaining.exe", "cloudsplaining") "pipx" @("install", "cloudsplaining")
    Add-InstallStepIfMissing "roadtools" @("roadrecon.exe", "roadrecon") "pipx" @("install", "roadrecon")
}

if (Has-Group "net") {
    Add-InstallStepIfMissing "tshark" @("tshark.exe", "tshark") "winget" @("install", "--id", "WiresharkFoundation.Wireshark", "-e", "--accept-package-agreements", "--accept-source-agreements")
    Add-InstallStepIfMissing "adb" @("adb.exe", "adb") "winget" @("install", "--id", "Google.PlatformTools", "-e", "--accept-package-agreements", "--accept-source-agreements")
}

Write-Host ""
Write-Host ("Already installed & skipped (" + $script:SkippedTools.Count + "):")
foreach ($item in $script:SkippedTools) {
    Write-Host ("  [READY/SKIP] " + $item)
}

Write-Host ""
Write-Host ("Missing tools planned (" + $script:PlannedSteps.Count + "):")
foreach ($step in $script:PlannedSteps) {
    Write-Host ("  + " + $step.Command + " " + ($step.Arguments -join " "))
}

if ($script:PlannedSteps.Count -eq 0) {
    Write-Host "[wirefox-install:windows] Nothing missing to install."
    exit 0
}

if ($DryRun) {
    Write-Host "[wirefox-install:windows] Dry run complete; no changes were made."
    exit 0
}

if (-not $Yes) {
    $reply = Read-Host "Approve installing only the missing tools listed above without overwriting existing installations? [y/N]"
    if ($reply -notin @("y", "Y", "yes", "YES")) {
        throw "Aborted: operator approval not granted."
    }
}

foreach ($step in $script:PlannedSteps) {
    Invoke-Step $step.Command $step.Arguments
    Refresh-SessionPath
}

Write-Host "[wirefox-install:windows] finished. Note: Linux-only tools (netdiscover, arp-scan, tcpdump) require WSL2/Linux. Run 'wirefox tools discover' to verify."
