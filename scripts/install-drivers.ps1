<#
.SYNOPSIS
    Downloads, verifies, and installs the signed ViGEmBus virtual gamepad driver
    for Unified Stream Xbox 360 controller passthrough.

.DESCRIPTION
    ViGEmBus is optional and only needed on the host PC if you want remote
    clients to emulate Xbox 360 controllers. This script requires Administrator
    privileges and explicit user consent before downloading or installing.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Yes,
    [string]$InstallerUrl = "https://github.com/nefarius/ViGEmBus/releases/download/v1.22.0/ViGEmBus_1.22.0_x64_x86_arm64.exe",
    [string]$ExpectedSha256 = "C493F67F11F60816F3DFC61E0F33F5131485DF5CA9A26D626E7B9C11B5C2F5AD"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Host "Unified Stream - Optional ViGEmBus Driver Installer" -ForegroundColor Cyan
Write-Host "Driver: Nefarius ViGEmBus v1.22.0 (Xbox 360 Virtual Gamepad)"
Write-Host "Source: $InstallerUrl"
Write-Host ""

if (-not (Test-IsAdministrator)) {
    Write-Error "Administrator privileges are required to install kernel drivers. Re-run PowerShell as Administrator."
    exit 1
}

if (-not $Yes) {
    $reply = Read-Host "Do you consent to download, verify, and install the signed ViGEmBus driver? (yes/no)"
    if ($reply -notin @("y", "yes", "Y", "YES")) {
        Write-Host "Installation cancelled by user." -ForegroundColor Yellow
        exit 0
    }
}

$tempDir = Join-Path $env:TEMP "unified-stream-drivers"
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
$installerPath = Join-Path $tempDir "ViGEmBus_1.22.0_x64_x86_arm64.exe"

try {
    Write-Host "Downloading ViGEmBus installer..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $InstallerUrl -OutFile $installerPath -UseBasicParsing

    Write-Host "Verifying SHA-256 checksum..."
    $actualHash = (Get-FileHash -Path $installerPath -Algorithm SHA256).Hash.ToUpperInvariant()
    $expectedHash = $ExpectedSha256.ToUpperInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch! Expected $expectedHash, got $actualHash. Aborting."
    }
    Write-Host "SHA-256 verified: $actualHash" -ForegroundColor Green

    Write-Host "Verifying Authenticode digital signature..."
    $sig = Get-AuthenticodeSignature -FilePath $installerPath
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw "Authenticode signature is not valid (Status: $($sig.Status)). Aborting."
    }
    Write-Host "Signature valid: $($sig.SignerCertificate.Subject)" -ForegroundColor Green

    if ($PSCmdlet.ShouldProcess($installerPath, "Install ViGEmBus driver")) {
        Write-Host "Launching ViGEmBus installer (interactive/silent)..."
        $proc = Start-Process -FilePath $installerPath -ArgumentList "/passive", "/norestart" -Wait -PassThru
        if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
            throw "ViGEmBus installer exited with code $($proc.ExitCode)."
        }
        Write-Host "ViGEmBus installation completed (exit code $($proc.ExitCode))." -ForegroundColor Green
    }
}
finally {
    if (Test-Path $installerPath) {
        Remove-Item -Path $installerPath -Force -ErrorAction SilentlyContinue
    }
}
