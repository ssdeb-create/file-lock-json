<#
.SYNOPSIS
    Installs File Lock Auto Backup on Windows 11 (NT build >= 22000 ONLY).

.DESCRIPTION
    - Verifies Windows 11 (build >= 22000); explicitly refuses Windows 10 and older.
    - Installs the bundled filelock-backup.exe (and File Lock MCP helper) into %LOCALAPPDATA%\Programs\FileLockBackup.
    - Creates Start Menu and optional Desktop shortcuts launching File Lock in app mode.
    - Optionally registers the periodic Windows Task Scheduler backup task.
    - Pure Windows PowerShell 5.1 compatible.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install-windows11.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install-windows11.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [string]$WebUrl = "https://file-lock-json.vercel.app",
    [string]$ApiUrl = "https://file-lock-json-sg.onrender.com",
    [switch]$CreateDesktopShortcut,
    [switch]$RegisterSchedule,
    [switch]$SkipShortcut,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$WIN11_MIN_BUILD = 22000

function Get-WindowsBuildNumber {
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    try {
        $props = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
        if ($props.CurrentBuildNumber) {
            return [int]$props.CurrentBuildNumber
        }
    } catch {
        # Fallback to CLR OSVersion below.
    }
    return [int][System.Environment]::OSVersion.Version.Build
}

# Strict Windows 11 gate (refuses Windows 10 and older).
if ($env:OS -ne "Windows_NT") {
    throw "Unsupported operating system. This installer is for Windows 11 (build >= $WIN11_MIN_BUILD) only."
}
$winBuild = Get-WindowsBuildNumber
if ($winBuild -lt $WIN11_MIN_BUILD) {
    throw "Unsupported Windows version (NT build $winBuild). File Lock Desktop Auto Backup requires Windows 11 (build >= $WIN11_MIN_BUILD) or Linux. Windows 10 and older are not supported."
}
Write-Host "[OK] Verified Windows 11 (build $winBuild)." -ForegroundColor Green

if (-not $InstallDir) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\FileLockBackup"
}
$startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$startShortcut = Join-Path $startMenuDir "File Lock & Auto Backup.lnk"
$desktopShortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "File Lock & Auto Backup.lnk"
$exePath = Join-Path $InstallDir "filelock-backup.exe"

if ($Uninstall) {
    if (Test-Path -LiteralPath $exePath) {
        try {
            & $exePath uninstall-schedule | Out-Null
        } catch {
            Write-Host "Could not remove scheduled task automatically: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    foreach ($lnk in @($startShortcut, $desktopShortcut)) {
        if (Test-Path -LiteralPath $lnk) {
            Remove-Item -LiteralPath $lnk -Force
            Write-Host "Removed shortcut: $lnk" -ForegroundColor Green
        }
    }
    if (Test-Path -LiteralPath $InstallDir) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
        Write-Host "Removed install directory: $InstallDir" -ForegroundColor Green
    }
    Write-Host "Uninstall complete. User config/logs in $env:LOCALAPPDATA\FileLockBackup were kept." -ForegroundColor Cyan
    exit 0
}

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$sourceExe = Join-Path $scriptDir "filelock-backup.exe"
$installSourceDir = $scriptDir

if (-not (Test-Path -LiteralPath $sourceExe)) {
    $nestedExe = Join-Path $scriptDir "filelock-backup\filelock-backup.exe"
    if (Test-Path -LiteralPath $nestedExe) {
        $sourceExe = $nestedExe
        $installSourceDir = Join-Path $scriptDir "filelock-backup"
    } else {
        throw "filelock-backup.exe not found next to install-windows11.ps1. Extract the full Windows 11 release zip first."
    }
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path (Join-Path $installSourceDir "*") -Destination $InstallDir -Recurse -Force
Write-Host "[OK] Installed binaries to $InstallDir" -ForegroundColor Green

if (-not (Test-Path -LiteralPath $exePath)) {
    throw "Installation verification failed: $exePath missing."
}

# Add install dir to user PATH if not already present (idempotent).
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
$parts = @($userPath -split ";" | Where-Object { $_ })
if ($parts -notcontains $InstallDir) {
    $newPath = (@($parts) + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "[OK] Added $InstallDir to user PATH." -ForegroundColor Green
}

function New-AppShortcut {
    param(
        [string]$ShortcutPath,
        [string]$TargetExe,
        [string]$Arguments,
        [string]$WorkDir,
        [string]$Description
    )
    $parent = Split-Path -Path $ShortcutPath -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $shell = New-Object -ComObject WScript.Shell
    $sc = $shell.CreateShortcut($ShortcutPath)
    $sc.TargetPath = $TargetExe
    $sc.Arguments = $Arguments
    $sc.WorkingDirectory = $WorkDir
    $sc.Description = $Description
    $sc.Save()
}

if (-not $SkipShortcut) {
    $launchArgs = "open-ui --web-url `"$WebUrl`" --section backup"
    New-AppShortcut `
        -ShortcutPath $startShortcut `
        -TargetExe $exePath `
        -Arguments $launchArgs `
        -WorkDir $InstallDir `
        -Description "File Lock workspace and periodic Google Drive Auto Backup"
    Write-Host "[OK] Created Start Menu shortcut: $startShortcut" -ForegroundColor Green

    if ($CreateDesktopShortcut) {
        New-AppShortcut `
            -ShortcutPath $desktopShortcut `
            -TargetExe $exePath `
            -Arguments $launchArgs `
            -WorkDir $InstallDir `
            -Description "File Lock workspace and periodic Google Drive Auto Backup"
        Write-Host "[OK] Created Desktop shortcut: $desktopShortcut" -ForegroundColor Green
    }
}

if ($RegisterSchedule) {
    & $exePath install-schedule
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to register periodic backup task (exit $LASTEXITCODE)."
    }
    Write-Host "[OK] Registered Windows Task Scheduler job." -ForegroundColor Green
}

Write-Host ""
Write-Host "File Lock Auto Backup installation complete!" -ForegroundColor Cyan
Write-Host "Next steps:" -ForegroundColor White
Write-Host "  1. Open File Lock ($WebUrl) and sign in." -ForegroundColor Gray
Write-Host "  2. In Auto Backup -> Pair PC, generate a pairing token (lfc_bak_...)." -ForegroundColor Gray
Write-Host "  3. Run: `"$exePath`" login --api-url `"$ApiUrl`" --web-url `"$WebUrl`"" -ForegroundColor Gray
Write-Host "  4. Enable your schedule: `"$exePath`" install-schedule" -ForegroundColor Gray
Write-Host "  5. Test preview anytime: `"$exePath`" run --dry-run" -ForegroundColor Gray
