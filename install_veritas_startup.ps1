<#
.SYNOPSIS
  Opt-in, per-user autostart for VERITAS-GATE (no administrator rights, nothing system-wide).

.DESCRIPTION
  Creates (or removes with -Uninstall) one shortcut in the CURRENT USER's Startup folder that runs launch_veritas_gate.pyw.
  Nothing is written anywhere else. The build and the test-suite never run this script against the real Startup folder:
  they pass -StartupDir with a temporary directory, or -WhatIf.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install_veritas_startup.ps1
  powershell -ExecutionPolicy Bypass -File .\install_veritas_startup.ps1 -Uninstall
  powershell -ExecutionPolicy Bypass -File .\install_veritas_startup.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Uninstall,
    [string]$StartupDir = "",
    [string]$PythonW = "",
    [string]$Launcher = ""
)

$ErrorActionPreference = "Stop"
$name = "VERITAS-GATE.lnk"

if ([string]::IsNullOrEmpty($StartupDir)) {
    $StartupDir = [Environment]::GetFolderPath("Startup")   # the current user's folder, never the all-users one
}
if ([string]::IsNullOrEmpty($Launcher)) {
    $Launcher = Join-Path $PSScriptRoot "launch_veritas_gate.pyw"
}
$shortcut = Join-Path $StartupDir $name

if ($Uninstall) {
    if (Test-Path -LiteralPath $shortcut) {
        if ($PSCmdlet.ShouldProcess($shortcut, "Remove startup shortcut")) {
            Remove-Item -LiteralPath $shortcut -Force
            Write-Output "removed: $shortcut"
        }
    } else {
        Write-Output "nothing to remove: $shortcut"
    }
    exit 0
}

if ([string]::IsNullOrEmpty($PythonW)) {
    $found = Get-Command pythonw.exe -ErrorAction SilentlyContinue
    if ($null -eq $found) {
        Write-Error "pythonw.exe was not found on PATH. Install Python 3.12+ or pass -PythonW <path>."
        exit 1
    }
    $PythonW = $found.Source
}
if (-not (Test-Path -LiteralPath $Launcher)) {
    Write-Error "launcher not found: $Launcher"
    exit 1
}

if ($PSCmdlet.ShouldProcess($shortcut, "Create startup shortcut for $Launcher")) {
    New-Item -ItemType Directory -Force -Path $StartupDir | Out-Null
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($shortcut)
    $link.TargetPath = $PythonW
    $link.Arguments = '"' + $Launcher + '" --proxy'   # logon starts the headless proxy, not the Tk control panel
    $link.WorkingDirectory = Split-Path -Parent $Launcher
    $link.Description = "VERITAS-GATE local privacy gateway (127.0.0.1)"
    $link.Save()
    Write-Output "installed: $shortcut"
}
exit 0
