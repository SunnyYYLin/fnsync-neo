<#
.SYNOPSIS
    Uninstalls FnSync ARM64 for the current Windows user.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [string]$DataDir = "",
    [switch]$PurgeData
)

$ErrorActionPreference = "Continue"

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\FnSync-ARM64"
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $env:LOCALAPPDATA "FnSync"
}

Write-Host "=== 卸载 飞牛同步 ARM64 ===" -ForegroundColor Cyan

# 1. Stop FnSync ARM64 processes cleanly
foreach ($procName in @("fnsync-gui", "fnsync-app")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 600

# 2. Unregister trim_menu_ext.dll
$menuDll = Join-Path $InstallDir "trim_menu_ext.dll"
$regsvr = Join-Path $env:SystemRoot "System32\regsvr32.exe"
if ((Test-Path $menuDll) -and (Test-Path $regsvr)) {
    & $regsvr /s /u $menuDll
}

# 3. Remove Sparse MSIX if installed
Get-AppxPackage -Name "com.fnsync.arm64" -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue

# 4. Clean shortcuts
$startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\飞牛同步 ARM64"
if (Test-Path $startMenuDir) {
    Remove-Item -Recurse -Force $startMenuDir
}
$desktopLink = Join-Path ([Environment]::GetFolderPath("Desktop")) "飞牛同步 ARM64.lnk"
if (Test-Path $desktopLink) {
    Remove-Item -Force $desktopLink
}

# 5. Clean HKCU Run & Uninstall registry entries
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "FnSyncArm64" -ErrorAction SilentlyContinue
Remove-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FnSyncArm64" -Force -ErrorAction SilentlyContinue

# 6. Remove installed binaries (if running from inside InstallDir, schedule cleanup after exit)
if (Test-Path $InstallDir) {
    try {
        Remove-Item -Recurse -Force $InstallDir -ErrorAction Stop
    } catch {
        Start-Process -FilePath "cmd.exe" -ArgumentList "/c ping 127.0.0.1 -n 3 >nul & rmdir /s /q `"$InstallDir`"" -WindowStyle Hidden
    }
}

if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force $DataDir -ErrorAction SilentlyContinue
    Write-Host "已清除本地配置与状态数据: $DataDir"
} else {
    Write-Host "保留配置与同步数据库 (如需一并删除请使用 -PurgeData): $DataDir"
}

Write-Host "卸载完成。" -ForegroundColor Green
