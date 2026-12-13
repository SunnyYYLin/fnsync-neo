<#
.SYNOPSIS
    Uninstalls FnSync Neo (Windows ARM64 / x64) for the current Windows user.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [string]$DataDir = "",
    [switch]$PurgeData
)

$ErrorActionPreference = "Continue"

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\FnSync-Neo"
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $env:LOCALAPPDATA "FnSync"
}

Write-Host "=== 卸载 飞牛同步 Neo ===" -ForegroundColor Cyan

# 1. Stop FnSync Neo processes cleanly (never touch official fn-sync-client.exe)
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

# 3. Remove Sparse MSIX if installed (current + legacy IDs)
foreach ($pkgName in @("com.fnsync.neo.arm64", "com.fnsync.neo.x64", "com.fnsync.arm64")) {
    Get-AppxPackage -Name $pkgName -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue
}

# 4. Clean shortcuts (current + legacy)
foreach ($menuName in @("飞牛同步 Neo", "飞牛同步 ARM64")) {
    $dir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$menuName"
    if (Test-Path $dir) {
        Remove-Item -Recurse -Force $dir
    }
}
foreach ($deskName in @("飞牛同步 Neo.lnk", "飞牛同步 ARM64.lnk")) {
    $link = Join-Path ([Environment]::GetFolderPath("Desktop")) $deskName
    if (Test-Path $link) {
        Remove-Item -Force $link
    }
}

# 5. Clean HKCU Run & Uninstall registry entries (current + legacy)
foreach ($runVal in @("FnSyncNeo", "FnSyncArm64")) {
    Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name $runVal -ErrorAction SilentlyContinue
}
foreach ($uninstName in @("FnSyncNeo", "FnSyncArm64")) {
    Remove-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$uninstName" -Force -ErrorAction SilentlyContinue
}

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
