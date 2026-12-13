<#
.SYNOPSIS
    Installs FnSync Neo (Windows ARM64 / x64) for the current Windows user.
.DESCRIPTION
    Auto-detects the bundled binary architecture (ARM64 or x64) from fnsync-app.exe PE headers,
    copies executables, shell extensions, and tray assets to %LOCALAPPDATA%\Programs\FnSync-Neo
    (or -InstallDir), registers Explorer context menu COM, creates Start Menu & Desktop shortcuts,
    registers Add/Remove Programs uninstall entry, and optionally enables autostart, migrates
    test data, or registers the Win11 Cloud Files Sparse MSIX identity package.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [string]$DataDir = "",
    [switch]$AutoStart,
    [switch]$MigrateFromTest,
    [switch]$RegisterMsix,
    [switch]$NoLaunch,
    [switch]$CreateDesktopShortcut = $true
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\FnSync-Neo"
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $env:LOCALAPPDATA "FnSync"
}

$appSrc = Join-Path $ScriptDir "fnsync-app.exe"
$ArchLabel = "Windows"
if (Test-Path $appSrc) {
    $fs = [System.IO.File]::OpenRead($appSrc)
    try {
        $br = New-Object System.IO.BinaryReader($fs)
        $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
        $peOffset = $br.ReadInt32()
        $fs.Seek($peOffset + 4, [System.IO.SeekOrigin]::Begin) | Out-Null
        $machine = $br.ReadUInt16()
        if ($machine -eq 0xAA64) { $ArchLabel = "ARM64" }
        elseif ($machine -eq 0x8664) { $ArchLabel = "x64" }
    } finally {
        $fs.Dispose()
    }
}

Write-Host "=== 飞牛同步 Neo ($ArchLabel) 安装程序 ===" -ForegroundColor Cyan
Write-Host "安装目录: $InstallDir"
Write-Host "数据目录: $DataDir"

# 1. Stop any running FnSync Neo processes (NEVER touch official fn-sync-client.exe)
foreach ($procName in @("fnsync-app", "fnsync-gui")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 600

# 2. Copy payload to InstallDir
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "assets") | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

$requiredFiles = @(
    "fnsync-app.exe",
    "fnsync-gui.exe",
    "fnsync-ctl.exe",
    "provider.exe",
    "trim_ext.dll",
    "trim_menu_ext.dll"
)
foreach ($f in $requiredFiles) {
    $src = Join-Path $ScriptDir $f
    if (-not (Test-Path $src)) {
        throw "安装包缺少必需文件: $src"
    }
    Copy-Item $src (Join-Path $InstallDir $f) -Force
}

foreach ($asset in @("provider.ico", "tray_anim_0.ico", "tray_anim_1.ico", "tray_anim_2.ico", "tray_anim_3.ico")) {
    $src = Join-Path (Join-Path $ScriptDir "assets") $asset
    if (Test-Path $src) {
        Copy-Item $src (Join-Path (Join-Path $InstallDir "assets") $asset) -Force
    }
}

foreach ($extra in @("uninstall.ps1", "卸载飞牛同步Neo.cmd", "FnSyncIdentity.msix", "FnSyncCert.cer", "README.txt")) {
    $src = Join-Path $ScriptDir $extra
    if (Test-Path $src) {
        Copy-Item $src (Join-Path $InstallDir $extra) -Force
    }
}

# 3. Optional migration from FnSync-ARM64-Test data directory
$testDataDir = Join-Path $env:LOCALAPPDATA "FnSync-ARM64-Test"
$targetDb = Join-Path $DataDir "fnsync_state.sqlite"
$sourceDb = Join-Path $testDataDir "fnsync_state.sqlite"
if ($MigrateFromTest) {
    foreach ($hive in @("HKLM:", "HKCU:")) {
        $srmBase = "$hive\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager"
        if (Test-Path $srmBase) {
            Get-ChildItem -Path $srmBase -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -like "FnSyncArm64Test!Task-*" } |
                ForEach-Object {
                    $id = $_.PSChildName
                    try {
                        $null = [Windows.Storage.Provider.StorageProviderSyncRootManager, Windows.Storage.Provider, ContentType=WindowsRuntime]
                        [Windows.Storage.Provider.StorageProviderSyncRootManager]::Unregister($id)
                        Write-Host "已注销旧测试 SyncRoot: $id"
                    } catch {}
                    if (Test-Path $_.PSPath) {
                        Remove-Item -Path $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
        }
    }
    if ((Test-Path $sourceDb) -and (-not (Test-Path $targetDb))) {
        Write-Host "正在迁移测试数据到正式数据目录..."
        Copy-Item $sourceDb $targetDb -Force
        foreach ($suffix in @("-wal", "-shm")) {
            if (Test-Path "$sourceDb$suffix") {
                Copy-Item "$sourceDb$suffix" "$targetDb$suffix" -Force
            }
        }
    }
}

# 4. Register traditional right-click menu COM extension (trim_menu_ext.dll)
$menuDll = Join-Path $InstallDir "trim_menu_ext.dll"
$regsvr = Join-Path $env:SystemRoot "System32\regsvr32.exe"
if (Test-Path $regsvr) {
    & $regsvr /s $menuDll
}

# 5. Optional Sparse MSIX Identity registration (requires Developer Mode or trusted FnSyncCert.cer)
if ($RegisterMsix) {
    $msixPath = Join-Path $InstallDir "FnSyncIdentity.msix"
    if (Test-Path $msixPath) {
        try {
            Add-AppxPackage -Path $msixPath -ExternalLocation $InstallDir -ErrorAction Stop
            Write-Host "已注册 Sparse MSIX 云文件扩展身份包。" -ForegroundColor Green
        } catch {
            Write-Warning "Sparse MSIX 注册未成功 (如未信任 FnSyncCert.cer 或未开启开发者模式，可忽略；核心按需同步与传统右键菜单仍可正常使用): $($_.Exception.Message)"
        }
    }
}

# 6. Create Start Menu & optional Desktop shortcuts
$wsh = New-Object -ComObject WScript.Shell
$iconLoc = (Join-Path $InstallDir "assets\provider.ico") + ",0"
$appExe = Join-Path $InstallDir "fnsync-app.exe"
$guiExe = Join-Path $InstallDir "fnsync-gui.exe"

$startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\飞牛同步 Neo"
New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null

$scTray = $wsh.CreateShortcut((Join-Path $startMenuDir "飞牛同步 Neo.lnk"))
$scTray.TargetPath = $appExe
$scTray.Arguments = "--data-dir `"$DataDir`" --port 18765"
$scTray.WorkingDirectory = $InstallDir
$scTray.IconLocation = $iconLoc
$scTray.Description = "启动飞牛同步 Neo ($ArchLabel) 托盘后台服务"
$scTray.Save()

$scGui = $wsh.CreateShortcut((Join-Path $startMenuDir "打开飞牛同步界面.lnk"))
$scGui.TargetPath = $guiExe
$scGui.Arguments = "--mode main --daemon-url http://127.0.0.1:18765/"
$scGui.WorkingDirectory = $InstallDir
$scGui.IconLocation = $iconLoc
$scGui.Save()

$scUninst = $wsh.CreateShortcut((Join-Path $startMenuDir "卸载飞牛同步 Neo.lnk"))
$scUninst.TargetPath = "powershell.exe"
$scUninst.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\uninstall.ps1`""
$scUninst.WorkingDirectory = $InstallDir
$scUninst.IconLocation = $iconLoc
$scUninst.Save()

if ($CreateDesktopShortcut) {
    $desktopDir = [Environment]::GetFolderPath("Desktop")
    $scDesk = $wsh.CreateShortcut((Join-Path $desktopDir "飞牛同步 Neo.lnk"))
    $scDesk.TargetPath = $appExe
    $scDesk.Arguments = "--data-dir `"$DataDir`" --port 18765"
    $scDesk.WorkingDirectory = $InstallDir
    $scDesk.IconLocation = $iconLoc
    $scDesk.Description = "飞牛同步 Neo ($ArchLabel)"
    $scDesk.Save()
}

# 7. Clean up legacy FnSyncArm64 metadata if upgrading to FnSync-Neo default path
$legacyStartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\飞牛同步 ARM64"
if (Test-Path $legacyStartMenu) { Remove-Item -Recurse -Force $legacyStartMenu -ErrorAction SilentlyContinue }
$legacyDesk = Join-Path ([Environment]::GetFolderPath("Desktop")) "飞牛同步 ARM64.lnk"
if (Test-Path $legacyDesk) { Remove-Item -Force $legacyDesk -ErrorAction SilentlyContinue }
Remove-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FnSyncArm64" -Force -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "FnSyncArm64" -ErrorAction SilentlyContinue

# 8. Register per-user Uninstall metadata (Settings -> Installed Apps)
$uninstKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FnSyncNeo"
New-Item -Path $uninstKey -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "DisplayName" -Value "飞牛同步 Neo ($ArchLabel)" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "DisplayVersion" -Value "0.2.6" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "Publisher" -Value "FnSync Neo" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "InstallLocation" -Value $InstallDir -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "DisplayIcon" -Value (Join-Path $InstallDir "assets\provider.ico") -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "UninstallString" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\uninstall.ps1`"" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "NoModify" -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $uninstKey -Name "NoRepair" -Value 1 -PropertyType DWord -Force | Out-Null

# 9. Optional HKCU Run autostart
if ($AutoStart) {
    $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    New-ItemProperty -Path $runKey -Name "FnSyncNeo" -Value "`"$appExe`" --data-dir `"$DataDir`" --port 18765 --autostart" -PropertyType String -Force | Out-Null
}

Write-Host "安装完成！" -ForegroundColor Green

if (-not $NoLaunch) {
    $launchArgs = @("--data-dir", $DataDir, "--port", "18765")
    if ($AutoStart) {
        $launchArgs += "--autostart"
    }
    Start-Process -FilePath $appExe -ArgumentList $launchArgs -WorkingDirectory $InstallDir
    Write-Host "已启动飞牛同步 Neo ($ArchLabel) 托盘后台服务。"
}
