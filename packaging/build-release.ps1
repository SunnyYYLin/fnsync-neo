<#
.SYNOPSIS
    Builds and bundles the complete formal ARM64 release package for FnSync ARM64.
#>
[CmdletBinding()]
param(
    [string]$Version = "0.2.0",
    [switch]$SkipCargoBuild
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$TargetTriple = "aarch64-pc-windows-msvc"
$ReleaseDir = Join-Path $RepoRoot "target\$TargetTriple\release"
$DistRoot = Join-Path $RepoRoot "dist"
$BundleName = "FnSync-ARM64-v$Version-win-arm64"
$BundleDir = Join-Path $DistRoot $BundleName
$ZipPath = Join-Path $DistRoot "$BundleName.zip"

if (-not $SkipCargoBuild) {
    Write-Host "[1/5] Building workspace release ($TargetTriple)..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        cargo build --workspace --release --target $TargetTriple
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

Write-Host "[2/5] Verifying ARM64 PE headers (Machine == 0xAA64)..." -ForegroundColor Cyan
$binaries = @(
    "fnsync-app.exe",
    "fnsync-gui.exe",
    "fnsync-ctl.exe",
    "provider.exe",
    "trim_ext.dll",
    "trim_menu_ext.dll"
)
foreach ($bin in $binaries) {
    $p = Join-Path $ReleaseDir $bin
    if (-not (Test-Path $p)) {
        throw "Missing release binary: $p"
    }
    $fs = [System.IO.File]::OpenRead($p)
    try {
        $br = New-Object System.IO.BinaryReader($fs)
        $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
        $peOffset = $br.ReadInt32()
        $fs.Seek($peOffset + 4, [System.IO.SeekOrigin]::Begin) | Out-Null
        $machine = $br.ReadUInt16()
        if ($machine -ne 0xAA64) {
            throw ("Binary {0} is not ARM64 (Machine=0x{1:X4})" -f $bin, $machine)
        }
        Write-Host ("  OK {0} ({1} bytes, Machine=0x{2:X4})" -f $bin, (Get-Item $p).Length, $machine)
    } finally {
        $fs.Dispose()
    }
}

Write-Host "[3/5] Staging formal release bundle -> $BundleDir" -ForegroundColor Cyan
if (Test-Path $BundleDir) {
    Remove-Item -Recurse -Force $BundleDir
}
New-Item -ItemType Directory -Force -Path $BundleDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $BundleDir "assets") | Out-Null

foreach ($bin in $binaries) {
    Copy-Item (Join-Path $ReleaseDir $bin) (Join-Path $BundleDir $bin) -Force
}

$assetsSrc = Join-Path $ScriptDir "Assets"
foreach ($asset in @("provider.ico", "tray_anim_0.ico", "tray_anim_1.ico", "tray_anim_2.ico", "tray_anim_3.ico")) {
    $src = Join-Path $assetsSrc $asset
    if (-not (Test-Path $src)) {
        throw "Missing packaging asset: $src"
    }
    Copy-Item $src (Join-Path $BundleDir "assets\$asset") -Force
}

Copy-Item (Join-Path $ScriptDir "install.ps1") (Join-Path $BundleDir "install.ps1") -Force
Copy-Item (Join-Path $ScriptDir "uninstall.ps1") (Join-Path $BundleDir "uninstall.ps1") -Force

@"
@echo off
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -AutoStart %*
pause
"@ | Set-Content -Path (Join-Path $BundleDir "安装飞牛同步ARM64.cmd") -Encoding UTF8

@"
@echo off
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*
pause
"@ | Set-Content -Path (Join-Path $BundleDir "卸载飞牛同步ARM64.cmd") -Encoding UTF8

@"
飞牛同步 ARM64 正式版 (v$Version / aarch64-pc-windows-msvc)

快速安装：
  1. 双击运行 "安装飞牛同步ARM64.cmd"（默认安装到 %LOCALAPPDATA%\Programs\FnSync-ARM64，开启开机自启并自动启动）。
  2. 如果希望迁移此前隔离测试版的同步数据库（FnSync-ARM64-Test），请在 PowerShell 中运行：
       .\install.ps1 -AutoStart -MigrateFromTest
  3. 卸载请双击 "卸载飞牛同步ARM64.cmd"（或系统 设置 -> 应用 -> 已安装的应用 中卸载）。
  4. 可选 Sparse MSIX（Win11 云文件壳扩展身份包）：安装包内附 FnSyncIdentity.msix 与 FnSyncCert.cer，可在开启开发者模式或导入证书后用 install.ps1 -RegisterMsix 注册。
"@ | Set-Content -Path (Join-Path $BundleDir "README.txt") -Encoding UTF8

Write-Host "[4/5] Building production Sparse MSIX identity package..." -ForegroundColor Cyan
$msixOutDir = Join-Path $ScriptDir "out-release"
if (Test-Path $msixOutDir) {
    Remove-Item -Recurse -Force $msixOutDir
}
$msixScript = Join-Path $ScriptDir "build-msix.ps1"
$msixVer = if ($Version -match '^\d+\.\d+\.\d+$') { "$Version.0" } else { "0.2.0.0" }
& $msixScript `
    -IdentityName "com.fnsync.arm64" `
    -Publisher "CN=FnSyncARM64" `
    -Version $msixVer `
    -AppId "TrimSync" `
    -SurrogateAppId "3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c7" `
    -VerbId "TrimSyncMenu" `
    -MenuClsid "3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8" `
    -HandlersClsid "20000000-0000-0000-0000-000000000001" `
    -OutputDir $msixOutDir `
    -OutputName "FnSyncIdentity.msix"

Copy-Item (Join-Path $msixOutDir "FnSyncIdentity.msix") (Join-Path $BundleDir "FnSyncIdentity.msix") -Force
Copy-Item (Join-Path $msixOutDir "FnSyncTest.cer") (Join-Path $BundleDir "FnSyncCert.cer") -Force
Remove-Item -Recurse -Force $msixOutDir

Write-Host "[5/5] Creating ZIP archive and SHA256SUMS.txt..." -ForegroundColor Cyan
if (Test-Path $ZipPath) {
    Remove-Item -Force $ZipPath
}
Compress-Archive -Path "$BundleDir\*" -DestinationPath $ZipPath -CompressionLevel Optimal

$sumLines = @()
$zipHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$sumLines += "$zipHash  $BundleName.zip"
Get-ChildItem -Path $BundleDir -File -Recurse | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($BundleDir.Length + 1).Replace('\', '/')
    $h = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $sumLines += "$h  $BundleName/$rel"
}
$sumPath = Join-Path $DistRoot "SHA256SUMS.txt"
$sumLines | Set-Content -Path $sumPath -Encoding UTF8

Write-Host ""
Write-Host "Release bundle ready:" -ForegroundColor Green
Write-Host "  Directory : $BundleDir"
Write-Host "  Archive   : $ZipPath ($((Get-Item $ZipPath).Length) bytes)"
Write-Host "  Checksums : $sumPath"
