<#
.SYNOPSIS
    Builds and bundles formal Windows release packages for FnSync Neo (ARM64 and/or x64).
.EXAMPLE
    .\packaging\build-release.ps1 -Arch x64
    .\packaging\build-release.ps1 -Arch arm64
    .\packaging\build-release.ps1 -Arch all -Version 0.2.6
#>
[CmdletBinding()]
param(
    [string]$Version = "0.2.6",
    [ValidateSet("arm64", "x64", "all")]
    [string]$Arch = "arm64",
    [switch]$SkipCargoBuild
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$DistRoot = Join-Path $RepoRoot "dist"

$archSpecs = @{
    arm64 = @{
        TargetTriple = "aarch64-pc-windows-msvc"
        Machine      = 0xAA64
        Label        = "ARM64"
        BundleSuffix = "win-arm64"
        IdentityName = "com.fnsync.neo.arm64"
    }
    x64 = @{
        TargetTriple = "x86_64-pc-windows-msvc"
        Machine      = 0x8664
        Label        = "x64"
        BundleSuffix = "win-x64"
        IdentityName = "com.fnsync.neo.x64"
    }
}

$targetsToBuild = if ($Arch -eq "all") { @("arm64", "x64") } else { @($Arch) }
$binaries = @(
    "fnsync-app.exe",
    "fnsync-gui.exe",
    "fnsync-ctl.exe",
    "provider.exe",
    "trim_ext.dll",
    "trim_menu_ext.dll"
)

New-Item -ItemType Directory -Force -Path $DistRoot | Out-Null
$sumLines = @()

foreach ($archKey in $targetsToBuild) {
    $spec = $archSpecs[$archKey]
    $TargetTriple = $spec.TargetTriple
    $ExpectedMachine = [uint16]$spec.Machine
    $ArchLabel = $spec.Label
    $ReleaseDir = Join-Path $RepoRoot "target\$TargetTriple\release"
    $BundleName = "FnSync-Neo-v$Version-$($spec.BundleSuffix)"
    $BundleDir = Join-Path $DistRoot $BundleName
    $ZipPath = Join-Path $DistRoot "$BundleName.zip"

    Write-Host "=== Packaging $BundleName ($TargetTriple) ===" -ForegroundColor Magenta

    if (-not $SkipCargoBuild) {
        Write-Host "[1/5] Building workspace release ($TargetTriple)..." -ForegroundColor Cyan
        Push-Location $RepoRoot
        try {
            cargo build --workspace --release --target $TargetTriple
            if ($LASTEXITCODE -ne 0) {
                throw "cargo build --release --target $TargetTriple failed with exit code $LASTEXITCODE"
            }
        } finally {
            Pop-Location
        }
    }

    Write-Host ("[2/5] Verifying {0} PE headers (Machine == 0x{1:X4})..." -f $ArchLabel, $ExpectedMachine) -ForegroundColor Cyan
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
            if ($machine -ne $ExpectedMachine) {
                throw ("Binary {0} is not {1} (expected Machine=0x{2:X4}, got 0x{3:X4})" -f $bin, $ArchLabel, $ExpectedMachine, $machine)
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
"@ | Set-Content -Path (Join-Path $BundleDir "安装飞牛同步Neo.cmd") -Encoding UTF8

    @"
@echo off
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*
pause
"@ | Set-Content -Path (Join-Path $BundleDir "卸载飞牛同步Neo.cmd") -Encoding UTF8

    @"
飞牛同步 Neo 正式版 ($ArchLabel / v$Version / $TargetTriple)

快速安装：
  1. 双击运行 "安装飞牛同步Neo.cmd"（默认安装到 %LOCALAPPDATA%\Programs\FnSync-Neo，开启开机自启并自动启动）。
  2. 如果希望迁移此前隔离测试版的同步数据库（FnSync-ARM64-Test），请在 PowerShell 中运行：
       .\install.ps1 -AutoStart -MigrateFromTest
  3. 卸载请双击 "卸载飞牛同步Neo.cmd"（或系统 设置 -> 应用 -> 已安装的应用 中卸载）。
  4. 可选 Sparse MSIX（Win11 云文件壳扩展身份包）：安装包内附 FnSyncIdentity.msix 与 FnSyncCert.cer，可在开启开发者模式或导入证书后用 install.ps1 -RegisterMsix 注册。
"@ | Set-Content -Path (Join-Path $BundleDir "README.txt") -Encoding UTF8

    Write-Host "[4/5] Building production Sparse MSIX identity package ($archKey)..." -ForegroundColor Cyan
    $msixOutDir = Join-Path $ScriptDir "out-release-$archKey"
    if (Test-Path $msixOutDir) {
        Remove-Item -Recurse -Force $msixOutDir
    }
    $msixScript = Join-Path $ScriptDir "build-msix.ps1"
    $msixVer = if ($Version -match '^\d+\.\d+\.\d+$') { "$Version.0" } else { "0.2.6.0" }
    & $msixScript `
        -IdentityName $spec.IdentityName `
        -Publisher "CN=FnSyncNeo" `
        -Version $msixVer `
        -ProcessorArchitecture $archKey `
        -DisplayName "飞牛同步 Neo ($ArchLabel)" `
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

    Write-Host "[5/5] Creating ZIP archive..." -ForegroundColor Cyan
    if (Test-Path $ZipPath) {
        Remove-Item -Force $ZipPath
    }
    Compress-Archive -Path "$BundleDir\*" -DestinationPath $ZipPath -CompressionLevel Optimal

    $zipHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $sumLines += "$zipHash  $BundleName.zip"
    Get-ChildItem -Path $BundleDir -File -Recurse | Sort-Object FullName | ForEach-Object {
        $rel = $_.FullName.Substring($BundleDir.Length + 1).Replace('\', '/')
        $h = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $sumLines += "$h  $BundleName/$rel"
    }

    Write-Host "Release bundle ready ($ArchLabel):" -ForegroundColor Green
    Write-Host "  Directory : $BundleDir"
    Write-Host "  Archive   : $ZipPath ($((Get-Item $ZipPath).Length) bytes)"
}

$sumPath = Join-Path $DistRoot "SHA256SUMS.txt"
$sumLines | Set-Content -Path $sumPath -Encoding UTF8
Write-Host "Checksums written -> $sumPath" -ForegroundColor Green
