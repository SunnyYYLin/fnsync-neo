<#
.SYNOPSIS
    Builds and self-signs a sparse MSIX identity package for trim_ext.dll (ARM64/x64/neutral).
.DESCRIPTION
    Packages packaging\AppxManifest.xml and packaging\Assets\*.png using Windows 10/11 SDK
    makeappx.exe and signtool.exe for the requested -ProcessorArchitecture.
    Generates an on-disk PFX/CER without modifying any Windows certificate store
    and NEVER installs certificates or registers the MSIX automatically.
#>
[CmdletBinding()]
param(
    [string]$IdentityName = "com.fn-sync-test.re",
    [string]$Publisher = "CN=FnSyncTestCert",
    [string]$Version = "0.1.0.0",
    [ValidateSet("arm64", "neutral", "x64")]
    [string]$ProcessorArchitecture = "arm64",
    [string]$AppId = "TrimSyncTest",
    [string]$Executable = "fnsync-app.exe",
    [string]$SurrogateAppId = "aaaaaaaa-0000-0000-0000-000000000001",
    [string]$VerbId = "TrimSyncTestMenu",
    [string]$MenuClsid = "aaaaaaaa-0000-0000-0000-000000000002",
    [string]$HandlersClsid = "aaaaaaaa-0000-0000-0000-000000000003",
    [string]$SdkBin = "",
    [string]$DisplayName = "",
    [string]$OutputDir = "",
    [string]$OutputName = "FnSyncTestIdentity.msix",
    [string]$PfxPath = "",
    [string]$PfxPassword = "FnSyncTestPass123!"
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $ScriptDir "out"
}
if ([string]::IsNullOrWhiteSpace($SdkBin)) {
    $hostArchDir = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
    $kitsRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
    $candidateBins = @()
    if (Test-Path $kitsRoot) {
        $candidateBins = Get-ChildItem -Path $kitsRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+\.' } |
            Sort-Object Name -Descending |
            ForEach-Object {
                @(
                    (Join-Path $_.FullName $hostArchDir),
                    (Join-Path $_.FullName "x64"),
                    (Join-Path $_.FullName "arm64")
                )
            }
    }
    $SdkBin = $candidateBins | Where-Object {
        (Test-Path (Join-Path $_ "makeappx.exe")) -and (Test-Path (Join-Path $_ "signtool.exe"))
    } | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($SdkBin)) {
        throw "Could not locate Windows SDK makeappx.exe and signtool.exe under $kitsRoot. Pass -SdkBin explicitly."
    }
}

$MakeAppx = Join-Path $SdkBin "makeappx.exe"
$SignTool = Join-Path $SdkBin "signtool.exe"
if (-not (Test-Path $MakeAppx)) {
    throw "makeappx.exe not found at $MakeAppx"
}
if (-not (Test-Path $SignTool)) {
    throw "signtool.exe not found at $SignTool"
}

$ManifestTemplate = Join-Path $ScriptDir "AppxManifest.xml"
$AssetsSrc = Join-Path $ScriptDir "Assets"
if (-not (Test-Path $ManifestTemplate)) {
    throw "AppxManifest.xml not found at $ManifestTemplate"
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$StageDir = Join-Path $OutputDir "stage"
if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "Assets") | Out-Null

foreach ($png in @("icon.png", "Square44x44Logo.png", "Square150x150Logo.png")) {
    $srcFile = Join-Path $AssetsSrc $png
    if (-not (Test-Path $srcFile)) {
        throw "Required MSIX asset missing: $srcFile"
    }
    Copy-Item $srcFile (Join-Path $StageDir "Assets\$png") -Force
}

[xml]$xml = Get-Content -Raw -Encoding UTF8 $ManifestTemplate
$nsMgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
$nsMgr.AddNamespace("m", "http://schemas.microsoft.com/appx/manifest/foundation/windows10")
$nsMgr.AddNamespace("uap", "http://schemas.microsoft.com/appx/manifest/uap/windows10")
$nsMgr.AddNamespace("desktop3", "http://schemas.microsoft.com/appx/manifest/desktop/windows10/3")
$nsMgr.AddNamespace("com", "http://schemas.microsoft.com/appx/manifest/com/windows10")

$identityNode = $xml.SelectSingleNode("/m:Package/m:Identity", $nsMgr)
$identityNode.SetAttribute("Name", $IdentityName)
$identityNode.SetAttribute("Publisher", $Publisher)
$identityNode.SetAttribute("Version", $Version)
$identityNode.SetAttribute("ProcessorArchitecture", $ProcessorArchitecture)

if (-not [string]::IsNullOrWhiteSpace($DisplayName)) {
    $propDisplay = $xml.SelectSingleNode("/m:Package/m:Properties/m:DisplayName", $nsMgr)
    if ($null -ne $propDisplay) { $propDisplay.InnerText = $DisplayName }
    $visElem = $xml.SelectSingleNode("//uap:VisualElements", $nsMgr)
    if ($null -ne $visElem) { $visElem.SetAttribute("DisplayName", $DisplayName) }
}

$appNode = $xml.SelectSingleNode("/m:Package/m:Applications/m:Application", $nsMgr)
$appNode.SetAttribute("Id", $AppId)
$appNode.SetAttribute("Executable", $Executable)

foreach ($h in @("CustomStateHandler", "ThumbnailProviderHandler", "ExtendedPropertyHandler", "BannersHandler")) {
    $node = $xml.SelectSingleNode("//desktop3:$h", $nsMgr)
    if ($null -ne $node) {
        $node.SetAttribute("Clsid", $HandlersClsid)
    }
}

$verbNode = $xml.SelectSingleNode("//desktop3:CloudFilesContextMenus/desktop3:Verb", $nsMgr)
if ($null -ne $verbNode) {
    $verbNode.SetAttribute("Id", $VerbId)
    $verbNode.SetAttribute("Clsid", $MenuClsid)
}

$surrogateNode = $xml.SelectSingleNode("//com:SurrogateServer", $nsMgr)
if ($null -ne $surrogateNode) {
    $surrogateNode.SetAttribute("AppId", $SurrogateAppId)
    $classNodes = $surrogateNode.SelectNodes("com:Class", $nsMgr)
    if ($classNodes.Count -ge 1) {
        $classNodes[0].SetAttribute("Id", $MenuClsid)
    }
    if ($classNodes.Count -ge 2) {
        $classNodes[1].SetAttribute("Id", $HandlersClsid)
    }
}

$StagedManifest = Join-Path $StageDir "AppxManifest.xml"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$sw = New-Object System.IO.StreamWriter($StagedManifest, $false, $utf8NoBom)
$xml.Save($sw)
$sw.Close()

$OutMsix = Join-Path $OutputDir $OutputName
$CerPath = Join-Path $OutputDir "FnSyncTest.cer"
if ([string]::IsNullOrWhiteSpace($PfxPath)) {
    $PfxPath = Join-Path $OutputDir "FnSyncTest.pfx"
    if (-not (Test-Path $PfxPath)) {
        # Create an isolated on-disk self-signed code signing certificate without touching Cert:\ stores.
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        try {
            $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
                $Publisher,
                $rsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
            )
            $basicConstraints = New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($false, $false, 0, $true)
            $keyUsage = New-Object System.Security.Cryptography.X509Certificates.X509KeyUsageExtension(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
                $true
            )
            $ekuOids = New-Object System.Security.Cryptography.OidCollection
            [void]$ekuOids.Add((New-Object System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.3")))
            $eku = New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($ekuOids, $false)
            $req.CertificateExtensions.Add($basicConstraints)
            $req.CertificateExtensions.Add($keyUsage)
            $req.CertificateExtensions.Add($eku)

            $notBefore = [DateTimeOffset]::UtcNow.AddMinutes(-5)
            $notAfter = [DateTimeOffset]::UtcNow.AddYears(2)
            $cert = $req.CreateSelfSigned($notBefore, $notAfter)
            try {
                $pfxBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $PfxPassword)
                [System.IO.File]::WriteAllBytes($PfxPath, $pfxBytes)
                $cerBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
                [System.IO.File]::WriteAllBytes($CerPath, $cerBytes)
            }
            finally {
                $cert.Dispose()
            }
        }
        finally {
            $rsa.Dispose()
        }
    }
}

Write-Host "[1/2] Packing sparse MSIX -> $OutMsix"
& $MakeAppx pack /d $StageDir /p $OutMsix /nv /o
$makeAppxExit = $LASTEXITCODE
if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
if ($makeAppxExit -ne 0) {
    throw "makeappx.exe failed with exit code $makeAppxExit"
}

Write-Host "[2/2] Signing sparse MSIX with SHA256 -> $OutMsix"
& $SignTool sign /fd SHA256 /f $PfxPath /p $PfxPassword $OutMsix
if ($LASTEXITCODE -ne 0) {
    throw "signtool.exe failed with exit code $LASTEXITCODE"
}

Write-Host ""
Write-Host "Built and signed isolated sparse MSIX: $OutMsix"
Write-Host "Certificate (.cer) exported to:      $CerPath (NOT installed into any store)"
Write-Host ""
Write-Host "Manual deployment instructions (run only when you choose to test):"
Write-Host "  1. Trust the test cert (CurrentUser\Root) or enable Windows Developer Mode:"
Write-Host "       Import-Certificate -FilePath `"$CerPath`" -CertStoreLocation `"Cert:\CurrentUser\Root`""
Write-Host "  2. Stage target binaries (trim_ext.dll, provider.exe, fnsync-app.exe, assets\provider.ico) into an isolated folder, e.g. C:\TestSparseRoot"
Write-Host "  3. Register sparse MSIX against ExternalLocation:"
Write-Host "       Add-AppxPackage -Path `"$OutMsix`" -ExternalLocation `"C:\TestSparseRoot`""
Write-Host "  4. Remove test registration after testing:"
Write-Host "       Get-AppxPackage -Name `"$IdentityName`" | Remove-AppxPackage"
