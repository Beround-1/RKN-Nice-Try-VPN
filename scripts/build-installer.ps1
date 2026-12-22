param(
    [string]$Version,
    [string]$CoreCache = 'target/core-cache'
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    if (-not $Version) {
        $cargoToml = Get-Content -Path "Cargo.toml" -Raw
        if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
            $Version = $Matches[1]
        } else {
            throw "Could not determine version from Cargo.toml"
        }
    }

    $LoaderX64 = Get-ChildItem "$env:USERPROFILE\.cargo\registry\src\*\webview2-com-sys-*\x64\WebView2Loader.dll" |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1 -ExpandProperty FullName
    if (-not $LoaderX64 -or -not (Test-Path $LoaderX64)) { throw "Missing x64 WebView2Loader.dll" }

    $StageX64 = Join-Path $RepoRoot "installer\stage\x64"
    $DistDir = Join-Path $RepoRoot "dist"
    New-Item -ItemType Directory -Force -Path $StageX64, $DistDir | Out-Null

    $Cores = Join-Path $StageX64 "cores"
    New-Item -ItemType Directory -Force -Path $Cores, $CoreCache | Out-Null
    function Install-PinnedCore($Name, $Url, $Digest) {
        $Zip = Join-Path $CoreCache "$Name.zip"
        if (!(Test-Path $Zip)) { Invoke-WebRequest -Uri $Url -OutFile $Zip }
        if ((Get-FileHash $Zip -Algorithm SHA256).Hash -ne $Digest) { throw "Bad SHA256 for $Name" }
        $Temp = Join-Path $CoreCache ([guid]::NewGuid().ToString())
        Expand-Archive -Path $Zip -DestinationPath $Temp
        $Exe = Get-ChildItem -Path $Temp -Recurse -Filter "$Name.exe" | Select-Object -First 1
        Copy-Item $Exe.FullName $Cores -Force
        Copy-Item (Join-Path $Exe.DirectoryName LICENSE) (Join-Path $Cores "$Name-LICENSE.txt") -Force
        if ($Name -eq 'sing-box') {
            Copy-Item (Join-Path $Exe.DirectoryName libcronet.dll) $Cores -Force
        }
        Remove-Item -LiteralPath $Temp -Recurse -Force
    }
    Install-PinnedCore xray 'https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip' '911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d'
    Install-PinnedCore sing-box 'https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-windows-amd64.zip' '2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6'
    @("https://github.com/XTLS/Xray-core/tree/v26.12.22","https://github.com/SagerNet/sing-box/tree/v1.14.8") | Set-Content (Join-Path $Cores 'Sources.txt')
    Write-Host "==> Building RKN, Nice Try VPN v$Version (x64 GNU release)..." -ForegroundColor Cyan
    cargo +stable-x86_64-pc-windows-gnu build --release --locked
    if ($LASTEXITCODE -ne 0) { throw "Release build failed" }

    Copy-Item "target\release\aether-vpn.exe" (Join-Path $StageX64 "aether-vpn.exe") -Force
    Copy-Item $LoaderX64 (Join-Path $StageX64 "WebView2Loader.dll") -Force

    $Iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    if (-not (Test-Path $Iscc)) {
        $IsccCmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        if ($IsccCmd) { $Iscc = $IsccCmd.Source } else { throw "Inno Setup 6 ISCC.exe not found" }
    }

    Write-Host "==> Compiling Inno Setup installer..." -ForegroundColor Cyan
    & $Iscc "/DMyAppVersion=$Version" "installer\rkn-vpn.iss"
    if ($LASTEXITCODE -ne 0) { throw "ISCC compilation failed" }

    $OutSetup = Join-Path $DistDir "RKN-Nice-Try-VPN-Setup-$Version-x64.exe"
    Get-Item $OutSetup | Select-Object FullName, Length
}
finally {
    Pop-Location
}
