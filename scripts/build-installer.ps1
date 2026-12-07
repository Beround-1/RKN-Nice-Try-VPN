param(
    [string]$Version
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

    Write-Host "==> Building RKN, Nice Try VPN v$Version (x64 GNU release)..." -ForegroundColor Cyan
    cargo +stable-x86_64-pc-windows-gnu build --release
    if ($LASTEXITCODE -ne 0) { throw "Release build failed" }

    Copy-Item "target\release\aether-vpn.exe" (Join-Path $StageX64 "aether-vpn.exe") -Force
    Copy-Item $LoaderX64 (Join-Path $StageX64 "WebView2Loader.dll") -Force

    $Iscc = "C:\Users\ionda\AppData\Local\Programs\Inno Setup 6\ISCC.exe"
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
