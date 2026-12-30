# Build Tencoin Core for Windows and make the installer.
#   powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
# Needs: Rust (rustup, the toolchain of rust-toolchain.toml) and NSIS 3 (https://nsis.sourceforge.io/Download).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

Write-Host "==> cargo build --release --features gui   (tencoind, tencoin-cli, tencoin-qt)"
cargo build --release --features gui
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$makensis = @(
  "${env:ProgramFiles(x86)}\NSIS\makensis.exe",
  "$env:ProgramFiles\NSIS\makensis.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $makensis) { throw "NSIS was not found. Install it from https://nsis.sourceforge.io/Download and run this script again." }

New-Item -ItemType Directory -Force dist | Out-Null
Write-Host "==> $makensis"
& $makensis "installer\tencoin-core.nsi"
if ($LASTEXITCODE -ne 0) { throw "makensis failed" }
Write-Host "==> done: $(Resolve-Path dist\tencoin-core-*-setup.exe)"
