# Build Tencoin-Qt with PyInstaller (Windows)
# Prerequisites: pip install -e ".[gui]" pyinstaller

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "Installing package..." -ForegroundColor Yellow
pip install -e ".[gui]"
pip install pyinstaller

Write-Host "Running tests..." -ForegroundColor Yellow
python scripts/test_node.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Building executable..." -ForegroundColor Yellow
pyinstaller --noconfirm --clean tencoin.spec

Write-Host ""
Write-Host "Build complete:" -ForegroundColor Green
Write-Host "  dist\Tencoin-Qt\Tencoin-Qt.exe"
Write-Host "Data directory (runtime): $env:APPDATA\Tencoin"
