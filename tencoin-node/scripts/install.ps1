# Tencoin Core Installation Script for Windows
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "========================================" -ForegroundColor Green
Write-Host "    Tencoin Core Installation Script    " -ForegroundColor Green
Write-Host "========================================`n" -ForegroundColor Green

Write-Host "Checking Python..." -ForegroundColor Yellow
$pyVersion = python --version 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Python not found. Install Python 3.9+ from python.org" -ForegroundColor Red
    exit 1
}
Write-Host "[OK] $pyVersion" -ForegroundColor Green

$installGui = Read-Host "`nInstall GUI (PyQt5)? (y/n)"
if ($installGui -eq 'y') {
    Write-Host "Installing with GUI..." -ForegroundColor Yellow
    pip install -e ".[gui]"
} else {
    pip install -e .
}

$dataDir = "$env:APPDATA\Tencoin"
python -c "import sys; sys.path.insert(0, r'$Root'); from tencoin.utils.paths import ensure_data_layout; from pathlib import Path; p=ensure_data_layout(Path(r'$dataDir')); print(p)"

$configFile = "$dataDir\tencoin.conf"
Write-Host "[OK] Data directory: $dataDir" -ForegroundColor Green
Write-Host "[OK] Config: $configFile" -ForegroundColor Green

$daemonBat = Join-Path $dataDir "start_daemon.bat"
@"
@echo off
cd /d "$Root"
python -m tencoin --daemon --datadir="$dataDir"
pause
"@ | Out-File -FilePath $daemonBat -Encoding ASCII

$guiBat = Join-Path $dataDir "start_gui.bat"
@"
@echo off
cd /d "$Root"
pythonw -m tencoin.qt_launcher --datadir="$dataDir"
"@ | Out-File -FilePath $guiBat -Encoding ASCII

$qtBat = Join-Path $dataDir "tencoin-qt.bat"
@"
@echo off
cd /d "$Root"
pythonw -m tencoin.qt_launcher --datadir="$dataDir" %*
"@ | Out-File -FilePath $qtBat -Encoding ASCII

Write-Host "[OK] Shortcuts: $daemonBat , $guiBat , $qtBat" -ForegroundColor Green
Write-Host "[NOTE] If 'tencoin-qt' opens a terminal daemon, remove any PowerShell" -ForegroundColor Yellow
Write-Host "       function named tencoin-qt from your profile, or use:" -ForegroundColor Yellow
Write-Host "       python -m tencoin --gui" -ForegroundColor Yellow
Write-Host "       pythonw -m tencoin.qt_launcher" -ForegroundColor Yellow

Write-Host "`nRunning tests..." -ForegroundColor Yellow
python scripts/test_node.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n========================================" -ForegroundColor Green
Write-Host "Installation Complete!" -ForegroundColor Green
Write-Host "========================================`n" -ForegroundColor Green
Write-Host "  python -m tencoin --daemon" -ForegroundColor White
Write-Host "  python -m tencoin --gui" -ForegroundColor White
Write-Host "  python scripts/run_node.py --cli getblockchaininfo" -ForegroundColor White
Write-Host "  tencoin-cli help" -ForegroundColor White
Write-Host ""
Write-Host "PyInstaller build: .\scripts\build_windows.ps1" -ForegroundColor Cyan
