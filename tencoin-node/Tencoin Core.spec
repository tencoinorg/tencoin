# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = ['base58', 'qrcode', 'crc32c']
hiddenimports += collect_submodules('tencoin')
hiddenimports += collect_submodules('dns')
hiddenimports += collect_submodules('argon2')
hiddenimports += collect_submodules('cryptography')
hiddenimports += collect_submodules('ecdsa')


a = Analysis(
    ['launcher.py'],
    pathex=['.'],
    binaries=[],
    datas=[('tencoin.ico', '.'), ('scripts/tencoin.conf.example', 'scripts')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'numpy', 'scripts', 'PyQt5.QtMultimedia', 'PyQt5.QtMultimediaWidgets', 'PyQt5.QtWebEngine', 'PyQt5.QtWebEngineWidgets', 'PyQt5.QtQml', 'PyQt5.QtQuick', 'PyQt5.QtSql', 'PyQt5.QtBluetooth', 'PyQt5.QtDesigner', 'PyQt5.QtTest'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='Tencoin Core',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['tencoin.ico'],
)
