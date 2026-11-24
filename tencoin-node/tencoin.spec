# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for Tencoin Core GUI
# Build: pyinstaller tencoin.spec

import sys
from pathlib import Path

block_cipher = None
root = Path(SPECPATH)

a = Analysis(
    [str(root / 'launcher.py')],
    pathex=[str(root)],
    binaries=[],
    datas=[
        (str(root / 'scripts' / 'tencoin.conf.example'), 'scripts'),
    ],
    hiddenimports=[
        'tencoin',
        'tencoin.__main__',
        'tencoin.node.node_controller',
        'tencoin.node.config',
        'tencoin.node.shutdown',
        'tencoin.rpc.dispatcher',
        'tencoin.rpc.commands',
        'tencoin.rpc.server',
        'tencoin.gui.main_window',
        'tencoin.gui.console_widget',
        'tencoin.gui.peers_widget',
        'tencoin.gui.settings_dialog',
        'tencoin.gui.shutdown_dialog',
        'tencoin.gui.themes',
        'tencoin.blockchain.blockchain',
        'tencoin.blockchain.block',
        'tencoin.blockchain.validation',
        'tencoin.blockchain.difficulty',
        'tencoin.blockchain.halving',
        'tencoin.p2p.p2p_node',
        'tencoin.p2p.peer_manager',
        'tencoin.p2p.protocol',
        'tencoin.p2p.messages',
        'tencoin.mempool.mempool',
        'tencoin.utxo.utxo_set',
        'tencoin.utxo.db_utils',
        'tencoin.transaction.tx',
        'tencoin.transaction.serialization',
        'tencoin.transaction.script',
        'tencoin.transaction.signature',
        'tencoin.utils.paths',
        'tencoin.utils.console',
        'tencoin.utils.crypto',
        'tencoin.utils.addresses',
        'tencoin.utils.constants',
        'tencoin.release',
        'tencoin.gui.console_core',
        'tencoin.gui.tools_window',
        'tencoin.gui.about_dialog',
        'tencoin.gui.startup_window',
        'tencoin.utils.startup',
        'dns.resolver',
        'dns.rdatatype',
        'dns.rdataclass',
        'dns.rdata',
        'ecdsa',
        'base58',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Tencoin-Qt',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='Tencoin-Qt',
)
