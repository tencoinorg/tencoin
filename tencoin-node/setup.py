"""
Setup script for Tencoin Core
"""

from setuptools import setup, find_packages
from pathlib import Path
import runpy

# Single source of truth for the version: tencoin/release.py
_release = runpy.run_path(str(Path(__file__).resolve().parent / "tencoin" / "release.py"))

setup(
    name="tencoin-core",
    version=_release["VERSION"],
    description=f"{_release['PRODUCT_NAME']} - {_release['DESCRIPTION']}",
    author="Tencoin Development Team",
    license="MIT",
    
    packages=find_packages(),
    
    install_requires=[
        "ecdsa>=0.18.0",
        "base58>=2.1.0",
        "dnspython>=2.3.0",
        "argon2-cffi>=21.3.0",
        "cryptography>=41.0.0",
        "qrcode>=7.4.0",
    ],
    
    extras_require={
        'gui': ['PyQt5>=5.15.0'],
        'fast': ['crc32c>=2.3'],      # optional: faster checksums for the block index / chainstate
    },
    
    entry_points={
        'console_scripts': [
            'tencoind = tencoin.__main__:run_daemon_entry',
            'tencoin-cli = tencoin.cli:main',
            'tencoin = tencoin.__main__:main',
            'tencoin-qt = tencoin.qt_launcher:main',
        ],
    },
    package_data={
        'tencoin': [],
    },
    include_package_data=True,
    
    python_requires=">=3.9",
)