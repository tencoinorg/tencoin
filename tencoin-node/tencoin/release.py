"""
Tencoin Core - version information.

THIS IS THE ONLY PLACE WHERE THE VERSION IS WRITTEN.

Everything else derives from it:
  * P2P handshake user agent   /Tencoin:<VERSION>/     (utils.constants.USER_AGENT)
  * numeric version            major*10000+minor*100+patch   (1.6.0 -> 10600)
  * RPC getnetworkinfo / getinfo, GUI Information tab, log header
  * tencoin-cli -version, `python -m tencoin --version`, setup.py, tencoin.__version__
  * the start-up window and Help > About Tencoin Core

To publish a new version: change VERSION below and run  python scripts/test_release.py

Pure standard library, no imports from the rest of tencoin (it is read by setup.py).
"""

import re

PRODUCT_NAME = "Tencoin Core"
VERSION = "1.6.0"
LICENSE = "MIT"
DESCRIPTION = "Full node for the Tencoin network."

COPYRIGHT_YEARS = "2026-2027"
COPYRIGHT_HOLDER = "The A.Sh"
COPYRIGHT = f"Copyright (C) {COPYRIGHT_YEARS} {COPYRIGHT_HOLDER}"

WEBSITE_URL = "https://tencoin.org/"
SOURCE_URL = "https://github.com/tencoinorg/tencoin"
LICENSE_URL = "https://opensource.org/license/MIT"

# ---------------------------------------------------------------------------
# Derived values - do not edit
# ---------------------------------------------------------------------------
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

if not _VERSION_RE.match(VERSION):
    raise ValueError(f"release.VERSION must look like MAJOR.MINOR.PATCH, got {VERSION!r}")


def version_int(version: str = VERSION) -> int:
    """Bitcoin-style numeric version: major*10000 + minor*100 + patch."""
    major, minor, patch = (int(p) for p in version.split("."))
    return major * 10000 + minor * 100 + patch


def user_agent(version: str = VERSION) -> str:
    """P2P user agent announced in the version handshake, e.g. /Tencoin:1.6.0/"""
    return f"/Tencoin:{version}/"
