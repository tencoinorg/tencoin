"""
Wallet subsystem: mnemonic generation, TCW encrypted-file format, and wallet
management -- ported directly from the official tencoinlib (0.3.0) so the
full node has no runtime dependency on the tencoinlib package itself.

Address/public-key derivation from the seed (BIP-32/BIP-44) is not yet
implemented here; it is planned as a follow-up.
"""

from .manager import (
    WalletManagerError,
    wallets_dir,
    list_wallets,
    create_wallet,
    open_wallet,
    wallet_path,
    DERIVATION_PATH,
)
from .restore import (
    RestoreError,
    RestoreCancelled,
    RestoreResult,
    restore_from_file,
    restore_from_mnemonic,
)
from .tcw import TCWError, TCWAuthError, TCWFormatError, TCWVersionError

__all__ = [
    "WalletManagerError",
    "wallets_dir",
    "list_wallets",
    "create_wallet",
    "open_wallet",
    "wallet_path",
    "DERIVATION_PATH",
    "RestoreError",
    "RestoreCancelled",
    "RestoreResult",
    "restore_from_file",
    "restore_from_mnemonic",
    "TCWError",
    "TCWAuthError",
    "TCWFormatError",
    "TCWVersionError",
]
