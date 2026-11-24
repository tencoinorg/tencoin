"""
Wallet manager: glue code (not from tencoinlib) that ties the ported bip39
and TCW modules together for the node's GUI. Wallet files always live in a
single fixed directory inside the node's own data directory:

    <data_dir>/wallets/<name>.tcw

Address/public-key derivation from the seed is intentionally NOT done here
yet (deferred, per spec) -- the "address", "public_key" and related fields
in the payload are placeholders so the file already matches the shape the
official tencoinlib expects, and can be filled in later without changing
the file format.
"""

import re
from pathlib import Path
from typing import Dict, List, Optional

from .bip39 import generate_mnemonic, mnemonic_to_seed
from .tcw import save_wallet, load_wallet, read_header, TCWError, TCWAuthError, TCWFormatError, TCWVersionError
from .kdf import verify_password_strength
from . import tcb as tcb_module
from . import tcm as tcm_module
from . import tcs as tcs_module
from . import history as history_module
from . import hd_wallet
from . import privkey as privkey_module
from ..utils.constants import BIP44_PURPOSE, COIN_TYPE

WALLET_EXTENSION = ".tcw"
TCB_EXTENSION = ".tcb"
TCM_EXTENSION = ".tcm"      # the wallet's TMSG messages (Inbox)
TCS_EXTENSION = ".tcs"      # the wallet's saved hash-lock secrets (File > My Secrets)
TCH_EXTENSION = ".tch"      # the wallet's transaction history (Transactions tab, Overview)
MNEMONIC_STRENGTH_BITS = 256  # 24 words
DERIVATION_PATH = hd_wallet.address_path("p2wpkh", 0, 0)  # default display path (native SegWit)


class WalletManagerError(Exception):
    """General wallet-manager error (bad name, no wallets, etc.)."""


def wallets_dir(data_dir) -> Path:
    """Return <data_dir>/wallets, creating it if it doesn't exist yet."""
    d = Path(data_dir) / "wallets"
    d.mkdir(parents=True, exist_ok=True)
    return d


def list_wallets(data_dir) -> List[str]:
    """Return the names (without .tcw) of every wallet file, sorted A-Z."""
    d = wallets_dir(data_dir)
    return sorted(p.stem for p in d.glob(f"*{WALLET_EXTENSION}"))


_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]+$")


def _validate_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise WalletManagerError("Wallet name cannot be empty")
    if not _SAFE_NAME_RE.match(name):
        raise WalletManagerError(
            "Wallet name can only contain letters, numbers, spaces, '-', '_' and '.'"
        )
    return name


def _unique_path(directory: Path, name: str) -> Path:
    """
    <n>.tcw, or <n>_1.tcw / _2.tcw / ... if that name is taken. A name counts as taken when
    ANY of its .tcw, .tcb, .tcm, .tcs or .tch already exists, so a leftover file can never collide with
    a wallet that is created or restored under the same name (a new wallet never adopts somebody
    else's secrets file).
    """
    def free(stem: str) -> bool:
        return (not (directory / f"{stem}{WALLET_EXTENSION}").exists()
                and not (directory / f"{stem}{TCB_EXTENSION}").exists()
                and not (directory / f"{stem}{TCM_EXTENSION}").exists()
                and not (directory / f"{stem}{TCS_EXTENSION}").exists()
                and not (directory / f"{stem}{TCH_EXTENSION}").exists())

    if free(name):
        return directory / f"{name}{WALLET_EXTENSION}"
    counter = 1
    while not free(f"{name}_{counter}"):
        counter += 1
    return directory / f"{name}_{counter}{WALLET_EXTENSION}"


def _tcb_path_for(tcw_path: Path) -> Path:
    return tcw_path.with_suffix(TCB_EXTENSION)


def _tcm_path_for(tcw_path: Path) -> Path:
    return tcw_path.with_suffix(TCM_EXTENSION)


def _tcs_path_for(tcw_path: Path) -> Path:
    return tcw_path.with_suffix(TCS_EXTENSION)


def _tch_path_for(tcw_path: Path) -> Path:
    return tcw_path.with_suffix(TCH_EXTENSION)


def build_hd_payload(mnemonic: str, seed: bytes, first_address: str) -> Dict:
    """The secret payload stored (encrypted) in a .tcw file for an HD wallet."""
    return {
        "format": "TCW",
        "version": 1,
        "wallet_type": "hd",
        "mnemonic": mnemonic,
        "seed_hex": seed.hex(),
        "imported_xprv": None,
        "raw_private_key_hex": None,
        "imported_xpub": None,
        "address": first_address,
        "public_key": "",
        "derivation_path": DERIVATION_PATH,
        "account_index": 0,
        "change_index": 0,
        "address_index": 0,
        "is_watch_only": False,
    }


def create_wallet(data_dir, name: str, password: str) -> Dict[str, str]:
    """
    Generate a fresh 24-word mnemonic, encrypt it (and its seed) into a new
    .tcw file under <data_dir>/wallets/, derive and store its 3 account
    xpubs (p2pkh/p2sh/p2wpkh) into a matching, UNENCRYPTED <n>.tcb file,
    and return {"path", "tcb_path", "name", "mnemonic"}. An empty <n>.tcm (messages) and an empty
    <n>.tcs (saved hash-lock secrets) and an empty <n>.tch (transaction history) are created with them.

    The .tcb file holds public data only (xpubs, derived addresses, request
    history) -- never the seed or any private key -- so the wallet can keep
    syncing and generating new receiving addresses while locked.

    NO address is derived or stored at creation: the .tcb starts with its three xpubs and
    no addresses. The first address the user asks for is index 0, the next one index 1, and
    so on, one at a time. (The "address" field of the .tcw payload is only a placeholder
    showing where the first native-SegWit address will be; computing it reserves nothing.)

    Raises:
        WalletManagerError: Bad name.
        ValueError:         Password shorter than 8 characters.
    """
    name = _validate_name(name)
    verify_password_strength(password)

    mnemonic = generate_mnemonic(MNEMONIC_STRENGTH_BITS)
    seed = mnemonic_to_seed(mnemonic)

    path = _unique_path(wallets_dir(data_dir), name)
    tcb_path = _tcb_path_for(path)

    tcb_conn = tcb_module.create_tcb(str(tcb_path))
    try:
        hd_wallet.ensure_account_xpubs(tcb_conn, seed)
        first_address, _ = hd_wallet.peek_address(tcb_conn, "p2wpkh", hd_wallet.CHAIN_EXTERNAL, 0)
    except Exception:
        tcb_conn.close()
        _remove_tcb_files(tcb_path)
        raise
    finally:
        try:
            tcb_conn.close()
        except Exception:
            pass

    tcm_path = _tcm_path_for(path)
    tcs_path = _tcs_path_for(path)
    tch_path = _tch_path_for(path)
    payload = build_hd_payload(mnemonic, seed, first_address)
    try:
        tcm_module.create_tcm(tcm_path).close()          # the (still empty) message file of this wallet
        tcs_module.ensure_tcs(tcs_path)                  # the (still empty) saved-secrets file of this wallet
        history_module.open_tch(tch_path).close()        # the (still empty) history file of this wallet
        save_wallet(str(path), payload, password)
    except Exception:
        _remove_tcb_files(tcb_path)
        _remove_tcb_files(tcm_path)
        _remove_tcb_files(tch_path)
        _remove_tcs_files(tcs_path)
        raise

    return {
        "path": str(path), "_tcb_path": str(tcb_path), "_tcm_path": str(tcm_path), "_tcs_path": str(tcs_path),
        "_tch_path": str(tch_path),
        "_name": path.stem, "name": path.stem,
        "mnemonic": mnemonic, "seed_hex": seed.hex(),
    }


def _remove_tcb_files(tcb_path) -> None:
    """Delete a .tcb (or .tcm) together with the SQLite WAL side files it may have next to it."""
    base = str(tcb_path)
    for suffix in ("", "-wal", "-shm"):
        try:
            Path(base + suffix).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _remove_tcs_files(tcs_path) -> None:
    """Delete a .tcs together with the <n>.tcs.tmp an interrupted write may have left behind."""
    for suffix in ("", ".tmp"):
        try:
            Path(str(tcs_path) + suffix).unlink()
        except OSError:
            pass


def open_wallet(data_dir, name: str, password: str) -> Dict:
    """
    Decrypt <data_dir>/wallets/<name>.tcw with *password* and return the
    full payload dict (includes "mnemonic", "seed_hex", etc.).

    Raises:
        WalletManagerError: No such wallet.
        TCWAuthError:       Wrong password or corrupted file.
        TCWFormatError:     Not a valid TCW file.
        TCWVersionError:    Unsupported file version.
    """
    path = wallets_dir(data_dir) / f"{name}{WALLET_EXTENSION}"
    if not path.exists():
        raise WalletManagerError(f"Wallet '{name}' not found")
    payload = load_wallet(str(path), password)
    payload["_path"] = str(path)
    payload["_name"] = name

    tcb_path = _tcb_path_for(path)
    seed = bytes.fromhex(payload["seed_hex"]) if payload.get("seed_hex") else None
    tcb_conn = tcb_module.create_tcb(str(tcb_path)) if not tcb_path.exists() else tcb_module.open_tcb(str(tcb_path))
    try:
        if seed is not None:
            hd_wallet.ensure_account_xpubs(tcb_conn, seed)
        if payload.get("imported_keys"):
            # imported single keys: their addresses must be in the .tcb (it may have been lost)
            privkey_module.ensure_imported_addresses(tcb_conn, payload)
    finally:
        tcb_conn.close()
    payload["_tcb_path"] = str(tcb_path)
    tcm_path = _tcm_path_for(path)
    tcm_module.open_tcm(tcm_path).close()                # creates it for wallets made before messages existed
    payload["_tcm_path"] = str(tcm_path)
    tcs_path = _tcs_path_for(path)
    tcs_module.ensure_tcs(tcs_path)                      # creates it for wallets made before secrets were saved
    payload["_tcs_path"] = str(tcs_path)
    tch_path = _tch_path_for(path)
    history_module.open_tch(tch_path).close()            # creates it for wallets made before the history existed
    payload["_tch_path"] = str(tch_path)
    return payload


def wallet_path(data_dir, name: str) -> Path:
    """Path to <data_dir>/wallets/<name>.tcw (may or may not exist)."""
    return wallets_dir(data_dir) / f"{name}{WALLET_EXTENSION}"
