"""
The two features that bring a single private key into a wallet. Pure Python (no Qt).

1. restore_from_private_key()    File > Wallet > Restore Wallet > Restore from private key
2. import_private_key()          the `importprivkey "<key>" "<type>" "<label>" "<compressed|uncompressed>"`
                                 console command

1. A NEW, non-HD wallet
-----------------------
The user gives a wallet name, a private key (WIF or Hex), a wallet type (p2pkh / p2sh / p2wpkh / p2pk)
and a password. The wallet it creates is <name>.tcw (encrypted key) + <name>.tcb (its one
address) + <name>.tcm, exactly like any other wallet -- except that it has no seed:

  * no HD tree, so no new addresses can be made. Its one address is fixed by the key and type.
  * change never goes to a fresh address (there is no tree to take one from): whatever is left
    over by a send returns to the address the coins came from (see send.change_destination),
    whether that is a p2pkh, p2sh or p2wpkh address.

Its coins are found directly: the node's UTXO set is asked for that address's script. No scan
is needed (and none is possible: there is no xpub to scan with).

2. A key added to the OPEN wallet
---------------------------------
The key is stored encrypted in the wallet's own .tcw (payload["imported_keys"]) and its address
goes into the .tcb with the label, so it shows up in the Receive tab's labels / Recent requests
and its coins appear in the balance, the UTXO list and Send like any other address of the wallet.
This works for an HD wallet and for a wallet made from a key alike, and needs the wallet's password
(the .tcw has to be re-encrypted).

Saving is done so that the old file is only given up once the new one is proven good:
    1. the new .tcw is written next to the old one (<n>.tcw.new) and read back with the
       password; it must hold the old secrets AND the new key
    2. the old file is copied to <n>.tcw.bak
    3. the new file replaces the old one, and is read back AGAIN from its final place
    4. the .tcb gets the address
    5. only now is <n>.tcw.bak (the previous version) deleted
If anything fails before step 5 the previous .tcw (and .tcb) are put back and the error is
reported; the key is then not in the wallet at all.
"""

import copy
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from ..utils.constants import TENOS_PER_TEC
from . import hd_wallet, tcb, privkey
from . import tcm as tcm_module
from . import tcs as tcs_module
from . import history as history_module
from .kdf import verify_password_strength
from .manager import (
    WalletManagerError, WALLET_EXTENSION,
    wallets_dir, list_wallets, open_wallet, wallet_path,
    _validate_name, _unique_path, _tcb_path_for, _tcm_path_for, _tcs_path_for, _tch_path_for,
    _remove_tcb_files, _remove_tcs_files,
)
from .privkey import PrivateKeyError, TYPE_NAMES
from .restore import RestoreError, RestoreCancelled, _say, _check_cancel, ProgressFn, CancelFn
from .tcw import load_wallet, save_wallet, TCWError


class KeyImportError(WalletManagerError):
    """importprivkey failed (the message is meant for the user)."""


@dataclass
class KeyRestoreResult:
    """What restore_from_private_key() returns; duck-types RestoreResult for the GUI."""
    name: str
    tcw_path: str
    tcb_path: str
    wallet: dict
    address: str
    addr_type: str
    key_format: str
    utxo_count: int = 0
    utxo_value: int = 0
    scanned: bool = False
    from_file: bool = False

    def describe(self) -> str:
        headline = (f"Wallet \"{self.name}\" was restored from its file." if self.from_file
                    else f"Wallet \"{self.name}\" was created from the private key ({self.key_format}).")
        return "\n".join([
            headline,
            f"Type: {TYPE_NAMES[self.addr_type]}",
            f"Address: {self.address}" if self.addr_type != "p2pk"
            else f"Public key (pay-to-public-key, no address format): {self.address}",
            "This wallet is not an HD wallet: it has this one address only, and whatever is left "
            "over by a payment returns to the address it came from.",
            f"UTXOs found: {self.utxo_count} totalling {self.utxo_value / TENOS_PER_TEC:.8f} TEC.",
            "A private key has no recovery phrase: keep the key (or a backup of the wallet file) safe.",
        ])


@dataclass
class ImportKeyResult:
    address: str
    addr_type: str
    label: str
    key_format: str
    wallet: dict                 # the updated, decrypted payload (replaces the GUI's current wallet)
    utxo_count: int = 0
    utxo_value: int = 0
    compressed: bool = True
    public_key: str = ""

    def to_dict(self) -> dict:
        return {
            "success": True,
            "address": self.address,
            "type": self.addr_type,
            "label": self.label,
            "key_format": self.key_format,
            "compressed": self.compressed,
            "public_key": self.public_key,
            "utxos": self.utxo_count,
            "balance": self.utxo_value / TENOS_PER_TEC,
            "saved_in": self.wallet.get("_path"),
        }


# ---------------------------------------------------------------------------
# 1. restore from a private key
# ---------------------------------------------------------------------------

def _find_wallet_with_address(data_dir, address: str) -> Optional[str]:
    """Name of an existing wallet whose .tcb already holds this address."""
    for name in list_wallets(data_dir):
        path = _tcb_path_for(wallets_dir(data_dir) / f"{name}{WALLET_EXTENSION}")
        if not path.exists():
            continue
        try:
            conn = tcb.open_tcb(path)
            try:
                if tcb.get_address_row(conn, address) is not None:
                    return name
            finally:
                conn.close()
        except Exception:
            continue
    return None


def restore_from_private_key(data_dir, name: str, password: str, key_text: str, addr_type: str,
                             utxo_set, progress: Optional[ProgressFn] = None,
                             cancel: Optional[CancelFn] = None,
                             compressed: Optional[bool] = None) -> KeyRestoreResult:
    """
    Create a new non-HD wallet from one private key. `password` is the (new) password the wallet
    file is encrypted with. Raises RestoreError (message ready to show) / RestoreCancelled; on any
    failure nothing is left in the wallets folder.
    """
    try:
        name = _validate_name(name)
        verify_password_strength(password)
        parsed = privkey.apply_compression(privkey.parse_private_key(key_text), compressed)
        addr_type = privkey.normalize_import_type(addr_type)
        address, _script, pubkey = privkey.derive_address(parsed, addr_type)
    except PrivateKeyError as e:
        raise RestoreError(str(e)) from e
    except WalletManagerError as e:
        raise RestoreError(str(e)) from e
    except ValueError as e:                       # password too short
        raise RestoreError(str(e)) from e

    existing = _find_wallet_with_address(data_dir, address)
    if existing:
        raise RestoreError(
            f"This key's address is already in your wallets folder, as \"{existing}\". "
            f"Open it with File > Wallet > Open Wallet instead of restoring it again.")

    _check_cancel(cancel)
    tcw_path = _unique_path(wallets_dir(data_dir), name)
    tcb_path = _tcb_path_for(tcw_path)
    tcm_path = _tcm_path_for(tcw_path)
    tcs_path = _tcs_path_for(tcw_path)
    tcw_written = False
    # The wallet's label: the name the user gave it (it is also what shows in Recent requests).
    entry = privkey.make_key_entry(parsed, addr_type, address, tcw_path.stem)
    payload = privkey.build_imported_payload(entry, pubkey.hex())
    try:
        _say(progress, "Creating the wallet files ...")
        conn = tcb.create_tcb(str(tcb_path))
        try:
            privkey.add_imported_address(conn, entry)
            _say(progress, "Looking up the coins of this address ...")
            utxos = hd_wallet.wallet_utxos(conn, utxo_set) if utxo_set is not None else []
        finally:
            conn.close()
        tcm_module.create_tcm(tcm_path).close()
        tcs_module.ensure_tcs(tcs_path)
        _check_cancel(cancel)

        _say(progress, "Saving the wallet file ...")
        save_wallet(str(tcw_path), payload, password)        # LAST: the wallet exists once its .tcw does
        tcw_written = True
        wallet = open_wallet(data_dir, tcw_path.stem, password)   # reads it back with the password
        if not any(e.get("address") == address and e.get("private_key_hex") == parsed.key.hex()
                   for e in privkey.imported_keys_of(wallet)):
            raise RestoreError("The wallet file was written but the key could not be read back from it.")
    except BaseException:
        _remove_tcb_files(tcb_path)
        _remove_tcb_files(tcm_path)
        _remove_tcb_files(_tch_path_for(tcw_path))
        _remove_tcs_files(tcs_path)
        if tcw_written:
            try:
                tcw_path.unlink()
            except OSError:
                pass
        raise

    return KeyRestoreResult(
        name=tcw_path.stem, tcw_path=str(tcw_path), tcb_path=str(tcb_path), wallet=wallet,
        address=address, addr_type=addr_type, key_format=parsed.description,
        utxo_count=len(utxos), utxo_value=sum(int(u["value"]) for u in utxos))


# ---------------------------------------------------------------------------
# 2. importprivkey into the open wallet
# ---------------------------------------------------------------------------

def _unlink_quiet(path) -> None:
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _holds_key(payload: dict, address: str, key_hex: str) -> bool:
    return any(e.get("address") == address and e.get("private_key_hex") == key_hex
               for e in privkey.imported_keys_of(payload))


def _same_secrets(old: dict, new: dict) -> bool:
    """Everything that was in the old payload is still there, unchanged (the new key is extra)."""
    for field, value in old.items():
        if field == "imported_keys":
            continue
        if new.get(field) != value:
            return False
    old_keys = {e["address"]: e for e in privkey.imported_keys_of(old)}
    new_keys = {e["address"]: e for e in privkey.imported_keys_of(new)}
    return all(new_keys.get(a) == e for a, e in old_keys.items())


def import_private_key(data_dir, wallet_name: str, password: str, key_text: str,
                       addr_type: Optional[str] = None, label: str = "", utxo_set=None,
                       before_replace: Optional[Callable[[], None]] = None,
                       compressed: Optional[bool] = None) -> ImportKeyResult:
    """
    Add a private key (WIF or Hex) to the wallet <wallet_name> and save it in its .tcw, as
    described in the module docstring. `password` is the wallet's password.

    `compressed` (True / False / None = not said) is the form of the public key for a hex key; a WIF key
    carries its own form and a different request for it is refused (privkey.apply_compression).

    Raises PrivateKeyError (bad key / type), TCWAuthError (wrong password), KeyImportError
    (anything else). `before_replace` is a test hook that runs after the new file has been
    verified and before it takes the old one's place.
    """
    parsed = privkey.apply_compression(privkey.parse_private_key(key_text), compressed)
    addr_type = privkey.normalize_import_type(addr_type)
    address, _script, _pub = privkey.derive_address(parsed, addr_type)
    label = (label or "").strip()
    key_hex = parsed.key.hex()

    tcw_path = wallet_path(data_dir, wallet_name)
    if not tcw_path.is_file():
        raise KeyImportError(f"The wallet file of \"{wallet_name}\" was not found.")
    tcb_path = _tcb_path_for(tcw_path)

    old = load_wallet(str(tcw_path), password)            # TCWAuthError on a wrong password
    if old.get("is_watch_only"):
        raise KeyImportError("This is a watch-only wallet: it cannot hold private keys.")

    # The address must be new to this wallet (imported before, or already one of its HD addresses).
    for e in privkey.imported_keys_of(old):
        if e.get("address") == address:
            raise KeyImportError(f"This key is already in the wallet (address {address}).")
    if tcb_path.exists():
        conn = tcb.open_tcb(tcb_path)
        try:
            row = tcb.get_address_row(conn, address)
        finally:
            conn.close()
        if row is not None:
            raise KeyImportError(
                f"The address {address} already belongs to this wallet"
                + (f" (label \"{row['label']}\")" if row["label"] else "")
                + ", so there is nothing to import.")

    new = copy.deepcopy(old)
    entry = privkey.make_key_entry(parsed, addr_type, address, label)
    new["imported_keys"] = privkey.imported_keys_of(old) + [entry]

    new_path = Path(str(tcw_path) + ".new")
    bak_path = Path(str(tcw_path) + ".bak")
    replaced = False
    tcb_added = False
    try:
        # 1. write the new version beside the old one and prove it can be read back
        _unlink_quiet(new_path)
        save_wallet(str(new_path), new, password)
        check = load_wallet(str(new_path), password)
        if not (_holds_key(check, address, key_hex) and _same_secrets(old, check)):
            raise KeyImportError("The new wallet file did not read back correctly; the wallet was not changed.")

        if before_replace:
            before_replace()

        # 2. keep the previous version until the new one is proven in its final place
        shutil.copyfile(tcw_path, bak_path)
        # 3. swap, then read it back from where it now is
        os.replace(new_path, tcw_path)
        replaced = True
        final = load_wallet(str(tcw_path), password)
        if not (_holds_key(final, address, key_hex) and _same_secrets(old, final)):
            raise KeyImportError("The saved wallet file did not read back correctly; the previous version was put back.")

        # 4. the address (+ label) into the .tcb
        conn = tcb.create_tcb(str(tcb_path)) if not tcb_path.exists() else tcb.open_tcb(tcb_path)
        try:
            tcb_added = privkey.add_imported_address(conn, entry)
            utxos = hd_wallet.wallet_utxos(conn, utxo_set) if utxo_set is not None else []
            mine = [u for u in utxos if (u.get("wallet_address") or {}).get("address") == address]
        finally:
            conn.close()
    except BaseException:
        # Put everything back as it was: the key is then not in the wallet at all.
        if replaced and bak_path.exists():
            try:
                os.replace(bak_path, tcw_path)
            except OSError:
                pass
        if tcb_added:
            try:
                conn = tcb.open_tcb(tcb_path)
                try:
                    conn.execute("DELETE FROM addresses WHERE address = ?", (address,))
                    conn.execute("DELETE FROM requests WHERE address = ?", (address,))
                    conn.commit()
                finally:
                    conn.close()
            except Exception:
                pass
        _unlink_quiet(new_path)
        raise
    # 5. all proven: now (and only now) the previous version goes
    _unlink_quiet(bak_path)

    wallet = dict(final)
    wallet["_path"] = str(tcw_path)
    wallet["_name"] = wallet_name
    wallet["_tcb_path"] = str(tcb_path)
    wallet["_tcm_path"] = str(_tcm_path_for(tcw_path))
    wallet["_tcs_path"] = str(_tcs_path_for(tcw_path))
    wallet["_tch_path"] = str(_tch_path_for(tcw_path))
    return ImportKeyResult(
        address=address, addr_type=addr_type, label=label, key_format=parsed.description,
        wallet=wallet, utxo_count=len(mine), utxo_value=sum(int(u["value"]) for u in mine),
        compressed=bool(parsed.compressed), public_key=_pub.hex())


# ---------------------------------------------------------------------------
# restoring a key wallet from its .tcw file (File > Wallet > Restore Wallet > Restore from file)
# ---------------------------------------------------------------------------

def restore_key_wallet_from_file(data_dir, src, password: str, payload: dict, utxo_set,
                                 tcb_source=None, progress: Optional[ProgressFn] = None,
                                 cancel: Optional[CancelFn] = None) -> KeyRestoreResult:
    """
    restore_from_file() for a .tcw that holds imported keys and no seed. The file is copied as it
    is (same encryption, same password); its .tcb is the supplied one or is rebuilt from the keys.
    """
    src = Path(src)
    entries = privkey.imported_keys_of(payload)
    for entry in entries:
        existing = _find_wallet_with_address(data_dir, entry["address"])
        if existing:
            raise RestoreError(
                f"This wallet is already in your wallets folder, as \"{existing}\". "
                f"Open it with File > Wallet > Open Wallet instead of restoring it again.")

    from .restore import _sanitize_stem
    tcw_path = _unique_path(wallets_dir(data_dir), _validate_name(_sanitize_stem(src.stem)))
    tcb_path = _tcb_path_for(tcw_path)
    tcm_path = _tcm_path_for(tcw_path)
    tcs_path = _tcs_path_for(tcw_path)
    tcw_written = False
    try:
        if tcb_source:
            _say(progress, "Checking the selected .tcb file ...")
            _copy_tcb(tcb_source, tcb_path)
            conn = tcb.open_tcb(tcb_path)
        else:
            conn = tcb.create_tcb(str(tcb_path))
        try:
            privkey.ensure_imported_addresses(conn, payload)
            hd_wallet.sync_wallet(conn, utxo_set) if utxo_set is not None else None
            _say(progress, "Looking up the coins of this wallet ...")
            utxos = hd_wallet.wallet_utxos(conn, utxo_set) if utxo_set is not None else []
        finally:
            conn.close()
        _check_cancel(cancel)
        _say(progress, "Saving the wallet file ...")
        tmp = Path(str(tcw_path) + ".tmp")
        shutil.copyfile(src, tmp)
        tmp.replace(tcw_path)
        tcw_written = True
        try:                                                 # the backed-up history (comments) comes back too
            history_module.adopt_backup(src, _tch_path_for(tcw_path))
        except Exception:
            _remove_tcb_files(_tch_path_for(tcw_path))
        wallet = open_wallet(data_dir, tcw_path.stem, password)
    except BaseException:
        _remove_tcb_files(tcb_path)
        _remove_tcb_files(tcm_path)
        _remove_tcb_files(_tch_path_for(tcw_path))
        _remove_tcs_files(tcs_path)
        _unlink_quiet(Path(str(tcw_path) + ".tmp"))
        if tcw_written:
            _unlink_quiet(tcw_path)
        raise
    first = entries[0]
    return KeyRestoreResult(
        name=tcw_path.stem, tcw_path=str(tcw_path), tcb_path=str(tcb_path), wallet=wallet,
        address=first["address"], addr_type=first["address_type"],
        key_format=f"{len(entries)} imported key(s)", from_file=True,
        utxo_count=len(utxos), utxo_value=sum(int(u["value"]) for u in utxos))


def _copy_tcb(source, dest_path: Path) -> None:
    """Copy a user-supplied .tcb to dest_path (through SQLite, so -wal side files are honoured)."""
    import sqlite3
    import tempfile
    source = Path(source)
    if not source.is_file():
        raise RestoreError(f"The .tcb file was not found:\n{source}")
    with tempfile.TemporaryDirectory() as tmp:
        local = Path(tmp) / "source.tcb"
        shutil.copyfile(source, local)
        for suffix in ("-wal", "-shm"):
            side = Path(str(source) + suffix)
            if side.is_file():
                shutil.copyfile(side, Path(str(local) + suffix))
        src = None
        try:
            src = sqlite3.connect(str(local))
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"addresses", "account_xpubs"} <= tables:
                raise RestoreError("The selected file is not a Tencoin wallet .tcb file.")
            dest = sqlite3.connect(str(dest_path))
            try:
                src.backup(dest)
            finally:
                dest.close()
        except sqlite3.DatabaseError:
            raise RestoreError("The selected file is not a valid Tencoin wallet .tcb file.")
        finally:
            if src is not None:
                src.close()
