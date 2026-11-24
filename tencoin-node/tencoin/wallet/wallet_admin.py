"""
Looking after the wallets on disk: change a wallet's password, rename it, delete it.
(File > Wallet > Open Wallet, right click on a wallet.)

A wallet is several files in <data_dir>/wallets/, all named after it:

    <name>.tcw   the encrypted seed / keys        (needs the password)
    <name>.tcb   public bookkeeping (SQLite)      <name>.tcb-wal / .tcb-shm while it is in use
    <name>.tcm   TMSG messages (SQLite)           <name>.tcm-wal / .tcm-shm while it is in use
    <name>.tcs   saved hash-lock secrets          <name>.tcs.tmp / .tcs.corrupt-<time> if something went wrong

Nothing here is destructive until it has been proven safe:

  * change_password   writes the whole wallet into a NEW file under the new password, proves that the new file
                      holds exactly what the old one held (and does not open with the old password any more),
                      keeps the old file until the new one has been read back from its final place, and only
                      then deletes it. Any failure puts the old file back.
  * rename_wallet     renames every file of the wallet; if one rename fails, those already done are undone.
  * delete_wallet     removes every file of the wallet (the caller asks for the typed confirmation first, see
                      delete_confirmation_text()).

None of these may run on a wallet that something else is using: the GUI closes the wallet first if it is the
one that is open (rename / delete). The password is never written anywhere.
"""

import os
import re
import shutil
import time
from pathlib import Path
from typing import List, Optional

from .manager import (
    WalletManagerError, wallets_dir, wallet_path, _validate_name,
    WALLET_EXTENSION, TCB_EXTENSION, TCM_EXTENSION, TCS_EXTENSION, TCH_EXTENSION,
)
from .tcw import save_wallet, load_wallet, TCWAuthError
from .kdf import verify_password_strength
from .tcs import TcsStore

_ATTEMPTS = 6            # rename / delete retries (Windows: an antivirus or indexer can hold a file briefly)
_RETRY_WAIT = 0.25

# what may follow "<name>" in the name of one of the wallet's files
_RELATED = re.compile(
    r"^(\.tcw(\.new|\.bak|\.tmp)?"
    r"|\.tcb(-wal|-shm)?"
    r"|\.tcm(-wal|-shm)?"
    r"|\.tch(-wal|-shm)?"
    r"|\.tcs(\.tmp|\.corrupt-\d+(-\d+)?)?)$"
)


class WalletAdminError(WalletManagerError):
    """A wallet could not be changed, renamed or deleted (and, where it matters, nothing was changed)."""


# --------------------------------------------------------------------------------------------------
# which files belong to a wallet
# --------------------------------------------------------------------------------------------------

def wallet_files(data_dir, name: str) -> List[Path]:
    """Every file of the wallet <name> that exists right now (main files, SQLite side files, leftovers)."""
    directory = wallets_dir(data_dir)
    found = []
    for entry in directory.iterdir():
        if not entry.is_file() or not entry.name.startswith(name):
            continue
        if _RELATED.match(entry.name[len(name):]):
            found.append(entry)
    return sorted(found)


def _stems_in_use(data_dir) -> set:
    """Lower-cased names of all wallets that have any file in the wallets folder."""
    stems = set()
    for entry in wallets_dir(data_dir).iterdir():
        for ext in (WALLET_EXTENSION, TCB_EXTENSION, TCM_EXTENSION, TCS_EXTENSION, TCH_EXTENSION):
            if entry.name.endswith(ext) and entry.is_file():
                stems.add(entry.name[: -len(ext)].casefold())
    return stems


def delete_confirmation_text(name: str) -> str:
    """What the user must type, exactly, to delete wallet <name>:  DELETE_<name>   (e.g. DELETE_1)."""
    return f"DELETE_{name}"


# --------------------------------------------------------------------------------------------------
# small file helpers
# --------------------------------------------------------------------------------------------------

def _retry(action, what: str):
    last = None
    for attempt in range(_ATTEMPTS):
        try:
            return action()
        except FileNotFoundError:
            raise
        except OSError as e:
            last = e
            time.sleep(_RETRY_WAIT)
    raise WalletAdminError(f"{what} failed: {last}")


def _unlink_quiet(path) -> None:
    try:
        Path(path).unlink()
    except OSError:
        pass


def _checkpoint(path: Path) -> None:
    """Fold a SQLite file's -wal into the file itself, so the file stands alone (best effort)."""
    if not path.is_file():
        return
    import sqlite3
    try:
        conn = sqlite3.connect(str(path), timeout=5)
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()
    except sqlite3.Error:
        pass


# --------------------------------------------------------------------------------------------------
# change password
# --------------------------------------------------------------------------------------------------

def change_password(data_dir, name: str, old_password: str, new_password: str) -> None:
    """
    Re-encrypt wallet <name> under <new_password>.

    Raises TCWAuthError if old_password is wrong, ValueError if the new password is too weak,
    WalletAdminError for anything else. In every failure case the wallet file is exactly as it was.
    """
    tcw_path = wallet_path(data_dir, name)
    if not tcw_path.is_file():
        raise WalletAdminError(f"The wallet file of \"{name}\" was not found.")
    if not old_password:
        raise TCWAuthError("Enter the wallet's current password.")
    verify_password_strength(new_password)
    if new_password == old_password:
        raise WalletAdminError("The new password is the same as the current one.")

    old = load_wallet(str(tcw_path), old_password)             # 1. decrypt the current file (TCWAuthError if wrong)

    new_path = Path(str(tcw_path) + ".new")
    bak_path = Path(str(tcw_path) + ".bak")
    replaced = False
    try:
        # 2. everything into a new file, under the new password
        _unlink_quiet(new_path)
        save_wallet(str(new_path), old, new_password)

        # 3. prove it: same content, opens with the new password, no longer opens with the old one
        if load_wallet(str(new_path), new_password) != old:
            raise WalletAdminError("The new wallet file did not read back correctly; the wallet was not changed.")
        try:
            load_wallet(str(new_path), old_password)
        except TCWAuthError:
            pass
        else:
            raise WalletAdminError("The new wallet file still opens with the old password; the wallet was not changed.")

        # 4. keep the old file until the new one is proven in its final place, then swap
        shutil.copyfile(tcw_path, bak_path)
        os.replace(new_path, tcw_path)
        replaced = True
        if load_wallet(str(tcw_path), new_password) != old:
            raise WalletAdminError("The saved wallet file did not read back correctly; the previous file was put back.")
    except BaseException:
        if replaced and bak_path.exists():
            try:
                os.replace(bak_path, tcw_path)
            except OSError:
                pass
        _unlink_quiet(new_path)
        if not replaced:
            _unlink_quiet(bak_path)
        raise
    # 5. all proven: only now does the old file go
    _unlink_quiet(bak_path)


# --------------------------------------------------------------------------------------------------
# rename
# --------------------------------------------------------------------------------------------------

def rename_wallet(data_dir, old_name: str, new_name: str) -> str:
    """
    Rename wallet <old_name> to <new_name>: its .tcw, .tcb, .tcm, .tcs and .tch (and any side files) all get the
    new name. Returns the new name (surrounding spaces removed).

    Raises WalletAdminError if the name is bad or taken, or a file could not be renamed (everything already
    renamed is put back first).
    """
    new_name = _validate_name(new_name)
    if new_name == old_name:
        raise WalletAdminError("That is already the name of this wallet.")
    if not wallet_path(data_dir, old_name).is_file():
        raise WalletAdminError(f"The wallet file of \"{old_name}\" was not found.")
    # taken = any file of another wallet by that name (a case-only change of this wallet's own name is fine)
    if new_name.casefold() != old_name.casefold() and new_name.casefold() in _stems_in_use(data_dir):
        raise WalletAdminError(f"A wallet named \"{new_name}\" already exists.")
    if new_name.casefold() != old_name.casefold() and wallet_files(data_dir, new_name):
        raise WalletAdminError(f"Files named \"{new_name}\" already exist in the wallets folder.")

    directory = wallets_dir(data_dir)
    for ext in (TCB_EXTENSION, TCM_EXTENSION, TCH_EXTENSION):  # SQLite files stand alone before they move
        _checkpoint(directory / f"{old_name}{ext}")

    store = TcsStore(directory / f"{old_name}{TCS_EXTENSION}")
    done = []                                                  # [(old_path, new_path)] already renamed
    with store._lock:                                          # the secret watcher writes this file too
        try:
            for src in wallet_files(data_dir, old_name):
                dst = directory / (new_name + src.name[len(old_name):])
                _retry(lambda s=src, d=dst: os.replace(s, d), f"Renaming {src.name}")
                done.append((src, dst))
        except BaseException:
            for src, dst in reversed(done):
                try:
                    os.replace(dst, src)
                except OSError:
                    pass
            raise

    # make sure: the new files are there, the old ones are not (a case-only rename keeps the "same" file on
    # a case-insensitive disk, so a name that only differs in case does not count as left behind)
    problems = [d.name for _s, d in done if not d.is_file()]
    problems += [s.name for s, d in done if os.path.normcase(s) != os.path.normcase(d) and s.exists()]
    if problems or not wallet_path(data_dir, new_name).is_file():
        for src, dst in reversed(done):
            try:
                os.replace(dst, src)
            except OSError:
                pass
        raise WalletAdminError("The wallet could not be renamed completely; its files were put back.")
    return new_name


# --------------------------------------------------------------------------------------------------
# delete
# --------------------------------------------------------------------------------------------------

def delete_wallet(data_dir, name: str) -> List[str]:
    """
    Delete every file of wallet <name>. Returns the names of the files removed.

    This cannot be undone. The GUI makes the user type delete_confirmation_text(name) first.
    Raises WalletAdminError if some file could not be removed (the others are gone by then).
    """
    directory = wallets_dir(data_dir)
    if not wallet_path(data_dir, name).is_file() and not wallet_files(data_dir, name):
        raise WalletAdminError(f"The wallet \"{name}\" was not found.")

    removed, failed = [], []
    store = TcsStore(directory / f"{name}{TCS_EXTENSION}")
    with store._lock:                                          # the secret watcher writes this file too
        for path in wallet_files(data_dir, name):
            try:
                _retry(lambda p=path: p.unlink(), f"Deleting {path.name}")
                removed.append(path.name)
            except FileNotFoundError:
                removed.append(path.name)
            except WalletAdminError as e:
                failed.append(str(e))
    left = [p.name for p in wallet_files(data_dir, name)]
    if failed or left:
        raise WalletAdminError(
            "Some files of the wallet could not be deleted: " + ", ".join(left or failed)
            + ". Close any program that is using them and try again.")
    return removed
