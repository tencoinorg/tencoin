"""
Wallet restore: File > Wallet > Restore Wallet.

Pure Python (no Qt) so every step can be unit-tested; gui/restore_dialogs.py only draws it.

Two entry points, both ending in the same place -- a complete, ready-to-use wallet
(<data_dir>/wallets/<n>.tcw + <n>.tcb) that is returned already opened:

    restore_from_file(...)      a .tcw file (+ optionally its .tcb) and the wallet password
    restore_from_mnemonic(...)  the 24-word recovery phrase, a name and a NEW password

What happens
------------
Restore from file
    1. The .tcw is decrypted with the password (a wrong password stops everything here).
    2. If a .tcb was supplied it is checked against the wallet (its xpubs must be the ones
       this wallet's seed derives -- a .tcb of another wallet is refused) and then copied in
       under the SAME NAME as the .tcw, whatever it was called before.
    3. If no .tcb was supplied, the wallet rebuilds it by itself (see "The scan").

Restore from recovery phrase
    The phrase is validated (words + checksum), the seed derived, a new .tcw written, and the
    .tcb rebuilt by the scan below. Exactly the same recovery as a file without its .tcb.

The scan (a .tcb that has to be rebuilt)
    1. The three account-0 xpubs (p2pkh m/44', p2sh m/49', p2wpkh m/84') are derived from the
       seed, exactly like a newly created wallet, and stored in the new .tcb.
    2. For p2pkh, then p2sh, then p2wpkh the node's `scanhdaccount` command is run with gap
       limit 200. If a scan ever ends on a used address (the node cut it short), it is run
       again with the gap limit doubled (400, 800 ... up to the node's maximum of 1000).
       From each answer ONLY the addresses the node reports `active: true` are restored:
       they are stored in the .tcb (flagged "used") under their real index. Addresses the
       wallet never used are not stored, so nothing but the wallet's real history comes back,
       and the next address the wallet hands out is simply last active index + 1.
    3. The change chain is restored the same way (active addresses only). For p2wpkh, where
       this wallet creates its change addresses, this keeps the last used change address, so
       the next change address does not reuse one.
    4. A complete UTXO query is made over everything stored.
    5. The restored receive addresses get the labels 1, 2, 3 ... in the order they were found
       (all p2pkh, then all p2sh, then all p2wpkh), because the real labels were never in the
       seed. The user renames or removes them later (Receive tab, right-click > Edit label /
       Delete label). Each labelled address also gets an entry in "Recent requests" so it can
       be seen there. Change addresses stay unlabelled.

The new files are built under their final names but the .tcw is written LAST, and the wallet
only exists for the rest of the program (list_wallets) once its .tcw does. Any failure or a
cancel removes what was written, so a half-restored wallet never remains.
"""

import re
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from ..utils.constants import TENOS_PER_TEC, MAX_GAP_LIMIT
from . import hd_wallet, tcb
from . import history as history_module
from .bip39 import mnemonic_to_entropy, mnemonic_to_seed, BIP39Error
from .kdf import verify_password_strength
from .manager import (
    WalletManagerError, WALLET_EXTENSION, TCB_EXTENSION,
    wallets_dir, list_wallets, open_wallet, build_hd_payload,
    _validate_name, _unique_path, _tcb_path_for, _tcm_path_for, _tcs_path_for, _tch_path_for,
    _remove_tcb_files, _remove_tcs_files,
)
from .tcw import load_wallet, save_wallet

RESTORE_GAP_LIMIT = 200

# The order the scan (and the 1, 2, 3 ... labels) follow.
SCAN_ORDER = ("p2pkh", "p2sh", "p2wpkh")
TYPE_NAMES = {"p2pkh": "p2pkh (Legacy)", "p2sh": "p2sh (P2SH-SegWit)", "p2wpkh": "p2wpkh (Native SegWit)"}

ProgressFn = Callable[[str], None]
CancelFn = Callable[[], bool]
# (xpub, address type, account, gap_limit) -> the dict `scanhdaccount` returns
ScanFn = Callable[[str, str, int, int], dict]


class RestoreError(WalletManagerError):
    """The wallet could not be restored (the message is meant for the user)."""


class RestoreCancelled(RestoreError):
    """The user cancelled while the restore was running."""


@dataclass
class RestoreResult:
    name: str
    tcw_path: str
    tcb_path: str
    wallet: dict                      # the opened wallet payload (same shape open_wallet returns)
    scanned: bool                     # True: the .tcb was rebuilt by scanning; False: a .tcb was imported
    gap_limit: int = RESTORE_GAP_LIMIT
    per_type: Dict[str, Dict[str, int]] = field(default_factory=dict)   # {type: {"receive": n, "change": m}}
    labelled: int = 0                 # receive addresses given the labels 1..N
    utxo_count: int = 0
    utxo_value: int = 0               # Teno, over every UTXO found (immature / locked included)
    tcb_renamed: bool = False         # an imported .tcb had a different name and was renamed to match

    def describe(self) -> str:
        lines = [f"Wallet \"{self.name}\" was restored."]
        if self.scanned:
            lines.append(f"The address file (.tcb) was rebuilt by scanning the blockchain (gap limit {self.gap_limit}); "
                         f"only addresses that were really used were restored.")
        else:
            lines.append("The address file (.tcb) you selected was imported"
                         + (f" and renamed to match the wallet ({self.name}.tcb)." if self.tcb_renamed else "."))
        for t in SCAN_ORDER:
            counts = self.per_type.get(t)
            if counts is not None:
                lines.append(f"  {TYPE_NAMES[t]}: {counts['receive']} receive, {counts['change']} change address(es)")
        if self.labelled:
            lines.append(f"The {self.labelled} restored receive address(es) were labelled 1 to {self.labelled}; "
                         f"right-click a label in the Receive tab to edit or delete it.")
        lines.append(f"UTXOs found: {self.utxo_count} totalling {self.utxo_value / TENOS_PER_TEC:.8f} TEC.")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _say(progress: Optional[ProgressFn], text: str) -> None:
    if progress:
        progress(text)


def _check_cancel(cancel: Optional[CancelFn]) -> None:
    if cancel and cancel():
        raise RestoreCancelled("Restore cancelled.")


def normalize_mnemonic(text: str) -> str:
    """Lower-case, one space between words (people paste phrases with line breaks and extra spaces)."""
    return " ".join((text or "").lower().split())


def _check_gap_limit(gap_limit) -> int:
    try:
        gap_limit = int(gap_limit)
    except (TypeError, ValueError):
        raise RestoreError("The gap limit must be a whole number.")
    if not 1 <= gap_limit <= MAX_GAP_LIMIT:
        raise RestoreError(f"The gap limit must be between 1 and {MAX_GAP_LIMIT}.")
    return gap_limit


def make_rpc_scan_fn(node_controller) -> ScanFn:
    """A ScanFn that runs the node's own `scanhdaccount` command (the same one the console offers)."""
    def scan(xpub: str, addr_type: str, account: int, gap_limit: int) -> dict:
        return node_controller.rpc_call(
            "scanhdaccount",
            {"xpub": xpub, "type": addr_type, "account": account, "gap_limit": gap_limit},
        )
    return scan


def expected_xpubs(seed: bytes, account: int = 0) -> Dict[str, str]:
    """The three account xpubs a wallet with this seed has (what .tcb stores)."""
    from ..utils.bip32 import ExtendedPrivateKey
    root = ExtendedPrivateKey.from_seed(seed)
    return {t: root.derive_path(hd_wallet.account_path(t, account)).to_xpub() for t in hd_wallet.ADDR_TYPES}


def _sanitize_stem(stem: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9 _.\-]", "_", stem or "").strip()
    return cleaned or "Restored Wallet"


def _find_wallet_with_xpub(data_dir, p2wpkh_xpub: str) -> Optional[str]:
    """Name of an existing wallet in <data_dir>/wallets whose .tcb carries this account xpub."""
    for name in list_wallets(data_dir):
        path = _tcb_path_for(wallets_dir(data_dir) / f"{name}{WALLET_EXTENSION}")
        if not path.exists():
            continue
        try:
            conn = tcb.open_tcb(path)
            try:
                if tcb.get_account_xpub(conn, "p2wpkh") == p2wpkh_xpub:
                    return name
            finally:
                conn.close()
        except Exception:
            continue
    return None


def _refuse_duplicate(data_dir, seed: bytes) -> None:
    existing = _find_wallet_with_xpub(data_dir, expected_xpubs(seed)["p2wpkh"])
    if existing:
        raise RestoreError(
            f"This wallet is already in your wallets folder, as \"{existing}\". "
            f"Open it with File > Wallet > Open Wallet instead of restoring it again."
        )


def _seed_from_payload(payload: dict) -> bytes:
    """The seed of a decrypted .tcw payload; refuses wallets that have no seed to restore from."""
    if payload.get("is_watch_only"):
        raise RestoreError("This is a watch-only wallet file: it has no recovery phrase, so it cannot be restored here.")
    seed_hex = payload.get("seed_hex")
    if seed_hex:
        try:
            return bytes.fromhex(seed_hex)
        except ValueError:
            raise RestoreError("The wallet file contains a damaged seed.")
    mnemonic = normalize_mnemonic(payload.get("mnemonic") or "")
    if mnemonic:
        _validate_mnemonic(mnemonic)
        return mnemonic_to_seed(mnemonic)
    raise RestoreError("This wallet file has no recovery phrase or seed (an imported key?), so it cannot be restored here.")


def _validate_mnemonic(mnemonic: str) -> None:
    try:
        mnemonic_to_entropy(mnemonic)
    except BIP39Error as e:
        raise RestoreError(f"The recovery phrase is not valid: {e}.")


# ---------------------------------------------------------------------------
# importing a .tcb the user supplied
# ---------------------------------------------------------------------------

def _import_tcb(source, dest_path: Path, seed: bytes) -> None:
    """
    Copy the user's .tcb to `dest_path` (named after the wallet) after checking that it is a
    .tcb of THIS wallet. The user's file is not touched: it (and any SQLite -wal/-shm files
    next to it, which can hold recent changes) is first copied to a temporary folder.
    """
    source = Path(source)
    if not source.is_file():
        raise RestoreError(f"The .tcb file was not found:\n{source}")
    expected = expected_xpubs(seed)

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
            stored = dict(src.execute("SELECT addr_type, xpub FROM account_xpubs").fetchall())
            for addr_type, xpub in stored.items():
                if addr_type in expected and xpub != expected[addr_type]:
                    raise RestoreError(
                        "The selected .tcb file belongs to a different wallet (its keys do not match "
                        "the wallet's recovery phrase). Choose the .tcb of this wallet, or leave it empty "
                        "to rebuild it automatically."
                    )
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


def _count_stored(conn) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for t in SCAN_ORDER:
        rows = tcb.list_addresses(conn, t)
        if rows:
            out[t] = {"receive": sum(1 for r in rows if r["chain"] == hd_wallet.CHAIN_EXTERNAL),
                      "change": sum(1 for r in rows if r["chain"] == hd_wallet.CHAIN_INTERNAL)}
    return out


# ---------------------------------------------------------------------------
# the scan
# ---------------------------------------------------------------------------

def _store_chain(conn, addr_type: str, chain: int, result: dict, first_label: int) -> tuple:
    """
    Store the ACTIVE addresses of one chain from a scanhdaccount `receive` / `change` result,
    each under its real index and flagged used. Addresses the node reports as not active are
    skipped. Every stored address is derived again here from the stored xpub and must equal
    the one the node reported (a mismatch means something is badly wrong, so it stops).
    Receive addresses are labelled first_label, first_label+1 ...; change addresses get no label.
    Returns ([(label, address), ...] of the labelled ones, number of addresses stored).
    """
    labelled = []
    stored = 0
    label_no = first_label
    for entry in result.get("addresses", []):
        if not entry.get("active"):
            continue
        idx = int(entry["index"])
        address, script = hd_wallet.peek_address(conn, addr_type, chain, idx)
        if entry.get("address") != address:
            raise RestoreError(
                f"The node's scan answer does not match the keys of this wallet "
                f"({addr_type}, chain {chain}, index {idx}). Nothing was restored."
            )
        label = ""
        if chain == hd_wallet.CHAIN_EXTERNAL:
            label = str(label_no)
            label_no += 1
            labelled.append((label, address))
        tcb.add_address(conn, addr_type, chain, idx, address, script.hex(), label, used=True, commit=False)
        stored += 1
    return labelled, stored


def _scan_was_cut_short(result: dict, gap_limit: int) -> bool:
    """
    True if a scanhdaccount answer did not end the way a finished scan does. A finished chain
    scan always ends with `gap_limit` unused addresses after the last active one; if the last
    address returned is active, or fewer unused ones follow it, the node stopped early and the
    chain may well continue.
    """
    for key in ("receive", "change"):
        chain = result.get(key) or {}
        addresses = chain.get("addresses") or []
        if not addresses:
            continue
        last_active = chain.get("last_active_index")
        last_active = -1 if last_active is None else int(last_active)
        if addresses[-1].get("active") or len(addresses) - 1 - last_active < gap_limit:
            return True
    return False


def scan_and_store(conn, seed: bytes, scan_fn: ScanFn, gap_limit: int = RESTORE_GAP_LIMIT,
                   progress: Optional[ProgressFn] = None, cancel: Optional[CancelFn] = None) -> tuple:
    """
    Rebuild the address tables of an empty .tcb: xpubs, then p2pkh -> p2sh -> p2wpkh scans.
    Only active addresses are stored. A scan that ends on a used address is repeated with the
    gap limit doubled, up to MAX_GAP_LIMIT.
    Returns ({type: {"receive": n, "change": m}}, number_of_labelled_receive_addresses,
             largest gap limit that had to be used).
    """
    xpubs = hd_wallet.ensure_account_xpubs(conn, seed)
    summary: Dict[str, Dict[str, int]] = {}
    labelled: List[tuple] = []
    gap_used = gap_limit

    for addr_type in SCAN_ORDER:
        gap = gap_limit
        while True:
            _check_cancel(cancel)
            _say(progress, f"Scanning {TYPE_NAMES[addr_type]} addresses (gap limit {gap}) ...")
            result = scan_fn(xpubs[addr_type], addr_type, 0, gap)
            _check_cancel(cancel)
            if not isinstance(result, dict) or result.get("error"):
                reason = result.get("error") if isinstance(result, dict) else "no answer"
                raise RestoreError(f"The scan of {addr_type} addresses failed: {reason}")
            if gap < MAX_GAP_LIMIT and _scan_was_cut_short(result, gap):
                gap = min(gap * 2, MAX_GAP_LIMIT)       # the chain may go on: look further
                continue
            break
        gap_used = max(gap_used, gap)

        got, _ = _store_chain(conn, addr_type, hd_wallet.CHAIN_EXTERNAL, result["receive"], len(labelled) + 1)
        labelled += got
        _, change_count = _store_chain(conn, addr_type, hd_wallet.CHAIN_INTERNAL, result["change"], 1)
        conn.commit()
        summary[addr_type] = {"receive": len(got), "change": change_count}
        _say(progress, f"{TYPE_NAMES[addr_type]}: {len(got)} receive and {change_count} change address(es) found.")

    # Show the labelled addresses in the Receive tab's "Recent requests", 1 first.
    for label, address in reversed(labelled):
        tcb.add_request(conn, address, label, None, "", commit=False)
    conn.commit()
    return summary, len(labelled), gap_used


# ---------------------------------------------------------------------------
# building the wallet
# ---------------------------------------------------------------------------

def _build_wallet(data_dir, tcw_path: Path, seed: bytes, password: str, write_tcw: Callable[[], None],
                  scan_fn: Optional[ScanFn], utxo_set, gap_limit: int, tcb_source,
                  progress: Optional[ProgressFn], cancel: Optional[CancelFn]) -> RestoreResult:
    tcb_path = _tcb_path_for(tcw_path)
    tcw_written = False
    try:
        if tcb_source:
            _say(progress, "Checking the selected .tcb file ...")
            _import_tcb(tcb_source, tcb_path, seed)
            conn = tcb.open_tcb(tcb_path)
            try:
                hd_wallet.ensure_account_xpubs(conn, seed)
                hd_wallet.sync_wallet(conn, utxo_set)
                per_type = _count_stored(conn)
                labelled = sum(1 for r in tcb.list_addresses(conn, chain=hd_wallet.CHAIN_EXTERNAL)
                               if (r["label"] or "").strip())
                _check_cancel(cancel)
                _say(progress, "Fetching the wallet's UTXOs ...")
                utxos = hd_wallet.wallet_utxos(conn, utxo_set)
            finally:
                conn.close()
            scanned = False
            renamed = Path(tcb_source).stem != tcw_path.stem
        else:
            if scan_fn is None:
                raise RestoreError("The node is not running, so the wallet cannot be scanned.")
            conn = tcb.create_tcb(str(tcb_path))
            try:
                per_type, labelled, gap_limit = scan_and_store(conn, seed, scan_fn, gap_limit, progress, cancel)
                _check_cancel(cancel)
                _say(progress, "Fetching the wallet's UTXOs ...")
                utxos = hd_wallet.wallet_utxos(conn, utxo_set)
            finally:
                conn.close()
            scanned = True
            renamed = False

        _check_cancel(cancel)
        _say(progress, "Saving the wallet file ...")
        write_tcw()
        tcw_written = True
        wallet = open_wallet(data_dir, tcw_path.stem, password)
    except BaseException:
        _remove_tcb_files(tcb_path)
        _remove_tcb_files(_tcm_path_for(tcw_path))
        _remove_tcb_files(_tch_path_for(tcw_path))
        _remove_tcs_files(_tcs_path_for(tcw_path))
        if tcw_written:
            try:
                tcw_path.unlink()
            except OSError:
                pass
        raise

    return RestoreResult(
        name=tcw_path.stem, tcw_path=str(tcw_path), tcb_path=str(tcb_path), wallet=wallet,
        scanned=scanned, gap_limit=gap_limit, per_type=per_type, labelled=labelled,
        utxo_count=len(utxos), utxo_value=sum(int(u["value"]) for u in utxos), tcb_renamed=renamed,
    )


def restore_from_file(data_dir, tcw_source, password: str, scan_fn: Optional[ScanFn], utxo_set,
                      tcb_source=None, gap_limit: int = RESTORE_GAP_LIMIT,
                      progress: Optional[ProgressFn] = None, cancel: Optional[CancelFn] = None) -> RestoreResult:
    """
    Restore a wallet from its .tcw file (+ its .tcb if the user still has it).

    The restored wallet keeps the .tcw's file name (made safe, and numbered _1, _2 ... if that
    name is taken) and its .tcb is given exactly the same name.

    Raises TCWAuthError (wrong password), TCWFormatError / TCWVersionError (not a usable .tcw),
    RestoreError (anything else, message ready to show), RestoreCancelled.
    """
    gap_limit = _check_gap_limit(gap_limit)
    src = Path(tcw_source)
    if not src.is_file():
        raise RestoreError(f"The wallet file was not found:\n{src}")

    _say(progress, "Decrypting the wallet file ...")
    payload = load_wallet(str(src), password)          # TCWAuthError on a wrong password
    from . import privkey as _privkey
    if _privkey.is_non_hd(payload):                    # a wallet made from private key(s): no seed, no scan
        from .imported import restore_key_wallet_from_file
        return restore_key_wallet_from_file(data_dir, src, password, payload, utxo_set,
                                            tcb_source=tcb_source, progress=progress, cancel=cancel)
    seed = _seed_from_payload(payload)
    _refuse_duplicate(data_dir, seed)

    tcw_path = _unique_path(wallets_dir(data_dir), _validate_name(_sanitize_stem(src.stem)))

    def write_tcw():
        tmp = Path(str(tcw_path) + ".tmp")
        shutil.copyfile(src, tmp)                      # the file as it was: same encryption, same password
        tmp.replace(tcw_path)
        try:                                           # the history (and the user's comments) that was backed up with it
            history_module.adopt_backup(src, _tch_path_for(tcw_path))
        except Exception:
            _remove_tcb_files(_tch_path_for(tcw_path))  # an unusable backup is ignored; the history is rebuilt from the chain

    return _build_wallet(data_dir, tcw_path, seed, password, write_tcw, scan_fn, utxo_set,
                         gap_limit, tcb_source, progress, cancel)


def restore_from_mnemonic(data_dir, name: str, password: str, mnemonic: str, scan_fn: Optional[ScanFn],
                          utxo_set, gap_limit: int = RESTORE_GAP_LIMIT,
                          progress: Optional[ProgressFn] = None, cancel: Optional[CancelFn] = None) -> RestoreResult:
    """
    Restore a wallet from its recovery phrase. `password` is the (new) password the wallet
    file will be encrypted with. Always rebuilds the .tcb by scanning.
    """
    gap_limit = _check_gap_limit(gap_limit)
    name = _validate_name(name)
    verify_password_strength(password)
    mnemonic = normalize_mnemonic(mnemonic)
    if not mnemonic:
        raise RestoreError("Enter the recovery phrase.")
    _validate_mnemonic(mnemonic)

    seed = mnemonic_to_seed(mnemonic)
    _refuse_duplicate(data_dir, seed)
    tcw_path = _unique_path(wallets_dir(data_dir), name)

    def write_tcw():
        # The placeholder address inside the file is index 0 of the native-SegWit chain; computing
        # it reserves nothing. (The .tcb xpubs exist by now, but the payload is built from the seed.)
        from ..utils.hd import ExtendedPublicKey, pubkey_to_address_for_type
        xpub = expected_xpubs(seed)["p2wpkh"]
        node = ExtendedPublicKey.from_xpub(xpub).ckd_pub(hd_wallet.CHAIN_EXTERNAL).ckd_pub(0)
        first = pubkey_to_address_for_type(node.pubkey, "p2wpkh")
        save_wallet(str(tcw_path), build_hd_payload(mnemonic, seed, first), password)

    return _build_wallet(data_dir, tcw_path, seed, password, write_tcw, scan_fn, utxo_set,
                         gap_limit, None, progress, cancel)
