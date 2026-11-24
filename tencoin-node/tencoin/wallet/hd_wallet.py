"""
HD wallet glue: ties utils/bip32.py (private derivation), utils/hd.py
(public-only derivation, already used by scanhdaccount), and wallet/tcb.py
(the unencrypted per-wallet metadata file) together.

Design (per the reviewed plan):
  - The three account xpubs (p2pkh @ m/44'/COIN_TYPE'/0', p2sh @
    m/49'/COIN_TYPE'/0', p2wpkh @ m/84'/COIN_TYPE'/0') are derived once,
    from the seed, and stored in .tcb. Only the PUBLIC halves are ever
    written to disk outside of .tcw.
  - Generating a new receiving or change address never needs the seed or
    password -- it is pure CKDpub math on the stored xpub (utils/hd.py).
  - Deriving the one private key needed to sign a specific input DOES need
    the seed (freshly unlocked from .tcw for that operation) and uses
    utils/bip32.py's CKDpriv along that address's recorded path.
"""

from typing import Dict, List, Optional, Tuple

from ..utils.bip32 import ExtendedPrivateKey
from ..utils.hd import ExtendedPublicKey, pubkey_to_address_for_type
from ..utils.constants import (
    COIN_TYPE, BIP44_PURPOSE, BIP49_PURPOSE, BIP84_PURPOSE, COND_FLAG_HASHLOCK_EXPIRY,
)
from ..transaction.script import extract_address_from_script
from . import tcb
from .hashlock import is_locked_utxo, preimage_matches, utxo_secret_hash, SECRET_FLAGS, REFUND_FLAGS

ADDR_TYPES = ("p2pkh", "p2sh", "p2wpkh")
CHAIN_EXTERNAL = 0
CHAIN_INTERNAL = 1
# Addresses that come from a single private key the user imported (Restore from private key /
# importprivkey) are stored in the .tcb under this chain number. They are NOT part of the HD
# tree: there is no seed that could derive them, and their change goes back to themselves.
CHAIN_IMPORTED = 2

_PURPOSE_FOR_TYPE = {
    "p2pkh": BIP44_PURPOSE,
    "p2sh": BIP49_PURPOSE,
    "p2wpkh": BIP84_PURPOSE,
}


def account_path(addr_type: str, account: int = 0) -> str:
    purpose = _PURPOSE_FOR_TYPE[addr_type]
    return f"m/{purpose}'/{COIN_TYPE}'/{account}'"


def address_path(addr_type: str, chain: int, index: int, account: int = 0) -> str:
    return f"{account_path(addr_type, account)}/{chain}/{index}"


def ensure_account_xpubs(conn, seed: bytes, account: int = 0) -> Dict[str, str]:
    """
    Derive and store the 3 account xpubs from `seed`, if not already present.
    Returns the (possibly newly-created) {addr_type: xpub} mapping.

    `seed` only lives for the duration of this call; the caller is
    responsible for not holding onto it any longer than needed.
    """
    existing = tcb.get_all_account_xpubs(conn)
    if all(t in existing for t in ADDR_TYPES):
        return existing

    for addr_type in ADDR_TYPES:
        if addr_type in existing:
            continue
        node = ExtendedPrivateKey.from_seed(seed).derive_path(account_path(addr_type, account))
        xpub = node.to_xpub()
        tcb.store_account_xpub(conn, addr_type, xpub, account)
        existing[addr_type] = xpub
    return existing


def _derive_pub_address(conn, addr_type: str, chain: int, index: int) -> Tuple[str, bytes]:
    xpub = tcb.get_account_xpub(conn, addr_type)
    if not xpub:
        raise ValueError(f"No stored xpub for address type '{addr_type}' -- wallet not fully initialized")
    node = ExtendedPublicKey.from_xpub(xpub).ckd_pub(chain).ckd_pub(index)
    address = pubkey_to_address_for_type(node.pubkey, addr_type)
    script = extract_script_for_address(address)
    return address, script


def peek_address(conn, addr_type: str, chain: int, index: int) -> Tuple[str, bytes]:
    """
    (address, scriptPubKey) at an exact (addr_type, chain, index), computed from the stored
    xpub WITHOUT writing anything to .tcb. Used where an address has to be known but must not
    be reserved (e.g. the placeholder address inside a new .tcw, and wallet restore).
    """
    if addr_type not in ADDR_TYPES:
        raise ValueError(f"Unknown address type: {addr_type!r}")
    return _derive_pub_address(conn, addr_type, chain, index)


def extract_script_for_address(address: str) -> bytes:
    from ..utils.addresses import script_for_address
    script = script_for_address(address)
    if script is None:
        raise ValueError(f"Could not compute scriptPubKey for freshly-derived address {address!r}")
    return script


def get_or_create_next_address(conn, addr_type: str, chain: int, label: str = "") -> dict:
    """
    Derive the next unused (addr_type, chain) address, store it in .tcb,
    and return its row. Works with the wallet locked (no seed needed).
    """
    if addr_type not in ADDR_TYPES:
        raise ValueError(f"Unknown address type: {addr_type!r}")
    index = tcb.next_index(conn, addr_type, chain)
    address, script = _derive_pub_address(conn, addr_type, chain, index)
    tcb.add_address(conn, addr_type, chain, index, address, script.hex(), label)
    return tcb.get_address_row(conn, address)


class KeyRing:
    """
    The secrets of a wallet that holds imported private keys: optionally the HD seed (an HD
    wallet that also imported keys) plus {address: 32-byte private key} for every imported key.

    It is passed wherever the wallet code used to receive the bare HD `seed` bytes;
    derive_private_key_for_address() accepts either, so a plain HD wallet keeps working with
    a bare seed exactly as before.
    """

    def __init__(self, seed: Optional[bytes], imported: Dict[str, bytes]):
        self.seed = seed
        self.imported = dict(imported)

    def private_key_for(self, addr_row: dict) -> bytes:
        if addr_row.get("chain") == CHAIN_IMPORTED:
            key = self.imported.get(addr_row["address"])
            if key is None:
                raise ValueError(
                    f"The private key of {addr_row['address']} is not in the wallet file.")
            return key
        if self.seed is None:
            raise ValueError("This wallet has no seed to derive the key for this address from.")
        return derive_private_key_for_address(self.seed, addr_row)


def derive_private_key_for_address(seed, addr_row: dict) -> bytes:
    """
    Derive the one private key needed to sign for `addr_row` (as returned by
    tcb.get_address_row). `seed` must already be unlocked (from .tcw) by
    the caller for this single operation.

    `seed` is normally the HD seed (bytes). A wallet with imported private keys passes a
    KeyRing instead, which answers imported addresses from its stored keys and everything
    else from its seed.
    """
    if isinstance(seed, KeyRing):
        return seed.private_key_for(addr_row)
    if addr_row.get("chain") == CHAIN_IMPORTED:
        raise ValueError("This address belongs to an imported private key, which a bare seed cannot derive.")
    path = address_path(addr_row["addr_type"], addr_row["chain"], addr_row["idx"])
    node = ExtendedPrivateKey.from_seed(seed).derive_path(path)
    return node.key


# ---------------------------------------------------------------------------
# Sync: notice which of the addresses this wallet has handed out have been used.
#
# Nothing is ever derived here. Addresses are created one at a time, only when the user
# asks for one (Receive tab) or a send needs a change address, so the next address is
# always exactly "highest index + 1". The wallet never keeps a pre-derived buffer of
# unused addresses ahead of that; finding addresses that were used before (a restored
# wallet) is the job of wallet/restore.py, which scans with gap limit 200.
# ---------------------------------------------------------------------------

def sync_wallet(conn, utxo_set) -> int:
    """
    Flag every already-derived address as 'used' once it has appeared on-chain.

    Returns the number of newly flagged addresses. Never derives or stores a new address.
    Safe to call repeatedly (e.g. on a periodic GUI timer); it is cheap when nothing changed.
    """
    discovered = 0
    for row in tcb.list_addresses(conn):
        if not row["used"] and utxo_set.is_address_active(row["address"]):
            tcb.mark_address_used(conn, row["address"])
            discovered += 1
    return discovered


def wallet_balance(conn, utxo_set) -> int:
    """Total confirmed balance (Teno) across every address this wallet knows about,
    time-locked coins included (immature coinbase outputs are not). For the split
    the user sees -- spendable now vs. still locked -- use wallet_balances()."""
    scripts = [bytes.fromhex(s) for s in tcb.get_all_script_pubkeys(conn)]
    utxos = utxo_set.get_unspent_by_scripts(scripts)
    # `mature`, not `spendable`: a C4 / C5 coin counts for each of its owners whichever path is open
    return sum(u["value"] for u in utxos if u.get("mature", u.get("spendable", True)))


def wallet_balances(conn, utxo_set, current_height: int, current_block_time: int) -> Tuple[int, int]:
    """
    (available, locked) in Teno for every address this wallet knows about.

    available : confirmed coins the wallet can spend right now.
    locked    : confirmed coins that cannot be spent yet:
                * time-lock (C1) coins whose lock has not been reached. They move
                  to `available` by themselves once the chain passes the lock
                  (height lock: chain height; timestamp lock: the latest block's
                  timestamp -- the node's own rule);
                * hash-lock (C2) coins whose secret the wallet does not have. They
                  move to `available` as soon as the user enters the secret
                  (File > UTXOs > Spend) and it is saved;
                * time+hash lock (C3) coins until BOTH hold: the time lock has been
                  reached AND the secret is saved. Entering the secret alone does not
                  unlock them; they stay locked until the time comes;
                * refund-lock (C4) coins: the wallet is counted as an owner of the coin through the
                  redeem address and / or the refund address. It is `available` only while the path
                  it owns is the open one (refund: after the expiry, redeem: up to the expiry and
                  with the secret saved), otherwise `locked`;
                * full-lock (C5) coins: like C4, and additionally `locked` for BOTH owners until the
                  lock is reached (nobody can spend a C5 coin before its lock_time).

    `current_height` / `current_block_time` are the chain tip's height and the
    timestamp of the tip block. Immature coinbase outputs are in neither.
    """
    scripts = [bytes.fromhex(s) for s in tcb.get_all_script_pubkeys(conn)]
    available = locked = 0
    utxos = attach_preimages(conn, utxo_set.get_unspent_by_scripts(scripts))
    utxos = annotate_c4_owners(conn, utxos)
    for u in utxos:
        if not u.get("mature", u.get("spendable", True)):   # immature coinbase: in neither
            continue
        if is_locked_utxo(u, current_height, current_block_time):
            locked += u["value"]
        else:
            available += u["value"]
    return available, locked


def attach_preimages(conn, utxos: List[dict]) -> List[dict]:
    """
    Put the saved secret into each hash-locked (C2, the hash part of a C3, or the redeem path of a C4 / C5) UTXO as
    u["preimage"] -- only when it is really the secret of that UTXO (SHA-256 equals its secret_hash). The
    wallet then treats the coin as spendable and adds the preimage to the spending transaction by itself.
    """
    secrets = tcb.get_utxo_secrets(conn)
    if not secrets:
        return utxos
    for u in utxos:
        if int(u.get("condition_flag") or 0) not in SECRET_FLAGS:
            continue
        preimage = secrets.get((u["txid"], u["vout"]))
        if preimage is not None and preimage_matches(preimage, utxo_secret_hash(u)):
            u["preimage"] = preimage
    return utxos


def wallet_utxos(conn, utxo_set) -> List[dict]:
    """
    Every UTXO belonging to this wallet, each annotated with its own address row
    (addr_type/chain/idx) so the sender can later derive the exact private key needed to
    sign it, and -- for hash-locked coins whose secret the user has entered -- its
    preimage. (Coin selection decides what is spendable; see send.is_utxo_spendable_now.)
    """
    addr_rows = {r["script_pubkey"]: r for r in tcb.list_addresses(conn)}
    scripts = [bytes.fromhex(s) for s in addr_rows.keys()]
    utxos = utxo_set.get_unspent_by_scripts(scripts)
    for u in utxos:
        u["wallet_address"] = addr_rows.get(u["script_pubkey"])
    utxos = annotate_c4_owners(conn, utxos, addr_rows)
    return attach_preimages(conn, utxos)


def default_refund_address(conn) -> Optional[str]:
    """
    An address of this wallet the refund of a C4 (refund lock) payment can go back to: the most recently
    created receiving (external) address that has not been used yet, native SegWit first. Nothing is
    derived or reserved -- if the wallet has no such address, None (the user can get one in the
    Receive tab). The refund owner needs the key to spend the coins after the expiry, so the address
    must really be the wallet's own.
    """
    for addr_type in ("p2wpkh", "p2pkh", "p2sh"):
        rows = [r for r in tcb.list_addresses(conn, addr_type, CHAIN_EXTERNAL) if not r["used"]]
        if rows:
            return max(rows, key=lambda r: r["idx"])["address"]
    return None


def refund_address_choices(conn) -> List[dict]:
    """
    The receiving (external) addresses of this wallet a refund can go back to, for the "My wallet" picker of the
    refund lock: unused ones first (native SegWit first, newest first), then the used ones (same order). Change
    addresses are not offered. Rows are the tcb address rows (address, addr_type, idx, label, used ...). The first
    row is what default_refund_address would pick. Nothing is derived or reserved.
    """
    rank = {"p2wpkh": 0, "p2pkh": 1, "p2sh": 2}
    rows = tcb.list_addresses(conn, None, CHAIN_EXTERNAL)
    return sorted(rows, key=lambda r: (bool(r["used"]), rank.get(r["addr_type"], 9), -int(r["idx"])))


def annotate_c4_owners(conn, utxos: List[dict], addr_rows: Optional[dict] = None) -> List[dict]:
    """
    A C4 (refund lock) or C5 (full lock) coin has two owners; tell each UTXO which of them this wallet is:

      u["redeem_wallet_address"]  the wallet's address row for the redeem owner (script_pubkey), or None
      u["refund_wallet_address"]  the wallet's address row for the refund owner (refund_script), or None
      u["wallet_address"]         the row of the owner that is "the" owner for display and signing: the
                                  refund owner when only the refund address is ours, the redeem owner
                                  when only that one is, and -- when both are -- the redeem owner
                                  (a later step re-points it to the owner of the OPEN path, see
                                  send.resolve_c4_inputs)

    Other UTXOs are returned untouched. Idempotent.
    """
    if addr_rows is None:
        addr_rows = {r["script_pubkey"]: r for r in tcb.list_addresses(conn)}
    for u in utxos:
        if int(u.get("condition_flag") or 0) not in REFUND_FLAGS:
            continue
        spk = u["script_pubkey"]
        spk_hex = spk.hex() if isinstance(spk, (bytes, bytearray)) else spk
        rs = u.get("refund_script")
        rs_hex = rs.hex() if isinstance(rs, (bytes, bytearray)) else rs
        redeem_row = addr_rows.get(spk_hex)
        refund_row = addr_rows.get(rs_hex) if rs_hex else None
        u["redeem_wallet_address"] = redeem_row
        u["refund_wallet_address"] = refund_row
        u["wallet_address"] = redeem_row or refund_row
    return utxos
