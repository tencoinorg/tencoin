"""
Single private keys: parsing (WIF and Hex), address derivation, and the bookkeeping that lets
a wallet hold keys that are NOT part of an HD tree.

Pure Python (no Qt), so every rule can be unit-tested; wallet/imported.py builds the two user
features on top of it:

    File > Wallet > Restore Wallet > Restore from private key     (a new, non-HD wallet)
    importprivkey "<key>" "<type>" "<label>" "<compressed|uncompressed>"   (console, into the open wallet)

Accepted input
--------------
    WIF   Base58Check: version byte + 32-byte key [+ 0x01 when the public key is compressed]
          + 4-byte checksum.  The version byte must be WIF_VERSION (utils/constants.py); a key of
          another network is refused, never accepted by mistake. The trailing 0x01 decides
          whether the key's public key is compressed (33 bytes) or not (65 bytes).
    Hex   exactly 64 hex digits (32 bytes). A raw key carries no "compressed" flag, so it is
          treated as the standard compressed key unless the importer says "uncompressed" (the 4th
          argument of importprivkey). A WIF key already says which it is: a different request for it is
          refused instead of being guessed.

In both cases the value k must satisfy 1 <= k < n (n = the order of secp256k1); 64 hex digits
alone do not make a valid key.

Address types
-------------
    p2pkh    Legacy. A WIF key of the UNCOMPRESSED kind gives the (different) legacy address of
             its 65-byte public key, and is spent that way.
    p2pk     Pay-to-public-key: the output holds the public key itself (<pubkey> OP_CHECKSIG). It has no
             address format, so the wallet writes it as its descriptor  pk(<public_key_hex>).  Compressed
             (33 bytes) and uncompressed (65 bytes) keys give two different outputs.
    p2sh     P2SH-wrapped SegWit (the same "p2sh" the HD wallet uses)  -- compressed keys only
    p2wpkh   native SegWit                                              -- compressed keys only
(SegWit requires compressed public keys, so an uncompressed key is refused for p2sh / p2wpkh;
p2pkh and p2pk accept both forms.)

Where an imported key lives
---------------------------
  * the PRIVATE key: encrypted, in the wallet's .tcw payload under "imported_keys"
  * the ADDRESS: in the wallet's .tcb, chain = CHAIN_IMPORTED, with its label (and an entry in
    "Recent requests", which is where the Receive tab shows labels)
"""

import re
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from ..keys.ec import privkey_to_pubkey
from ..utils.addresses import script_for_address
from ..utils.descriptors import p2pk_address, p2pk_script
from ..utils.constants import WIF_VERSION, FOREIGN_WIF_VERSIONS
from ..utils.crypto import sha256d, encode_base58, decode_base58
from ..utils.hd import normalize_hd_address_type, pubkey_to_address_for_type, HDDerivationError
from . import tcb, hd_wallet
from .hd_wallet import CHAIN_IMPORTED, KeyRing

SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
IMPORT_ADDRESS_TYPES = ("p2pkh", "p2sh", "p2wpkh", "p2pk")
DEFAULT_IMPORT_TYPE = "p2wpkh"
UNCOMPRESSED_OK_TYPES = ("p2pkh", "p2pk")           # SegWit (p2sh / p2wpkh) needs a compressed public key
WALLET_TYPE_IMPORTED = "imported_key"          # payload["wallet_type"] of a wallet made from one key
TYPE_NAMES = {"p2pkh": "p2pkh (Legacy)", "p2sh": "p2sh (P2SH-SegWit)", "p2wpkh": "p2wpkh (Native SegWit)",
              "p2pk": "p2pk (Pay-to-Public-Key)"}

_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_BASE58 = re.compile(r"[1-9A-HJ-NP-Za-km-z]+")


class PrivateKeyError(ValueError):
    """The private key (or the address type) was refused. The message is meant for the user."""


@dataclass(frozen=True)
class ParsedPrivateKey:
    key: bytes            # 32 bytes
    compressed: bool      # does the public key use the 33-byte form?
    source: str           # "wif" | "hex"
    explicit: bool = False  # hex only: the importer said compressed / uncompressed themselves

    @property
    def description(self) -> str:
        if self.source == "hex":
            if self.explicit:
                return "Hex private key, " + ("compressed" if self.compressed else "uncompressed") + " public key"
            return "Hex private key (treated as a compressed key)"
        return "WIF private key, " + ("compressed" if self.compressed else "uncompressed")


def _check_range(key: bytes) -> None:
    k = int.from_bytes(key, "big")
    if not 1 <= k < SECP256K1_ORDER:
        raise PrivateKeyError(
            "This is not a valid private key: its value is outside the allowed range of the "
            "secp256k1 curve (it must be at least 1 and less than the curve order).")


def parse_private_key(text: str) -> ParsedPrivateKey:
    """
    Recognise and validate a private key given as WIF or as 64 hex digits.
    Raises PrivateKeyError (message ready to show) for anything else; nothing is stored.
    """
    s = (text or "").strip()
    if not s:
        raise PrivateKeyError("Enter the private key (WIF or 64 hex digits).")

    if _HEX64.fullmatch(s):
        key = bytes.fromhex(s)
        _check_range(key)
        return ParsedPrivateKey(key, True, "hex")

    if re.fullmatch(r"[0-9a-fA-F]+", s):
        raise PrivateKeyError(
            f"A hex private key must be exactly 64 hex digits (32 bytes); this one has {len(s)}.")
    if not _BASE58.fullmatch(s):
        raise PrivateKeyError(
            "This is not a private key. Enter a WIF key (Base58, 51-52 characters) or exactly "
            "64 hex digits.")

    try:
        raw = decode_base58(s)
    except Exception:
        raise PrivateKeyError("This is not a valid Base58 string, so it cannot be a WIF private key.")
    if len(raw) < 5:
        raise PrivateKeyError("This WIF private key is too short.")
    body, checksum = raw[:-4], raw[-4:]
    if sha256d(body)[:4] != checksum:
        raise PrivateKeyError("The WIF checksum is wrong: the key was mistyped or damaged.")

    version, payload = body[0], body[1:]
    if version != WIF_VERSION:
        other = FOREIGN_WIF_VERSIONS.get(version)
        if other:
            raise PrivateKeyError(
                f"This key belongs to another network ({other}), not Tencoin. It was not imported.")
        raise PrivateKeyError(
            f"This key belongs to another network (WIF version byte 0x{version:02x}), "
            f"not Tencoin. It was not imported.")
    if len(payload) == 33 and payload[-1] == 0x01:
        key, compressed = payload[:32], True
    elif len(payload) == 32:
        key, compressed = payload, False
    else:
        raise PrivateKeyError(
            "This WIF key has an unexpected length / compression flag, so it cannot be used.")
    _check_range(key)
    return ParsedPrivateKey(bytes(key), compressed, "wif")


def encode_wif(key: bytes, compressed: bool = True) -> str:
    """
    The WIF text of a 32-byte private key: Base58Check( WIF_VERSION || key [|| 0x01] ). The trailing 0x01
    marks a key whose public key is the compressed (33-byte) form; an uncompressed key has none. This is
    exactly the inverse of parse_private_key for a WIF string, so
    parse_private_key(encode_wif(k, c)) returns (k, c).
    """
    key = bytes(key)
    if len(key) != 32:
        raise PrivateKeyError("A private key must be exactly 32 bytes.")
    _check_range(key)
    body = bytes([WIF_VERSION]) + key + (b"\x01" if compressed else b"")
    return encode_base58(body + sha256d(body)[:4])


def normalize_import_type(raw: Optional[str]) -> str:
    """'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2pk' (a few aliases accepted) or a PrivateKeyError."""
    if raw is None or not str(raw).strip():
        return DEFAULT_IMPORT_TYPE
    word = str(raw).strip().lower()
    if word in ("p2pk", "pk", "pay-to-pubkey", "pay-to-public-key"):
        return "p2pk"
    try:
        t = normalize_hd_address_type(str(raw))
    except HDDerivationError:
        t = None
    if t not in IMPORT_ADDRESS_TYPES:
        raise PrivateKeyError(
            f"Unknown wallet type \"{raw}\". Use p2pkh (Legacy), p2sh (P2SH-SegWit), p2wpkh (Native SegWit) "
            f"or p2pk (Pay-to-Public-Key).")
    return t


def normalize_compression(raw: Optional[str]) -> Optional[bool]:
    """
    The "compressed | uncompressed" argument of importprivkey: True / False, or None when it was not given.
    Anything else is refused (a typo must not silently pick the other key form: they are different outputs).
    """
    if raw is None or not str(raw).strip():
        return None
    word = str(raw).strip().lower()
    if word == "compressed":
        return True
    if word == "uncompressed":
        return False
    raise PrivateKeyError(
        f"The last argument must be \"compressed\" or \"uncompressed\" (the form of the public key), got \"{raw}\".")


def apply_compression(parsed: ParsedPrivateKey, compressed: Optional[bool]) -> ParsedPrivateKey:
    """
    `parsed` with the requested public-key form. A hex key has no flag of its own, so the request decides
    (default: compressed). A WIF key already carries its form: asking for the other one is refused.
    """
    if compressed is None:
        return parsed
    if parsed.source == "wif":
        if bool(compressed) != bool(parsed.compressed):
            have = "compressed" if parsed.compressed else "uncompressed"
            want = "compressed" if compressed else "uncompressed"
            raise PrivateKeyError(
                f"This WIF key is the {have} kind, so it cannot be imported as {want}. "
                f"A WIF key decides its own public-key form; to choose it yourself give the key as 64 hex digits.")
        return parsed
    return ParsedPrivateKey(parsed.key, bool(compressed), "hex", explicit=True)


def derive_address(parsed: ParsedPrivateKey, addr_type: str) -> Tuple[str, bytes, bytes]:
    """(address, scriptPubKey, public key) of this key for `addr_type`. For p2pk the "address" is its
    descriptor, pk(<public_key_hex>)."""
    addr_type = normalize_import_type(addr_type)
    if not parsed.compressed and addr_type not in UNCOMPRESSED_OK_TYPES:
        raise PrivateKeyError(
            "This key is the uncompressed kind, which cannot be used for SegWit addresses "
            "(p2sh / p2wpkh need a compressed key). Choose the p2pkh (Legacy) or p2pk type for it.")
    pubkey = privkey_to_pubkey(parsed.key, compressed=parsed.compressed)
    address = pubkey_to_address_for_type(pubkey, addr_type)
    script = script_for_address(address)
    if script is None:
        raise PrivateKeyError("Could not build the address of this key.")
    return address, script, pubkey


# ---------------------------------------------------------------------------
# what a .tcw payload says about imported keys
# ---------------------------------------------------------------------------

def imported_keys_of(payload: dict) -> List[dict]:
    """The imported-key entries of a decrypted .tcw payload (possibly none)."""
    return list((payload or {}).get("imported_keys") or [])


def has_seed(payload: dict) -> bool:
    return bool((payload or {}).get("seed_hex"))


def can_sign(payload: dict) -> bool:
    """True if the (decrypted) wallet holds any secret it can sign with: an HD seed or imported keys."""
    if not payload or payload.get("is_watch_only"):
        return False
    return has_seed(payload) or bool(imported_keys_of(payload))


def signing_secret(payload: dict):
    """
    What the wallet code takes as its `seed` argument: the bare HD seed (bytes) for an ordinary
    HD wallet, a KeyRing when the wallet holds imported keys, None if it cannot sign.
    """
    if not can_sign(payload):
        return None
    seed = bytes.fromhex(payload["seed_hex"]) if has_seed(payload) else None
    entries = imported_keys_of(payload)
    if not entries:
        return seed
    return KeyRing(seed, {e["address"]: bytes.fromhex(e["private_key_hex"]) for e in entries})


def is_non_hd(payload: dict) -> bool:
    """A wallet without an HD tree: made from a single private key (no seed, no new addresses)."""
    return bool(payload) and not has_seed(payload) and bool(imported_keys_of(payload))


def make_key_entry(parsed: ParsedPrivateKey, addr_type: str, address: str, label: str) -> dict:
    return {
        "private_key_hex": parsed.key.hex(),
        "compressed": bool(parsed.compressed),
        "address_type": addr_type,
        "address": address,
        "label": (label or "").strip(),
        "created_at": int(time.time()),
    }


def build_imported_payload(entry: dict, public_key_hex: str) -> dict:
    """The payload of a wallet created from one private key (same field names as an HD payload)."""
    return {
        "format": "TCW",
        "version": 1,
        "wallet_type": WALLET_TYPE_IMPORTED,
        "mnemonic": None,
        "seed_hex": None,
        "imported_xprv": None,
        "raw_private_key_hex": entry["private_key_hex"],
        "imported_xpub": None,
        "address": entry["address"],
        "public_key": public_key_hex,
        "derivation_path": None,
        "account_index": None,
        "change_index": None,
        "address_index": None,
        "address_type": entry["address_type"],
        "compressed": entry["compressed"],
        "is_watch_only": False,
        "imported_keys": [dict(entry)],
    }


# ---------------------------------------------------------------------------
# the .tcb side
# ---------------------------------------------------------------------------

def add_imported_address(conn, entry: dict, commit: bool = True) -> bool:
    """
    Put the address of an imported key into the .tcb (chain CHAIN_IMPORTED, flagged unused until
    it shows on-chain), with its label, plus an entry in "Recent requests" so the label is listed
    in the Receive tab. Returns False (changing nothing) if the address is already in the .tcb.
    """
    address = entry["address"]
    if tcb.get_address_row(conn, address) is not None:
        return False
    script = script_for_address(address)
    if script is None:
        raise PrivateKeyError(f"Could not build the script of {address}.")
    idx = tcb.next_index(conn, entry["address_type"], CHAIN_IMPORTED)
    tcb.add_address(conn, entry["address_type"], CHAIN_IMPORTED, idx, address, script.hex(),
                    entry.get("label") or "", used=False, commit=False)
    tcb.add_request(conn, address, entry.get("label") or "", None, "", commit=False)
    if commit:
        conn.commit()
    return True


def ensure_imported_addresses(conn, payload: dict) -> int:
    """
    Make sure every imported key of the payload has its address in the .tcb (the .tcb is public
    bookkeeping and may have been lost or restored without its labels). Idempotent; returns how
    many addresses were added.
    """
    added = 0
    for entry in imported_keys_of(payload):
        if add_imported_address(conn, entry, commit=False):
            added += 1
    conn.commit()
    return added


def wallet_has_hd_tree(conn) -> bool:
    """Does this wallet's .tcb carry account xpubs (an HD tree that can make new addresses)?"""
    return tcb.get_account_xpub(conn, "p2wpkh") is not None


def pick_imported_receive_address(conn, addr_type: str) -> Optional[dict]:
    """The wallet's imported address of this type (else any imported address), or None."""
    rows = [r for r in tcb.list_addresses(conn) if r["chain"] == CHAIN_IMPORTED]
    for r in rows:
        if r["addr_type"] == addr_type:
            return r
    return rows[0] if rows else None
