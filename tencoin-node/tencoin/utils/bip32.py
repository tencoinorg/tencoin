"""
BIP-32 hierarchical-deterministic PRIVATE key derivation.

This is the private-key counterpart to utils/hd.py (which only does public
CKDpub derivation for scanhdaccount). It is used to:
  - derive each account's master xprv from a wallet's seed, and its xpub
    (stored in the wallet's .tcb file, never the xprv itself), and
  - derive the one specific private key needed to sign a given input at
    send time, from the seed that was just unlocked from the .tcw file.

Built entirely on primitives that already exist in this codebase (no new
third-party dependency):
  - elliptic-curve scalar/point math: the `ecdsa` package (already a hard
    dependency of this node, used for signature verification), via the
    same ecdsa.SECP256k1 / ecdsa.ellipticcurve.Point approach utils/hd.py
    already uses for CKDpub -- kept consistent rather than introducing a
    second, independent EC implementation.
  - hash160 / sha256d / base58: utils/crypto.py.
  - xpub/xprv version bytes, BIP44/49/84 purposes, COIN_TYPE: utils/constants.py.

Ported logic (child-key derivation formula, path parsing, extended-key
serialization) matches the standard BIP-32 specification and mirrors the
structure of tencoinlib's keys/bip32.py, hard-coded here without depending
on the tencoinlib package.
"""

import hashlib
import hmac
import struct
from dataclasses import dataclass
from typing import List, Tuple

from ecdsa import SECP256k1
from ecdsa.ellipticcurve import Point, INFINITY

from .constants import XPUB_VERSION_BYTES, XPRV_VERSION_BYTES
from .crypto import hash160, sha256d, encode_base58, decode_base58

HARDENED_OFFSET = 0x80000000
_ORDER = SECP256k1.order
_GENERATOR = SECP256k1.generator


class BIP32Error(Exception):
    """Any BIP-32 derivation or (de)serialization failure."""


# ---------------------------------------------------------------------------
# Low-level EC helpers (built on the ecdsa package's own point arithmetic)
# ---------------------------------------------------------------------------

def _privkey_to_compressed_pubkey(privkey: bytes) -> bytes:
    d = int.from_bytes(privkey, "big")
    point = d * _GENERATOR
    prefix = b"\x03" if (point.y() % 2) else b"\x02"
    return prefix + point.x().to_bytes(32, "big")


def _decompress_to_point(pubkey: bytes) -> Point:
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        raise BIP32Error("Invalid compressed public key")
    curve = SECP256k1.curve
    p = curve.p()
    x = int.from_bytes(pubkey[1:], "big")
    if x >= p:
        raise BIP32Error("Invalid public key: x out of range")
    alpha = (pow(x, 3, p) + curve.a() * x + curve.b()) % p
    beta = pow(alpha, (p + 1) // 4, p)
    if (beta * beta) % p != alpha:
        raise BIP32Error("Invalid public key: not on curve")
    want_odd = pubkey[0] == 0x03
    y = beta if (beta % 2 == 1) == want_odd else (p - beta)
    return Point(curve, x, y, _ORDER)


# ---------------------------------------------------------------------------
# Base58Check (payload + 4-byte double-SHA256 checksum)
# ---------------------------------------------------------------------------

def _b58check_encode(payload: bytes) -> str:
    return encode_base58(payload + sha256d(payload)[:4])


def _b58check_decode(s: str) -> bytes:
    raw = decode_base58(s)
    if len(raw) < 4:
        raise BIP32Error("Invalid extended key: too short")
    payload, checksum = raw[:-4], raw[-4:]
    if sha256d(payload)[:4] != checksum:
        raise BIP32Error("Invalid extended key: checksum mismatch")
    return payload


# ---------------------------------------------------------------------------
# Path parsing: "m/84'/5353'/0'/0/0" -> [0x80000054, 0x80000000+5353, ...]
# ---------------------------------------------------------------------------

def path_to_indices(path: str) -> List[int]:
    if not path.startswith("m/"):
        raise BIP32Error(f"Invalid derivation path: {path!r}")
    parts = path[2:].split("/")
    if not parts or any(p == "" for p in parts):
        raise BIP32Error(f"Invalid derivation path: {path!r}")
    indices = []
    for part in parts:
        if part.endswith("'"):
            indices.append(int(part[:-1]) + HARDENED_OFFSET)
        else:
            indices.append(int(part))
    return indices


# ---------------------------------------------------------------------------
# CKDpriv (BIP-32 section "Private parent key -> private child key")
# ---------------------------------------------------------------------------

def master_key_from_seed(seed: bytes) -> Tuple[bytes, bytes]:
    """(master_privkey, master_chain_code) from a 64-byte BIP-39 seed."""
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    key, chain_code = I[:32], I[32:]
    k = int.from_bytes(key, "big")
    if k == 0 or k >= _ORDER:
        raise BIP32Error("Invalid master key derived from this seed (try a different seed)")
    return key, chain_code


def ckd_priv(parent_key: bytes, parent_chain_code: bytes, index: int) -> Tuple[bytes, bytes]:
    """One non-hardened-or-hardened private-parent -> private-child step."""
    if len(parent_key) != 32:
        raise BIP32Error(f"Invalid private key length: {len(parent_key)}")

    if index >= HARDENED_OFFSET:
        data = b"\x00" + parent_key + struct.pack(">I", index)
    else:
        data = _privkey_to_compressed_pubkey(parent_key) + struct.pack(">I", index)

    I = hmac.new(parent_chain_code, data, hashlib.sha512).digest()
    IL, IR = I[:32], I[32:]

    il_int = int.from_bytes(IL, "big")
    if il_int >= _ORDER:
        raise BIP32Error(f"Invalid derivation at index {index} (IL >= curve order)")

    parent_int = int.from_bytes(parent_key, "big")
    child_int = (il_int + parent_int) % _ORDER
    if child_int == 0:
        raise BIP32Error(f"Invalid derivation at index {index} (child key is zero)")

    return child_int.to_bytes(32, "big"), IR


@dataclass
class ExtendedPrivateKey:
    """A BIP-32 extended private key (metadata + 32-byte scalar)."""
    key: bytes
    chain_code: bytes
    depth: int = 0
    parent_fingerprint: bytes = b"\x00\x00\x00\x00"
    child_number: int = 0

    @classmethod
    def from_seed(cls, seed: bytes) -> "ExtendedPrivateKey":
        key, chain_code = master_key_from_seed(seed)
        return cls(key=key, chain_code=chain_code)

    def fingerprint(self) -> bytes:
        return hash160(_privkey_to_compressed_pubkey(self.key))[:4]

    def child(self, index: int) -> "ExtendedPrivateKey":
        child_key, child_chain = ckd_priv(self.key, self.chain_code, index)
        return ExtendedPrivateKey(
            key=child_key, chain_code=child_chain,
            depth=self.depth + 1, parent_fingerprint=self.fingerprint(), child_number=index,
        )

    def derive_path(self, path: str) -> "ExtendedPrivateKey":
        node = self
        for index in path_to_indices(path):
            node = node.child(index)
        return node

    def compressed_pubkey(self) -> bytes:
        return _privkey_to_compressed_pubkey(self.key)

    def to_xpub(self) -> str:
        """Serialize the PUBLIC half only -- this is the only thing that
        should ever be written to the wallet's unencrypted .tcb file."""
        version = XPUB_VERSION_BYTES
        payload = (
            version
            + bytes([self.depth])
            + self.parent_fingerprint
            + struct.pack(">I", self.child_number)
            + self.chain_code
            + self.compressed_pubkey()
        )
        return _b58check_encode(payload)

    def to_xprv(self) -> str:
        """Serialize the PRIVATE key. Never write this to .tcb -- it must
        only ever exist in memory, transiently, after a .tcw unlock."""
        version = XPRV_VERSION_BYTES
        payload = (
            version
            + bytes([self.depth])
            + self.parent_fingerprint
            + struct.pack(">I", self.child_number)
            + self.chain_code
            + b"\x00" + self.key
        )
        return _b58check_encode(payload)


def derive_private_key(seed: bytes, path: str) -> bytes:
    """Convenience: seed + full absolute path ("m/84'/5353'/0'/0/3") -> 32-byte privkey."""
    return ExtendedPrivateKey.from_seed(seed).derive_path(path).key
