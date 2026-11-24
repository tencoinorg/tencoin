"""
BIP-32 watch-only (CKDpub) derivation -- used by the scanhdaccount RPC.

Implements non-hardened BIP-32 public-key-only child derivation. This is
the standard "point(parse256(IL)) + Kpar" construction from the BIP-32
spec: given only an extended public key (chain code + compressed pubkey),
it can derive any non-hardened child's public key without ever needing
(or being able to derive) a private key. This is exactly why watch-only
wallet recovery works from an xpub alone -- see scanhdaccount-rpc-spec.md.
"""

import hashlib
import hmac
import struct
from typing import List, Tuple

import ecdsa
import ecdsa.ellipticcurve
from ecdsa import SECP256k1

from .constants import (
    HRP, OP_0,
    BIP44_PURPOSE, BIP84_PURPOSE,
    XPUB_VERSION_BYTES, XPRV_VERSION_BYTES,
)
from .crypto import hash160, sha256d, decode_base58
from .addresses import (
    hash160_to_p2pkh_address, hash160_to_p2sh_address, hash160_to_bech32_tc,
)


class HDDerivationError(Exception):
    """Raised for any xpub parsing/derivation failure. Always caught and
    converted to a normal {'error': ...} RPC response -- never allowed to
    propagate as a raw exception to an RPC caller."""
    pass


def _compress_pubkey_point(x: int, y: int) -> bytes:
    prefix = b'\x03' if (y & 1) else b'\x02'
    return prefix + x.to_bytes(32, 'big')


def _decompress_pubkey_to_point(pubkey: bytes) -> Tuple[int, int]:
    """Decompress a 33-byte SEC1 compressed pubkey to an (x, y) curve point."""
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        raise HDDerivationError("Invalid compressed public key")
    curve = SECP256k1.curve
    p = curve.p()
    x = int.from_bytes(pubkey[1:], 'big')
    if x >= p:
        raise HDDerivationError("Invalid public key: x coordinate out of range")
    # y^2 = x^3 + 7 mod p  (secp256k1: a=0, b=7)
    alpha = (pow(x, 3, p) + curve.a() * x + curve.b()) % p
    beta = pow(alpha, (p + 1) // 4, p)  # valid sqrt exponent since p % 4 == 3 for secp256k1
    if (beta * beta) % p != alpha:
        raise HDDerivationError("Invalid public key: not on curve")
    want_odd = (pubkey[0] == 0x03)
    y = beta if (beta % 2 == 1) == want_odd else (p - beta)
    return x, y


class ExtendedPublicKey:
    """
    A parsed BIP-32 extended public key (xpub), holding just what CKDpub
    needs: the 33-byte compressed public key and the 32-byte chain code.
    Depth/fingerprint/child-number from the serialized xpub are kept for
    completeness but are not required for non-hardened child derivation.
    """
    __slots__ = ('pubkey', 'chain_code', 'depth', 'parent_fingerprint', 'child_number')

    def __init__(self, pubkey: bytes, chain_code: bytes, depth: int = 0,
                 parent_fingerprint: bytes = b'\x00\x00\x00\x00', child_number: int = 0):
        self.pubkey = pubkey            # 33-byte compressed SEC1 pubkey
        self.chain_code = chain_code    # 32 bytes
        self.depth = depth
        self.parent_fingerprint = parent_fingerprint
        self.child_number = child_number

    @classmethod
    def from_xpub(cls, xpub_str: str) -> 'ExtendedPublicKey':
        """
        Parse + fully validate a Base58Check-encoded extended public key.
        Raises HDDerivationError with a clear reason on any problem --
        including explicitly detecting and rejecting an extended PRIVATE
        key (xprv), per the security requirement that this endpoint must
        never accept, derive from, or log private key material.
        """
        if not xpub_str or not isinstance(xpub_str, str):
            raise HDDerivationError("xpub must be a non-empty string")
        try:
            raw = decode_base58(xpub_str.strip())
        except Exception:
            raise HDDerivationError("Invalid xpub: not valid Base58")
        if len(raw) != 82:
            raise HDDerivationError(f"Invalid xpub: unexpected length {len(raw)} (expected 82)")
        payload, checksum = raw[:78], raw[78:]
        if sha256d(payload)[:4] != checksum:
            raise HDDerivationError("Invalid xpub: checksum mismatch")

        version = payload[0:4]
        if version == XPRV_VERSION_BYTES:
            # SECURITY: never accept a private extended key here, and never
            # touch/parse/log the private-key material it contains.
            raise HDDerivationError(
                "Rejected: this looks like a PRIVATE extended key (xprv), not a public one (xpub). "
                "scanhdaccount only ever accepts public keys."
            )
        if version != XPUB_VERSION_BYTES:
            raise HDDerivationError(
                f"Invalid xpub: unrecognized version bytes {version.hex()} "
                f"(expected {XPUB_VERSION_BYTES.hex()} for this network)"
            )

        depth = payload[4]
        parent_fingerprint = payload[5:9]
        child_number = struct.unpack(">I", payload[9:13])[0]
        chain_code = payload[13:45]
        key_bytes = payload[45:78]

        if key_bytes[0] not in (0x02, 0x03):
            raise HDDerivationError(
                "Invalid xpub: expected a compressed public key (0x02/0x03 prefix) -- "
                "this key material does not look like a valid xpub public key"
            )
        # Validate the point is actually on the curve (raises HDDerivationError if not).
        _decompress_pubkey_to_point(key_bytes)

        return cls(pubkey=key_bytes, chain_code=chain_code, depth=depth,
                   parent_fingerprint=parent_fingerprint, child_number=child_number)

    def ckd_pub(self, index: int) -> 'ExtendedPublicKey':
        """
        Non-hardened CKDpub(index): derive child index (must be < 2**31,
        since hardened derivation is impossible from a public key alone --
        this is exactly the "no private key needed" property scanhdaccount
        relies on).

        Per BIP-32:
          I = HMAC-SHA512(Key = chain_code, Data = serP(Kpar) || ser32(index))
          IL, IR = I[:32], I[32:]
          Ki = point(parse256(IL)) + Kpar
          chain_code_child = IR
        """
        if index < 0 or index >= 0x80000000:
            raise HDDerivationError(f"Cannot perform hardened derivation from a public key (index {index} >= 2^31)")

        data = self.pubkey + struct.pack(">I", index)
        I = hmac.new(self.chain_code, data, hashlib.sha512).digest()
        IL, IR = I[:32], I[32:]

        il_int = int.from_bytes(IL, 'big')
        order = SECP256k1.order
        if il_int >= order:
            # Astronomically unlikely per BIP-32; correct behavior is to try
            # the next index. Surfaced as an error since this path is
            # unreachable in practice and not worth silently skipping.
            raise HDDerivationError(f"Invalid derivation at index {index} (IL >= curve order); try the next index")

        # Kpar as an EC point
        parent_x, parent_y = _decompress_pubkey_to_point(self.pubkey)
        parent_point = ecdsa.ellipticcurve.Point(SECP256k1.curve, parent_x, parent_y, order)

        # point(IL) + Kpar
        il_point = il_int * SECP256k1.generator
        child_point = il_point + parent_point
        if child_point == ecdsa.ellipticcurve.INFINITY:
            raise HDDerivationError(f"Invalid derivation at index {index} (resulting point at infinity); try the next index")

        child_pubkey = _compress_pubkey_point(child_point.x(), child_point.y())
        return ExtendedPublicKey(
            pubkey=child_pubkey,
            chain_code=IR,
            depth=self.depth + 1,
            parent_fingerprint=hash160(self.pubkey)[:4],
            child_number=index,
        )

    def derive_path(self, indices: List[int]) -> 'ExtendedPublicKey':
        node = self
        for idx in indices:
            node = node.ckd_pub(idx)
        return node


def pubkey_to_address_for_type(pubkey: bytes, addr_type: str) -> str:
    """
    Encode a derived (compressed, 33-byte) public key as an address for the
    given scanhdaccount `type`, reusing the same helpers the rest of the
    node uses (hash160_to_p2pkh_address / hash160_to_p2sh_address /
    hash160_to_bech32_tc) so results are guaranteed consistent with
    extract_address_from_script / validateaddress elsewhere in this node.

    addr_type must already be normalized (see normalize_hd_address_type).
    """
    pkh = hash160(pubkey)
    if addr_type == 'p2pkh':
        return hash160_to_p2pkh_address(pkh)
    if addr_type == 'p2sh':
        # Per spec §3: single-sig P2SH-wrapped P2WPKH.
        # redeemScript = OP_0 <0x14> <20-byte-hash160(pubkey)>
        redeem_script = bytes([OP_0, 0x14]) + pkh
        script_hash = hash160(redeem_script)
        return hash160_to_p2sh_address(script_hash)
    if addr_type == 'p2wpkh':
        return hash160_to_bech32_tc(pkh, HRP, witver=0)
    if addr_type == 'p2pk':
        # no address format: the descriptor pk(<public key>) stands for it (compressed or uncompressed key)
        from .descriptors import p2pk_address
        return p2pk_address(pubkey)
    raise HDDerivationError(f"Unsupported address type for encoding: {addr_type}")


def normalize_hd_address_type(raw_type: str) -> str:
    """
    Normalize the scanhdaccount `type` field. Per spec §2, "p2wsh-p2wpkh" as
    used in some client examples refers to the native SegWit case and maps
    to "p2wpkh" (BIP-84) internally.

    p2wsh is intentionally NOT supported yet: per spec §3, a correct p2wsh
    implementation requires knowing the exact witness script tencoinlib
    derives at each index (e.g. 1-of-1 multisig vs. something else), and
    getting this wrong doesn't fail loudly -- it silently produces addresses
    that don't match what the wallet shows. Rather than guess, this is
    rejected with a clear error until confirmed against tencoinlib.
    """
    if not raw_type or not isinstance(raw_type, str):
        raise HDDerivationError("Missing or invalid 'type'")
    t = raw_type.strip().lower()
    if t in ('p2wsh-p2wpkh', 'p2wpkh', 'native-segwit', 'segwit'):
        return 'p2wpkh'
    if t == 'p2pkh':
        return 'p2pkh'
    if t == 'p2sh':
        return 'p2sh'
    if t == 'p2wsh':
        raise HDDerivationError(
            "type 'p2wsh' is not yet supported: the witness script tencoinlib derives per-index "
            "has not been confirmed, and guessing would silently produce addresses that don't "
            "match the wallet. Use 'p2pkh', 'p2sh', or 'p2wpkh' for now."
        )
    raise HDDerivationError(f"Unknown type '{raw_type}': expected one of p2pkh, p2sh, p2wpkh")


def hd_purpose_for_type(addr_type: str) -> int:
    """addr_type must already be normalized (p2pkh/p2sh/p2wpkh)."""
    if addr_type in ('p2pkh', 'p2sh'):
        return BIP44_PURPOSE
    if addr_type == 'p2wpkh':
        return BIP84_PURPOSE
    raise HDDerivationError(f"Unsupported address type: {addr_type}")
