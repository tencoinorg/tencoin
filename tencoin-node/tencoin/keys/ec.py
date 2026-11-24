"""
secp256k1 primitives used by transaction/signer.py.

The one rule that matters here: a signature that goes into a scriptSig or a
witness MUST be DER-encoded. The `ecdsa` package's SigningKey.sign_digest()
returns a raw 64-byte r||s string by default (sigencode_string), which the
node's verifier (sigdecode_der) cannot parse -- every such signature is
rejected with "signature verification failed". sign() below always produces
DER.

  - nonce: deterministic (RFC 6979, HMAC-SHA256), so signing the same digest
    with the same key always yields the same signature and never depends on
    the quality of the system RNG.
  - low-S: s is normalised to <= n/2 (BIP-62 / BIP-146), as every mainstream
    wallet does, so the signature is accepted by stricter nodes as well.
"""

import hashlib

from ecdsa import SigningKey, VerifyingKey, SECP256k1
from ecdsa.util import sigencode_der, sigdecode_der

from ..utils.crypto import decompress_pubkey

_ORDER = SECP256k1.order
_GENERATOR = SECP256k1.generator


def _checked_secret(privkey: bytes) -> int:
    if not isinstance(privkey, (bytes, bytearray)) or len(privkey) != 32:
        raise ValueError("private key must be exactly 32 bytes")
    d = int.from_bytes(privkey, "big")
    if not 1 <= d < _ORDER:
        raise ValueError("private key is out of range for secp256k1")
    return d


def privkey_to_pubkey(privkey: bytes, compressed: bool = True) -> bytes:
    """32-byte private key -> 33-byte (compressed) or 65-byte public key."""
    point = _checked_secret(privkey) * _GENERATOR
    x = point.x().to_bytes(32, "big")
    if compressed:
        return (b"\x03" if point.y() & 1 else b"\x02") + x
    return b"\x04" + x + point.y().to_bytes(32, "big")


def _sigencode_der_low_s(r: int, s: int, order: int) -> bytes:
    if s > order // 2:
        s = order - s
    return sigencode_der(r, s, order)


def sign(privkey: bytes, digest: bytes) -> bytes:
    """
    ECDSA-sign a 32-byte digest. Returns the DER signature WITHOUT the
    trailing sighash-type byte (the caller appends that).
    """
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("digest must be exactly 32 bytes")
    _checked_secret(privkey)
    key = SigningKey.from_string(bytes(privkey), curve=SECP256k1, hashfunc=hashlib.sha256)
    return key.sign_digest_deterministic(
        bytes(digest), hashfunc=hashlib.sha256, sigencode=_sigencode_der_low_s
    )


def verify(pubkey: bytes, digest: bytes, signature_der: bytes) -> bool:
    """Verify a DER signature (no sighash byte) over a 32-byte digest."""
    try:
        if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
            pubkey = decompress_pubkey(pubkey)
        if len(pubkey) == 65 and pubkey[0] == 0x04:
            raw = pubkey[1:]
        elif len(pubkey) == 64:
            raw = bytes(pubkey)
        else:
            return False
        VerifyingKey.from_string(raw, curve=SECP256k1).verify_digest(
            bytes(signature_der), bytes(digest), sigdecode=sigdecode_der
        )
        return True
    except Exception:
        return False
