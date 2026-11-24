"""
Tencoin Message Signing - Bitcoin Core compatible.

Ported from tencoinlib (message/signing.py) so the full node has no
dependency on the tencoinlib package. The message format, hashing, signature
layout and address check are identical to Bitcoin Core's signmessage /
verifymessage, with only the magic prefix changed.

Format:
    Magic prefix : \\x18Tencoin Signed Message:\\n
    Signed data  : double-SHA256(prefix + varint(len(message)) + message)
    Signature    : Base64 of 65 bytes = header (1) || r (32) || s (32)
                   header = 31 + recovery_id   (compressed public key)
                   (27 + recovery_id, i.e. 27-30, is accepted when verifying
                   a signature made for an uncompressed public key)

The header byte comes first, exactly as in Bitcoin Core. For compressed keys it
is 31..34, so the Base64 text always starts with 'H' (31) or 'I' (32-34).

Only P2PKH (Legacy, Base58 'T...') addresses can be used: the signer's public
key is recovered from the signature and turned into a P2PKH address, which
must equal the address given to verify_message().

Elliptic-curve work is done with the `ecdsa` package the node already depends
on, instead of `coincurve`.
"""

import base64
import hashlib
from typing import Optional, Tuple

from ecdsa import SECP256k1, SigningKey
from ecdsa.ellipticcurve import INFINITY, Point
from ecdsa.numbertheory import inverse_mod

from ..keys.ec import privkey_to_pubkey
from ..utils.addresses import hash160_to_p2pkh_address, validate_address
from ..utils.crypto import hash160
from . import hd_wallet, tcb


class MessageSigningError(Exception):
    pass


# -- Magic prefix --------------------------------------------------------------

MAGIC_PREFIX = b"\x18Tencoin Signed Message:\n"


def _build_message_data(message: str) -> bytes:
    """
    Build message data using the Bitcoin Core message format.

    Format:
        <prefix> + <varint(len)> + <message_bytes>
    """
    msg_bytes = message.encode("utf-8")
    msg_len = len(msg_bytes)

    if msg_len < 253:
        length_prefix = bytes([msg_len])
    elif msg_len < 0x10000:
        length_prefix = b"\xfd" + msg_len.to_bytes(2, "little")
    else:
        length_prefix = b"\xfe" + msg_len.to_bytes(4, "little")

    return MAGIC_PREFIX + length_prefix + msg_bytes


def _double_sha256(data: bytes) -> bytes:
    """Double SHA256."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _message_hash(message: str) -> bytes:
    """Return the message hash used for signing."""
    return _double_sha256(_build_message_data(message))


# -- secp256k1 helpers (recoverable ECDSA on top of `ecdsa`) -----------------------

_CURVE = SECP256k1.curve
_P = _CURVE.p()
_N = SECP256k1.order
_G = SECP256k1.generator


def _serialize_point(point: Point, compressed: bool) -> bytes:
    x = point.x().to_bytes(32, "big")
    if compressed:
        return (b"\x03" if point.y() & 1 else b"\x02") + x
    return b"\x04" + x + point.y().to_bytes(32, "big")


def _recover_public_point(digest: bytes, r: int, s: int, recovery_id: int) -> Point:
    """
    Recover the public key that produced (r, s) over `digest` (SEC 1, 4.1.6).

    Raises ValueError if (r, s, recovery_id) does not describe a valid signature.
    """
    if not (1 <= r < _N and 1 <= s < _N):
        raise ValueError("signature r/s out of range")
    if not 0 <= recovery_id <= 3:
        raise ValueError("recovery id out of range")

    x = r + (recovery_id >> 1) * _N
    if x >= _P:
        raise ValueError("invalid recovery id for this signature")

    y_squared = (pow(x, 3, _P) + 7) % _P
    y = pow(y_squared, (_P + 1) // 4, _P)
    if (y * y) % _P != y_squared:
        raise ValueError("signature R point is not on the curve")
    if (y & 1) != (recovery_id & 1):
        y = _P - y
    R = Point(_CURVE, x, y, _N)

    e = int.from_bytes(digest, "big")
    r_inv = inverse_mod(r, _N)
    # Q = r^-1 * (s*R - e*G)
    Q = (s * R + ((-e) % _N) * _G) * r_inv
    if Q == INFINITY:
        raise ValueError("recovered public key is the point at infinity")
    return Q


def _sign_recoverable(private_key: bytes, digest: bytes) -> Tuple[int, int, int]:
    """
    Deterministic (RFC 6979), low-S ECDSA signature over a 32-byte digest.
    Returns (r, s, recovery_id).
    """
    key = SigningKey.from_string(private_key, curve=SECP256k1, hashfunc=hashlib.sha256)
    r, s = key.sign_digest_deterministic(
        digest, hashfunc=hashlib.sha256, sigencode=lambda r, s, order: (r, s)
    )
    if s > _N // 2:
        s = _N - s

    public_point = key.get_verifying_key().pubkey.point
    for recovery_id in range(4):
        try:
            if _recover_public_point(digest, r, s, recovery_id) == public_point:
                return r, s, recovery_id
        except ValueError:
            continue
    raise MessageSigningError("could not determine the recovery id")


# -- Sign ------------------------------------------------------------------------

def sign_message(private_key: bytes, message: str) -> str:
    """
    Sign a message using a private key.

    Args:
        private_key: 32-byte private key.
        message: Message string.

    Returns:
        Base64-encoded recoverable signature (65 bytes).

    Raises:
        MessageSigningError
    """
    if len(private_key) != 32:
        raise MessageSigningError(
            f"Private key must be 32 bytes, got {len(private_key)}"
        )

    try:
        msg_hash = _message_hash(message)
        r, s, recovery_id = _sign_recoverable(bytes(private_key), msg_hash)

        bitcoin_rec_id = 31 + recovery_id
        final_sig = bytes([bitcoin_rec_id]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return base64.b64encode(final_sig).decode("ascii")

    except Exception as e:
        raise MessageSigningError(f"Signing failed: {e}") from e


# -- Verify ----------------------------------------------------------------------

def _decode_recovery_byte(rec_byte: int) -> Optional[Tuple[int, bool]]:
    """(recovery_id, compressed) for a header byte, or None if it is invalid."""
    if 31 <= rec_byte <= 34:
        return rec_byte - 31, True
    if 27 <= rec_byte <= 30:
        return rec_byte - 27, False
    return None


def verify_message(address: str, message: str, signature_b64: str) -> bool:
    """
    Verify a signed message.

    The public key is recovered from the signature and converted
    to a P2PKH address for comparison.

    Supports both compressed (31-34) and uncompressed (27-30)
    Bitcoin Core signature formats.

    Args:
        address: P2PKH address.
        message: Original message.
        signature_b64: Base64-encoded signature.

    Returns:
        True if the signature is valid, otherwise False.

    Raises:
        MessageSigningError
    """
    try:
        sig_bytes = base64.b64decode(signature_b64)
    except Exception as e:
        raise MessageSigningError(f"Invalid Base64 signature: {e}") from e

    if len(sig_bytes) != 65:
        raise MessageSigningError(
            f"Signature must be 65 bytes, got {len(sig_bytes)}"
        )

    rec_byte = sig_bytes[0]
    decoded = _decode_recovery_byte(rec_byte)
    if decoded is None:
        raise MessageSigningError(
            f"Invalid recovery byte: {rec_byte} (expected 27-34)"
        )
    recovery_id, compressed = decoded

    r = int.from_bytes(sig_bytes[1:33], "big")
    s = int.from_bytes(sig_bytes[33:65], "big")
    msg_hash = _message_hash(message)

    try:
        recovered_point = _recover_public_point(msg_hash, r, s, recovery_id)
    except Exception as e:
        raise MessageSigningError(f"Public key recovery failed: {e}") from e

    try:
        pubkey_bytes = _serialize_point(recovered_point, compressed)
        recovered_address = hash160_to_p2pkh_address(hash160(pubkey_bytes))
    except Exception:
        return False
    return recovered_address == address


# -- Recover Address ---------------------------------------------------------------

def recover_address_from_signature(
    message: str,
    signature_b64: str,
) -> Optional[str]:
    """
    Recover the P2PKH address from a signed message.

    Args:
        message: Original message.
        signature_b64: Base64-encoded signature.

    Returns:
        Recovered P2PKH address, or None if recovery fails.
    """
    try:
        sig_bytes = base64.b64decode(signature_b64)
        if len(sig_bytes) != 65:
            return None

        decoded = _decode_recovery_byte(sig_bytes[0])
        if decoded is None:
            return None
        recovery_id, compressed = decoded

        r = int.from_bytes(sig_bytes[1:33], "big")
        s = int.from_bytes(sig_bytes[33:65], "big")
        point = _recover_public_point(_message_hash(message), r, s, recovery_id)
        pubkey_bytes = _serialize_point(point, compressed)
        return hash160_to_p2pkh_address(hash160(pubkey_bytes))

    except Exception:
        return None


# -- Wallet glue -------------------------------------------------------------------

def sign_message_for_wallet_address(conn, seed: bytes, address: str, message: str) -> str:
    """
    Sign `message` with the private key behind one of this wallet's own
    P2PKH addresses.

    Args:
        conn:    open .tcb connection of the wallet.
        seed:    the wallet's decrypted seed (needed only for this one call).
        address: a P2PKH address that belongs to the wallet.
        message: message string.

    Returns:
        Base64-encoded recoverable signature (65 bytes).

    Raises:
        MessageSigningError: invalid / non-P2PKH address, address not in the
        wallet, or signing failure.
    """
    address = (address or "").strip()
    info = validate_address(address)
    if not info.get("isvalid"):
        raise MessageSigningError("That is not a valid Tencoin address.")
    if info.get("type") != "p2pkh":
        raise MessageSigningError(
            "Message signing only works with Legacy (P2PKH) addresses, "
            "the Base58 addresses that start with 'T'."
        )

    row = tcb.get_address_row(conn, address)
    if row is None or row["addr_type"] != "p2pkh":
        raise MessageSigningError("This address does not belong to the open wallet.")

    private_key = hd_wallet.derive_private_key_for_address(seed, row)

    def address_of(compressed: bool) -> str:
        return hash160_to_p2pkh_address(hash160(privkey_to_pubkey(private_key, compressed=compressed)))

    if address_of(True) == address:
        compressed = True
    elif address_of(False) == address:
        compressed = False          # an imported UNCOMPRESSED WIF key: its legacy address is a different one
    else:
        raise MessageSigningError(
            "The key derived for this address does not match it; refusing to sign."
        )
    signature = sign_message(private_key, message)
    if not compressed:
        # header byte 31 + recovery id (compressed key) -> 27 + recovery id (uncompressed key), as in Bitcoin Core
        raw = bytearray(base64.b64decode(signature))
        raw[0] -= 4
        signature = base64.b64encode(bytes(raw)).decode("ascii")
    return signature
