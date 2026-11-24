"""
TMSG encryption: ECDH (secp256k1) + AES-256-GCM.

Byte-for-byte compatible with the standalone Tencoin Encryption.py / Decryption.py tools
(which use coincurve); this module uses the `ecdsa` and `cryptography` packages the node
already depends on, so the node needs nothing extra.

Payload layout (this is exactly what goes into the OP_RETURN output, nothing added or removed):

    [4 bytes]  MAGIC "TMSG"
    [1 byte]   VERSION (0x01)
    [33 bytes] ephemeral public key (compressed)
    [12 bytes] nonce
    [N bytes]  ciphertext + 16-byte GCM tag

The AES key is SHA-256 of the compressed ECDH shared point (02/03 || x) -- the same as the tools.
"""

import hashlib
import os
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ecdsa import SECP256k1, VerifyingKey
from ecdsa.ellipticcurve import INFINITY

from ..utils.constants import (
    OP_RETURN, OP_RETURN_MAX_SIZE, TMSG_MAGIC, TMSG_VERSION,
    TMSG_PAYLOAD_OVERHEAD, TMSG_MAX_MESSAGE_BYTES,
)

MAGIC = TMSG_MAGIC
VERSION = TMSG_VERSION
EPHEMERAL_PUB_LEN = 33
NONCE_LEN = 12
TAG_LEN = 16
_MIN_PAYLOAD = len(MAGIC) + 1 + EPHEMERAL_PUB_LEN + NONCE_LEN + TAG_LEN   # = TMSG_PAYLOAD_OVERHEAD
_ORDER = SECP256k1.order


class TmsgError(ValueError):
    """A TMSG payload / key / message problem (the text is meant for the user)."""


# ---------------------------------------------------------------------------
# keys
# ---------------------------------------------------------------------------

def _point_from_pubkey(pubkey: bytes):
    try:
        return VerifyingKey.from_string(bytes(pubkey), curve=SECP256k1).pubkey.point
    except Exception:
        raise TmsgError("That is not a valid secp256k1 public key.")


def _compress_point(point) -> bytes:
    return bytes([2 + (point.y() & 1)]) + point.x().to_bytes(32, "big")


def compress_pubkey(pubkey: bytes) -> bytes:
    """A 33-byte compressed key from a 33- or 65-byte public key (validated to be on the curve)."""
    pubkey = bytes(pubkey)
    if len(pubkey) not in (33, 65):
        raise TmsgError("A public key must be 33 bytes (compressed) or 65 bytes (uncompressed).")
    return _compress_point(_point_from_pubkey(pubkey))


def pubkey_from_hex(text: str) -> bytes:
    """Parse a user-entered public key (hex, optional 0x) and return it COMPRESSED."""
    text = (text or "").strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raise TmsgError("The public key must be a hexadecimal string.")
    return compress_pubkey(raw)


def public_key_for_private(private_key: bytes) -> bytes:
    """Compressed public key of a 32-byte private key."""
    k = _private_int(private_key)
    return _compress_point(SECP256k1.generator * k)


def _private_int(private_key: bytes) -> int:
    if len(private_key) != 32:
        raise TmsgError("A private key must be 32 bytes.")
    k = int.from_bytes(private_key, "big")
    if not 1 <= k < _ORDER:
        raise TmsgError("Invalid private key.")
    return k


def _shared_secret(private_int: int, other_point) -> bytes:
    shared = other_point * private_int
    if shared == INFINITY:
        raise TmsgError("Invalid key (the shared point is at infinity).")
    return hashlib.sha256(_compress_point(shared)).digest()


# ---------------------------------------------------------------------------
# message size
# ---------------------------------------------------------------------------

def message_size(text: str) -> int:
    """UTF-8 size of a message in bytes (emoji and non-Latin letters take 2-4 bytes each)."""
    return len(text.encode("utf-8"))


def fit_message(text: str, limit: int = TMSG_MAX_MESSAGE_BYTES) -> str:
    """`text` cut after the last whole character that still fits in `limit` UTF-8 bytes."""
    if message_size(text) <= limit:
        return text
    out, used = [], 0
    for ch in text:
        n = len(ch.encode("utf-8"))
        if used + n > limit:
            break
        out.append(ch)
        used += n
    return "".join(out)


# ---------------------------------------------------------------------------
# encrypt / decrypt
# ---------------------------------------------------------------------------

def encrypt_message(plaintext: bytes, recipient_pubkey: bytes,
                    ephemeral_private: Optional[bytes] = None) -> bytes:
    """
    Encrypt `plaintext` for the owner of `recipient_pubkey` and return the TMSG payload.
    (`ephemeral_private` is only for tests; normally a fresh random key is used.)
    """
    if len(plaintext) == 0:
        raise TmsgError("The message is empty.")
    if len(plaintext) > TMSG_MAX_MESSAGE_BYTES:
        raise TmsgError(
            f"The message is {len(plaintext)} bytes; the most a TMSG can carry is {TMSG_MAX_MESSAGE_BYTES}.")
    recipient_point = _point_from_pubkey(compress_pubkey(recipient_pubkey))

    while True:
        eph = ephemeral_private if ephemeral_private is not None else os.urandom(32)
        eph_int = int.from_bytes(eph, "big")
        if 1 <= eph_int < _ORDER:
            break
        if ephemeral_private is not None:
            raise TmsgError("Invalid ephemeral private key.")
    ephemeral_pub = _compress_point(SECP256k1.generator * eph_int)
    key = _shared_secret(eph_int, recipient_point)

    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, bytes(plaintext), None)
    payload = MAGIC + bytes([VERSION]) + ephemeral_pub + nonce + ciphertext
    assert len(payload) == len(plaintext) + TMSG_PAYLOAD_OVERHEAD
    return payload


def parse_payload(payload: bytes) -> Tuple[bytes, bytes, bytes]:
    """(ephemeral_pubkey, nonce, ciphertext+tag) of a TMSG payload."""
    payload = bytes(payload)
    if payload[:4] != MAGIC:
        raise TmsgError("Not a TMSG payload (wrong magic).")
    if len(payload) < 5 or payload[4] != VERSION:
        raise TmsgError("Unsupported TMSG version.")
    body = payload[5:]
    if len(body) < EPHEMERAL_PUB_LEN + NONCE_LEN + TAG_LEN:
        raise TmsgError("The TMSG payload is too short.")
    return body[:33], body[33:45], body[45:]


def is_valid_payload(payload: bytes) -> bool:
    try:
        parse_payload(payload)
        return True
    except TmsgError:
        return False


def decrypt_payload(payload: bytes, private_key: bytes) -> bytes:
    """Decrypt a TMSG payload with a 32-byte private key; TmsgError if the key is wrong or the data damaged."""
    eph_pub, nonce, ciphertext = parse_payload(payload)
    key = _shared_secret(_private_int(private_key), _point_from_pubkey(eph_pub))
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception:
        raise TmsgError("Could not decrypt: wrong key, or this message was not encrypted for this address.")


# ---------------------------------------------------------------------------
# the OP_RETURN output script
# ---------------------------------------------------------------------------

def op_return_script(payload: bytes) -> bytes:
    """
    OP_RETURN <push payload> -- the payload goes in whole and unchanged, with the shortest
    push opcode that fits (direct / PUSHDATA1 / PUSHDATA2). A full-size payload (>255 bytes)
    gives  6a 4d <len16 little-endian> 54 4d 53 47 01 ...
    """
    payload = bytes(payload)
    n = len(payload)
    if n <= 0x4B:
        script = bytes([OP_RETURN, n]) + payload
    elif n <= 0xFF:
        script = bytes([OP_RETURN, 0x4C, n]) + payload
    elif n <= 0xFFFF:
        script = bytes([OP_RETURN, 0x4D]) + n.to_bytes(2, "little") + payload
    else:
        raise TmsgError("The payload is too large for an OP_RETURN output.")
    if len(script) - 1 > OP_RETURN_MAX_SIZE:       # the way the node measures it
        raise TmsgError(
            f"This message would make an OP_RETURN of {len(script) - 1} bytes; the limit is {OP_RETURN_MAX_SIZE}.")
    return script
