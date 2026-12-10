"""
Signature hashes for PSTT signing / verification.

Unlike ``LegacySigner.legacy_digest`` (SIGHASH_ALL only) these implement the complete
Bitcoin-family algorithms, including NONE / SINGLE / ANYONECANPAY:

* legacy (pre-SegWit)   -> :func:`legacy_sighash`
* SegWit v0 (BIP-143)   -> :func:`segwit_v0_sighash`

Outputs are serialized with ``TxOut.serialize()`` so conditional outputs (C1..C5) are
committed to exactly as the node does.
"""

import struct

from ..transaction.core import Transaction
from ..utils import encode_varint, sha256d
from .constants import SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE
from .errors import PSTTSigningError

_ONE = (1).to_bytes(32, "little")
_ZERO32 = b"\x00" * 32
_BLANK_OUTPUT = b"\xff" * 8 + b"\x00"


def _base(sighash_type: int) -> int:
    return sighash_type & 0x1F


def legacy_sighash(tx: Transaction, index: int, script_code: bytes, sighash_type: int) -> bytes:
    """Pre-SegWit signature hash (includes the historical SIGHASH_SINGLE out-of-range quirk)."""
    if not 0 <= index < len(tx.vin):
        raise PSTTSigningError(f"input index {index} out of range")
    base = _base(sighash_type)
    acp = bool(sighash_type & SIGHASH_ANYONECANPAY)

    if base == SIGHASH_SINGLE and index >= len(tx.vout):
        return _ONE

    data = struct.pack("<I", tx.version)
    indices = [index] if acp else list(range(len(tx.vin)))
    data += encode_varint(len(indices))
    for j in indices:
        txin = tx.vin[j]
        data += bytes.fromhex(txin.prev_txid)[::-1] + struct.pack("<I", txin.vout)
        if j == index:
            data += encode_varint(len(script_code)) + script_code
        else:
            data += b"\x00"
        seq = txin.sequence
        if j != index and base in (SIGHASH_NONE, SIGHASH_SINGLE):
            seq = 0
        data += struct.pack("<I", seq)

    if base == SIGHASH_NONE:
        data += b"\x00"
    elif base == SIGHASH_SINGLE:
        data += encode_varint(index + 1)
        for k in range(index):
            data += _BLANK_OUTPUT
        data += tx.vout[index].serialize()
    else:
        data += encode_varint(len(tx.vout))
        for out in tx.vout:
            data += out.serialize()

    data += struct.pack("<I", tx.locktime)
    data += struct.pack("<I", sighash_type)
    return sha256d(data)


def segwit_v0_sighash(tx: Transaction, index: int, script_code: bytes, value: int,
                      sighash_type: int) -> bytes:
    """BIP-143 signature hash."""
    if not 0 <= index < len(tx.vin):
        raise PSTTSigningError(f"input index {index} out of range")
    base = _base(sighash_type)
    acp = bool(sighash_type & SIGHASH_ANYONECANPAY)

    if acp:
        hash_prevouts = _ZERO32
    else:
        hash_prevouts = sha256d(b"".join(
            bytes.fromhex(i.prev_txid)[::-1] + struct.pack("<I", i.vout) for i in tx.vin))

    if acp or base in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_sequence = _ZERO32
    else:
        hash_sequence = sha256d(b"".join(struct.pack("<I", i.sequence) for i in tx.vin))

    if base not in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_outputs = sha256d(b"".join(o.serialize() for o in tx.vout))
    elif base == SIGHASH_SINGLE and index < len(tx.vout):
        hash_outputs = sha256d(tx.vout[index].serialize())
    else:
        hash_outputs = _ZERO32

    txin = tx.vin[index]
    data = struct.pack("<I", tx.version)
    data += hash_prevouts + hash_sequence
    data += bytes.fromhex(txin.prev_txid)[::-1] + struct.pack("<I", txin.vout)
    data += encode_varint(len(script_code)) + script_code
    data += struct.pack("<Q", value)
    data += struct.pack("<I", txin.sequence)
    data += hash_outputs
    data += struct.pack("<I", tx.locktime)
    data += struct.pack("<I", sighash_type)
    return sha256d(data)
