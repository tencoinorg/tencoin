"""
Transaction, TxIn, TxOut classes
Supports standard outputs, OP_RETURN, and the Native Conditional outputs 0xC1 TIMELOCK, 0xC2 HASHLOCK,
0xC3 TIMELOCK+HASHLOCK, 0xC4 HASHLOCK+EXPIRY+REFUND and 0xC5 TIMELOCK+HASHLOCK+EXPIRY+REFUND.
"""

import struct
from typing import List, Optional
from ..utils.crypto import sha256d
from ..utils.constants import (
    COND_FLAG_TIMELOCK,
    COND_FLAG_HASHLOCK,
    COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL,
    TIMELOCK_MODE_HEIGHT,
    TIMELOCK_MODE_TIMESTAMP,
    MAX_LOCK_TIME,
    OP_RETURN,
)
from .serialization import encode_varint, serialize_script, serialize_output_script


class TxIn:
    """Transaction input"""

    def __init__(self, prev_txid: str, vout: int, script_sig: bytes = b"",
                 sequence: int = 0xffffffff, witness: Optional[List[bytes]] = None):
        self.prev_txid = prev_txid
        self.vout = vout
        self.script_sig = script_sig
        self.sequence = sequence
        self.witness = witness or []

    def serialize(self) -> bytes:
        b = bytes.fromhex(self.prev_txid)[::-1]
        b += struct.pack("<I", self.vout)
        b += serialize_script(self.script_sig)
        b += struct.pack("<I", self.sequence)
        return b

    def __repr__(self) -> str:
        return f"TxIn(prev_txid={self.prev_txid[:8]}..., vout={self.vout})"


class TxOut:
    """
    Standard: [value 8B][varint script_len][script]
    TIMELOCK 0xC1: [value 8B][0xC1][time_mode 1B][lock_time 8B][varint][script]
    HASHLOCK 0xC2: [value 8B][0xC2][secret_hash 32B][varint][script]
    TIMELOCK+HASHLOCK 0xC3: [value 8B][0xC3][time_mode 1B][lock_time 8B][secret_hash 32B][varint][script]
    HASHLOCK+EXPIRY+REFUND 0xC4:
        [value 8B][0xC4][secret_hash 32B][time_mode 1B][expiry_time 8B]
        [varint refund_script_len][refund_script][varint script_len][script_pubkey]

    0xC4 has TWO owners and two mutually exclusive spend paths:
      REDEEM  owner = script_pubkey,  valid while current <= expiry_time (the expiry is the LAST redeem
              block), needs the preimage;
      REFUND  owner = refund_script,  valid once  current >  expiry_time, no preimage.
    time_mode / lock_time are the same fields C1 and C3 use; for C4 they gate expiry_time (lock_time
    holds the expiry). The path is not marked on the wire: it is read from the spending data (see
    blockchain.validation.resolve_c4_spend_path).

    TIMELOCK+HASHLOCK+EXPIRY+REFUND 0xC5:
        [value 8B][0xC5][time_mode 1B][lock_time 8B][secret_hash 32B][expiry_time 8B]
        [varint refund_script_len][refund_script][varint script_len][script_pubkey]

    0xC5 is C4 with a START lock: the redeem window is bounded on both sides, on ONE shared clock
    (time_mode governs lock_time AND expiry_time), so three zones follow each other with no gap and
    no overlap:
      LOCKED  current <  lock_time                  nobody can spend;
      REDEEM  lock_time <= current <= expiry_time   owner = script_pubkey, signature + preimage;
      REFUND  current >  expiry_time                owner = refund_script, signature, no preimage.
    Unlike C4 (which keeps its expiry in lock_time), C5 has two instants, so lock_time is the START of
    the redeem window and the separate expiry_time field is its END. Consensus requires
    lock_time <= expiry_time, so every accepted C5 output has a real redeem window (lock_time == expiry_time
    is a window of exactly one block / one instant).

    A STANDARD output whose script is 193..207 bytes long is always written with the 0xFD (2-byte)
    length form (serialize_output_script), because the byte after the value is read as a conditional
    flag when it is 0xC1..0xCF.
    """

    def __init__(self, value: int, script_pubkey: bytes,
                 condition_flag: int = 0x00,
                 time_mode: Optional[int] = None,
                 lock_time: Optional[int] = None,
                 secret_hash: Optional[bytes] = None,
                 refund_script: Optional[bytes] = None,
                 expiry_time: Optional[int] = None):
        if value < 0:
            raise ValueError(f"TxOut value must be non-negative, got {value}")
        if lock_time is not None and not (0 <= lock_time <= MAX_LOCK_TIME):
            raise ValueError(
                f"TxOut lock_time/expiry_time {lock_time} outside consensus range [0, {MAX_LOCK_TIME}]")
        if expiry_time is not None and not (0 <= expiry_time <= MAX_LOCK_TIME):
            raise ValueError(
                f"TxOut expiry_time {expiry_time} outside consensus range [0, {MAX_LOCK_TIME}]")
        self.value = value
        self.script_pubkey = script_pubkey
        self.condition_flag = condition_flag or 0x00
        self.time_mode = time_mode
        self.lock_time = lock_time
        self.secret_hash = secret_hash
        self.refund_script = refund_script  # C4/C5: the refund path's owner script
        # C5 only: END of the redeem window / start of the refund path. (C4 keeps its expiry in
        # lock_time; C5 has two instants, so lock_time is its START and expiry_time its END.)
        self.expiry_time = expiry_time

    def is_conditional(self) -> bool:
        return self.condition_flag >= 0xC0

    def is_op_return(self) -> bool:
        return bool(self.script_pubkey) and self.script_pubkey[0] == OP_RETURN

    def serialize(self) -> bytes:
        b = struct.pack("<Q", self.value)
        if self.condition_flag == COND_FLAG_TIMELOCK:
            b += struct.pack("<B", COND_FLAG_TIMELOCK)
            b += struct.pack("<B", int(self.time_mode or TIMELOCK_MODE_HEIGHT))
            b += struct.pack("<Q", int(self.lock_time or 0))
        elif self.condition_flag == COND_FLAG_HASHLOCK:
            if self.secret_hash is None or len(self.secret_hash) != 32:
                raise ValueError("C2 HASHLOCK output requires secret_hash of exactly 32 bytes")
            b += struct.pack("<B", COND_FLAG_HASHLOCK)
            b += self.secret_hash
        elif self.condition_flag == COND_FLAG_TIMELOCK_HASHLOCK:
            if self.time_mode is None or self.lock_time is None:
                raise ValueError("C3 output requires time_mode and lock_time (TIMELOCK part)")
            if self.secret_hash is None or len(self.secret_hash) != 32:
                raise ValueError("C3 output requires secret_hash of exactly 32 bytes (HASHLOCK part)")
            b += struct.pack("<B", COND_FLAG_TIMELOCK_HASHLOCK)
            b += struct.pack("<B", int(self.time_mode))
            b += struct.pack("<Q", int(self.lock_time))
            b += self.secret_hash
        elif self.condition_flag == COND_FLAG_HASHLOCK_EXPIRY:
            # [0xC4][secret_hash 32B][time_mode 1B][expiry_time 8B][refund_script_len varint][refund_script]
            if self.secret_hash is None or len(self.secret_hash) != 32:
                raise ValueError("C4 output requires secret_hash of exactly 32 bytes (HASHLOCK part)")
            if self.time_mode is None or self.lock_time is None:
                raise ValueError("C4 output requires time_mode and lock_time/expiry_time (EXPIRY part)")
            if not self.refund_script:
                raise ValueError("C4 output requires a non-empty refund_script (REFUND part)")
            b += struct.pack("<B", COND_FLAG_HASHLOCK_EXPIRY)
            b += self.secret_hash
            b += struct.pack("<B", int(self.time_mode))
            b += struct.pack("<Q", int(self.lock_time))
            b += serialize_script(self.refund_script)
        elif self.condition_flag == COND_FLAG_FULL:
            # [0xC5][time_mode 1B][lock_time 8B][secret_hash 32B][expiry_time 8B]
            # [refund_script_len varint][refund_script]
            if self.time_mode is None or self.lock_time is None:
                raise ValueError("C5 output requires time_mode and lock_time (TIMELOCK part)")
            if self.secret_hash is None or len(self.secret_hash) != 32:
                raise ValueError("C5 output requires secret_hash of exactly 32 bytes (HASHLOCK part)")
            if self.expiry_time is None:
                raise ValueError("C5 output requires expiry_time (EXPIRY part)")
            if not int(self.lock_time) <= int(self.expiry_time):
                raise ValueError(
                    f"C5 output requires lock_time <= expiry_time (got {self.lock_time} > {self.expiry_time}): "
                    f"the redeem window would be empty")
            if not self.refund_script:
                raise ValueError("C5 output requires a non-empty refund_script (REFUND part)")
            b += struct.pack("<B", COND_FLAG_FULL)
            b += struct.pack("<B", int(self.time_mode))
            b += struct.pack("<Q", int(self.lock_time))
            b += self.secret_hash
            b += struct.pack("<Q", int(self.expiry_time))
            b += serialize_script(self.refund_script)
        if self.condition_flag >= 0xC0:
            # conditional outputs: the script follows other fields, so there is no ambiguity
            b += serialize_script(self.script_pubkey)
        else:
            b += serialize_output_script(self.script_pubkey)
        return b

    def __repr__(self) -> str:
        return f"TxOut(value={self.value}, flag=0x{self.condition_flag:02x})"


class Transaction:
    def __init__(self, version: int = 1, vin: Optional[List[TxIn]] = None,
                 vout: Optional[List[TxOut]] = None, locktime: int = 0,
                 has_witness: bool = False):
        self.version = version
        self.vin = vin or []
        self.vout = vout or []
        self.locktime = locktime
        self.has_witness = has_witness

    def serialize(self) -> bytes:
        b = struct.pack("<I", self.version)
        if self.has_witness:
            b += b'\x00\x01'
        b += encode_varint(len(self.vin))
        for txin in self.vin:
            b += txin.serialize()
        b += encode_varint(len(self.vout))
        for txout in self.vout:
            b += txout.serialize()
        if self.has_witness:
            for txin in self.vin:
                b += encode_varint(len(txin.witness))
                for item in txin.witness:
                    b += encode_varint(len(item))
                    b += item
        b += struct.pack("<I", self.locktime)
        return b

    def txid(self) -> str:
        temp = struct.pack("<I", self.version)
        temp += encode_varint(len(self.vin))
        for txin in self.vin:
            temp += txin.serialize()
        temp += encode_varint(len(self.vout))
        for txout in self.vout:
            temp += txout.serialize()
        temp += struct.pack("<I", self.locktime)
        return sha256d(temp)[::-1].hex()

    def wtxid(self) -> str:
        return sha256d(self.serialize())[::-1].hex()

    def is_coinbase(self) -> bool:
        return len(self.vin) == 1 and self.vin[0].prev_txid == "0" * 64

    def get_hash(self) -> str:
        return self.txid()

    def __repr__(self) -> str:
        return f"Transaction(txid={self.txid()[:8]}..., vin={len(self.vin)}, vout={len(self.vout)})"
