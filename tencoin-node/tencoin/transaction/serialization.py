"""
Transaction serialization/deserialization utilities
"""

import struct
from typing import Tuple, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .tx import Transaction, TxIn, TxOut


def encode_varint(i: int) -> bytes:
    """Encode integer as Bitcoin varint"""
    if i < 0xfd:
        return struct.pack("<B", i)
    elif i <= 0xffff:
        return b'\xfd' + struct.pack("<H", i)
    elif i <= 0xffffffff:
        return b'\xfe' + struct.pack("<I", i)
    else:
        return b'\xff' + struct.pack("<Q", i)


def decode_varint(buf: bytes, off: int) -> Tuple[int, int]:
    """Decode Bitcoin varint from buffer"""
    if off >= len(buf):
        raise ValueError("varint offset out of range")
    
    fb = buf[off]
    off += 1
    
    if fb < 0xfd:
        return fb, off
    elif fb == 0xfd:
        if off + 2 > len(buf):
            raise ValueError("varint truncated")
        v = struct.unpack_from("<H", buf, off)[0]
        off += 2
        return v, off
    elif fb == 0xfe:
        if off + 4 > len(buf):
            raise ValueError("varint truncated")
        v = struct.unpack_from("<I", buf, off)[0]
        off += 4
        return v, off
    else:
        if off + 8 > len(buf):
            raise ValueError("varint truncated")
        v = struct.unpack_from("<Q", buf, off)[0]
        off += 8
        return v, off


def serialize_script(script: bytes) -> bytes:
    """Serialize script with length prefix"""
    return encode_varint(len(script)) + script


def serialize_output_script(script: bytes) -> bytes:
    """
    Length-prefixed script of a STANDARD (non-conditional) output.

    The parser reads the byte after an output's value as a conditional flag when it is 0xC1..0xCF.
    A standard script that is 193..207 bytes long would put exactly such a byte there (as the
    1-byte length), so it is always written with the 0xFD (2-byte) length form instead. Conditional
    outputs never need this: their script follows other fields, so there is no ambiguity.
    """
    from ..utils.constants import STD_SCRIPT_AMBIGUOUS_MIN, STD_SCRIPT_AMBIGUOUS_MAX
    n = len(script)
    if STD_SCRIPT_AMBIGUOUS_MIN <= n <= STD_SCRIPT_AMBIGUOUS_MAX:
        return b'\xfd' + struct.pack("<H", n) + script
    return encode_varint(n) + script


def parse_script(buf: bytes, off: int) -> Tuple[bytes, int]:
    """Parse a serialized script from buffer"""
    script_len, off = decode_varint(buf, off)
    if off + script_len > len(buf):
        raise ValueError("script truncated")
    script = buf[off:off + script_len]
    off += script_len
    return script, off


def serialize_tx(tx) -> bytes:
    """Serialize a transaction to bytes"""
    return tx.serialize()


def parse_tx_from_bytes(buf: bytes, off: int = 0) -> Tuple['Transaction', int]:
    """Parse a transaction from bytes"""
    from .tx import Transaction, TxIn, TxOut
    
    if off + 4 > len(buf):
        raise ValueError("tx truncated (version)")
    
    version = struct.unpack_from("<I", buf, off)[0]
    off += 4
    
    has_witness = False
    if off + 2 <= len(buf) and buf[off] == 0x00 and buf[off+1] == 0x01:
        has_witness = True
        off += 2
    
    vin_count, off = decode_varint(buf, off)
    vin = []
    
    for _ in range(vin_count):
        if off + 36 > len(buf):
            raise ValueError("vin truncated")
        
        prev_txid = buf[off:off+32][::-1].hex()
        off += 32
        vout = struct.unpack_from("<I", buf, off)[0]
        off += 4
        
        script_sig, off = parse_script(buf, off)
        
        if off + 4 > len(buf):
            raise ValueError("vin truncated (sequence)")
        
        sequence = struct.unpack_from("<I", buf, off)[0]
        off += 4
        
        vin.append(TxIn(prev_txid=prev_txid, vout=vout, 
                        script_sig=script_sig, sequence=sequence))
    
    vout_count, off = decode_varint(buf, off)
    vout = []

    from ..utils.constants import (
        COND_FLAG_TIMELOCK,
        COND_FLAG_HASHLOCK,
        COND_FLAG_TIMELOCK_HASHLOCK,
        COND_FLAG_HASHLOCK_EXPIRY,
        COND_FLAG_FULL,
        TIMELOCK_MODE_HEIGHT,
        TIMELOCK_MODE_TIMESTAMP,
    )

    for _ in range(vout_count):
        if off + 8 > len(buf):
            raise ValueError("vout truncated")

        value = struct.unpack_from("<Q", buf, off)[0]
        off += 8

        if off >= len(buf):
            raise ValueError("vout truncated (after value)")
        next_byte = buf[off]

        if next_byte == COND_FLAG_TIMELOCK:
            off += 1
            if off >= len(buf):
                raise ValueError("vout truncated (time_mode)")
            time_mode = buf[off]
            off += 1
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                raise ValueError(f"invalid time_mode 0x{time_mode:02x} in TIMELOCK output")
            if off + 8 > len(buf):
                raise ValueError("vout truncated (lock_time)")
            lock_time = struct.unpack_from("<Q", buf, off)[0]
            off += 8
            script_pubkey, off = parse_script(buf, off)
            vout.append(TxOut(
                value=value,
                script_pubkey=script_pubkey,
                condition_flag=COND_FLAG_TIMELOCK,
                time_mode=time_mode,
                lock_time=lock_time,
            ))
        elif next_byte == COND_FLAG_HASHLOCK:
            off += 1
            if off + 32 > len(buf):
                raise ValueError("vout truncated (secret_hash)")
            secret_hash = buf[off:off + 32]
            off += 32
            script_pubkey, off = parse_script(buf, off)
            vout.append(TxOut(
                value=value,
                script_pubkey=script_pubkey,
                condition_flag=COND_FLAG_HASHLOCK,
                secret_hash=secret_hash,
            ))
        elif next_byte == COND_FLAG_TIMELOCK_HASHLOCK:
            # ---- TIMELOCK + HASHLOCK (0xC3) ----
            # Format: [value 8B][0xC3][time_mode 1B][lock_time 8B][secret_hash 32B][varint][script]
            off += 1
            if off >= len(buf):
                raise ValueError("vout truncated (time_mode)")
            time_mode = buf[off]
            off += 1
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                raise ValueError(f"invalid time_mode 0x{time_mode:02x} in C3 output")
            if off + 8 > len(buf):
                raise ValueError("vout truncated (lock_time)")
            lock_time = struct.unpack_from("<Q", buf, off)[0]
            off += 8
            if off + 32 > len(buf):
                raise ValueError("vout truncated (secret_hash)")
            secret_hash = buf[off:off + 32]
            off += 32
            script_pubkey, off = parse_script(buf, off)
            vout.append(TxOut(
                value=value,
                script_pubkey=script_pubkey,
                condition_flag=COND_FLAG_TIMELOCK_HASHLOCK,
                time_mode=time_mode,
                lock_time=lock_time,
                secret_hash=secret_hash,
            ))
        elif next_byte == COND_FLAG_HASHLOCK_EXPIRY:
            # ---- HASHLOCK + EXPIRY + REFUND (0xC4) ----
            # Format: [value 8B][0xC4][secret_hash 32B][time_mode 1B][expiry_time 8B]
            #         [refund_script_len varint][refund_script][script_len varint][script_pubkey]
            off += 1  # consume the flag
            if off + 32 > len(buf):
                raise ValueError("vout truncated (secret_hash)")
            secret_hash = buf[off:off + 32]
            off += 32
            if off >= len(buf):
                raise ValueError("vout truncated (time_mode)")
            time_mode = buf[off]
            off += 1
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                raise ValueError(f"invalid time_mode 0x{time_mode:02x} in C4 output (0x00 is reserved/invalid)")
            if off + 8 > len(buf):
                raise ValueError("vout truncated (expiry_time)")
            expiry_time = struct.unpack_from("<Q", buf, off)[0]
            off += 8
            refund_script_len, off = decode_varint(buf, off)
            if refund_script_len == 0:
                raise ValueError("C4 output has empty refund_script")
            if off + refund_script_len > len(buf):
                raise ValueError("vout truncated (refund_script)")
            refund_script = buf[off:off + refund_script_len]
            off += refund_script_len
            script_pubkey, off = parse_script(buf, off)
            vout.append(TxOut(
                value=value,
                script_pubkey=script_pubkey,
                condition_flag=COND_FLAG_HASHLOCK_EXPIRY,
                time_mode=time_mode,
                lock_time=expiry_time,
                secret_hash=secret_hash,
                refund_script=refund_script,
            ))
        elif next_byte == COND_FLAG_FULL:
            # ---- TIMELOCK + HASHLOCK + EXPIRY + REFUND (0xC5) ----
            # Format: [value 8B][0xC5][time_mode 1B][lock_time 8B][secret_hash 32B][expiry_time 8B]
            #         [refund_script_len varint][refund_script][script_len varint][script_pubkey]
            off += 1  # consume the flag
            if off >= len(buf):
                raise ValueError("vout truncated (time_mode)")
            time_mode = buf[off]
            off += 1
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                raise ValueError(f"invalid time_mode 0x{time_mode:02x} in C5 output (0x00 is reserved/invalid)")
            if off + 8 > len(buf):
                raise ValueError("vout truncated (lock_time)")
            lock_time = struct.unpack_from("<Q", buf, off)[0]
            off += 8
            if off + 32 > len(buf):
                raise ValueError("vout truncated (secret_hash)")
            secret_hash = buf[off:off + 32]
            off += 32
            if off + 8 > len(buf):
                raise ValueError("vout truncated (expiry_time)")
            expiry_time = struct.unpack_from("<Q", buf, off)[0]
            off += 8
            # CONSENSUS: one shared clock, so the two instants ARE comparable here. An output whose
            # redeem window would be empty is invalid outright, so nobody can be misled into
            # believing a redeem path exists when it never can.
            if not lock_time <= expiry_time:
                raise ValueError(
                    f"C5 output has lock_time {lock_time} > expiry_time {expiry_time} (empty redeem window)")
            refund_script_len, off = decode_varint(buf, off)
            if refund_script_len == 0:
                raise ValueError("C5 output has empty refund_script")
            if off + refund_script_len > len(buf):
                raise ValueError("vout truncated (refund_script)")
            refund_script = buf[off:off + refund_script_len]
            off += refund_script_len
            script_pubkey, off = parse_script(buf, off)
            vout.append(TxOut(
                value=value,
                script_pubkey=script_pubkey,
                condition_flag=COND_FLAG_FULL,
                time_mode=time_mode,
                lock_time=lock_time,
                secret_hash=secret_hash,
                refund_script=refund_script,
                expiry_time=expiry_time,
            ))
        elif 0xC6 <= next_byte <= 0xCF:
            # reserved conditional flags only -- C1..C5 are handled above
            raise ValueError(f"unknown conditional output flag 0x{next_byte:02x}")
        else:
            script_pubkey, off = parse_script(buf, off)
            vout.append(TxOut(value=value, script_pubkey=script_pubkey))
    
    if has_witness:
        for idx in range(len(vin)):
            witness_count, off = decode_varint(buf, off)
            witness_items = []
            for _ in range(witness_count):
                item_len, off = decode_varint(buf, off)
                if off + item_len > len(buf):
                    raise ValueError("witness item truncated")
                item = buf[off:off+item_len]
                off += item_len
                witness_items.append(item)
            vin[idx].witness = witness_items
    
    if off + 4 > len(buf):
        raise ValueError("tx truncated (locktime)")
    
    locktime = struct.unpack_from("<I", buf, off)[0]
    off += 4
    
    from .tx import Transaction
    tx = Transaction(version=version, vin=vin, vout=vout, 
                     locktime=locktime, has_witness=has_witness)
    
    return tx, off


def parse_block_from_bytes(buf: bytes, off: int = 0) -> Tuple['Block', int]:
    """Parse a block from bytes"""
    from ..blockchain.block import Block, BlockHeader
    
    if off + 80 > len(buf):
        raise ValueError("block header truncated")
    
    version = struct.unpack_from("<I", buf, off)[0]
    off += 4
    prev_hash = buf[off:off+32][::-1].hex()
    off += 32
    merkle = buf[off:off+32][::-1].hex()
    off += 32
    timestamp = struct.unpack_from("<I", buf, off)[0]
    off += 4
    bits = struct.unpack_from("<I", buf, off)[0]
    off += 4
    nonce = struct.unpack_from("<I", buf, off)[0]
    off += 4
    
    header = BlockHeader(version, prev_hash, merkle, timestamp, bits, nonce)
    
    tx_count, off = decode_varint(buf, off)
    txs = []
    
    for _ in range(tx_count):
        tx, off = parse_tx_from_bytes(buf, off)
        txs.append(tx)
    
    from ..blockchain.block import Block
    return Block(header, txs), off