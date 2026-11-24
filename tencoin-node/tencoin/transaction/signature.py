"""
ECDSA signature verification and digest generation
"""

import struct
from typing import List, Optional, Tuple

# ECDSA is MANDATORY
try:
    from ecdsa import VerifyingKey, SECP256k1
    from ecdsa.util import sigdecode_der
    ECDSA_AVAILABLE = True
except ImportError:
    ECDSA_AVAILABLE = False
    raise ImportError("ecdsa library is REQUIRED! Install with: pip install ecdsa")

from ..utils.crypto import sha256d
from .tx import Transaction
from .serialization import encode_varint


def decompress_pubkey(pubkey: bytes) -> bytes:
    """Decompress compressed pubkey to uncompressed (if compressed)"""
    if len(pubkey) == 65 and pubkey[0] == 0x04:
        return pubkey
    
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        raise ValueError("Invalid compressed public key")
    
    x = int.from_bytes(pubkey[1:], 'big')
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    y_squared = (pow(x, 3, p) + 7) % p
    y = pow(y_squared, (p + 1) // 4, p)
    
    if (y % 2 == 0 and pubkey[0] == 0x03) or (y % 2 == 1 and pubkey[0] == 0x02):
        y = p - y
    
    uncompressed = b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    return uncompressed


def get_tx_digest_for_signing(tx: Transaction, input_index: int, 
                               script_code: bytes, sighash_type: int) -> bytes:
    """
    Legacy SIGHASH_ALL digest (pre-segwit)
    """
    from .tx import TxIn, Transaction
    
    # Create a copy of the transaction without script_sigs
    temp_tx = Transaction(
        version=tx.version,
        vin=[],
        vout=tx.vout[:],
        locktime=tx.locktime
    )
    
    for i, txin in enumerate(tx.vin):
        if i == input_index:
            temp_tx.vin.append(TxIn(
                prev_txid=txin.prev_txid,
                vout=txin.vout,
                script_sig=script_code,
                sequence=txin.sequence
            ))
        else:
            temp_tx.vin.append(TxIn(
                prev_txid=txin.prev_txid,
                vout=txin.vout,
                script_sig=b"",
                sequence=txin.sequence
            ))
    
    serialized = temp_tx.serialize() + struct.pack("<I", sighash_type)
    return sha256d(serialized)


def get_bip143_digest(tx: Transaction, input_index: int, script_code: bytes,
                      value: int, sighash_type: int) -> bytes:
    """
    BIP-143 digest for segwit v0
    """
    # hashPrevouts
    hash_prevouts = sha256d(b''.join([
        bytes.fromhex(txin.prev_txid)[::-1] + struct.pack("<I", txin.vout)
        for txin in tx.vin
    ]))
    
    # hashSequence
    hash_sequence = sha256d(b''.join([
        struct.pack("<I", txin.sequence) for txin in tx.vin
    ]))
    
    # hashOutputs
    hash_outputs = sha256d(b''.join([vout.serialize() for vout in tx.vout]))
    
    # Build digest
    digest_data = struct.pack("<I", tx.version)
    digest_data += hash_prevouts
    digest_data += hash_sequence
    digest_data += bytes.fromhex(tx.vin[input_index].prev_txid)[::-1]
    digest_data += struct.pack("<I", tx.vin[input_index].vout)
    digest_data += encode_varint(len(script_code)) + script_code
    digest_data += struct.pack("<Q", value)
    digest_data += struct.pack("<I", tx.vin[input_index].sequence)
    digest_data += hash_outputs
    digest_data += struct.pack("<I", tx.locktime)
    digest_data += struct.pack("<I", sighash_type)
    
    return sha256d(digest_data)


def verify_signature(signature_der: bytes, pubkey: bytes, 
                     message_digest: bytes) -> bool:
    """
    Verify an ECDSA signature
    
    Args:
        signature_der: DER-encoded signature
        pubkey: Public key (compressed or uncompressed)
        message_digest: SHA256d digest of the message
    
    Returns:
        True if signature is valid
    """
    if not ECDSA_AVAILABLE:
        return False
    
    try:
        # Decompress pubkey if needed
        if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
            uncompressed = decompress_pubkey(pubkey)
            pubkey_string = uncompressed[1:]
        elif len(pubkey) == 65 and pubkey[0] == 0x04:
            pubkey_string = pubkey[1:]
        elif len(pubkey) == 64:
            pubkey_string = pubkey
        else:
            return False
        
        verifying_key = VerifyingKey.from_string(pubkey_string, curve=SECP256k1)
        verifying_key.verify_digest(signature_der, message_digest, 
                                    sigdecode=sigdecode_der)
        return True
    except Exception:
        return False