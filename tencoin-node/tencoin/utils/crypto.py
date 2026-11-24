"""
Cryptographic functions for Tencoin
SHA256, RIPEMD160, Base58, and difficulty conversion
"""

import hashlib
import struct
from typing import Optional

# Base58 is MANDATORY
try:
    import base58
    HAS_BASE58 = True
except ImportError:
    HAS_BASE58 = False
    raise ImportError("base58 library is REQUIRED! Install with: pip install base58")

# ECDSA is MANDATORY
try:
    from ecdsa import VerifyingKey, SECP256k1
    from ecdsa.util import sigdecode_der
    HAS_ECDSA = True
except ImportError:
    HAS_ECDSA = False
    raise ImportError("ecdsa library is REQUIRED! Install with: pip install ecdsa")


def sha256d(data: bytes) -> bytes:
    """Double SHA256 hash (SHA256 of SHA256)"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def ripemd160(data: bytes) -> bytes:
    """RIPEMD160 hash"""
    h = hashlib.new('ripemd160')
    h.update(data)
    return h.digest()


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data)) -- the standard Bitcoin-style HASH160.

    This must be a SINGLE SHA256 before RIPEMD160, not sha256d() (double
    SHA256): using double SHA256 here would silently compute a different,
    non-standard hash, making every address and signature check disagree
    with any wallet that implements real HASH160.
    """
    return ripemd160(hashlib.sha256(data).digest())


def bits_to_target(bits: int) -> int:
    """
    Convert difficulty bits to target
    
    Format: (exponent << 24) | mantissa
    Target = mantissa * 2^(8*(exponent-3))
    """
    exponent = bits >> 24
    mantissa = bits & 0x00ffffff
    
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    
    return target


def target_to_bits(target: int) -> int:
    """
    Convert target to difficulty bits
    
    Returns:
        bits integer in format (exponent << 24) | mantissa
    """
    if target == 0:
        return 0
    
    # Convert target to hex string
    hex_str = format(target, 'x')
    if len(hex_str) % 2:
        hex_str = '0' + hex_str
    
    size = len(hex_str) // 2
    
    # Get first 3 bytes (6 hex chars) as mantissa
    if size > 3:
        mantissa_hex = hex_str[:6]
    else:
        mantissa_hex = hex_str + '0' * (6 - len(hex_str))
    
    mantissa = int(mantissa_hex, 16)
    
    # Adjust if mantissa is too large
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    
    bits = (size << 24) | mantissa
    return bits


def encode_base58(data: bytes) -> str:
    """Encode bytes to Base58 string"""
    return base58.b58encode(data).decode('ascii')


def decode_base58(string: str) -> bytes:
    """Decode Base58 string to bytes"""
    return base58.b58decode(string)


def verify_ecdsa_signature(signature_der: bytes, pubkey: bytes, message_digest: bytes) -> bool:
    """
    Verify an ECDSA signature
    
    Args:
        signature_der: DER-encoded signature (without sighash byte)
        pubkey: Public key (compressed or uncompressed)
        message_digest: SHA256d of the message
    
    Returns:
        True if signature is valid
    """
    if not HAS_ECDSA:
        return False
    
    try:
        # Decompress pubkey if needed
        if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
            pubkey = decompress_pubkey(pubkey)
        
        if len(pubkey) == 65 and pubkey[0] == 0x04:
            pubkey_string = pubkey[1:]
        elif len(pubkey) == 64:
            pubkey_string = pubkey
        else:
            return False
        
        verifying_key = VerifyingKey.from_string(pubkey_string, curve=SECP256k1)
        verifying_key.verify_digest(signature_der, message_digest, sigdecode=sigdecode_der)
        return True
    except Exception:
        return False


def decompress_pubkey(pubkey: bytes) -> bytes:
    """
    Decompress a compressed public key
    
    Args:
        pubkey: 33-byte compressed pubkey (0x02 or 0x03 prefix)
    
    Returns:
        65-byte uncompressed pubkey (0x04 prefix)
    """
    if len(pubkey) == 65 and pubkey[0] == 0x04:
        return pubkey
    
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        raise ValueError("Invalid compressed public key")
    
    # SECP256k1 curve parameters
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    
    x = int.from_bytes(pubkey[1:], 'big')
    
    # Calculate y^2 = x^3 + 7 mod p
    y_squared = (pow(x, 3, p) + 7) % p
    y = pow(y_squared, (p + 1) // 4, p)
    
    # Adjust y parity based on prefix
    if (y % 2 == 0 and pubkey[0] == 0x03) or (y % 2 == 1 and pubkey[0] == 0x02):
        y = p - y
    
    # Build uncompressed pubkey
    uncompressed = b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    return uncompressed


def compress_pubkey(pubkey: bytes) -> bytes:
    """
    Compress an uncompressed public key
    
    Args:
        pubkey: 65-byte uncompressed pubkey (0x04 prefix)
    
    Returns:
        33-byte compressed pubkey
    """
    if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
        return pubkey
    
    if len(pubkey) != 65 or pubkey[0] != 0x04:
        raise ValueError("Invalid uncompressed public key")
    
    x = pubkey[1:33]
    y = pubkey[33:65]
    
    # Prefix is 0x02 if y is even, 0x03 if y is odd
    y_int = int.from_bytes(y, 'big')
    prefix = 0x02 if (y_int % 2 == 0) else 0x03
    
    return bytes([prefix]) + x


def merkle_root(hashes: list) -> str:
    """
    Calculate Merkle root from list of transaction hashes
    
    Args:
        hashes: List of transaction IDs (as hex strings)
    
    Returns:
        Merkle root as hex string (big-endian)
    """
    if not hashes:
        return "0" * 64
    
    # Convert hex to bytes (little-endian for calculation)
    level = [bytes.fromhex(h)[::-1] for h in hashes]
    
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        
        next_level = []
        for i in range(0, len(level), 2):
            combined = level[i] + level[i + 1]
            next_level.append(sha256d(combined))
        level = next_level
    
    # Convert back to big-endian hex
    return level[0][::-1].hex()