"""
Address generation and validation for Tencoin
Supports:
- P2PKH (Base58, starting with 'T')
- P2SH (Base58, starting with 't')
- P2WPKH (Bech32, starting with 'tc1')
- P2PK   (no address format of its own: written as its descriptor  pk(<public_key_hex>),  see utils/descriptors.py;
          a bare <public_key_hex> is accepted as input too)
"""

from typing import Optional, Tuple, List
from .crypto import hash160, sha256d, encode_base58, decode_base58
from .constants import HRP, P2PKH_VERSION, P2SH_VERSION
import re

from .descriptors import (
    DescriptorError, looks_like_p2pk_input, parse_p2pk_input, parse_pubkey_hex, p2pk_address, p2pk_script,
    is_compressed_pubkey,
)

_HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")


# ========================
# Bech32 for SegWit addresses
# ========================

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CHARSET_MAP = {c: i for i, c in enumerate(BECH32_CHARSET)}


def bech32_hrp_expand(hrp: str) -> List[int]:
    """Expand HRP for Bech32 checksum calculation"""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_polymod(values: List[int]) -> int:
    """Bech32 checksum polynomial"""
    GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= GENERATORS[i]
    return chk


def bech32_create_checksum(hrp: str, data: List[int]) -> List[int]:
    """Create Bech32 checksum"""
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: List[int]) -> str:
    """Encode Bech32 address"""
    combined = data + bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join([BECH32_CHARSET[d] for d in combined])


def bech32_decode(bech: str) -> Tuple[Optional[str], Optional[bytes]]:
    """Decode Bech32 address"""
    if not bech:
        return None, None
    
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        return None, None
    
    bech = bech.lower()
    pos = bech.rfind("1")
    
    if pos < 1 or pos + 7 > len(bech):
        return None, None
    
    hrp = bech[:pos]
    data_chars = bech[pos + 1:]
    data = []
    
    for ch in data_chars:
        idx = BECH32_CHARSET_MAP.get(ch)
        if idx is None:
            return None, None
        data.append(idx)
    
    if bech32_polymod(bech32_hrp_expand(hrp) + data) != 1:
        return None, None
    
    data_no_checksum = data[:-6]
    if not data_no_checksum:
        return None, None
    
    witver = data_no_checksum[0]
    witprog_5bit = data_no_checksum[1:]
    witprog = convert_bits(witprog_5bit, 5, 8, False)
    
    if witprog is None:
        return None, None
    
    return hrp, bytes(witprog)


def convert_bits(data: List[int], frombits: int, tobits: int, pad: bool = True) -> Optional[List[int]]:
    """Convert between bit lengths (used for Bech32)"""
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    
    return ret


def hash160_to_bech32_tc(hash160_bytes: bytes, hrp: str = HRP, witver: int = 0) -> str:
    """Convert hash160 to Bech32 address (tc1...)"""
    data = convert_bits(list(hash160_bytes), 8, 5)
    if data is None:
        return ""
    return bech32_encode(hrp, [witver] + data)


# ========================
# Base58 addresses (P2PKH and P2SH)
# ========================

def hash160_to_p2pkh_address(hash160_bytes: bytes) -> str:
    """Convert hash160 to P2PKH address (starts with 'T')"""
    payload = P2PKH_VERSION + hash160_bytes
    checksum = sha256d(payload)[:4]
    return encode_base58(payload + checksum)


def hash160_to_p2sh_address(hash160_bytes: bytes) -> str:
    """Convert hash160 to P2SH address (starts with 't')"""
    payload = P2SH_VERSION + hash160_bytes
    checksum = sha256d(payload)[:4]
    return encode_base58(payload + checksum)


def decode_base58_address(address: str) -> Tuple[Optional[bytes], Optional[bytes]]:
    """
    Decode a Base58 address
    
    Returns:
        (version, payload) or (None, None) if invalid
    """
    try:
        decoded = decode_base58(address)
        
        if len(decoded) != 25:
            return None, None
        
        version = decoded[:1]
        payload = decoded[1:21]
        checksum = decoded[21:25]
        
        expected_checksum = sha256d(version + payload)[:4]
        if checksum != expected_checksum:
            return None, None
        
        return version, payload
    except Exception:
        return None, None


# ========================
# Address validation
# ========================

def validate_address(address: str) -> dict:
    """
    Validate a Tencoin address and return information about it
    
    Returns:
        Dictionary with:
        - isvalid: bool
        - address: str
        - type: str (p2pkh, p2sh, p2wpkh, p2wsh, p2pk, or unknown)
        - is_script: bool

    A P2PK "address" is  pk(<public_key_hex>)  or a bare <public_key_hex> (compressed or uncompressed). Its
    result carries the canonical text in 'address' (pk(<lower-case hex>)), the key in 'pubkey', 'iscompressed',
    and, when the text was meant as a P2PK destination but is wrong, 'error' with the exact reason.
    """
    result = {
        'isvalid': False,
        'address': address,
        'type': 'unknown',
        'is_script': False
    }

    if isinstance(address, str) and looks_like_p2pk_input(address):
        try:
            pubkey = parse_p2pk_input(address)
        except DescriptorError as e:
            result['error'] = str(e)
            return result
        result.update({
            'isvalid': True,
            'address': p2pk_address(pubkey),
            'type': 'p2pk',
            'is_script': False,
            'pubkey': pubkey.hex(),
            'iscompressed': is_compressed_pubkey(pubkey),
        })
        return result
    
    # Try Base58 (P2PKH or P2SH)
    version, payload = decode_base58_address(address)
    if version and payload:
        if version == P2PKH_VERSION:
            result['isvalid'] = True
            result['type'] = 'p2pkh'
            result['is_script'] = False
            result['hash160'] = payload.hex()
        elif version == P2SH_VERSION:
            result['isvalid'] = True
            result['type'] = 'p2sh'
            result['is_script'] = True
            result['hash160'] = payload.hex()
        return result
    
    # Try Bech32 (P2WPKH)
    hrp, data = bech32_decode(address)
    if hrp == HRP and data:
        if len(data) == 20:  # P2WPKH
            result['isvalid'] = True
            result['type'] = 'p2wpkh'
            result['is_script'] = False
            result['witness_version'] = 0
            result['witness_program'] = data.hex()
        elif len(data) == 32:  # P2WSH
            result['isvalid'] = True
            result['type'] = 'p2wsh'
            result['is_script'] = True
            result['witness_version'] = 0
            result['witness_program'] = data.hex()
    
    return result


def script_for_address(address: str) -> Optional[bytes]:
    """
    Get the scriptPubKey for a given address
    
    Returns:
        Script bytes or None if address is invalid
    """
    # P2PK: pk(<public_key_hex>) or a bare public key
    if isinstance(address, str) and looks_like_p2pk_input(address):
        try:
            return p2pk_script(parse_p2pk_input(address))
        except DescriptorError:
            return None

    # Try Base58
    version, payload = decode_base58_address(address)
    if version and payload:
        if version == P2PKH_VERSION:
            # P2PKH script: OP_DUP OP_HASH160 <pubkey_hash> OP_EQUALVERIFY OP_CHECKSIG
            return bytes([0x76, 0xa9, 0x14]) + payload + bytes([0x88, 0xac])
        elif version == P2SH_VERSION:
            # P2SH script: OP_HASH160 <script_hash> OP_EQUAL
            return bytes([0xa9, 0x14]) + payload + bytes([0x87])
    
    # Try Bech32
    hrp, data = bech32_decode(address)
    if hrp == HRP and data:
        if len(data) == 20:
            # P2WPKH script: OP_0 <pubkey_hash>
            return bytes([0x00, 0x14]) + data
        if len(data) == 32:
            # P2WSH script: OP_0 <32-byte witness program (sha256 of the witness script)>
            return bytes([0x00, 0x20]) + data
    
    return None


def hash160_to_address(hash160_bytes: bytes, address_type: str = 'p2pkh') -> str:
    """
    Convert hash160 to address
    
    Args:
        hash160_bytes: 20-byte hash160
        address_type: 'p2pkh', 'p2sh', or 'p2wpkh'
    
    Returns:
        Address string
    """
    if address_type == 'p2pkh':
        return hash160_to_p2pkh_address(hash160_bytes)
    elif address_type == 'p2sh':
        return hash160_to_p2sh_address(hash160_bytes)
    elif address_type == 'p2wpkh':
        return hash160_to_bech32_tc(hash160_bytes)
    else:
        raise ValueError(f"Unknown address type: {address_type}")


def extract_hash160_from_script(script_pubkey: bytes) -> Optional[bytes]:
    """
    Extract hash160 from scriptPubKey
    
    Returns:
        20-byte hash160 or None if not recognized
    """
    if not script_pubkey:
        return None
    
    # P2PKH: 0x76 0xa9 0x14 <20 bytes> 0x88 0xac
    if (len(script_pubkey) == 25 and script_pubkey[0] == 0x76 and
        script_pubkey[1] == 0xa9 and script_pubkey[2] == 0x14):
        return script_pubkey[3:23]
    
    # P2SH: 0xa9 0x14 <20 bytes> 0x87
    if (len(script_pubkey) == 23 and script_pubkey[0] == 0xa9 and
        script_pubkey[1] == 0x14):
        return script_pubkey[2:22]
    
    # P2WPKH: 0x00 0x14 <20 bytes>
    if (len(script_pubkey) == 22 and script_pubkey[0] == 0x00 and
        script_pubkey[1] == 0x14):
        return script_pubkey[2:22]
    
    return None


def decode_address(address: str) -> Tuple[str, bytes]:
    """
    Decode an address into (address_type, payload).

    address_type is one of 'p2pkh', 'p2sh', 'p2wpkh', 'p2wsh', 'p2pk'.
    payload is the 20-byte hash160 (p2pkh / p2sh / p2wpkh), the 32-byte
    witness program (p2wsh) or the public key itself (p2pk: 33 / 65 bytes).

    Raises ValueError if `address` is not a valid Tencoin address.
    """
    info = validate_address(address)
    if not info.get('isvalid'):
        raise ValueError(f"Invalid Tencoin address: {address!r}")
    addr_type = info['type']
    if addr_type == 'p2pk':
        return addr_type, bytes.fromhex(info['pubkey'])
    if addr_type in ('p2pkh', 'p2sh'):
        return addr_type, bytes.fromhex(info['hash160'])
    return addr_type, bytes.fromhex(info['witness_program'])


def destination_error(text: str) -> Optional[str]:
    """
    None when `text` is a usable destination (an address, pk(<public_key_hex>) or a bare public key), else the
    exact reason in words, for the Send tab and the other places that read a "Pay to" box.  A text that is
    plain hexadecimal is judged as a public key, so a mistyped key says what is wrong with it (length, prefix,
    not on the curve) instead of only "not an address".
    """
    s = (text or "").strip()
    if not s:
        return "Enter an address, or a public key as pk(<public_key_hex>) or <public_key_hex>."
    info = validate_address(s)
    if info.get("isvalid"):
        return None
    if info.get("error"):
        return info["error"]
    if _HEX_ONLY.match(s):
        try:
            parse_pubkey_hex(s)
        except DescriptorError as e:
            return str(e)
    return "That doesn't look like a valid address."


def normalize_destination(text: str) -> str:
    """
    The text of a destination as the wallet stores and compares it: a P2PK input (pk(<hex>) or a bare public
    key) becomes the canonical  pk(<lower-case hex>);  every other address is only stripped of blanks.
    Raises ValueError (message ready to show) for text that is meant as a P2PK destination but is wrong.
    """
    s = (text or "").strip()
    if looks_like_p2pk_input(s):
        try:
            return p2pk_address(parse_p2pk_input(s))
        except DescriptorError as e:
            raise ValueError(str(e))
    return s
