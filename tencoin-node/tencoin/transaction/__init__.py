"""
Transaction module - handles transactions, inputs, outputs, scripts, and signatures
"""

from .tx import Transaction, TxIn, TxOut
from .script import (
    parse_push_operations, 
    extract_address_from_script,
    verify_p2pkh_script,
    verify_p2sh_script,
    verify_p2wpkh_script,
    verify_transaction_script
)
from .serialization import (
    encode_varint, 
    decode_varint, 
    serialize_script,
    parse_tx_from_bytes
)
from .signature import (
    get_tx_digest_for_signing,
    get_bip143_digest,
    decompress_pubkey,
    verify_signature
)

__all__ = [
    'Transaction',
    'TxIn', 
    'TxOut',
    'parse_push_operations',
    'extract_address_from_script',
    'verify_p2pkh_script',
    'verify_p2sh_script',
    'verify_p2wpkh_script',
    'verify_transaction_script',
    'encode_varint',
    'decode_varint',
    'serialize_script',
    'parse_tx_from_bytes',
    'get_tx_digest_for_signing',
    'get_bip143_digest',
    'decompress_pubkey',
    'verify_signature'
]