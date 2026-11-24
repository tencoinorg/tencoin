"""
Key primitives (secp256k1) used by the transaction signer.
"""

from .ec import privkey_to_pubkey, sign, verify

__all__ = ["privkey_to_pubkey", "sign", "verify"]
