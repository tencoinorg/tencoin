# tencoinlib/transaction/decode.py
"""
Human-readable script decoding, in the shape the node uses at ``verbosity >= 2``:

    {"asm": "...", "hex": "...", "type": "pubkeyhash", "address": "T..."}

Read-only helpers (nothing here takes part in consensus). ``type`` uses the Bitcoin Core names:

    pubkeyhash             P2PKH   OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    scripthash             P2SH    OP_HASH160 <20> OP_EQUAL
    witness_v0_keyhash     P2WPKH  0 <20>
    witness_v0_scripthash  P2WSH   0 <32>
    pubkey                 P2PK    <33|65> OP_CHECKSIG      (no address in ``describe_script``)
    nulldata               OP_RETURN ...
    nonstandard            anything else
"""

import struct
from typing import Any, Dict, Optional

from ..utils import base58check_encode, hash160
from .address import P2PKH_VERSION, script_to_address
from .script import owner_script_kind

__all__ = [
    "script_to_asm",
    "script_type_name",
    "script_address",
    "legacy_address",
    "describe_script",
    "describe_script_sig",
    "unlock_layout",
]

_OPCODES = {
    0x4F: "-1",
    0x61: "OP_NOP", 0x63: "OP_IF", 0x64: "OP_NOTIF", 0x67: "OP_ELSE", 0x68: "OP_ENDIF", 0x69: "OP_VERIFY",
    0x6A: "OP_RETURN", 0x6B: "OP_TOALTSTACK", 0x6C: "OP_FROMALTSTACK", 0x6D: "OP_2DROP", 0x6E: "OP_2DUP",
    0x6F: "OP_3DUP", 0x70: "OP_2OVER", 0x71: "OP_2ROT", 0x72: "OP_2SWAP", 0x73: "OP_IFDUP", 0x74: "OP_DEPTH",
    0x75: "OP_DROP", 0x76: "OP_DUP", 0x77: "OP_NIP", 0x78: "OP_OVER", 0x79: "OP_PICK", 0x7A: "OP_ROLL",
    0x7B: "OP_ROT", 0x7C: "OP_SWAP", 0x7D: "OP_TUCK", 0x82: "OP_SIZE",
    0x87: "OP_EQUAL", 0x88: "OP_EQUALVERIFY",
    0x8B: "OP_1ADD", 0x8C: "OP_1SUB", 0x8F: "OP_NEGATE", 0x90: "OP_ABS", 0x91: "OP_NOT", 0x92: "OP_0NOTEQUAL",
    0x93: "OP_ADD", 0x94: "OP_SUB", 0x9A: "OP_BOOLAND", 0x9B: "OP_BOOLOR", 0x9C: "OP_NUMEQUAL",
    0x9D: "OP_NUMEQUALVERIFY", 0x9E: "OP_NUMNOTEQUAL", 0x9F: "OP_LESSTHAN", 0xA0: "OP_GREATERTHAN",
    0xA1: "OP_LESSTHANOREQUAL", 0xA2: "OP_GREATERTHANOREQUAL", 0xA3: "OP_MIN", 0xA4: "OP_MAX", 0xA5: "OP_WITHIN",
    0xA6: "OP_RIPEMD160", 0xA7: "OP_SHA1", 0xA8: "OP_SHA256", 0xA9: "OP_HASH160", 0xAA: "OP_HASH256",
    0xAB: "OP_CODESEPARATOR", 0xAC: "OP_CHECKSIG", 0xAD: "OP_CHECKSIGVERIFY", 0xAE: "OP_CHECKMULTISIG",
    0xAF: "OP_CHECKMULTISIGVERIFY", 0xB1: "OP_CHECKLOCKTIMEVERIFY", 0xB2: "OP_CHECKSEQUENCEVERIFY",
}
for _n in range(1, 17):
    _OPCODES[0x50 + _n] = str(_n)


def script_to_asm(script: bytes) -> str:
    """
    Opcodes by name, small integers as numbers (OP_0 -> ``0``), every data push as hex. A push that runs past
    the end of the script ends the text with ``[error]``.
    """
    script = bytes(script or b"")
    out = []
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if op == 0x00:
            out.append("0")
            continue
        if op <= 0x4E:
            if op <= 0x4B:
                size = op
            elif op == 0x4C:
                if i + 1 > n:
                    out.append("[error]")
                    break
                size = script[i]
                i += 1
            elif op == 0x4D:
                if i + 2 > n:
                    out.append("[error]")
                    break
                size = struct.unpack_from("<H", script, i)[0]
                i += 2
            else:
                if i + 4 > n:
                    out.append("[error]")
                    break
                size = struct.unpack_from("<I", script, i)[0]
                i += 4
            if i + size > n:
                out.append("[error]")
                break
            out.append(script[i:i + size].hex())
            i += size
            continue
        out.append(_OPCODES.get(op, "OP_UNKNOWN"))
    return " ".join(out)


def script_type_name(script: Optional[bytes]) -> str:
    """The Bitcoin-Core ``type`` name of a scriptPubKey (see the module docstring)."""
    s = bytes(script or b"")
    kind = owner_script_kind(s)
    n = len(s)
    if kind == "p2pkh":
        return "pubkeyhash"
    if kind == "p2sh":
        return "scripthash"
    if kind == "p2wpkh":
        return "witness_v0_keyhash"
    if kind == "p2wsh":
        return "witness_v0_scripthash"
    # the node classifies P2PK by shape only (a key that is not on the curve is still "pubkey")
    if (n == 35 and s[0] == 0x21 and s[-1] == 0xAC) or (n == 67 and s[0] == 0x41 and s[-1] == 0xAC):
        return "pubkey"
    if n >= 1 and s[0] == 0x6A:
        return "nulldata"
    return "nonstandard"


def script_address(script: Optional[bytes]) -> Optional[str]:
    """Address of a P2PKH / P2SH / P2WPKH / P2WSH script; None for P2PK (no address, as in Bitcoin Core) and others."""
    s = bytes(script or b"")
    if script_type_name(s) in ("pubkeyhash", "scripthash", "witness_v0_keyhash", "witness_v0_scripthash"):
        return script_to_address(s)
    return None


def legacy_address(script: Optional[bytes]) -> Optional[str]:
    """
    What the ``redeem_address`` / ``refund_address`` fields of a C4/C5 condition show: the address of the script,
    and for a bare P2PK the P2PKH-style address of its key.
    """
    s = bytes(script or b"")
    if owner_script_kind(s):
        return script_to_address(s)
    if script_type_name(s) == "pubkey":          # a P2PK whose key is not a valid point still gets its derived address
        return base58check_encode(P2PKH_VERSION, hash160(s[1:-1]))
    return None


def describe_script(script: Optional[bytes]) -> Dict[str, Any]:
    """``{asm, hex, type, address?}``: the ``scriptPubKey`` object at verbosity 2 (``address`` only when there is one)."""
    s = bytes(script or b"")
    info: Dict[str, Any] = {"asm": script_to_asm(s), "hex": s.hex(), "type": script_type_name(s)}
    address = script_address(s)
    if address:
        info["address"] = address
    return info


def describe_script_sig(script_sig: Optional[bytes]) -> Dict[str, Any]:
    """``{asm, hex}``: the ``scriptSig`` object at verbosity 2."""
    s = bytes(script_sig or b"")
    return {"asm": script_to_asm(s), "hex": s.hex()}


# Where the preimage of a hash-locked spend sits, by the type of the output being spent.
_UNLOCK_LAYOUT = {
    "pubkeyhash": "last push in scriptSig",
    "scripthash": ("second-to-last push in scriptSig (classic P2SH: right before the redeem script); "
                   "P2SH-P2WSH: second-to-last item of the witness (right before the witness script); "
                   "P2SH-P2WPKH: last item of the witness"),
    "witness_v0_keyhash": "last item of the witness",
    "witness_v0_scripthash": "second-to-last item of the witness",
    "pubkey": "last push in scriptSig",
}


def unlock_layout(script: Optional[bytes]) -> Optional[str]:
    """Where the preimage must sit when ``script`` is spent; None for scripts nothing can spend."""
    return _UNLOCK_LAYOUT.get(script_type_name(script))
