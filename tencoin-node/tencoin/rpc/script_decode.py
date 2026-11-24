"""
Script decoding for the RPC layer, in the shape the reference node uses for `scriptPubKey` / `scriptSig`
objects at verbosity 2:

    {"asm": "...", "hex": "...", "type": "pubkeyhash", "address": "T..."}

Read-only helpers: nothing here takes part in consensus. (Where the display has to agree with consensus --
the C4 spend path, where a preimage sits -- tx_format calls the consensus functions themselves.)

Script types (`type`), as in Bitcoin Core:
    pubkeyhash             P2PKH    OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    scripthash             P2SH     OP_HASH160 <20> OP_EQUAL
    witness_v0_keyhash     P2WPKH   0 <20>
    witness_v0_scripthash  P2WSH    0 <32>
    pubkey                 P2PK     <33|65> OP_CHECKSIG                  (no `address`: Core gives none either)
    nulldata               OP_RETURN ...
    nonstandard            anything else
"""

import struct
from typing import Any, Dict, Optional

from ..utils.addresses import bech32_encode, convert_bits
from ..utils.constants import HRP
from ..transaction.script import extract_address_from_script

OP_RETURN = 0x6A

_OPCODES = {
    0x4F: "-1",                          # OP_1NEGATE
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
for _n in range(1, 17):                  # OP_1 .. OP_16 are written as their number, like the reference node
    _OPCODES[0x50 + _n] = str(_n)


def script_to_asm(script: bytes) -> str:
    """
    Human-readable script: opcodes by name, small integers as numbers (OP_0 -> 0), every data push as hex
    (always hex -- even a 1-4 byte push such as a short preimage -- so it stays readable). A push that runs
    past the end of the script ends the text with [error].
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


def script_type(spk: Optional[bytes]) -> str:
    """The Bitcoin-Core `type` name of a scriptPubKey."""
    s = bytes(spk or b"")
    n = len(s)
    if n == 25 and s[0] == 0x76 and s[1] == 0xA9 and s[2] == 0x14 and s[23] == 0x88 and s[24] == 0xAC:
        return "pubkeyhash"
    if n == 23 and s[0] == 0xA9 and s[1] == 0x14 and s[22] == 0x87:
        return "scripthash"
    if n == 22 and s[0] == 0x00 and s[1] == 0x14:
        return "witness_v0_keyhash"
    if n == 34 and s[0] == 0x00 and s[1] == 0x20:
        return "witness_v0_scripthash"
    if (n == 35 and s[0] == 0x21 and s[-1] == 0xAC) or (n == 67 and s[0] == 0x41 and s[-1] == 0xAC):
        return "pubkey"
    if n >= 1 and s[0] == OP_RETURN:
        return "nulldata"
    return "nonstandard"


def script_address(spk: Optional[bytes]) -> Optional[str]:
    """
    The address of a scriptPubKey, or None. P2PKH / P2SH / P2WPKH as everywhere else; P2WSH (a 32-byte
    witness program) gets its own bech32 address, which the older helper could not produce. A bare P2PK
    output has no address (as in the reference node).
    """
    s = bytes(spk or b"")
    kind = script_type(s)
    if kind in ("pubkeyhash", "scripthash", "witness_v0_keyhash"):
        return extract_address_from_script(s)
    if kind == "witness_v0_scripthash":
        data = convert_bits(list(s[2:]), 8, 5)
        return bech32_encode(HRP, [0] + data) if data is not None else None
    return None


def legacy_address(spk: Optional[bytes]) -> Optional[str]:
    """
    What the `redeem_address` / `refund_address` fields of a C4 condition have always shown (a bare P2PK
    gives a derived P2PKH address there), plus the P2WSH address those fields used to lack (null).
    """
    s = bytes(spk or b"")
    return extract_address_from_script(s) or script_address(s)


def describe_script(spk: Optional[bytes]) -> Dict[str, Any]:
    """{asm, hex, type, address?} -- the verbosity-2 `scriptPubKey` object ("address" only when there is one)."""
    s = bytes(spk or b"")
    info: Dict[str, Any] = {"asm": script_to_asm(s), "hex": s.hex(), "type": script_type(s)}
    address = script_address(s)
    if address:
        info["address"] = address
    return info


def describe_script_sig(script_sig: Optional[bytes]) -> Dict[str, Any]:
    """{asm, hex} -- the verbosity-2 `scriptSig` object."""
    s = bytes(script_sig or b"")
    return {"asm": script_to_asm(s), "hex": s.hex()}


# Where the preimage of a hash-locked spend sits, by the type of the output being spent. This is a description of
# what blockchain.validation._find_hashlock_preimage / _extract_c4_redeem_candidate do (they decide by the shape of
# the spent scriptPubKey), not a second rule.
_UNLOCK_LAYOUT = {
    "pubkeyhash": "last push in scriptSig",
    # A P2SH output is spent in one of three ways, told apart by the scriptSig the spender provides (the output
    # itself cannot say): classic P2SH (preimage right before the redeem script), P2SH-P2WSH (scriptSig is the one
    # push 0 <32-byte program>; preimage right before the witness script) and P2SH-P2WPKH (scriptSig is the one
    # push 0 <20-byte hash>; preimage is the last witness item).
    "scripthash": ("second-to-last push in scriptSig (classic P2SH: right before the redeem script); "
                   "P2SH-P2WSH: second-to-last item of the witness (right before the witness script); "
                   "P2SH-P2WPKH: last item of the witness"),
    "witness_v0_keyhash": "last item of the witness",
    "witness_v0_scripthash": "second-to-last item of the witness",
    "pubkey": "last push in scriptSig",
}


def unlock_layout(spk: Optional[bytes]) -> Optional[str]:
    """Where the preimage must sit when `spk` is spent; None for scripts nothing can spend / unknown scripts."""
    return _UNLOCK_LAYOUT.get(script_type(spk))
