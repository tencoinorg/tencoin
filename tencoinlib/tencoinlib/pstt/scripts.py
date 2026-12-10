"""
Input planning: which scripts an input needs, what it signs, and how its final
scriptSig / witness is assembled.

Supported owner scripts (as plain outputs, and as the owner of C1..C5 conditional outputs):

    P2PKH, P2PK, P2WPKH, P2SH, P2WSH
    P2SH inner : multisig, P2PKH, P2PK, P2WPKH (BIP-49), P2WSH (nested, plain outputs only)
    P2WSH inner: multisig, P2PKH, P2PK

For C2..C5 the HASHLOCK preimage sits right before the script, exactly like
``transaction/conditional.py``.
"""

from typing import List, NamedTuple, Optional, Tuple

from ..keys.pubkey import is_compressed
from ..transaction.script import owner_script_kind
from ..transaction.signer import _parse_multisig_script, _push_data, SigningError
from ..utils import hash160, sha256
from .errors import PSTTFinalizeError, UnsupportedScriptError


class InputPlan(NamedTuple):
    layout: str                   # e.g. "p2wpkh", "p2sh-multisig", "p2wsh-p2pkh", "p2sh-p2wsh-multisig"
    segwit: bool
    template: str                 # "pkh" | "pk" | "multisig" | "unknown"
    script_code: bytes            # what the signature commits to
    pkh: Optional[bytes]          # template "pkh": HASH160 of the signing key
    pubkeys: List[bytes]          # templates "pk" / "multisig": allowed keys, script order
    required: int                 # signatures needed
    redeem_script: Optional[bytes]    # revealed in scriptSig (P2SH)
    witness_script: Optional[bytes]   # last witness item (P2WSH)

    @property
    def is_p2sh(self) -> bool:
        return self.redeem_script is not None

    @property
    def is_wsh(self) -> bool:
        return self.witness_script is not None


def p2pkh_script(h160: bytes) -> bytes:
    return b"\x76\xa9\x14" + h160 + b"\x88\xac"


def _template(script: bytes):
    """(template, pkh, pubkeys, required) of a redeem / witness script."""
    s = bytes(script)
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return "pkh", s[3:23], [], 1
    if (len(s) == 35 and s[0] == 0x21 or len(s) == 67 and s[0] == 0x41) and s[-1] == 0xAC:
        try:
            is_compressed(s[1:-1])
            return "pk", None, [s[1:-1]], 1
        except ValueError:
            return "unknown", None, [], 0
    try:
        m, keys = _parse_multisig_script(s)
        return "multisig", None, keys, m
    except SigningError:
        return "unknown", None, [], 0


def plan_input(owner_script: bytes, redeem_script: Optional[bytes] = None,
               witness_script: Optional[bytes] = None, *, conditional: bool = False) -> InputPlan:
    """Work out how to sign / finalize an input whose (owner) script is ``owner_script``."""
    owner = bytes(owner_script)
    kind = owner_script_kind(owner)
    if kind is None:
        raise UnsupportedScriptError("script is not a spendable owner type (P2PKH/P2PK/P2SH/P2WPKH/P2WSH)")

    if kind == "p2wpkh":
        return InputPlan("p2wpkh", True, "pkh", p2pkh_script(owner[2:]), owner[2:], [], 1, None, None)
    if kind == "p2pkh":
        return InputPlan("p2pkh", False, "pkh", owner, owner[3:23], [], 1, None, None)
    if kind == "p2pk":
        return InputPlan("p2pk", False, "pk", owner, None, [owner[1:-1]], 1, None, None)

    if kind == "p2wsh":
        if not witness_script:
            raise PSTTFinalizeError("P2WSH input needs its witness_script")
        if sha256(witness_script) != owner[2:]:
            raise PSTTFinalizeError("witness_script does not hash to the P2WSH program")
        tpl, pkh, keys, m = _template(witness_script)
        return InputPlan(f"p2wsh-{_tname(tpl)}", True, tpl, bytes(witness_script), pkh, keys, m,
                         None, bytes(witness_script))

    # P2SH
    if not redeem_script:
        raise PSTTFinalizeError("P2SH input needs its redeem_script")
    redeem = bytes(redeem_script)
    if hash160(redeem) != owner[2:22]:
        raise PSTTFinalizeError("redeem_script does not hash to the P2SH script")
    if len(redeem) == 22 and redeem[:2] == b"\x00\x14":                      # P2SH-P2WPKH
        return InputPlan("p2sh-p2wpkh", True, "pkh", p2pkh_script(redeem[2:]), redeem[2:], [], 1,
                         redeem, None)
    if len(redeem) == 34 and redeem[:2] == b"\x00\x20":                      # P2SH-P2WSH
        if conditional:
            raise UnsupportedScriptError("nested P2SH-P2WSH owners of conditional outputs are not supported")
        if not witness_script:
            raise PSTTFinalizeError("P2SH-P2WSH input needs its witness_script")
        if sha256(witness_script) != redeem[2:]:
            raise PSTTFinalizeError("witness_script does not hash to the P2SH-P2WSH program")
        tpl, pkh, keys, m = _template(witness_script)
        return InputPlan(f"p2sh-p2wsh-{_tname(tpl)}", True, tpl, bytes(witness_script), pkh, keys, m,
                         redeem, bytes(witness_script))
    tpl, pkh, keys, m = _template(redeem)
    return InputPlan(f"p2sh-{_tname(tpl)}", False, tpl, redeem, pkh, keys, m, redeem, None)


def _tname(tpl: str) -> str:
    return {"pkh": "p2pkh", "pk": "p2pk", "multisig": "multisig", "unknown": "script"}[tpl]


def assemble_unlock(plan: InputPlan, ordered_sigs: List[Tuple[bytes, bytes]],
                    preimage: Optional[bytes] = None) -> Tuple[bytes, List[bytes]]:
    """
    Final (script_sig, witness) from signatures in script order.

    ``ordered_sigs`` is a list of (pubkey, sig+sighash byte). ``preimage`` (C2..C5 REDEEM /
    OPEN) goes right before the script, like the node expects.
    """
    if plan.template == "unknown":
        raise UnsupportedScriptError(
            "this script is not multisig / P2PKH / P2PK: the library can sign but not finalize it")
    pre = [bytes(preimage)] if preimage is not None else []

    if plan.template == "multisig":
        items = [b""] + [s for _, s in ordered_sigs]
    elif plan.template == "pkh":
        pub, sig = ordered_sigs[0]
        items = [sig, pub]
    else:  # pk
        items = [ordered_sigs[0][1]]
    items += pre

    if plan.segwit:
        witness = items + ([plan.witness_script] if plan.is_wsh else [])
        script_sig = _push_data(plan.redeem_script) if plan.is_p2sh else b""
        return script_sig, witness

    script_sig = b"".join(_push_data(i) for i in items)
    if plan.is_p2sh:
        script_sig += _push_data(plan.redeem_script)
    return script_sig, []
