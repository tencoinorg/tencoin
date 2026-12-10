"""
PSTT roles that work on the scripts of an input: Signer, Input Finalizer, Transaction
Extractor, plus analysis / decoding helpers.
"""

from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple

from ..constants import (COND_FLAG_FULL, COND_FLAG_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY,
                         COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_TYPE_NAMES)
from ..keys.ec import normalize_low_s, privkey_to_pubkey, sign as ec_sign, verify as ec_verify
from ..keys.pubkey import convert_public_key
from ..transaction.address import script_to_address
from ..transaction.core import Transaction
from ..transaction.signer import SigningError, _key_bytes
from ..utils import hash160
from . import constants as C
from .errors import (PSTTExtractError, PSTTFinalizeError, PSTTRoleError, PSTTSigningError,
                     UnsupportedScriptError)
from .model import PSTT, PSTTInput, format_path
from .scripts import InputPlan, assemble_unlock, plan_input
from .sighash import legacy_sighash, segwit_v0_sighash

__all__ = ["SpendInfo", "SignResult", "spend_info", "input_digest", "sign", "sign_hd", "finalize",
           "finalize_input", "extract", "analyze", "decode", "verify_partial_sigs"]


# ---------------------------------------------------------------------------
# spend info (plain and conditional C1..C5 inputs)
# ---------------------------------------------------------------------------

class SpendInfo(NamedTuple):
    utxo: Any                       # TxOut (possibly conditional)
    owner_script: bytes             # the script whose owner signs this path
    flag: int                       # 0 for standard outputs, else 0xC1..0xC5
    path: Optional[str]             # None | "open" | "redeem" | "refund"
    secret_hash: Optional[bytes]
    needs_preimage: bool
    preimage: Optional[bytes]
    plan: InputPlan


def spend_info(pstt: PSTT, index: int) -> SpendInfo:
    inp = pstt.inputs[index]
    utxo = pstt.input_utxo(index)
    if utxo is None:
        raise PSTTSigningError(f"input {index} has no UTXO (witness_utxo / non_witness_utxo)")
    flag = getattr(utxo, "condition_flag", 0)
    secret_hash = getattr(utxo, "secret_hash", None)
    path: Optional[str] = None
    owner = utxo.script_pubkey
    if flag:
        if flag in (COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK):
            path = "open"
            if inp.spend_path not in (None, "open"):
                raise PSTTSigningError(f"input {index}: {COND_TYPE_NAMES[flag]} has only the 'open' path")
        else:
            path = inp.spend_path or ("redeem" if secret_hash in inp.sha256_preimages else "refund")
            if path == "open":
                raise PSTTSigningError(f"input {index}: {COND_TYPE_NAMES[flag]} has 'redeem' and 'refund' paths")
            if path == "refund":
                owner = utxo.refund_script
    needs_pre = flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) or path == "redeem"
    preimage = inp.sha256_preimages.get(secret_hash) if (needs_pre and secret_hash) else None
    try:
        plan = plan_input(owner, inp.redeem_script, inp.witness_script, conditional=bool(flag))
    except PSTTFinalizeError as exc:
        raise PSTTSigningError(f"input {index}: {exc}") from exc
    except UnsupportedScriptError as exc:
        raise PSTTSigningError(f"input {index}: {exc}") from exc
    return SpendInfo(utxo, owner, flag, path, secret_hash, needs_pre, preimage, plan)


def input_digest(pstt: PSTT, index: int, info: SpendInfo, sighash_type: int,
                 tx: Optional[Transaction] = None) -> bytes:
    tx = tx or pstt.unsigned_tx()
    if info.plan.segwit:
        return segwit_v0_sighash(tx, index, info.plan.script_code, info.utxo.value, sighash_type)
    return legacy_sighash(tx, index, info.plan.script_code, sighash_type)


# ---------------------------------------------------------------------------
# Signer
# ---------------------------------------------------------------------------

class SignResult:
    """Outcome of :func:`sign`."""

    def __init__(self):
        self.signatures_added = 0
        self.signed_inputs: List[int] = []
        self.skipped: Dict[int, str] = {}

    def __bool__(self) -> bool:
        return self.signatures_added > 0

    def __repr__(self) -> str:
        return (f"SignResult(signatures_added={self.signatures_added}, "
                f"signed_inputs={self.signed_inputs}, skipped={self.skipped})")


def _key_pubs(priv: bytes, segwit: bool) -> List[bytes]:
    pubs = [privkey_to_pubkey(priv, compressed=True)]
    if not segwit:
        pubs.append(privkey_to_pubkey(priv, compressed=False))
    return pubs


def _matching_pubs(plan: InputPlan, priv: bytes) -> List[bytes]:
    out = []
    for pub in _key_pubs(priv, plan.segwit):
        if plan.template == "pkh":
            if hash160(pub) == plan.pkh:
                out.append(pub)
        elif plan.template in ("pk", "multisig"):
            if pub in plan.pubkeys:
                out.append(pub)
    return out


def _update_modifiable(pstt: PSTT, sighash_type: int) -> None:
    """BIP-370: a signer clears the modifiable bits its signature protects."""
    if pstt.version != 2:
        return
    if not sighash_type & C.SIGHASH_ANYONECANPAY:
        pstt.tx_modifiable &= ~C.MODIFIABLE_INPUTS
    base = sighash_type & 0x1F
    if base != C.SIGHASH_NONE:
        pstt.tx_modifiable &= ~C.MODIFIABLE_OUTPUTS
    if base == C.SIGHASH_SINGLE:
        pstt.tx_modifiable |= C.MODIFIABLE_HAS_SIGHASH_SINGLE
    pstt.tx_modifiable &= 0xFF


def sign(pstt: PSTT, keys: Iterable[Any] = (), *, sighash_type: Optional[int] = None,
         inputs: Optional[Sequence[int]] = None, finalize_after: bool = False,
         require_non_witness_utxo: bool = False, raise_on_error: bool = False) -> SignResult:
    """
    Signer role. Adds a partial signature for every input one of ``keys`` can sign.

    ``keys``: private keys as bytes, hex or WIF. A key is used only for scripts that contain
    its public key (or whose HASH160 it matches), so passing extra keys is harmless.

    ``sighash_type``: used when an input has no SIGHASH_TYPE field (default SIGHASH_ALL); an
    input that carries one is only signed with that type.

    ``require_non_witness_utxo``: refuse legacy (non-SegWit) inputs that lack the full
    previous transaction. A legacy sighash does not commit to the input amount, so a
    signer that does not check it can be tricked into overpaying the fee.
    """
    priv_keys = [_key_bytes(k) for k in keys]
    result = SignResult()
    tx = pstt.unsigned_tx()
    wanted = set(range(len(pstt.inputs))) if inputs is None else set(inputs)

    for idx, inp in enumerate(pstt.inputs):
        if idx not in wanted or inp.is_finalized:
            continue
        try:
            info = spend_info(pstt, idx)
            plan = info.plan
            if plan.template == "unknown":
                raise PSTTSigningError(f"input {idx}: script is not multisig / P2PKH / P2PK; cannot sign")
            if require_non_witness_utxo and not plan.segwit and inp.non_witness_utxo is None:
                raise PSTTSigningError(f"input {idx}: legacy input without non_witness_utxo")
            st = inp.sighash_type if inp.sighash_type is not None else (
                sighash_type if sighash_type is not None else C.SIGHASH_ALL)
            if inp.sighash_type is not None and sighash_type not in (None, inp.sighash_type):
                raise PSTTSigningError(
                    f"input {idx} requires sighash type {inp.sighash_type}, requested {sighash_type}")
            if st not in C.VALID_SIGHASH_TYPES:
                raise PSTTSigningError(f"input {idx}: unsupported sighash type 0x{st:02x}")
            digest = None
            added = 0
            for priv in priv_keys:
                for pub in _matching_pubs(plan, priv):
                    if pub in inp.partial_sigs:
                        continue
                    if digest is None:
                        digest = input_digest(pstt, idx, info, st, tx)
                    inp.partial_sigs[pub] = ec_sign(priv, digest) + bytes([st])
                    added += 1
                    _update_modifiable(pstt, st)
            if added:
                result.signatures_added += added
                result.signed_inputs.append(idx)
            else:
                result.skipped[idx] = "no matching key" if not inp.partial_sigs else "already signed / no new key"
        except (PSTTSigningError, SigningError) as exc:
            if raise_on_error:
                raise
            result.skipped[idx] = str(exc)
    if finalize_after:
        finalize(pstt)
    return result


def sign_hd(pstt: PSTT, xprv, *, master_fingerprint: Optional[bytes] = None,
            path_prefix=None, **kwargs) -> SignResult:
    """
    Sign with an extended private key, using the BIP-32 derivation fields of the PSTT.

    ``xprv`` is a master ExtendedPrivateKey (or xprv string). For an account-level key pass
    ``master_fingerprint`` and ``path_prefix`` (e.g. ``"m/84'/5353'/0'"``): only derivations
    below that prefix are used.
    """
    from ..keys.bip32 import ExtendedPrivateKey
    from .model import parse_path

    if isinstance(xprv, str):
        xprv = ExtendedPrivateKey.from_xprv(xprv)
    prefix = parse_path(path_prefix) if path_prefix is not None else ()
    fp_expected = bytes(master_fingerprint) if master_fingerprint is not None else xprv.fingerprint()

    derived: List[bytes] = []
    seen = set()
    maps = [i.bip32_derivations for i in pstt.inputs]
    for m in maps:
        for pub, (fp, path) in m.items():
            if fp != fp_expected or tuple(path[:len(prefix)]) != tuple(prefix) or pub in seen:
                continue
            node = xprv
            for index in path[len(prefix):]:
                node = node.child(index)
            if privkey_to_pubkey(node.key, compressed=(len(pub) == 33)) == pub:
                derived.append(node.key)
                seen.add(pub)
    return sign(pstt, derived, **kwargs)


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------

def _verify_sig(pstt: PSTT, idx: int, info: SpendInfo, pub: bytes, sig: bytes, tx: Transaction) -> bool:
    st = sig[-1]
    if st not in C.VALID_SIGHASH_TYPES:
        return False
    digest = input_digest(pstt, idx, info, st, tx)
    return ec_verify(pub, digest, sig[:-1])


def verify_partial_sigs(pstt: PSTT) -> Dict[int, Dict[str, bool]]:
    """Check every partial signature: ``{input_index: {pubkey_hex: valid}}``."""
    tx = pstt.unsigned_tx()
    out: Dict[int, Dict[str, bool]] = {}
    for idx, inp in enumerate(pstt.inputs):
        if not inp.partial_sigs:
            continue
        try:
            info = spend_info(pstt, idx)
        except PSTTSigningError:
            out[idx] = {p.hex(): False for p in inp.partial_sigs}
            continue
        out[idx] = {p.hex(): _verify_sig(pstt, idx, info, p, s, tx) for p, s in inp.partial_sigs.items()}
    return out


# ---------------------------------------------------------------------------
# Finalizer / Extractor
# ---------------------------------------------------------------------------

def _ordered_sigs(plan: InputPlan, inp: PSTTInput) -> List[Tuple[bytes, bytes]]:
    sigs = inp.partial_sigs
    if plan.template == "pkh":
        return [(p, s) for p, s in sigs.items() if hash160(p) == plan.pkh]
    return [(p, sigs[p]) for p in plan.pubkeys if p in sigs]


def finalize_input(pstt: PSTT, index: int, *, verify: bool = True, tx: Optional[Transaction] = None) -> bool:
    """
    Build the final scriptSig / witness of one input. Returns False (nothing changed) when it
    is not complete yet; raises PSTTFinalizeError for data that can never work (bad signature,
    wrong preimage, unsupported script).
    """
    inp = pstt.inputs[index]
    if inp.is_finalized:
        return True
    try:
        info = spend_info(pstt, index)
    except PSTTSigningError:
        return False
    plan = info.plan
    if plan.template == "unknown":
        raise UnsupportedScriptError(f"input {index}: script is not multisig / P2PKH / P2PK; cannot finalize")
    if info.needs_preimage and info.preimage is None:
        return False

    candidates = _ordered_sigs(plan, inp)
    tx = tx or pstt.unsigned_tx()
    valid: List[Tuple[bytes, bytes]] = []
    for pub, sig in candidates:
        if plan.segwit and len(pub) != 33:
            raise PSTTFinalizeError(f"input {index}: SegWit inputs need compressed public keys")
        if verify and not _verify_sig(pstt, index, info, pub, sig, tx):
            raise PSTTFinalizeError(f"input {index}: invalid signature for public key {pub.hex()}")
        # a high-S signature is valid but non-standard: normalise (r, N-s) before it reaches the node
        valid.append((pub, normalize_low_s(sig[:-1]) + sig[-1:]))
    if len(valid) < plan.required:
        return False

    script_sig, witness = assemble_unlock(plan, valid[:plan.required], info.preimage)
    inp.final_script_sig = script_sig or None
    inp.final_script_witness = witness or None
    # BIP-174: a finalized input keeps only its UTXO, final fields, and unknown / proprietary data
    inp.partial_sigs = {}
    inp.sighash_type = None
    inp.redeem_script = inp.witness_script = None
    inp.bip32_derivations = {}
    inp.ripemd160_preimages, inp.sha256_preimages = {}, {}
    inp.hash160_preimages, inp.hash256_preimages = {}, {}
    return True


def finalize(pstt: PSTT, index: Optional[int] = None, *, verify: bool = True) -> bool:
    """Finalizer role. Finalize one input (``index``) or all of them; True when everything is final."""
    tx = pstt.unsigned_tx()
    targets = range(len(pstt.inputs)) if index is None else [index]
    ok = True
    for n in targets:
        ok &= finalize_input(pstt, n, verify=verify, tx=tx)
    return bool(ok) if index is not None else all(i.is_finalized for i in pstt.inputs)


def extract(pstt: PSTT, *, allow_negative_fee: bool = False) -> Transaction:
    """Transaction Extractor role: the fully signed transaction (every input must be final)."""
    missing = [n for n, i in enumerate(pstt.inputs) if not i.is_finalized]
    if missing:
        raise PSTTExtractError(f"inputs not finalized: {missing}")
    if not pstt.inputs:
        raise PSTTExtractError("PSTT has no inputs")
    fee = pstt.fee()
    if fee is not None and fee < 0 and not allow_negative_fee:
        raise PSTTExtractError(f"outputs exceed inputs by {-fee} Tenos")
    tx = pstt.unsigned_tx()
    for txin, inp in zip(tx.vin, pstt.inputs):
        txin.script_sig = inp.final_script_sig or b""
        txin.witness = list(inp.final_script_witness or [])
    tx.has_witness = any(t.witness for t in tx.vin)
    return tx


# ---------------------------------------------------------------------------
# analysis / decode
# ---------------------------------------------------------------------------

_DUMMY_SIG = b"\x00" * 72 + b"\x01"
_DUMMY_PUB = b"\x02" + b"\x00" * 32


def _estimate_vsize(pstt: PSTT) -> Optional[int]:
    tx = pstt.unsigned_tx()
    for idx, (txin, inp) in enumerate(zip(tx.vin, pstt.inputs)):
        if inp.is_finalized:
            txin.script_sig = inp.final_script_sig or b""
            txin.witness = list(inp.final_script_witness or [])
            continue
        try:
            info = spend_info(pstt, idx)
            plan = info.plan
            if plan.template == "multisig":
                sigs = [(_DUMMY_PUB, _DUMMY_SIG)] * plan.required
            else:
                sigs = [(_DUMMY_PUB, _DUMMY_SIG)]
            pre = info.preimage if info.preimage is not None else (b"\x00" * 32 if info.needs_preimage else None)
            txin.script_sig, txin.witness = assemble_unlock(plan, sigs, pre)
        except (PSTTSigningError, UnsupportedScriptError):
            return None
    tx.has_witness = any(t.witness for t in tx.vin)
    return tx.calculate_vsize()


def analyze(pstt: PSTT) -> Dict[str, Any]:
    """Like Core ``analyzepsbt``: what each input still needs, the next role, fee and size."""
    tx = pstt.unsigned_tx()
    inputs: List[Dict[str, Any]] = []
    warnings: List[str] = []
    order = ["updater", "signer", "finalizer", "extractor"]
    overall = 3
    for idx, inp in enumerate(pstt.inputs):
        entry: Dict[str, Any] = {"index": idx, "has_utxo": pstt.input_utxo(idx) is not None,
                                 "is_final": inp.is_finalized}
        if inp.is_finalized:
            entry["next"] = "extractor"
            inputs.append(entry)
            continue
        if not entry["has_utxo"]:
            entry["next"] = "updater"
            entry["missing"] = {"utxo": True}
            overall = min(overall, 0)
            inputs.append(entry)
            continue
        try:
            info = spend_info(pstt, idx)
        except PSTTSigningError as exc:
            entry["next"] = "updater"
            entry["missing"] = {"reason": str(exc)}
            overall = min(overall, 0)
            inputs.append(entry)
            continue
        plan = info.plan
        entry["layout"] = plan.layout
        if info.flag:
            entry["conditional"] = {"type": COND_TYPE_NAMES[info.flag], "path": info.path}
        if not plan.segwit and inp.non_witness_utxo is None:
            warnings.append(f"input {idx}: legacy input without non_witness_utxo (amount is not committed by the signature)")
        have = _ordered_sigs(plan, inp)
        missing: Dict[str, Any] = {}
        if plan.template == "unknown":
            entry["next"] = "updater"
            missing["reason"] = "unsupported script"
            overall = min(overall, 0)
        else:
            need = plan.required - len(have)
            if info.needs_preimage and info.preimage is None:
                missing["preimage"] = info.secret_hash.hex()
            if need > 0:
                missing["signatures"] = need
                if plan.template in ("pk", "multisig"):
                    missing["pubkeys"] = [p.hex() for p in plan.pubkeys if p not in inp.partial_sigs]
                entry["next"] = "signer"
                overall = min(overall, 1)
            elif "preimage" in missing:
                entry["next"] = "updater"
                overall = min(overall, 0)
            else:
                entry["next"] = "finalizer"
                overall = min(overall, 2)
        entry["has_signatures"] = len(have)
        if missing:
            entry["missing"] = missing
        inputs.append(entry)

    fee = pstt.fee()
    vsize = _estimate_vsize(pstt)
    result: Dict[str, Any] = {"inputs": inputs, "next": order[overall] if pstt.inputs else "updater"}
    if fee is not None:
        result["fee"] = fee
    if vsize:
        result["estimated_vsize"] = vsize
        if fee is not None:
            result["estimated_feerate_tenos_per_vbyte"] = round(fee / vsize, 3)
    if warnings:
        result["warnings"] = warnings
    return result


def _describe_txout(out) -> Dict[str, Any]:
    d: Dict[str, Any] = {"value": out.value, "script_pubkey": out.script_pubkey.hex(),
                         "address": script_to_address(out.script_pubkey)}
    flag = getattr(out, "condition_flag", 0)
    if flag:
        d["conditional"] = {"flag": f"0x{flag:02x}", "type": COND_TYPE_NAMES[flag]}
        for name in ("time_mode", "lock_time", "expiry_time"):
            if getattr(out, name, None) is not None:
                d["conditional"][name] = getattr(out, name)
        if out.secret_hash is not None:
            d["conditional"]["secret_hash"] = out.secret_hash.hex()
        if out.refund_script is not None:
            d["conditional"]["refund_script"] = out.refund_script.hex()
    return d


def decode(pstt: PSTT) -> Dict[str, Any]:
    """Like Core ``decodepsbt``: a JSON-friendly description of the whole PSTT."""
    tx = pstt.unsigned_tx()
    d: Dict[str, Any] = {
        "pstt_version": pstt.version,
        "tx": {
            "txid": tx.txid(), "version": tx.version, "locktime": tx.locktime,
            "vin": [{"txid": t.prev_txid, "vout": t.vout, "sequence": t.sequence} for t in tx.vin],
            "vout": [dict(n=n, **_describe_txout(o)) for n, o in enumerate(tx.vout)],
        },
        "global_xpubs": [{"xpub": k.hex(), "master_fingerprint": fp.hex(), "path": format_path(p)}
                         for k, (fp, p) in pstt.xpubs.items()],
        "tx_modifiable": pstt.tx_modifiable,
        "inputs": [], "outputs": [],
    }
    for idx, i in enumerate(pstt.inputs):
        e: Dict[str, Any] = {}
        if i.non_witness_utxo is not None:
            e["non_witness_utxo"] = {"txid": i.non_witness_tx.txid()}
        if i.witness_utxo is not None:
            e["witness_utxo"] = _describe_txout(i.witness_utxo)
        if i.partial_sigs:
            e["partial_signatures"] = {p.hex(): s.hex() for p, s in i.partial_sigs.items()}
        if i.sighash_type is not None:
            e["sighash"] = i.sighash_type
        if i.redeem_script is not None:
            e["redeem_script"] = i.redeem_script.hex()
        if i.witness_script is not None:
            e["witness_script"] = i.witness_script.hex()
        if i.bip32_derivations:
            e["bip32_derivs"] = [{"pubkey": p.hex(), "master_fingerprint": fp.hex(), "path": format_path(pa)}
                                 for p, (fp, pa) in i.bip32_derivations.items()]
        if i.final_script_sig is not None:
            e["final_scriptsig"] = i.final_script_sig.hex()
        if i.final_script_witness is not None:
            e["final_scriptwitness"] = [w.hex() for w in i.final_script_witness]
        if i.sha256_preimages:
            e["sha256_preimages"] = {h.hex(): "<hidden>" for h in i.sha256_preimages}   # never print a secret
        if i.spend_path:
            e["tencoin_spend_path"] = i.spend_path
        if i.unknown or i.proprietary:
            e["unknown_fields"] = len(i.unknown) + len(i.proprietary)
        d["inputs"].append(e)
    for o in pstt.outputs:
        e = {}
        if o.redeem_script is not None:
            e["redeem_script"] = o.redeem_script.hex()
        if o.witness_script is not None:
            e["witness_script"] = o.witness_script.hex()
        if o.bip32_derivations:
            e["bip32_derivs"] = [{"pubkey": p.hex(), "master_fingerprint": fp.hex(), "path": format_path(pa)}
                                 for p, (fp, pa) in o.bip32_derivations.items()]
        d["outputs"].append(e)
    fee = pstt.fee()
    if fee is not None:
        d["fee"] = fee
    return d
