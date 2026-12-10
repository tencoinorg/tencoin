"""
PSTT data model, (de)serialization (BIP-174 v0 and BIP-370 v2) and the Creator /
Constructor / Combiner / Joiner roles.

Internally every PSTT is held in the BIP-370 shape (each input has prev_txid / vout /
sequence, each output has amount / script); ``version`` only selects how it is written.
"""

import base64
import secrets
import struct
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from ..constants import HASHLOCK_MAX_PREIMAGE, HASHLOCK_MIN_PREIMAGE
from ..keys.pubkey import is_compressed
from ..transaction.address import address_to_script
from ..transaction.core import Transaction, TxIn, TxOut, _parse_output, parse_transaction
from ..utils import hash160, ripemd160, sha256, sha256d
from . import constants as C
from .errors import PSTTCombineError, PSTTFormatError, PSTTRoleError
from .wire import (Reader, make_key, make_proprietary_key, read_map, split_key,
                   split_proprietary, write_compact, write_map)

Path = Tuple[int, ...]
HARDENED = 0x80000000

__all__ = ["PSTT", "PSTTInput", "PSTTOutput", "parse_path", "format_path"]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def parse_path(path: Union[str, Sequence[int]]) -> Path:
    """``"m/84'/5353'/0'/0/0"`` (or ``84h``) or a list of indices -> tuple of indices."""
    if not isinstance(path, str):
        return tuple(int(i) for i in path)
    p = path.strip()
    if p in ("", "m", "M"):
        return ()
    parts = p.split("/")
    if parts[0] in ("m", "M"):
        parts = parts[1:]
    out = []
    for part in parts:
        if not part:
            raise ValueError(f"invalid derivation path {path!r}")
        hard = part[-1] in ("'", "h", "H")
        n = int(part[:-1] if hard else part)
        if not 0 <= n < HARDENED:
            raise ValueError(f"invalid derivation index in {path!r}")
        out.append(n + HARDENED if hard else n)
    return tuple(out)


def format_path(path: Sequence[int]) -> str:
    return "m" + "".join(f"/{i - HARDENED}'" if i >= HARDENED else f"/{i}" for i in path)


def _ser_derivation(fingerprint: bytes, path: Path) -> bytes:
    return bytes(fingerprint) + b"".join(struct.pack("<I", i) for i in path)


def _parse_derivation(value: bytes) -> Tuple[bytes, Path]:
    if len(value) < 4 or len(value) % 4:
        raise PSTTFormatError("BIP32 derivation value must be 4 + 4*n bytes")
    return value[:4], tuple(struct.unpack_from("<I", value, 4 + 4 * i)[0] for i in range((len(value) - 4) // 4))


def _check_pubkey(pub: bytes, what: str) -> bytes:
    try:
        is_compressed(pub)
    except ValueError as exc:
        raise PSTTFormatError(f"{what}: invalid public key ({exc})") from exc
    return bytes(pub)


def _check_sig(sig: bytes) -> bytes:
    """Strict-DER ECDSA signature followed by a sighash byte."""
    from ecdsa.util import sigdecode_der, sigencode_der
    from ..keys.ec import N
    if len(sig) < 9 or len(sig) > 73:
        raise PSTTFormatError("partial signature has an invalid length")
    der = sig[:-1]
    try:
        r, s = sigdecode_der(der, N)
        if not (0 < r < N and 0 < s < N) or sigencode_der(r, s, N) != der:
            raise ValueError("non-canonical DER")
    except Exception as exc:
        raise PSTTFormatError(f"partial signature is not strict DER: {exc}") from exc
    return bytes(sig)


def _parse_exact_txout(value: bytes) -> TxOut:
    try:
        out, end = _parse_output(value, 0)
    except ValueError as exc:
        raise PSTTFormatError(f"invalid output: {exc}") from exc
    if end != len(value):
        raise PSTTFormatError("trailing bytes after output")
    return out


def _parse_witness(value: bytes) -> List[bytes]:
    r = Reader(value)
    items = [r.read(r.read_compact()) for _ in range(r.read_compact())]
    if not r.eof():
        raise PSTTFormatError("trailing bytes after witness stack")
    return items


def _ser_witness(items: Sequence[bytes]) -> bytes:
    return write_compact(len(items)) + b"".join(write_compact(len(i)) + bytes(i) for i in items)


def _u32(value: bytes, what: str) -> int:
    if len(value) != 4:
        raise PSTTFormatError(f"{what} must be 4 bytes")
    return struct.unpack("<I", value)[0]


def _as_tx(obj) -> Transaction:
    if isinstance(obj, Transaction):
        return obj
    if isinstance(obj, (bytes, bytearray)):
        return parse_transaction(bytes(obj).hex())
    return parse_transaction(obj)


def _tx_bytes(obj) -> bytes:
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)
    if isinstance(obj, Transaction):
        return obj.serialize(include_witness=True)
    return bytes.fromhex(obj)


_HASH_CHECK = {
    C.IN_RIPEMD160: (20, ripemd160, "ripemd160_preimages"),
    C.IN_SHA256: (32, sha256, "sha256_preimages"),
    C.IN_HASH160: (20, hash160, "hash160_preimages"),
    C.IN_HASH256: (32, sha256d, "hash256_preimages"),
}


# ---------------------------------------------------------------------------
# PSTTInput
# ---------------------------------------------------------------------------

class PSTTInput:
    """One input map (BIP-174 / BIP-370 per-input fields)."""

    def __init__(self, prev_txid: Optional[str] = None, prev_vout: Optional[int] = None,
                 sequence: int = 0xFFFFFFFF):
        self.prev_txid = prev_txid
        self.prev_vout = prev_vout
        self.sequence = sequence
        self.required_time_locktime: Optional[int] = None
        self.required_height_locktime: Optional[int] = None

        self.non_witness_utxo: Optional[bytes] = None     # raw previous transaction
        self.witness_utxo: Optional[TxOut] = None         # TxOut or conditional TxOut (C1..C5)
        self.partial_sigs: Dict[bytes, bytes] = {}
        self.sighash_type: Optional[int] = None
        self.redeem_script: Optional[bytes] = None
        self.witness_script: Optional[bytes] = None
        self.bip32_derivations: Dict[bytes, Tuple[bytes, Path]] = {}
        self.final_script_sig: Optional[bytes] = None
        self.final_script_witness: Optional[List[bytes]] = None
        self.por_commitment: Optional[bytes] = None
        self.ripemd160_preimages: Dict[bytes, bytes] = {}
        self.sha256_preimages: Dict[bytes, bytes] = {}    # also the C2..C5 HASHLOCK preimage
        self.hash160_preimages: Dict[bytes, bytes] = {}
        self.hash256_preimages: Dict[bytes, bytes] = {}
        self.proprietary: Dict[Tuple[bytes, int, bytes], bytes] = {}
        self.unknown: Dict[bytes, bytes] = {}

    # -- convenience --------------------------------------------------------
    @property
    def is_finalized(self) -> bool:
        return self.final_script_sig is not None or self.final_script_witness is not None

    @property
    def non_witness_tx(self) -> Optional[Transaction]:
        return parse_transaction(self.non_witness_utxo.hex()) if self.non_witness_utxo is not None else None

    @property
    def spend_path(self) -> Optional[str]:
        """Tencoin extension: ``"open"`` / ``"redeem"`` / ``"refund"`` for C1..C5 inputs."""
        v = self.proprietary.get((C.TENCOIN_PROPRIETARY_PREFIX, C.PROP_IN_SPEND_PATH, b""))
        return C.SPEND_PATH_NAMES.get(v[0]) if v else None

    @spend_path.setter
    def spend_path(self, path: Optional[str]) -> None:
        k = (C.TENCOIN_PROPRIETARY_PREFIX, C.PROP_IN_SPEND_PATH, b"")
        if path is None:
            self.proprietary.pop(k, None)
        elif path in C.SPEND_PATH_CODES:
            self.proprietary[k] = bytes([C.SPEND_PATH_CODES[path]])
        else:
            raise ValueError("spend_path must be 'open', 'redeem', 'refund' or None")

    def set_non_witness_utxo(self, tx) -> "PSTTInput":
        raw = _tx_bytes(tx)
        self.non_witness_utxo = raw
        return self

    def add_bip32_derivation(self, pubkey: bytes, fingerprint: bytes, path) -> "PSTTInput":
        self.bip32_derivations[_check_pubkey(pubkey, "bip32 derivation")] = (bytes(fingerprint), parse_path(path))
        return self

    def add_preimage(self, preimage: bytes, kind: str = "sha256") -> bytes:
        """Store a hash preimage (``sha256`` is the one C2..C5 HASHLOCK outputs use). Returns the hash."""
        for t, (_, fn, attr) in _HASH_CHECK.items():
            if attr == f"{kind}_preimages":
                getattr(self, attr)[fn(bytes(preimage))] = bytes(preimage)
                return fn(bytes(preimage))
        raise ValueError("kind must be ripemd160, sha256, hash160 or hash256")

    def copy(self) -> "PSTTInput":
        new = PSTTInput.__new__(PSTTInput)
        for k, v in self.__dict__.items():
            new.__dict__[k] = (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
        return new

    @classmethod
    def from_dict(cls, spec: Mapping[str, Any]) -> "PSTTInput":
        """
        Build from a dict: ``txid``, ``vout``, optional ``sequence``, ``utxo`` (a TxOut or
        ``{"value", "script_pubkey"}``), ``prev_tx`` (hex / bytes / Transaction),
        ``redeem_script``, ``witness_script``, ``sighash_type``, ``spend_path``,
        ``preimage`` (bytes), ``bip32`` ({pubkey: (fingerprint, path)}).
        """
        i = cls(spec["txid"], int(spec["vout"]), int(spec.get("sequence", 0xFFFFFFFF)))
        utxo = spec.get("utxo")
        if utxo is not None:
            i.witness_utxo = utxo if isinstance(utxo, TxOut) else TxOut(int(utxo["value"]), bytes(utxo["script_pubkey"]))
        elif "value" in spec and "script_pubkey" in spec:
            i.witness_utxo = TxOut(int(spec["value"]), bytes(spec["script_pubkey"]))
        if spec.get("prev_tx") is not None:
            i.set_non_witness_utxo(spec["prev_tx"])
        i.redeem_script = bytes(spec["redeem_script"]) if spec.get("redeem_script") else None
        i.witness_script = bytes(spec["witness_script"]) if spec.get("witness_script") else None
        i.sighash_type = spec.get("sighash_type")
        if spec.get("spend_path"):
            i.spend_path = spec["spend_path"]
        if spec.get("preimage") is not None:
            i.add_preimage(spec["preimage"])
        for pub, (fp, path) in (spec.get("bip32") or {}).items():
            i.add_bip32_derivation(pub, fp, path)
        return i

    # -- serialization ------------------------------------------------------
    def _pairs(self, version: int) -> List[Tuple[bytes, bytes]]:
        p: List[Tuple[bytes, bytes]] = []
        if self.non_witness_utxo is not None:
            p.append((make_key(C.IN_NON_WITNESS_UTXO), self.non_witness_utxo))
        if self.witness_utxo is not None:
            p.append((make_key(C.IN_WITNESS_UTXO), self.witness_utxo.serialize()))
        for pub, sig in self.partial_sigs.items():
            p.append((make_key(C.IN_PARTIAL_SIG, pub), sig))
        if self.sighash_type is not None:
            p.append((make_key(C.IN_SIGHASH_TYPE), struct.pack("<I", self.sighash_type)))
        if self.redeem_script is not None:
            p.append((make_key(C.IN_REDEEM_SCRIPT), self.redeem_script))
        if self.witness_script is not None:
            p.append((make_key(C.IN_WITNESS_SCRIPT), self.witness_script))
        for pub, (fp, path) in self.bip32_derivations.items():
            p.append((make_key(C.IN_BIP32_DERIVATION, pub), _ser_derivation(fp, path)))
        if self.final_script_sig is not None:
            p.append((make_key(C.IN_FINAL_SCRIPTSIG), self.final_script_sig))
        if self.final_script_witness is not None:
            p.append((make_key(C.IN_FINAL_SCRIPTWITNESS), _ser_witness(self.final_script_witness)))
        if self.por_commitment is not None:
            p.append((make_key(C.IN_POR_COMMITMENT), self.por_commitment))
        for t, (_, _, attr) in _HASH_CHECK.items():
            for h, pre in getattr(self, attr).items():
                p.append((make_key(t, h), pre))
        if version >= 2:
            p.append((make_key(C.IN_PREVIOUS_TXID), bytes.fromhex(self.prev_txid)[::-1]))
            p.append((make_key(C.IN_OUTPUT_INDEX), struct.pack("<I", self.prev_vout)))
            if self.sequence != 0xFFFFFFFF:
                p.append((make_key(C.IN_SEQUENCE), struct.pack("<I", self.sequence)))
            if self.required_time_locktime is not None:
                p.append((make_key(C.IN_REQUIRED_TIME_LOCKTIME), struct.pack("<I", self.required_time_locktime)))
            if self.required_height_locktime is not None:
                p.append((make_key(C.IN_REQUIRED_HEIGHT_LOCKTIME), struct.pack("<I", self.required_height_locktime)))
        for (prefix, sub, kd), v in self.proprietary.items():
            p.append((make_proprietary_key(prefix, sub, kd), v))
        for k, v in self.unknown.items():
            p.append((k, v))
        return p

    @classmethod
    def _parse(cls, pairs: List[Tuple[bytes, bytes]], version: int) -> "PSTTInput":
        i = cls()
        v2_types = (C.IN_PREVIOUS_TXID, C.IN_OUTPUT_INDEX, C.IN_SEQUENCE,
                    C.IN_REQUIRED_TIME_LOCKTIME, C.IN_REQUIRED_HEIGHT_LOCKTIME)
        for key, value in pairs:
            t, kd = split_key(key)
            if t in v2_types and version < 2:
                raise PSTTFormatError(f"input field 0x{t:02x} is not allowed in a version-0 PSTT")
            if t in (C.IN_NON_WITNESS_UTXO, C.IN_WITNESS_UTXO, C.IN_SIGHASH_TYPE, C.IN_REDEEM_SCRIPT,
                     C.IN_WITNESS_SCRIPT, C.IN_FINAL_SCRIPTSIG, C.IN_FINAL_SCRIPTWITNESS, C.IN_POR_COMMITMENT) + v2_types:
                if kd:
                    raise PSTTFormatError(f"input field 0x{t:02x} must have an empty key")
            if t == C.IN_NON_WITNESS_UTXO:
                try:
                    parse_transaction(value.hex())
                except ValueError as exc:
                    raise PSTTFormatError(f"invalid non_witness_utxo: {exc}") from exc
                i.non_witness_utxo = value
            elif t == C.IN_WITNESS_UTXO:
                i.witness_utxo = _parse_exact_txout(value)
            elif t == C.IN_PARTIAL_SIG:
                i.partial_sigs[_check_pubkey(kd, "partial signature")] = _check_sig(value)
            elif t == C.IN_SIGHASH_TYPE:
                i.sighash_type = _u32(value, "sighash type")
            elif t == C.IN_REDEEM_SCRIPT:
                i.redeem_script = value
            elif t == C.IN_WITNESS_SCRIPT:
                i.witness_script = value
            elif t == C.IN_BIP32_DERIVATION:
                i.bip32_derivations[_check_pubkey(kd, "bip32 derivation")] = _parse_derivation(value)
            elif t == C.IN_FINAL_SCRIPTSIG:
                i.final_script_sig = value
            elif t == C.IN_FINAL_SCRIPTWITNESS:
                i.final_script_witness = _parse_witness(value)
            elif t == C.IN_POR_COMMITMENT:
                i.por_commitment = value
            elif t in _HASH_CHECK:
                size, fn, attr = _HASH_CHECK[t]
                if len(kd) != size:
                    raise PSTTFormatError(f"hash preimage key must hold a {size}-byte hash")
                if fn(value) != kd:
                    raise PSTTFormatError("hash preimage does not match its hash")
                getattr(i, attr)[kd] = value
            elif t == C.IN_PREVIOUS_TXID:
                if len(value) != 32:
                    raise PSTTFormatError("previous txid must be 32 bytes")
                i.prev_txid = value[::-1].hex()
            elif t == C.IN_OUTPUT_INDEX:
                i.prev_vout = _u32(value, "output index")
            elif t == C.IN_SEQUENCE:
                i.sequence = _u32(value, "sequence")
            elif t == C.IN_REQUIRED_TIME_LOCKTIME:
                v = _u32(value, "required time locktime")
                if v < C.LOCKTIME_THRESHOLD:
                    raise PSTTFormatError("required time locktime is below 500000000")
                i.required_time_locktime = v
            elif t == C.IN_REQUIRED_HEIGHT_LOCKTIME:
                v = _u32(value, "required height locktime")
                if not 0 < v < C.LOCKTIME_THRESHOLD:
                    raise PSTTFormatError("required height locktime must be 1..499999999")
                i.required_height_locktime = v
            elif t == C.IN_PROPRIETARY:
                try:
                    i.proprietary[split_proprietary(kd)] = value
                except PSTTFormatError:
                    raise
            else:
                i.unknown[key] = value
        return i

    # -- merge (Combiner) ---------------------------------------------------
    def merge(self, other: "PSTTInput") -> None:
        for name in ("non_witness_utxo", "redeem_script", "witness_script", "sighash_type", "por_commitment"):
            a, b = getattr(self, name), getattr(other, name)
            if a is None:
                setattr(self, name, b)
            elif b is not None and a != b:
                raise PSTTCombineError(f"conflicting input field {name}")
        if other.witness_utxo is not None:
            if self.witness_utxo is None:
                self.witness_utxo = other.witness_utxo
            elif self.witness_utxo.serialize() != other.witness_utxo.serialize():
                raise PSTTCombineError("conflicting input field witness_utxo")
        if self.final_script_sig is None:
            self.final_script_sig = other.final_script_sig
        if self.final_script_witness is None:
            self.final_script_witness = other.final_script_witness
        for attr in ("partial_sigs", "bip32_derivations", "ripemd160_preimages", "sha256_preimages",
                     "hash160_preimages", "hash256_preimages", "proprietary", "unknown"):
            mine = getattr(self, attr)
            for k, v in getattr(other, attr).items():
                mine.setdefault(k, v)
        for name in ("required_time_locktime", "required_height_locktime"):
            if getattr(self, name) is None:
                setattr(self, name, getattr(other, name))


# ---------------------------------------------------------------------------
# PSTTOutput
# ---------------------------------------------------------------------------

class PSTTOutput:
    """One output map. ``txout`` may be a conditional output (C1..C5)."""

    def __init__(self, txout: TxOut):
        self.txout = txout
        self.redeem_script: Optional[bytes] = None
        self.witness_script: Optional[bytes] = None
        self.bip32_derivations: Dict[bytes, Tuple[bytes, Path]] = {}
        self.proprietary: Dict[Tuple[bytes, int, bytes], bytes] = {}
        self.unknown: Dict[bytes, bytes] = {}

    @property
    def amount(self) -> int:
        return self.txout.value

    @property
    def script(self) -> bytes:
        return self.txout.script_pubkey

    def add_bip32_derivation(self, pubkey: bytes, fingerprint: bytes, path) -> "PSTTOutput":
        self.bip32_derivations[_check_pubkey(pubkey, "bip32 derivation")] = (bytes(fingerprint), parse_path(path))
        return self

    @classmethod
    def from_spec(cls, spec) -> "PSTTOutput":
        if isinstance(spec, PSTTOutput):
            return spec
        if isinstance(spec, TxOut):
            return cls(spec)
        if "address" in spec:
            txout = TxOut(int(spec["amount"]), address_to_script(spec["address"]))
        else:
            txout = TxOut(int(spec["amount"]), bytes(spec["script_pubkey"]))
        o = cls(txout)
        o.redeem_script = spec.get("redeem_script")
        o.witness_script = spec.get("witness_script")
        return o

    def copy(self) -> "PSTTOutput":
        new = PSTTOutput(self.txout)
        for k, v in self.__dict__.items():
            new.__dict__[k] = dict(v) if isinstance(v, dict) else v
        return new

    def _pairs(self, version: int) -> List[Tuple[bytes, bytes]]:
        p: List[Tuple[bytes, bytes]] = []
        if self.redeem_script is not None:
            p.append((make_key(C.OUT_REDEEM_SCRIPT), self.redeem_script))
        if self.witness_script is not None:
            p.append((make_key(C.OUT_WITNESS_SCRIPT), self.witness_script))
        for pub, (fp, path) in self.bip32_derivations.items():
            p.append((make_key(C.OUT_BIP32_DERIVATION, pub), _ser_derivation(fp, path)))
        props = dict(self.proprietary)
        if version >= 2:
            p.append((make_key(C.OUT_AMOUNT), struct.pack("<q", self.txout.value)))
            p.append((make_key(C.OUT_SCRIPT), self.txout.script_pubkey))
            if self.txout.is_conditional():
                props[(C.TENCOIN_PROPRIETARY_PREFIX, C.PROP_OUT_CONDITIONAL_TXOUT, b"")] = self.txout.serialize()
        for (prefix, sub, kd), v in props.items():
            p.append((make_proprietary_key(prefix, sub, kd), v))
        for k, v in self.unknown.items():
            p.append((k, v))
        return p

    @classmethod
    def _parse(cls, pairs: List[Tuple[bytes, bytes]], version: int,
               txout: Optional[TxOut] = None) -> "PSTTOutput":
        o = cls(txout)
        amount = script = None
        cond_key = (C.TENCOIN_PROPRIETARY_PREFIX, C.PROP_OUT_CONDITIONAL_TXOUT, b"")
        for key, value in pairs:
            t, kd = split_key(key)
            if t in (C.OUT_AMOUNT, C.OUT_SCRIPT) and version < 2:
                raise PSTTFormatError(f"output field 0x{t:02x} is not allowed in a version-0 PSTT")
            if t in (C.OUT_REDEEM_SCRIPT, C.OUT_WITNESS_SCRIPT, C.OUT_AMOUNT, C.OUT_SCRIPT) and kd:
                raise PSTTFormatError(f"output field 0x{t:02x} must have an empty key")
            if t == C.OUT_REDEEM_SCRIPT:
                o.redeem_script = value
            elif t == C.OUT_WITNESS_SCRIPT:
                o.witness_script = value
            elif t == C.OUT_BIP32_DERIVATION:
                o.bip32_derivations[_check_pubkey(kd, "bip32 derivation")] = _parse_derivation(value)
            elif t == C.OUT_AMOUNT:
                if len(value) != 8:
                    raise PSTTFormatError("output amount must be 8 bytes")
                amount = struct.unpack("<q", value)[0]
                if amount < 0:
                    raise PSTTFormatError("negative output amount")
            elif t == C.OUT_SCRIPT:
                script = value
            elif t == C.OUT_PROPRIETARY:
                o.proprietary[split_proprietary(kd)] = value
            else:
                o.unknown[key] = value
        if version >= 2:
            if amount is None or script is None:
                raise PSTTFormatError("version-2 output needs amount and script")
            cond = o.proprietary.pop(cond_key, None)
            if cond is not None:
                o.txout = _parse_exact_txout(cond)
                if o.txout.value != amount or o.txout.script_pubkey != script:
                    raise PSTTFormatError("conditional output does not match its amount / script")
            else:
                o.txout = TxOut(amount, script)
        return o

    def merge(self, other: "PSTTOutput") -> None:
        for name in ("redeem_script", "witness_script"):
            a, b = getattr(self, name), getattr(other, name)
            if a is None:
                setattr(self, name, b)
            elif b is not None and a != b:
                raise PSTTCombineError(f"conflicting output field {name}")
        for attr in ("bip32_derivations", "proprietary", "unknown"):
            mine = getattr(self, attr)
            for k, v in getattr(other, attr).items():
                mine.setdefault(k, v)


# ---------------------------------------------------------------------------
# unsigned transaction (BIP-174 global map)
# ---------------------------------------------------------------------------

def _parse_unsigned_tx(data: bytes):
    r = Reader(data)
    version = struct.unpack("<I", r.read(4))[0]
    ins = []
    for _ in range(r.read_compact()):
        txid = r.read(32)[::-1].hex()
        vout = struct.unpack("<I", r.read(4))[0]
        if r.read_compact() != 0:
            raise PSTTFormatError("unsigned transaction must have empty scriptSigs")
        ins.append((txid, vout, struct.unpack("<I", r.read(4))[0]))
    outs = []
    for _ in range(r.read_compact()):
        try:
            out, r.pos = _parse_output(r.data, r.pos)
        except ValueError as exc:
            raise PSTTFormatError(f"invalid output in unsigned transaction: {exc}") from exc
        outs.append(out)
    locktime = struct.unpack("<I", r.read(4))[0]
    if not r.eof():
        raise PSTTFormatError("trailing bytes after unsigned transaction")
    return version, ins, outs, locktime


# ---------------------------------------------------------------------------
# PSTT
# ---------------------------------------------------------------------------

class PSTT:
    """
    Partially Signed Tencoin Transaction.

    Roles (as in BIP-174 / BIP-370): Creator (:meth:`create`, :meth:`from_transaction`,
    :meth:`from_builder`), Constructor (:meth:`add_input`, :meth:`add_output`), Updater
    (:meth:`update_input` and the PSTTInput helpers), Signer (:meth:`sign`), Combiner
    (:meth:`combine`), Input Finalizer (:meth:`finalize`), Transaction Extractor
    (:meth:`extract`).
    """

    def __init__(self, version: int = 0, tx_version: int = 2, fallback_locktime: Optional[int] = None):
        if version not in (0, 2):
            raise ValueError("PSTT version must be 0 or 2")
        self.version = version
        self.tx_version = tx_version
        self.fallback_locktime = fallback_locktime
        self.tx_modifiable = 0
        self.inputs: List[PSTTInput] = []
        self.outputs: List[PSTTOutput] = []
        self.xpubs: Dict[bytes, Tuple[bytes, Path]] = {}
        self.proprietary: Dict[Tuple[bytes, int, bytes], bytes] = {}
        self.unknown: Dict[bytes, bytes] = {}

    # ---------------------------------------------------------------- Creator
    @classmethod
    def create(cls, inputs: Iterable[Union[PSTTInput, Mapping]] = (),
               outputs: Iterable[Union[PSTTOutput, TxOut, Mapping]] = (), *,
               tx_version: int = 2, locktime: int = 0, version: int = 0,
               modifiable: Optional[int] = None) -> "PSTT":
        """
        New PSTT. ``inputs`` are PSTTInput objects or dicts (see :meth:`PSTTInput.from_dict`);
        ``outputs`` are PSTTOutput / TxOut (incl. conditional) or ``{"address"|"script_pubkey", "amount"}``.
        Version 2 PSTTs default to ``modifiable`` = inputs + outputs so a Constructor can extend
        them; pass ``modifiable=0`` for a fixed transaction.
        """
        p = cls(version, tx_version, locktime)
        for spec in inputs:
            p.inputs.append(spec if isinstance(spec, PSTTInput) else PSTTInput.from_dict(spec))
        for spec in outputs:
            p.outputs.append(PSTTOutput.from_spec(spec))
        p.tx_modifiable = (C.MODIFIABLE_INPUTS | C.MODIFIABLE_OUTPUTS) if (version == 2 and modifiable is None) else (modifiable or 0)
        p._validate()
        return p

    @classmethod
    def from_transaction(cls, tx, *, version: int = 0, utxos: Optional[Sequence[Any]] = None,
                         prev_txs: Optional[Mapping[str, Any]] = None) -> "PSTT":
        """
        PSTT from an unsigned Transaction (or raw hex). Any scriptSig / witness is dropped.

        ``utxos``: one TxOut / ``{"value","script_pubkey"}`` per input (becomes witness_utxo).
        ``prev_txs``: ``{txid: tx}`` previous transactions (becomes non_witness_utxo).
        """
        tx = _as_tx(tx)
        p = cls(version, tx.version, tx.locktime)
        for n, txin in enumerate(tx.vin):
            i = PSTTInput(txin.prev_txid, txin.vout, txin.sequence)
            if utxos is not None and utxos[n] is not None:
                u = utxos[n]
                i.witness_utxo = u if isinstance(u, TxOut) else TxOut(int(u["value"]), bytes(u["script_pubkey"]))
            if prev_txs and txin.prev_txid in prev_txs:
                i.set_non_witness_utxo(prev_txs[txin.prev_txid])
            p.inputs.append(i)
        p.outputs = [PSTTOutput(o) for o in tx.vout]
        p.tx_modifiable = 0
        p._validate()
        return p

    @classmethod
    def from_builder(cls, builder, *, version: int = 0, prev_txs: Optional[Mapping[str, Any]] = None) -> "PSTT":
        """Build the transaction of a :class:`TransactionBuilder` and wrap it as a PSTT."""
        return builder.build_pstt(version=version, prev_txs=prev_txs)

    # ----------------------------------------------------------- Constructor
    def add_input(self, spec: Union[PSTTInput, Mapping]) -> PSTTInput:
        self._require_modifiable(C.MODIFIABLE_INPUTS, "inputs")
        i = spec if isinstance(spec, PSTTInput) else PSTTInput.from_dict(spec)
        if any((x.prev_txid, x.prev_vout) == (i.prev_txid, i.prev_vout) for x in self.inputs):
            raise PSTTRoleError("input already present")
        self.inputs.append(i)
        return i

    def add_output(self, spec: Union[PSTTOutput, TxOut, Mapping]) -> PSTTOutput:
        self._require_modifiable(C.MODIFIABLE_OUTPUTS, "outputs")
        o = PSTTOutput.from_spec(spec)
        self.outputs.append(o)
        return o

    def _require_modifiable(self, flag: int, what: str) -> None:
        if self.version != 2:
            raise PSTTRoleError("only version-2 PSTTs can be extended (convert with to_v2() or use PSTT.join)")
        if not self.tx_modifiable & flag:
            raise PSTTRoleError(f"{what} are not modifiable (a signer cleared the flag)")
        if self.tx_modifiable & C.MODIFIABLE_HAS_SIGHASH_SINGLE:
            raise PSTTRoleError("a SIGHASH_SINGLE signature exists: inputs/outputs can no longer be added")

    # --------------------------------------------------------------- queries
    def _validate(self) -> None:
        seen = set()
        for n, i in enumerate(self.inputs):
            if not i.prev_txid or len(i.prev_txid) != 64 or i.prev_vout is None:
                raise PSTTFormatError(f"input {n} has no valid outpoint")
            try:
                bytes.fromhex(i.prev_txid)
            except ValueError as exc:
                raise PSTTFormatError(f"input {n}: bad txid") from exc
            if (i.prev_txid, i.prev_vout) in seen:
                raise PSTTFormatError(f"duplicate input outpoint {i.prev_txid}:{i.prev_vout}")
            seen.add((i.prev_txid, i.prev_vout))
            if i.non_witness_utxo is not None:
                prev = i.non_witness_tx
                if prev.txid() != i.prev_txid:
                    raise PSTTFormatError(f"input {n}: non_witness_utxo txid does not match the outpoint")
                if i.prev_vout >= len(prev.vout):
                    raise PSTTFormatError(f"input {n}: output index beyond the previous transaction")

    def compute_locktime(self) -> int:
        """BIP-370 locktime resolution (required time / height locktimes, else the fallback)."""
        times = [i.required_time_locktime for i in self.inputs if i.required_time_locktime is not None]
        heights = [i.required_height_locktime for i in self.inputs if i.required_height_locktime is not None]
        if not times and not heights:
            return self.fallback_locktime or 0
        time_only = any(i.required_time_locktime is not None and i.required_height_locktime is None for i in self.inputs)
        height_only = any(i.required_height_locktime is not None and i.required_time_locktime is None for i in self.inputs)
        if time_only and height_only:
            raise PSTTRoleError("inputs require both a time and a height locktime: no valid transaction locktime")
        if time_only:
            return max(times)
        if height_only:
            return max(heights)
        return max(heights) if heights else max(times)

    def unsigned_tx(self) -> Transaction:
        """The transaction without scriptSigs / witnesses."""
        return Transaction(
            version=self.tx_version,
            vin=[TxIn(i.prev_txid, i.prev_vout, b"", i.sequence) for i in self.inputs],
            vout=[o.txout for o in self.outputs],
            locktime=self.compute_locktime(),
        )

    def txid(self) -> str:
        return self.unsigned_tx().txid()

    def input_utxo(self, index: int) -> Optional[TxOut]:
        """The output spent by input ``index`` (from witness_utxo or non_witness_utxo)."""
        i = self.inputs[index]
        if i.non_witness_utxo is not None:
            out = i.non_witness_tx.vout[i.prev_vout]
            if i.witness_utxo is not None and i.witness_utxo.serialize() != out.serialize():
                raise PSTTRoleError(f"input {index}: witness_utxo and non_witness_utxo disagree")
            return out
        return i.witness_utxo

    def fee(self) -> Optional[int]:
        """Total input value - total output value, or None while a UTXO is missing."""
        total = 0
        for n in range(len(self.inputs)):
            u = self.input_utxo(n)
            if u is None:
                return None
            total += u.value
        return total - sum(o.amount for o in self.outputs)

    # ---------------------------------------------------------- serialization
    def to_bytes(self) -> bytes:
        self._validate()
        g: List[Tuple[bytes, bytes]] = []
        if self.version == 0:
            tx = self.unsigned_tx()
            g.append((make_key(C.GLOBAL_UNSIGNED_TX), tx.serialize(include_witness=False)))
        else:
            g.append((make_key(C.GLOBAL_TX_VERSION), struct.pack("<I", self.tx_version)))
            if self.fallback_locktime is not None:
                g.append((make_key(C.GLOBAL_FALLBACK_LOCKTIME), struct.pack("<I", self.fallback_locktime)))
            g.append((make_key(C.GLOBAL_INPUT_COUNT), write_compact(len(self.inputs))))
            g.append((make_key(C.GLOBAL_OUTPUT_COUNT), write_compact(len(self.outputs))))
            if self.tx_modifiable:
                g.append((make_key(C.GLOBAL_TX_MODIFIABLE), bytes([self.tx_modifiable])))
            g.append((make_key(C.GLOBAL_VERSION), struct.pack("<I", 2)))
        for xpub, (fp, path) in self.xpubs.items():
            g.append((make_key(C.GLOBAL_XPUB, xpub), _ser_derivation(fp, path)))
        for (prefix, sub, kd), v in self.proprietary.items():
            g.append((make_proprietary_key(prefix, sub, kd), v))
        for k, v in self.unknown.items():
            g.append((k, v))

        out = C.PSTT_MAGIC + write_map(g)
        for i in self.inputs:
            out += write_map(i._pairs(self.version))
        for o in self.outputs:
            out += write_map(o._pairs(self.version))
        return out

    @classmethod
    def from_bytes(cls, data: bytes, *, allow_psbt_magic: bool = False) -> "PSTT":
        r = Reader(data)
        magic = r.read(5) if len(data) >= 5 else b""
        if magic != C.PSTT_MAGIC and not (allow_psbt_magic and magic == C.PSBT_COMPAT_MAGIC):
            raise PSTTFormatError("bad magic: not a PSTT (expected 'pstt' 0xff)")

        pairs = read_map(r)
        version = 0
        tx_data = None
        fields: Dict[int, bytes] = {}
        xpubs: Dict[bytes, Tuple[bytes, Path]] = {}
        proprietary: Dict[Tuple[bytes, int, bytes], bytes] = {}
        unknown: Dict[bytes, bytes] = {}
        for key, value in pairs:
            t, kd = split_key(key)
            if t == C.GLOBAL_XPUB:
                if len(kd) != 78:
                    raise PSTTFormatError("global xpub key must hold a 78-byte extended public key")
                fp, path = _parse_derivation(value)
                xpubs[kd] = (fp, path)
            elif t == C.GLOBAL_PROPRIETARY:
                proprietary[split_proprietary(kd)] = value
            elif t in (C.GLOBAL_UNSIGNED_TX, C.GLOBAL_TX_VERSION, C.GLOBAL_FALLBACK_LOCKTIME,
                       C.GLOBAL_INPUT_COUNT, C.GLOBAL_OUTPUT_COUNT, C.GLOBAL_TX_MODIFIABLE, C.GLOBAL_VERSION):
                if kd:
                    raise PSTTFormatError(f"global field 0x{t:02x} must have an empty key")
                fields[t] = value
            else:
                unknown[key] = value

        if C.GLOBAL_VERSION in fields:
            version = _u32(fields[C.GLOBAL_VERSION], "PSTT version")
        if version > C.PSTT_HIGHEST_VERSION or version == 1:
            raise PSTTFormatError(f"unsupported PSTT version {version}")

        p = cls(version)
        p.xpubs, p.proprietary, p.unknown = xpubs, proprietary, unknown
        if version == 0:
            for t in (C.GLOBAL_TX_VERSION, C.GLOBAL_FALLBACK_LOCKTIME, C.GLOBAL_INPUT_COUNT,
                      C.GLOBAL_OUTPUT_COUNT, C.GLOBAL_TX_MODIFIABLE):
                if t in fields:
                    raise PSTTFormatError(f"global field 0x{t:02x} is not allowed in a version-0 PSTT")
            if C.GLOBAL_UNSIGNED_TX not in fields:
                raise PSTTFormatError("version-0 PSTT has no unsigned transaction")
            p.tx_version, ins, outs, p.fallback_locktime = _parse_unsigned_tx(fields[C.GLOBAL_UNSIGNED_TX])
            in_maps = [PSTTInput._parse(read_map(r), 0) for _ in ins]
            for i, (txid, vout, seq) in zip(in_maps, ins):
                i.prev_txid, i.prev_vout, i.sequence = txid, vout, seq
            out_maps = [PSTTOutput._parse(read_map(r), 0, txout) for txout in outs]
        else:
            if C.GLOBAL_UNSIGNED_TX in fields:
                raise PSTTFormatError("version-2 PSTT must not contain an unsigned transaction")
            for t in (C.GLOBAL_TX_VERSION, C.GLOBAL_INPUT_COUNT, C.GLOBAL_OUTPUT_COUNT):
                if t not in fields:
                    raise PSTTFormatError(f"version-2 PSTT is missing global field 0x{t:02x}")
            p.tx_version = _u32(fields[C.GLOBAL_TX_VERSION], "tx version")
            if C.GLOBAL_FALLBACK_LOCKTIME in fields:
                p.fallback_locktime = _u32(fields[C.GLOBAL_FALLBACK_LOCKTIME], "fallback locktime")
            if C.GLOBAL_TX_MODIFIABLE in fields:
                if len(fields[C.GLOBAL_TX_MODIFIABLE]) != 1:
                    raise PSTTFormatError("tx modifiable must be 1 byte")
                p.tx_modifiable = fields[C.GLOBAL_TX_MODIFIABLE][0]
            cr = Reader(fields[C.GLOBAL_INPUT_COUNT])
            n_in = cr.read_compact()
            cr2 = Reader(fields[C.GLOBAL_OUTPUT_COUNT])
            n_out = cr2.read_compact()
            if not (cr.eof() and cr2.eof()):
                raise PSTTFormatError("bad input / output count")
            if n_in > r.remaining() or n_out > r.remaining():
                raise PSTTFormatError("input / output count exceeds data")
            in_maps = [PSTTInput._parse(read_map(r), 2) for _ in range(n_in)]
            for i in in_maps:
                if i.prev_txid is None or i.prev_vout is None:
                    raise PSTTFormatError("version-2 input needs previous txid and output index")
            out_maps = [PSTTOutput._parse(read_map(r), 2) for _ in range(n_out)]

        if not r.eof():
            raise PSTTFormatError("trailing bytes after the last map")
        p.inputs, p.outputs = in_maps, out_maps
        p._validate()
        return p

    def to_base64(self) -> str:
        return base64.b64encode(self.to_bytes()).decode("ascii")

    @classmethod
    def from_base64(cls, text: str, **kw) -> "PSTT":
        try:
            raw = base64.b64decode("".join(text.split()), validate=True)
        except Exception as exc:
            raise PSTTFormatError(f"invalid base64: {exc}") from exc
        return cls.from_bytes(raw, **kw)

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    @classmethod
    def from_hex(cls, text: str, **kw) -> "PSTT":
        try:
            raw = bytes.fromhex("".join(text.split()))
        except ValueError as exc:
            raise PSTTFormatError(f"invalid hex: {exc}") from exc
        return cls.from_bytes(raw, **kw)

    @classmethod
    def parse(cls, data: Union[bytes, str], **kw) -> "PSTT":
        """Auto-detect binary, base64 or hex."""
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data)
            if data.startswith((C.PSTT_MAGIC, C.PSBT_COMPAT_MAGIC)):
                return cls.from_bytes(data, **kw)
            try:
                data = data.decode("ascii")
            except UnicodeDecodeError:
                raise PSTTFormatError("not a PSTT: bad magic") from None
        text = "".join(data.split())
        if text.startswith("70737474ff") or text.startswith("70736274ff"):
            return cls.from_hex(text, **kw)
        return cls.from_base64(text, **kw)

    def save(self, path: str, fmt: str = "binary") -> str:
        """Write a ``.pstt`` file (``fmt``: ``binary`` | ``base64`` | ``hex``). Adds the extension if missing."""
        import os
        if not os.path.splitext(path)[1]:
            path += C.PSTT_FILE_EXTENSION
        if fmt == "binary":
            with open(path, "wb") as f:
                f.write(self.to_bytes())
        elif fmt in ("base64", "hex"):
            with open(path, "w", encoding="ascii", newline="\n") as f:
                f.write(self.to_base64() if fmt == "base64" else self.to_hex())
                f.write("\n")
        else:
            raise ValueError("fmt must be 'binary', 'base64' or 'hex'")
        return path

    @classmethod
    def load(cls, path: str, **kw) -> "PSTT":
        """Read a ``.pstt`` file written in any of the three formats."""
        with open(path, "rb") as f:
            return cls.parse(f.read(), **kw)

    def to_qr_chunks(self, max_chars: int = 800) -> List[str]:
        """Split the base64 form into ``pstt:<i>/<n>:<data>`` frames for animated QR codes."""
        b64 = self.to_base64()
        parts = [b64[k:k + max_chars] for k in range(0, len(b64), max_chars)] or [""]
        return [f"pstt:{n + 1}/{len(parts)}:{s}" for n, s in enumerate(parts)]

    @classmethod
    def from_qr_chunks(cls, chunks: Iterable[str], **kw) -> "PSTT":
        got: Dict[int, str] = {}
        total = None
        for c in chunks:
            if not c.startswith("pstt:"):
                raise PSTTFormatError("not a PSTT QR frame")
            head, _, data = c[5:].partition(":")
            idx, _, tot = head.partition("/")
            got[int(idx)] = data
            total = int(tot)
        if total is None or sorted(got) != list(range(1, total + 1)):
            raise PSTTFormatError("incomplete set of QR frames")
        return cls.from_base64("".join(got[k] for k in range(1, total + 1)), **kw)

    # ---------------------------------------------------- Combiner / convert
    def copy(self) -> "PSTT":
        return PSTT.from_bytes(self.to_bytes())

    def combine(self, *others: "PSTT") -> "PSTT":
        """Merge ``others`` (same transaction) into this PSTT in place and return it."""
        mine = self.unsigned_tx().serialize(include_witness=False)
        for o in others:
            if o.unsigned_tx().serialize(include_witness=False) != mine:
                raise PSTTCombineError("PSTTs describe different transactions")
            for a, b in zip(self.inputs, o.inputs):
                a.merge(b)
            for a, b in zip(self.outputs, o.outputs):
                a.merge(b)
            for k, v in o.xpubs.items():
                self.xpubs.setdefault(k, v)
            for k, v in o.proprietary.items():
                self.proprietary.setdefault(k, v)
            for k, v in o.unknown.items():
                self.unknown.setdefault(k, v)
            if self.version == 2 and o.version == 2:
                a, b = self.tx_modifiable, o.tx_modifiable
                self.tx_modifiable = (a & b & 0x03) | ((a | b) & C.MODIFIABLE_HAS_SIGHASH_SINGLE)
        self._validate()
        return self

    @classmethod
    def combine_all(cls, psts: Sequence["PSTT"]) -> "PSTT":
        if not psts:
            raise PSTTCombineError("nothing to combine")
        base = psts[0].copy()
        return base.combine(*psts[1:])

    def convert(self, version: int) -> "PSTT":
        """Copy of this PSTT as version 0 or 2 (BIP-370 conversion)."""
        if version not in (0, 2):
            raise ValueError("version must be 0 or 2")
        new = self.copy()
        if version == 0 and self.version == 2:
            new.fallback_locktime = self.compute_locktime()
            for i in new.inputs:
                i.required_time_locktime = i.required_height_locktime = None
            new.tx_modifiable = 0
        elif version == 2 and self.version == 0:
            new.tx_modifiable = 0
        new.version = version
        return new

    def to_v0(self) -> "PSTT":
        return self.convert(0)

    def to_v2(self) -> "PSTT":
        return self.convert(2)

    @classmethod
    def join(cls, psts: Sequence["PSTT"], *, shuffle: bool = True, version: int = 0) -> "PSTT":
        """Merge the inputs and outputs of several PSTTs into one new PSTT (like Core ``joinpsbts``)."""
        if not psts:
            raise PSTTRoleError("nothing to join")
        tx_version = psts[0].tx_version
        if any(p.tx_version != tx_version for p in psts):
            raise PSTTRoleError("cannot join PSTTs with different transaction versions")
        out = cls(version, tx_version, max(p.compute_locktime() for p in psts))
        ins = [i.copy() for p in psts for i in p.inputs]
        outs = [o.copy() for p in psts for o in p.outputs]
        if shuffle:
            rnd = secrets.SystemRandom()
            rnd.shuffle(ins)
            rnd.shuffle(outs)
        out.inputs, out.outputs = ins, outs
        for p in psts:
            out.xpubs.update(p.xpubs)
        out._validate()
        return out

    # --------------------------------------------------------- role shortcuts
    def update_input(self, index: int, **fields) -> PSTTInput:
        """Updater: set fields of input ``index`` (utxo, prev_tx, redeem_script, witness_script, sighash_type, spend_path, preimage)."""
        i = self.inputs[index]
        if "utxo" in fields and fields["utxo"] is not None:
            u = fields["utxo"]
            i.witness_utxo = u if isinstance(u, TxOut) else TxOut(int(u["value"]), bytes(u["script_pubkey"]))
        if fields.get("prev_tx") is not None:
            i.set_non_witness_utxo(fields["prev_tx"])
            self._validate()
        for name in ("redeem_script", "witness_script", "sighash_type"):
            if fields.get(name) is not None:
                setattr(i, name, fields[name])
        if fields.get("spend_path") is not None:
            i.spend_path = fields["spend_path"]
        if fields.get("preimage") is not None:
            pre = bytes(fields["preimage"])
            if not HASHLOCK_MIN_PREIMAGE <= len(pre) <= HASHLOCK_MAX_PREIMAGE:
                raise ValueError(f"preimage must be {HASHLOCK_MIN_PREIMAGE}..{HASHLOCK_MAX_PREIMAGE} bytes")
            i.add_preimage(pre)
        return i

    def add_xpub(self, xpub: str, fingerprint: bytes, path) -> None:
        """Record a global xpub (Base58Check string) with the master fingerprint and its path."""
        from ..keys.bip32 import _b58check_decode
        self.xpubs[_b58check_decode(xpub)] = (bytes(fingerprint), parse_path(path))

    def update_from_rpc(self, rpc, *, fetch_prev_txs: bool = True) -> int:
        """Fetch missing previous transactions with ``rpc.get_raw_transaction``. Returns how many were added."""
        added = 0
        for n, i in enumerate(self.inputs):
            if i.non_witness_utxo is None and fetch_prev_txs and not i.is_finalized:
                raw = rpc.get_raw_transaction(i.prev_txid)
                self.update_input(n, prev_tx=raw)
                added += 1
        return added

    def sign(self, *args, **kwargs):
        from .roles import sign
        return sign(self, *args, **kwargs)

    def sign_hd(self, *args, **kwargs):
        from .roles import sign_hd
        return sign_hd(self, *args, **kwargs)

    def finalize(self, *args, **kwargs):
        from .roles import finalize
        return finalize(self, *args, **kwargs)

    def extract(self, *args, **kwargs):
        from .roles import extract
        return extract(self, *args, **kwargs)

    def extract_hex(self, *args, **kwargs) -> str:
        return self.extract(*args, **kwargs).serialize().hex()

    def analyze(self, *args, **kwargs):
        from .roles import analyze
        return analyze(self, *args, **kwargs)

    def verify_signatures(self, *args, **kwargs):
        from .roles import verify_partial_sigs
        return verify_partial_sigs(self, *args, **kwargs)

    def to_dict(self) -> Dict[str, Any]:
        from .roles import decode
        return decode(self)

    def __repr__(self) -> str:
        return f"PSTT(v{self.version}, {len(self.inputs)} in, {len(self.outputs)} out)"
