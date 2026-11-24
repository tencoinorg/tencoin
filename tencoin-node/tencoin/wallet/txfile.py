"""
Transaction description files for `createtransaction`: the parser and validator for the TXT and JSON formats.

PURE: no wallet, no chain, no database. It turns the text of a file into a TxFilePlan, or raises
TxFileError(message, locator) at the FIRST problem (fail fast). Everything that needs the chain or the wallet
(a lock that is still in the future, the C4 policy, which addresses belong to the wallet) is checked later by
wallet/createtx.py; this module only knows the syntax and the rules that depend on the file alone.

Formats (chosen by the file extension, never sniffed):

  .txt   header lines  key=value  (version, network, from, fee, change), then one output per line:
             type|field=value|field=value|...|description="text"
  .json  {"version": 1, "funding": {...}, "fee": {...}, "change": {...}, "outputs": [ {...}, ... ]}

A hash-locked output (hashlock, conditional, hashlock_expiry, timelock_hashlock_expiry) names its secret in exactly ONE of three ways:
`secret_hash` (the SHA-256 of a secret the file does not know), `secret` (the secret itself, from which the hash is
computed) or `secret=<generate_new>` (the node makes a new secret). Giving two of them, or none, is an error.
`secrets_save` (header / top-level key, true or false) says whether the node keeps the secrets it knows in the
wallet's .tcs file. Every amount is an integer number of Tenos; a fee rate is read through its text (Fraction),
never as a float.

A refund address (hashlock_expiry, timelock_hashlock_expiry) is `address:<addr>` (any valid address, it does not have to belong to the wallet),
`label:<name>` (a label of the open wallet; wallet/createtx.py looks it up) or, as before, a bare address. In .json it
is {"type": "address" | "label", "value": "..."} or, as before, a plain address string.
"""

import json
import re
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import secret_engine
from .hashlock import HashlockError, secret_to_preimage
from ..utils.addresses import validate_address
from ..utils.constants import (
    DUST_LIMIT, MAX_LOCK_TIME, MAX_DESCRIPTION_BYTES, MAX_TX_FILE_BYTES, MAX_FILE_OUTPUTS,
)

NETWORK = "main"
SUPPORTED_VERSION = 1

# output type -> (required fields in the order they are reported, optional fields); TXT names. JSON differs only
# in `to` being `to_address`.
OUTPUT_TYPES: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "payment": (("to", "amount_tenos"), ()),
    "timelock": (("to", "amount_tenos", "time_mode", "lock_time"), ()),
    "hashlock": (("to", "amount_tenos"), ()),
    "conditional": (("to", "amount_tenos", "time_mode", "lock_time"), ()),
    "hashlock_expiry": (("to", "refund_address", "amount_tenos", "time_mode", "expiry_time"), ()),
    # C5: ONE time_mode for both instants; lock_time (START of the redeem window) <= expiry_time (its LAST block)
    "timelock_hashlock_expiry": (("to", "refund_address", "amount_tenos", "time_mode", "lock_time", "expiry_time"), ()),
}
# the outputs that carry a hash lock: each needs exactly one of secret_hash / secret (secret=<generate_new> included)
SECRET_TYPES = ("hashlock", "conditional", "hashlock_expiry", "timelock_hashlock_expiry")
SECRET_FIELDS = ("secret_hash", "secret")
GENERATE_NEW = "<generate_new>"
_TXT_HEADERS = ("version", "network", "from", "fee", "change", "secrets_save")
_JSON_KEYS = ("version", "network", "funding", "fee", "change", "secrets_save", "outputs")

MSG_SECRET_BOTH = ("give only one of secret_hash, secret (or secret=<generate_new>) for an output, "
                   "never two of them")
MSG_SECRET_NONE = "needs exactly one of secret_hash, secret or secret=<generate_new>"

_DIGITS = re.compile(r"^[0-9]+$")
_DECIMAL = re.compile(r"^[0-9]+(\.[0-9]+)?$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


class TxFileError(Exception):
    """A problem in the file. `message` is the reason, `locator` says where (`line 7` / `$.outputs[2].lock_time`);
    str() is `locator: message`, ready to show."""

    def __init__(self, message: str, locator: str = ""):
        super().__init__(f"{locator}: {message}" if locator else message)
        self.message = message
        self.locator = locator


class _Bad(Exception):
    """A value that breaks a rule. `with_field`: the reason continues the sentence that starts with the field
    name (TXT `amount_tenos must be an integer`); otherwise it is complete as it stands."""

    def __init__(self, reason: str, with_field: bool = True):
        super().__init__(reason)
        self.reason = reason
        self.with_field = with_field


# ---------------------------------------------------------------------------
# the plan
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Source:
    kind: str            # "address" | "label"
    value: str


@dataclass(frozen=True)
class FeeSpec:
    mode: str = "auto"                    # "auto" | "rate" | "fixed"
    rate: Optional[Fraction] = None       # Teno per byte, mode == "rate"
    fixed: Optional[int] = None           # Teno, mode == "fixed"


@dataclass
class OutputSpec:
    index: int
    type: str
    to: str
    amount_tenos: int
    description: str = ""
    secret_hash: Optional[str] = None        # 64 lowercase hex digits
    time_mode: Optional[str] = None          # "height" | "timestamp"
    lock_time: Optional[int] = None          # lock_time (timelock / conditional / timelock_hashlock_expiry) or
                                             # expiry_time (hashlock_expiry)
    lock_field: Optional[str] = None         # which name the file used: "lock_time" | "expiry_time"
    expiry_time: Optional[int] = None        # timelock_hashlock_expiry (C5) only: the END of the redeem window
    refund_address: Optional[str] = None     # the refund address (None while only a label is known)
    refund_label: Optional[str] = None       # set when the file named the refund address by a wallet label
    secret: Optional[str] = None             # the secret itself, as given in the file (stripped); never the hash
    generate_secret: bool = False            # secret=<generate_new>: createtx makes the secret
    locator: str = ""                        # `file.txt line 9` or `$.outputs[2]`
    fmt: str = "txt"

    def where(self, field_name: Optional[str] = None) -> str:
        """Locator of this output, or of one of its fields (JSON paths go down to the field)."""
        if self.fmt == "json" and field_name:
            return f"{self.locator}.{'to_address' if field_name == 'to' else field_name}"
        return self.locator


@dataclass
class TxFilePlan:
    format: str
    version: int = SUPPORTED_VERSION
    network: Optional[str] = None
    sources: Optional[List[Source]] = None     # None = auto (the whole wallet)
    fee: FeeSpec = field(default_factory=FeeSpec)
    change: str = "auto"                       # "auto" or an address
    secrets_save: Optional[bool] = None        # None = not written in the file (createtx then saves, like the Send tab)
    outputs: List[OutputSpec] = field(default_factory=list)


# ---------------------------------------------------------------------------
# value rules shared by both formats (typed values in, _Bad out)
# ---------------------------------------------------------------------------

def _check_address(value) -> str:
    if not isinstance(value, str) or not validate_address(value).get("isvalid"):
        raise _Bad("is not a valid Tencoin address")
    return value


def _check_amount(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _Bad("must be an integer")
    if value < DUST_LIMIT:
        raise _Bad(f"is below the dust limit ({DUST_LIMIT} Teno)")
    return value


def _check_secret_hash(value) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise _Bad("must be exactly 64 hex digits")
    return value.lower()


def _check_secret(value) -> str:
    """A secret given in the file: the text whose UTF-8 bytes (ends stripped) are the preimage. Never echoed."""
    if not isinstance(value, str):
        raise _Bad("must be a string")
    if not value.strip():
        raise _Bad("must not be empty")
    try:
        preimage = secret_to_preimage(value)
        secret_engine.check_secret(value)
    except (HashlockError, secret_engine.SecretFormatError) as e:
        raise _Bad(f"secret: {e}", with_field=False)
    return preimage.decode("utf-8")


def _check_refund_text(value) -> Tuple[Optional[str], Optional[str]]:
    """TXT refund_address: `address:<addr>`, `label:<name>` or a bare address -> (address, label)."""
    if not isinstance(value, str):
        raise _Bad("is not a valid Tencoin address")
    low = value.lower()
    if low.startswith("label:"):
        name = value[6:].strip()
        if not name:
            raise _Bad("label: needs a label name, such as label:refund-wallet")
        return None, name
    text = value[8:].strip() if low.startswith("address:") else value
    try:
        return _check_address(text), None
    except _Bad:
        raise _Bad("is not a valid Tencoin address (write address:<addr> or label:<name>)") from None


def _check_time_mode(value) -> str:
    if value not in ("height", "timestamp"):
        raise _Bad('must be "height" or "timestamp"')
    return value


def _check_lock_time(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > MAX_LOCK_TIME:
        raise _Bad(f"must be a positive integer (1 to {MAX_LOCK_TIME})")
    return value


def _check_description(value) -> str:
    if not isinstance(value, str):
        raise _Bad("must be a string")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise _Bad("description must not contain control characters", with_field=False)
    size = len(value.encode("utf-8"))
    if size > MAX_DESCRIPTION_BYTES:
        raise _Bad(f"description is longer than {MAX_DESCRIPTION_BYTES} bytes (it is {size} bytes in UTF-8)",
                   with_field=False)
    return value


def _parse_rate(text: str) -> Fraction:
    if not isinstance(text, str) or not _DECIMAL.match(text):
        raise _Bad("must be a positive decimal number such as 5 or 3.75")
    rate = Fraction(text)
    if rate <= 0:
        raise _Bad("must be greater than zero")
    return rate


def _parse_fixed(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _Bad("must be a positive integer number of Tenos")
    return value


_FIELD_CHECKS = {
    "to": _check_address,
    "refund_address": _check_address,
    "amount_tenos": _check_amount,
    "secret_hash": _check_secret_hash,
    "time_mode": _check_time_mode,
    "lock_time": _check_lock_time,
    "expiry_time": _check_lock_time,
}


def _build_output(index: int, otype: str, values: dict, description: str, locator: str, fmt: str) -> OutputSpec:
    spec = OutputSpec(index=index, type=otype, to=values["to"], amount_tenos=values["amount_tenos"],
                      description=description, locator=locator, fmt=fmt)
    spec.secret_hash = values.get("secret_hash")
    spec.secret = values.get("secret")
    spec.generate_secret = bool(values.get("generate_secret"))
    spec.time_mode = values.get("time_mode")
    spec.refund_address = values.get("refund_address")
    spec.refund_label = values.get("refund_label")
    if otype == "timelock_hashlock_expiry":
        # two instants: lock_time is the START of the redeem window, expiry_time its END (one shared clock)
        spec.lock_time, spec.lock_field = values["lock_time"], "lock_time"
        spec.expiry_time = values["expiry_time"]
        if not spec.lock_time <= spec.expiry_time:
            raise TxFileError(
                f"lock_time ({spec.lock_time}) must not be after expiry_time ({spec.expiry_time}): "
                f"otherwise the redeem window is empty and the receiver could never redeem the coins", locator)
        return spec
    for name in ("lock_time", "expiry_time"):
        if name in values:
            spec.lock_time, spec.lock_field = values[name], name
    return spec


# ---------------------------------------------------------------------------
# TXT
# ---------------------------------------------------------------------------

def _unquote_description(token: str) -> str:
    """The text of a TXT description token: `"..."` with \\" and \\\\ as the only escapes."""
    if not token.startswith('"'):
        raise _Bad('description must be quoted: description="text"', with_field=False)
    out: List[str] = []
    i = 1
    while i < len(token):
        c = token[i]
        if c == "\\":
            if i + 1 >= len(token):
                raise _Bad("description has an invalid escape at the end", with_field=False)
            nxt = token[i + 1]
            if nxt == '"' or nxt == "\\":
                out.append(nxt)
                i += 2
                continue
            raise _Bad(f"description has an invalid escape \\{nxt} (only \\\" and \\\\ are allowed)", with_field=False)
        if c == '"':
            rest = token[i + 1:]
            if rest.strip() == "":
                return "".join(out)
            if rest.startswith("|"):
                raise _Bad("description must be the last field", with_field=False)
            raise _Bad('description must be quoted: a " inside it is written \\"', with_field=False)
        out.append(c)
        i += 1
    raise _Bad("description must be quoted: the closing \" is missing", with_field=False)


def _txt_header_value(key: str, value: str, plan: TxFilePlan):
    if key == "version":
        if value != str(SUPPORTED_VERSION):
            raise _Bad("version must be 1", with_field=False)
        plan.version = SUPPORTED_VERSION
    elif key == "network":
        if value != NETWORK:
            raise _Bad(f'network "{value}" does not match this node ("{NETWORK}")', with_field=False)
        plan.network = value
    elif key == "from":
        plan.sources = _txt_sources(value)
    elif key == "fee":
        plan.fee = _txt_fee(value)
    elif key == "secrets_save":
        if value.lower() not in ("true", "false"):
            raise _Bad("secrets_save must be true or false", with_field=False)
        plan.secrets_save = value.lower() == "true"
    elif key == "change":
        if value.lower() == "auto":
            plan.change = "auto"
        else:
            try:
                plan.change = _check_address(value)
            except _Bad:
                raise _Bad('change must be "auto" or a valid Tencoin address', with_field=False)


def _txt_sources(value: str) -> Optional[List[Source]]:
    if value.strip().lower() == "auto":
        return None
    items = [part.strip() for part in value.split(",")]
    if any(i.lower() == "auto" for i in items):
        raise _Bad('"auto" cannot be combined with other sources', with_field=False)
    out: List[Source] = []
    for item in items:
        low = item.lower()
        if low.startswith("address:") and item[8:].strip():
            try:
                out.append(Source("address", _check_address(item[8:].strip())))
            except _Bad:
                raise _Bad(f'source "{item}": the address is not a valid Tencoin address', with_field=False)
        elif low.startswith("label:") and item[6:].strip():
            out.append(Source("label", item[6:].strip()))
        else:
            raise _Bad("source must be address:<addr> or label:<name> "
                       "(a label with a comma or spaces at its ends cannot be written in a .txt file: use "
                       "address: or the .json format)", with_field=False)
    return out


def _txt_fee(value: str) -> FeeSpec:
    low = value.strip()
    if low.lower() == "auto":
        return FeeSpec("auto")
    if low.lower().startswith("rate:"):
        try:
            return FeeSpec("rate", rate=_parse_rate(low[5:].strip()))
        except _Bad as e:
            raise _Bad(f"fee rate {e.reason}", with_field=False)
    if low.lower().startswith("fixed:"):
        text = low[6:].strip()
        if not _DIGITS.match(text):
            raise _Bad("fixed fee must be a positive integer number of Tenos", with_field=False)
        try:
            return FeeSpec("fixed", fixed=_parse_fixed(int(text)))
        except _Bad as e:
            raise _Bad(f"fixed fee {e.reason}", with_field=False)
    raise _Bad("fee must be auto, rate:<teno_per_byte> or fixed:<tenos>", with_field=False)


def _parse_txt(text: str, name: str) -> TxFilePlan:
    plan = TxFilePlan(format="txt")
    seen_headers: set = set()
    version_seen = False
    lines = text.split("\n")

    for number, raw in enumerate(lines, 1):
        loc = f"{name} line {number}"
        line = raw[:-1] if raw.endswith("\r") else raw
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        first_eq = stripped.find("=")
        before_eq = stripped[:first_eq] if first_eq >= 0 else stripped
        is_header_shape = first_eq >= 0 and "|" not in before_eq

        if is_header_shape:
            key, value = before_eq.strip(), stripped[first_eq + 1:].strip()
            if key not in _TXT_HEADERS:
                raise TxFileError(f'unknown header "{key}" (the header fields are '
                                  f'{", ".join(_TXT_HEADERS)})', loc)
            if plan.outputs:
                raise TxFileError("header fields must come before the first output", loc)
            if key in seen_headers:
                raise TxFileError(f'duplicate header "{key}"', loc)
            seen_headers.add(key)
            try:
                _txt_header_value(key, value, plan)
            except _Bad as e:
                raise TxFileError(e.reason if not e.with_field else f"{key} {e.reason}", loc)
            if key == "version":
                version_seen = True
            continue

        # ---- an output line ----------------------------------------------------------------------
        if not version_seen:
            raise TxFileError("version is required (put version=1 before the first output)", loc)
        plan.outputs.append(_parse_txt_output(stripped, len(plan.outputs), loc))
        if len(plan.outputs) > MAX_FILE_OUTPUTS:
            raise TxFileError(f"at most {MAX_FILE_OUTPUTS} outputs are allowed", loc)

    if not version_seen:
        raise TxFileError("version is required (put version=1 at the top)", name)
    if not plan.outputs:
        raise TxFileError("at least one output is required", name)
    return plan


def _parse_txt_output(line: str, index: int, loc: str) -> OutputSpec:
    marker = "|description="
    at = line.find(marker)
    head = line if at < 0 else line[:at]
    parts = head.split("|")
    otype = parts[0].strip()
    if otype not in OUTPUT_TYPES:
        raise TxFileError(f'unknown output type "{otype}" (use {", ".join(OUTPUT_TYPES)})', loc)
    required, _optional = OUTPUT_TYPES[otype]
    allowed = required + (SECRET_FIELDS if otype in SECRET_TYPES else ())

    raw_values: Dict[str, str] = {}
    for piece in parts[1:]:
        piece = piece.strip()
        if not piece:
            continue
        if "=" not in piece:
            raise TxFileError(f'field "{piece}" must be written name=value', loc)
        key, value = piece.split("=", 1)
        key, value = key.strip(), value.strip()
        if key == "description":                   # a description written without its leading "|"
            raise TxFileError("description must be the last field", loc)
        if key not in allowed:
            raise TxFileError(f'unknown field "{key}" for output type "{otype}"', loc)
        if key in raw_values:
            raise TxFileError(f'duplicate field "{key}"', loc)
        if value == "":
            raise TxFileError(f'field "{key}" has no value', loc)
        raw_values[key] = value

    description = ""
    if at >= 0:
        try:
            description = _check_description(_unquote_description(line[at + len(marker):].lstrip()))
        except _Bad as e:
            raise TxFileError(e.reason if not e.with_field else f"description {e.reason}", loc)

    values: Dict[str, object] = {}
    for key in required:
        if key not in raw_values:
            raise TxFileError(f'missing required field "{key}"', loc)
        text = raw_values[key]
        try:
            if key in ("amount_tenos", "lock_time", "expiry_time"):
                if not _DIGITS.match(text):
                    if key == "amount_tenos":
                        raise _Bad("must be an integer")
                    raise _Bad(f"must be a positive integer (1 to {MAX_LOCK_TIME})")
                values[key] = _FIELD_CHECKS[key](int(text))
            elif key == "refund_address":
                values["refund_address"], values["refund_label"] = _check_refund_text(text)
            else:
                values[key] = _FIELD_CHECKS[key](text)
        except _Bad as e:
            raise TxFileError(e.reason if not e.with_field else f"{key} {e.reason}", loc)

    if otype in SECRET_TYPES:
        has_hash, has_secret = "secret_hash" in raw_values, "secret" in raw_values
        if has_hash and has_secret:
            raise TxFileError(MSG_SECRET_BOTH, loc)
        if not has_hash and not has_secret:
            raise TxFileError(MSG_SECRET_NONE, loc)
        try:
            if has_hash:
                values["secret_hash"] = _check_secret_hash(raw_values["secret_hash"])
            elif raw_values["secret"] == GENERATE_NEW:
                values["generate_secret"] = True
            else:
                values["secret"] = _check_secret(raw_values["secret"])
        except _Bad as e:
            key = "secret_hash" if has_hash else "secret"
            raise TxFileError(e.reason if not e.with_field else f"{key} {e.reason}", loc)
    return _build_output(index, otype, values, description, loc, "txt")


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

class _Obj(dict):
    """A parsed JSON object that remembers keys it saw twice."""
    dups: List[str]


class _FloatText(str):
    """A JSON number with a fraction or exponent, kept as its TEXT (a float is never computed with)."""


def _object_hook(pairs):
    obj = _Obj()
    obj.dups = []
    for key, value in pairs:
        if key in obj:
            obj.dups.append(key)
        obj[key] = value
    return obj


def _reject_constant(name):
    raise ValueError(f"{name} is not valid JSON")


def _jerr(path: str, reason: str) -> TxFileError:
    return TxFileError(reason, path)


def _no_dups(obj: _Obj, path: str):
    if obj.dups:
        raise _jerr(path, f'duplicate key "{obj.dups[0]}"')


def _no_unknown(obj: dict, allowed: Tuple[str, ...], path: str):
    for key in obj:
        if key not in allowed:
            raise _jerr(f"{path}.{key}" if path != "$" else f"$.{key}", f'unknown key "{key}"')


def _jcheck(check, value, path: str, field_name: str):
    try:
        return check(value)
    except _Bad as e:
        raise _jerr(path, e.reason)


def _parse_json(text: str, name: str) -> TxFilePlan:
    try:
        doc = json.loads(text, object_pairs_hook=_object_hook, parse_float=_FloatText, parse_constant=_reject_constant)
    except json.JSONDecodeError as e:
        raise TxFileError(f"not valid JSON: {e.msg}", f"{name} line {e.lineno} column {e.colno}") from None
    except ValueError as e:
        raise TxFileError(f"not valid JSON: {e}", name) from None
    if not isinstance(doc, _Obj):
        raise _jerr("$", "the file must contain one JSON object")
    _no_dups(doc, "$")
    _no_unknown(doc, _JSON_KEYS, "$")

    plan = TxFilePlan(format="json")
    if "version" not in doc:
        raise _jerr("$", "version is required")
    if isinstance(doc["version"], bool) or doc["version"] != SUPPORTED_VERSION or not isinstance(doc["version"], int):
        raise _jerr("$.version", "version must be 1")
    if "network" in doc:
        if doc["network"] != NETWORK:
            shown = doc["network"] if isinstance(doc["network"], str) else json.dumps(doc["network"])
            raise _jerr("$.network", f'network "{shown}" does not match this node ("{NETWORK}")')
        plan.network = NETWORK

    if "funding" in doc:
        plan.sources = _json_funding(doc["funding"])
    if "fee" in doc:
        plan.fee = _json_fee(doc["fee"])
    if "change" in doc:
        plan.change = _json_change(doc["change"])
    if "secrets_save" in doc:
        if not isinstance(doc["secrets_save"], bool):
            raise _jerr("$.secrets_save", "secrets_save must be true or false (a JSON boolean)")
        plan.secrets_save = doc["secrets_save"]

    outputs = doc.get("outputs")
    if outputs is None or outputs == []:
        raise _jerr("$.outputs", "at least one output is required")
    if not isinstance(outputs, list):
        raise _jerr("$.outputs", "must be a list of outputs")
    if len(outputs) > MAX_FILE_OUTPUTS:
        raise _jerr("$.outputs", f"at most {MAX_FILE_OUTPUTS} outputs are allowed")
    for i, item in enumerate(outputs):
        plan.outputs.append(_json_output(item, i))
    return plan


def _json_funding(value) -> Optional[List[Source]]:
    path = "$.funding"
    if not isinstance(value, _Obj):
        raise _jerr(path, 'must be an object such as {"sources": "auto"}')
    _no_dups(value, path)
    _no_unknown(value, ("sources",), path)
    if "sources" not in value:
        raise _jerr(path, 'sources is required (use "auto" or a list)')
    sources = value["sources"]
    path = "$.funding.sources"
    if sources == "auto":
        return None
    if not isinstance(sources, list):
        raise _jerr(path, 'must be "auto" or a list of {"type", "value"} items')
    if not sources:
        raise _jerr(path, 'sources must not be empty (use "auto")')
    out: List[Source] = []
    for i, item in enumerate(sources):
        ipath = f"{path}[{i}]"
        if isinstance(item, str) and item.strip().lower() == "auto":
            raise _jerr(ipath, '"auto" cannot be combined with other sources')
        if not isinstance(item, _Obj):
            raise _jerr(ipath, 'must be an object {"type": "address" | "label", "value": "..."}')
        _no_dups(item, ipath)
        _no_unknown(item, ("type", "value"), ipath)
        kind, val = item.get("type"), item.get("value")
        if kind not in ("address", "label"):
            raise _jerr(f"{ipath}.type", 'source must be address:<addr> or label:<name> (type "address" or "label")')
        if not isinstance(val, str) or not val.strip():
            raise _jerr(f"{ipath}.value", "must be a non-empty string")
        if kind == "address":
            val = val.strip()
            if not validate_address(val).get("isvalid"):
                raise _jerr(f"{ipath}.value", "is not a valid Tencoin address")
        out.append(Source(kind, val))
    return out


def _json_fee(value) -> FeeSpec:
    path = "$.fee"
    if not isinstance(value, _Obj):
        raise _jerr(path, 'must be an object such as {"mode": "auto"}')
    _no_dups(value, path)
    _no_unknown(value, ("mode", "value"), path)
    mode = value.get("mode")
    if mode == "auto":
        if "value" in value:
            raise _jerr(f"{path}.value", 'is not allowed with mode "auto"')
        return FeeSpec("auto")
    if mode == "rate":
        if "value" not in value:
            raise _jerr(path, 'mode "rate" needs a value (Teno per byte)')
        v = value["value"]
        if isinstance(v, bool) or not isinstance(v, (str, int)):
            raise _jerr(f"{path}.value", "must be a decimal string such as \"5\" or \"3.75\"")
        return FeeSpec("rate", rate=_jcheck(_parse_rate, str(v), f"{path}.value", "value"))
    if mode == "fixed":
        if "value" not in value:
            raise _jerr(path, 'mode "fixed" needs a value (Tenos)')
        return FeeSpec("fixed", fixed=_jcheck(_parse_fixed, value["value"], f"{path}.value", "value"))
    raise _jerr(f"{path}.mode", 'must be "auto", "rate" or "fixed"')


def _json_change(value) -> str:
    path = "$.change"
    if not isinstance(value, _Obj):
        raise _jerr(path, 'must be an object such as {"address": "auto"}')
    _no_dups(value, path)
    _no_unknown(value, ("address",), path)
    addr = value.get("address", "auto")
    if addr == "auto":
        return "auto"
    if not isinstance(addr, str) or not validate_address(addr).get("isvalid"):
        raise _jerr(f"{path}.address", 'must be "auto" or a valid Tencoin address')
    return addr


def _json_refund(value, path: str) -> Tuple[Optional[str], Optional[str]]:
    """JSON refund_address: {"type": "address" | "label", "value": "..."} or a plain address string -> (address, label)."""
    if isinstance(value, str):
        return _jcheck(_check_address, value, path, "refund_address"), None
    if not isinstance(value, _Obj):
        raise _jerr(path, 'must be {"type": "address" | "label", "value": "..."} or an address')
    _no_dups(value, path)
    for key in value:
        if key not in ("type", "value"):
            hint = " (a label is looked up in the open wallet only)" if key == "wallet" else ""
            raise _jerr(f"{path}.{key}", f'unknown key "{key}"{hint}')
    kind, val = value.get("type"), value.get("value")
    if kind not in ("address", "label"):
        raise _jerr(f"{path}.type", 'must be "address" or "label"')
    if not isinstance(val, str) or not val.strip():
        raise _jerr(f"{path}.value", "must be a non-empty string")
    if kind == "label":
        return None, val.strip()
    return _jcheck(_check_address, val.strip(), f"{path}.value", "value"), None


def _json_output(item, index: int) -> OutputSpec:
    path = f"$.outputs[{index}]"
    if not isinstance(item, _Obj):
        raise _jerr(path, "must be an object")
    _no_dups(item, path)
    otype = item.get("type")
    if not isinstance(otype, str) or otype not in OUTPUT_TYPES:
        raise _jerr(f"{path}.type", f'unknown output type "{otype}" (use {", ".join(OUTPUT_TYPES)})'
                    if isinstance(otype, str) else f"type is required (use {', '.join(OUTPUT_TYPES)})")
    required, _optional = OUTPUT_TYPES[otype]
    json_names = {("to_address" if k == "to" else k): k for k in required}
    allowed = ("type",) + tuple(json_names) + (SECRET_FIELDS if otype in SECRET_TYPES else ()) + ("description",)
    for key in item:
        if key not in allowed:
            raise _jerr(f"{path}.{key}", f'unknown field "{key}" for output type "{otype}"')

    values: Dict[str, object] = {}
    for jname, key in json_names.items():
        if jname not in item:
            raise _jerr(path, f'missing required field "{jname}"')
        if key == "refund_address":
            values["refund_address"], values["refund_label"] = _json_refund(item[jname], f"{path}.{jname}")
        else:
            values[key] = _jcheck(_FIELD_CHECKS[key], item[jname], f"{path}.{jname}", jname)

    if otype in SECRET_TYPES:
        has_hash, has_secret = "secret_hash" in item, "secret" in item
        if has_hash and has_secret:
            raise _jerr(path, MSG_SECRET_BOTH)
        if not has_hash and not has_secret:
            raise _jerr(path, MSG_SECRET_NONE)
        if has_hash:
            values["secret_hash"] = _jcheck(_check_secret_hash, item["secret_hash"], f"{path}.secret_hash", "secret_hash")
        elif item["secret"] == GENERATE_NEW:
            values["generate_secret"] = True
        else:
            values["secret"] = _jcheck(_check_secret, item["secret"], f"{path}.secret", "secret")

    description = ""
    if "description" in item:
        description = _jcheck(_check_description, item["description"], f"{path}.description", "description")
    return _build_output(index, otype, values, description, path, "json")


# ---------------------------------------------------------------------------
# entry points
# ---------------------------------------------------------------------------

def format_for_path(path) -> str:
    """'txt' or 'json' from the file extension (case-insensitive); anything else is a TxFileError."""
    ext = Path(str(path)).suffix
    low = ext.lower()
    if low == ".txt":
        return "txt"
    if low == ".json":
        return "json"
    raise TxFileError(f'unsupported file type "{ext}" (use .txt or .json)')


def parse_text(text: str, fmt: str, name: str = "file") -> TxFilePlan:
    """Parse the text of a transaction description file. `name` appears in TXT locators."""
    if fmt == "txt":
        return _parse_txt(text, name)
    if fmt == "json":
        return _parse_json(text, name)
    raise TxFileError(f'unsupported file type "{fmt}" (use .txt or .json)')


def decode_bytes(raw: bytes) -> str:
    """UTF-8, a leading BOM ignored."""
    if len(raw) > MAX_TX_FILE_BYTES:
        raise TxFileError(f"the file is larger than {MAX_TX_FILE_BYTES // (1 << 20)} MiB")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise TxFileError("the file is not valid UTF-8 text") from None


def read_file(path) -> Tuple[str, Path]:
    """(text, absolute path). Clear errors for a missing file, a directory, no permission, a size over the limit."""
    p = Path(str(path)).expanduser()
    try:
        absolute = p.resolve(strict=False)
    except OSError:
        absolute = p.absolute()
    if not p.exists():
        raise TxFileError(f'cannot read "{absolute}": no such file')
    if not p.is_file():
        raise TxFileError(f'cannot read "{absolute}": it is not a file')
    try:
        with open(p, "rb") as fh:
            raw = fh.read(MAX_TX_FILE_BYTES + 1)
    except PermissionError:
        raise TxFileError(f'cannot read "{absolute}": permission denied') from None
    except OSError as e:
        raise TxFileError(f'cannot read "{absolute}": {e.strerror or e}') from None
    return decode_bytes(raw), absolute


def parse_file(path) -> Tuple[TxFilePlan, Path]:
    """Read and parse a .txt / .json file: (plan, absolute path). Raises TxFileError."""
    fmt = format_for_path(path)                       # the extension is judged first, before the file is opened
    text, absolute = read_file(path)
    return parse_text(text, fmt, Path(str(path)).name), absolute
