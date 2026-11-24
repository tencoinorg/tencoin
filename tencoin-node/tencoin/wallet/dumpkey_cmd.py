"""
dumpprivkey "address_or_label": show the private key (WIF) of one address of the OPEN wallet.

Console-only (see gui/console_widget.py), never reachable over HTTP/CLI RPC. This module holds everything
that is not Qt, so it can be unit-tested:

  parse_command(text)        -> the single argument, or DumpKeyError (usage)
  resolve_target(wallet, a)  -> the wallet address row to dump. An address is an ADDRESS lookup only; anything
                                else is a LABEL lookup. A label that belongs to several addresses reveals
                                nothing (AmbiguousLabelError lists them). Needs no password, no secret.
  dump_private_key(...)      -> decrypts the .tcw AGAIN with the password (the caller runs this in a worker
                                thread: the KDF is slow), derives the key and returns the result dict.

The key is never logged. The command line (an address or a label) is not secret; only the output is.
"""

import shlex
from typing import Dict, List, Optional

from . import hd_wallet, tcb
from .privkey import encode_wif, imported_keys_of, signing_secret
from .tcw import load_wallet
from ..utils.addresses import validate_address
from ..utils.hd import pubkey_to_address_for_type

USAGE = 'dumpprivkey "address_or_label"'

HELP = (
    "dumpprivkey \"address_or_label\"\n"
    "\n"
    "Shows the private key (WIF) of one address of the OPEN wallet. Console only.\n"
    "\n"
    "Arguments:\n"
    "  address_or_label   an address of the open wallet, or a label. A label that belongs to more than\n"
    "                     one address shows nothing but the list of its addresses: run the command again\n"
    "                     with one of them.\n"
    "\n"
    "You are asked for the wallet password again. The result is secret: anyone who has the key can spend\n"
    "every coin sent to the address. It is never written to the log or to the history; `clear` wipes the\n"
    "console. A wallet that is watch-only has no keys to show.\n"
    "\n"
    "Result:  address, address_type, label, private_key (WIF), format, compressed, source (hd|imported),\n"
    "         derivation_path (hd only), note.\n"
    "\n"
    "Examples:\n"
    "  dumpprivkey \"tc1q...\"\n"
    "  dumpprivkey \"savings\"\n"
    "  dumpprivkey \"pk(0279be66...1798)\"      (a p2pk key: its public key, as pk(...) or bare)\n"
)

_WARNING = ("WARNING: the private key below gives full control over this address. Keep it secret. "
            "Use `clear` to wipe this console when you are done.")


class DumpKeyError(Exception):
    """A problem whose message can be shown to the user as it is."""


class AmbiguousLabelError(DumpKeyError):
    """The label belongs to several addresses; the message lists them. No key was touched."""


def parse_command(text: str) -> str:
    """`dumpprivkey "x"` -> x. Exactly one argument; quotes are optional (a label may contain spaces only
    when quoted). Raises DumpKeyError(usage) otherwise."""
    line = (text or "").strip()
    body = line[len("dumpprivkey"):] if line.lower().startswith("dumpprivkey") else line
    body = body.strip()
    if not body:
        raise DumpKeyError(f"Usage: {USAGE}")
    try:
        parts = shlex.split(body, posix=True)
    except ValueError:
        raise DumpKeyError(f"Usage: {USAGE}   (unbalanced quotes)")
    if len(parts) != 1 or not parts[0].strip():
        raise DumpKeyError(f"Usage: {USAGE}   (give one address or one label; quote a label that has spaces)")
    return parts[0].strip()


def _kind(row: dict) -> str:
    return "imported" if row.get("chain") == hd_wallet.CHAIN_IMPORTED else "hd"


def _describe_row(row: dict) -> str:
    where = "imported"
    if _kind(row) == "hd":
        where = "hd  " + hd_wallet.address_path(row["addr_type"], row["chain"], row["idx"])
    return f"{row['address']}   {row['addr_type']:<7}  {where}"


def _norm_label(s: Optional[str]) -> str:
    return (s or "").strip().casefold()


def resolve_target(wallet: Optional[dict], argument: str) -> dict:
    """
    The address row (tcb.get_address_row shape) to dump. Needs the wallet to be open and able to hold keys.
    Never touches a secret. Raises DumpKeyError (AmbiguousLabelError for a label with 2+ addresses).
    """
    if not wallet or not wallet.get("_tcb_path"):
        raise DumpKeyError("dumpprivkey: no wallet is open. Open one first (File > Wallet > Open Wallet).")
    if wallet.get("is_watch_only"):
        raise DumpKeyError("dumpprivkey: this wallet is watch-only; it holds no private keys to show.")
    arg = (argument or "").strip()
    if not arg:
        raise DumpKeyError(f"Usage: {USAGE}")

    conn = tcb.open_tcb(wallet["_tcb_path"])
    try:
        info = validate_address(arg)
        if info.get("isvalid"):
            lookup = info["address"] if info.get("type") == "p2pk" else arg     # pk(<hex>) / bare key -> canonical text
            row = tcb.get_address_row(conn, lookup)
            if row is None:
                raise DumpKeyError(f"address {arg} is not in the open wallet")
            return row
        wanted = _norm_label(arg)
        matches = [r for r in tcb.list_addresses(conn) if wanted and _norm_label(r.get("label")) == wanted]
    finally:
        conn.close()

    if not matches:
        raise DumpKeyError(f'no address or label "{arg}" in the open wallet')
    if len(matches) == 1:
        return matches[0]
    matches.sort(key=lambda r: (r["addr_type"], r["chain"], r["idx"]))
    lines: List[str] = [f'Label "{arg}" belongs to {len(matches)} addresses, so no key was shown. '
                        "Run dumpprivkey with one of these addresses:"]
    lines += ["  " + _describe_row(r) for r in matches]
    raise AmbiguousLabelError("\n".join(lines))


def dump_private_key(wallet: dict, password: str, row: dict) -> Dict:
    """
    Decrypt the wallet file again with `password` (TCWAuthError on a wrong one; the caller words it), derive
    the key of `row` from the FRESH payload and return the result dict. SLOW (the KDF): run in a thread.
    """
    payload = load_wallet(wallet["_path"], password)
    secret = signing_secret(payload)
    if secret is None:
        raise DumpKeyError("dumpprivkey: this wallet holds no private keys (it is watch-only).")

    source = _kind(row)
    compressed = True                       # HD-derived keys are always compressed
    if source == "imported":
        entry = next((e for e in imported_keys_of(payload) if e.get("address") == row["address"]), None)
        if entry is None:
            raise DumpKeyError(f"the private key of {row['address']} is not in the wallet file")
        compressed = bool(entry.get("compressed", True))

    key = hd_wallet.derive_private_key_for_address(secret, row)
    try:
        # Never show a key that does not own the address (a corrupt .tcb row, a wrong type, ...).
        pub = _pubkey(key, compressed)
        if pubkey_to_address_for_type(pub, row["addr_type"]) != row["address"]:
            raise DumpKeyError(f"the key derived for {row['address']} does not match that address; nothing was shown")
        wif = encode_wif(key, compressed)
    finally:
        key = b""                           # best effort: nothing keeps the raw bytes after this

    result = {
        "address": row["address"],
        "address_type": row["addr_type"],
        "label": row.get("label") or "",
        "private_key": wif,
        "format": "WIF",
        "compressed": compressed,
        "source": source,
    }
    if source == "hd":
        result["derivation_path"] = hd_wallet.address_path(row["addr_type"], row["chain"], row["idx"])
    result["note"] = ("Anyone who has this key can spend every coin sent to this address. Keep it secret. "
                      f'Re-import with: importprivkey "<private_key>" "{row["addr_type"]}"')
    return result


def warning_line() -> str:
    return _WARNING


def _pubkey(key: bytes, compressed: bool) -> bytes:
    from .privkey import privkey_to_pubkey
    return privkey_to_pubkey(key, compressed)
