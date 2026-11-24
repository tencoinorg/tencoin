"""
importprivkey -- the console command that adds a private key to the OPEN wallet.

Pure Python (no Qt) so it can be unit-tested; gui/console_widget.py only calls it. Like
getxpub it is a console-only command: the node's RPC knows nothing about wallets (the wallet
lives in the GUI), and a private key must never travel over the RPC port.

    importprivkey "<private_key>" "<type>" "<label>" "<compressed|uncompressed>"

    private_key   WIF or 64 hex digits -- the command recognises which by itself
    type          p2pkh | p2sh | p2wpkh | p2pk   (optional, default p2wpkh)
    label         free text                      (optional)
    compressed | uncompressed
                  the form of the public key     (optional; see below)

    importprivkey "PRIVATE_KEY" "p2pkh" "Cold Wallet"
    importprivkey "PRIVATE_KEY" "p2wpkh" "Savings"
    importprivkey "PRIVATE_KEY" "p2pk" "Old coins" "uncompressed"

What it does is described in wallet/imported.py: the key is saved (encrypted) in the open wallet's
.tcw, the address goes into the label list, and the wallet then uses it like any other address.
The wallet password is asked for because the .tcw has to be re-encrypted.

The console never shows or remembers the key: the echoed command line and the command history
carry "********" in its place (mask_command).
"""

import re
import shlex
from typing import Tuple

HELP = """importprivkey "<private_key>" ( "<type>" "<label>" "<compressed|uncompressed>" )

Adds a private key to the open wallet and saves it in the wallet file.

  private_key   WIF or 64 hex digits (recognised automatically)
  type          p2pkh (Legacy), p2sh (P2SH-SegWit), p2wpkh (Native SegWit) or p2pk (Pay-to-Public-Key);
                default p2wpkh
  label         a name for the address, shown in the Receive tab ("" for none)
  compressed | uncompressed
                the form of the public key. A 64-digit hex key has no flag of its own, so this decides
                (default: compressed). A WIF key already says which it is: asking for the other form is
                refused. Uncompressed is possible for p2pkh and p2pk only (SegWit needs compressed keys).

A p2pk key has no address format: the wallet shows it as its descriptor, pk(<public_key_hex>). It can
receive and send like any other address of the wallet (coins sent to the pk(...) text, or to the bare
public key, are found by it), with time locks, hash locks, dual locks and refund locks too.

  importprivkey "PRIVATE_KEY" "p2pkh" "Cold Wallet"
  importprivkey "PRIVATE_KEY" "p2wpkh" "Savings"
  importprivkey "PRIVATE_KEY" "p2pk" "Old coins" "uncompressed"
  importprivkey "PRIVATE_KEY" "p2pk" "" "compressed"

The wallet password is asked for (the wallet file is re-encrypted with the new key in it).
The previous version of the file is deleted only after the new one has been read back
successfully. A key of another network, a bad checksum or an out-of-range value is refused
and nothing is saved. Coins sent to the key's address are then part of the wallet; whatever
is left over by a payment from them returns to the same address."""

_FIRST_ARG = re.compile(r"""^(\s*importprivkey\s+)("[^"]*"|'[^']*'|\S+)(.*)$""", re.IGNORECASE | re.DOTALL)


class ImportCommandError(Exception):
    """The command line could not be understood (the message is meant for the user)."""


def mask_command(text: str) -> str:
    """The command line with its private key hidden, for the console echo and the history."""
    m = _FIRST_ARG.match(text or "")
    if not m:
        return text
    return f'{m.group(1)}"********"{m.group(3)}'


_KEY_WIF = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{51,52}$")
_KEY_HEX = re.compile(r"^[0-9A-Fa-f]{64}$")
_TOKEN = re.compile(r"""[^\s"'\[\]{}(),]+""")


def _looks_like_key(token: str) -> bool:
    """The SHAPE of a private key (51-52 base58 characters, or exactly 64 hex digits). A mistyped key is hidden
    too: it is exactly as private as a right one."""
    return bool(_KEY_WIF.match(token) or _KEY_HEX.match(token))


def _mask_signrawtransaction(text: str) -> str:
    def repl(m):
        token = m.group(0)
        if token.lower().startswith("privkey:"):
            head, rest = token[:8], token[8:]
            return head + "********" if _looks_like_key(rest) else token
        return "********" if _looks_like_key(token) else token
    # Token boundaries are whitespace, quotes, brackets, parentheses and commas, so the (much longer) transaction hex never
    # matches and a key inside a JSON array or after `privkey:` is found.
    return _TOKEN.sub(repl, text)


def mask_secrets(text: str) -> str:
    """
    The command line with every private key hidden, for the console echo and the history:
      importprivkey "KEY" ...            -> the key argument becomes "********"
      signrawtransaction "HEX" KEY ...   -> every whole token shaped like a private key becomes ********
                                            (also in a JSON array, and after an optional `privkey:`)
    Any other command is returned unchanged.
    """
    m = re.match(r"^\s*([A-Za-z0-9_-]+)", text or "")           # the command word, also in  name(...)  form
    word = m.group(1).lower() if m else ""
    if word == "importprivkey":
        masked = mask_command(text)
        # the parenthesised form importprivkey("KEY") has no whitespace after the name: hide key-shaped words
        return masked if masked != text else _mask_signrawtransaction(text)
    if word == "signrawtransaction":
        return _mask_signrawtransaction(text)
    return text


def parse_command(text: str) -> Tuple[str, str, str, str]:
    """(private_key, type_or_empty, label, compression_or_empty) from the whole command line, quotes honoured."""
    try:
        parts = shlex.split(text or "")
    except ValueError:
        raise ImportCommandError("The quotes in this command do not match. Put the label in double quotes.\n\n" + HELP)
    args = parts[1:]
    if not args:
        raise ImportCommandError("Missing the private key.\n\n" + HELP)
    if len(args) > 4:
        raise ImportCommandError(
            "Too many arguments. A label with spaces must be in quotes.\n\n" + HELP)
    key = args[0]
    addr_type = args[1] if len(args) > 1 else ""
    label = args[2] if len(args) > 2 else ""
    compression = args[3] if len(args) > 3 else ""
    return key, addr_type, label, compression
