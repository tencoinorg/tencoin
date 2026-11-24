"""
Output descriptors (BIP-380) and P2PK public-key input.  Pure Python, no Qt, no network.

What this module knows
----------------------
P2PK has no address format of its own: a pay-to-public-key output simply holds  <public key> OP_CHECKSIG.
Tencoin Core therefore writes such an output as its descriptor,  pk(<public_key_hex>),  everywhere an
address is shown or stored.  Two spellings are accepted wherever a destination is typed:

    pk(<public_key_hex>)        the descriptor (an optional  #checksum  is verified when given)
    <public_key_hex>            the bare public key

and nothing else.  The public key may be COMPRESSED (33 bytes, 66 hex digits, starts 02 / 03) or
UNCOMPRESSED (65 bytes, 130 hex digits, starts 04).  The two forms of the same key are two different
outputs (two different scripts), so the form that was typed is the form that is used.  A key that is not
a point on secp256k1, a hybrid key (06 / 07), a wrong length or a bad checksum is refused with a message
that says which of those it is.

getdescriptorinfo
-----------------
descriptor_info() implements the RPC of the same name (see rpc/commands.py):

    getdescriptorinfo "pk(0279be66...1798)"
    { "descriptor": "pk(0279be66...1798)#gn28ywm7", "checksum": "gn28ywm7", "isrange": false,
      "issolvable": true, "hasprivatekeys": false }

Supported expressions (a single, non-ranged key; hex public keys, or WIF private keys which are removed
from the returned descriptor exactly like Bitcoin Core does):

    pk(KEY)   pkh(KEY)   wpkh(KEY)   sh(wpkh(KEY))   addr(ADDRESS)   raw(HEX)

Not supported (a clear error is returned): extended keys (xpub / xprv), key origins [fingerprint/path],
derivation ranges (/*), multi() / sortedmulti(), taproot and miniscript.
"""

import re
from typing import Optional, Tuple

from .constants import OP_CHECKSIG

# ---------------------------------------------------------------------------------------------- BIP-380
INPUT_CHARSET = ("0123456789()[],'/*abcdefgh@:$%{}"
                 "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
                 "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ")
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GENERATOR = (0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd)


def _polymod(symbols) -> int:
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = ((chk & 0x7ffffffff) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GENERATOR[i]
    return chk


def _expand(text: str):
    groups, symbols = [], []
    for ch in text:
        v = INPUT_CHARSET.find(ch)
        if v < 0:
            return None
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    return symbols


def descriptor_checksum(descriptor: str) -> Optional[str]:
    """The 8-character checksum of a descriptor WITHOUT its #checksum part; None if it has a character
    that may not appear in a descriptor."""
    symbols = _expand(descriptor)
    if symbols is None:
        return None
    checksum = _polymod(symbols + [0] * 8) ^ 1
    return "".join(CHECKSUM_CHARSET[(checksum >> (5 * (7 - i))) & 31] for i in range(8))


def add_checksum(descriptor: str) -> str:
    return f"{descriptor}#{descriptor_checksum(descriptor)}"


def split_checksum(text: str) -> Tuple[str, Optional[str]]:
    """(body, checksum_or_None).  A '#' that is not followed by exactly 8 checksum characters is an error."""
    if "#" not in text:
        return text, None
    body, _, check = text.rpartition("#")
    if len(check) != 8 or any(c not in CHECKSUM_CHARSET for c in check):
        raise DescriptorError("The checksum after '#' must be exactly 8 characters (letters and digits).")
    return body, check


class DescriptorError(ValueError):
    """The input is not a usable descriptor / public key. The message is meant for the user."""


# ---------------------------------------------------------------------------------------------- public keys
_HEX = re.compile(r"^[0-9a-fA-F]+$")


def _on_curve(x: int, y: int) -> bool:
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    return (y * y - x * x * x - 7) % p == 0


def parse_pubkey_hex(text: str) -> bytes:
    """
    A public key given as hex, checked completely: length, prefix byte and that the point is on the curve.
    Returns the bytes (33 compressed / 65 uncompressed). Raises DescriptorError with the exact reason.
    """
    s = (text or "").strip()
    if not s:
        raise DescriptorError("The public key is empty.")
    if not _HEX.match(s):
        raise DescriptorError("A public key is written in hexadecimal (digits 0-9 and letters a-f only).")
    if len(s) % 2:
        raise DescriptorError("A public key has an even number of hex digits; this one has an odd number.")
    raw = bytes.fromhex(s)
    if len(raw) == 33:
        if raw[0] not in (0x02, 0x03):
            raise DescriptorError(
                f"A 33-byte (compressed) public key must start with 02 or 03, this one starts with {raw[:1].hex()}.")
    elif len(raw) == 65:
        if raw[0] in (0x06, 0x07):
            raise DescriptorError("Hybrid public keys (prefix 06 / 07) are not accepted.")
        if raw[0] != 0x04:
            raise DescriptorError(
                f"A 65-byte (uncompressed) public key must start with 04, this one starts with {raw[:1].hex()}.")
    else:
        raise DescriptorError(
            f"A public key is 33 bytes (66 hex digits, compressed) or 65 bytes (130 hex digits, uncompressed); "
            f"this one has {len(raw)} bytes ({len(s)} digits).")
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    x = int.from_bytes(raw[1:33], "big")
    if x >= p:
        raise DescriptorError("This is not a valid public key: its X coordinate is outside the curve's field.")
    if len(raw) == 33:
        y_sq = (x * x * x + 7) % p
        y = pow(y_sq, (p + 1) // 4, p)
        if (y * y) % p != y_sq:
            raise DescriptorError("This is not a valid public key: it is not a point on the secp256k1 curve.")
    else:
        y = int.from_bytes(raw[33:], "big")
        if y >= p or not _on_curve(x, y):
            raise DescriptorError("This is not a valid public key: it is not a point on the secp256k1 curve.")
    return raw


def is_compressed_pubkey(pubkey: bytes) -> bool:
    return len(pubkey) == 33


def p2pk_script(pubkey: bytes) -> bytes:
    """<push pubkey> OP_CHECKSIG  (35 bytes for a compressed key, 67 for an uncompressed one)."""
    pubkey = bytes(pubkey)
    if len(pubkey) not in (33, 65):
        raise DescriptorError("A public key is 33 or 65 bytes long.")
    return bytes([len(pubkey)]) + pubkey + bytes([OP_CHECKSIG])


def pubkey_from_p2pk_script(script: bytes) -> Optional[bytes]:
    """The public key of a P2PK scriptPubKey, or None if `script` is not one (shape only, no curve check)."""
    s = bytes(script or b"")
    if len(s) == 35 and s[0] == 0x21 and s[-1] == OP_CHECKSIG and s[1] in (0x02, 0x03):
        return s[1:-1]
    if len(s) == 67 and s[0] == 0x41 and s[-1] == OP_CHECKSIG and s[1] == 0x04:
        return s[1:-1]
    return None


def p2pk_address(pubkey: bytes) -> str:
    """The canonical text of a P2PK 'address': pk(<lower-case hex>)."""
    return f"pk({bytes(pubkey).hex()})"


# ---------------------------------------------------------------------------------------------- Pay To input
_PK_RE = re.compile(r"^pk\((.*)\)$", re.DOTALL)
PK_WORD = re.compile(r"^pk\s*\(", re.IGNORECASE)


def looks_like_p2pk_input(text: str) -> bool:
    """Is this meant to be a P2PK destination?  (pk(...) form, or a bare hex string of public-key length.)
    Only decides which parser to use; parse_p2pk_input() then judges it strictly."""
    s = (text or "").strip()
    if PK_WORD.match(s):
        return True
    # 66 / 130 characters is the length of a hex public key and of no address format (Base58 addresses are 34
    # characters, Bech32 ones 42-62), so a text of that length IS meant as a key -- a typo in it is reported as such.
    return len(s) in (66, 130) and " " not in s


def parse_p2pk_input(text: str) -> bytes:
    """
    The public key of a P2PK destination typed in either accepted form:

        pk(<public_key_hex>)     (optionally followed by  #checksum, which must then be right)
        <public_key_hex>

    Returns the public key bytes; raises DescriptorError (message ready to show) for anything else.
    """
    s = (text or "").strip()
    if not s:
        raise DescriptorError("Enter a public key as  pk(<public_key_hex>)  or as <public_key_hex>.")
    if PK_WORD.match(s):
        body, check = split_checksum(s)
        if check is not None and descriptor_checksum(body) != check:
            raise DescriptorError("The descriptor checksum is wrong: the text was mistyped or damaged.")
        m = _PK_RE.match(body)                       # case-sensitive: the descriptor function name is  pk
        if not m:
            raise DescriptorError("Write it as  pk(<public_key_hex>)  - lower-case  pk,  one pair of parentheses and "
                                  "nothing else inside.")
        inner = m.group(1)
        if "(" in inner or ")" in inner:
            raise DescriptorError("Only a plain public key is allowed inside pk( ... ).")
        return parse_pubkey_hex(inner)
    return parse_pubkey_hex(s)


# ---------------------------------------------------------------------------------------------- getdescriptorinfo
def _strip_private_key(token: str):
    """(public_key_hex, had_private_key) for a hex public key or a WIF private key."""
    token = token.strip()
    if token and _HEX.match(token):
        return parse_pubkey_hex(token).hex(), False
    # WIF private key -> its public key (Core also strips private keys from the returned descriptor)
    from ..wallet import privkey as _pk                       # local import: wallet depends on utils
    from ..keys.ec import privkey_to_pubkey
    try:
        parsed = _pk.parse_private_key(token)
    except _pk.PrivateKeyError as e:
        raise DescriptorError(f"Not a public key and not a private key either: {e}")
    if parsed.source != "wif":
        raise DescriptorError("A private key inside a descriptor must be in WIF form.")
    return privkey_to_pubkey(parsed.key, compressed=parsed.compressed).hex(), True


_FUNC_RE = re.compile(r"^([a-z0-9]+)\((.*)\)$", re.DOTALL)


def descriptor_info(text: str) -> dict:
    """
    The result of getdescriptorinfo for `text` (a descriptor with or without #checksum).
    Raises DescriptorError (message ready to show).
    """
    s = (text or "").strip()
    if not s:
        raise DescriptorError("Descriptor is empty.")
    body, given = split_checksum(s)
    if _expand(body) is None:
        raise DescriptorError("The descriptor contains a character that is not allowed in a descriptor.")
    if given is not None and descriptor_checksum(body) != given:
        raise DescriptorError(
            f"Provided checksum '{given}' does not match computed checksum '{descriptor_checksum(body)}'.")

    had_private = False
    solvable = True

    def key_part(token: str) -> str:
        nonlocal had_private
        if any(c in token for c in "[]/*"):
            raise DescriptorError("Key origins, derivation paths and ranges are not supported; "
                                  "give a single public key.")
        if token[:4].lower() in ("xpub", "xprv", "tpub", "tprv") or token[:2] in ("tp", "xp"):
            raise DescriptorError("Extended keys (xpub / xprv) are not supported here; give a single public key.")
        pub, was_private = _strip_private_key(token)
        had_private = had_private or was_private
        return pub

    m = _FUNC_RE.match(body)
    if not m:
        raise DescriptorError(f"'{body}' is not a descriptor: expected a function such as pk(KEY).")
    func, inner = m.group(1), m.group(2)

    if func == "pk":
        canonical = f"pk({key_part(inner)})"
    elif func == "pkh":
        canonical = f"pkh({key_part(inner)})"
    elif func == "wpkh":
        pub = key_part(inner)
        if len(bytes.fromhex(pub)) != 33:
            raise DescriptorError("wpkh() needs a compressed public key (SegWit does not allow uncompressed keys).")
        canonical = f"wpkh({pub})"
    elif func == "sh":
        inner_match = _FUNC_RE.match(inner)
        if not inner_match or inner_match.group(1) != "wpkh":
            raise DescriptorError("Only sh(wpkh(KEY)) is supported inside sh().")
        pub = key_part(inner_match.group(2))
        if len(bytes.fromhex(pub)) != 33:
            raise DescriptorError("wpkh() needs a compressed public key (SegWit does not allow uncompressed keys).")
        canonical = f"sh(wpkh({pub}))"
    elif func == "addr":
        from .addresses import validate_address
        info = validate_address(inner)
        if not info.get("isvalid") or info.get("type") == "p2pk":
            raise DescriptorError(f"Address is not valid: {inner!r}")
        canonical = f"addr({inner})"
        solvable = False
    elif func == "raw":
        if not _HEX.match(inner) or len(inner) % 2:
            raise DescriptorError("raw() needs an even number of hex digits.")
        canonical = f"raw({inner.lower()})"
        solvable = False
    else:
        raise DescriptorError(f"Unsupported descriptor function '{func}'. "
                              f"Supported: pk, pkh, wpkh, sh(wpkh), addr, raw.")

    checksum = descriptor_checksum(canonical)
    return {
        "descriptor": f"{canonical}#{checksum}",
        "checksum": checksum,
        "isrange": False,
        "issolvable": solvable,
        "hasprivatekeys": had_private,
    }
