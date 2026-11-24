"""
getxpub -- the console command that shows the extended PUBLIC keys (xpubs) of the open wallet.

Pure Python (no Qt) so it can be unit-tested; gui/console_widget.py only calls it. It is a
console-only command: the node's RPC knows nothing about wallets (the wallet lives in the GUI).

    getxpub                 all three types of account 0 (a bundle: path + type + xpub each)
    getxpub p2pkh           the p2pkh xpub of account 0 (+ a reminder how to get other accounts)
    getxpub 0               the three xpubs of account 0
    getxpub 0 p2pkh         one xpub, with its path
    getxpub 1 p2pkh         any other account: derived from the wallet's seed

The order of the two words does not matter (`getxpub p2pkh 1` works too).

Where the answer comes from
  * account 0 is stored in the wallet's .tcb file, so it is simply read from there -- the
    wallet does not need to be unlocked (and no seed is touched);
  * any other account is NOT stored anywhere. It is derived on the spot from the seed:
    from_seed -> derive_path(m/<purpose>'/5353'/<account>') -> to_xpub, which needs the
    wallet to be open (unlocked). Only the public half is ever printed.

Why there is no single "master" xpub
  The wallet's paths are  m/44'/5353'/A'  (p2pkh),  m/49'/5353'/A'  (p2sh),
  m/84'/5353'/A'  (p2wpkh).  Purpose, coin type and account are all HARDENED levels, and a
  public key can never derive a hardened child (that is the whole point of BIP-32). So even the
  true master xpub (m) cannot reach these paths, and an xpub of m/44'/5353' cannot derive the
  account either. The closest correct thing is what this command returns when something is
  left out: a bundle holding every account-level xpub that is needed, each with its path and
  type. Each of them (e.g. for scanhdaccount) sees that type's complete receive + change tree.

An xpub cannot spend anything, but anyone who has it can see every address and the balance of
that account (privacy), so share it only with people you trust.
"""

import re
from typing import Dict, List, Optional, Tuple

from ..utils.constants import COIN_TYPE
from ..utils.hd import normalize_hd_address_type, HDDerivationError
from . import hd_wallet, tcb

MAX_ACCOUNT = 2 ** 31 - 1          # account numbers are hardened levels: 0 .. 2^31-1
TYPE_ORDER = hd_wallet.ADDR_TYPES  # ("p2pkh", "p2sh", "p2wpkh")

HELP = """getxpub ( account type )

Shows the extended public key(s) of the open wallet.

  getxpub              all three types (p2pkh, p2sh, p2wpkh) of account 0
  getxpub p2pkh        the p2pkh xpub of account 0
  getxpub 0            the three xpubs of account 0
  getxpub 0 p2pkh      one xpub with its derivation path
  getxpub 1 p2pkh      another account (derived from the seed: the wallet must be open)

Account 0 is read from the wallet's .tcb file. Every other account is derived from the seed.
There is no single master xpub: the wallet's paths (m/44'/5353'/A', m/49'/5353'/A',
m/84'/5353'/A') are hardened, which a public key cannot derive, so the answer is one xpub per type.
An xpub cannot spend, but it reveals every address and the balance of that account."""


class GetXpubError(Exception):
    """The command could not be answered (the message is meant for the user)."""


def parse_args(args: List[str]) -> Tuple[Optional[int], Optional[str]]:
    """(account or None, address type or None) from the words after `getxpub`, in either order."""
    account: Optional[int] = None
    addr_type: Optional[str] = None
    for word in args:
        if re.fullmatch(r"[0-9]+", word):
            if account is not None:
                raise GetXpubError("Only one account number can be given.\n\n" + HELP)
            account = int(word)
            if account > MAX_ACCOUNT:
                raise GetXpubError(f"The account number must be between 0 and {MAX_ACCOUNT}.")
            continue
        if addr_type is not None:
            raise GetXpubError("Only one address type can be given.\n\n" + HELP)
        try:
            addr_type = normalize_hd_address_type(word)
        except HDDerivationError as e:
            raise GetXpubError(f"{e}\n\n{HELP}")
    return account, addr_type


def _seed_of(wallet: dict) -> Optional[bytes]:
    """The seed of an opened (decrypted) wallet payload, or None if it does not hold one."""
    seed_hex = wallet.get("seed_hex")
    if seed_hex:
        try:
            return bytes.fromhex(seed_hex)
        except ValueError:
            return None
    mnemonic = " ".join((wallet.get("mnemonic") or "").lower().split())
    if mnemonic:
        from .bip39 import mnemonic_to_seed
        return mnemonic_to_seed(mnemonic)
    return None


def _entry(addr_type: str, account: int, xpub: str, source: str) -> Dict:
    return {"type": addr_type, "account": account,
            "path": hd_wallet.account_path(addr_type, account), "xpub": xpub, "source": source}


def _stored_account0(wallet: dict) -> Dict[str, str]:
    """{type: xpub} of account 0 as stored in the wallet's .tcb (empty if there is none)."""
    path = wallet.get("_tcb_path")
    if not path:
        return {}
    conn = tcb.open_tcb(path)
    try:
        rows = tcb.get_account_xpub_rows(conn)
    finally:
        conn.close()
    return {t: r["xpub"] for t, r in rows.items() if r["account"] == 0}


def get_xpubs(wallet: Optional[dict], account: Optional[int] = None, addr_type: Optional[str] = None) -> Dict:
    """
    The answer of `getxpub [account] [type]` as a JSON-friendly dict:

        {"account": A, "xpubs": [{"type", "account", "path", "xpub", "source"}, ...], "note": "..."}

    `source` is "tcb" (read from the .tcb) or "seed" (derived). `note` is only present when the
    command left something out that the user may want. Raises GetXpubError.
    """
    if not wallet or not wallet.get("_tcb_path"):
        raise GetXpubError("No wallet is open. Open one first (File > Wallet > Open Wallet).")

    from .privkey import is_non_hd
    if is_non_hd(wallet):
        raise GetXpubError("This wallet was made from a private key: it has no HD tree, so it has no xpub.")

    acct = 0 if account is None else account
    types = [addr_type] if addr_type else list(TYPE_ORDER)
    entries: List[Dict] = []

    if acct == 0:
        stored = _stored_account0(wallet)
        seed = None
        for t in types:
            xpub = stored.get(t)
            source = "tcb"
            if not xpub:                       # a .tcb without it: fall back to the seed, if there is one
                seed = seed or _seed_of(wallet)
                if seed is None:
                    raise GetXpubError(f"The wallet file has no stored {t} xpub for account 0.")
                xpub, source = _derive_xpub(seed, t, 0), "seed"
            entries.append(_entry(t, 0, xpub, source))
    else:
        seed = _seed_of(wallet)
        if seed is None:
            raise GetXpubError(
                f"Account {acct} is not stored in the wallet file; it has to be derived from the seed, "
                f"and this wallet is not open (unlocked). Open it with File > Wallet > Open Wallet, "
                f"then try again.")
        for t in types:
            entries.append(_entry(t, acct, _derive_xpub(seed, t, acct), "seed"))

    result: Dict = {"account": acct, "xpubs": entries}
    if addr_type and account is None:
        result["note"] = (f"This is account 0. For another account use: getxpub <account> {addr_type} "
                          f"(the wallet must be open, the key is derived from the seed).")
    elif account is None and not addr_type:
        result["note"] = ("A single master xpub is not possible: the wallet paths are hardened, which a public "
                          "key cannot derive. Each xpub above covers the complete receive + change tree of its "
                          "type. Other accounts: getxpub <account> [type].")
    return result


def _derive_xpub(seed: bytes, addr_type: str, account: int) -> str:
    from ..utils.bip32 import ExtendedPrivateKey
    node = ExtendedPrivateKey.from_seed(seed).derive_path(hd_wallet.account_path(addr_type, account))
    return node.to_xpub()


def run(wallet: Optional[dict], args: List[str]) -> Dict:
    """parse + answer: what the console calls with the words typed after `getxpub`."""
    account, addr_type = parse_args(args)
    return get_xpubs(wallet, account, addr_type)
