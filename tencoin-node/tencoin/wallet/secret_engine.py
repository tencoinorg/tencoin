"""
Tencoin secret generator and validator (pure Python: no Qt, no database).

A Tencoin secret is the text a hash-locked (C2 / C3) payment is locked with:

    TCS-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXCCCCC
    prefix(4) + 55 random characters (A-Z, 0-9) + 5 checksum characters = 64 characters

    * the random part comes from the operating system's CSPRNG (the `secrets` module): about 284 bits
    * checksum = the first 5 characters (upper case) of SHA-256("TCS-" + random part) as hex. It is
      computed over the prefix + random part, never over itself, and only exists to catch typos
      (a random typo slips through with probability 16^-5, about 1 in a million)
    * the hash lock covers the WHOLE 64-character string: the spender must provide all of it. As
      always the lock is SHA-256 over the UTF-8 bytes of the text (see wallet/hashlock.py), so there
      is no consensus change, and the case of a secret is never changed

Manual secrets keep working exactly as before, so the checksum is only enforced for text that claims
to be a Tencoin secret, i.e. that starts with `TCS-`:

    starts with TCS-, 64 characters, A-Z / 0-9 after the prefix   -> the checksum is verified
    starts with TCS- but the length or the characters are wrong   -> refused (almost certainly a
                                                                     truncated or mistyped secret)
    starts with tcs- in any other case (e.g. "tcs-" / "Tcs-")      -> soft warning only (see soft_warnings)
    anything else                                                  -> a free-form manual secret

NEVER log a whole secret: log at most its first 8 characters, or its hash.
"""

import hashlib
import hmac
import secrets
from typing import List

PREFIX = "TCS-"
TOTAL_LENGTH = 64
CHECKSUM_LENGTH = 5
RANDOM_LENGTH = TOTAL_LENGTH - len(PREFIX) - CHECKSUM_LENGTH   # 55
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

MSG_CHECKSUM = "Invalid Tencoin Secret: checksum mismatch"
MSG_FORMAT = ("Invalid Tencoin Secret: expected 64 characters "
              "(TCS- + 55 characters A-Z/0-9 + 5-character checksum)")
MSG_CASE_WARNING = "Secrets are case-sensitive; Tencoin secrets are uppercase."


class SecretFormatError(ValueError):
    """The text claims to be a Tencoin secret (starts with TCS-) but is malformed."""


def compute_checksum(body: str) -> str:
    """The 5 checksum characters of `body` = PREFIX + the random part (never including the checksum itself)."""
    return hashlib.sha256(body.encode("ascii")).hexdigest().upper()[:CHECKSUM_LENGTH]


def generate_secret() -> str:
    """A new random Tencoin secret (64 characters)."""
    random_part = "".join(secrets.choice(ALPHABET) for _ in range(RANDOM_LENGTH))
    body = PREFIX + random_part
    return body + compute_checksum(body)


def claims_to_be_tencoin_secret(text: str) -> bool:
    """True when the text (ends stripped) starts with the exact upper-case prefix `TCS-`."""
    return (text or "").strip().startswith(PREFIX)


def check_secret(text: str) -> None:
    """
    Raise SecretFormatError if `text` claims to be a Tencoin secret but is malformed or has a wrong
    checksum. Free-form (non-TCS-) secrets pass untouched.
    """
    s = (text or "").strip()
    if not s.startswith(PREFIX):
        return
    tail = s[len(PREFIX):]
    if len(s) != TOTAL_LENGTH or any(c not in ALPHABET for c in tail):
        raise SecretFormatError(MSG_FORMAT)
    body, given = s[:-CHECKSUM_LENGTH], s[-CHECKSUM_LENGTH:]
    if not hmac.compare_digest(compute_checksum(body), given):
        raise SecretFormatError(MSG_CHECKSUM)


def is_valid_tencoin_secret(text: str) -> bool:
    """True for a well-formed Tencoin secret with a correct checksum (False for everything else, free-form included)."""
    if not claims_to_be_tencoin_secret(text):
        return False
    try:
        check_secret(text)
    except SecretFormatError:
        return False
    return True


def soft_warnings(text: str) -> List[str]:
    """
    Warnings that must NOT block anything: text that starts with `tcs-` in lower / mixed case is a
    legal manual secret, but it is most likely a generated secret whose case was changed.
    """
    s = (text or "").strip()
    if s[:len(PREFIX)].lower() == PREFIX.lower() and not s.startswith(PREFIX):
        return [MSG_CASE_WARNING]
    return []
