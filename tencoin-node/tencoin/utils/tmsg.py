"""
TMSG (Tencoin message) detection.

A TMSG transaction carries an OP_RETURN output whose data payload starts with
the ASCII bytes "TMSG", e.g.  6a 4d <len16> 54 4d 53 47 <version> ...
Such transactions may use 1-Teno outputs (TMSG_DUST_LIMIT) for the recipient.
"""

from typing import Optional

from .constants import OP_RETURN, TMSG_MAGIC, TMSG_DUST_LIMIT, DUST_LIMIT, DUST_LIMIT_HEIGHT


def op_return_payload(script_pubkey: Optional[bytes]) -> Optional[bytes]:
    """Return the data pushed by an OP_RETURN script (None if it is not OP_RETURN)."""
    spk = bytes(script_pubkey or b"")
    if not spk or spk[0] != OP_RETURN:
        return None
    if len(spk) == 1:
        return b""
    op = spk[1]
    if 1 <= op <= 0x4B:                       # direct push
        return spk[2:2 + op]
    if op == 0x4C and len(spk) >= 3:          # OP_PUSHDATA1
        return spk[3:3 + spk[2]]
    if op == 0x4D and len(spk) >= 4:          # OP_PUSHDATA2 (little endian length)
        return spk[4:4 + int.from_bytes(spk[2:4], "little")]
    if op == 0x4E and len(spk) >= 6:          # OP_PUSHDATA4
        return spk[6:6 + int.from_bytes(spk[2:6], "little")]
    return spk[1:]                            # non-standard: treat the rest as data


def is_tmsg_script(script_pubkey: Optional[bytes]) -> bool:
    payload = op_return_payload(script_pubkey)
    return payload is not None and payload.startswith(TMSG_MAGIC)


def is_tmsg_tx(tx) -> bool:
    """True for a normal (non-coinbase) transaction that has a TMSG OP_RETURN output."""
    if tx.is_coinbase():
        return False
    return any(is_tmsg_script(vout.script_pubkey) for vout in tx.vout)


def dust_limit_for_tx(tx, height: Optional[int] = None) -> int:
    """
    Minimum output value for a transaction included at `height`.

      height < DUST_LIMIT_HEIGHT : no dust minimum (0)
      TMSG transaction           : 1 Teno (TMSG_DUST_LIMIT)
      any other transaction      : DUST_LIMIT (546)

    height=None means "current rules" (used when the height is unknown).
    """
    if height is not None and height < DUST_LIMIT_HEIGHT:
        return 0
    return TMSG_DUST_LIMIT if is_tmsg_tx(tx) else DUST_LIMIT


def tmsg_info(script_pubkey: Optional[bytes]) -> Optional[dict]:
    """
    Describe a TMSG OP_RETURN output, or return None if the script is not TMSG.
    Only facts that are visible on-chain are reported: the version byte that
    follows the "TMSG" magic, the payload size and the raw payload.
    """
    payload = op_return_payload(script_pubkey)
    if payload is None or not payload.startswith(TMSG_MAGIC):
        return None
    return {
        "version": payload[len(TMSG_MAGIC)] if len(payload) > len(TMSG_MAGIC) else None,
        "payload_size": len(payload),
        "payload": payload.hex(),
    }


def tmsg_summary(tx) -> Optional[dict]:
    """Transaction-level TMSG summary (None for a normal transaction)."""
    if not is_tmsg_tx(tx):
        return None
    for n, vout in enumerate(tx.vout):
        info = tmsg_info(vout.script_pubkey)
        if info:
            return {
                "vout": n,
                "version": info["version"],
                "payload_size": info["payload_size"],
                "dust_limit": TMSG_DUST_LIMIT,
            }
    return None
