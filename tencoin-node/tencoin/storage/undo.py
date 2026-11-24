"""
Undo data: the coins a block spent, kept so the block can be disconnected again.

Payload (stored in blocks/revNNNNN.dat, checksummed there):
    varint(count)
    count x ( txid(32)  varint(vout)  varint(len(coin))  coin )
where `coin` is utxo.db_utils.encode_coin() -- every field of the spent output, including the lock data of
conditional outputs (C1..C5) -- or empty when the coin was missing from the set (which a validated block never
causes). Entries are in the order the block's inputs spend them: transactions in block order, inputs in order.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from .checksum import get_varint, put_varint

SpentCoin = Tuple[str, int, Optional[bytes]]       # (txid hex, vout, encoded coin or None)


def encode_undo(spent: List[SpentCoin]) -> bytes:
    out = bytearray(put_varint(len(spent)))
    for txid, vout, coin in spent:
        coin = coin or b""
        out += bytes.fromhex(txid) + put_varint(vout) + put_varint(len(coin)) + coin
    return bytes(out)


def decode_undo(payload: bytes) -> List[SpentCoin]:
    try:
        count, p = get_varint(payload, 0)
        out: List[SpentCoin] = []
        for _ in range(count):
            txid = payload[p:p + 32].hex()
            if len(payload) < p + 32:
                raise ValueError("truncated")
            p += 32
            vout, p = get_varint(payload, p)
            n, p = get_varint(payload, p)
            coin = bytes(payload[p:p + n])
            if len(coin) != n:
                raise ValueError("truncated")
            p += n
            out.append((txid, vout, coin or None))
        if p != len(payload):
            raise ValueError("trailing bytes")
        return out
    except (ValueError, IndexError) as e:
        raise ValueError(f"undo data is damaged: {e}")
