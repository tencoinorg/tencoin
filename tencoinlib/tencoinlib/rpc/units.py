# tencoinlib/rpc/units.py
"""
Amount conversion between the library's unit (Tenos, an int) and the node's JSON.

The node is not consistent: ``gettransaction`` / ``decoderawtransaction`` / the ``create*output`` commands use
**Tenos** (ints), while ``getbalance``, ``getreceivedbyaddress``, ``listunspent`` (``amount``),
``createrawtransaction``, the mempool fees and ``fees.base`` of ``testmempoolaccept`` use **TEC** (floats,
1 TEC = 100,000,000 Tenos). The client converts everything it returns to Tenos.
"""

import math
from decimal import Decimal, ROUND_HALF_EVEN

TENOS_PER_TEC = 100_000_000


def tec_to_tenos(amount) -> int:
    """TEC (float / str / Decimal / int) -> Tenos, exact (goes through the decimal repr, never binary float math)."""
    if isinstance(amount, bool):
        raise ValueError(f"not an amount: {amount!r}")
    return int((Decimal(str(amount)) * TENOS_PER_TEC).to_integral_value(rounding=ROUND_HALF_EVEN))


def tenos_to_tec_float(tenos: int) -> float:
    """
    Tenos -> the TEC float to put in a request, chosen so that the node's own conversion
    ``int(amount * 100_000_000)`` gives back exactly ``tenos``.

    (``0.29`` is the double 0.28999999999999998..., ``int(0.29 * 1e8)`` is 28,999,999, one Teno short;
    the node truncates, so this nudges the double up to the first value that survives the truncation.)
    """
    if isinstance(tenos, bool) or not isinstance(tenos, int) or tenos < 0:
        raise ValueError(f"amount must be a non-negative integer number of Tenos, got {tenos!r}")
    f = tenos / TENOS_PER_TEC
    for _ in range(8):
        if int(f * TENOS_PER_TEC) == tenos:
            return f
        f = math.nextafter(f, math.inf)
    raise ValueError(f"cannot represent {tenos} Tenos as a TEC float")
