"""
The ONE definition of the C4 / C5 expiry boundary.

`expiry` is the LAST height / timestamp at which the REDEEM path is still valid (inclusive); the REFUND path
opens at the very next one:

    REDEEM  current <= expiry
    REFUND  current >  expiry          (i.e. current >= expiry + 1)

`current` is the height (time_mode 0x01) or the block timestamp (0x02) of the block that holds the spend; a
mempool judges a candidate for the NEXT block (tip height + 1, tip timestamp). The two rules are exact
complements: for every `current` exactly one of them holds. Every layer (consensus, mempool, wallet, GUI, RPC,
verifychain) calls these two functions, so the boundary can not drift between them.
"""


def redeem_open(current: int, expiry: int) -> bool:
    """True while the REDEEM path is valid (the expiry itself is the last redeem block)."""
    return current <= expiry


def refund_open(current: int, expiry: int) -> bool:
    """True once the REFUND path is valid (from expiry + 1 on)."""
    return current > expiry
