"""Proof-of-work helpers: target, difficulty, chainwork."""

from .constants import DIFFICULTY_1_BITS, POW_BITS_INITIAL
from .crypto import bits_to_target


def difficulty_from_bits(bits: int) -> float:
    """Difficulty relative to DIFFICULTY_1_BITS (0x1c7fff80 => 2.0)."""
    unit = bits_to_target(DIFFICULTY_1_BITS)
    target = bits_to_target(bits)
    if target <= 0:
        return 0.0
    return unit / target


def work_from_bits(bits: int) -> int:
    """Bitcoin-style work: 2**256 // (target + 1)."""
    target = bits_to_target(bits)
    if target < 0:
        return 0
    return (1 << 256) // (target + 1)


def format_chainwork(work: int) -> str:
    return f"{int(work):064x}"


def min_bits_for_difficulty(min_diff: float) -> int:
    """Maximum allowed target (easier = larger target) for a minimum difficulty."""
    unit = bits_to_target(DIFFICULTY_1_BITS)
    if min_diff <= 0:
        return POW_BITS_INITIAL
    # target = unit / difficulty
    return int(unit / min_diff)
