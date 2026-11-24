"""
Difficulty adjustment management
"""

import threading
from typing import Optional
from ..utils.constants import (
    POW_BITS_INITIAL, DIFFICULTY_START_BLOCK, DIFFICULTY_ADJUSTMENT_INTERVAL,
    BLOCK_TIME_TARGET_OLD, BLOCK_TIME_TARGET_NEW, MAX_DIFFICULTY_ADJUSTMENT_FACTOR,
    BITCOIN_RETARGET_HEIGHT, BITCOIN_RETARGET_FACTOR,
)
from ..utils.crypto import bits_to_target, target_to_bits
from ..utils.work import difficulty_from_bits


class DifficultyManager:
    """Manages Proof-of-Work difficulty adjustments"""

    def __init__(self):
        self.current_bits = POW_BITS_INITIAL
        self.lock = threading.RLock()
        self.last_adjustment_height = 0
        self.next_adjustment_height = DIFFICULTY_START_BLOCK
        self._target_block_time = BLOCK_TIME_TARGET_OLD

    def get_current_bits(self) -> int:
        with self.lock:
            return self.current_bits

    def get_current_target(self) -> int:
        with self.lock:
            return bits_to_target(self.current_bits)

    def get_difficulty(self, bits: Optional[int] = None) -> float:
        with self.lock:
            return difficulty_from_bits(bits if bits is not None else self.current_bits)

    def sync_from_tip(self, bits: int, height: int):
        """After loading the chain, use the tip header bits."""
        with self.lock:
            self.current_bits = bits or POW_BITS_INITIAL
            if height < DIFFICULTY_START_BLOCK:
                self.next_adjustment_height = DIFFICULTY_START_BLOCK
                self.last_adjustment_height = 0
            else:
                periods = (height - DIFFICULTY_START_BLOCK) // DIFFICULTY_ADJUSTMENT_INTERVAL
                self.last_adjustment_height = DIFFICULTY_START_BLOCK + periods * DIFFICULTY_ADJUSTMENT_INTERVAL
                self.next_adjustment_height = self.last_adjustment_height + DIFFICULTY_ADJUSTMENT_INTERVAL
                if height < DIFFICULTY_START_BLOCK:
                    self.next_adjustment_height = DIFFICULTY_START_BLOCK

    def should_adjust(self, height: int) -> bool:
        with self.lock:
            return height >= DIFFICULTY_START_BLOCK and height == self.next_adjustment_height

    def _bitcoin_style_bits(self, start_ts: int, end_ts: int, base_bits: int) -> int:
        """
        Exact Bitcoin GetNextWorkRequired: new_target = old_target * actual/expected,
        clamped to a 4x swing either way. `base_bits` must be the bits that were
        actually active for the whole period that just ended (its last block),
        not whatever the manager's current_bits happens to hold at call time.
        """
        expected_time = DIFFICULTY_ADJUSTMENT_INTERVAL * BLOCK_TIME_TARGET_NEW
        actual_time = end_ts - start_ts
        min_time = expected_time // BITCOIN_RETARGET_FACTOR
        max_time = expected_time * BITCOIN_RETARGET_FACTOR
        actual_time = max(min_time, min(actual_time, max_time))

        old_target = bits_to_target(base_bits)
        new_target = (old_target * actual_time) // expected_time

        max_target = bits_to_target(POW_BITS_INITIAL)  # powLimit: never easier than difficulty 2
        if new_target > max_target:
            new_target = max_target
        return target_to_bits(new_target)

    def required_bits(self, get_block_at_height_func, height: int,
                      prev_bits: Optional[int] = None) -> Optional[int]:
        """
        The exact bits a block at `height` must have, Bitcoin-style (enforced from
        BITCOIN_RETARGET_HEIGHT on). Returns None if the chain doesn't have the
        blocks needed to compute it yet (caller should fall back to current_bits).

        `prev_bits`: the bits of the block's parent. Live validation leaves it None (the next block
        of the tip: `current_bits` IS the tip's bits). Re-validating a block that is already deep in
        the chain (verifychain) must pass it, because inside a period the required bits are those of
        the parent, NOT whatever the manager holds for the tip today.
        """
        with self.lock:
            period_start = height - (height % DIFFICULTY_ADJUSTMENT_INTERVAL)
            if height != period_start:
                # unchanged within a period, same as Bitcoin
                return prev_bits if prev_bits is not None else self.current_bits
            start_block = get_block_at_height_func(period_start - DIFFICULTY_ADJUSTMENT_INTERVAL)
            end_block = get_block_at_height_func(period_start - 1)
            if not start_block or not end_block:
                return None
            return self._bitcoin_style_bits(
                start_block.header.timestamp, end_block.header.timestamp, end_block.header.bits,
            )

    def adjust_difficulty(self, get_block_at_height_func, current_height: int) -> int:
        with self.lock:
            if current_height < DIFFICULTY_START_BLOCK:
                return self.current_bits

            if current_height < self.next_adjustment_height:
                return self.current_bits

            start_height = self.next_adjustment_height - DIFFICULTY_ADJUSTMENT_INTERVAL
            end_height = self.next_adjustment_height - 1

            start_block = get_block_at_height_func(start_height)
            end_block = get_block_at_height_func(end_height)

            if not start_block or not end_block:
                return self.current_bits

            if self.next_adjustment_height >= BITCOIN_RETARGET_HEIGHT:
                # --- periods >= 9: exact Bitcoin retarget (4x clamp), enforced in validation ---
                new_bits = self._bitcoin_style_bits(
                    start_block.header.timestamp, end_block.header.timestamp, end_block.header.bits,
                )
            else:
                # --- periods 0-8: unchanged legacy formula (2x clamp), left exactly as before ---
                actual_time = end_block.header.timestamp - start_block.header.timestamp
                target_block_time = BLOCK_TIME_TARGET_NEW
                expected_time = DIFFICULTY_ADJUSTMENT_INTERVAL * target_block_time

                min_time = expected_time // MAX_DIFFICULTY_ADJUSTMENT_FACTOR
                max_time = expected_time * MAX_DIFFICULTY_ADJUSTMENT_FACTOR
                actual_time = max(min_time, min(actual_time, max_time))

                current_target = bits_to_target(self.current_bits)
                new_target = (current_target * actual_time) // expected_time

                max_target = bits_to_target(POW_BITS_INITIAL)
                if new_target > max_target:
                    new_target = max_target

                new_bits = target_to_bits(new_target)

            self.current_bits = new_bits
            self.last_adjustment_height = current_height
            self.next_adjustment_height = current_height + DIFFICULTY_ADJUSTMENT_INTERVAL
            return new_bits

    def get_adjustment_info(self, current_height: int) -> dict:
        with self.lock:
            return {
                'current_bits': self.current_bits,
                'current_target': self.get_current_target(),
                'difficulty': self.get_difficulty(),
                'next_adjustment_height': self.next_adjustment_height,
                'blocks_until_adjustment': max(0, self.next_adjustment_height - current_height),
                'last_adjustment_height': self.last_adjustment_height,
            }
