"""
Fee calculation and estimation for transactions
"""

import math
from dataclasses import dataclass
from typing import List, Optional, Dict, Any
from ..utils.constants import MIN_RELAY_FEE, TENOS_PER_TEC


class FeeCalculator:
    """Calculate transaction fees based on size and priority"""
    
    # Fee rates in Tenos per byte
    LOW_PRIORITY_RATE = 1  # 1 Tenos per byte
    NORMAL_PRIORITY_RATE = 5  # 5 Tenos per byte
    HIGH_PRIORITY_RATE = 20  # 20 Tenos per byte
    
    @classmethod
    def calculate_minimum_fee(cls, tx_size: int) -> int:
        """Calculate minimum required fee for a transaction"""
        # Minimum fee is based on size
        return max(MIN_RELAY_FEE, tx_size * cls.LOW_PRIORITY_RATE)
    
    @classmethod
    def calculate_recommended_fee(cls, tx_size: int, priority: str = "normal") -> int:
        """Calculate recommended fee based on priority"""
        rates = {
            "low": cls.LOW_PRIORITY_RATE,
            "normal": cls.NORMAL_PRIORITY_RATE,
            "high": cls.HIGH_PRIORITY_RATE
        }
        
        rate = rates.get(priority, cls.NORMAL_PRIORITY_RATE)
        return tx_size * rate
    
    @classmethod
    def calculate_fee_rate(cls, fee: int, tx_size: int) -> float:
        """Calculate fee rate in Tenos per byte"""
        if tx_size == 0:
            return 0
        return fee / tx_size
    
    @classmethod
    def format_fee(cls, fee: int) -> str:
        """Format fee for display"""
        return f"{fee / TENOS_PER_TEC:.8f} TEC"
    
    @classmethod
    def is_fee_sufficient(cls, fee: int, tx_size: int) -> bool:
        """Check if fee meets minimum requirement"""
        return fee >= cls.calculate_minimum_fee(tx_size)


class FeeEstimator:
    """
    Estimate fees based on mempool state
    Similar to Bitcoin's estimatefee RPC
    """
    
    def __init__(self, mempool):
        self.mempool = mempool
        self._cached_estimates = {}
        self._last_update = 0
    
    def estimate_fee(self, blocks: int = 6) -> float:
        """
        Estimate fee required for confirmation within N blocks
        
        Args:
            blocks: Target number of blocks for confirmation
        
        Returns:
            Estimated fee rate in TEC per kilobyte
        """
        # Get mempool transactions sorted by fee rate
        txs = self.mempool.get_transactions_sorted_by_fee()
        
        if not txs:
            return MIN_RELAY_FEE / TENOS_PER_TEC  # Minimum fee
        
        # Calculate fee rates for all transactions
        fee_rates = []
        for tx in txs:
            fee = self.mempool.fee_cache.get(tx.txid())
            if fee is not None:
                size = len(tx.serialize())
                fee_rate = fee / max(1, size)
                fee_rates.append(fee_rate)
        
        if not fee_rates:
            return MIN_RELAY_FEE / TENOS_PER_TEC
        
        # Sort descending
        fee_rates.sort(reverse=True)
        
        # For faster confirmation (fewer blocks), use higher percentiles
        if blocks <= 2:
            percentile = 0.9  # 90th percentile
        elif blocks <= 6:
            percentile = 0.75  # 75th percentile
        else:
            percentile = 0.5  # 50th percentile
        
        index = min(int(len(fee_rates) * percentile), len(fee_rates) - 1)
        estimated_rate = fee_rates[index]
        
        # Convert to TEC per kilobyte
        return (estimated_rate * 1000) / TENOS_PER_TEC
    
    def estimate_smart_fee(self, blocks: int = 6) -> Dict[str, Any]:
        """
        Smart fee estimation with confidence level
        
        Returns:
            Dictionary with fee rate and confidence
        """
        fee_rate = self.estimate_fee(blocks)
        
        # Calculate confidence based on mempool size
        mempool_size = self.mempool.count()
        confidence = min(0.95, 0.5 + (mempool_size / 10000))
        
        return {
            'feerate': fee_rate,
            'blocks': blocks,
            'confidence': confidence,
            'mempool_size': mempool_size
        }
    
    def get_fee_histogram(self, max_buckets: int = 10) -> List[Dict[str, Any]]:
        """Get fee rate histogram from mempool"""
        txs = self.mempool.get_transactions_sorted_by_fee()
        
        if not txs:
            return []
        
        # Calculate fee rates
        fee_rates = []
        for tx in txs:
            fee = self.mempool.fee_cache.get(tx.txid())
            if fee is not None:
                size = len(tx.serialize())
                fee_rate = (fee / max(1, size)) * 1000 / TENOS_PER_TEC  # TEC/kB
                fee_rates.append(fee_rate)
        
        if not fee_rates:
            return []
        
        # Create buckets
        min_rate = min(fee_rates)
        max_rate = max(fee_rates)
        
        if max_rate == min_rate:
            return [{'feerate': min_rate, 'count': len(fee_rates)}]
        
        bucket_size = (max_rate - min_rate) / max_buckets
        buckets = {}
        
        for rate in fee_rates:
            bucket_index = int((rate - min_rate) / bucket_size)
            bucket_key = min_rate + (bucket_index + 0.5) * bucket_size
            buckets[bucket_key] = buckets.get(bucket_key, 0) + 1
        
        result = [{'feerate': k, 'count': v} for k, v in buckets.items()]
        result.sort(key=lambda x: x['feerate'], reverse=True)
        
        return result
    
    def get_minimum_relay_fee(self) -> float:
        """Get minimum relay fee in TEC per kilobyte"""
        return MIN_RELAY_FEE / TENOS_PER_TEC * 1000


# ======================================================================================================
# Fee estimation from the most recent blocks  (the `estimatefee` RPC, and the Send tab's Normal/Low/High)
# ======================================================================================================
#
# Units. The size of a transaction is the length of its BINARY serialization, len(tx.serialize()), in bytes
# -- never the length of its hex text (that would be twice as many characters). There is no separate
# "virtual size" (no witness discount) in this node, so that is also the "vsize" of the algorithm below, and
# a fee rate is explicitly Teno per byte -- the unit every wallet fee here is worked out in (fee = size x rate).
# If SegWit-style weight discounts are ever introduced, this size model (here and in wallet/send.py's
# estimate_size) has to change with them.
#
# Precision. A rate is carried as an exact INTEGER number of Teno per 1000 bytes ("per kB"); Teno/byte is
# per_kb / 1000. Only integer arithmetic is used to get there (sum of fees x 1000, ceil-divided by the sum
# of sizes), so floating point can never put a Teno too many or too few into a fee.

FEE_ESTIMATE_BLOCKS = 10            # blocks WITH normal transactions to average (coinbase-only blocks do not count)
FEE_ESTIMATE_MAX_BLOCKS = 100       # largest `nblocks` the RPC accepts
FEE_ESTIMATE_MAX_LOOKBACK = 1000    # never walk back further than this many blocks looking for them (~3.5 days)
LOW_FEE_FACTOR = (3, 4)             # Low  = Normal x 0.75
HIGH_FEE_FACTOR = (3, 2)            # High = Normal x 1.50


def _ceil_div(a: int, b: int) -> int:
    return -((-a) // b)


def minimum_feerate_per_kb() -> int:
    """
    The lowest rate an estimate or a Low/Normal/High level may have: the node's own minimum fee rate
    (FeeCalculator.calculate_minimum_fee = size x LOW_PRIORITY_RATE). The mempool itself only insists on
    MIN_RELAY_FEE (0 Teno) today, but a zero rate is useless for a wallet, so this is the floor.
    """
    return FeeCalculator.LOW_PRIORITY_RATE * 1000


def fallback_feerate_per_kb() -> int:
    """What Normal is when the chain has no usable fee data yet (e.g. a young or empty chain)."""
    return FeeCalculator.NORMAL_PRIORITY_RATE * 1000


def fee_levels_per_kb(normal_per_kb: int) -> Dict[str, int]:
    """
    {'low', 'normal', 'high'} in Teno per 1000 bytes, from the estimate:

        normal = estimate (never below the minimum rate)
        low    = normal x 0.75   (never below the minimum rate)
        high   = normal x 1.50

    Integer arithmetic, rounded up.
    """
    floor = minimum_feerate_per_kb()
    normal = max(int(normal_per_kb), floor)
    low = max(_ceil_div(normal * LOW_FEE_FACTOR[0], LOW_FEE_FACTOR[1]), floor)
    high = max(_ceil_div(normal * HIGH_FEE_FACTOR[0], HIGH_FEE_FACTOR[1]), normal)
    return {"low": low, "normal": normal, "high": high}


@dataclass
class FeeEstimate:
    """The result of estimate_fee_from_chain."""
    feerate_per_kb: int          # the estimate (Normal): Teno per 1000 bytes, exact
    blocks_requested: int
    blocks_used: int             # blocks that had at least one normal transaction and were averaged
    blocks_scanned: int          # blocks looked at to find them (coinbase-only blocks are skipped)
    txs: int                     # transactions averaged
    total_fee: int               # sum of their fees, Teno
    total_size: int              # sum of their sizes, bytes
    skipped_txs: int             # transactions whose fee could not be worked out (an input was not found)
    fallback: bool               # no usable data: feerate_per_kb is the default, not an average
    height: int                  # chain tip the estimate was made at

    @property
    def levels_per_kb(self) -> Dict[str, int]:
        return fee_levels_per_kb(self.feerate_per_kb)

    def to_dict(self) -> Dict[str, Any]:
        levels = self.levels_per_kb
        return {
            "feerate": self.feerate_per_kb / 1000,                       # Teno per byte (Normal)
            "feerate_per_kb": self.feerate_per_kb,                       # Teno per 1000 bytes, exact integer
            "feerate_tec_per_kb": self.feerate_per_kb / TENOS_PER_TEC,   # TEC per 1000 bytes (Bitcoin-style unit)
            "levels": {name: value / 1000 for name, value in levels.items()},   # Teno per byte
            "blocks": self.blocks_used,
            "blocks_requested": self.blocks_requested,
            "blocks_scanned": self.blocks_scanned,
            "txs": self.txs,
            "total_fee": self.total_fee,
            "total_size": self.total_size,
            "skipped_txs": self.skipped_txs,
            "minimum_feerate": minimum_feerate_per_kb() / 1000,
            "fallback": self.fallback,
            "height": self.height,
        }


def _confirmed_tx_fee(blockchain, tx) -> Optional[int]:
    """Fee (Teno) of a transaction that is in a block: its inputs' values minus its outputs'. None if an
    input's parent transaction cannot be found."""
    total_in = 0
    for txin in tx.vin:
        found = blockchain.find_transaction(txin.prev_txid)
        if not found:
            return None
        parent = found[2]
        if txin.vout >= len(parent.vout):
            return None
        total_in += int(parent.vout[txin.vout].value)
    return total_in - sum(int(o.value) for o in tx.vout)


def estimate_fee_from_chain(blockchain, nblocks: int = FEE_ESTIMATE_BLOCKS) -> FeeEstimate:
    """
    Average fee rate of the `nblocks` most recent blocks that contain normal transactions.

      1. Walk back from the tip. A block with only its coinbase is ignored and does NOT count towards the
         `nblocks` (so the 10 blocks are always 10 blocks that actually carried transactions).
      2. In each block leave out the coinbase only: every other transaction counts, TMSG message
         transactions included.
      3. For every remaining transaction: fee = inputs - outputs, size = len(serialize()) in binary bytes.
      4. rate = sum(fee) / sum(size)  -- size-weighted, so a 500-byte transaction counts five times as much
         as a 100-byte one -- as an integer Teno per 1000 bytes, rounded up.
      5. Never below the node's minimum rate. With no usable data at all the default rate is returned and
         `fallback` is True.

    The result is cached per (chain tip, nblocks), so asking again for the same tip costs nothing.
    """
    nblocks = int(nblocks)
    if not 1 <= nblocks <= FEE_ESTIMATE_MAX_BLOCKS:
        raise ValueError(f"nblocks must be between 1 and {FEE_ESTIMATE_MAX_BLOCKS}")

    height = blockchain.get_height()
    tip = blockchain.get_block_at_height(height) if height >= 0 else None
    cache = getattr(blockchain, "_fee_estimate_cache", None)
    if cache is None:
        cache = blockchain._fee_estimate_cache = {}
    key = (tip.hash() if tip else None, nblocks)
    if key in cache:
        return cache[key]

    total_fee = total_size = txs = used = scanned = skipped = 0
    lowest = max(0, height - FEE_ESTIMATE_MAX_LOOKBACK + 1)
    h = height
    while h >= lowest and used < nblocks:
        block = blockchain.get_block_at_height(h)
        h -= 1
        if block is None:
            continue
        scanned += 1
        block_fee = block_size = block_txs = 0
        for tx in block.transactions:
            if tx.is_coinbase():
                continue
            fee = _confirmed_tx_fee(blockchain, tx)
            if fee is None or fee < 0:
                skipped += 1
                continue
            block_fee += fee
            block_size += len(tx.serialize())
            block_txs += 1
        if block_txs == 0:
            continue                                  # coinbase-only (or nothing usable): ignored
        total_fee += block_fee
        total_size += block_size
        txs += block_txs
        used += 1

    if used == 0 or total_size == 0:
        per_kb, fallback = fallback_feerate_per_kb(), True
    else:
        per_kb, fallback = max(_ceil_div(total_fee * 1000, total_size), minimum_feerate_per_kb()), False

    estimate = FeeEstimate(
        feerate_per_kb=per_kb, blocks_requested=nblocks, blocks_used=used, blocks_scanned=scanned, txs=txs,
        total_fee=total_fee, total_size=total_size, skipped_txs=skipped,
        fallback=fallback, height=height,
    )
    if len(cache) >= 8:
        cache.clear()
    cache[key] = estimate
    return estimate


def recommended_rates_per_kb(blockchain=None, nblocks: int = FEE_ESTIMATE_BLOCKS) -> Dict[str, int]:
    """{'low','normal','high'} in Teno per 1000 bytes. Normal is what `estimatefee` returns; without a chain
    to look at, the default rate stands in for it."""
    if blockchain is None:
        return fee_levels_per_kb(fallback_feerate_per_kb())
    return estimate_fee_from_chain(blockchain, nblocks).levels_per_kb
