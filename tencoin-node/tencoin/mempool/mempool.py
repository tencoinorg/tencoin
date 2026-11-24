"""
Mempool - manages unconfirmed transactions with persistence, expiry, and anti-spam
"""

import os
import sqlite3
import threading
import time
from typing import Dict, List, Optional, Set, Tuple, Any
from pathlib import Path

from ..transaction.tx import Transaction
from ..transaction.serialization import parse_tx_from_bytes, serialize_tx
from ..utils.constants import (
    MAX_MEMPOOL_SIZE_MB,
    MAX_MEMPOOL_TX_COUNT,
    MIN_RELAY_FEE,
    MEMPOOL_EXPIRY_SECONDS,
    MAX_MEMPOOL_ANCESTORS,
    MAX_MEMPOOL_DESCENDANTS,
    DUST_LIMIT,
    COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL,
)
from ..utils.time_utils import utc_now_ts
from ..utxo.utxo_set import UTXOSet


class Mempool:
    """
    Transaction memory pool with:
    - Persistent storage (SQLite)
    - Anti-spam protections (size limits, fee minimums)
    - Transaction expiry
    - Double-spend detection
    """
    
    def __init__(self, db_path: str = "mempool.db"):
        self.db_path = Path(db_path)
        self.lock = threading.RLock()
        
        # In-memory cache
        self.transactions: Dict[str, Transaction] = {}
        self.added_at: Dict[str, int] = {}
        self.fee_cache: Dict[str, Optional[int]] = {}
        
        # Which mempool transaction(s) spend each outpoint: (prev_txid, vout) -> {txid, ...}.
        # Normally one txid per outpoint; a set so that a conflict that ever got in (older
        # versions, a damaged mempool.db) is still seen -- and removed -- instead of hidden.
        self.spent_by: Dict[Tuple[str, int], Set[str]] = {}
        
        # Statistics
        self.total_received = 0
        self.total_rejected = 0
        self.total_expired = 0
        
        self._init_db()
        self._load_from_disk()
    
    @property
    def spent_inputs(self) -> Set[Tuple[str, int]]:
        """Every outpoint spent by a mempool transaction (read-only view of spent_by)."""
        with self.lock:
            return set(self.spent_by)

    def _index_tx(self, tx: Transaction):
        txid = tx.txid()
        for txin in tx.vin:
            self.spent_by.setdefault((txin.prev_txid, txin.vout), set()).add(txid)

    def _unindex_tx(self, tx: Transaction):
        txid = tx.txid()
        for txin in tx.vin:
            key = (txin.prev_txid, txin.vout)
            spenders = self.spent_by.get(key)
            if spenders is not None:
                spenders.discard(txid)
                if not spenders:
                    del self.spent_by[key]

    def _init_db(self):
        """Initialize SQLite database"""
        with self.lock:
            # Ensure directory exists
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            
            conn = sqlite3.connect(str(self.db_path), timeout=30)
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA synchronous=NORMAL')
            
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS mempool (
                    txid TEXT PRIMARY KEY,
                    raw BLOB NOT NULL,
                    added_at INTEGER NOT NULL,
                    fee INTEGER DEFAULT 0,
                    size INTEGER NOT NULL
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS mempool_stats (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            ''')
            
            conn.commit()
            conn.close()
    
    def _load_from_disk(self):
        """Load mempool from disk on startup"""
        with self.lock:
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=30)
                cursor = conn.cursor()
                cursor.execute('SELECT txid, raw, added_at, fee FROM mempool')
                rows = cursor.fetchall()
                conn.close()
                
                now = utc_now_ts()
                loaded = 0
                expired = 0
                gone = set()        # txids that are not loaded (expired / unreadable): their children go too
                
                for txid, raw, added_at, fee in rows:
                    # Check expiry
                    if now - added_at > MEMPOOL_EXPIRY_SECONDS:
                        expired += 1
                        gone.add(txid)
                        continue
                    
                    try:
                        tx, _ = parse_tx_from_bytes(raw, 0)
                        self.transactions[txid] = tx
                        self.added_at[txid] = added_at
                        if fee is not None:
                            self.fee_cache[txid] = fee
                        
                        self._index_tx(tx)
                        
                        loaded += 1
                    except Exception as e:
                        gone.add(txid)
                        print(f"Failed to parse tx {txid}: {e}")
                
                self.total_expired = expired
                dropped = self._resolve_internal_conflicts()
                # a loaded transaction that spends an output of one that was not loaded can never be mined
                dependents = {t for t, tx in self.transactions.items() if any(i.prev_txid in gone for i in tx.vin)}
                if dependents:
                    dropped += self.remove_with_descendants(dependents)
                print(f"Mempool loaded: {loaded - dropped} transactions, {expired} expired"
                      + (f", {dropped} conflicting dropped" if dropped else ""))
                
            except Exception as e:
                print(f"Failed to load mempool: {e}")
    
    def _persist_tx(self, tx: Transaction, fee: Optional[int] = None):
        """Persist a transaction to disk"""
        with self.lock:
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=30)
                cursor = conn.cursor()
                
                raw = tx.serialize()
                txid = tx.txid()
                size = len(raw)
                
                cursor.execute('''
                    INSERT OR REPLACE INTO mempool (txid, raw, added_at, fee, size)
                    VALUES (?, ?, ?, ?, ?)
                ''', (txid, raw, self.added_at[txid], fee, size))
                
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"Failed to persist tx {tx.txid()}: {e}")
    
    def _remove_persist(self, txid: str):
        """Remove a transaction from disk"""
        with self.lock:
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=30)
                cursor = conn.cursor()
                cursor.execute('DELETE FROM mempool WHERE txid = ?', (txid,))
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"Failed to remove tx {txid} from disk: {e}")
    
    def _update_stats(self):
        """Update mempool statistics in database"""
        with self.lock:
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=30)
                cursor = conn.cursor()
                
                total_size = sum(len(tx.serialize()) for tx in self.transactions.values())
                
                cursor.execute('''
                    INSERT OR REPLACE INTO mempool_stats (key, value)
                    VALUES (?, ?)
                ''', ('total_size', str(total_size)))
                
                cursor.execute('''
                    INSERT OR REPLACE INTO mempool_stats (key, value)
                    VALUES (?, ?)
                ''', ('total_count', str(len(self.transactions))))
                
                conn.commit()
                conn.close()
            except Exception:
                pass
    
    # ------------------------------------------------------------------ chained spending helpers

    def _input_utxo(self, txin, utxo_set: UTXOSet, next_height: int):
        """
        The coin an input spends, as the UTXO-style dict every spending rule works on.
        Returns (coin, from_mempool). A coin that is in the UTXO set is used as it is; otherwise an output of a
        transaction that is in the mempool (an unconfirmed PARENT) is turned into the same kind of dict, so a
        child is judged by exactly the rules of a confirmed coin: signature, time locks, preimage, C4 / C5.
        (None, False) when the coin exists nowhere.
        """
        from ..blockchain.validation import utxo_from_output
        coin = utxo_set.get_utxo(txin.prev_txid, txin.vout)
        if coin:
            return coin, False
        parent = self.transactions.get(txin.prev_txid)
        if parent is None or not isinstance(txin.vout, int) or not (0 <= txin.vout < len(parent.vout)):
            return None, False
        return utxo_from_output(parent.vout[txin.vout], max(0, next_height), False), True

    def _check_chain_limits(self, parent_ids: Set[str]) -> Optional[str]:
        """Policy: refuse a child that would make a chain longer than MAX_MEMPOOL_ANCESTORS, or give an
        unconfirmed ancestor more than MAX_MEMPOOL_DESCENDANTS descendants. None when it fits."""
        if not parent_ids:
            return None
        ancestors = set(parent_ids) | self.ancestors_of(parent_ids)
        if len(ancestors) + 1 > MAX_MEMPOOL_ANCESTORS:
            return (f"Too many unconfirmed ancestors ({len(ancestors) + 1} including itself, "
                    f"limit {MAX_MEMPOOL_ANCESTORS})")
        children = self._children_map()
        for ancestor in ancestors:
            if len(self.descendants_of([ancestor], children=children)) + 1 + 1 > MAX_MEMPOOL_DESCENDANTS:
                return (f"Too many unconfirmed descendants of {ancestor} "
                        f"(limit {MAX_MEMPOOL_DESCENDANTS} including itself)")
        return None

    # ------------------------------------------------------------------ acceptance

    def _check_transaction(self, tx: Transaction, txid: str, utxo_set: Optional[UTXOSet],
                           blockchain_height: int, current_block_time: Optional[int],
                           count_rejections: bool) -> Tuple[bool, Optional[str], Optional[int]]:
        """Every acceptance rule, without touching the mempool. Returns (ok, reason, fee)."""
        # Check if already in mempool
        if txid in self.transactions:
            return False, "Already in mempool", None

        # Check mempool size limits
        if len(self.transactions) >= MAX_MEMPOOL_TX_COUNT:
            if count_rejections:
                self.total_rejected += 1
            return False, f"Mempool full (max {MAX_MEMPOOL_TX_COUNT} transactions)", None

        # Check total size limit
        current_size = sum(len(t.serialize()) for t in self.transactions.values())
        tx_size = len(tx.serialize())
        if current_size + tx_size > MAX_MEMPOOL_SIZE_MB * 1024 * 1024:
            if count_rejections:
                self.total_rejected += 1
            return False, f"Mempool size limit reached ({MAX_MEMPOOL_SIZE_MB} MB)", None

        # Check for dust outputs (TMSG transactions: dust limit is 1 Teno)
        from ..utils.tmsg import dust_limit_for_tx
        # a mempool tx will be mined in the next block
        next_height = blockchain_height + 1 if blockchain_height >= 0 else None
        dust_limit = dust_limit_for_tx(tx, next_height)
        for idx, vout in enumerate(tx.vout):
            if vout.is_op_return() if hasattr(vout, "is_op_return") else (
                vout.script_pubkey and vout.script_pubkey[0] == 0x6a
            ):
                from ..utils.constants import OP_RETURN_MAX_SIZE
                data_size = max(0, len(vout.script_pubkey) - 1)
                if data_size > OP_RETURN_MAX_SIZE:
                    return False, f"OP_RETURN output {idx} exceeds max size", None
                continue
            if vout.value < dust_limit:
                return False, f"Output {idx} value {vout.value} below dust limit {dust_limit}", None

        # Check for duplicate inputs (double spend within same transaction)
        seen_inputs = set()
        for txin in tx.vin:
            inp_key = (txin.prev_txid, txin.vout)
            if inp_key in seen_inputs:
                return False, f"Duplicate input {txin.prev_txid}:{txin.vout}", None
            seen_inputs.add(inp_key)

        # Check for double-spend with existing mempool transactions: an outpoint that a
        # mempool transaction already spends can not be spent again by a different one
        # (first seen wins; there is no replace-by-fee). This holds for outputs of mempool
        # parents just as for confirmed coins.
        for txin in tx.vin:
            inp_key = (txin.prev_txid, txin.vout)
            spenders = self.spent_by.get(inp_key)
            if spenders:
                return False, (f"Double spend of {txin.prev_txid}:{txin.vout} "
                               f"(already spent by mempool transaction {sorted(spenders)[0]})"), None

        # A transaction can not spend its own output
        if any(txin.prev_txid == txid for txin in tx.vin):
            return False, "Transaction spends its own output", None

        # Calculate and check fee
        fee = self._calculate_fee(tx, utxo_set) if utxo_set else None

        if fee is not None and fee < MIN_RELAY_FEE:
            return False, f"Fee {fee} below minimum {MIN_RELAY_FEE}", None

        # Validate transaction (if UTXO set provided)
        parent_ids: Set[str] = set()
        if utxo_set:
            # Check all inputs exist and are valid
            for idx, txin in enumerate(tx.vin):
                # A coin of the UTXO set, or an output of an unconfirmed parent in the mempool: either way
                # it goes through every check below (the parent's output is NOT trusted blindly).
                utxo, from_mempool = self._input_utxo(txin, utxo_set, blockchain_height + 1)
                if not utxo:
                    return False, f"Missing UTXO {txin.prev_txid}:{txin.vout}", None
                if from_mempool:
                    parent_ids.add(txin.prev_txid)

                # Check coinbase maturity
                if utxo.get('is_coinbase', False):
                    utxo_height = utxo.get('height', -1)
                    if blockchain_height >= 0 and utxo_height >= 0:
                        confirmations = blockchain_height - utxo_height + 1
                        if confirmations < 100:  # COINBASE_MATURITY
                            return False, f"Immature coinbase input (need 100 confirmations)", None

                # Spending conditions of conditional (0xC1.. ) inputs -- the same rules a block applies
                flag = int(utxo.get('condition_flag') or 0)
                sig_script = None       # C4/C5 only: the owner script that must sign (path dependent)
                sig_hashlock = None     # C4/C5 only: does the unlocking data carry a preimage
                if flag >= 0xC0:
                    from ..blockchain.validation import (
                        validate_conditional_spend, validate_hashlock_spend,
                        validate_c4_spend, validate_c5_spend, resolve_c4_spend_path,
                    )
                    if current_block_time is not None and blockchain_height >= 0:
                        ok, reason = validate_conditional_spend(utxo, blockchain_height, current_block_time)
                        if not ok:
                            return False, reason, None
                    if flag in (0xC2, 0xC3):
                        ok, reason = validate_hashlock_spend(tx, idx, utxo)
                        if not ok:
                            return False, reason, None
                    elif flag == COND_FLAG_HASHLOCK_EXPIRY:
                        if current_block_time is not None and blockchain_height >= 0:
                            # Judged as a candidate for the NEXT block: redeem is valid only while
                            # next height < expiry, refund from next height >= expiry. Using the bare
                            # tip height would accept a spend no block can hold at the boundary.
                            ok, reason, sig_script, sig_hashlock = validate_c4_spend(
                                tx, idx, utxo, blockchain_height + 1, current_block_time)
                            if not ok:
                                return False, reason, None
                        else:
                            # No chain context: the time rule can not be checked, but the path (and so
                            # which owner must sign) still can.
                            path, _pre, sig_script, reason = resolve_c4_spend_path(tx, idx, utxo)
                            if path == "invalid":
                                return False, reason, None
                            sig_hashlock = (path == "redeem")
                    elif flag == COND_FLAG_FULL:
                        if current_block_time is not None and blockchain_height >= 0:
                            # C5, judged as a candidate for the NEXT block: LOCKED while next
                            # height < lock_time, REDEEM from lock_time up to and including the
                            # expiry, REFUND after the expiry.
                            ok, reason, sig_script, sig_hashlock = validate_c5_spend(
                                tx, idx, utxo, blockchain_height + 1, current_block_time)
                            if not ok:
                                return False, reason, None
                        else:
                            # No chain context: the zone can not be checked, but the path (and so
                            # which owner must sign) still can.
                            path, _pre, sig_script, reason = resolve_c4_spend_path(
                                tx, idx, utxo, label="C5")
                            if path == "invalid":
                                return False, reason, None
                            sig_hashlock = (path == "redeem")

                from ..transaction.script import verify_input_signature
                ok, reason = verify_input_signature(tx, idx, utxo, script_override=sig_script,
                                                    is_hashlock_override=sig_hashlock)
                if not ok:
                    return False, reason, None

        # Chained spending limits (policy). Also applied without a UTXO set, from the mempool parents alone.
        if not utxo_set:
            parent_ids = {txin.prev_txid for txin in tx.vin if txin.prev_txid in self.transactions}
        too_long = self._check_chain_limits(parent_ids)
        if too_long:
            return False, too_long, None

        # C4 / C5 outputs: mempool-only standardness (an output no spend can ever satisfy is refused
        # here; it is never a consensus rule, a block holding one stays valid)
        if blockchain_height >= 0:
            from ..blockchain.validation import check_c4_output_policy, check_c5_output_policy
            for out_idx, out in enumerate(tx.vout):
                ok, why = check_c4_output_policy(out, blockchain_height + 1, current_block_time or 0)
                if not ok:
                    return False, f"Output {out_idx} rejected by C4 output policy: {why}", None
                ok, why = check_c5_output_policy(out, blockchain_height + 1, current_block_time or 0)
                if not ok:
                    return False, f"Output {out_idx} rejected by C5 output policy: {why}", None

        return True, None, fee

    def check_transaction(self, tx: Transaction, utxo_set: Optional[UTXOSet] = None,
                          blockchain_height: int = -1,
                          current_block_time: Optional[int] = None) -> Tuple[bool, Optional[str], Optional[int]]:
        """
        Would add_transaction() accept this transaction right now? The same rules, but nothing is added and
        no statistic changes (testmempoolaccept). A parent that is in the mempool counts, as it does for
        add_transaction. Returns (accepted, reason, fee).
        """
        with self.lock:
            return self._check_transaction(tx, tx.txid(), utxo_set, blockchain_height,
                                           current_block_time, count_rejections=False)

    def add_transaction(self, tx: Transaction, utxo_set: Optional[UTXOSet] = None,
                       blockchain_height: int = -1,
                       current_block_time: Optional[int] = None) -> Tuple[bool, Optional[str]]:
        """
        Add a transaction to the mempool
        
        Args:
            tx: Transaction to add
            utxo_set: UTXO set for validation (optional)
            blockchain_height: Current blockchain height for coinbase maturity check
            current_block_time: Timestamp of the latest block. With it (and a height) the
                spending conditions of conditional inputs are enforced the way a block
                would: time locks must be reached, hash locks need the right preimage.
                Without it only the preimage of hash-locked inputs is checked.

        An input may spend an output of a transaction that is itself in the mempool (a child of an
        unconfirmed parent). That output is checked like a confirmed coin -- signature, amounts, time locks,
        preimage, C4 / C5 path and window -- and the chain must stay within MAX_MEMPOOL_ANCESTORS /
        MAX_MEMPOOL_DESCENDANTS. The child lives only as long as its parent: whenever the parent leaves the
        mempool without being mined, the child leaves with it.
        
        Returns:
            (success, error_reason)
        """
        with self.lock:
            txid = tx.txid()
            ok, reason, fee = self._check_transaction(tx, txid, utxo_set, blockchain_height,
                                                      current_block_time, count_rejections=True)
            if not ok:
                return False, reason

            # Add to mempool
            now = utc_now_ts()
            self.transactions[txid] = tx
            self.added_at[txid] = now
            if fee is not None:
                self.fee_cache[txid] = fee
            
            self._index_tx(tx)
            
            # Persist to disk
            self._persist_tx(tx, fee)
            self._update_stats()
            
            self.total_received += 1
            return True, None
    
    def remove_transaction(self, txid: str) -> bool:
        """
        Remove a transaction from mempool (e.g., after being mined)
        
        Returns:
            True if transaction was removed
        """
        with self.lock:
            tx = self.transactions.get(txid)
            if not tx:
                return False
            
            # Remove spent inputs from tracking
            self._unindex_tx(tx)
            
            # Remove from cache
            del self.transactions[txid]
            self.added_at.pop(txid, None)
            self.fee_cache.pop(txid, None)
            
            # Remove from disk
            self._remove_persist(txid)
            self._update_stats()
            
            return True
    
    def _children_map(self) -> Dict[str, Set[str]]:
        """{parent txid: {txids of the mempool transactions that spend one of its outputs}}"""
        children: Dict[str, Set[str]] = {}
        for txid, tx in self.transactions.items():
            for txin in tx.vin:
                children.setdefault(txin.prev_txid, set()).add(txid)
        return children

    def parents_of(self, txid: str) -> Set[str]:
        """The mempool transactions whose outputs `txid` spends directly (empty when it has none)."""
        with self.lock:
            tx = self.transactions.get(txid)
            return {i.prev_txid for i in tx.vin if i.prev_txid in self.transactions} if tx else set()

    def ancestors_of(self, txids) -> Set[str]:
        """Every mempool transaction whose output one of `txids` spends, directly or through other mempool
        transactions. `txids` may be in the mempool or not (a transaction that is about to be added: pass the
        txids of its parents and add them yourself). The given txids themselves are not included."""
        with self.lock:
            found: Set[str] = set()
            todo = list(txids)
            while todo:
                tx = self.transactions.get(todo.pop())
                if tx is None:
                    continue
                for txin in tx.vin:
                    parent = txin.prev_txid
                    if parent in self.transactions and parent not in found:
                        found.add(parent)
                        todo.append(parent)
            return found - set(txids)

    def descendants_of(self, txids, children: Optional[Dict[str, Set[str]]] = None) -> Set[str]:
        """Every mempool transaction that spends (directly or through other mempool
        transactions) an output of one of `txids`. The given txids themselves are not included.
        `children` is an optional prebuilt _children_map() (when asking about many ancestors in a row)."""
        with self.lock:
            if children is None:
                children = self._children_map()
            found: Set[str] = set()
            todo = list(txids)
            while todo:
                for child in children.get(todo.pop(), ()):
                    if child not in found:
                        found.add(child)
                        todo.append(child)
            return found - set(txids)

    def remove_with_descendants(self, txids) -> int:
        """Remove these transactions and everything in the mempool that depends on them."""
        with self.lock:
            everything = set(txids) | self.descendants_of(txids)
            return sum(1 for t in everything if self.remove_transaction(t))

    def remove_for_block(self, block_transactions, utxo_set: Optional[UTXOSet] = None,
                         next_height: Optional[int] = None,
                         tip_time: Optional[int] = None) -> Dict[str, int]:
        """
        Bring the mempool in line with a block that has just been connected.

        1. Transactions that are IN the block leave the mempool (matched by txid).
        2. Transactions that are NOT in the block but spend an outpoint the block spends are now
           invalid -- the coin is gone -- whatever their txid is. They are removed, together with
           every unconfirmed transaction that depends on their outputs.
        3. Finally every remaining transaction is re-checked against the UTXO set and anything
           whose inputs no longer exist is removed too (safety net).
        4. With `next_height` and `tip_time` (the height of the next block and the timestamp of the
           block just connected) a C4 / C5 spend whose time rule no longer holds is removed with its
           descendants: a REDEEM stops being valid the moment the expiry is reached, unlike every
           other conditional spend (which only ever becomes valid with time), and a template that
           still contained it would be an invalid block.

        Returns counts: {'confirmed', 'conflicting', 'invalid'}, plus 'expired_c4' (C4 and C5 spends
        together) when the re-check of step 4 ran (that is, when `next_height` and `tip_time` were given).
        """
        with self.lock:
            block_txids = set()
            spent_in_block = set()
            for tx in block_transactions:
                block_txids.add(tx.txid())
                if not tx.is_coinbase():
                    for txin in tx.vin:
                        spent_in_block.add((txin.prev_txid, txin.vout))

            conflicting = set()
            for key in spent_in_block:
                for spender in self.spent_by.get(key, ()):
                    if spender not in block_txids:
                        conflicting.add(spender)
            doomed = conflicting | self.descendants_of(conflicting)
            doomed -= block_txids

            confirmed = sum(1 for t in block_txids if self.remove_transaction(t))
            conflicting_removed = sum(1 for t in doomed if self.remove_transaction(t))
            invalid = self.revalidate(utxo_set) if utxo_set is not None else 0
            expired_c4 = 0
            c4_checked = utxo_set is not None and next_height is not None and tip_time is not None
            if c4_checked:
                expired_c4 = self.revalidate_c4(utxo_set, next_height, tip_time)

            if conflicting_removed or invalid or expired_c4:
                print(f"Mempool: removed {conflicting_removed} transaction(s) conflicting with the new block, "
                      f"{invalid} with missing inputs and {expired_c4} C4/C5 spend(s) whose window closed")
            stats = {'confirmed': confirmed, 'conflicting': conflicting_removed, 'invalid': invalid}
            if c4_checked:
                stats['expired_c4'] = expired_c4
            return stats

    def add_disconnected_transactions(self, blocks, utxo_set: UTXOSet, tip_height: int,
                                      tip_time: int) -> Dict[str, int]:
        """
        Bring the mempool in line with blocks that have just been DISCONNECTED (a rollback / reorg).

        `blocks` are the disconnected blocks, OLDEST FIRST (so a transaction is re-added after the
        transaction whose output it spends). `utxo_set`, `tip_height` and `tip_time` describe the chain
        AFTER the rollback.

        1. Every non-coinbase transaction of those blocks goes back through add_transaction, i.e. it is
           judged exactly like a fresh one for the next block (tip_height + 1): a C4 / C5 REDEEM whose
           expiry has been reached by then is refused, a refund before its expiry is refused, a
           conflicting spend is refused (first seen wins), and so on. Coinbase transactions are never
           re-added -- they only exist inside a block.
        2. Transactions that were already in the mempool and no longer fit the rolled-back chain are removed
           with their descendants: an input that is gone (e.g. a coinbase of a disconnected block, or an
           output of a transaction that could not be re-added), a coinbase that is not mature any more,
           a time lock that the lower chain has not reached, a C4 / C5 window that is closed.

        Returns {'readded', 'dropped', 'already', 'removed'}.
        """
        readded = dropped = already = 0
        with self.lock:
            for block in blocks:
                for tx in block.transactions:
                    if tx.is_coinbase():
                        continue
                    if tx.txid() in self.transactions:
                        already += 1
                        continue
                    ok, reason = self.add_transaction(tx, utxo_set, blockchain_height=tip_height,
                                                      current_block_time=tip_time)
                    if ok:
                        readded += 1
                    else:
                        dropped += 1
                        print(f"Mempool: transaction {tx.txid()} of a disconnected block not re-added: {reason}")
            removed = self._revalidate_after_rollback(utxo_set, tip_height, tip_time)
            if readded or dropped or removed:
                print(f"Mempool: {readded} transaction(s) of disconnected blocks returned, {dropped} dropped, "
                      f"{removed} other transaction(s) no longer valid on the rolled-back chain")
        return {'readded': readded, 'dropped': dropped, 'already': already, 'removed': removed}

    def _revalidate_after_rollback(self, utxo_set: UTXOSet, tip_height: int, tip_time: int) -> int:
        """
        After the chain got shorter: remove (with descendants) every mempool transaction whose confirmed
        inputs fail a rule that depends on the chain height / time -- coinbase maturity and the time locks of
        conditional outputs -- or whose inputs are gone altogether, then re-check the C4 / C5 windows.
        """
        from ..blockchain.validation import validate_conditional_spend
        removed = 0
        with self.lock:
            bad = []
            for txid, tx in self.transactions.items():
                for txin in tx.vin:
                    # a confirmed coin, or the output of an unconfirmed parent (its time lock is judged on the
                    # lower chain just the same)
                    utxo, _from_mempool = self._input_utxo(txin, utxo_set, tip_height + 1)
                    if not utxo:
                        continue            # missing inputs are handled by revalidate() below
                    if utxo.get('is_coinbase', False):
                        utxo_height = utxo.get('height', -1)
                        if utxo_height >= 0 and tip_height - utxo_height + 1 < 100:      # COINBASE_MATURITY
                            bad.append(txid)
                            break
                    if int(utxo.get('condition_flag') or 0) >= 0xC0:
                        ok, _reason = validate_conditional_spend(utxo, tip_height, tip_time)
                        if not ok:
                            bad.append(txid)
                            break
            if bad:
                removed += self.remove_with_descendants(bad)
            removed += self.revalidate(utxo_set)
            removed += self.revalidate_c4(utxo_set, tip_height + 1, tip_time)
        return removed

    def _c4_spends_valid(self, tx: Transaction, utxo_set: UTXOSet, next_height: int, tip_time: int) -> bool:
        """False when an input of `tx` spends a C4 / C5 output -- confirmed, or an unconfirmed parent's -- the way
        no next block would accept."""
        from ..blockchain.validation import validate_c4_spend, validate_c5_spend
        for idx, txin in enumerate(tx.vin):
            utxo, _from_mempool = self._input_utxo(txin, utxo_set, next_height)
            if not utxo:
                continue
            flag = int(utxo.get('condition_flag') or 0)
            if flag == COND_FLAG_HASHLOCK_EXPIRY:
                ok, _reason, _script, _hl = validate_c4_spend(tx, idx, utxo, next_height, tip_time)
            elif flag == COND_FLAG_FULL:
                ok, _reason, _script, _hl = validate_c5_spend(tx, idx, utxo, next_height, tip_time)
            else:
                continue
            if not ok:
                return False
        return True

    def revalidate_c4(self, utxo_set: UTXOSet, next_height: int, tip_time: int) -> int:
        """
        Remove (with their descendants) the transactions that spend a C4 or C5 output on a path whose
        time window is closed for the next block. Returns how many transactions were removed.
        """
        with self.lock:
            bad = [txid for txid, tx in self.transactions.items()
                   if not self._c4_spends_valid(tx, utxo_set, next_height, tip_time)]
            return self.remove_with_descendants(bad) if bad else 0

    def get_block_candidates(self, utxo_set: UTXOSet, next_height: int, tip_time: int,
                             limit: int = 1000) -> List[Transaction]:
        """
        The transactions for the next block, in an order in which the block is valid.

        * PARENTS BEFORE CHILDREN, always (topological order): a transaction is listed only after every
          unconfirmed transaction whose output it spends, so the block validator -- which accepts an
          in-block spend only of a transaction that comes EARLIER -- accepts the block.
        * FEES WITH DEPENDENCIES: a transaction is ranked by the fee rate of its whole package (itself plus the
          not yet selected ancestors it needs), highest first, so a well-paying child pulls a cheap parent into
          the block (child-pays-for-parent) and a rich parent is not held back by a poor child. After a package is
          chosen the packages of its descendants are re-ranked, since the ancestors they needed are now in.
        * Transactions that can not go into the next block -- a C4 / C5 spend whose window is closed, see
          _c4_spends_valid -- are left out together with all their descendants (a child of a left-out parent
          would otherwise spend an output the block does not contain).
        * `limit` counts transactions; a package that does not fit into what is left is skipped whole.
        """
        import heapq
        with self.lock:
            self._clean_expired()
            txs = self.transactions

            bad = {txid for txid, tx in txs.items()
                   if not self._c4_spends_valid(tx, utxo_set, next_height, tip_time)}
            if bad:
                bad |= self.descendants_of(bad)
            eligible = [txid for txid in txs if txid not in bad]

            parents = {txid: sorted({i.prev_txid for i in txs[txid].vin if i.prev_txid in txs and i.prev_txid != txid})
                       for txid in eligible}
            sizes = {txid: max(1, len(txs[txid].serialize())) for txid in eligible}
            fees = {txid: max(0, self.fee_cache.get(txid) or 0) for txid in eligible}
            children = {}
            for txid in eligible:
                for parent in parents[txid]:
                    children.setdefault(parent, []).append(txid)

            selected: Dict[str, None] = {}          # insertion-ordered set: THE ORDER OF THE BLOCK

            def package(txid):
                """the not yet selected ancestors of txid and txid itself, parents first"""
                order, seen = [], set()
                stack = [(txid, iter(parents[txid]))]
                seen.add(txid)
                while stack:
                    node, it = stack[-1]
                    for parent in it:
                        if parent not in selected and parent not in seen:
                            seen.add(parent)
                            stack.append((parent, iter(parents[parent])))
                            break
                    else:
                        stack.pop()
                        order.append(node)           # post-order: every parent is already in `order`
                return order

            def entry(txid):
                pkg = package(txid)
                rate = sum(fees[t] for t in pkg) / sum(sizes[t] for t in pkg)
                return (-rate, len(pkg), txid)

            version = {txid: 0 for txid in eligible}
            heap = [entry(txid) + (0,) for txid in eligible]
            heapq.heapify(heap)
            while heap and len(selected) < limit:
                neg_rate, count, txid, ver = heapq.heappop(heap)
                if txid in selected or ver != version[txid]:
                    continue                          # already in the block, or a stale (re-ranked) entry
                pkg = package(txid)
                if len(selected) + len(pkg) > limit:
                    continue                          # this package does not fit into what is left
                for member in pkg:
                    selected[member] = None
                # the packages of the descendants just got smaller: rank them again
                touched, todo = set(), list(pkg)
                while todo:
                    for child in children.get(todo.pop(), ()):
                        if child not in selected and child not in touched:
                            touched.add(child)
                            todo.append(child)
                for child in touched:
                    version[child] += 1
                    heapq.heappush(heap, entry(child) + (version[child],))

            return [txs[txid] for txid in selected]

    def revalidate(self, utxo_set: UTXOSet) -> int:
        """
        Remove every transaction one of whose inputs can no longer be found: not in the UTXO
        set and not an output of another mempool transaction. Repeats until stable, because
        removing a transaction can orphan its children. Returns how many were removed.
        """
        removed = 0
        with self.lock:
            while True:
                bad = []
                for txid, tx in self.transactions.items():
                    for txin in tx.vin:
                        if utxo_set.get_utxo(txin.prev_txid, txin.vout):
                            continue
                        parent = self.transactions.get(txin.prev_txid)
                        if parent is None or not (0 <= txin.vout < len(parent.vout)):
                            bad.append(txid)
                            break
                if not bad:
                    return removed
                removed += self.remove_with_descendants(bad)

    def _resolve_internal_conflicts(self) -> int:
        """
        If two mempool transactions spend the same outpoint (a state this version never creates, but
        an older one or a damaged mempool.db could have left), keep the one that arrived first and
        remove the others with their descendants. Returns how many were removed.
        """
        removed = 0
        with self.lock:
            for key in list(self.spent_by):
                spenders = self.spent_by.get(key)
                if not spenders or len(spenders) < 2:
                    continue
                ordered = sorted(spenders, key=lambda t: (self.added_at.get(t, 0), t))
                removed += self.remove_with_descendants(ordered[1:])
        return removed

    def remove_transactions(self, txids: List[str]) -> int:
        """Remove these transactions AND everything in the mempool that depends on them (a child can not
        outlive its parent). Returns how many were removed."""
        return self.remove_with_descendants(list(txids))
    
    def get_transaction(self, txid: str) -> Optional[Transaction]:
        """Get a transaction from mempool by txid"""
        with self.lock:
            return self.transactions.get(txid)
    
    def get_transactions(self) -> List[Transaction]:
        """Get all transactions in mempool (cleans expired first)"""
        with self.lock:
            self._clean_expired()
            return list(self.transactions.values())
    
    def get_transactions_sorted_by_fee(self, limit: int = 1000) -> List[Transaction]:
        """Get transactions sorted by their own fee rate (highest first). This is a plain ranking for fee
        estimation and statistics: it does NOT keep parents in front of their children. A block is assembled
        with get_block_candidates()."""
        with self.lock:
            self._clean_expired()
            
            # Calculate fee rates
            tx_list = []
            for txid, tx in self.transactions.items():
                fee = self.fee_cache.get(txid)
                if fee is None:
                    fee = 0
                size = len(tx.serialize())
                fee_rate = fee / max(1, size)
                tx_list.append((fee_rate, tx))
            
            # Sort by fee rate descending
            tx_list.sort(key=lambda x: x[0], reverse=True)
            
            return [tx for _, tx in tx_list[:limit]]
    
    def get_transactions_by_address(self, address: str) -> List[Dict[str, Any]]:
        """Get all mempool transactions involving an address"""
        from ..transaction.script import extract_address_from_script
        
        with self.lock:
            result = []
            for txid, tx in self.transactions.items():
                involves = False
                
                # Check inputs (if we have parent info)
                for txin in tx.vin:
                    # Would need to look up previous outputs
                    pass
                
                # Check outputs
                for idx, vout in enumerate(tx.vout):
                    if extract_address_from_script(vout.script_pubkey) == address:
                        involves = True
                        break
                    # C4 / C5: the refund owner is a party to the output too
                    refund_script = getattr(vout, "refund_script", None)
                    if refund_script and extract_address_from_script(refund_script) == address:
                        involves = True
                        break
                
                if involves:
                    result.append({
                        'txid': txid,
                        'tx': tx,
                        'added_at': self.added_at.get(txid, 0),
                        'fee': self.fee_cache.get(txid)
                    })
            
            return result
    
    def _calculate_fee(self, tx: Transaction, utxo_set: UTXOSet) -> Optional[int]:
        """Calculate transaction fee"""
        if tx.is_coinbase():
            return 0
        
        input_sum = 0
        for txin in tx.vin:
            utxo = utxo_set.get_utxo(txin.prev_txid, txin.vout)
            if utxo:
                input_sum += utxo['value']
            else:
                # Try to find in mempool
                parent = self.transactions.get(txin.prev_txid)
                if parent and txin.vout < len(parent.vout):
                    input_sum += parent.vout[txin.vout].value
                else:
                    return None  # Can't calculate fee
        
        output_sum = sum(vout.value for vout in tx.vout)
        return input_sum - output_sum
    
    def _clean_expired(self):
        """Remove expired transactions from mempool -- each together with its descendants: a child whose
        parent expired can never be mined, so it goes too (it counts as expired as well)."""
        with self.lock:
            now = utc_now_ts()
            expired = [txid for txid, added_at in self.added_at.items()
                       if now - added_at > MEMPOOL_EXPIRY_SECONDS]
            if not expired:
                return
            removed = self.remove_with_descendants(expired)
            self.total_expired += removed
            print(f"Cleaned {removed} expired transactions from mempool")
    
    def get_mempool_info(self) -> Dict[str, Any]:
        """Get mempool information"""
        with self.lock:
            self._clean_expired()
            
            total_size = sum(len(tx.serialize()) for tx in self.transactions.values())
            total_fees = sum(f for f in self.fee_cache.values() if f is not None)
            
            # Calculate min/avg/max fee
            fees = [f for f in self.fee_cache.values() if f is not None]
            
            return {
                'size': len(self.transactions),
                'bytes': total_size,
                'max_size_mb': MAX_MEMPOOL_SIZE_MB,
                'max_tx_count': MAX_MEMPOOL_TX_COUNT,
                'usage_percent': (total_size / (MAX_MEMPOOL_SIZE_MB * 1024 * 1024)) * 100,
                'total_fees': total_fees,
                'min_fee': min(fees) if fees else 0,
                'max_fee': max(fees) if fees else 0,
                'avg_fee': sum(fees) / len(fees) if fees else 0,
                'mempool_min_fee': MIN_RELAY_FEE,
                'expiry_hours': MEMPOOL_EXPIRY_SECONDS / 3600,
                'total_received': self.total_received,
                'total_rejected': self.total_rejected,
                'total_expired': self.total_expired
            }
    
    def has_transaction(self, txid: str) -> bool:
        """Check if transaction exists in mempool"""
        with self.lock:
            return txid in self.transactions
    
    def count(self) -> int:
        """Get number of transactions in mempool"""
        with self.lock:
            return len(self.transactions)
    
    def clear(self):
        """Clear all transactions from mempool"""
        with self.lock:
            txids = list(self.transactions.keys())
            for txid in txids:
                self.remove_transaction(txid)
            
            print(f"Cleared mempool: {len(txids)} transactions removed")
    
    def get_fee_for_transaction(self, txid: str) -> Optional[int]:
        """Get fee for a specific transaction"""
        with self.lock:
            if txid in self.fee_cache:
                return self.fee_cache[txid]
            
            tx = self.transactions.get(txid)
            if tx:
                # Calculate fee (requires UTXO set)
                pass
            
            return None