"""
UTXO Set management on a LevelDB-format chainstate directory (<datadir>/chainstate)
Supports coinbase maturity, atomic per-block updates, and address queries
"""

import threading
from ..utils.expiry import redeem_open, refund_open
from typing import Dict, Any, Optional, List, Tuple
from pathlib import Path

from .db_utils import UTXODatabase
from ..utils.constants import (
    COINBASE_MATURITY, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
)
from ..utils.time_utils import utc_now_ts
from ..utils.addresses import extract_hash160_from_script, hash160_to_address
from ..transaction.script import extract_address_from_script


class UTXOSet:
    """
    Unspent Transaction Output set
    Features:
    - Persistent LevelDB-format storage (write-ahead log, checksummed tables)
    - begin_batch()/commit_batch(): all changes of a block become durable in ONE atomic write
    - Coinbase outputs always stored with maturity check at spend time
    - Undo data lives in the block store (blocks/revNNNNN.dat); see Blockchain.disconnect_tip
    - Thread-safe operations
    """
    
    def set_meta(self, key: str, value: str):
        """Set metadata value"""
        with self.lock:
            self.db.set_meta(key, value)

    def get_meta(self, key: str) -> Optional[str]:
        """Get metadata value"""
        with self.lock:
            return self.db.get_meta(key)

    def record_block_changes(self, block_hash: str, height: int, added: List, removed: List):
        """Deprecated no-op: undo data is written to the block store's rev files by Blockchain."""
        return None

    # ========================
    # Atomic batches (one block = one batch)
    # ========================

    def begin_batch(self):
        """Collect every following change; reads see them immediately, the disk sees nothing yet."""
        with self.lock:
            self.db.begin()

    def commit_batch(self, sync: bool = True):
        """Make the whole batch durable as ONE atomic write (fsynced when sync=True)."""
        with self.lock:
            self.db.commit(sync=sync)

    def rollback_batch(self):
        """Throw the open batch away."""
        with self.lock:
            self.db.rollback()

    def sync(self):
        """fsync the chainstate's write-ahead log."""
        with self.lock:
            self.db.sync()

    def verify_integrity(self):
        """Read and checksum every table of the chainstate. Raises LDBCorruption on damage."""
        with self.lock:
            return self.db.verify()

    def disk_size(self) -> int:
        return self.db.disk_size()

    def __init__(self, db_path: str = "chainstate"):
        self.db = UTXODatabase(db_path)
        self.lock = threading.RLock()
        # Returns the undo record of a block as the dict get_block_changes() describes; set by the
        # Blockchain that owns this set (the undo data lives in the block store, not here).
        self._block_changes_provider = None
        # Returns the timestamp of the chain tip; set by the Blockchain that owns this set. A C4 output
        # is redeemable or refundable depending on the (next block's) height or timestamp, and the
        # address queries below report which of the two it is right now.
        self._tip_time_provider = None

    def set_tip_time_provider(self, provider) -> None:
        """`provider()` -> timestamp (int) of the latest block, or 0 when there is none."""
        self._tip_time_provider = provider

    def get_tip_context(self) -> Tuple[int, int]:
        """(height of the NEXT block, timestamp of the tip block) -- what a transaction broadcast now is judged against."""
        next_height = self.get_last_height() + 1
        tip_time = 0
        if self._tip_time_provider is not None:
            try:
                tip_time = int(self._tip_time_provider() or 0)
            except Exception:
                tip_time = 0
        return next_height, tip_time
    
    # ========================
    # Metadata
    # ========================
    
    def get_last_height(self) -> int:
        """Get last applied block height"""
        with self.lock:
            height_str = self.db.get_meta('last_applied_height')
            return int(height_str) if height_str else -1
    
    def get_last_block_hash(self) -> Optional[str]:
        """Get last applied block hash"""
        with self.lock:
            return self.db.get_meta('last_applied_block_hash')
    
    def set_last_block(self, height: int, block_hash: str):
        """Set last applied block"""
        with self.lock:
            self.db.set_meta('last_applied_height', str(height))
            self.db.set_meta('last_applied_block_hash', block_hash)
    
    # ========================
    # UTXO Operations
    # ========================
    
    def add_utxo(self, txid: str, vout: int, value: int, script_pubkey: bytes,
                 height: int = -1, is_coinbase: bool = False, **kwargs):
        """Add a UTXO to the set"""
        with self.lock:
            self.db.add_utxo(
                txid, vout, value, script_pubkey, height, is_coinbase,
                condition_flag=kwargs.get("condition_flag", 0),
                time_mode=kwargs.get("time_mode"),
                lock_time=kwargs.get("lock_time"),
                secret_hash=kwargs.get("secret_hash"),
                refund_script=kwargs.get("refund_script"),
                expiry_time=kwargs.get("expiry_time"),
            )
    
    def remove_utxo(self, txid: str, vout: int) -> bool:
        """Remove a UTXO from the set"""
        with self.lock:
            return self.db.remove_utxo(txid, vout)
    
    def get_utxo(self, txid: str, vout: int) -> Optional[Dict[str, Any]]:
        """Get a UTXO by txid and vout"""
        with self.lock:
            return self.db.get_utxo(txid, vout)
    
    def set_block_changes_provider(self, provider) -> None:
        """`provider(block_hash)` -> {'height', 'added', 'removed', ...} or None."""
        self._block_changes_provider = provider

    def get_block_changes(self, block_hash: str) -> Optional[Dict[str, Any]]:
        """What a block changed (from its undo data), or None when none is recorded."""
        provider = self._block_changes_provider
        return provider(block_hash) if provider is not None else None

    def has_utxo(self, txid: str, vout: int) -> bool:
        """Check if a UTXO exists"""
        return self.get_utxo(txid, vout) is not None
    
    def count(self) -> int:
        """Get total number of UTXOs"""
        with self.lock:
            return self.db.count_utxos()
    
    def total_value(self) -> int:
        """Get total value of all UTXOs"""
        with self.lock:
            return self.db.get_total_value()
    
    # ========================
    # Address Queries
    # ========================
    
    def get_balance(self, address: str) -> int:
        """
        Get balance for an address: every mature output it owns. A C4 / C5 output counts for BOTH of
        its owners (redeem and refund) whichever path is open right now, like a time-locked coin counts
        before its lock is reached; `spendable` (which is path-aware) is not what decides it.
        """
        utxos = self.get_unspent_by_address(address)
        return sum(u['value'] for u in utxos if u.get('mature', u.get('spendable', True)))

    def _c4_fields(self, utxo: Dict[str, Any], matched_as_redeem: bool, matched_as_refund: bool,
                   next_height: int, tip_time: int) -> Dict[str, Any]:
        """
        What a C4 row additionally carries, judged against the next block: which path is open, both
        owner addresses, whether the owner who asked needs the preimage, and whether that owner can
        spend it now. Mirrors the reference node's listunspent.
        """
        sh = utxo.get('secret_hash')
        rs = utxo.get('refund_script')
        time_mode = utxo.get('time_mode')
        lock_time = utxo.get('lock_time')
        expiry_mode = ('block_height' if time_mode == TIMELOCK_MODE_HEIGHT
                       else 'timestamp' if time_mode == TIMELOCK_MODE_TIMESTAMP
                       else f'unknown(0x{int(time_mode):02x})' if time_mode is not None
                       else 'unknown')
        current = next_height if time_mode == TIMELOCK_MODE_HEIGHT else tip_time
        active_path = 'redeem' if (lock_time is not None and redeem_open(current, lock_time)) else 'refund'
        spk = utxo.get('script_pubkey')
        spk_bytes = bytes.fromhex(spk) if isinstance(spk, str) else bytes(spk or b'')
        # Whether the SIDE THAT ASKED needs a preimage: always the redeem owner, never the refund
        # owner, independent of the open path. When the address is BOTH owners the open path decides.
        requires_preimage = (active_path == 'redeem') if (matched_as_redeem and matched_as_refund) else matched_as_redeem
        path_matches_caller = ((matched_as_refund and active_path == 'refund')
                               or (matched_as_redeem and active_path == 'redeem'))
        return {
            'lock_type': 'hashlock_expiry_refund',
            'secret_hash': bytes(sh).hex() if sh else None,
            'expiry_mode': expiry_mode,
            'expiry_time': lock_time,
            'redeem_address': extract_address_from_script(spk_bytes),
            'refund_address': extract_address_from_script(bytes(rs)) if rs else None,
            'active_path': active_path,
            'requires_preimage': requires_preimage,
            'matched_as_redeem': matched_as_redeem,
            'matched_as_refund': matched_as_refund,
            'path_matches_caller': path_matches_caller,
        }

    def _c5_fields(self, utxo: Dict[str, Any], matched_as_redeem: bool, matched_as_refund: bool,
                   next_height: int, tip_time: int) -> Dict[str, Any]:
        """
        What a C5 row additionally carries, judged against the next block. Three zones on ONE shared
        clock: `locked` (before lock_time: nobody can spend), `redeem` (lock_time <= now <= expiry_time:
        the script_pubkey owner, with the preimage), `refund` (now > expiry_time: the refund owner).
        Mirrors the reference node's listunspent; the shared mode is reported under both names
        (lock_mode / expiry_mode) so a wallet reads lock and expiry as it does for C1/C3 and C4.
        """
        sh = utxo.get('secret_hash')
        rs = utxo.get('refund_script')
        time_mode = utxo.get('time_mode')
        lock_time = utxo.get('lock_time')
        expiry_time = utxo.get('expiry_time')
        shared_mode = ('block_height' if time_mode == TIMELOCK_MODE_HEIGHT
                       else 'timestamp' if time_mode == TIMELOCK_MODE_TIMESTAMP
                       else f'unknown(0x{int(time_mode):02x})' if time_mode is not None
                       else 'unknown')
        current = next_height if time_mode == TIMELOCK_MODE_HEIGHT else tip_time
        if expiry_time is not None and refund_open(current, expiry_time):
            active_path = 'refund'
        elif lock_time is not None and current < lock_time:
            active_path = 'locked'
        else:
            active_path = 'redeem'
        spk = utxo.get('script_pubkey')
        spk_bytes = bytes.fromhex(spk) if isinstance(spk, str) else bytes(spk or b'')
        # Same rule as C4: relative to the side that asked; only the redeem owner ever needs a
        # preimage (when the address is BOTH owners the open zone decides).
        requires_preimage = (active_path == 'redeem') if (matched_as_redeem and matched_as_refund) else matched_as_redeem
        # In the LOCKED zone neither owner can spend, so this is False for both.
        path_matches_caller = ((matched_as_refund and active_path == 'refund')
                               or (matched_as_redeem and active_path == 'redeem'))
        return {
            'lock_type': 'timelock_hashlock_expiry_refund',
            'secret_hash': bytes(sh).hex() if sh else None,
            'lock_mode': shared_mode,
            'lock_time': lock_time,
            'expiry_mode': shared_mode,
            'expiry_time': expiry_time,
            'redeem_address': extract_address_from_script(spk_bytes),
            'refund_address': extract_address_from_script(bytes(rs)) if rs else None,
            'active_path': active_path,
            'requires_preimage': requires_preimage,
            'matched_as_redeem': matched_as_redeem,
            'matched_as_refund': matched_as_refund,
            'path_matches_caller': path_matches_caller,
        }

    def _unspent_row(self, utxo: Dict[str, Any], current_height: int,
                     redeem_scripts: Optional[set], refund_scripts: Optional[set],
                     next_height: int, tip_time: int) -> Dict[str, Any]:
        """One address-query row for a stored UTXO (coinbase maturity + the conditional fields)."""
        mature = True
        if utxo.get('is_coinbase', False):
            utxo_height = utxo.get('height', -1)
            if utxo_height >= 0 and current_height >= 0:
                confirmations = current_height - utxo_height + 1
                if confirmations < COINBASE_MATURITY:
                    mature = False

        flag = int(utxo.get('condition_flag') or 0)
        row = {
            'txid': utxo['txid'],
            'vout': utxo['vout'],
            'value': utxo['value'],
            'script_pubkey': utxo['script_pubkey'],
            'height': utxo.get('height', -1),
            'is_coinbase': utxo.get('is_coinbase', False),
            'condition_flag': flag,
            'time_mode': utxo.get('time_mode'),
            'lock_time': utxo.get('lock_time'),
            'secret_hash': utxo.get('secret_hash'),
            'mature': mature,
            'spendable': mature,
            'confirmations': (current_height - utxo.get('height', -1) + 1) if utxo.get('height', -1) >= 0 else 0,
        }
        if flag == COND_FLAG_HASHLOCK_EXPIRY:
            spk = utxo['script_pubkey']
            spk_b = bytes.fromhex(spk) if isinstance(spk, str) else bytes(spk)
            rs = utxo.get('refund_script')
            as_redeem = redeem_scripts is not None and spk_b in redeem_scripts
            as_refund = refund_scripts is not None and rs is not None and bytes(rs) in refund_scripts
            c4 = self._c4_fields(utxo, as_redeem, as_refund, next_height, tip_time)
            row['refund_script'] = bytes(rs) if rs is not None else None
            row.update(c4)
            # A C4 output is spendable by the owner who asked only while THEIR path is the open one
            # (redeem owner up to the expiry, refund owner after it), still vetoed by maturity.
            row['spendable'] = mature and c4['path_matches_caller']
        elif flag == COND_FLAG_FULL:
            spk = utxo['script_pubkey']
            spk_b = bytes.fromhex(spk) if isinstance(spk, str) else bytes(spk)
            rs = utxo.get('refund_script')
            as_redeem = redeem_scripts is not None and spk_b in redeem_scripts
            as_refund = refund_scripts is not None and rs is not None and bytes(rs) in refund_scripts
            c5 = self._c5_fields(utxo, as_redeem, as_refund, next_height, tip_time)
            row['refund_script'] = bytes(rs) if rs is not None else None
            row.update(c5)
            # Spendable only while the open zone belongs to the owner who asked (and never while
            # LOCKED), still vetoed by maturity.
            row['spendable'] = mature and c5['path_matches_caller']
        return row

    def get_unspent_by_address(self, address: str) -> List[Dict[str, Any]]:
        """
        Get all UTXOs of an address (as redeem owner or, for C4, as refund owner).
        `mature` is False for an immature coinbase output; `spendable` is `mature` and, for a C4
        output, also requires that the path the address owns is the open one.
        """
        from ..utils.addresses import script_for_address
        with self.lock:
            all_utxos = self.db.get_utxos_by_address(address)
            current_height = self.get_last_height()
            next_height, tip_time = self.get_tip_context()
            script = script_for_address(address)
            owner_scripts = {bytes(script)} if script else set()
            return [self._unspent_row(u, current_height, owner_scripts, owner_scripts, next_height, tip_time)
                    for u in all_utxos]
    
    def mark_address_active(self, address: str, height: int):
        """Record that `address` has EVER appeared in a tx output (scanhdaccount)."""
        with self.lock:
            self.db.mark_address_active(address, height)

    def mark_addresses_active(self, addresses: List[str], height: int):
        """Batch version of mark_address_active (one commit per block)."""
        with self.lock:
            self.db.mark_addresses_active(addresses, height)

    def is_address_active(self, address: str) -> bool:
        """True if `address` has ever appeared in any tx output, regardless
        of whether its outputs were later spent (scanhdaccount gap-limit)."""
        with self.lock:
            return self.db.is_address_active(address)

    def get_unspent_by_script(self, script_pubkey: bytes) -> List[Dict[str, Any]]:
        """Get all spendable UTXOs for a single scriptPubKey (uses idx_utxo_script)."""
        return self.get_unspent_by_scripts([script_pubkey])

    def get_unspent_by_scripts(self, scripts: List[bytes]) -> List[Dict[str, Any]]:
        """
        Get all UTXOs whose scriptPubKey -- or, for a C4 output, refund_script -- is in
        `scripts`, in one indexed query. Rows carry `mature` (False for an immature coinbase output)
        and `spendable` (`mature`, and for a C4 output also: the path the wallet owns is open now),
        like get_unspent_by_address. A C4 row says which side(s) matched (`matched_as_redeem`,
        `matched_as_refund`), so the wallet knows which key and unlocking data a spend needs.
        """
        with self.lock:
            all_utxos = self.db.get_utxos_by_scripts(scripts)
            current_height = self.get_last_height()
            next_height, tip_time = self.get_tip_context()
            owner_scripts = {bytes(s) for s in scripts if s}
            return [self._unspent_row(u, current_height, owner_scripts, owner_scripts, next_height, tip_time)
                    for u in all_utxos]
    
    # ========================
    # Block Operations (with rollback support)
    # ========================
    
    def record_block_info(self, block_hash: str, height: int,
                         total_fees: int, tx_count: int):
        """Record block information"""
        with self.lock:
            self.db.record_block_info(block_hash, height, total_fees, tx_count, utc_now_ts())
    
    def get_block_info(self, block_hash: str) -> Optional[Dict[str, Any]]:
        """Get block information"""
        with self.lock:
            return self.db.get_block_info(block_hash)
    
    # ========================
    # Maintenance
    # ========================
    
    def clear(self):
        """Clear all UTXO data (for rebuild)"""
        with self.lock:
            self.db.clear_all()
    
    def vacuum(self):
        """Optimize database"""
        with self.lock:
            self.db.vacuum()
    
    def close(self):
        """Close database connection"""
        with self.lock:
            self.db.close()
    
    # ========================
    # Statistics
    # ========================
    
    def get_stats(self) -> Dict[str, Any]:
        """Get UTXO set statistics"""
        with self.lock:
            total_utxos = self.count()
            total_value = self.total_value()
            last_height = self.get_last_height()
            
            return {
                'utxo_count': total_utxos,
                'total_value': total_value,
                'total_value_tec': total_value / 10**8,
                'last_height': last_height,
                'last_block_hash': self.get_last_block_hash()
            }
    
    def get_coinbase_stats(self) -> Dict[str, Any]:
        """Get coinbase UTXO statistics"""
        with self.lock:
            count, value = self.db.coinbase_stats()
            return {
                'coinbase_utxos': count,
                'coinbase_value': value,
                'coinbase_value_tec': value / 10**8
            }
