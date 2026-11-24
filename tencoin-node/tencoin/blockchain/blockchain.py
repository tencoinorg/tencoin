"""
Main blockchain management
Canonical genesis is immutable. Chain links and timestamps are always checked.

Storage (see tencoin/storage and README "Data directory"):

    <datadir>/blocks/blkNNNNN.dat   raw blocks, files of at most 128 MiB, allocated in 16 MiB chunks
    <datadir>/blocks/revNNNNN.dat   undo data (the coins every block spent)
    <datadir>/blocks/index/         LevelDB: where every block is
    <datadir>/chainstate/           LevelDB: every unspent output

Crash safety -- the order of every write is what makes a power failure harmless:

    1. the block's bytes are appended to blkNNNNN.dat                       (not yet indexed)
    2. its undo data is appended to revNNNNN.dat and both are indexed
    3. blk, rev and the index are fsynced                                   (the "barrier")
    4. ONE atomic write batch updates the chainstate and moves its best block forward, fsynced

so the index is never behind the chainstate, and the chainstate always describes a whole number of blocks.
On the next start `_load_blockchain` repairs whatever a crash left behind:

    * bytes after the last indexed block        -> valid blocks that extend the chain are adopted, the rest zeroed
    * chainstate behind the chain               -> rolled FORWARD block by block
    * chainstate ahead of / off the chain       -> rolled BACK with the undo data (disconnect_tip logic)
    * undo data missing, or a database that fails its checksums, or no index -> REINDEX: the index and the
      chainstate are rebuilt from the block files, which are the ground truth
"""

import logging
import os
import shutil
import struct
import threading
import time
from collections import defaultdict, namedtuple
from typing import Any, Callable, List, Dict, Optional, Tuple
from pathlib import Path

from .block import Block, BlockHeader
from .halving import HalvingManager
from .difficulty import DifficultyManager
from .validation import BlockValidator
from .replay import ReplayUTXOView, VerifyResult, validate_verify_args
from ..utils.constants import (
    TENCOIN_MAGIC, DEFAULT_BLK, GENESIS_COINBASE_TX_HEX, GENESIS_VERSION,
    GENESIS_PREV_HASH, GENESIS_MERKLE, GENESIS_TIMESTAMP, GENESIS_BITS,
    GENESIS_NONCE, GENESIS_HASH, MEDIAN_TIME_SPAN, CHAINSTATE_DIR, MAX_BLOCKFILE_SIZE,
    BLOCKFILE_CHUNK_SIZE, BLOCK_FILE_PREFIX, BLOCK_FILE_SUFFIX,
)
from ..utils.paths import ensure_blocks_dir
from ..utils.work import work_from_bits, format_chainwork
from ..utils.crypto import bits_to_target
from ..utils.startup import notify, Stage, StartupAborted
from ..transaction.serialization import parse_tx_from_bytes
from ..transaction.script import extract_address_from_script
from ..storage.blockstore import BlockStore, BlockIndexEntry, StoreCorruption, scan_records, STATUS_HAVE_UNDO, \
    STATUS_DISCONNECTED, STATUS_FAILED
from ..storage.ldb import LDBError, LDBCorruption, _fault
from ..storage.undo import encode_undo, decode_undo
from ..utxo.db_utils import decode_coin
from ..utxo.utxo_set import UTXOSet
from ..mempool.mempool import Mempool
from .conditional_audit import audit_block as audit_conditional_block, new_stats as new_audit_stats

log = logging.getLogger("Tencoin.blockchain")

MAX_REJECTED_DUMPS = 20
SYNC_EVERY = 256          # blocks between durability barriers while replaying many blocks

# An output a block spends that a spend listener asked about (see Blockchain.add_spend_listener):
# the outpoint, the spending transaction and which of its inputs spends it, and the UTXO as it was
# just before it was spent (value, script_pubkey, condition_flag, secret_hash ...).
SpentInput = namedtuple("SpentInput", "prev_txid vout tx input_index utxo")

# chainstate meta flag: address_activity index has been fully populated (scanhdaccount)
ADDRESS_ACTIVITY_META_KEY = "address_activity_v1"


class ChainLoadError(Exception):
    """The stored chain can not be used as it is (the caller falls back to rebuilding it)."""


class Blockchain:
    def __init__(self, data_dir: str = "data", reindex: bool = False, reindex_chainstate: bool = False,
                 fsync: bool = True, progress=None):
        # progress(message, percent): what start-up is doing right now (see utils/startup.py); None = silent
        self._progress = progress
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        # block files live in <data_dir>/blocks (a blk file an older version left directly in
        # <data_dir> is moved there once)
        self.blocks_dir = ensure_blocks_dir(self.data_dir)
        self.chainstate_dir = self.data_dir / CHAINSTATE_DIR
        self.lock = threading.RLock()
        self.blocks: List[Block] = []
        self.block_index: Dict[str, int] = {}
        self.chainwork_at: List[int] = []
        # txid -> (height, position in block); built lazily and extended incrementally
        self._tx_index: Dict[str, Tuple[int, int]] = {}
        self._tx_indexed_height = -1

        self._closed = False
        self._fsync = bool(fsync)
        self._force_reindex = bool(reindex)
        self._force_rebuild = bool(reindex_chainstate)
        self._reindex_reason: Optional[str] = None
        self._chainstate_reset = False
        # What recovery did during this start, in plain words (also logged): empty after a normal start.
        self.recovery_log: List[str] = []

        try:
            self._open_and_load()
        except StartupAborted:
            # The user closed the start-up window: let go of the files exactly as a killed process would (nothing is
            # flushed or marked clean, so the next start runs the normal recovery checks) and give up.
            try:
                self.abandon()
            except Exception:
                pass
            raise

    def _open_and_load(self):
        self.store = self._open_store()
        self.utxo_set = self._open_chainstate()
        # Undo records live in the block store; the UTXO set asks us for them (verifychain level 2).
        self.utxo_set.set_block_changes_provider(self.get_block_changes)
        # A C4 output is redeemable / refundable depending on the next block's height or timestamp;
        # the UTXO set reports the open path using the tip block's timestamp, which only we know.
        self.utxo_set.set_tip_time_provider(self._tip_time)
        self.halving_manager = HalvingManager()
        self.difficulty_manager = DifficultyManager()
        self.validator = BlockValidator(self)

        self.start_time = time.time()
        # Why the last add_block() returned False (used by the sync code for logging)
        self.last_reject_reason: Optional[str] = None
        self.last_reject_known = False
        self.last_verify_result: Optional[VerifyResult] = None  # outcome of the latest verifychain
        # Spend listeners: (callback, is_watched) pairs, kept in an immutable tuple that is replaced
        # (never edited), so _apply_block can read it without a lock. Empty until something registers.
        self._spend_listeners: tuple = ()
        log.info("Block files: at most %d bytes (%d MiB) each, allocated in %d MiB chunks",
                 MAX_BLOCKFILE_SIZE, MAX_BLOCKFILE_SIZE // (1024 * 1024), BLOCKFILE_CHUNK_SIZE // (1024 * 1024))
        self._load_blockchain()

    # ---------------------------------------------------------------- opening
    def _note(self, message: str, warn: bool = False) -> None:
        self.recovery_log.append(message)
        (log.warning if warn else log.info)("%s", message)

    def _open_store(self) -> BlockStore:
        notify(self._progress, "Loading block index...")
        try:
            return BlockStore(self.blocks_dir, fsync=self._fsync)
        except LDBCorruption as e:
            shutil.rmtree(self.blocks_dir / "index", ignore_errors=True)
            self._reindex_reason = f"the block index could not be opened ({e})"
            self._note(f"{self._reindex_reason}; it is deleted and will be rebuilt from the block files", True)
            return BlockStore(self.blocks_dir, fsync=self._fsync)

    def _open_chainstate(self) -> UTXOSet:
        notify(self._progress, "Loading chainstate...")
        try:
            return UTXOSet(str(self.chainstate_dir))
        except LDBCorruption as e:
            shutil.rmtree(self.chainstate_dir, ignore_errors=True)
            self._chainstate_reset = True
            self._note(f"the chainstate could not be opened ({e}); it is deleted and will be rebuilt "
                       "from the block files", True)
            return UTXOSet(str(self.chainstate_dir))

    def _tip_time(self) -> int:
        """Timestamp of the latest block (0 when the chain is empty)."""
        blocks = self.blocks
        return int(blocks[-1].header.timestamp) if blocks else 0

    def _create_canonical_genesis(self) -> Block:
        coinbase_data = bytes.fromhex(GENESIS_COINBASE_TX_HEX)
        coinbase_tx, _ = parse_tx_from_bytes(coinbase_data, 0)
        header = BlockHeader(
            version=GENESIS_VERSION,
            prev_block_hash=GENESIS_PREV_HASH,
            merkle_root=GENESIS_MERKLE,
            timestamp=GENESIS_TIMESTAMP,
            bits=GENESIS_BITS,
            nonce=GENESIS_NONCE,
        )
        genesis = Block(header, [coinbase_tx])
        if genesis.hash() != GENESIS_HASH:
            raise RuntimeError(
                f"Canonical genesis hash mismatch: expected {GENESIS_HASH}, got {genesis.hash()}"
            )
        return genesis

    def _apply_genesis_utxo(self, genesis: Block, sync: bool = True):
        us = self.utxo_set
        coinbase_tx = genesis.transactions[0]
        us.begin_batch()
        try:
            for idx, vout in enumerate(coinbase_tx.vout):
                us.add_utxo(
                    coinbase_tx.txid(), idx, vout.value,
                    vout.script_pubkey, height=0, is_coinbase=True,
                )
            # scanhdaccount support: genesis outputs count as address activity too
            genesis_addrs = set()
            for vout in coinbase_tx.vout:
                addr = extract_address_from_script(vout.script_pubkey)
                if addr:
                    genesis_addrs.add(addr)
            if genesis_addrs:
                us.mark_addresses_active(list(genesis_addrs), 0)
            us.set_meta("last_applied_height", "0")
            us.set_meta("last_applied_block_hash", genesis.hash())
            # Fresh chain: activity index is complete from block 0, no backfill needed.
            us.set_meta(ADDRESS_ACTIVITY_META_KEY, "1")
            us.commit_batch(sync=sync)
        except BaseException:
            us.rollback_batch()
            raise

    def _index_block(self, block: Block, height: int):
        self.block_index[block.hash()] = height
        prev = self.chainwork_at[-1] if self.chainwork_at else 0
        self.chainwork_at.append(prev + work_from_bits(block.header.bits))

    def _set_chain(self, blocks: List[Block]) -> None:
        """Make `blocks` (genesis first) the in-memory chain."""
        self.blocks = []
        self.block_index.clear()
        self.chainwork_at.clear()
        for h, block in enumerate(blocks):
            self.blocks.append(block)
            self._index_block(block, h)
        self._tx_index.clear()
        self._tx_indexed_height = -1

    def _create_genesis_block(self):
        """A brand-new chain: just the canonical genesis block, stored and applied."""
        with self.lock:
            genesis = self._create_canonical_genesis()
            self._set_chain([genesis])
            self.utxo_set.db.clear_all()
            self.store.write_block(genesis, 0)
            self._apply_genesis_utxo(genesis)
            self.store.sync()
            self.difficulty_manager.sync_from_tip(genesis.header.bits, 0)

    # ---------------------------------------------------------------- loading and recovery
    def _blk_files_present(self) -> bool:
        for n in self.store.block_file_numbers():
            try:
                if os.path.getsize(self.store.block_path(n)) > 0:
                    return True
            except OSError:
                pass
        return False

    def _reindex_needed(self) -> Optional[str]:
        if self._force_reindex:
            return "requested (reindex)"
        if self.store.reindex_pending():
            return "an earlier reindex did not finish"
        if self._reindex_reason:
            return self._reindex_reason
        if self._blk_files_present() and not any(True for _ in self.store.iter_entries()):
            if not self.store.index_existed and not any(
                    n.startswith("rev") for n in os.listdir(self.blocks_dir)):
                return "legacy: upgrading from the single-file layout (blocks/blk00000.dat + utxo.db)"
            return "the block index is missing or empty but block files exist"
        return None

    def _load_blockchain(self):
        with self.lock:
            try:
                if self.store.unclean_shutdown:
                    self._check_after_unclean_shutdown()
                reason = self._reindex_needed()
                if reason:
                    self._reindex(reason)
                else:
                    self._load_from_index()
            except (LDBError, StoreCorruption, ChainLoadError) as e:
                self._note(f"loading the stored chain failed ({type(e).__name__}: {e}); "
                           "rebuilding the index and chainstate from the block files", True)
                self._reindex(f"loading failed: {e}")
            self._finish_load()

    def _check_after_unclean_shutdown(self) -> None:
        """The last run did not close the databases properly: read every table back and check its checksums."""
        self._note("the previous run did not shut down cleanly; checking the databases and block files", True)
        notify(self._progress, "Checking the databases after an unclean shutdown...")
        try:
            self.store.db.verify()
        except LDBCorruption as e:
            self._reindex_reason = f"the block index failed its integrity check ({e})"
        try:
            self.utxo_set.verify_integrity()
        except LDBCorruption as e:
            self._note(f"the chainstate failed its integrity check ({e}); it will be rebuilt", True)
            self.utxo_set.db.clear_all()
            self._chainstate_reset = True

    def _load_from_index(self):
        store = self.store
        notify(self._progress, "Loading block index...")
        entries: Dict[str, BlockIndexEntry] = {e.hash: e for e in store.iter_entries()}
        if not entries:
            self._note("no blocks stored yet: creating the genesis block")
            self._create_genesis_block()
            return
        self._recover_unindexed_tail(entries)
        chain = self._best_chain(entries)
        blocks: List[Block] = []
        loading = Stage(self._progress, "Loading blocks...", len(chain))
        for height, entry in enumerate(chain):
            loading.update(height)
            try:
                block = store.read_block(entry)
            except StoreCorruption as err:
                self._note(f"block {height} ({entry.hash}) can not be read ({err}); the chain is cut here", True)
                break
            if height > 0:
                prev = blocks[-1]
                if block.header.prev_block_hash != prev.hash():
                    self._note(f"chain link broken at height {height}; the chain is cut here", True)
                    break
                if block.header.timestamp <= prev.header.timestamp:
                    self._note(f"non-increasing timestamp at height {height}; the chain is cut here", True)
                    break
            blocks.append(block)
        loading.done()
        if not blocks:
            raise ChainLoadError("not even the genesis block can be read")
        for entry in chain[len(blocks):]:                 # these can not be used: forget them so they are re-stored
            store.remove_entry(entry.hash)
        self._set_chain(blocks)
        self._reconcile_chainstate(entries)

    def _best_chain(self, entries: Dict[str, BlockIndexEntry]) -> List[BlockIndexEntry]:
        """The chain from the canonical genesis along the branch with the most work (blocks with data only)."""
        genesis = entries.get(GENESIS_HASH)
        if genesis is None or not genesis.have_data:
            raise ChainLoadError("the canonical genesis block is not in the block index")
        children: Dict[str, List[BlockIndexEntry]] = defaultdict(list)
        usable = [e for e in entries.values()
                  if e.have_data and e.hash != GENESIS_HASH and not e.status & (STATUS_DISCONNECTED | STATUS_FAILED)]
        for e in usable:
            children[e.prev_hash].append(e)
        best_work: Dict[str, int] = {}
        best_child: Dict[str, str] = {}
        for e in sorted(usable + [genesis], key=lambda x: x.height, reverse=True):
            kids = [k for k in children.get(e.hash, []) if k.hash in best_work and k.height == e.height + 1]
            own = work_from_bits(e.bits)
            if kids:
                top = max(kids, key=lambda k: best_work[k.hash])
                best_work[e.hash] = own + best_work[top.hash]
                best_child[e.hash] = top.hash
            else:
                best_work[e.hash] = own
        chain = [genesis]
        while chain[-1].hash in best_child:
            chain.append(entries[best_child[chain[-1].hash]])
        return chain

    def _recover_unindexed_tail(self, entries: Dict[str, BlockIndexEntry]) -> None:
        """
        Bytes after the last INDEXED block of the newest blk file are what a crash leaves behind (a block
        that was written but whose index entry never became durable). A complete, internally consistent block
        that extends a known block is adopted; everything else there is zeroed so stale bytes can not be
        mistaken for data later.
        """
        store = self.store
        n = store.last_file
        path = store.block_path(n)
        if not os.path.exists(path):
            return
        info = store.file_info(n)
        with open(path, "rb") as f:
            f.seek(info.size)
            head = f.read(8)
        if not head.strip(b"\x00"):
            return                                          # nothing but zeros (or the end of the file): clean
        adopted = 0
        for payload_pos, raw in store.scan_block_file(n, start=info.size):
            try:
                block, used = Block.parse(raw, 0)
                if used != len(raw):
                    break
            except Exception:
                break
            block_hash = block.hash()
            if block_hash in entries:
                continue
            parent = entries.get(block.header.prev_block_hash)
            if parent is None or not parent.have_data:
                break
            if not self._structurally_valid(block, parent.height + 1):
                break
            entries[block_hash] = store.register_existing_block(block, parent.height + 1, n, payload_pos, len(raw))
            adopted += 1
        store.zero_tail(n, store.file_info(n).size)
        if adopted:
            self._note(f"recovered {adopted} complete block(s) written just before the crash", True)
        else:
            self._note("discarded an incomplete block record written just before the crash", True)

    def _structurally_valid(self, block: Block, height: int) -> bool:
        """Cheap self-consistency of a block read from disk: proof of work and merkle root."""
        try:
            if not block.header.is_valid(bits_to_target(block.header.bits)):
                return False
            if height > 0:       # the genesis merkle root is stored reversed and pinned by GENESIS_HASH
                merkle = self.validator._calculate_merkle_root([tx.txid() for tx in block.transactions])
                if merkle != block.header.merkle_root:
                    return False
            return bool(block.transactions) and block.transactions[0].is_coinbase()
        except Exception:
            return False

    def _reconcile_chainstate(self, entries: Dict[str, BlockIndexEntry]) -> None:
        """Bring the chainstate to the tip of the loaded chain: forward, backward, or rebuilt."""
        us = self.utxo_set
        tip_h = len(self.blocks) - 1
        notify(self._progress, "Verifying chainstate...")
        if self._force_rebuild or self._chainstate_reset:
            self._rebuild_utxo_set()
            return
        last_applied = us.get_meta("last_applied_height")
        last_hash = us.get_meta("last_applied_block_hash")
        # scanhdaccount migration: a chainstate created before the address_activity index existed has an
        # empty activity table, which would make every historical address look "unused" and silently break
        # HD recovery. Rebuild once, then remember it.
        if last_applied is None:
            self._note("the chainstate is empty: rebuilding it from the blocks")
            self._rebuild_utxo_set()
            return
        if us.get_meta(ADDRESS_ACTIVITY_META_KEY) != "1":
            self._note("backfilling the address_activity index (one-time chainstate rebuild)")
            self._rebuild_utxo_set()
            return
        height = int(last_applied)
        # The chainstate follows a branch that is not the loaded chain (or is ahead of it): unwind it with the
        # undo data of the blocks it applied, back to the last block both share.
        if height > tip_h or height < 0 or self.blocks[height].hash() != last_hash:
            try:
                height = self._rollback_chainstate_to_chain()
            except (StoreCorruption, ChainLoadError, ValueError, LDBError) as e:
                self._note(f"the chainstate could not be rolled back ({e}); rebuilding it", True)
                self._rebuild_utxo_set()
                return
        # Every applied block must have its undo data, or it could never be disconnected: if some are
        # missing (a crash during a bulk replay) the chainstate is rebuilt, which regenerates all of it.
        missing = [h for h in range(1, min(height, tip_h) + 1)
                   if not entries.get(self.blocks[h].hash(), None) or not entries[self.blocks[h].hash()].have_undo]
        if missing:
            self._note(f"undo data is missing for {len(missing)} block(s) (first: height {missing[0]}); "
                       "rebuilding the chainstate", True)
            self._rebuild_utxo_set()
            return
        if height < tip_h:
            self._note(f"rolling the chainstate forward from height {height} to {tip_h}", True)
            self._roll_forward(height)

    def _roll_forward(self, from_height: int) -> None:
        count = 0
        stage = Stage(self._progress, "Rolling forward the chainstate...", len(self.blocks) - from_height - 1)
        for h in range(from_height + 1, len(self.blocks)):
            stage.update(count)
            self._apply_block(self.blocks[h], h, sync=False)
            count += 1
            if count % SYNC_EVERY == 0:
                self._barrier()
        self._barrier()
        stage.done()

    def _barrier(self) -> None:
        """Everything written so far (blocks, undo, index, chainstate) is on stable storage."""
        self.store.sync()
        if self._fsync:
            self.utxo_set.sync()

    def _rollback_chainstate_to_chain(self) -> int:
        """The chainstate's best block is not on the loaded chain: disconnect blocks (newest first, using their
        undo data) until it is. Returns the chainstate's new height."""
        us = self.utxo_set
        tip_h = len(self.blocks) - 1
        cur_h = int(us.get_meta("last_applied_height"))
        cur_hash = us.get_meta("last_applied_block_hash")
        steps = 0
        notify(self._progress, "Rolling back the chainstate...")
        while not (0 <= cur_h <= tip_h and self.blocks[cur_h].hash() == cur_hash):
            if cur_h <= 0:
                raise ChainLoadError("the chainstate shares no block with the stored chain")
            entry = self.store.get_entry(cur_hash)
            if entry is None or not entry.have_data:
                raise ChainLoadError(f"the chainstate's best block {cur_hash} is unknown to the block index")
            block = self.store.read_block(entry)
            self._disconnect_chainstate(block, cur_h)
            cur_h -= 1
            cur_hash = block.header.prev_block_hash
            steps += 1
        self._note(f"rolled the chainstate back {steps} block(s) to height {cur_h} using undo data", True)
        return cur_h

    # ---------------------------------------------------------------- reindex
    def _reindex(self, reason: str):
        """
        Rebuild the block index and the chainstate from the block files (Bitcoin Core's -reindex).

        The original blk files are moved aside, the best chain found in them is rewritten into fresh,
        well-formed files (<= 128 MiB, no orphans, no torn tails), then the chainstate is replayed. The
        order is crash-proof: an interrupted reindex is simply restarted (the source files are still there).
        """
        with self.lock:
            self._note(f"REINDEX: rebuilding the block index and the chainstate ({reason})", True)
            notify(self._progress, "Reindexing blocks on disk...")
            legacy = reason.startswith("legacy")
            src = self.data_dir / ("legacy-backup" if legacy else "reindex-source")
            marker = src / ".moved"
            store = self.store
            src.mkdir(parents=True, exist_ok=True)
            if not marker.exists():
                for n in store.block_file_numbers():
                    os.replace(store.block_path(n), src / os.path.basename(store.block_path(n)))
                marker.write_text("originals moved", encoding="utf-8")
            else:                                           # an interrupted run: whatever is in blocks/ is partial output
                for n in store.block_file_numbers():
                    try:
                        os.remove(store.block_path(n))
                    except OSError:
                        pass
            store.wipe_undo_files()
            store.wipe_index()
            store.set_reindex_pending(True)
            self.utxo_set.db.clear_all()
            self._set_chain([])

            # pass 1: find every block in the source files, keep only where it is and how it links
            found: Dict[str, tuple] = {}
            files = sorted(p for p in src.iterdir()
                           if p.name.startswith(BLOCK_FILE_PREFIX) and p.name.endswith(BLOCK_FILE_SUFFIX))
            scan = Stage(self._progress, "Reindexing blocks on disk...", len(files))
            for file_no, path in enumerate(files):
                scan.update(file_no)
                for pos, raw in scan_records(str(path), store.magic_bytes, MAX_BLOCKFILE_SIZE):
                    try:
                        block, used = Block.parse(raw, 0)
                    except Exception:
                        continue
                    if used != len(raw):
                        continue
                    h = block.hash()
                    if h in found:
                        continue
                    if h != GENESIS_HASH and not self._structurally_valid(block, 1):
                        continue
                    found[h] = (str(path), pos, len(raw), block.header.prev_block_hash,
                                block.header.timestamp, block.header.bits)
            scan.done()
            chain_hashes = self._chain_from_found(found)
            if not chain_hashes:
                kept = src
                if not legacy and any(p.stat().st_size > 0 for p in files):
                    # never throw away files that held data: keep them under a name that is not cleaned up
                    kept = self.data_dir / f"reindex-backup-{int(time.time())}"
                    os.replace(src, kept)
                self._note("REINDEX: no chain from the canonical genesis block was found in the block files; "
                           f"starting from genesis (the old files are kept in {kept.name}/)", True)
                self._create_genesis_block()
                store.set_reindex_pending(False)
                return

            # pass 2: rewrite the chain, in order, into fresh files
            blocks: List[Block] = []
            rewrite = Stage(self._progress, "Reindexing blocks on disk...", len(chain_hashes))
            for height, h in enumerate(chain_hashes):
                rewrite.update(height)
                path, pos, size, *_ = found[h]
                with open(path, "rb") as f:
                    f.seek(pos)
                    raw = f.read(size)
                block, _ = Block.parse(raw, 0)
                store.write_block(block, height, raw=raw)
                blocks.append(block)
                if (height + 1) % SYNC_EVERY == 0:
                    store.sync()
            rewrite.done()
            self._set_chain(blocks)
            store.sync()
            self._note(f"REINDEX: {len(blocks)} blocks indexed ({len(found) - len(blocks)} orphan/unlinked "
                       "block(s) dropped)", True)
            self._rebuild_utxo_set()
            store.set_reindex_pending(False)
            if not legacy:
                shutil.rmtree(src, ignore_errors=True)
            else:
                self._note(f"the original files of the old layout are kept in '{src.name}/' (safe to delete once "
                           "you have checked the node)", False)

    @staticmethod
    def _chain_from_found(found: Dict[str, tuple]) -> List[str]:
        """Hashes of the best chain (most work) that starts at the canonical genesis, from block-file scan data."""
        if GENESIS_HASH not in found:
            return []
        children: Dict[str, List[str]] = defaultdict(list)
        for h, (_p, _pos, _s, prev, _ts, _bits) in found.items():
            if h != GENESIS_HASH:
                children[prev].append(h)
        # depth-first walk with an explicit stack: heights are not known yet, and the chain may be 100k deep
        order: List[str] = []
        stack = [GENESIS_HASH]
        parent_ts = {GENESIS_HASH: found[GENESIS_HASH][4]}
        while stack:
            h = stack.pop()
            order.append(h)
            for c in children.get(h, []):
                if found[c][4] > found[h][4]:               # timestamps must increase along the chain
                    stack.append(c)
        best_work: Dict[str, int] = {}
        best_child: Dict[str, str] = {}
        for h in reversed(order):                           # children are always after their parent in `order`
            own = work_from_bits(found[h][5])
            kids = [c for c in children.get(h, []) if c in best_work]
            if kids:
                top = max(kids, key=lambda c: best_work[c])
                best_work[h] = own + best_work[top]
                best_child[h] = top
            else:
                best_work[h] = own
        chain = [GENESIS_HASH]
        while chain[-1] in best_child:
            chain.append(best_child[chain[-1]])
        return chain

    def _finish_load(self):
        with self.lock:
            tip = self.blocks[-1]
            self.difficulty_manager.sync_from_tip(tip.header.bits, len(self.blocks) - 1)
            # the SQLite UTXO set of the single-file layout is obsolete now: keep it, out of the way
            legacy_dir = self.data_dir / "legacy-backup"
            for name in ("utxo.db", "utxo.db-wal", "utxo.db-shm"):
                old = self.data_dir / name
                if old.is_file():
                    legacy_dir.mkdir(exist_ok=True)
                    try:
                        os.replace(old, legacy_dir / name)
                    except OSError:
                        pass
            leftover = self.data_dir / "reindex-source"
            if leftover.is_dir() and not self.store.reindex_pending():
                shutil.rmtree(leftover, ignore_errors=True)
            log.info(
                "Blockchain loaded: %d blocks, tip height=%d hash=%s timestamp=%d bits=0x%08x",
                len(self.blocks), len(self.blocks) - 1, tip.hash(), tip.header.timestamp, tip.header.bits,
            )
            if self.store.unclean_shutdown and len(self.blocks) > 1:
                # after a crash, look the newest blocks over again, in full
                notify(self._progress, "Verifying blocks...")
                try:
                    result = self.verify_chain_detailed(3, min(6, len(self.blocks) - 1))
                    self._note("post-crash verification of the newest blocks: " + result.describe(),
                               warn=not result.ok)
                except Exception as e:
                    self._note(f"post-crash verification could not run: {e}", True)

    # ---------------------------------------------------------------- spend listeners
    def add_spend_listener(self, callback: Callable[[List[SpentInput]], None],
                           is_watched: Optional[Callable[[str], bool]] = None) -> None:
        """
        Be told which outputs each newly applied block spends. `is_watched(txid)` is a cheap test
        (a set lookup) that decides, per spent input, whether the listener cares about the output's
        transaction; None means every spend. After the block has been fully applied,
        callback(list of SpentInput) is called once, with the matches in the block's order, and
        only if there were any. The callback runs on the block-processing thread while the chain
        lock is held: it must only queue the work (and may never raise into the node: an exception
        is logged and swallowed).
        """
        with self.lock:
            self._spend_listeners = self._spend_listeners + ((callback, is_watched),)

    def remove_spend_listener(self, callback) -> None:
        with self.lock:
            self._spend_listeners = tuple(l for l in self._spend_listeners if l[0] != callback)

    def _dispatch_spends(self, listeners: tuple, matches: List[List[SpentInput]]) -> None:
        """Hand each listener what it asked about. Never raises."""
        for (callback, _), found in zip(listeners, matches):
            if not found:
                continue
            try:
                callback(found)
            except Exception:
                log.exception("spend listener failed (ignored)")

    # ---------------------------------------------------------------- applying and undoing blocks
    def _rebuild_utxo_set(self):
        """Replay every block into an empty chainstate (regenerating all undo data on the way)."""
        with self.lock:
            self._note(f"rebuilding the chainstate from {len(self.blocks)} blocks", True)
            self.utxo_set.db.clear_all()
            self._chainstate_reset = False
            self.store.reset_undo()
            rebuild = Stage(self._progress, "Rebuilding the chainstate...", len(self.blocks))
            for height, block in enumerate(self.blocks):
                rebuild.update(height)
                self._apply_block(block, height, sync=False)
                if (height + 1) % SYNC_EVERY == 0:
                    self._barrier()
            self.utxo_set.set_meta(ADDRESS_ACTIVITY_META_KEY, "1")
            self._barrier()
            rebuild.done()
            self._force_rebuild = False

    def _apply_block(self, block: Block, height: int, sync: bool = True):
        """
        Connect `block` to the chainstate. Everything happens in ONE atomic batch: the coins it spends and
        creates, the address-activity marks and the new best block. Its undo data is written to the rev file
        (and indexed) before the batch is committed, and with sync=True the blk/rev/index files are fsynced
        before the chainstate commit -- see the module docstring for why that order matters.
        """
        sync = sync and self._fsync
        with self.lock:
            us = self.utxo_set
            listeners = self._spend_listeners
            watched_spends = [[] for _ in listeners]      # per listener: the spends it asked about
            spent_records: List[Tuple[str, int, Optional[bytes]]] = []
            # scanhdaccount support: collect every address that receives an
            # output in this block, then mark them all active in one batch
            # once the block is fully processed. Activity is recorded for
            # EVERY output regardless of value (outputs with no recognisable
            # address, e.g. OP_RETURN, are skipped naturally because
            # extract_address_from_script returns None) -- this must stay in
            # lockstep with the UTXO writes below since it drives
            # scanhdaccount's gap-limit decision.
            active_addresses = set()
            us.begin_batch()
            try:
                for tx in block.transactions:
                    if not tx.is_coinbase():
                        for input_index, txin in enumerate(tx.vin):
                            raw_coin = us.db.get_coin_raw(txin.prev_txid, txin.vout)
                            spent = us.get_utxo(txin.prev_txid, txin.vout)
                            us.remove_utxo(txin.prev_txid, txin.vout)
                            for slot, (_, is_watched) in enumerate(listeners):
                                try:
                                    if is_watched is None or is_watched(txin.prev_txid):
                                        watched_spends[slot].append(
                                            SpentInput(txin.prev_txid, txin.vout, tx, input_index, spent))
                                except Exception:
                                    log.exception("spend listener filter failed (ignored)")
                            # A validated block never spends a missing coin, but keep the undo record
                            # complete (None = it was not there) rather than silently dropping the entry.
                            spent_records.append((txin.prev_txid, txin.vout, raw_coin))
                    for idx, vout in enumerate(tx.vout):
                        extra = {}
                        if getattr(vout, "condition_flag", 0) >= 0xC0:
                            extra = {
                                "condition_flag": vout.condition_flag,
                                "time_mode": vout.time_mode,
                                "lock_time": vout.lock_time,
                                "secret_hash": getattr(vout, "secret_hash", None),
                                # C4 / C5 only (None for every other output): the refund path's owner script
                                "refund_script": getattr(vout, "refund_script", None),
                                # C5 only: END of the redeem window (lock_time is its START)
                                "expiry_time": getattr(vout, "expiry_time", None),
                            }
                        us.add_utxo(
                            tx.txid(), idx, vout.value, vout.script_pubkey,
                            height=height, is_coinbase=tx.is_coinbase(),
                            **extra,
                        )
                        addr = extract_address_from_script(vout.script_pubkey)
                        if addr:
                            active_addresses.add(addr)
                        # C4 / C5: the refund owner's address appears in this output too (scanhdaccount's
                        # "has this address ever been used" check must see it).
                        if getattr(vout, "refund_script", None):
                            refund_addr = extract_address_from_script(vout.refund_script)
                            if refund_addr:
                                active_addresses.add(refund_addr)
                if active_addresses:
                    us.mark_addresses_active(list(active_addresses), height)
                self._write_undo(block, height, spent_records)
                us.set_meta("last_applied_height", str(height))
                us.set_meta("last_applied_block_hash", block.hash())
                if sync:
                    self.store.sync()                     # barrier: blk + rev + index are durable ...
                _fault("before_chainstate_commit")
                us.commit_batch(sync=sync)                # ... before the chainstate moves forward
                _fault("after_chainstate_commit")
            except BaseException:
                us.rollback_batch()
                raise
            if listeners:
                self._dispatch_spends(listeners, watched_spends)

    def _write_undo(self, block: Block, height: int, spent_records) -> None:
        payload = encode_undo(spent_records)
        block_hash = block.hash()
        entry = self.store.get_entry(block_hash)
        if entry is not None and entry.have_undo:
            try:
                if self.store.read_undo(entry) == payload:
                    return                                # already recorded (recovery re-applies a block)
            except StoreCorruption:
                pass
        self.store.write_undo(block_hash, height, block.header.serialize(), len(block.transactions), payload)

    def _disconnect_chainstate(self, block: Block, height: int) -> None:
        """
        Undo `block` in the chainstate (and only there): its outputs are removed, the coins it spent are
        restored from its undo data, address activity that began in it is forgotten, and the best block
        moves back to its parent -- all in one atomic batch. Transactions are walked newest first, so a coin
        created and spent inside the same block is restored and then removed again, exactly as it was.
        """
        block_hash = block.hash()
        payload = self.store.read_undo(block_hash)
        if payload is None:
            raise ChainLoadError(f"no undo data for block {block_hash}")
        spent = decode_undo(payload)
        n_inputs = sum(len(tx.vin) for tx in block.transactions if not tx.is_coinbase())
        if len(spent) != n_inputs:
            raise StoreCorruption(f"undo data of block {block_hash} has {len(spent)} entries, "
                                  f"the block spends {n_inputs} outputs")
        us = self.utxo_set
        us.begin_batch()
        try:
            idx = len(spent)
            addresses = set()
            for tx in reversed(block.transactions):
                txid = tx.txid()
                for i, vout in enumerate(tx.vout):
                    us.remove_utxo(txid, i)
                    addr = extract_address_from_script(vout.script_pubkey)
                    if addr:
                        addresses.add(addr)
                    if getattr(vout, "refund_script", None):
                        refund_addr = extract_address_from_script(vout.refund_script)
                        if refund_addr:
                            addresses.add(refund_addr)
                if not tx.is_coinbase():
                    for txin in reversed(tx.vin):
                        idx -= 1
                        s_txid, s_vout, coin = spent[idx]
                        if (s_txid, s_vout) != (txin.prev_txid.lower(), txin.vout):
                            raise StoreCorruption(f"undo data of block {block_hash} does not match its inputs")
                        if coin is not None:
                            us.db.put_coin_raw(s_txid, s_vout, coin)
            us.db.forget_addresses_first_seen_at(sorted(addresses), height)
            us.set_last_block(height - 1, block.header.prev_block_hash)
            _fault("before_disconnect_commit")
            us.commit_batch(sync=self._fsync)
        except BaseException:
            us.rollback_batch()
            raise

    def _return_to_mempool(self, blocks_oldest_first: List[Block], mempool: Optional[Mempool]) -> None:
        """Hand the transactions of just-disconnected blocks back to the mempool (judged on the new tip)."""
        if not mempool or not blocks_oldest_first:
            return
        tip = self.blocks[-1]
        mempool.add_disconnected_transactions(blocks_oldest_first, self.utxo_set,
                                              tip_height=len(self.blocks) - 1,
                                              tip_time=int(tip.header.timestamp))

    def disconnect_tip(self, mempool: Optional[Mempool] = None) -> Block:
        """
        Roll the chain back by one block (the node's own rollback): the chainstate is restored from the tip's
        undo data and the block leaves the in-memory chain. The block stays in the block files and the index,
        so it can be connected again. Returns the block that was disconnected.

        With `mempool`, the block's non-coinbase transactions go back into it (see
        Mempool.add_disconnected_transactions) and what no longer fits the shorter chain leaves it.
        """
        with self.lock:
            block = self._disconnect_tip_nolock()
            self._return_to_mempool([block], mempool)
            return block

    def _disconnect_tip_nolock(self) -> Block:
        with self.lock:
            if len(self.blocks) <= 1:
                raise ValueError("the genesis block can not be disconnected")
            height = len(self.blocks) - 1
            block = self.blocks[-1]
            # The intent becomes durable FIRST: a crash after this line but before the chainstate is restored
            # leaves a chainstate that is one block ahead of the chain, which the next start rolls back
            # with the undo data. (Marking it afterwards could bring the block back on restart.)
            self.store.set_disconnected(block.hash(), True, sync=True)
            try:
                self._disconnect_chainstate(block, height)
            except Exception:
                self.store.set_disconnected(block.hash(), False, sync=True)
                raise
            self.blocks.pop()
            self.block_index.pop(block.hash(), None)
            self.chainwork_at.pop()
            new_tip = self.blocks[-1]
            self.difficulty_manager.sync_from_tip(new_tip.header.bits, len(self.blocks) - 1)
            log.warning("Disconnected block %s (height %d); the tip is now %s (height %d)",
                        block.hash(), height, new_tip.hash(), len(self.blocks) - 1)
            return block

    def rollback_to_height(self, height: int, mempool: Optional[Mempool] = None) -> List[Block]:
        """
        Disconnect blocks until `height` is the tip. Returns the disconnected blocks, newest first.

        With `mempool`, the transactions of ALL disconnected blocks go back into it once the rollback is done,
        oldest block first (a transaction after the one whose output it spends), judged on the new tip.
        """
        with self.lock:
            if height < 0 or height >= len(self.blocks):
                raise ValueError(f"height {height} is not on the chain (tip is {len(self.blocks) - 1})")
            removed = [self._disconnect_tip_nolock() for _ in range(len(self.blocks) - 1 - height)]
            self._return_to_mempool(list(reversed(removed)), mempool)
            return removed

    def get_block_changes(self, block_hash: str) -> Optional[Dict[str, Any]]:
        """
        What a block changed in the chainstate, from its undo data: {'height', 'added', 'removed'} with
        entries (txid, vout, value, script_pubkey bytes, height, is_coinbase), or None when no (readable)
        undo data is recorded for it.
        """
        entry = self.store.get_entry(block_hash)
        if entry is None or not entry.have_undo:
            return None
        try:
            payload = self.store.read_undo(entry)
            spent = decode_undo(payload)
        except (StoreCorruption, ValueError):
            return None
        height = self.block_index.get(block_hash, entry.height)
        block = self.get_block_by_hash(block_hash)
        if block is None:
            try:
                block = self.store.read_block(entry)
            except StoreCorruption:
                return None
        removed = []
        for txid, vout, coin in spent:
            if coin is None:
                removed.append((txid, vout, 0, b"", -1, False))
            else:
                c = decode_coin(coin)
                removed.append((txid, vout, c["value"], c["script_pubkey"], c["height"], c["is_coinbase"]))
        added = []
        for tx in block.transactions:
            txid = tx.txid()
            for idx, out in enumerate(tx.vout):
                added.append((txid, idx, out.value, out.script_pubkey, height, tx.is_coinbase()))
        return {"height": height, "added": added, "removed": removed, "applied_at": 0}

    def _save_block(self, block: Block):
        with self.lock:
            height = self.block_index.get(block.hash(), len(self.blocks) - 1)
            self.store.write_block(block, height)

    def add_block(self, block: Block, mempool: Optional[Mempool] = None, skip_validation: bool = False) -> bool:
        """Always validate. skip_validation is ignored (was the genesis-replacement bug)."""
        with self.lock:
            block_hash = block.hash()
            self.last_reject_known = False
            if self.blocks and block_hash in self.block_index:
                known_height = self.block_index[block_hash]
                self.last_reject_known = True
                self.last_reject_reason = f"block already known (height {known_height})"
                log.debug("Block %s already known at height %d - ignored", block_hash, known_height)
                return False

            expected_height = len(self.blocks)
            t0 = time.time()
            valid, reason = self.validator.validate_block(block, self.utxo_set)
            if not valid:
                self.last_reject_reason = reason
                self._log_rejected_block(block, expected_height, reason)
                return False
            self.last_reject_reason = None

            self.blocks.append(block)
            height = len(self.blocks) - 1
            self._index_block(block, height)
            try:
                self._save_block(block)
                self._apply_block(block, height)
            except Exception as e:
                # A disk error (full disk, I/O error, ...): the chainstate batch was discarded, so the node
                # is exactly where it was before this block. (A crash is not an Exception: recovery handles it.)
                self.blocks.pop()
                self.block_index.pop(block_hash, None)
                self.chainwork_at.pop()
                self.last_reject_reason = f"storage error while saving the block: {e}"
                log.exception("Could not store block %s at height %d", block_hash, height)
                return False
            self.difficulty_manager.current_bits = block.header.bits
            self.difficulty_manager.adjust_difficulty(self.get_block_at_height, height)

            if mempool:
                # Drops what the block confirmed AND every unconfirmed transaction that spends a coin
                # this block spent (a conflicting tx has a different txid but its input is gone).
                # next_height / tip_time: also drops a C4 spend whose redeem or refund window just closed.
                mempool.remove_for_block(block.transactions, self.utxo_set,
                                         next_height=height + 1, tip_time=int(block.header.timestamp))

            log.info(
                "Block %s added at height %d (txs=%d, ts=%d, bits=0x%08x, %.0f ms)",
                block_hash, height, len(block.transactions), block.header.timestamp,
                block.header.bits, (time.time() - t0) * 1000,
            )
            return True

    # ---------------------------------------------------------------- lifecycle
    def flush(self) -> None:
        """Make everything written so far durable (blocks, undo, index, chainstate)."""
        with self.lock:
            if not self._closed:
                self._barrier()

    def close(self) -> None:
        """Flush and close the block store and the chainstate (marks the shutdown as clean). Idempotent."""
        with self.lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._barrier()
            except Exception:
                log.exception("flush at shutdown failed")
            try:
                self.utxo_set.close()
            finally:
                self.store.close(clean=True)

    def abandon(self) -> None:
        """TEST HELPER: behave like a killed process -- release files and locks without flushing or marking
        the shutdown clean."""
        with self.lock:
            self._closed = True
            try:
                self.utxo_set.db.engine._abandon()
            except Exception:
                pass
            self.store.abandon()

    def get_storage_info(self) -> Dict[str, Any]:
        """Sizes and layout of the on-disk data (for RPC / GUI)."""
        usage = self.store.disk_usage()
        files = []
        for n in self.store.block_file_numbers():
            info = self.store.file_info(n)
            files.append({"file": n, "blocks": info.n_blocks, "size": info.size, "undo_size": info.undo_size,
                          "height_first": info.height_first, "height_last": info.height_last})
        usage.update({
            "chainstate_bytes": self.utxo_set.disk_size(),
            "max_blockfile_size": MAX_BLOCKFILE_SIZE,
            "blockfile_chunk_size": BLOCKFILE_CHUNK_SIZE,
            "block_files": files,
        })
        return usage

    def _log_rejected_block(self, block: Block, expected_height: int, reason: Optional[str]):
        """Log everything needed to understand why a block was refused. Never raises."""
        try:
            hdr = block.header
            log.warning("BLOCK REJECTED (would be height %d): %s", expected_height, reason)
            log.warning(
                "  rejected block: hash=%s prev=%s merkle=%s timestamp=%d bits=0x%08x nonce=%d txs=%d",
                block.hash(), hdr.prev_block_hash, hdr.merkle_root, hdr.timestamp,
                hdr.bits, hdr.nonce, len(block.transactions),
            )
            if self.blocks:
                tip = self.blocks[-1]
                log.warning(
                    "  our tip       : height=%d hash=%s timestamp=%d bits=0x%08x",
                    len(self.blocks) - 1, tip.hash(), tip.header.timestamp, tip.header.bits,
                )
            log.warning(
                "  difficulty mgr: current_bits=0x%08x next_adjustment_height=%d",
                self.difficulty_manager.current_bits, self.difficulty_manager.next_adjustment_height,
            )
            self._dump_rejected_block(block, expected_height, reason)
        except Exception:
            log.exception("Failed while logging a rejected block")

    def _dump_rejected_block(self, block: Block, expected_height: int, reason: Optional[str]):
        """Save the raw rejected block to <datadir>/debug/ so it can be re-checked offline."""
        dump_dir = self.data_dir / "debug"
        dump_dir.mkdir(exist_ok=True)
        existing = list(dump_dir.glob("rejected-*.txt"))
        target = dump_dir / f"rejected-{expected_height}-{block.hash()[:16]}.txt"
        if target.exists() or len(existing) >= MAX_REJECTED_DUMPS:
            return
        target.write_text(
            f"reason: {reason}\n"
            f"expected_height: {expected_height}\n"
            f"hash: {block.hash()}\n"
            f"prev_hash: {block.header.prev_block_hash}\n"
            f"txids: {[tx.txid() for tx in block.transactions]}\n"
            f"raw_block_hex: {block.serialize().hex()}\n",
            encoding="utf-8",
        )
        log.warning("  raw block saved to %s", target)

    def get_height(self) -> int:
        with self.lock:
            return len(self.blocks) - 1 if self.blocks else -1

    def get_block_at_height(self, height: int) -> Optional[Block]:
        with self.lock:
            if 0 <= height < len(self.blocks):
                return self.blocks[height]
            return None

    def get_block_by_hash(self, block_hash: str) -> Optional[Block]:
        with self.lock:
            idx = self.block_index.get(block_hash)
            if idx is not None:
                return self.blocks[idx]
            return None

    def get_block_index(self, block_hash: str) -> Optional[int]:
        with self.lock:
            return self.block_index.get(block_hash)

    def _sync_tx_index(self):
        """Index blocks added since the last call. Caller holds self.lock."""
        tip = len(self.blocks) - 1
        if self._tx_indexed_height > tip:  # chain shrank/reset: start over
            self._tx_index.clear()
            self._tx_indexed_height = -1
        for h in range(self._tx_indexed_height + 1, tip + 1):
            for pos, tx in enumerate(self.blocks[h].transactions):
                self._tx_index[tx.txid()] = (h, pos)
            self._tx_indexed_height = h

    def find_transaction(self, txid: str) -> Optional[Tuple[Block, int, Any]]:
        """Return (block, height, tx) of a confirmed transaction, or None."""
        with self.lock:
            self._sync_tx_index()
            loc = self._tx_index.get(txid)
            if loc is not None:
                h, pos = loc
                try:
                    tx = self.blocks[h].transactions[pos]
                    if tx.txid() == txid:
                        return self.blocks[h], h, tx
                except IndexError:
                    pass
                # stale entry (chain was rewritten): rebuild once
                self._tx_index.clear()
                self._tx_indexed_height = -1
                self._sync_tx_index()
                loc = self._tx_index.get(txid)
                if loc is not None:
                    h, pos = loc
                    return self.blocks[h], h, self.blocks[h].transactions[pos]
            return None

    def get_latest_block(self) -> Optional[Block]:
        with self.lock:
            return self.blocks[-1] if self.blocks else None

    def get_blocks_from_height(self, start_height: int, count: int = 500) -> List[Block]:
        with self.lock:
            start_height = max(0, start_height)
            end = min(start_height + count, len(self.blocks))
            return [self.blocks[h] for h in range(start_height, end)]

    def get_uptime(self) -> float:
        return time.time() - self.start_time

    def get_chainwork(self, height: Optional[int] = None) -> str:
        with self.lock:
            if not self.chainwork_at:
                return format_chainwork(0)
            if height is None:
                height = len(self.chainwork_at) - 1
            height = max(0, min(height, len(self.chainwork_at) - 1))
            return format_chainwork(self.chainwork_at[height])

    def get_median_time(self, height: Optional[int] = None) -> int:
        """Bitcoin-style median of last 11 block timestamps (Tencoin 5-minute target)."""
        with self.lock:
            if not self.blocks:
                return 0
            if height is None:
                height = len(self.blocks) - 1
            start = max(0, height - MEDIAN_TIME_SPAN + 1)
            times = [self.blocks[h].header.timestamp for h in range(start, height + 1)]
            times.sort()
            return times[len(times) // 2]

    def verify_chain(self, checklevel: int = 3, nblocks: int = 6, progress_callback=None) -> bool:
        """
        Bitcoin-style verifychain. Returns True if the checked range is valid.
        When it is not, the reason and the height of the faulty block are logged and kept in
        `self.last_verify_result` (see verify_chain_detailed to get them directly).
        progress_callback(checked, total, height), if given, is called periodically
        (not necessarily every block, for very long ranges) so a caller -- e.g. the
        GUI console -- can show a progress bar; exceptions from it are ignored.
        """
        return bool(self.verify_chain_detailed(checklevel, nblocks, progress_callback))

    def verify_chain_detailed(self, checklevel: int = 3, nblocks: int = 6, progress_callback=None) -> VerifyResult:
        """
        verifychain with a full report: a VerifyResult (truthy when the range is valid) that names the
        height of the first faulty block and why. nblocks <= 0 checks the whole chain.

        Levels (each includes the ones below):
          0  every block can be serialized
          1  links to its parent, timestamp, proof of work, merkle root, coinbase structure,
             no duplicate txids, no empty or negative-value transactions
          2  the undo data exists and agrees with the UTXO set (spent inputs are gone)
          3  the tip's outputs are still intact (it can be disconnected), AND every block of the
             range is validated again in full (BlockValidator.validate_block: signatures, hash locks and
             time locks, coinbase maturity, conservation of value, coinbase reward, difficulty retarget,
             duplicate inputs, double spends inside a block) against a temporary UTXO view, which must end
             up identical to the live UTXO set; every block also goes through the independent conditional
             audit (conditional_audit.py: every C1..C5 output and spend re-derived on its own -- too-early
             spends, late redeems, early refunds, wrong secret, wrong owner for the path)
          4  level 3 on the WHOLE chain (nblocks is ignored), plus: every output ever created is either
             still unspent or was spent by a block, and the live UTXO set holds exactly the outputs the
             replay of the chain produced -- same number, same total value -- so nothing is missing and
             nothing was invented

        A True answer is only as wide as the range that was checked: the result says so (`full_chain`,
        `start_height`, and describe()). The default RPC call (level 3, last 6 blocks) is a PARTIAL check.

        Concurrency: the heavy work (re-validating every block, signatures included) runs WITHOUT the
        chain lock on a snapshot of the block list (blocks are only ever appended while the node runs), so
        the node keeps accepting blocks and answering RPCs. Blocks that arrive meanwhile are verified too:
        the bulk of them without the lock, the last few under it, together with every check that must see
        one consistent moment (the tip's outputs, the comparison with the live UTXO set).
        """
        checklevel, nblocks = validate_verify_args(checklevel, nblocks)     # ValueError when out of range

        with self.lock:
            blocks = list(self.blocks)      # append-only at runtime (truncation happens only while loading)
        tip = len(blocks) - 1
        note = None
        if checklevel >= 4 and nblocks > 0:
            note = "level 4 always checks the whole chain; nblocks was ignored"
        start = 0 if (nblocks <= 0 or checklevel >= 4) else max(0, tip - nblocks + 1)
        result = VerifyResult(ok=False, checklevel=checklevel, start_height=start,
                              tip_height=max(tip, 0), full_chain=(start == 0), note=note)

        def fail(height: Optional[int], reason: str) -> VerifyResult:
            result.ok = False
            result.error_height = height
            result.reason = reason
            log.error("verifychain (level %d) FAILED at %s: %s", checklevel,
                      f"block {height}" if height is not None else "chain", reason)
            self.last_verify_result = result
            return result

        if not blocks:
            return fail(None, "the chain is empty")
        if blocks[0].hash() != GENESIS_HASH:
            return fail(0, "block 0 is not the canonical genesis")

        total = tip - start + 1
        report_every = max(1, total // 200)
        view = ReplayUTXOView(self.utxo_set, blocks, start, tip) if checklevel >= 3 else None
        all_added: list = []          # (height, txid, vout) -- level 4
        all_removed_set = set()       # {(txid, vout)}      -- level 4
        state = {"done": start}       # next height to examine
        cond_stats = new_audit_stats()    # what the conditional audit looked at (level 3+)

        def check_block(h: int, chain: list) -> Optional[Tuple[int, str]]:
            """Everything verifychain checks about ONE block (chain[0..h] must be available)."""
            block = chain[h]
            try:
                _ = block.serialize()
            except Exception as e:
                return h, f"block cannot be serialized ({type(e).__name__}: {e})"
            if checklevel >= 1:
                if h == 0:
                    if block.hash() != GENESIS_HASH:
                        return h, "block 0 is not the canonical genesis"
                else:
                    if block.header.prev_block_hash != chain[h - 1].hash():
                        return h, ("previous block hash does not match block "
                                   f"{h - 1} ({block.header.prev_block_hash} != {chain[h - 1].hash()})")
                    if block.header.timestamp <= chain[h - 1].header.timestamp:
                        return h, (f"timestamp {block.header.timestamp} is not after the previous "
                                   f"block's {chain[h - 1].header.timestamp}")
                if not block.header.is_valid(bits_to_target(block.header.bits)):
                    return h, f"block hash does not meet its difficulty target (bits=0x{block.header.bits:08x})"
                # The canonical genesis stores its merkle root in reversed byte order;
                # genesis is already pinned by GENESIS_HASH above, so skip it here.
                if h > 0:
                    merkle = self.validator._calculate_merkle_root([tx.txid() for tx in block.transactions])
                    if merkle != block.header.merkle_root:
                        return h, f"merkle root mismatch (computed {merkle}, header says {block.header.merkle_root})"
                if not block.transactions or not block.transactions[0].is_coinbase():
                    return h, "the first transaction is not a coinbase"
                seen_txids = set()
                for t_idx, tx in enumerate(block.transactions):
                    txid = tx.txid()
                    if txid in seen_txids:
                        return h, f"duplicate transaction {txid}"
                    seen_txids.add(txid)
                    if not tx.vin or not tx.vout:
                        return h, f"transaction {txid} has no inputs or no outputs"
                    if t_idx > 0 and tx.is_coinbase():
                        return h, f"transaction {txid} (index {t_idx}) is a second coinbase"
                    if any(vout.value < 0 for vout in tx.vout):
                        return h, f"transaction {txid} has a negative output value"
            changes = None
            if checklevel >= 2 and h > 0:
                changes = self.utxo_set.get_block_changes(block.hash())
                if changes is None:
                    return h, "no undo data recorded for this block"
                # Every input this block spent must be genuinely gone now (nothing later can bring it back).
                for entry in changes.get("removed", []):
                    txid, vout = entry[0], entry[1]
                    if self.utxo_set.get_utxo(txid, vout):
                        return h, f"output {txid}:{vout} was spent by this block but is still unspent in the UTXO set"
            if checklevel >= 3:
                if h > 0:
                    ok, reason = self.validator.validate_block(block, view, height=h, prev_block=chain[h - 1])
                    if not ok:
                        return h, f"block fails full validation: {reason}"
                    # a second, independently written opinion on every C1..C5 output and spend
                    why = audit_conditional_block(block, h, view, cond_stats)
                    if why:
                        return h, f"conditional audit: {why}"
                view.apply_block(block, h)
            if checklevel >= 4 and h > 0 and changes is not None:
                for entry in changes.get("added", []):
                    all_added.append((h, entry[0], entry[1]))
                all_removed_set.update((entry[0], entry[1]) for entry in changes.get("removed", []))
            return None

        def process(upto: int, chain: list) -> Optional[Tuple[int, str]]:
            while state["done"] <= upto:
                h = state["done"]
                result.checked = h - start + 1
                if progress_callback and ((h - start) % report_every == 0 or h == upto):
                    try:
                        progress_callback(result.checked, max(total, result.checked), h)
                    except Exception:
                        pass
                err = check_block(h, chain)
                if err:
                    return err
                state["done"] = h + 1
            return None

        # ---- phase 1: the snapshot, without the chain lock ----------------------------------------
        err = process(tip, blocks)
        if err:
            return fail(*err)

        # ---- phase 2: blocks that arrived meanwhile -- bulk without the lock, the last few under it
        for _ in range(16):
            with self.lock:
                cur = len(self.blocks)
                if cur - state["done"] <= 2:
                    break
                blocks = list(self.blocks)
            if view is not None:
                view.extend(blocks, state["done"], len(blocks) - 1)
            err = process(len(blocks) - 1, blocks)
            if err:
                return fail(*err)

        # ---- phase 3: comparisons with the live UTXO set, still without the lock --------------------
        compared_upto = state["done"]
        deferred: list = []
        closure_deferred: list = []
        if checklevel >= 3:
            diff = view.compare_with_live(min_height=0, defer_missing=deferred)
            if diff is not None:
                return fail(diff[0], diff[1])
        if checklevel >= 4 and start == 0:
            for h, txid, vout in all_added:
                if self.utxo_set.get_utxo(txid, vout) or (txid, vout) in all_removed_set:
                    continue
                closure_deferred.append((h, txid, vout))

        # ---- phase 4: one consistent moment, under the lock ----------------------------------------
        with self.lock:
            blocks = self.blocks
            if len(blocks) > state["done"]:
                if view is not None:
                    view.extend(blocks, state["done"], len(blocks) - 1)
                err = process(len(blocks) - 1, blocks)
                if err:
                    return fail(*err)
            tip_now = len(blocks) - 1
            result.tip_height = tip_now

            if checklevel >= 3:
                # the tip can still be disconnected: its outputs are intact (an output the tip creates AND
                # spends itself -- a chained spend inside the block -- is legitimately not in the set)
                if tip_now > 0:
                    tip_block = blocks[tip_now]
                    changes = self.utxo_set.get_block_changes(tip_block.hash())
                    if changes is None:
                        return fail(tip_now, "no undo data recorded for the tip block")
                    spent_by_tip = {(i.prev_txid, i.vout) for t in tip_block.transactions
                                    if not t.is_coinbase() for i in t.vin}
                    for entry in changes.get("added", []):
                        txid, vout, exp_value, exp_spk, *_ = entry
                        if (txid, vout) in spent_by_tip:
                            continue
                        live = self.utxo_set.get_utxo(txid, vout)
                        if not live:
                            return fail(tip_now, f"output {txid}:{vout} created by the tip block is missing from the UTXO set")
                        exp_spk_hex = exp_spk.hex() if isinstance(exp_spk, (bytes, bytearray)) else exp_spk
                        if live.get("value") != exp_value or live.get("script_pubkey") != exp_spk_hex:
                            return fail(tip_now, f"output {txid}:{vout} created by the tip block differs from the recorded one")
                # settle what was compared without the lock, and compare what arrived since
                bad = view.recheck_deferred(deferred)
                if bad is None:
                    bad = view.compare_with_live(min_height=compared_upto)
                if bad is not None:
                    return fail(bad[0], bad[1])

            if checklevel >= 4 and start == 0:
                for h, txid, vout in closure_deferred:
                    if self.utxo_set.get_utxo(txid, vout) or (txid, vout) in all_removed_set:
                        continue
                    return fail(h, f"output {txid}:{vout} is missing from the UTXO set but no block spent it")
                exp_count, exp_value = view.unspent_count_and_value()
                live_count = self.utxo_set.count()
                if live_count != exp_count:
                    return fail(tip_now, f"the UTXO set holds {live_count} outputs but the chain produces {exp_count}"
                                         + (" (outputs nobody created)" if live_count > exp_count else " (outputs missing)"))
                live_value = self.utxo_set.total_value()
                if live_value != exp_value:
                    return fail(tip_now, f"the UTXO set is worth {live_value} Tenos but the chain produces {exp_value}")

            result.checked = tip_now - start + 1
            result.full_chain = (start == 0)
            result.conditional = dict(cond_stats)
            result.ok = True
            result.reason = None
            result.error_height = None
            self.last_verify_result = result
            if result.full_chain:
                log.info("%s", result.describe())
            else:
                log.warning("%s", result.describe())
            return result

    def get_blockchain_info(self) -> dict:
        latest = self.get_latest_block()
        height = self.get_height()
        return {
            "chain": "main",
            "blocks": height,
            "headers": height,
            "bestblockhash": latest.hash() if latest else None,
            "difficulty": self.difficulty_manager.get_difficulty(latest.header.bits if latest else None),
            "mediantime": self.get_median_time(),
            "size_on_disk": self.store.disk_usage()["block_data_bytes"],
            "pruned": False,
            "initialblockdownload": False,
        }
