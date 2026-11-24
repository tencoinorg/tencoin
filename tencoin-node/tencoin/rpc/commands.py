"""
RPC command implementations
Bitcoin Core compatible commands
"""

import hashlib
import time
import json
from typing import Dict, Any, List, Optional, Union, Tuple
from pathlib import Path

from ..utils.constants import (
    TENOS_PER_TEC, MIN_RELAY_FEE, COINBASE_MATURITY, MAX_SUPPLY,
    NODE_VERSION, NODE_VERSION_INT, USER_AGENT, PROTOCOL_VERSION, ADDNODE_CONNECT_TIMEOUT,
    DUST_LIMIT, COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL, MAX_LOCK_TIME,
    TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
    COIN_TYPE, MAX_GAP_LIMIT, DEFAULT_GAP_LIMIT,
    P2PKH_VERSION, P2SH_VERSION,
)
from ..utils.addresses import (
    validate_address, script_for_address, decode_base58_address, bech32_decode,
)
from ..utils.crypto import hash160
from ..utils.hd import (
    HDDerivationError, ExtendedPublicKey, pubkey_to_address_for_type,
    normalize_hd_address_type, hd_purpose_for_type,
)
from ..utils.work import difficulty_from_bits
from ..utils.features import (
    services_from_config, services_hex, service_names, decode_services, service_details,
    current_feature_list, SERVICE_RELAY_TX, SERVICE_RELAY_BLOCK,
)
from ..transaction.serialization import parse_tx_from_bytes, parse_block_from_bytes
from ..transaction.script import extract_address_from_script, candidate_pubkeys_from_txin
from .tx_format import tx_to_dict, parse_verbosity, conditional_output_counts, DecodeContext
from ..blockchain.replay import validate_verify_args
from ..mempool.fee import estimate_fee_from_chain, FEE_ESTIMATE_BLOCKS


class RPCMethods:
    """
    All RPC methods supported by Tencoin node
    Similar to Bitcoin Core RPC commands
    """
    
    def __init__(self, blockchain, mempool, peer_manager, p2p_node, config):
        self.blockchain = blockchain
        self.mempool = mempool
        self.peer_manager = peer_manager
        self.p2p_node = p2p_node
        self.config = config
        # Set by whoever owns the node (NodeController): asks it for the one standard graceful shutdown.
        self.shutdown_callback = None
        
        # Cache for expensive operations
        self._block_cache = {}
        self._cache_time = 0
    
    # ========================
    # Blockchain RPCs
    # ========================
    
    def _best_remote_height(self) -> int:
        best_remote = 0
        for peer_key in self.peer_manager.get_connected_peers():
            peer = self.peer_manager.peers.get(peer_key, {})
            best_remote = max(best_remote, int(peer.get("height", 0) or 0))
        return best_remote

    def _is_initial_block_download(self) -> bool:
        if getattr(self.p2p_node, "sync_in_progress", False):
            return True
        return self._best_remote_height() > self.blockchain.get_height()

    def _verification_progress(self) -> float:
        height = self.blockchain.get_height()
        remote = self._best_remote_height()
        if remote <= height or remote <= 0:
            return 1.0
        return min(0.999999, max(0.0, (height + 1) / (remote + 1)))

    def _warnings(self) -> str:
        return ""

    def get_blockchain_info(self) -> Dict[str, Any]:
        height = self.blockchain.get_height()
        latest = self.blockchain.get_latest_block()
        bits = latest.header.bits if latest else None
        ibd = self._is_initial_block_download()
        return {
            "chain": "main",
            "blocks": height,
            "headers": max(height, self._best_remote_height()),
            "bestblockhash": latest.hash() if latest else None,
            "difficulty": self.blockchain.difficulty_manager.get_difficulty(bits),
            "time": latest.header.timestamp if latest else 0,
            "mediantime": self.blockchain.get_median_time(),
            "verificationprogress": self._verification_progress(),
            "initialblockdownload": ibd,
            "chainwork": self.blockchain.get_chainwork(),
            "size_on_disk": self._get_blockchain_size(),
            "pruned": bool(self.config.get("prune_enabled", False)),
            "warnings": self._warnings(),
        }

    def get_block_count(self) -> int:
        return self.blockchain.get_height()
    
    def get_best_block_hash(self) -> Optional[str]:
        """Returns the hash of the best (tip) block"""
        latest = self.blockchain.get_latest_block()
        return latest.hash() if latest else None
    
    def get_block(self, block_hash: str = None, height: int = None,
                  verbosity: int = 1) -> Union[Dict[str, Any], str]:
        """
        Returns information about a block.

        verbosity 0: the raw block, hex.
                  1: JSON with the txids, plus `conditional_outputs` {c1, c2, c3, c4, c5}: how many outputs of
                     each conditional kind the block creates.
                  2: JSON with every transaction fully decoded (the verbosity-2 description of
                     gettransaction: decoded scripts, complete `condition`s, with `hex`).
                  3: as 2, and every input also carries `prevout` and, when it spends a C2/C3/C4/C5 output,
                     `spend`. (No `state`: a transaction in a block is history.)
        true / false are accepted for 1 / 0.
        """
        verbosity = parse_verbosity(verbosity, 1, 3)
        block = None
        
        if block_hash:
            block = self.blockchain.get_block_by_hash(block_hash)
        elif height is not None:
            block = self.blockchain.get_block_at_height(int(height))
        
        if not block:
            raise ValueError("Block not found")
        
        if verbosity == 0:
            return block.serialize().hex()
        
        block_height = self.blockchain.get_block_index(block.hash())
        if block_height is None:
            raise ValueError("Block not found")
        
        next_blk = self.blockchain.get_block_at_height(block_height + 1)
        result = {
            "hash": block.hash(),
            "confirmations": self.blockchain.get_height() - block_height + 1,
            "height": block_height,
            "version": block.header.version,
            "versionHex": f"{block.header.version:08x}",
            "merkleroot": block.header.merkle_root,
            "time": block.header.timestamp,
            "mediantime": self.blockchain.get_median_time(block_height),
            "nonce": block.header.nonce,
            "bits": f"{block.header.bits:08x}",
            "difficulty": difficulty_from_bits(block.header.bits),
            "chainwork": self.blockchain.get_chainwork(block_height),
            "nTx": len(block.transactions),
            "previousblockhash": block.header.prev_block_hash if block_height > 0 else None,
            "nextblockhash": next_blk.hash() if next_blk else None,
            "tx": [tx.txid() for tx in block.transactions],
            "size": len(block.serialize()),
        }
        
        result["conditional_outputs"] = conditional_output_counts(block.transactions)

        if verbosity >= 2:
            ctx = self._decode_context()
            result['tx'] = [tx_to_dict(tx, True, verbosity, ctx) for tx in block.transactions]
        
        return result
    
    def get_block_hash(self, height: int) -> str:
        """Returns the block hash at the specified height"""
        if height is None:
            raise ValueError("Height parameter is required")
        
        block = self.blockchain.get_block_at_height(height)
        if block is None:
            raise ValueError(f"Block at height {height} not found")
        return block.hash()
    
    def get_block_header(self, block_hash: str, verbose: bool = True) -> Union[Dict[str, Any], str]:
        """Returns information about a block header.

        verbose=True (default): JSON object, as before.
        verbose=False: raw serialized header only (80 bytes, hex-encoded) --
        no transactions. This is the standard-Bitcoin-Core equivalent of
        `getblock <hash> 0`; unlike getblock's verbosity=0, this omits the
        transaction bytes entirely.
        """
        block = self.blockchain.get_block_by_hash(block_hash)
        if not block:
            raise ValueError("Block not found")

        if not verbose:
            return block.header.serialize().hex()

        block_height = self.blockchain.get_block_index(block.hash())
        if block_height is None:
            raise ValueError("Block not found")
        
        next_blk = self.blockchain.get_block_at_height(block_height + 1)
        return {
            "hash": block.hash(),
            "confirmations": self.blockchain.get_height() - block_height + 1,
            "height": block_height,
            "version": block.header.version,
            "versionHex": f"{block.header.version:08x}",
            "merkleroot": block.header.merkle_root,
            "time": block.header.timestamp,
            "mediantime": self.blockchain.get_median_time(block_height),
            "nonce": block.header.nonce,
            "bits": f"{block.header.bits:08x}",
            "difficulty": difficulty_from_bits(block.header.bits),
            "nTx": len(block.transactions),
            "previousblockhash": block.header.prev_block_hash if block_height > 0 else None,
            "nextblockhash": next_blk.hash() if next_blk else None,
        }
    
    def get_difficulty(self) -> float:
        """Returns the current proof-of-work difficulty"""
        return self.blockchain.difficulty_manager.get_difficulty()
    
    def get_block_stats(self, block_hash: str = None, height: int = None) -> Dict[str, Any]:
        """Returns statistics about a block"""
        block = None
        block_height = None
        
        if block_hash:
            block = self.blockchain.get_block_by_hash(block_hash)
            block_height = self.blockchain.get_block_index(block_hash)
        elif height is not None:
            block = self.blockchain.get_block_at_height(height)
            block_height = height
        
        if not block:
            raise ValueError("Block not found")
        
        total_fees = 0
        total_input = 0
        total_output = 0
        
        for tx in block.transactions[1:]:  # Skip coinbase
            for txin in tx.vin:
                utxo = self.blockchain.utxo_set.get_utxo(txin.prev_txid, txin.vout)
                if utxo:
                    total_input += utxo['value']
            for vout in tx.vout:
                total_output += vout.value
        
        total_fees = total_input - total_output if total_input > 0 else 0
        
        return {
            'height': block_height,
            'hash': block.hash(),
            'time': block.header.timestamp,
            'mediantime': block.header.timestamp,
            'txs': len(block.transactions),
            'size': len(block.serialize()),
            'total_fees': total_fees,
            'total_input': total_input,
            'total_output': total_output,
            'difficulty': self.blockchain.difficulty_manager.get_difficulty()
        }
    
    def get_chain_tips(self) -> List[Dict[str, Any]]:
        """Returns information about all known chain tips"""
        latest = self.blockchain.get_latest_block()
        
        return [{
            'height': self.blockchain.get_height(),
            'hash': latest.hash() if latest else None,
            'branchlen': 0,
            'status': 'active'
        }]
    
    def get_chain_tx_stats(self, n_blocks: int = 100) -> Dict[str, Any]:
        """Returns statistics about transaction counts in recent blocks"""
        height = self.blockchain.get_height()
        start = max(0, height - n_blocks + 1)
        
        total_txs = 0
        window_tx_count = 0
        first_time = None
        last_time = None
        
        for h in range(start, height + 1):
            block = self.blockchain.get_block_at_height(h)
            if block:
                n_tx = len(block.transactions)
                total_txs += n_tx
                window_tx_count += max(0, n_tx - 1)
                ts = block.header.timestamp
                if first_time is None:
                    first_time = ts
                last_time = ts
        
        return {
            'time': last_time or int(time.time()),
            'txcount': total_txs,
            'window_final_block_height': height,
            'window_block_count': height - start + 1 if height >= start else 0,
            'window_tx_count': window_tx_count,
            'window_interval': (last_time - first_time) if first_time and last_time else 0,
            'txrate': window_tx_count / max((last_time - first_time), 1) if last_time and first_time else 0,
        }

    def estimate_fee(self, nblocks: Any = None) -> Dict[str, Any]:
        """
        Fee rate estimated from the most recent blocks that contain normal transactions (see
        mempool.fee.estimate_fee_from_chain). `feerate` is Teno per byte (the unit wallets pay in);
        `feerate_per_kb` is the same number as an exact integer per 1000 bytes. `levels` gives Low / Normal /
        High (Normal = the estimate, Low = x0.75, High = x1.5).
        """
        if nblocks in (None, ""):
            nblocks = FEE_ESTIMATE_BLOCKS
        try:
            nblocks = int(nblocks)
        except (TypeError, ValueError):
            raise ValueError("nblocks must be an integer")
        return estimate_fee_from_chain(self.blockchain, nblocks).to_dict()

    def get_txoutsetinfo(self, hash_type: str = "hash_serialized_3") -> Dict[str, Any]:
        if hash_type in (None, "", "hash_serialized_3"):
            hash_type = "hash_serialized_3"
        elif hash_type == "hash_serialized_2":
            raise ValueError("hash_serialized_2 is not supported; use hash_serialized_3")
        else:
            raise ValueError("Only hash_serialized_3 is allowed")

        height = self.blockchain.get_height()
        latest = self.blockchain.get_latest_block()
        utxo_count = self.blockchain.utxo_set.count()
        total_amount = self.blockchain.utxo_set.total_value()

        h = hashlib.sha256()
        h.update(b"hash_serialized_3")
        h.update(height.to_bytes(8, "little", signed=False))
        h.update(utxo_count.to_bytes(8, "little", signed=False))
        h.update(int(total_amount).to_bytes(16, "little", signed=False))
        if latest:
            h.update(bytes.fromhex(latest.hash())[::-1])
        hash_serialized = hashlib.sha256(h.digest()).hexdigest()

        disk_size = self.blockchain.utxo_set.disk_size()      # the size of <datadir>/chainstate

        return {
            "height": height,
            "bestblock": latest.hash() if latest else None,
            "txouts": utxo_count,
            "bogosize": utxo_count * 50,
            "hash_serialized_3": hash_serialized,
            "disk_size": disk_size,
            "total_amount": total_amount / TENOS_PER_TEC,
        }

    def verify_chain(self, checklevel: int = 3, nblocks: int = 6, verbose: bool = False):
        """
        verifychain.
          * success: exactly `true` -- nothing else.
          * failure: `false` plus the reason, as an object {"valid": false, "error_height": <height of the
            first faulty block>, "reason": "..."} (the reason is also written to the log).
          * verbose=true: the full report in both cases (blocks checked, range, full_chain ...).
        checklevel must be 0..4 and nblocks >= 0 (0 = whole chain); anything else is an error, never clamped.
        Level 3 and 4 validate every block of the range again in full (signatures, hash/time locks,
        maturity, value conservation, reward, difficulty retarget, double spends); level 4 always covers
        the whole chain. A true answer only covers the blocks that were checked: ask for verbose=true to
        see how many (full_chain, start_height, tip_height). See Blockchain.verify_chain_detailed.
        """
        checklevel = 3 if checklevel is None else checklevel
        nblocks = 6 if nblocks is None else nblocks
        checklevel, nblocks = validate_verify_args(checklevel, nblocks)      # ValueError -> RPC error
        result = self.blockchain.verify_chain_detailed(checklevel, nblocks)
        if verbose:
            report = result.to_dict()
            report["valid"] = report.pop("ok")
            return report
        if result:
            return True
        return {"valid": False, "error_height": result.error_height, "reason": result.reason}
    
    # ========================
    # Mempool RPCs
    # ========================
    
    def get_mempool_info(self) -> Dict[str, Any]:
        """Returns information about the mempool"""
        mempool_info = self.mempool.get_mempool_info()
        
        return {
            "size": mempool_info["size"],
            "bytes": mempool_info["bytes"],
            "usage": mempool_info["bytes"],
            "maxmempool": mempool_info["max_size_mb"] * 1024 * 1024,
            "mempoolminfee": MIN_RELAY_FEE / TENOS_PER_TEC,
            "minrelaytxfee": MIN_RELAY_FEE / TENOS_PER_TEC,
            "unbroadcastcount": 0,
        }
    
    def get_mempool(self, verbose: bool = True) -> Dict[str, Any]:
        """Returns all transaction IDs in the mempool"""
        txs = self.mempool.get_transactions()
        
        if not verbose:
            return [tx.txid() for tx in txs]
        
        result = {}
        children = self.mempool._children_map()
        for tx in txs:
            txid = tx.txid()
            # chained spending: which unconfirmed transactions this one needs (depends) and which need it (spentby)
            ancestors = self.mempool.ancestors_of([txid])
            descendants = self.mempool.descendants_of([txid], children=children)
            result[txid] = {
                'size': len(tx.serialize()),
                'fee': (self.mempool.fee_cache.get(txid, 0) / TENOS_PER_TEC),
                'time': self.mempool.added_at.get(txid, 0),
                'height': 0,
                'ancestorcount': len(ancestors) + 1,
                'descendantcount': len(descendants) + 1,
                'descendantsize': len(tx.serialize()) + sum(
                    len(self.mempool.transactions[d].serialize()) for d in descendants
                    if d in self.mempool.transactions),
                'depends': sorted(self.mempool.parents_of(txid)),
                'spentby': sorted(children.get(txid, ())),
            }
        
        return result
    
    def get_raw_mempool(self, verbose: bool = False) -> Any:
        return self.get_mempool(verbose)

    def get_raw_mempool_hex(self, verbose: bool = True) -> Any:
        txs = self.mempool.get_transactions()
        if not verbose:
            return {tx.txid(): tx.serialize().hex() for tx in txs}
        result = {}
        for tx in txs:
            txid = tx.txid()
            raw = tx.serialize()
            fee = self.mempool.fee_cache.get(txid, 0) or 0
            result[txid] = {
                "hex": raw.hex(),
                "size": len(raw),
                "fee": fee / TENOS_PER_TEC,
                "time": self.mempool.added_at.get(txid, 0),
            }
        return result
    
    def test_mempool_accept(self, raw_txs: List[str]) -> List[Dict[str, Any]]:
        """
        Test if a transaction would be accepted to the mempool -- with exactly the rules sendrawtransaction
        applies (mempool.check_transaction), and nothing is added. A transaction that spends an output of a
        transaction that is in the mempool (chained spending) is judged against that parent. Several raw
        transactions in one call are judged one after the other as a PACKAGE: a later one may spend an output
        of an earlier one of the same call (parent first), as if the earlier one had been accepted.
        """
        results = []
        pending = {}            # txid -> tx accepted earlier in this very call (a dry run, never added for real)
        latest = self.blockchain.get_latest_block()
        height = self.blockchain.get_height()
        block_time = int(latest.header.timestamp) if latest else None
        
        for raw_tx in raw_txs:
            try:
                tx_bytes = bytes.fromhex(raw_tx)
                tx, _ = parse_tx_from_bytes(tx_bytes, 0)
                
                with self.mempool.lock:
                    added = []
                    try:
                        for txid, parent in pending.items():        # let the package's earlier txs act as parents
                            if txid not in self.mempool.transactions:
                                self.mempool.transactions[txid] = parent
                                self.mempool._index_tx(parent)      # so that a second spend of its inputs is a conflict
                                added.append(txid)
                        valid, reason, fee = self.mempool.check_transaction(
                            tx, self.blockchain.utxo_set, height, current_block_time=block_time)
                    finally:
                        for txid in added:
                            gone = self.mempool.transactions.pop(txid, None)
                            if gone is not None:
                                self.mempool._unindex_tx(gone)
                
                if valid:
                    pending[tx.txid()] = tx
                entry = {
                    'txid': tx.txid(),
                    'allowed': bool(valid),
                    'reject-reason': None if valid else (reason or 'Validation failed'),
                }
                if valid and fee is not None:
                    entry['fees'] = {'base': fee / TENOS_PER_TEC}
                results.append(entry)
            except Exception as e:
                results.append({
                    'txid': None,
                    'allowed': False,
                    'reject-reason': str(e)
                })
        
        return results
    
    def send_raw_transaction(self, hex_string: str, maxfeerate: float = 0.1) -> str:
        """Submit a raw transaction to the mempool"""
        try:
            tx_bytes = bytes.fromhex(hex_string)
            tx, _ = parse_tx_from_bytes(tx_bytes, 0)
            
            latest = self.blockchain.get_latest_block()
            success, error = self.mempool.add_transaction(
                tx, self.blockchain.utxo_set, self.blockchain.get_height(),
                current_block_time=int(latest.header.timestamp) if latest else None,
            )
            
            if not success:
                raise ValueError(error)
            
            self.p2p_node.broadcast_transaction(tx)
            
            # a child that reached this node before this transaction (its parent) may be waiting in the orphan pool
            process_orphans = getattr(self.p2p_node, "_process_orphans", None)
            if callable(process_orphans):
                process_orphans(tx.txid())
            
            return tx.txid()
        
        except Exception as e:
            raise ValueError(f"Transaction rejected: {e}")
    
    # ========================
    # Network RPCs
    # ========================
    
    def get_network_info(self) -> Dict[str, Any]:
        peer_stats = self.peer_manager.get_peer_stats()
        local_ip = self._get_local_ip()
        flags = services_from_config(self.config)
        return {
            "version": NODE_VERSION_INT,
            "subversion": USER_AGENT,
            "protocolversion": PROTOCOL_VERSION,
            "localservices": services_hex(flags),
            "localservicesnames": service_names(flags),
            "localservicedetails": service_details(flags),
            "localrelay": bool(self.config.get("service_relay_tx", True)),
            "timeoffset": 0,
            "networkactive": True,
            "connections": peer_stats["connected_peers"],
            "connections_in": sum(1 for k in self.peer_manager.get_connected_peers()
                                  if self.peer_manager.get_conn_info(k).get("inbound")),
            "connections_out": sum(1 for k in self.peer_manager.get_connected_peers()
                                   if not self.peer_manager.get_conn_info(k).get("inbound")),
            "networks": [
                {"name": "ipv4", "limited": False, "reachable": True, "proxy": "", "proxy_randomize_credentials": False}
            ],
            "relayfee": MIN_RELAY_FEE / TENOS_PER_TEC,
            "incrementalfee": 0.00001,
            "localaddresses": [{"address": local_ip, "port": self.config.get("p2p_port", 10110), "score": 1}],
            "addrman": peer_stats.get("addrman", {}),
            "banned": peer_stats.get("banned", 0),
            "mempool_sync": self._mempool_sync_state(),
            "warnings": self._warnings(),
        }

    def _mempool_sync_state(self) -> Dict[str, Any]:
        n = self.p2p_node
        relay = getattr(n, "relay", None)
        return {
            "done": bool(getattr(n, "_mempool_sync_done", False)),
            "asked": list(getattr(n, "_mempool_asked", [])),
            **(dict(relay.counters) if relay is not None else {}),
        }
    
    def get_peer_info(self) -> List[Dict[str, Any]]:
        """Returns information about each connected peer (Bitcoin Core format)"""
        peers = []
        ping_cache = getattr(self.p2p_node, 'ping_cache', {})
        
        for peer_key in self.peer_manager.get_connected_peers():
            peer_data = self.peer_manager.peers.get(peer_key, {})
            ip, port = peer_key.rsplit(':', 1)
            rtt = ping_cache.get(peer_key) or self.peer_manager.get_ping(peer_key)
            traffic = self.peer_manager.get_traffic_stats(peer_key)
            
            info = self.peer_manager.get_conn_info(peer_key)
            raw_services = info.get("services", peer_data.get("services", 0)) or 0  # 0 = legacy node1
            svc = decode_services(raw_services)
            subver = info.get("user_agent") or peer_data.get("user_agent") or "/unknown/"
            is_inbound = bool(info.get("inbound", peer_data.get("inbound", False)))
            conn_type = info.get("conn_type") or ("inbound" if is_inbound else "outbound-full-relay")
            relay = getattr(self.p2p_node, "relay", None)
            peers.append({
                "id": abs(hash(peer_key)) % (2**31),
                "addr": peer_key,
                "addrbind": f"{self._get_local_ip()}:{self.config.get('p2p_port', 10110)}",
                "addrlocal": f"{self._get_local_ip()}:{self.config.get('p2p_port', 10110)}",
                "services": services_hex(svc),
                "servicesnames": service_names(svc),
                "servicedetails": service_details(svc),
                "relaytxes": True if not raw_services else bool(raw_services & SERVICE_RELAY_TX),
                "lastsend": int(info.get("last_send", 0) or 0),
                "lastrecv": int(info.get("last_recv", 0) or 0),
                "bytessent": traffic.get("bytes_sent", 0),
                "bytesrecv": traffic.get("bytes_recv", 0),
                "conntime": int(info.get("connected_at", 0) or 0),
                "timeoffset": 0,
                "pingtime": rtt if rtt else None,
                "minping": rtt if rtt else None,
                "version": info.get("version") or peer_data.get("version", 0) or PROTOCOL_VERSION,
                "subver": subver,
                "inbound": is_inbound,
                "addnode": peer_key in getattr(self.peer_manager, "added_nodes", set()),
                "startingheight": info.get("height", peer_data.get("height", 0)),
                "currentheight": peer_data.get("height", 0),
                "banscore": self.peer_manager.banman.score(peer_key),
                "synced_headers": True,
                "synced_blocks": True,
                "inflight": relay.inflight_for(peer_key) if relay is not None else [],
                "whitelisted": False,
                "permissions": [],
                "minfee_filter": MIN_RELAY_FEE / TENOS_PER_TEC,
                "bytessent_per_msg": traffic.get("bytessent_per_msg", {}),
                "bytesrecv_per_msg": traffic.get("bytesrecv_per_msg", {}),
                "connection_type": conn_type,
                "network": "ipv4",
                "mapped_as": 0,
            })
        
        return peers
    
    def add_node(self, node: str, command: str = "add"):
        if not node:
            raise ValueError("Missing node parameter")
        node = str(node).strip().strip('"').strip("'")
        command = (command or "add").lower().strip().strip('"').strip("'")
        if command in ("ontry",):
            command = "onetry"
        if ":" not in node:
            node += f":{self.config.get('p2p_port', 10110)}"
        ip, port_s = node.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            raise ValueError("Invalid node address")

        if command == "remove":
            self.peer_manager.disconnect_peer(node)
            if hasattr(self.peer_manager, "added_nodes"):
                self.peer_manager.added_nodes.discard(node)
            return None

        if command not in ("add", "onetry"):
            raise ValueError("addnode command must be add, remove, or onetry")

        if command == "add":
            self.peer_manager.add_peer(ip, port)
            if not hasattr(self.peer_manager, "added_nodes"):
                self.peer_manager.added_nodes = set()
            self.peer_manager.added_nodes.add(node)

        ok = self.p2p_node.connect_to_peer(ip, port)
        deadline = time.time() + ADDNODE_CONNECT_TIMEOUT
        while time.time() < deadline:
            if node in self.peer_manager.get_connected_peers():
                return None
            time.sleep(0.2)
        if ok and node in self.peer_manager.get_connected_peers():
            return None
        raise ValueError(f"failed to connect to {node} (timeout)")

    def disconnect_node(self, node: str):
        self.add_node(node, "remove")
        return None
    
    # ---- bans (setban / listbanned / clearbanned, like Bitcoin Core) -------------------------------

    def set_ban(self, subnet: str, command: str, bantime: int = 0, absolute: bool = False):
        subnet = str(subnet or "").strip().strip('"').strip("'")
        command = str(command or "").strip().lower()
        if command not in ("add", "remove"):
            raise ValueError("setban command must be add or remove")
        try:
            if command == "add":
                self.peer_manager.ban_address(subnet, bantime or None, "manually added (setban)", bool(absolute))
            elif not self.peer_manager.unban_address(subnet):
                raise ValueError("Error: Unban failed. Requested address/subnet was not previously manually banned.")
        except ValueError as e:
            raise ValueError(str(e))
        return None

    def list_banned(self) -> List[Dict[str, Any]]:
        return self.peer_manager.banman.list()

    def clear_banned(self):
        self.peer_manager.banman.clear()
        return None

    def get_addrman_info(self) -> Dict[str, Any]:
        info = dict(self.peer_manager.addrman.info())
        info["known"] = self.peer_manager.get_peer_count()
        return info
    
    def get_added_node_info(self, node: str = None) -> List[Dict[str, Any]]:
        """Returns information about added nodes"""
        peers = self.peer_manager.get_peers(100)
        result = []
        
        for peer in peers:
            peer_addr = f"{peer['ip']}:{peer['port']}"
            if node and peer_addr != node:
                continue
            
            result.append({
                'addednode': peer_addr,
                'connected': peer_addr in self.peer_manager.get_connected_peers(),
                'addresses': [{'address': peer['ip'], 'connected': 'outbound'}]
            })
        
        return result
    
    # ========================
    # Mining RPCs
    # ========================
    
    def get_block_template(self) -> Dict[str, Any]:
        """Returns a block template for mining"""
        latest = self.blockchain.get_latest_block()
        height = self.blockchain.get_height() + 1
        bits = self.blockchain.difficulty_manager.get_current_bits()
        reward = self.blockchain.halving_manager.get_block_reward(height)
        
        # A C4 / C5 redeem stops being valid at its expiry, so the template only takes transactions whose
        # C4 / C5 spends are still valid for this very block (height) and the timestamp the miner will use.
        tip_time = int(latest.header.timestamp) if latest else 0
        mempool_txs = self.mempool.get_block_candidates(
            self.blockchain.utxo_set, height, max(tip_time, int(time.time())), 1000)
        
        transactions = []
        total_fees = 0
        # get_block_candidates() lists every parent before its children; `depends` is, as in Bitcoin's
        # getblocktemplate, the 1-based position in this list of the template transactions a transaction spends.
        position = {tx.txid(): i for i, tx in enumerate(mempool_txs, 1)}
        
        for tx in mempool_txs:
            fee = self.mempool.fee_cache.get(tx.txid(), 0)
            total_fees += fee
            transactions.append({
                'data': tx.serialize().hex(),
                'txid': tx.txid(),
                'hash': tx.wtxid(),
                'fee': fee,
                'sigops': 0,
                'weight': len(tx.serialize()),
                'depends': sorted({position[i.prev_txid] for i in tx.vin if i.prev_txid in position})
            })
        
        return {
            'version': 1,
            'previousblockhash': latest.hash() if latest else None,
            'transactions': transactions,
            'coinbaseaux': {},
            'coinbasevalue': reward + total_fees,
            'longpollid': latest.hash() if latest else None,
            'target': f"{self.blockchain.difficulty_manager.get_current_target():064x}",
            'mintime': latest.header.timestamp if latest else 0,
            'mutable': [],
            'noncerange': '00000000ffffffff',
            'sigoplimit': 20000,
            'sizelimit': 1000000,
            'weightlimit': 4000000,
            'curtime': int(time.time()),
            'bits': f"{bits:08x}",
            'height': height
        }
    
    def get_work(self) -> Dict[str, Any]:
        """Returns work for mining (simplified)"""
        latest = self.blockchain.get_latest_block()
        if not latest:
            return {'error': 'No blocks'}
        
        height = self.blockchain.get_height() + 1
        bits = self.blockchain.difficulty_manager.get_current_bits()
        reward = self.blockchain.halving_manager.get_block_reward(height)
        
        return {
            'data': latest.hash(),
            'target': f"{self.blockchain.difficulty_manager.get_current_target():064x}",
            'height': height,
            'bits': f"{bits:08x}",
            'reward': reward
        }
    
    def submit_block(self, hex_data: str, parameters: Dict = None) -> str:
        """Submits a new block to the network"""
        try:
            block_bytes = bytes.fromhex(hex_data)
            block, _ = parse_block_from_bytes(block_bytes, 0)
            
            if self.blockchain.add_block(block, self.mempool):
                self.p2p_node.broadcast_block(block)
                return block.hash()
            else:
                raise ValueError("Block rejected")
        
        except Exception as e:
            raise ValueError(f"Invalid block: {e}")
    
    # ========================
    # Wallet RPCs
    # ========================
    
    def get_balance(self, address: str = None, minconf: int = 1) -> float:
        """Returns the balance for an address"""
        if not address:
            return 0.0
        
        balance = self.blockchain.utxo_set.get_balance(address)
        return balance / TENOS_PER_TEC
    
    def get_received_by_address(self, address: str, minconf: int = 1) -> float:
        """Returns the total amount received by an address"""
        balance = self.blockchain.utxo_set.get_balance(address)
        return balance / TENOS_PER_TEC
    
    def list_unspent(self, minconf: int = 1, maxconf: int = 9999999, addresses: List[str] = None) -> List[Dict[str, Any]]:
        """Returns array of unspent transaction outputs"""
        result = []
        
        if addresses:
            for address in addresses:
                utxos = self.blockchain.utxo_set.get_unspent_by_address(address)
                for utxo in utxos:
                    # An immature coinbase output is not listed. A C4 / C5 output IS listed for both of its
                    # owners with `spendable` telling whether THEIR path is the open one right now.
                    if utxo.get('mature', utxo.get('spendable', True)):
                        entry = {
                            'txid': utxo['txid'],
                            'vout': utxo['vout'],
                            'address': address,
                            'scriptPubKey': utxo['script_pubkey'],
                            'amount': utxo['value'] / TENOS_PER_TEC,
                            'confirmations': utxo.get('confirmations', 0),
                            'spendable': bool(utxo.get('spendable', True)),
                            'solvable': True,
                            'safe': True
                        }
                        if int(utxo.get('condition_flag') or 0) == COND_FLAG_HASHLOCK_EXPIRY:
                            for key in ('lock_type', 'secret_hash', 'expiry_mode', 'expiry_time',
                                        'redeem_address', 'refund_address', 'active_path',
                                        'requires_preimage'):
                                entry[key] = utxo.get(key)
                            entry['owner_role'] = ('redeem+refund' if (utxo.get('matched_as_redeem') and utxo.get('matched_as_refund'))
                                                   else 'refund' if utxo.get('matched_as_refund') else 'redeem')
                        elif int(utxo.get('condition_flag') or 0) == COND_FLAG_FULL:
                            # C5: lock_mode / lock_time (START of the redeem window) and expiry_mode /
                            # expiry_time (its END) share ONE clock; active_path is locked | redeem | refund.
                            for key in ('lock_type', 'secret_hash', 'lock_mode', 'lock_time',
                                        'expiry_mode', 'expiry_time', 'redeem_address', 'refund_address',
                                        'active_path', 'requires_preimage'):
                                entry[key] = utxo.get(key)
                            entry['owner_role'] = ('redeem+refund' if (utxo.get('matched_as_redeem') and utxo.get('matched_as_refund'))
                                                   else 'refund' if utxo.get('matched_as_refund') else 'redeem')
                        result.append(entry)
        
        return result
    
    def validate_address(self, address: str) -> Dict[str, Any]:
        """Returns information about a given address (a P2PK key as pk(<hex>) or a bare public key too)"""
        return validate_address(address)

    def get_descriptor_info(self, descriptor: str) -> Dict[str, Any]:
        """
        getdescriptorinfo "descriptor": analyse a descriptor and add its checksum.
        {descriptor (canonical, with #checksum), checksum, isrange, issolvable, hasprivatekeys}
        Supported: pk(KEY) pkh(KEY) wpkh(KEY) sh(wpkh(KEY)) addr(ADDRESS) raw(HEX); see utils/descriptors.py.
        """
        from ..utils.descriptors import descriptor_info, DescriptorError
        try:
            return descriptor_info(descriptor)
        except DescriptorError as e:
            return {'error': str(e)}
    
    def get_address_info(self, address: str) -> Dict[str, Any]:
        """Returns information about an address"""
        result = validate_address(address)
        if result['isvalid']:
            result['balance'] = self.get_balance(address)
            result['received'] = self.get_received_by_address(address)
            result['tx_count'] = len(self.blockchain.utxo_set.get_unspent_by_address(address))
        return result
    
    # ========================
    # Transaction RPCs
    # ========================
    
    def _decode_context(self, unconfirmed: bool = False) -> DecodeContext:
        """What the chain-aware verbosity (3) of the transaction commands looks things up in."""
        chain = self.blockchain

        def find_tx(txid: str):
            found = chain.find_transaction(txid)
            if found:
                return found[2]
            return self.mempool.get_transaction(txid)

        def is_unspent(txid: str, n: int) -> bool:
            # The outputs of a transaction that is still in the mempool cannot be spent yet in the chain's eyes.
            return True if unconfirmed else bool(chain.utxo_set.has_utxo(txid, n))

        latest = chain.get_latest_block()
        return DecodeContext(find_tx, is_unspent, chain.get_height() + 1,
                             latest.header.timestamp if latest else 0)

    def get_transaction(self, txid: str, verbosity: Any = 1) -> Union[Dict[str, Any], str]:
        """
        Returns a transaction (confirmed or in the mempool). `verbosity`, like the reference node:

          0  the raw transaction, hex.
          1  (default) txid, version, locktime, size, vin, vout (values in Teno; scriptPubKey /
             scriptSig as hex; a `condition` object, with its `flag`, for C1/C2/C3/C4/C5 outputs), hex.
             An input that spends a hash-locked output also shows the `secret` it reveals.
          2  + decoded scripts: scriptSig {asm, hex}, scriptPubKey {asm, hex, type, address}, and the complete
             `condition` (spendable_when / hash_algo / preimage_size / unlock_layout; for C4 / C5 the redeem
             and refund scripts, `paths`, `owners`, `expiry_datetime`; C5 also `lock_datetime`).
          3  + from the chain: vin[].prevout, vin[].spend (the path and the preimage of a C2/C3/C4/C5 spend),
             vout[].state (unspent? the open C4 path / C5 zone? when it changes; judged by the next block).

        Confirmed: blockhash, blockheight, confirmations, time, blocktime.
        Mempool (unconfirmed): confirmations=0, no blockhash / blockheight / blocktime -- exactly how the
        reference node reports a transaction that is not in a block yet.
        TMSG transactions are flagged with is_tmsg / tmsg.
        """
        verbosity = parse_verbosity(verbosity, 1, 3)
        txid = (txid or "").strip().lower()
        if not txid:
            raise ValueError("Missing txid")

        found = self.blockchain.find_transaction(txid)
        if found:
            block, height, tx = found
            if verbosity == 0:
                return tx.serialize().hex()
            ctx = self._decode_context()
            result = tx_to_dict(tx, True, verbosity, ctx, include_state=verbosity >= 3)
            result.update({
                "blockhash": block.hash(),
                "blockheight": height,
                "confirmations": self.blockchain.get_height() - height + 1,
                "time": block.header.timestamp,
                "blocktime": block.header.timestamp,
            })
            return result

        mempool_tx = self.mempool.get_transaction(txid)
        if mempool_tx:
            if verbosity == 0:
                return mempool_tx.serialize().hex()
            ctx = self._decode_context(unconfirmed=True)
            result = tx_to_dict(mempool_tx, True, verbosity, ctx, include_state=verbosity >= 3)
            result.update({
                "confirmations": 0,     # 0 = not in a block yet (it is waiting in the mempool)
                "time": self.mempool.added_at.get(txid, 0),
            })
            return result

        raise ValueError("Transaction not found")
    
    def get_raw_transaction(self, txid: str, verbose: Any = False) -> Any:
        """
        Returns a raw transaction: the hex (verbose false / 0, the default) or its description at verbosity
        1, 2 or 3 -- the same levels as gettransaction (true is 1).
        """
        verbosity = parse_verbosity(verbose, 0, 3, "verbose")
        return self.get_transaction(txid, verbosity)
    
    def decode_raw_transaction(self, hex_string: str, verbosity: Any = 1) -> Dict[str, Any]:
        """
        Decodes a raw transaction (same layout as gettransaction, without block info). Verbosity 1 (default)
        or 2 (decoded scripts and complete conditions); 0 behaves like 1. Level 3 is not available: it needs
        the chain, and the transaction given here may not be in it.
        """
        verbosity = parse_verbosity(verbosity, 1, 3)
        if verbosity >= 3:
            raise ValueError("decoderawtransaction supports verbosity 1 and 2 only (3 needs the chain; "
                             "use gettransaction or getrawtransaction for a transaction that is on it)")
        try:
            tx_bytes = bytes.fromhex((hex_string or "").strip())
            tx, _ = parse_tx_from_bytes(tx_bytes, 0)
            return tx_to_dict(tx, include_hex=False, verbosity=max(1, verbosity), ctx=self._decode_context())
        except Exception as e:
            raise ValueError(f"Failed to decode transaction: {e}")
    
    def create_raw_transaction(self, inputs: List[Dict], outputs: Dict) -> str:
        """Creates a raw transaction (simplified)"""
        from ..transaction.tx import Transaction, TxIn, TxOut
        
        vin = []
        for inp in inputs:
            vin.append(TxIn(prev_txid=inp['txid'], vout=inp['vout']))
        
        vout = []
        for address, amount in outputs.items():
            script = script_for_address(address)
            if not script:
                raise ValueError(f"Invalid address: {address}")
            vout.append(TxOut(value=int(amount * TENOS_PER_TEC), script_pubkey=script))
        
        tx = Transaction(vin=vin, vout=vout)
        return tx.serialize().hex()

    def _select_spendable_utxos(self, from_address: str, amount: int) -> Tuple[List[Dict[str, Any]], int]:
        """Pick plain (non-conditional) UTXOs from from_address covering >= amount."""
        utxos = self.blockchain.utxo_set.get_unspent_by_address(from_address)
        spendable = [
            u for u in utxos
            if u.get('spendable', True) and int(u.get('condition_flag') or 0) == 0
        ]
        spendable.sort(key=lambda u: u['value'])
        selected, total_in = [], 0
        for u in spendable:
            selected.append(u)
            total_in += u['value']
            if total_in >= amount:
                break
        return selected, total_in

    def create_timelock_output(self, from_address: str, to_address: str, amount: int,
                                time_mode: int, lock_time: int) -> Dict[str, Any]:
        """
        Build an UNSIGNED raw transaction with a C1 TIMELOCK output.
        amount is in Tenos. time_mode: 0x01 = block height, 0x02 = unix timestamp.
        """
        from ..transaction.tx import Transaction, TxIn, TxOut
        try:
            if not from_address or not to_address or not amount:
                return {'error': 'Missing required parameter(s): from_address, to_address, amount, time_mode, lock_time'}
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                return {'error': f'time_mode must be 0x01 (height) or 0x02 (timestamp), got 0x{time_mode:02x}'}
            if lock_time is None or lock_time < 0 or lock_time > MAX_LOCK_TIME:
                return {'error': f'lock_time must be an integer between 0 and {MAX_LOCK_TIME}'}
            if amount <= 0:
                return {'error': 'amount must be positive'}

            dest_script = script_for_address(to_address)
            if not dest_script:
                return {'error': f'Invalid to_address: {to_address}'}

            selected, total_in = self._select_spendable_utxos(from_address, amount)
            if total_in < amount:
                return {'error': f'Insufficient funds: available {total_in} Tenos, need {amount} Tenos'}

            vin = [TxIn(prev_txid=u['txid'], vout=u['vout']) for u in selected]
            vout = [TxOut(value=amount, script_pubkey=dest_script,
                           condition_flag=COND_FLAG_TIMELOCK, time_mode=time_mode, lock_time=lock_time)]
            change = total_in - amount
            if change > DUST_LIMIT:
                change_script = script_for_address(from_address)
                if change_script:
                    vout.append(TxOut(value=change, script_pubkey=change_script))

            tx = Transaction(version=1, vin=vin, vout=vout)
            return {
                'txid': tx.txid(),
                'raw': tx.serialize().hex(),
                'inputs': len(vin),
                'outputs': len(vout),
                'note': 'Transaction is UNSIGNED. Sign before submitting.',
            }
        except Exception as e:
            return {'error': f'createtimelockoutput failed: {e}'}

    def create_hashlock_output(self, from_address: str, to_address: str, amount: int,
                                secret_hash: str) -> Dict[str, Any]:
        """
        Build an UNSIGNED raw transaction with a C2 HASHLOCK output.
        secret_hash is a 64-char hex string = SHA256(preimage).
        """
        from ..transaction.tx import Transaction, TxIn, TxOut
        try:
            if not from_address or not to_address or not amount or not secret_hash:
                return {'error': 'Missing required parameter(s): from_address, to_address, amount, secret_hash'}
            try:
                secret_hash_bytes = bytes.fromhex(secret_hash)
            except ValueError:
                return {'error': 'secret_hash must be a hex string'}
            if len(secret_hash_bytes) != 32:
                return {'error': 'secret_hash must be exactly 32 bytes (SHA256 output)'}
            if amount <= 0:
                return {'error': 'amount must be positive'}

            dest_script = script_for_address(to_address)
            if not dest_script:
                return {'error': f'Invalid to_address: {to_address}'}

            selected, total_in = self._select_spendable_utxos(from_address, amount)
            if total_in < amount:
                return {'error': f'Insufficient funds: available {total_in} Tenos, need {amount} Tenos'}

            vin = [TxIn(prev_txid=u['txid'], vout=u['vout']) for u in selected]
            vout = [TxOut(value=amount, script_pubkey=dest_script,
                           condition_flag=COND_FLAG_HASHLOCK, secret_hash=secret_hash_bytes)]
            change = total_in - amount
            if change > DUST_LIMIT:
                change_script = script_for_address(from_address)
                if change_script:
                    vout.append(TxOut(value=change, script_pubkey=change_script))

            tx = Transaction(version=1, vin=vin, vout=vout)
            return {
                'txid': tx.txid(),
                'raw': tx.serialize().hex(),
                'inputs': len(vin),
                'outputs': len(vout),
                'note': 'Transaction is UNSIGNED. Sign before submitting.',
            }
        except Exception as e:
            return {'error': f'createhashlockoutput failed: {e}'}

    def create_conditional_output(self, from_address: str, to_address: str, amount: int,
                                   time_mode: int, lock_time: int, secret_hash: str) -> Dict[str, Any]:
        """
        Build an UNSIGNED raw transaction with a C3 TIMELOCK+HASHLOCK output.
        Spendable only once BOTH the timelock has matured AND the correct
        preimage of secret_hash is supplied.
        """
        from ..transaction.tx import Transaction, TxIn, TxOut
        try:
            if not from_address or not to_address or not amount or lock_time is None or not secret_hash:
                return {'error': 'Missing required parameter(s): from_address, to_address, amount, time_mode, lock_time, secret_hash'}
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                return {'error': f'time_mode must be 0x01 (height) or 0x02 (timestamp), got 0x{time_mode:02x}'}
            if lock_time < 0 or lock_time > MAX_LOCK_TIME:
                return {'error': f'lock_time must be an integer between 0 and {MAX_LOCK_TIME}'}
            try:
                secret_hash_bytes = bytes.fromhex(secret_hash)
            except ValueError:
                return {'error': 'secret_hash must be a hex string'}
            if len(secret_hash_bytes) != 32:
                return {'error': 'secret_hash must be exactly 32 bytes (SHA256 output)'}
            if amount <= 0:
                return {'error': 'amount must be positive'}

            dest_script = script_for_address(to_address)
            if not dest_script:
                return {'error': f'Invalid to_address: {to_address}'}

            selected, total_in = self._select_spendable_utxos(from_address, amount)
            if total_in < amount:
                return {'error': f'Insufficient funds: available {total_in} Tenos, need {amount} Tenos'}

            vin = [TxIn(prev_txid=u['txid'], vout=u['vout']) for u in selected]
            vout = [TxOut(value=amount, script_pubkey=dest_script,
                           condition_flag=COND_FLAG_TIMELOCK_HASHLOCK,
                           time_mode=time_mode, lock_time=lock_time,
                           secret_hash=secret_hash_bytes)]
            change = total_in - amount
            if change > DUST_LIMIT:
                change_script = script_for_address(from_address)
                if change_script:
                    vout.append(TxOut(value=change, script_pubkey=change_script))

            tx = Transaction(version=1, vin=vin, vout=vout)
            return {
                'txid': tx.txid(),
                'raw': tx.serialize().hex(),
                'inputs': len(vin),
                'outputs': len(vout),
                'note': 'Transaction is UNSIGNED. Sign before submitting.',
            }
        except Exception as e:
            return {'error': f'createconditionaloutput failed: {e}'}

    def create_hashlock_expiry_output(self, from_address: str, to_address: str, refund_address: str,
                                       amount: int, secret_hash: str, time_mode: int,
                                       expiry_time: int) -> Dict[str, Any]:
        """
        Build an UNSIGNED raw transaction with a C4 HASHLOCK + EXPIRY + REFUND output.

        Two owners, two mutually exclusive spend paths:
          REDEEM  to_address     -- before expiry_time (strictly), with the preimage of secret_hash;
          REFUND  refund_address -- from expiry_time on, no preimage.
        time_mode: 0x01 = expiry_time is a block height, 0x02 = a unix timestamp. amount is in Tenos.
        The output is checked against the mempool's output policy (redeem owner P2PKH / P2SH / P2WPKH,
        expiry still ahead of the chain, ...) so the transaction can not be one nothing can ever spend.
        """
        from ..transaction.tx import Transaction, TxIn, TxOut
        from ..blockchain.validation import check_c4_output_policy
        try:
            if (not from_address or not to_address or not refund_address or not amount
                    or expiry_time is None or time_mode is None or not secret_hash):
                return {'error': 'Missing required parameter(s): from_address, to_address, refund_address, '
                                 'amount, secret_hash, time_mode, expiry_time'}
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                return {'error': f'time_mode must be 0x01 (height) or 0x02 (timestamp), got 0x{time_mode:02x}'}
            if expiry_time < 0 or expiry_time > MAX_LOCK_TIME:
                return {'error': f'expiry_time must be an integer between 0 and {MAX_LOCK_TIME}'}
            try:
                secret_hash_bytes = bytes.fromhex(secret_hash)
            except ValueError:
                return {'error': 'secret_hash must be a hex string'}
            if len(secret_hash_bytes) != 32:
                return {'error': 'secret_hash must be exactly 32 bytes (SHA256 output)'}
            if amount <= 0:
                return {'error': 'amount must be positive'}

            redeem_script = script_for_address(to_address)
            if not redeem_script:
                return {'error': f'Invalid to_address: {to_address}'}
            refund_script = script_for_address(refund_address)
            if not refund_script:
                return {'error': f'Invalid refund_address: {refund_address}'}

            c4_out = TxOut(value=amount, script_pubkey=redeem_script,
                           condition_flag=COND_FLAG_HASHLOCK_EXPIRY, time_mode=time_mode,
                           lock_time=expiry_time, secret_hash=secret_hash_bytes,
                           refund_script=refund_script)
            latest = self.blockchain.get_latest_block()
            ok, why = check_c4_output_policy(
                c4_out, self.blockchain.get_height() + 1, int(latest.header.timestamp) if latest else 0)
            if not ok:
                return {'error': why}

            selected, total_in = self._select_spendable_utxos(from_address, amount)
            if total_in < amount:
                return {'error': f'Insufficient funds: available {total_in} Tenos, need {amount} Tenos'}

            vin = [TxIn(prev_txid=u['txid'], vout=u['vout']) for u in selected]
            vout = [c4_out]
            change = total_in - amount
            if change > DUST_LIMIT:
                change_script = script_for_address(from_address)
                if change_script:
                    vout.append(TxOut(value=change, script_pubkey=change_script))

            tx = Transaction(version=1, vin=vin, vout=vout)
            return {
                'txid': tx.txid(),
                'raw': tx.serialize().hex(),
                'inputs': len(vin),
                'outputs': len(vout),
                'note': 'Transaction is UNSIGNED. Sign before submitting.',
            }
        except Exception as e:
            return {'error': f'createhashlockexpiryoutput failed: {e}'}

    def create_full_lock_output(self, from_address: str, to_address: str, refund_address: str,
                                amount: int, secret_hash: str, time_mode: int,
                                lock_time: int, expiry_time: int) -> Dict[str, Any]:
        """
        Build an UNSIGNED raw transaction with a C5 TIMELOCK + HASHLOCK + EXPIRY + REFUND output.

        Two owners, three zones on ONE clock (time_mode governs lock_time AND expiry_time):
          LOCKED  before lock_time                   -- nobody can spend;
          REDEEM  lock_time <= now <= expiry_time    -- to_address, signature + preimage of secret_hash;
          REFUND  now >  expiry_time                 -- refund_address, signature, no preimage.
        time_mode: 0x01 = both instants are block heights, 0x02 = both are unix timestamps.
        lock_time must not be after expiry_time (consensus); expiry_time is the LAST redeem block. amount is in Tenos.
        The output is checked against the mempool's output policy, like createhashlockexpiryoutput.
        """
        from ..transaction.tx import Transaction, TxIn, TxOut
        from ..blockchain.validation import check_c5_output_policy
        try:
            if (not from_address or not to_address or not refund_address or not amount
                    or lock_time is None or expiry_time is None or time_mode is None or not secret_hash):
                return {'error': 'Missing required parameter(s): from_address, to_address, refund_address, '
                                 'amount, secret_hash, time_mode, lock_time, expiry_time'}
            if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                return {'error': f'time_mode must be 0x01 (height) or 0x02 (timestamp), got 0x{time_mode:02x}'}
            for name, value in (('lock_time', lock_time), ('expiry_time', expiry_time)):
                if not isinstance(value, int) or value < 0 or value > MAX_LOCK_TIME:
                    return {'error': f'{name} must be an integer between 0 and {MAX_LOCK_TIME}'}
            if not lock_time <= expiry_time:
                return {'error': f'lock_time ({lock_time}) must not be after expiry_time ({expiry_time}): '
                                 f'otherwise the redeem window is empty'}
            try:
                secret_hash_bytes = bytes.fromhex(secret_hash)
            except ValueError:
                return {'error': 'secret_hash must be a hex string'}
            if len(secret_hash_bytes) != 32:
                return {'error': 'secret_hash must be exactly 32 bytes (SHA256 output)'}
            if amount <= 0:
                return {'error': 'amount must be positive'}

            redeem_script = script_for_address(to_address)
            if not redeem_script:
                return {'error': f'Invalid to_address: {to_address}'}
            refund_script = script_for_address(refund_address)
            if not refund_script:
                return {'error': f'Invalid refund_address: {refund_address}'}

            c5_out = TxOut(value=amount, script_pubkey=redeem_script,
                           condition_flag=COND_FLAG_FULL, time_mode=time_mode,
                           lock_time=lock_time, secret_hash=secret_hash_bytes,
                           refund_script=refund_script, expiry_time=expiry_time)
            latest = self.blockchain.get_latest_block()
            ok, why = check_c5_output_policy(
                c5_out, self.blockchain.get_height() + 1, int(latest.header.timestamp) if latest else 0)
            if not ok:
                return {'error': why}

            selected, total_in = self._select_spendable_utxos(from_address, amount)
            if total_in < amount:
                return {'error': f'Insufficient funds: available {total_in} Tenos, need {amount} Tenos'}

            vin = [TxIn(prev_txid=u['txid'], vout=u['vout']) for u in selected]
            vout = [c5_out]
            change = total_in - amount
            if change > DUST_LIMIT:
                change_script = script_for_address(from_address)
                if change_script:
                    vout.append(TxOut(value=change, script_pubkey=change_script))

            tx = Transaction(version=1, vin=vin, vout=vout)
            return {
                'txid': tx.txid(),
                'raw': tx.serialize().hex(),
                'inputs': len(vin),
                'outputs': len(vout),
                'note': 'Transaction is UNSIGNED. Sign before submitting.',
            }
        except Exception as e:
            return {'error': f'createfulllockoutput failed: {e}'}

    def sign_raw_transaction(self, hex_string: str, signers: Union[str, List[str], None] = None) -> Dict[str, Any]:
        """
        Sign the inputs of a raw transaction with EXPLICIT private keys (WIF or 64 hex digits) and return the
        (partially) signed hex. This node has no wallet, so labels, addresses and "adaptive" are not available
        here: the GUI console intercepts the command first and offers them (it can see the open wallet).
        Previous outputs come from the confirmed UTXO set, then from the mempool. Never broadcasts.
        The result is the schema of wallet/rawsign.sign_raw.
        """
        from ..wallet import rawsign
        from ..wallet.timelock import chain_reference
        plan = None
        try:
            plan = rawsign.plan_from_keys(rawsign.parse_signers(signers))
            lookup = rawsign.make_prevout_lookup(self.blockchain.utxo_set, self.mempool)
            return rawsign.sign_raw(hex_string, plan, lookup, chain_reference(self.blockchain))
        except rawsign.SignerError as e:
            return {'error': str(e)}
        except Exception as e:                      # nothing here can contain a key: they are never put in messages
            return {'error': f'signrawtransaction failed: {e}'}
        finally:
            if plan is not None:
                plan.drop_secrets()
    
    def get_public_key(self, address: str) -> Dict[str, Any]:
        """
        Look up the public key that was REVEALED on-chain for a given
        address, by scanning historical spending transactions.

        This is a lookup + cryptographic-verification RPC, not a registry:
        addresses only reveal their public key the moment a UTXO locked to
        them is SPENT (P2PKH: scriptSig; P2WPKH: witness). Until then, the
        chain only holds hash160(pubkey) inside the locking script, and no
        public key can be recovered.

        Algorithm (strict -- never returns an unverified guess):
          1. Validate the address and determine its expected hash160.
          2. Scan every transaction input on the chain for push items shaped
             like a public key (33B compressed / 65B uncompressed).
          3. For each candidate, compute hash160(candidate) and compare it
             to the address's own hash160 -- NOT to "is this key present in
             some tx involving the address", but to "does this exact key
             hash to this exact address".
          4. Only candidates that pass step 3 are accepted; anything else is
             discarded, however plausible it looked structurally.
          5. If two or more verified-but-DIFFERENT raw public keys are found
             for the same address, this is reported as a conflict instead of
             silently picking one -- because an oracle used to feed TMSG
             encryption must never guess.

        Params:
          address: str -- the address to resolve to a public key

        Returns on success:
          {success, address, public_key, format, source: {txid, input_index, location, height}, verified}
        Returns on failure:
          {success: false, error}
        Returns on conflict:
          {success: false, error, conflicting_keys: [...]}
        """
        try:
            if not address:
                return {'success': False, 'error': 'Missing address'}

            # P2PK: the output IS the public key (pk(<hex>) or a bare key), nothing has to be looked up.
            p2pk_info = validate_address(address)
            if p2pk_info.get('type') == 'p2pk':
                if not p2pk_info.get('isvalid'):
                    return {'success': False, 'error': p2pk_info.get('error', f'Invalid address: {address}')}
                return {
                    'success': True,
                    'address': p2pk_info['address'],
                    'public_key': p2pk_info['pubkey'],
                    'format': 'compressed' if p2pk_info['iscompressed'] else 'uncompressed',
                    'source': {'location': 'address'},
                    'verified': True,
                }

            # Step 1 -- validate and derive the address's own hash160 + type
            expected_hash160: Optional[bytes] = None
            addr_type = None
            version, payload = decode_base58_address(address)
            if version and payload:
                if version == P2PKH_VERSION:
                    expected_hash160, addr_type = payload, 'p2pkh'
                elif version == P2SH_VERSION:
                    # P2SH addresses hash a redeemScript, not a pubkey directly --
                    # a public key can still be revealed inside that redeemScript
                    # when the P2SH UTXO is spent, but we cannot verify via
                    # hash160(pubkey)==payload (that hash is of the redeemScript,
                    # not the key). Handled separately below.
                    addr_type = 'p2sh'
            if expected_hash160 is None and addr_type is None:
                hrp, data = bech32_decode(address)
                if hrp and data:
                    if len(data) == 20:
                        expected_hash160, addr_type = data, 'p2wpkh'
                    elif len(data) == 32:
                        addr_type = 'p2wsh'  # same redeemScript-style caveat as P2SH

            if addr_type is None:
                return {'success': False, 'error': f'Invalid or unsupported address: {address}'}

            if addr_type in ('p2sh', 'p2wsh'):
                return {
                    'success': False,
                    'error': (
                        f'{addr_type.upper()} addresses commit to a script hash, '
                        f'not a public key hash directly -- a revealed public key '
                        f'inside the redeem/witness script cannot be cryptographically '
                        f'tied to this address by hash160 comparison alone. '
                        f'getpublickey currently supports P2PKH and P2WPKH only.'
                    ),
                }

            # Step 2 & 3 -- scan every input on the chain for verified candidates
            verified_matches: List[Dict[str, Any]] = []
            seen_pubkeys = set()

            for height, block in enumerate(self.blockchain.blocks):
                for tx in block.transactions:
                    if tx.is_coinbase():
                        continue
                    for input_index, txin in enumerate(tx.vin):
                        for pubkey_bytes, source in candidate_pubkeys_from_txin(txin):
                            if hash160(pubkey_bytes) != expected_hash160:
                                continue  # structurally plausible, but NOT this address's key
                            if pubkey_bytes not in seen_pubkeys:
                                seen_pubkeys.add(pubkey_bytes)
                                verified_matches.append({
                                    'public_key': pubkey_bytes.hex(),
                                    'format': 'compressed' if len(pubkey_bytes) == 33 else 'uncompressed',
                                    'source': {
                                        'txid': tx.txid(),
                                        'input_index': input_index,
                                        'location': source,
                                        'height': height,
                                    },
                                })

            if not verified_matches:
                return {
                    'success': False,
                    'error': 'No public key found for this address (it has never been used as a spending input).',
                }

            if len(verified_matches) > 1:
                # Extremely unlikely (would require a hash160 collision between
                # two different real public keys), but never silently pick one.
                return {
                    'success': False,
                    'error': (
                        'Multiple DIFFERENT public keys were verified against this '
                        'address. Refusing to guess -- this should be investigated.'
                    ),
                    'conflicting_keys': verified_matches,
                }

            match = verified_matches[0]
            return {
                'success': True,
                'address': address,
                'public_key': match['public_key'],
                'format': match['format'],
                'source': match['source'],
                'verified': True,
            }
        except Exception as e:
            return {'success': False, 'error': f'getpublickey failed: {e}'}

    def scan_hd_account(self, xpub: str, type: str = None, account: Any = 0,
                        gap_limit: Any = DEFAULT_GAP_LIMIT) -> Dict[str, Any]:
        """
        scanhdaccount: watch-only HD account recovery scan.

        Given an account-level xpub, derives the receive (chain=0) and
        change (chain=1) address chains via non-hardened BIP-32 CKDpub and
        reports, for each chain, how far it has actually been used on-chain
        (BIP-44/BIP-84 gap-limit discovery) -- see scanhdaccount-rpc-spec.md.

        Never raises: every failure path returns {'error': ...}, matching
        the convention used by the other create*output commands. In
        particular this must never let a malformed xpub or bad derivation
        propagate as a raw exception to the RPC caller (spec §6).

        Params:
          xpub:      account-level extended PUBLIC key (xprv is rejected)
          type:      p2pkh | p2sh | p2wpkh  (alias: p2wsh-p2wpkh -> p2wpkh)
          account:   account number used only for the reported path (default 0)
          gap_limit: consecutive unused addresses before a chain scan stops
                     (default 20, hard-capped server-side at MAX_GAP_LIMIT)
        """
        try:
            if not xpub:
                return {'error': 'Missing xpub'}

            if not type:
                return {'error': "Missing 'type' (expected one of: p2pkh, p2sh, p2wpkh)"}

            try:
                addr_type = normalize_hd_address_type(type)
            except HDDerivationError as e:
                return {'error': str(e)}

            if account is None:
                account = 0
            try:
                account = int(account)
            except (TypeError, ValueError):
                return {'error': "Invalid 'account': must be an integer"}
            if account < 0:
                return {'error': "Invalid 'account': must be >= 0"}

            # SECURITY (spec §6): cap gap_limit server-side regardless of what
            # the caller requests, since each unit costs one address
            # derivation + one activity lookup + one balance lookup.
            if gap_limit is None:
                gap_limit = DEFAULT_GAP_LIMIT
            try:
                gap_limit = int(gap_limit)
            except (TypeError, ValueError):
                return {'error': "Invalid 'gap_limit': must be an integer"}
            if gap_limit <= 0:
                return {'error': "Invalid 'gap_limit': must be > 0"}
            if gap_limit > MAX_GAP_LIMIT:
                gap_limit = MAX_GAP_LIMIT  # clamp rather than reject, per spec §4

            try:
                account_xpub = ExtendedPublicKey.from_xpub(xpub)
            except HDDerivationError as e:
                return {'error': str(e)}

            purpose = hd_purpose_for_type(addr_type)
            utxo_set = self.blockchain.utxo_set

            def scan_chain(chain_index: int) -> Dict[str, Any]:
                # Non-hardened CKDpub(chain) -> CKDpub(index), per spec §3.
                # Hardened derivation is impossible here by construction
                # (ckd_pub rejects index >= 2^31), which is exactly the
                # "no private key needed" property this endpoint relies on.
                chain_xpub = account_xpub.ckd_pub(chain_index)

                index = 0
                consecutive_unused = 0
                last_active_index = -1
                addresses = []
                # MAX_GAP_LIMIT already bounds the worst case, but also hard-stop
                # at a sane absolute ceiling so a pathological gap_limit can't
                # combine with an unlucky activity pattern to scan forever.
                absolute_cap = MAX_GAP_LIMIT * 10
                while consecutive_unused < gap_limit and index < absolute_cap:
                    child = chain_xpub.ckd_pub(index)
                    address = pubkey_to_address_for_type(child.pubkey, addr_type)

                    is_active = utxo_set.is_address_active(address)
                    balance = utxo_set.get_balance(address)

                    addresses.append({
                        'index': index,
                        'address': address,
                        'active': is_active,
                        'balance': balance,
                    })

                    if is_active:
                        last_active_index = index
                        consecutive_unused = 0  # reset gap counter -- continue past it
                    else:
                        consecutive_unused += 1  # counts toward the gap limit

                    index += 1

                return {
                    'path': f"m/{purpose}'/{COIN_TYPE}'/{account}'/{chain_index}",
                    'last_active_index': last_active_index if last_active_index >= 0 else None,
                    'next_unused_index': last_active_index + 1,
                    'addresses_scanned': index,
                    'addresses': addresses,
                }

            try:
                receive_result = scan_chain(0)
                change_result = scan_chain(1)
            except HDDerivationError as e:
                return {'error': f'Derivation failed: {e}'}

            return {
                'account': account,
                'type': addr_type,
                'receive': receive_result,
                'change': change_result,
            }
        except Exception as e:
            # Defense in depth: even an unexpected internal error must come
            # back as a normal {'error': ...} response, never a raw
            # exception/stack trace to the RPC caller (spec §6).
            return {'error': f'scanhdaccount failed: {e}'}

    # ========================
    # Control RPCs
    # ========================
    
    def stop(self) -> str:
        """Stop the Tencoin node (the normal graceful shutdown, like Ctrl+C or closing the GUI)."""
        from threading import Timer

        if self.shutdown_callback is None:
            raise ValueError("stop is not available here: no node is attached to shut down")

        # A moment's delay so this reply reaches the caller before the RPC server goes down.
        timer = Timer(0.5, self.shutdown_callback)
        timer.daemon = True
        timer.start()
        return "Tencoin node stopping..."
    
    def get_info(self) -> Dict[str, Any]:
        """Returns general information about the node"""
        height = self.blockchain.get_height()
        latest = self.blockchain.get_latest_block()
        
        return {
            'version': NODE_VERSION_INT,
            'protocolversion': PROTOCOL_VERSION,
            'walletversion': None,
            'balance': 0,
            'blocks': height,
            'timeoffset': 0,
            'connections': self.peer_manager.get_connected_count(),
            'proxy': '',
            'difficulty': self.blockchain.difficulty_manager.get_difficulty(),
            'testnet': False,
            'keypoololdest': 0,
            'keypoolsize': 0,
            'unlocked_until': 0,
            'paytxfee': 0,
            'relayfee': MIN_RELAY_FEE / TENOS_PER_TEC,
            'errors': self._warnings(),
        }
    
    def uptime(self) -> int:
        """Returns the node uptime in seconds"""
        return int(self.blockchain.get_uptime())
    
    def help(self, command: str = None) -> str:
        """Returns help for RPC commands (generated from tencoin.rpc_spec)"""
        from .. import rpc_spec
        return rpc_spec.format_help(command)

    # ========================
    # Utility methods
    # ========================
    
    def _get_blockchain_size(self) -> int:
        """Get total blockchain data size on disk"""
        try:
            # the bytes that really hold blocks (what the single-file layout reported as the size of blk00000.dat);
            # preallocated zeros, undo data and the index are not part of it. Details: Blockchain.get_storage_info()
            return int(self.blockchain.store.disk_usage()["block_data_bytes"])
        except Exception:
            return 0
    
    def _get_local_ip(self) -> str:
        """Get local IP address"""
        import socket
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.1)
            try:
                s.connect(('10.254.254.254', 1))
                ip = s.getsockname()[0]
            except Exception:
                ip = '127.0.0.1'
            finally:
                s.close()
            return ip
        except Exception:
            return '127.0.0.1'