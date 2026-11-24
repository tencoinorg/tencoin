"""
Node Controller - coordinates all node components
Main entry point for running the Tencoin node
"""

import os
import threading
import time
import signal
import sys
from pathlib import Path
from typing import Optional, Dict, Any, List, Callable

from ..blockchain.blockchain import Blockchain
from ..blockchain.difficulty import DifficultyManager
from ..mempool.mempool import Mempool
from ..utxo.utxo_set import UTXOSet
from ..p2p.peer_manager import PeerManager
from ..p2p.p2p_node import P2PNode
from ..rpc.server import RPCServer
from ..utils.constants import DEFAULT_P2P_PORT, DEFAULT_RPC_PORT, NODE_VERSION
from .config import ConfigManager
from .logger import setup_logger, get_logger, LoggerMixin, log_startup_banner
from ..utils.console import is_gui_mode
from ..utils.paths import ensure_data_layout
from ..utils.startup import notify


class NodeController(LoggerMixin):
    """
    Main node controller that manages all components
    Coordinates blockchain, mempool, P2P, and RPC
    """
    
    def __init__(self, data_dir: Optional[Path] = None, config: Optional[ConfigManager] = None,
                 progress=None):
        """
        Initialize node controller
        
        Args:
            data_dir: Data directory path (creates if doesn't exist)
            config: Configuration manager (creates new if not provided)
            progress: optional progress(message, percent) callback told what start-up is doing
                      (see utils/startup.py); used only while this constructor runs
        """
        self._startup_progress = progress
        self.data_dir = ensure_data_layout(
            Path(data_dir) if data_dir else Path("data"),
            create_config=(config is None),
        )
        
        # Load configuration
        self.config = config or ConfigManager(self.data_dir)
        configured = Path(self.config.get("data_dir", self.data_dir))
        self.data_dir = ensure_data_layout(configured, create_config=False)
        self.config.data_dir = self.data_dir
        self.config.config_file = self.data_dir / "tencoin.conf"
        self.config.json_config_file = self.data_dir / "config.json"
        
        # Setup logging (file always; console only when not GUI)
        log_level = self.config.get('log_level', 'INFO')
        log_file = self.data_dir / self.config.get('log_file_name', 'tencoin.log')
        gui_mode = is_gui_mode() or self.config.get('gui_enabled', False) and not self.config.get('daemon', False)
        log_file_on = bool(self.config.get('log_file_enabled', True))
        try:
            log_max_bytes = int(float(self.config.get('log_max_mb', 10)) * 1024 * 1024)
            log_backups = int(self.config.get('log_backups', 5))
        except (TypeError, ValueError):
            log_max_bytes, log_backups = 10 * 1024 * 1024, 5
        setup_logger(
            level=log_level,
            log_file=log_file if log_file_on else None,
            console_output=not gui_mode,
            file_level=str(self.config.get('log_file_level', 'DEBUG')),
            max_bytes=log_max_bytes,
            backup_count=log_backups,
        )
        log_startup_banner(
            get_logger(), self.data_dir.absolute(), self.config.config,
            log_file if log_file_on else None,
        )
        
        self.log_info(f"Initializing Tencoin node in {self.data_dir.absolute()}")
        
        # Node state
        self.running = False
        self._shutdown_event = threading.Event()
        self._components = []

        # "Please shut down" requests (RPC stop, Ctrl+C, SIGTERM, closing the GUI) all end up in
        # request_shutdown(); whoever owns the main thread (daemon loop, GUI) then performs the one
        # standard graceful shutdown. Nothing here stops the node by itself.
        self._shutdown_request = threading.Event()
        self._shutdown_listeners = []
        self._shutdown_lock = threading.Lock()
        self._graceful_result = None
        
        # Initialize components
        try:
            self._init_components()
        finally:
            self._startup_progress = None
        
        # Register signal handlers
        self._register_signal_handlers()
    
    def _init_components(self):
        """Initialize all node components"""
        self.log_info("Initializing components...")
        progress = self._startup_progress
        
        # Blockchain (core): block index, chainstate and the blocks themselves (reports its own steps)
        runtime = getattr(self.config, "runtime", None) or {}
        self.blockchain = Blockchain(
            str(self.data_dir),
            reindex=bool(runtime.get("reindex")) or os.environ.get("TENCOIN_REINDEX") == "1",
            reindex_chainstate=bool(runtime.get("reindex_chainstate")) or os.environ.get("TENCOIN_REINDEX_CHAINSTATE") == "1",
            progress=progress,
        )
        for line in self.blockchain.recovery_log:
            self.log_warning(f"Storage recovery: {line}")
        self.log_info(f"Blockchain loaded: height={self.blockchain.get_height()}")
        
        # UTXO Set (accessed via blockchain)
        self.utxo_set = self.blockchain.utxo_set
        
        # Mempool
        notify(progress, "Loading mempool...")
        mempool_db = self.data_dir / "mempool.db"
        self.mempool = Mempool(str(mempool_db))
        stale = self.mempool.revalidate(self.blockchain.utxo_set)
        if stale:
            self.log_warning(f"Mempool: removed {stale} stale transaction(s) whose inputs are no longer unspent")
        self.log_info(f"Mempool loaded: {self.mempool.count()} transactions")
        
        # Peer Manager
        peers_db = self.data_dir / "peers.db"
        p2p_port = self.config.get('p2p_port', DEFAULT_P2P_PORT)
        self.peer_manager = PeerManager(str(peers_db), p2p_port=p2p_port, progress=progress)
        self.log_info(f"Peer manager initialized: {self.peer_manager.get_peer_count()} known peers")
        
        # P2P Node
        notify(progress, "Initializing P2P...")
        self.p2p_node = P2PNode(
            blockchain=self.blockchain,
            mempool=self.mempool,
            peer_manager=self.peer_manager,
            p2p_port=p2p_port,
            config=self.config,
        )
        
        # RPC Server
        notify(progress, "Initializing RPC server...")
        rpc_port = self.config.get('rpc_port', DEFAULT_RPC_PORT)
        rpc_bind = self.config.get('rpc_bind', '127.0.0.1')
        self.rpc_server = RPCServer(
            blockchain=self.blockchain,
            mempool=self.mempool,
            peer_manager=self.peer_manager,
            p2p_node=self.p2p_node,
            config=self.config,
            bind_addr=rpc_bind,
            port=rpc_port
        )
        self.rpc_server.shutdown_callback = self.request_shutdown
        
        # Store components for cleanup
        self._components = [
            self.p2p_node,
            self.rpc_server
        ]

        # Secret watcher: removes a wallet's saved hash-lock secret once its output is spent. It is a
        # convenience of the wallet, so a failure here must never keep the node from running.
        self.secret_watcher = None
        try:
            from ..wallet.secret_watcher import SecretWatcher
            self.secret_watcher = SecretWatcher(self.data_dir, self.blockchain)
            self._components.append(self.secret_watcher)
        except Exception as e:
            self.log_warning(f"Secret watcher not available: {e}")
        
        self.log_info("All components initialized")
    
    def _register_signal_handlers(self):
        """Ctrl+C / SIGTERM / Ctrl+Break only *ask* for a shutdown (like bitcoind): the main thread
        then runs the normal graceful shutdown. They never stop the node or exit the process here."""
        def signal_handler(signum, frame):
            self.log_info(f"Received signal {signum}, shutting down...")
            self.request_shutdown()

        names = ["SIGINT", "SIGTERM"] + (["SIGBREAK"] if sys.platform == "win32" else [])
        for name in names:
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            try:
                signal.signal(sig, signal_handler)
            except (ValueError, OSError):       # not the main thread / not supported here
                pass

    # ========================
    # Shutdown requests
    # ========================

    @property
    def shutdown_requested(self) -> bool:
        return self._shutdown_request.is_set()

    def add_shutdown_listener(self, callback: Callable[[], None]):
        """callback() is called (once, from whatever thread asked) when a shutdown is requested --
        at once if one has already been requested."""
        with self._shutdown_lock:
            already = self._shutdown_request.is_set()
            if not already:
                self._shutdown_listeners.append(callback)
        if already:
            try:
                callback()
            except Exception as e:
                self.log_error(f"Shutdown listener failed: {e}")

    def request_shutdown(self):
        """Ask the node to shut down. Safe from any thread and from a signal handler; repeated
        requests are ignored."""
        with self._shutdown_lock:
            if self._shutdown_request.is_set():
                return
            self._shutdown_request.set()
            listeners, self._shutdown_listeners = self._shutdown_listeners, []
        for callback in listeners:
            try:
                callback()
            except Exception as e:
                self.log_error(f"Shutdown listener failed: {e}")

    def wait_for_shutdown_request(self, timeout: Optional[float] = None) -> bool:
        """Block until a shutdown is requested (True) or the timeout passes (False)."""
        return self._shutdown_request.wait(timeout)
    
    def start(self, progress=None):
        """Start the node and all components (progress: optional start-up callback, see utils/startup.py)"""
        if self.running:
            self.log_warning("Node already running")
            return
        
        self.running = True
        self.log_info("Starting Tencoin node...")
        
        # Start P2P node
        self.log_info("Starting P2P node...")
        notify(progress, "Starting P2P node...")
        self.p2p_node.start()
        
        # Start RPC server
        self.log_info(f"Starting RPC server on {self.config.get('rpc_bind')}:{self.config.get('rpc_port')}...")
        notify(progress, "Starting RPC server...")
        self.rpc_server.start()
        
        # Start the secret watcher (saved hash-lock secrets)
        if self.secret_watcher is not None:
            try:
                self.secret_watcher.start()
            except Exception as e:
                self.log_warning(f"Secret watcher could not start: {e}")

        # Start background maintenance tasks
        self._start_maintenance_threads()
        
        self.log_info("Node started successfully")
    
    def _start_maintenance_threads(self):
        """Start background maintenance threads"""
        # Mempool cleanup thread
        def cleanup_loop():
            while self.running:
                time.sleep(60)  # Every minute
                if self.running:
                    self.mempool._clean_expired()
        
        # Peer maintenance thread
        def peer_maintenance_loop():
            while self.running:
                time.sleep(300)  # Every 5 minutes
                if self.running:
                    self.peer_manager.cleanup_dead_peers()
        
        # Start threads
        threading.Thread(target=cleanup_loop, daemon=True).start()
        threading.Thread(target=peer_maintenance_loop, daemon=True).start()
    
    def stop(self):
        """Stop the node quickly (Ctrl+C / daemon exit)."""
        if not self.running:
            return
        
        self.log_info("Stopping node...")
        self.running = False
        self._shutdown_event.set()
        
        for component in reversed(self._components):
            try:
                component.stop()
            except Exception as e:
                self.log_error(f"Error stopping {component.__class__.__name__}: {e}")
        
        try:
            self.blockchain.close()         # flushes blocks, undo, index and chainstate; marks the shutdown clean
        except Exception:
            pass
        
        self.log_info("Node stopped")

    def shutdown_gracefully(self, progress_callback=None) -> bool:
        """Full graceful shutdown (GUI exit) — checkpoints DBs before close."""
        from .shutdown import GracefulShutdown

        if self._graceful_result is not None:       # already done (e.g. a second request): never twice
            return self._graceful_result

        self.running = False
        self._shutdown_event.set()
        if getattr(self, "secret_watcher", None) is not None:      # before the UTXO set is closed
            try:
                self.secret_watcher.stop()
            except Exception:
                pass
        ok = GracefulShutdown(self).run(progress_callback)

        for component in reversed(self._components):
            try:
                component.stop()
            except Exception:
                pass

        try:
            self.blockchain.close()
        except Exception:
            pass

        self.log_info("Graceful shutdown complete")
        self._graceful_result = ok
        return ok

    def reload_config(self):
        """Reload settings from disk and apply to running components."""
        self.config.load()
        p2p_port = int(self.config.get('p2p_port', DEFAULT_P2P_PORT))
        rpc_port = int(self.config.get('rpc_port', DEFAULT_RPC_PORT))
        rpc_bind = self.config.get('rpc_bind', '127.0.0.1')

        self.peer_manager.p2p_port = p2p_port
        self.p2p_node.p2p_port = p2p_port
        self.rpc_server.port = rpc_port
        self.rpc_server.bind_addr = rpc_bind
        self.log_info(f"Config reloaded: P2P={p2p_port}, RPC={rpc_bind}:{rpc_port}")
    
    def _sync_snapshot(self, height: int):
        """(syncing, best_remote_height) -- shared by get_status() and is_fully_synced()."""
        syncing = getattr(self.p2p_node, 'sync_in_progress', False)
        best_remote = 0
        for peer_key in self.peer_manager.get_connected_peers():
            peer = self.peer_manager.peers.get(peer_key, {})
            best_remote = max(best_remote, peer.get('height', 0))
        if best_remote > height:
            syncing = True
        return syncing, best_remote

    def is_fully_synced(self) -> bool:
        """
        True when the node is connected to at least one peer and is neither
        downloading blocks nor behind the best peer. A time lock (C1) is
        defined against the chain's own height and block time, so it is only
        trustworthy on a node that has caught up. Cheap enough for a GUI timer
        (unlike get_status(), it does not walk the mempool).
        """
        syncing, _ = self._sync_snapshot(self.blockchain.get_height())
        return (not syncing) and self.peer_manager.get_connected_count() > 0

    def get_sync_progress(self) -> Dict[str, Any]:
        """
        Cheap snapshot for the GUI's fast timer (a few times per second): local height, the
        best height reported by connected peers, and the resulting progress in 0..1.
        Progress only reaches 1.0 when the node has really caught up with its best peer.
        """
        height = self.blockchain.get_height()
        syncing, best_remote = self._sync_snapshot(height)
        progress = (height + 1) / (best_remote + 1) if best_remote > height else 1.0
        if syncing:
            progress = min(progress, 0.9999)
        latest = self.blockchain.get_latest_block()
        return {
            'height': height,
            'best_peer_height': best_remote,
            'syncing': syncing,
            'progress': progress,
            'tip_hash': latest.hash() if latest else None,
        }

    def get_status(self) -> Dict[str, Any]:
        """Get current node status"""
        height = self.blockchain.get_height()
        latest_block = self.blockchain.get_latest_block()
        
        # Calculate mempool size
        mempool_txs = self.mempool.get_transactions()
        mempool_size = sum(len(tx.serialize()) for tx in mempool_txs)
        
        rpc_port = self.config.get('rpc_port')
        if self.rpc_server and getattr(self.rpc_server, 'actual_port', None):
            rpc_port = self.rpc_server.actual_port

        syncing, best_remote = self._sync_snapshot(height)

        return {
            'running': self.running,
            'height': height,
            'best_block_hash': latest_block.hash() if latest_block else None,
            'best_block_time': latest_block.header.timestamp if latest_block else 0,
            'difficulty': self.blockchain.difficulty_manager.get_difficulty(),
            'connections': self.peer_manager.get_connected_count(),
            'known_peers': self.peer_manager.get_peer_count(),
            'mempool_count': self.mempool.count(),
            'mempool_size_kb': mempool_size // 1024,
            'uptime': self.blockchain.get_uptime(),
            'p2p_port': self.config.get('p2p_port'),
            'rpc_port': rpc_port,
            'version': NODE_VERSION,
            'syncing': syncing,
            'initialblockdownload': syncing,
            'verificationprogress': 1.0 if not syncing else min(0.99, (height + 1) / max(best_remote + 1, 1)),
        }

    def _get_rpc_methods(self):
        """Shared RPC method handler instance."""
        from ..rpc.commands import RPCMethods
        rpc = RPCMethods(
            blockchain=self.blockchain,
            mempool=self.mempool,
            peer_manager=self.peer_manager,
            p2p_node=self.p2p_node,
            config=self.config,
        )
        rpc.shutdown_callback = self.request_shutdown
        return rpc

    def rpc_call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """
        Make an RPC call (for GUI console).
        Uses the same dispatcher as the HTTP RPC server.
        """
        from ..rpc.dispatcher import execute_rpc

        from ..rpc.dispatcher import UnknownCommand

        params = params or {}
        try:
            return execute_rpc(method, params, self._get_rpc_methods())
        except UnknownCommand as e:
            return {'error': str(e), 'code': -32601}
        except ValueError as e:
            return {'error': str(e), 'code': -32602}
        except Exception as e:
            return {'error': str(e), 'code': -32603}
    
    def request_status(self) -> Dict[str, Any]:
        """Request status update (for GUI polling)"""
        return self.get_status()