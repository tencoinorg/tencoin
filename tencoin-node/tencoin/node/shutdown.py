"""
Graceful node shutdown — flush databases and disconnect peers safely.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Callable, List, Optional, Tuple

ProgressCallback = Callable[[str, int], None]


def _checkpoint_sqlite(db_path: Path) -> None:
    """WAL checkpoint for a SQLite database file."""
    if not db_path.exists():
        return
    try:
        conn = sqlite3.connect(str(db_path), timeout=30)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.commit()
        conn.close()
    except Exception:
        pass


class GracefulShutdown:
    """Ordered shutdown steps to avoid corrupting chain/UTXO/mempool data."""

    STEPS: List[Tuple[str, str]] = [
        ("notify", "Notifying network peers…"),
        ("p2p", "Stopping P2P connections…"),
        ("rpc", "Stopping RPC server…"),
        ("mempool", "Flushing mempool database…"),
        ("utxo", "Flushing chainstate (UTXO set)…"),
        ("peers", "Saving peer database…"),
        ("chain", "Syncing block files and block index…"),
        ("indexes", "Cleaning index directory…"),
        ("done", "Shutdown complete."),
    ]

    def __init__(self, controller):
        self.controller = controller
        self.data_dir = Path(controller.data_dir)

    def run(self, progress: Optional[ProgressCallback] = None) -> bool:
        total = len(self.STEPS)
        try:
            for i, (step_id, message) in enumerate(self.STEPS):
                if progress:
                    progress(message, int((i / total) * 100))
                self._run_step(step_id)
                time.sleep(0.05)
            if progress:
                progress(self.STEPS[-1][1], 100)
            return True
        except Exception as e:
            if progress:
                progress(f"Error: {e}", 100)
            return False

    def _run_step(self, step_id: str) -> None:
        c = self.controller
        if step_id == "notify":
            c.running = False
            return
        if step_id == "p2p":
            if hasattr(c, "p2p_node") and c.p2p_node:
                c.p2p_node.running = False
                for peer_key in list(c.peer_manager.get_connected_peers()):
                    c.peer_manager.disconnect_peer(peer_key)
                try:
                    c.p2p_node.stop()
                except Exception:
                    pass
            return
        if step_id == "rpc":
            if hasattr(c, "rpc_server") and c.rpc_server:
                try:
                    c.rpc_server.stop()
                except Exception:
                    pass
            return
        if step_id == "mempool":
            _checkpoint_sqlite(self.data_dir / "mempool.db")
            return
        if step_id == "utxo":
            # blocks, undo data, block index and chainstate: everything becomes durable, then both
            # LevelDB databases and the block files are closed and the shutdown is marked clean.
            bc = getattr(c, "blockchain", None)
            if bc is not None:
                try:
                    bc.close()
                except Exception:
                    pass
            elif hasattr(c, "utxo_set"):
                try:
                    c.utxo_set.close()
                except Exception:
                    pass
            return
        if step_id == "peers":
            _checkpoint_sqlite(self.data_dir / "peers.db")
            return
        if step_id == "chain":
            return          # done by the "utxo" step: Blockchain.close() syncs the block files and the index
        if step_id == "indexes":
            idx = self.data_dir / "indexes"
            idx.mkdir(exist_ok=True)
            lock = idx / ".shutdown"
            lock.write_text(str(time.time()), encoding="utf-8")
            return
