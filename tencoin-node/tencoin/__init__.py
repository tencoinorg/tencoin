"""
Tencoin Core - A full node implementation for Tencoin cryptocurrency
"""

from .release import VERSION as __version__
__author__ = "Tencoin Development Team"
__license__ = "MIT"

# Heavy node classes are imported lazily (PEP 562) so that light entry points
# such as ``tencoin-cli`` do not load the blockchain, p2p and crypto stacks.
_LAZY = {
    "NodeController": ".node.node_controller",
    "ConfigManager": ".node.config",
    "Blockchain": ".blockchain.blockchain",
    "Mempool": ".mempool.mempool",
    "PeerManager": ".p2p.peer_manager",
    "P2PNode": ".p2p.p2p_node",
    "RPCServer": ".rpc.server",
}

__all__ = list(_LAZY)


def __getattr__(name):
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(target, __name__), name)
    globals()[name] = value
    return value
