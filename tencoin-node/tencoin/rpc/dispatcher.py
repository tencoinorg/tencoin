"""
Central RPC command dispatcher used by HTTP server and GUI/console.
"""

from typing import Any, Dict

from ..utils.constants import DEFAULT_GAP_LIMIT
from .. import rpc_spec
from .commands import RPCMethods


class UnknownCommand(ValueError):
    """Method name not known (JSON-RPC -32601). Subclass of ValueError for old callers."""


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _verbosity_param(params: Dict[str, Any], default: int) -> Any:
    """`verbosity` (0-3), or the older `verbose` (true / false), whichever was given."""
    for key in ("verbosity", "verbose"):
        if params.get(key) not in (None, ""):
            return params[key]
    return default


def execute_rpc(method: str, params: Dict[str, Any], rpc: RPCMethods) -> Any:
    """Execute an RPC method by name with parameters."""
    if not method:
        raise ValueError("Missing method name")

    method = method.lower().strip()
    params = params or {}
    if not isinstance(params, dict):
        raise ValueError("params must be an object (named) or an array (positional)")
    if rpc_spec.get_spec(method) is None:
        raise UnknownCommand(f"Unknown command: {method}")
    rpc_spec.check_params(method, params)

    result = _dispatch(method, params, rpc)
    # Some builders report failures as {"error": "..."} return values. Surface them as
    # real RPC errors (like bitcoind) instead of a "successful" result.
    if isinstance(result, dict) and set(result) == {"error"} and isinstance(result["error"], str):
        raise ValueError(result["error"])
    return result


def _dispatch(method: str, params: Dict[str, Any], rpc: RPCMethods) -> Any:

    # Blockchain
    if method == "getblockchaininfo":
        return rpc.get_blockchain_info()
    if method == "getblockcount":
        return rpc.get_block_count()
    if method == "getbestblockhash":
        return rpc.get_best_block_hash()
    if method == "getblock":
        return rpc.get_block(
            block_hash=params.get("hash") or params.get("blockhash") or params.get("block_hash"),
            height=params.get("height"),
            verbosity=params.get("verbosity", 1),
        )
    if method == "getblockhash":
        return rpc.get_block_hash(params.get("height"))
    if method == "getblockheader":
        return rpc.get_block_header(
            params.get("hash") or params.get("blockhash"),
            verbose=_as_bool(params.get("verbose", True)),
        )
    if method == "getdifficulty":
        return rpc.get_difficulty()
    if method == "getblockstats":
        return rpc.get_block_stats(
            block_hash=params.get("hash") or params.get("blockhash"),
            height=params.get("height"),
        )
    if method == "getchaintips":
        return rpc.get_chain_tips()
    if method == "getchaintxstats":
        return rpc.get_chain_tx_stats(params.get("nblocks", 100))
    if method == "gettxoutsetinfo":
        return rpc.get_txoutsetinfo(params.get("hash_type", "hash_serialized_3"))
    if method == "verifychain":
        return rpc.verify_chain(params.get("checklevel", 3), params.get("nblocks", 6), bool(params.get("verbose", False)))

    # Mempool
    if method == "getmempoolinfo":
        return rpc.get_mempool_info()
    if method in ("getrawmempool", "getmempool"):
        return rpc.get_raw_mempool(_as_bool(params.get("verbose", method == "getmempool")))
    if method == "getrawmempool_hex":
        return rpc.get_raw_mempool_hex(_as_bool(params.get("verbose", True)))
    if method == "sendrawtransaction":
        hex_str = (
            params.get("hex")
            or params.get("hex_string")
            or params.get("tx_hex")
            or params.get("rawtx")
        )
        return rpc.send_raw_transaction(hex_str, params.get("maxfeerate", 0.1))
    if method == "estimatefee":
        return rpc.estimate_fee(params.get("nblocks"))
    if method == "testmempoolaccept":
        raw = params.get("rawtxs") or params.get("rawtx") or []
        if isinstance(raw, str):
            raw = [raw]
        return rpc.test_mempool_accept(raw)

    # Network
    if method == "getnetworkinfo":
        return rpc.get_network_info()
    if method == "getpeerinfo":
        return rpc.get_peer_info()
    if method == "addnode":
        return rpc.add_node(params.get("node", ""), params.get("command", "add"))
    if method == "disconnectnode":
        return rpc.disconnect_node(params.get("node", ""))
    if method == "setban":
        return rpc.set_ban(params.get("subnet", ""), params.get("command", ""),
                           params.get("bantime", 0), _as_bool(params.get("absolute", False)))
    if method == "listbanned":
        return rpc.list_banned()
    if method == "clearbanned":
        return rpc.clear_banned()
    if method == "getaddrmaninfo":
        return rpc.get_addrman_info()
    if method == "getaddednodeinfo":
        return rpc.get_added_node_info(params.get("node"))

    # Mining
    if method == "getblocktemplate":
        return rpc.get_block_template()
    if method == "getwork":
        return rpc.get_work()
    if method == "submitblock":
        return rpc.submit_block(params.get("hex") or params.get("hexdata", ""), params.get("parameters"))

    # Wallet / address
    if method == "getbalance":
        return rpc.get_balance(params.get("address"), params.get("minconf", 1))
    if method == "getreceivedbyaddress":
        return rpc.get_received_by_address(params.get("address"), params.get("minconf", 1))
    if method == "listunspent":
        return rpc.list_unspent(
            params.get("minconf", 1),
            params.get("maxconf", 9999999),
            params.get("addresses"),
        )
    if method == "validateaddress":
        return rpc.validate_address(params.get("address", ""))
    if method == "getdescriptorinfo":
        return rpc.get_descriptor_info(params.get("descriptor", ""))
    if method == "getaddressinfo":
        return rpc.get_address_info(params.get("address", ""))
    if method == "getpublickey":
        return rpc.get_public_key(params.get("address", ""))
    if method == "scanhdaccount":
        return rpc.scan_hd_account(
            params.get("xpub"),
            params.get("type"),
            params.get("account", 0),
            params.get("gap_limit", DEFAULT_GAP_LIMIT),
        )

    # Transactions
    if method == "gettransaction":
        return rpc.get_transaction(params.get("txid", ""), _verbosity_param(params, 1))
    if method == "getrawtransaction":
        return rpc.get_raw_transaction(params.get("txid", ""), _verbosity_param(params, 0))
    if method == "decoderawtransaction":
        return rpc.decode_raw_transaction(params.get("hex") or params.get("hexstring", ""),
                                          _verbosity_param(params, 1))
    if method == "createrawtransaction":
        return rpc.create_raw_transaction(params.get("inputs", []), params.get("outputs", {}))
    if method == "createtimelockoutput":
        return rpc.create_timelock_output(
            params.get("from_address"), params.get("to_address"),
            params.get("amount"), params.get("time_mode"), params.get("lock_time"),
        )
    if method == "createhashlockoutput":
        return rpc.create_hashlock_output(
            params.get("from_address"), params.get("to_address"),
            params.get("amount"), params.get("secret_hash"),
        )
    if method == "createconditionaloutput":
        return rpc.create_conditional_output(
            params.get("from_address"), params.get("to_address"), params.get("amount"),
            params.get("time_mode"), params.get("lock_time"), params.get("secret_hash"),
        )
    if method == "createhashlockexpiryoutput":
        return rpc.create_hashlock_expiry_output(
            params.get("from_address"), params.get("to_address"), params.get("refund_address"),
            params.get("amount"), params.get("secret_hash"),
            params.get("time_mode"), params.get("expiry_time"),
        )
    if method == "createfulllockoutput":
        return rpc.create_full_lock_output(
            params.get("from_address"), params.get("to_address"), params.get("refund_address"),
            params.get("amount"), params.get("secret_hash"),
            params.get("time_mode"), params.get("lock_time"), params.get("expiry_time"),
        )
    if method == "signrawtransaction":
        hex_str = (
            params.get("hex")
            or params.get("hexstring")
            or params.get("hex_string")
            or params.get("tx_hex")
            or params.get("rawtx")
            or ""
        )
        return rpc.sign_raw_transaction(hex_str, params.get("signers") or params.get("privkeys"))

    # Control
    if method == "stop":
        return rpc.stop()
    if method == "getinfo":
        return rpc.get_info()
    if method == "uptime":
        return rpc.uptime()
    if method == "help":
        return rpc.help(params.get("command"))

    raise UnknownCommand(f"Unknown command: {method}")