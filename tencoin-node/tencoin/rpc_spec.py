"""
RPC method specification: the single source of truth for command names,
parameter names/types/defaults and help text.

Pure standard library on purpose: ``tencoin-cli`` imports this module and must
not pull in the node (blockchain, p2p, crypto...) just to send one request.

Used by:
  * tencoin.cli              - converts command line words to typed JSON values
  * tencoin.rpc.server       - maps positional JSON-RPC params to named params
  * tencoin.rpc.dispatcher   - checks required parameters
  * tencoin.rpc.commands     - ``help`` output
  * tencoin.rpc.command_list - GUI console autocomplete
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

# Parameter types understood by the CLI converter:
#   str     keep the word exactly as typed (hashes, addresses, hex...)
#   int     integer (decimal or 0x..)
#   float   decimal number
#   bool    true/false/1/0
#   json    any JSON value (object / array)
#   verbosity  a level 0..3, or true / false (kept for the older `verbose`: true = 1, false = 0)
#   strlist JSON array of strings, or a single bare string
NO_DEFAULT = object()


class P:
    """One parameter of an RPC method."""

    __slots__ = ("name", "type", "required", "default", "desc", "aliases")

    def __init__(self, name: str, type: str = "str", required: bool = True,
                 default: Any = NO_DEFAULT, desc: str = "", aliases: Tuple[str, ...] = ()):
        self.name = name
        self.type = type
        self.required = required
        self.default = default
        self.desc = desc
        self.aliases = aliases


class M:
    """One RPC method."""

    __slots__ = ("name", "category", "summary", "params", "any_of", "example", "hash_or_height")

    def __init__(self, name: str, category: str, summary: str, params: Optional[List[P]] = None,
                 any_of: Optional[List[Tuple[str, ...]]] = None, example: str = "",
                 hash_or_height: bool = False):
        self.name = name
        self.category = category
        self.summary = summary
        self.params = params or []
        self.any_of = any_of or []          # at least one of these names must be given
        self.example = example
        self.hash_or_height = hash_or_height  # first positional is a block hash OR a height


# Parameter aliases accepted by the dispatcher (kept for backwards compatibility).
_HASH = ("blockhash", "block_hash")
_HEX = ("hexstring", "hex_string", "tx_hex", "rawtx")

_SPECS: List[M] = [
    # ------------------------------------------------------------------ Blockchain
    M("getbestblockhash", "Blockchain", "Returns the hash of the best (tip) block."),
    M("getblock", "Blockchain", "Returns information about a block (by hash or height).",
      [P("hash", "str", False, desc="Block hash (64 hex) or block height. Named alternative: height=N.",
         aliases=_HASH + ("height",)),
       P("verbosity", "verbosity", False, 1,
         "0 = raw hex; 1 = JSON with the txids and conditional_outputs {c1..c5}; "
         "2 = + every transaction decoded (scripts, complete conditions); "
         "3 = + prevout and spend for every input (no state).")],
      any_of=[("hash", "height")], example="getblock 0", hash_or_height=True),
    M("getblockchaininfo", "Blockchain", "Returns the current state of the blockchain."),
    M("getblockcount", "Blockchain", "Returns the height of the most-work chain."),
    M("getblockhash", "Blockchain", "Returns the hash of the block at the given height.",
      [P("height", "int", True, desc="Block height.")], example="getblockhash 100"),
    M("getblockheader", "Blockchain", "Returns the header of a block.",
      [P("hash", "str", True, desc="Block hash.", aliases=_HASH),
       P("verbose", "bool", False, True, "true = JSON object, false = raw hex.")]),
    M("getblockstats", "Blockchain", "Returns per-block statistics (by hash or height).",
      [P("hash", "str", False, desc="Block hash (64 hex) or block height. Named alternative: height=N.",
         aliases=_HASH + ("height",))],
      any_of=[("hash", "height")], example="getblockstats 100", hash_or_height=True),
    M("getchaintips", "Blockchain", "Returns information about all known chain tips."),
    M("getchaintxstats", "Blockchain", "Returns statistics about the total number and rate of transactions.",
      [P("nblocks", "int", False, 100, "Window size in blocks.")]),
    M("getdifficulty", "Blockchain", "Returns the proof-of-work difficulty."),
    M("gettxoutsetinfo", "Blockchain", "Returns statistics about the UTXO set.",
      [P("hash_type", "str", False, "hash_serialized_3", "Only hash_serialized_3 is supported.")]),
    M("verifychain", "Blockchain", "Verifies the blockchain database.",
      [P("checklevel", "int", False, 3, "0-4 (anything else is an error). Level 3+ re-validates blocks in full."),
       P("nblocks", "int", False, 6, "Number of recent blocks to check; 0 = the whole chain."),
       P("verbose", "bool", False, False, "Return the full report. Without it: true on success, or false with the height and reason on failure.")]),

    # ------------------------------------------------------------------ Mempool
    M("getmempool", "Mempool", "Returns all mempool transactions (verbose by default).",
      [P("verbose", "bool", False, True, "true = JSON objects, false = txids only.")]),
    M("getmempoolinfo", "Mempool", "Returns details on the active state of the mempool."),
    M("getrawmempool", "Mempool", "Returns all transaction ids in the mempool.",
      [P("verbose", "bool", False, False, "true = JSON objects, false = txids only.")]),
    M("getrawmempool_hex", "Mempool", "Returns mempool transactions including raw hex.",
      [P("verbose", "bool", False, True)]),
    M("sendrawtransaction", "Mempool", "Submits a raw transaction (hex) to the mempool and relays it.",
      [P("hex", "str", True, desc="The raw transaction, hex-encoded.", aliases=_HEX),
       P("maxfeerate", "float", False, 0.1, "Reject if the fee rate is above this value.")]),
    M("estimatefee", "Mempool",
      "Estimates the fee rate (Teno per byte of the binary serialized transaction) from the most recent blocks "
      "that contain non-coinbase transactions: sum of fees / sum of sizes. Coinbase-only blocks are skipped.",
      [P("nblocks", "int", False, 10,
         "How many recent blocks that contain non-coinbase transactions to average (1-100).")],
      example="estimatefee"),
    M("testmempoolaccept", "Mempool", "Tests whether raw transactions would be accepted by the mempool.",
      [P("rawtxs", "strlist", True, desc="Array of raw transactions (hex).", aliases=("rawtx",))]),

    # ------------------------------------------------------------------ Network
    M("addnode", "Network", "Adds, removes or tries a connection to a node.",
      [P("node", "str", True, desc="host:port"),
       P("command", "str", False, "add", "add | remove | onetry")],
      example="addnode 203.0.113.10:10110 add"),
    M("disconnectnode", "Network", "Disconnects a connected peer.",
      [P("node", "str", True, desc="host:port")]),
    M("getaddednodeinfo", "Network", "Returns information about the added nodes.",
      [P("node", "str", False, desc="Only this node (host:port).")]),
    M("setban", "Network", "Attempts to add or remove an IP address or subnet from the ban list.",
      [P("subnet", "str", True, desc="IP address or subnet (e.g. 203.0.113.9 or 203.0.113.0/24)."),
       P("command", "str", True, desc="add | remove"),
       P("bantime", "int", False, 0, "Seconds to ban (0 = 24 hours); with absolute=true a unix time."),
       P("absolute", "bool", False, False, "bantime is the unix time the ban ends.")],
      example="setban 203.0.113.9 add 3600"),
    M("listbanned", "Network", "Lists all manually or automatically banned addresses and subnets."),
    M("clearbanned", "Network", "Clears all banned addresses and subnets."),
    M("getaddrmaninfo", "Network", "Returns how many addresses the address manager knows (new / tried / total)."),
    M("getnetworkinfo", "Network", "Returns information about the node's network state."),
    M("getpeerinfo", "Network", "Returns data about each connected peer."),

    # ------------------------------------------------------------------ Mining
    M("getblocktemplate", "Mining", "Returns a block template for mining."),
    M("getwork", "Mining", "Returns work for mining."),
    M("submitblock", "Mining", "Submits a new block to the network.",
      [P("hex", "str", True, desc="Serialized block, hex-encoded.", aliases=("hexdata",)),
       P("parameters", "json", False, desc="Optional parameters object.")]),

    # ------------------------------------------------------------------ Address / UTXO
    M("getaddressinfo", "Address", "Returns detailed information about an address.",
      [P("address", "str", True, desc="Tencoin address.")]),
    M("getbalance", "Address", "Returns the confirmed balance of an address (in TEC).",
      [P("address", "str", True, desc="Tencoin address."),
       P("minconf", "int", False, 1)], example="getbalance tc1q..."),
    M("getpublickey", "Address", "Returns the on-chain revealed public key of a P2PKH/P2WPKH address "
      "(for a P2PK key: the key itself).",
      [P("address", "str", True, desc="Tencoin address.")]),
    M("getreceivedbyaddress", "Address", "Returns the total amount received by an address (in TEC).",
      [P("address", "str", True, desc="Tencoin address."),
       P("minconf", "int", False, 1)]),
    M("listunspent", "Address", "Returns unspent transaction outputs of the given addresses.",
      [P("minconf", "int", False, 1),
       P("maxconf", "int", False, 9999999),
       P("addresses", "strlist", False, desc="Array of addresses.")],
      example='listunspent 1 9999999 \'["tc1q..."]\''),
    M("scanhdaccount", "Address", "Watch-only HD account gap-limit scan from an xpub.",
      [P("xpub", "str", True, desc="Account extended public key."),
       P("type", "str", True, desc="p2pkh | p2sh | p2wpkh"),
       P("account", "int", False, 0),
       P("gap_limit", "int", False, 20)]),
    M("validateaddress", "Address", "Returns information about the given address "
      "(a P2PK key as pk(<public_key_hex>) or a bare public key too).",
      [P("address", "str", True, desc="Tencoin address, or pk(<public_key_hex>) / <public_key_hex> for P2PK.")]),
    M("getdescriptorinfo", "Address",
      "Analyses an output descriptor and returns it in canonical form with its checksum "
      "(pk, pkh, wpkh, sh(wpkh), addr, raw).",
      [P("descriptor", "str", True, desc="The descriptor, with or without #checksum.")],
      example='getdescriptorinfo "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)"'),

    # ------------------------------------------------------------------ Transactions
    M("createconditionaloutput", "Transactions", "Builds an unsigned tx with a C3 (timelock + hashlock) output.",
      [P("from_address", "str"), P("to_address", "str"),
       P("amount", "int", True, desc="Amount in Tenos."),
       P("time_mode", "int", True, desc="0x01 = height, 0x02 = timestamp."),
       P("lock_time", "int"), P("secret_hash", "str", True, desc="SHA256(preimage), 64 hex.")]),
    M("createhashlockexpiryoutput", "Transactions",
      "Builds an unsigned tx with a C4 (hashlock + expiry + refund) output: to_address redeems it with the "
      "preimage up to and including expiry_time (the last redeem block), refund_address takes it back from expiry_time + 1 on.",
      [P("from_address", "str"), P("to_address", "str", desc="Redeem owner (needs the preimage, up to and including the expiry)."),
       P("refund_address", "str", desc="Refund owner (no preimage, after the expiry)."),
       P("amount", "int", True, desc="Amount in Tenos."),
       P("secret_hash", "str", True, desc="SHA256(preimage), 64 hex."),
       P("time_mode", "int", True, desc="0x01 = height, 0x02 = timestamp."),
       P("expiry_time", "int", desc="Expiry height or unix timestamp (the LAST block / instant where redeem is valid; refund from expiry + 1).")]),
    M("createfulllockoutput", "Transactions",
      "Builds an unsigned tx with a C5 (timelock + hashlock + expiry + refund) output: to_address redeems it with "
      "the preimage from lock_time up to and including expiry_time, refund_address takes it back from "
      "expiry_time + 1 on; before lock_time nobody can spend it. One time_mode governs both instants.",
      [P("from_address", "str"), P("to_address", "str", desc="Redeem owner (needs the preimage, lock_time <= now <= expiry)."),
       P("refund_address", "str", desc="Refund owner (no preimage, after the expiry)."),
       P("amount", "int", True, desc="Amount in Tenos."),
       P("secret_hash", "str", True, desc="SHA256(preimage), 64 hex."),
       P("time_mode", "int", True, desc="0x01 = height, 0x02 = timestamp (applies to BOTH lock_time and expiry_time)."),
       P("lock_time", "int", desc="START of the redeem window (height or unix timestamp); must be <= expiry_time."),
       P("expiry_time", "int", desc="LAST redeem block / instant, inclusive (height or unix timestamp); refund opens at expiry_time + 1.")]),
    M("createhashlockoutput", "Transactions", "Builds an unsigned tx with a C2 (hashlock) output.",
      [P("from_address", "str"), P("to_address", "str"),
       P("amount", "int", True, desc="Amount in Tenos."),
       P("secret_hash", "str", True, desc="SHA256(preimage), 64 hex.")]),
    M("createrawtransaction", "Transactions", "Creates an unsigned raw transaction.",
      [P("inputs", "json", True, desc='[{"txid":"hex","vout":n},...]'),
       P("outputs", "json", True, desc='{"address":amount_in_TEC,...}')]),
    M("createtimelockoutput", "Transactions", "Builds an unsigned tx with a C1 (timelock) output.",
      [P("from_address", "str"), P("to_address", "str"),
       P("amount", "int", True, desc="Amount in Tenos."),
       P("time_mode", "int", True, desc="0x01 = height, 0x02 = timestamp."),
       P("lock_time", "int")]),
    M("decoderawtransaction", "Transactions", "Decodes a raw transaction (no network access).",
      [P("hex", "str", True, desc="The raw transaction, hex-encoded.", aliases=_HEX),
       P("verbosity", "verbosity", False, 1,
         "1 = default layout; 2 = + decoded scripts and complete conditions. 0 acts like 1; 3 is not available "
         "(it needs the chain).")]),
    M("getrawtransaction", "Transactions", "Returns a raw transaction: hex, or decoded at verbosity 1-3.",
      [P("txid", "str", True),
       P("verbosity", "verbosity", False, 0,
         "0 / false = hex; 1 / true = JSON; 2 = + decoded scripts and complete conditions; "
         "3 = + prevout, spend and the state of every output.", aliases=("verbose",))]),
    M("gettransaction", "Transactions", "Returns a transaction from the chain or mempool (confirmations 0 = in the mempool).",
      [P("txid", "str", True),
       P("verbosity", "verbosity", False, 1,
         "0 = hex; 1 = JSON (default); 2 = + decoded scripts and complete conditions; "
         "3 = + prevout, spend and the state of every output.", aliases=("verbose",))]),
    M("signrawtransaction", "Transactions",
      "Signs the inputs of a raw transaction and returns the (partially) signed hex. "
      "signers: 'adaptive' (GUI console: detect the wallet addresses that own the inputs), "
      "'label:<n>', 'address:<addr>', or private key(s) (WIF / 64 hex). "
      "Never broadcasts; use sendrawtransaction afterwards. Over HTTP a private key travels in cleartext: "
      "use keys only on localhost.",
      [P("hex", "str", True, aliases=_HEX),
       P("signers", "strlist", False, aliases=("privkeys",),
         desc="adaptive | label:<n> | address:<addr> | WIF key(s); a string or a JSON array. "
              "The node RPC takes private keys only; the other forms work in the GUI console.")],
      example='signrawtransaction "<hex>" adaptive'),

    # ------------------------------------------------------------------ Control
    M("getinfo", "Control", "Returns general information about the node."),
    M("help", "Control", "Lists commands, or shows help for one command.",
      [P("command", "str", False, desc="Command name.")], example="help getblock"),
    M("stop", "Control", "Stops the node."),
    M("uptime", "Control", "Returns the node uptime in seconds."),
]

SPECS: Dict[str, M] = {m.name: m for m in _SPECS}
CATEGORIES = ["Blockchain", "Mempool", "Network", "Mining", "Address", "Transactions", "Control"]
COMMAND_NAMES: List[str] = sorted(SPECS)


def get_spec(method: str) -> Optional[M]:
    return SPECS.get((method or "").lower().strip())


# ---------------------------------------------------------------------------
# Value conversion (used by the CLI)
# ---------------------------------------------------------------------------

def _to_int(word: str) -> int:
    try:
        return int(word, 0)           # 10, 0x01
    except ValueError:
        return int(word, 10)          # 010


def convert_value(ptype: str, word: str) -> Any:
    """Convert one command-line word to the JSON value for ``ptype``."""
    import json

    if ptype == "str":
        return word
    if ptype == "int":
        try:
            return _to_int(word)
        except ValueError:
            raise ValueError(f"expected an integer, got '{word}'")
    if ptype == "float":
        try:
            return float(word)
        except ValueError:
            raise ValueError(f"expected a number, got '{word}'")
    if ptype == "bool":
        low = word.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"expected true or false, got '{word}'")
    if ptype == "verbosity":
        low = word.strip().lower()
        if low in ("true", "yes", "on"):
            return True
        if low in ("false", "no", "off"):
            return False
        try:
            return _to_int(word)
        except ValueError:
            raise ValueError(f"expected a level 0-3, or true / false, got '{word}'")
    if ptype == "strlist":
        if word.lstrip().startswith("["):
            value = json.loads(word)
            if not isinstance(value, list):
                raise ValueError("expected a JSON array")
            return value
        return [word]
    if ptype == "json":
        return json.loads(word)
    return word


def convert_arg(method: str, index: int, word: str) -> Any:
    """Typed value of the ``index``-th positional word of ``method`` (0-based).

    Unknown methods: best-effort JSON. Raises ValueError for a word of the wrong type or
    an index past the end of the method's parameters.
    """
    import json

    spec = get_spec(method)
    if spec is None:
        try:
            return json.loads(word)
        except ValueError:
            return word
    if index >= len(spec.params):
        raise ValueError(f"too many arguments for '{spec.name}' (max {len(spec.params)})")
    if index == 0 and spec.hash_or_height and _looks_like_height(word):
        return int(word)
    param = spec.params[index]
    try:
        return convert_value(param.type, word)
    except ValueError as exc:
        raise ValueError(f"argument {index + 1} ({param.name}): {exc}")


def convert_positional(method: str, words: List[str]) -> List[Any]:
    """Typed positional list for ``method``. Unknown methods: best-effort JSON."""
    import json

    spec = get_spec(method)
    if spec is None:
        out: List[Any] = []
        for w in words:
            try:
                out.append(json.loads(w))
            except ValueError:
                out.append(w)
        return out

    if len(words) > len(spec.params):
        raise ValueError(f"too many arguments for '{spec.name}' (max {len(spec.params)})")
    out = []
    for idx, word in enumerate(words):
        param = spec.params[idx]
        if idx == 0 and spec.hash_or_height and _looks_like_height(word):
            out.append(int(word))
            continue
        try:
            out.append(convert_value(param.type, word))
        except ValueError as exc:
            raise ValueError(f"argument {idx + 1} ({param.name}): {exc}")
    return out


def convert_named(method: str, pairs: Dict[str, str]) -> Dict[str, Any]:
    """Typed named params for ``method`` (CLI -named)."""
    import json

    spec = get_spec(method)
    types = {p.name: p.type for p in spec.params} if spec else {}
    out: Dict[str, Any] = {}
    for key, word in pairs.items():
        if key in types:
            try:
                out[key] = convert_value(types[key], word)
            except ValueError as exc:
                raise ValueError(f"{key}: {exc}")
        else:
            try:
                out[key] = json.loads(word)
            except ValueError:
                out[key] = word
    return out


def _looks_like_height(word: Any) -> bool:
    if isinstance(word, int) and not isinstance(word, bool):
        return word >= 0
    return isinstance(word, str) and word.isdigit() and len(word) < 64


# ---------------------------------------------------------------------------
# Server side helpers
# ---------------------------------------------------------------------------

def positional_to_named(method: str, args: List[Any]) -> Dict[str, Any]:
    """Map a JSON-RPC positional param list to the named dict the dispatcher uses."""
    spec = get_spec(method)
    if spec is None:
        return {"param": args[0]} if args else {}
    if len(args) > len(spec.params):
        raise ValueError(f"Too many parameters for '{spec.name}' (max {len(spec.params)})")
    out: Dict[str, Any] = {}
    for idx, value in enumerate(args):
        if value is None:
            continue                       # JSON null = "use the default"
        name = spec.params[idx].name
        if idx == 0 and spec.hash_or_height and _looks_like_height(value):
            name, value = "height", int(value)
        out[name] = value
    return out


def check_params(method: str, params: Dict[str, Any]) -> None:
    """Raise ValueError (with a usage hint) when required parameters are missing."""
    spec = get_spec(method)
    if spec is None:
        return

    def present(p: P) -> bool:
        return any(k in params and params[k] not in (None, "") for k in (p.name,) + p.aliases)

    def given(key: str) -> bool:
        return key in params and params[key] not in (None, "")

    missing = [p.name for p in spec.params if p.required and not present(p)]
    for group in spec.any_of:
        if not any(given(n) or any(given(a) for q in spec.params if q.name == n for a in q.aliases)
                   for n in group):
            missing.append(" or ".join(group))
    if missing:
        raise ValueError(f"Missing required parameter(s): {', '.join(missing)}\n\n{usage_line(spec)}")


# ---------------------------------------------------------------------------
# Help text
# ---------------------------------------------------------------------------

def usage_line(spec: M) -> str:
    """Bitcoin Core style synopsis, e.g.  getblock "hash" ( verbosity )"""
    required, optional = [], []
    in_any_of = {n for g in spec.any_of for n in g}
    for p in spec.params:
        (required if p.required or p.name in in_any_of else optional).append(p)
    parts = [spec.name]
    parts += [f'"{p.name}"' if p.type in ("str",) else p.name for p in required]
    if optional:
        parts.append("( " + " ".join(f'"{p.name}"' if p.type == "str" else p.name for p in optional) + " )")
    return " ".join(parts)


def format_help(command: Optional[str] = None) -> str:
    if command:
        spec = get_spec(command)
        if spec is None:
            raise ValueError(f"help: unknown command: {command}")
        lines = [usage_line(spec), "", spec.summary]
        if spec.params:
            lines += ["", "Arguments:"]
            for i, p in enumerate(spec.params, 1):
                kind = "required" if p.required else "optional"
                dflt = "" if p.default is NO_DEFAULT else f", default={_fmt_default(p.default)}"
                lines.append(f"{i}. {p.name:<12} ({p.type}, {kind}{dflt}) {p.desc}".rstrip())
        if spec.example:
            lines += ["", "Example:", f"  tencoin-cli {spec.example}"]
        return "\n".join(lines)

    lines: List[str] = []
    for cat in CATEGORIES:
        names = sorted(n for n, s in SPECS.items() if s.category == cat)
        if not names:
            continue
        lines.append(f"== {cat} ==")
        lines += [usage_line(SPECS[n]) for n in names]
        lines.append("")
    lines.append('Use "help <command>" for details on one command.')
    return "\n".join(lines)


def _fmt_default(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)
