# tencoinlib/rpc/client.py
"""
Synchronous JSON-RPC client for Tencoin nodes.

Protocol (the node's ``rpc/server.py``)
---------------------------------------
* ``POST /`` with a JSON body ``{"jsonrpc": "2.0", "id": n, "method": ..., "params": {...}}``; the node also
  reads ``command`` as an alias of ``method`` and the client sends both, so older nodes keep working.
* The answer is a JSON-RPC 2.0 envelope ``{"jsonrpc": "2.0", "result": ..., "id": n}`` or
  ``{"jsonrpc": "2.0", "error": {"code": c, "message": m}, "id": n}``. ``RPCClient`` hands you the ``result``
  and raises on ``error`` (see the exception map below). Answers without an envelope (older nodes) are still
  understood.
* Authentication (``rpc_auth_type`` on the node): ``token`` (default) - the token travels in the body - or
  ``userpass`` - ``user`` + ``password`` as an HTTP Basic header. The node can also restrict client IPs and
  limit the requests per IP.

Errors
------
    HTTP 403 / code -18         AuthenticationError (IPNotAllowedError, RateLimitError for those two reasons)
    code -32601 / HTTP 404      InvalidMethodError   (the node does not know the command)
    code -32602                 InvalidParamsError   (bad parameter, "Transaction not found", rejected tx ...)
    code -32603                 InternalNodeError
    code -32700 / other         ResponseError        (``.code`` and ``.message`` are set)
    no connection / timeout     ConnectionError / TimeoutError

Units
-----
Every amount the client RETURNS or TAKES is in **Tenos** (int), like everywhere in tencoinlib. The node is
not consistent (``getbalance``, ``listunspent`` ``amount``, ``createrawtransaction`` and the mempool fees use TEC
floats, ``gettransaction`` and the ``create*output`` commands use Tenos); the client converts, see ``units.py``.
``call()`` returns the node's answer untouched.
"""

import base64
import ipaddress
import json
import socket
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from ..constants import DEFAULT_RPC_PORT, DEFAULT_RPC_TOKEN
from .conditional import (
    BlockInfo,
    ChainPosition,
    ConditionalUnspent,
    CreatedOutputTransaction,
    DecodedTransaction,
    HDAccountScan,
    MempoolAcceptResult,
    OutputInfo,
    SignRawTransactionResult,
    parse_block,
    parse_conditional_unspent,
    parse_created_output,
    parse_decoded_transaction,
    parse_hd_scan,
    parse_mempool_accept,
)
from .exceptions import (
    AuthenticationError,
    ConnectionError,
    InternalNodeError,
    InvalidMethodError,
    InvalidParamsError,
    IPNotAllowedError,
    PublicKeyNotFoundError,
    RateLimitError,
    ResponseError,
    RPCError,
    TimeoutError,
)
from .publickey import PublicKeyInfo, parse_get_public_key_response
from .units import tec_to_tenos, tenos_to_tec_float

_ERROR_AUTH = -18


def _is_loopback(host: str) -> bool:
    if host in ("localhost", "ip6-localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class RPCClient:
    """
    Synchronous JSON-RPC client for Tencoin nodes.

    Example:
        >>> client = RPCClient("127.0.0.1", 10111, "your_token")
        >>> client.get_block_count()
        150
        >>> client.get_balance("tc1q...")            # Tenos
        1000000
        >>> client.call("uptime")                    # any command, the node's answer untouched
        42.7

        >>> RPCClient(user="rpcuser", password="secret")      # rpc_auth_type = userpass
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = DEFAULT_RPC_PORT,
        token: str = DEFAULT_RPC_TOKEN,
        timeout: int = 30,
        use_ssl: bool = False,
        *,
        user: Optional[str] = None,
        password: Optional[str] = None,
        connect: bool = True,
    ):
        """
        Args:
            host:     Node hostname or IP.
            port:     RPC port (default 10111; the node moves to the next free port when it is taken).
            token:    RPC token (``rpc_auth_type = token``).
            timeout:  Request timeout in seconds.
            use_ssl:  Use HTTPS instead of HTTP.
            user, password: Credentials for ``rpc_auth_type = userpass`` (sent as an HTTP Basic header).
            connect:  Check the connection once (a ``getblockcount``) when the client is created;
                      pass False to skip it.

        Raises:
            ConnectionError: ``connect=True`` and the node cannot be reached.
        """
        self.host = host
        self.port = port
        self.token = token
        self.user = user
        self.password = password
        self.timeout = timeout
        self.use_ssl = use_ssl
        self._next_id = 0

        protocol = "https" if use_ssl else "http"
        self.url = f"{protocol}://{host}:{port}/"

        if connect:
            self._test_connection()

    # ------------------------------------------------------------------
    # Transport
    # ------------------------------------------------------------------

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json", "User-Agent": "tencoinlib"}
        if self.user is not None:
            raw = f"{self.user}:{self.password or ''}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        return headers

    def _payload(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        self._next_id += 1
        payload: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": method,
            "command": method,            # alias, read by older nodes
            "params": params,
        }
        if self.user is None:
            payload["token"] = self.token
        elif self.token:
            payload["token"] = self.token
        return payload

    @staticmethod
    def _clean(params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Drop None values: an absent parameter means "default" for the node."""
        return {k: v for k, v in (params or {}).items() if v is not None}

    def _error_from_envelope(self, err: Any, method: str, http_status: Optional[int] = None) -> RPCError:
        if isinstance(err, dict):
            code, message = err.get("code"), str(err.get("message", "Unknown error"))
        else:
            code, message = None, str(err)
        if code == _ERROR_AUTH or http_status == 403:
            low = message.lower()
            if "rate limit" in low:
                return RateLimitError(message)
            if "ip" in low and "allow" in low:
                return IPNotAllowedError(message)
            return AuthenticationError(message)
        if code == -32601 or http_status == 404:
            return InvalidMethodError(message if code is not None else f"Method not found: {method}")
        if code == -32602:
            return InvalidParamsError(message, code)
        if code == -32603:
            return InternalNodeError(message, code)
        return ResponseError(f"RPC error: {message}" if code is None else message, code)

    def _make_request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """
        Send one request and return the ``result``.

        Raises:
            AuthenticationError, InvalidMethodError, InvalidParamsError, InternalNodeError, ResponseError,
            ConnectionError, TimeoutError
        """
        payload = self._payload(method, self._clean(params))
        data = json.dumps(payload).encode("utf-8")
        req = Request(self.url, data=data, headers=self._headers(), method="POST")

        try:
            with urlopen(req, timeout=self.timeout) as response:
                body = response.read().decode("utf-8")
        except HTTPError as e:
            # the node puts its JSON-RPC error in the body of 4xx answers
            try:
                parsed = json.loads(e.read().decode("utf-8"))
                err = parsed.get("error") if isinstance(parsed, dict) else None
            except Exception:
                err = None
            if err is not None:
                raise self._error_from_envelope(err, method, e.code)
            if e.code == 403:
                raise AuthenticationError("Access refused (HTTP 403): wrong credentials, IP not allowed or rate limited")
            if e.code == 404:
                raise InvalidMethodError(f"Method not found: {method}")
            raise ConnectionError(f"HTTP error {e.code}: {e.reason}")
        except socket.timeout:
            raise TimeoutError(f"Request timeout after {self.timeout} seconds")
        except URLError as e:
            if isinstance(getattr(e, "reason", None), socket.timeout):
                raise TimeoutError(f"Request timeout after {self.timeout} seconds")
            raise ConnectionError(f"Connection error: {e.reason}")
        except OSError as e:
            raise ConnectionError(f"Connection error: {e}")

        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as e:
            raise ResponseError(f"Invalid JSON response: {e}")

        if isinstance(parsed, dict):
            if "jsonrpc" in parsed or ("result" in parsed and "error" not in parsed):
                if parsed.get("error") is not None:
                    raise self._error_from_envelope(parsed["error"], method)
                return parsed.get("result")
            if "error" in parsed:                      # older node: {"error": "..."}
                raise self._error_from_envelope(parsed["error"], method)
        return parsed

    def call(self, method: str, **params: Any) -> Any:
        """
        Call ANY node command with named parameters and get the answer untouched (units as the node sends them).

            rpc.call("getblockstats", height=100)
            rpc.call("uptime")
        """
        return self._make_request(method, params)

    def _test_connection(self):
        """Test connection to node"""
        try:
            self.get_block_count()
        except AuthenticationError:
            # Authentication failed but connection is OK
            pass
        except Exception as e:
            raise ConnectionError(f"Cannot connect to {self.host}:{self.port}: {e}")

    # ------------------------------------------------------------------
    # Blockchain
    # ------------------------------------------------------------------

    def get_blockchain_info(self) -> Dict[str, Any]:
        """``getblockchaininfo``: chain, blocks (tip height), headers, bestblockhash, difficulty, time, mediantime, chainwork, ..."""
        return self._make_request("getblockchaininfo")

    def get_block_count(self) -> int:
        """``getblockcount``: height of the tip."""
        result = self._make_request("getblockcount")
        return result["height"] if isinstance(result, dict) else result

    def get_best_block_hash(self) -> str:
        """``getbestblockhash``: hash of the tip."""
        result = self._make_request("getbestblockhash")
        return result["hash"] if isinstance(result, dict) else result

    def get_block(self, block_hash: str = None, height: int = None, verbosity: int = 1) -> Union[Dict[str, Any], str]:
        """
        ``getblock`` by hash OR height.

        ``verbosity``: 0 = the raw block as hex (a string), 1 = the block with its txids (default),
        2 = with decoded transactions, 3 = decoded transactions with ``prevout`` / ``spend`` / ``state``.
        At every level the answer carries ``conditional_outputs`` ({c1..c5} counts of the outputs the block creates).
        """
        if block_hash is None and height is None:
            raise ValueError("get_block() needs block_hash or height")
        return self._make_request("getblock", {"hash": block_hash, "height": height, "verbosity": verbosity})

    def get_block_info(self, block_hash: str = None, height: int = None, verbosity: int = 1) -> BlockInfo:
        """``getblock`` as a ``BlockInfo`` (verbosity 1, 2 or 3; ``tx`` holds ``DecodedTransaction`` objects at 2 and 3)."""
        if verbosity == 0:
            raise ValueError("verbosity 0 returns raw hex: use get_block()")
        return parse_block(self.get_block(block_hash, height, verbosity))

    def get_block_hash(self, height: int) -> str:
        """``getblockhash``: the hash of the block at ``height``."""
        return self._make_request("getblockhash", {"height": height})

    def get_block_header(self, block_hash: str, verbose: bool = True) -> Union[Dict[str, Any], str]:
        """``getblockheader``: the decoded header, or its hex with ``verbose=False``."""
        return self._make_request("getblockheader", {"hash": block_hash, "verbose": verbose})

    def get_difficulty(self) -> float:
        """``getdifficulty``: current difficulty."""
        result = self._make_request("getdifficulty")
        return result.get("difficulty", result) if isinstance(result, dict) else result

    def get_block_stats(self, block_hash: str = None, height: int = None) -> Dict[str, Any]:
        """``getblockstats`` by hash OR height."""
        if block_hash is None and height is None:
            raise ValueError("get_block_stats() needs block_hash or height")
        return self._make_request("getblockstats", {"hash": block_hash, "height": height})

    def get_chain_tips(self) -> List[Dict[str, Any]]:
        """``getchaintips``"""
        return self._make_request("getchaintips")

    def get_chain_tx_stats(self, nblocks: int = 100) -> Dict[str, Any]:
        """``getchaintxstats`` over the last ``nblocks`` blocks."""
        return self._make_request("getchaintxstats", {"nblocks": nblocks})

    def get_txout_set_info(self, hash_type: str = "hash_serialized_3") -> Dict[str, Any]:
        """``gettxoutsetinfo``: statistics (and a hash) of the UTXO set."""
        return self._make_request("gettxoutsetinfo", {"hash_type": hash_type})

    def verify_chain(self, checklevel: int = 3, nblocks: int = 6, verbose: bool = False) -> Any:
        """
        ``verifychain``: re-check the last ``nblocks`` blocks (0 = the whole chain) at ``checklevel`` (0-4).
        The node answers ``True`` when the chain is fine, otherwise a dictionary that says where it is not; with
        ``verbose=True`` always a report dictionary.
        """
        return self._make_request("verifychain", {"checklevel": checklevel, "nblocks": nblocks, "verbose": verbose})

    def get_chain_position(self) -> ChainPosition:
        """
        Where the next block is (tip height and the tip block's timestamp), from one ``getblockchaininfo``.

        This is the context conditional outputs are evaluated against: pass ``pos.next_height`` /
        ``pos.block_time`` as ``current_height`` / ``current_time`` to ``spend_conditional`` and to
        ``check_conditional_output_policy``.
        """
        info = self.get_blockchain_info()
        height = info["blocks"]
        block_time = info.get("time")
        if block_time is None:
            block_time = self.get_block(height=height).get("time", 0)
        return ChainPosition(height=int(height), block_time=int(block_time), median_time=info.get("mediantime"))

    # ------------------------------------------------------------------
    # Mempool and broadcasting
    # ------------------------------------------------------------------

    def get_mempool_info(self) -> Dict[str, Any]:
        """``getmempoolinfo``"""
        return self._make_request("getmempoolinfo")

    def get_raw_mempool(self, verbose: bool = False) -> Any:
        """``getrawmempool``: the txids, or with ``verbose=True`` a dictionary of entries."""
        return self._make_request("getrawmempool", {"verbose": verbose})

    def get_mempool(self, verbose: bool = True) -> Any:
        """``getmempool``: like ``getrawmempool`` but verbose by default."""
        return self._make_request("getmempool", {"verbose": verbose})

    def get_raw_mempool_hex(self, verbose: bool = True) -> Any:
        """``getrawmempool_hex``: the mempool with the raw hex of every transaction."""
        return self._make_request("getrawmempool_hex", {"verbose": verbose})

    def send_raw_transaction(self, tx_hex: str, maxfeerate: float = None) -> str:
        """
        ``sendrawtransaction``: validate, add to the mempool and relay. Returns the txid.

        ``maxfeerate`` is the node's safety limit against absurd fees (the node's default applies when omitted).

        Raises:
            InvalidParamsError: the node rejected the transaction; ``.message`` says why.
        """
        result = self._make_request("sendrawtransaction", {"hex": tx_hex, "maxfeerate": maxfeerate})
        return result["txid"] if isinstance(result, dict) else result

    def test_mempool_accept(self, tx_hex: Union[str, Sequence[str]]) -> Any:
        """
        ``testmempoolaccept``: would the node accept the transaction(s)? Nothing is stored or relayed.

        One hex string -> one dictionary ``{"txid", "allowed", "reject-reason", "fees": {"base": <TEC>}}``.
        A list of hex strings -> the list of those dictionaries (the node answers every transaction on its own).
        ``reject-reason`` is ``None`` when the transaction is valid. Use ``test_mempool_accept_info()`` for a
        typed result with the fee in Tenos.
        """
        single = isinstance(tx_hex, str)
        result = self._make_request("testmempoolaccept", {"rawtxs": [tx_hex] if single else list(tx_hex)})
        if isinstance(result, dict):                  # older node: a single dictionary
            return result if single else [result]
        return result[0] if single else result

    def test_mempool_accept_info(self, tx_hex: str) -> MempoolAcceptResult:
        """
        ``testmempoolaccept`` as a ``MempoolAcceptResult`` (truthy when allowed, ``.reject_reason`` otherwise,
        ``.fee`` in Tenos). The node applies the same rules as ``sendrawtransaction``: inputs, signatures, and
        for conditional outputs the zone / time / preimage rules (C1-C5) and the output policy for new C4/C5 outputs.
        """
        return parse_mempool_accept(self.test_mempool_accept(tx_hex))

    def test_mempool_accept_many(self, tx_hexes: Sequence[str]) -> List[MempoolAcceptResult]:
        """``testmempoolaccept`` for several transactions; one ``MempoolAcceptResult`` each, in order."""
        return [parse_mempool_accept(r) for r in self.test_mempool_accept(list(tx_hexes))]

    def estimate_fee(self, blocks: int = None) -> Dict[str, Any]:
        """
        ``estimatefee``: fee-rate estimate from recent blocks.

        Answer (the node's own units): ``feerate``, ``feerate_per_kb``, ``blocks`` and ``levels``
        (low / normal / high).
        """
        return self._make_request("estimatefee", {"nblocks": blocks})

    # ------------------------------------------------------------------
    # Network
    # ------------------------------------------------------------------

    def get_network_info(self) -> Dict[str, Any]:
        """``getnetworkinfo``"""
        return self._make_request("getnetworkinfo")

    def get_peer_info(self) -> List[Dict[str, Any]]:
        """``getpeerinfo``: one dictionary per connected peer."""
        result = self._make_request("getpeerinfo")
        return result.get("peers", []) if isinstance(result, dict) else result

    def add_node(self, node: str, command: str = "add") -> Any:
        """``addnode``: ``command`` is ``"add"``, ``"remove"`` or ``"onetry"``; ``node`` is ``"host:port"``."""
        return self._make_request("addnode", {"node": node, "command": command})

    def disconnect_node(self, node: str) -> Any:
        """``disconnectnode`` (``"host:port"``)."""
        return self._make_request("disconnectnode", {"node": node})

    def set_ban(self, subnet: str, command: str, bantime: int = 0, absolute: bool = False) -> Any:
        """``setban``: ``command`` is ``"add"`` or ``"remove"``; ``bantime`` in seconds (or a Unix time with ``absolute=True``)."""
        return self._make_request("setban", {"subnet": subnet, "command": command, "bantime": bantime,
                                             "absolute": absolute})

    def list_banned(self) -> List[Dict[str, Any]]:
        """``listbanned``"""
        return self._make_request("listbanned")

    def clear_banned(self) -> Any:
        """``clearbanned``"""
        return self._make_request("clearbanned")

    def get_addrman_info(self) -> Dict[str, Any]:
        """``getaddrmaninfo``: sizes of the address manager's new / tried tables."""
        return self._make_request("getaddrmaninfo")

    def get_added_node_info(self, node: str = None) -> Any:
        """``getaddednodeinfo``: nodes added with ``addnode`` (one ``"host:port"``, or all)."""
        return self._make_request("getaddednodeinfo", {"node": node})

    # ------------------------------------------------------------------
    # Mining
    # ------------------------------------------------------------------

    def get_block_template(self) -> Dict[str, Any]:
        """``getblocktemplate``"""
        return self._make_request("getblocktemplate")

    def get_work(self) -> Dict[str, Any]:
        """``getwork``"""
        return self._make_request("getwork")

    def submit_block(self, block_hex: str, parameters: Any = None) -> Any:
        """``submitblock``: the node answers ``None`` on success, otherwise a reason string."""
        return self._make_request("submitblock", {"hex": block_hex, "parameters": parameters})

    # ------------------------------------------------------------------
    # Addresses and balances
    # ------------------------------------------------------------------

    def get_balance(self, address: str, minconf: int = 1) -> int:
        """
        ``getbalance``: spendable balance of an address, in **Tenos** (the node answers TEC).

        Conditional outputs count only for the owner who can spend them in the next block (see ``list_unspent``).
        """
        result = self._make_request("getbalance", {"address": address, "minconf": minconf})
        if isinstance(result, dict):                  # older node
            return int(result.get("balance", 0))
        return tec_to_tenos(result)

    def get_received_by_address(self, address: str, minconf: int = 1) -> int:
        """``getreceivedbyaddress``: total ever received at ``address`` with ``minconf`` confirmations, in **Tenos**."""
        result = self._make_request("getreceivedbyaddress", {"address": address, "minconf": minconf})
        return tec_to_tenos(result)

    def list_unspent_raw(self, addresses: Union[str, Iterable[str], None] = None, minconf: int = 1,
                         maxconf: int = 9999999) -> List[Dict[str, Any]]:
        """``listunspent``, the node's answer untouched (``amount`` in TEC floats)."""
        if isinstance(addresses, str):
            addresses = [addresses]
        result = self._make_request("listunspent", {
            "minconf": minconf, "maxconf": maxconf,
            "addresses": list(addresses) if addresses is not None else None,
        })
        return result.get("utxos", []) if isinstance(result, dict) else result

    def list_unspent(self, address: Union[str, Iterable[str], None] = None, minconf: int = 1,
                     maxconf: int = 9999999) -> List[Dict[str, Any]]:
        """
        ``listunspent``: unspent outputs of one address or of several (a list).

        Every entry is the node's dictionary with ``amount`` converted to **Tenos** and a ``value`` key with the
        same number (the name ``TransactionBuilder.add_input`` uses). Other keys as the node sends them:
        ``txid``, ``vout``, ``address``, ``scriptPubKey``, ``confirmations``, ``spendable``, ``solvable``,
        ``safe``; C4/C5 outputs also carry their condition (``lock_type``, ``secret_hash``, ``expiry_*``,
        ``redeem_address``, ``refund_address``, ``active_path``, ``requires_preimage``, ``owner_role``).

        See ``list_unspent_conditional()`` for typed entries, including the C1/C2/C3 outputs this listing shows
        as ordinary ones.
        """
        entries = []
        for e in self.list_unspent_raw(address, minconf, maxconf):
            e = dict(e)
            e["amount"] = tec_to_tenos(e.get("amount", e.get("value", 0)))
            e["value"] = e["amount"]
            entries.append(e)
        return entries

    def list_unspent_conditional(
        self,
        address: Union[str, Iterable[str], None] = None,
        minconf: int = 1,
        only_conditional: bool = True,
        only_spendable: bool = False,
        resolve: bool = True,
        maxconf: int = 9999999,
    ) -> List[ConditionalUnspent]:
        """
        ``listunspent`` as ``ConditionalUnspent`` objects, ready for spending.

        The node's ``listunspent`` describes **C4 and C5** outputs only; a C1, C2 or C3 output looks like an
        ordinary one. With ``resolve=True`` (default) the client therefore fetches the funding transaction
        (``getrawtransaction``, once per txid) and parses the output, which finds every conditional type and gives
        ``to_utxo()`` the exact scripts (also a P2PK refund owner). ``resolve=False`` costs no extra request and
        shows C4/C5 only.

        For C4/C5 the node lists an output under BOTH owners' addresses: ``spendable`` / ``active_path`` are
        relative to the address you ask about (redeem owner: REDEEM zone; refund owner: REFUND zone; nobody while a C5
        output is LOCKED).

        Args:
            address:          an address, a list of addresses, or None for all (the node decides).
            minconf, maxconf: confirmation range.
            only_conditional: keep only conditional outputs (default).
            only_spendable:   keep only outputs ``spendable`` now for the asked address.
            resolve:          look the funding transactions up (see above).
        """
        from ..transaction.core import parse_transaction

        entries = [parse_conditional_unspent(e) for e in self.list_unspent_raw(address, minconf, maxconf)]
        if resolve:
            cache: Dict[str, Any] = {}
            resolved = []
            for u in entries:
                out = None
                try:
                    if u.txid not in cache:
                        cache[u.txid] = parse_transaction(self.get_raw_transaction(u.txid))
                    tx = cache[u.txid]
                    out = tx.vout[u.vout] if u.vout < len(tx.vout) else None
                except (RPCError, ValueError):
                    out = None
                if out is not None and out.condition_flag != 0:
                    from .conditional import Condition
                    cond = u.condition or Condition.from_output(out)
                    u = ConditionalUnspent(
                        txid=u.txid, vout=u.vout, amount=u.amount, script_pubkey=u.script_pubkey,
                        address=u.address, confirmations=u.confirmations, spendable=u.spendable,
                        solvable=u.solvable, safe=u.safe, owner_role=u.owner_role, condition=cond,
                        output=out, height=u.height, raw=u.raw,
                    )
                resolved.append(u)
            entries = resolved
        if only_conditional:
            entries = [u for u in entries if u.is_conditional]
        if only_spendable:
            entries = [u for u in entries if u.spendable]
        return entries

    def validate_address(self, address: str) -> Dict[str, Any]:
        """``validateaddress``: ``isvalid`` and, for a valid address, its scriptPubKey and type."""
        return self._make_request("validateaddress", {"address": address})

    def get_address_info(self, address: str) -> Dict[str, Any]:
        """``getaddressinfo``"""
        return self._make_request("getaddressinfo", {"address": address})

    def get_descriptor_info(self, descriptor: str) -> Dict[str, Any]:
        """``getdescriptorinfo``: analyse an output descriptor."""
        return self._make_request("getdescriptorinfo", {"descriptor": descriptor})

    def scan_hd_account(self, xpub: str, type: str = None, account: int = 0,
                        gap_limit: int = None) -> HDAccountScan:
        """
        ``scanhdaccount``: find the used addresses of a watch-only account (BIP-44 / BIP-84 xpub) with the usual gap
        limit. ``receive`` is chain 0, ``change`` chain 1; each chain lists the scanned addresses with their balance
        (Tenos) and ``next_unused_index``. The node never sees private keys.
        """
        return parse_hd_scan(self._make_request("scanhdaccount", {
            "xpub": xpub, "type": type, "account": account, "gap_limit": gap_limit}))

    def get_public_key(self, address: str) -> PublicKeyInfo:
        """
        ``getpublickey``: the public key behind an address, found on-chain (it appears the first time the address
        spends). The returned key is verified against the address before it is returned.

        Raises:
            PublicKeyNotFoundError: the address has never spent (no key on-chain yet) or is unknown.
            PublicKeyVerificationError: the node's key does not match the address.
        """
        try:
            result = self._make_request("getpublickey", {"address": address})
        except InvalidParamsError as e:
            raise PublicKeyNotFoundError(str(e))
        return parse_get_public_key_response(address, result)

    # ------------------------------------------------------------------
    # Transactions
    # ------------------------------------------------------------------

    def get_transaction(self, txid: str, verbosity: int = 1) -> Union[Dict[str, Any], str]:
        """
        ``gettransaction``: a transaction of the chain or the mempool.

        ``verbosity``: 0 = raw hex (a string), 1 = decoded (default), 2 = + decoded scripts (``asm``, ``type``)
        and the rules of every conditional output, 3 = + ``prevout`` / ``spend`` of every input and the live
        ``state`` of every output. Amounts are Tenos.

        Raises:
            InvalidParamsError: the node does not know the transaction.
        """
        return self._make_request("gettransaction", {"txid": txid, "verbosity": verbosity})

    def get_raw_transaction(self, txid: str, verbosity: int = 0) -> Union[str, Dict[str, Any]]:
        """
        ``getrawtransaction``: the raw hex (default, ``verbosity=0``) or the decoded transaction (1, 2, 3 as in
        ``get_transaction``).
        """
        return self._make_request("getrawtransaction", {"txid": txid, "verbosity": verbosity})

    def decode_raw_transaction(self, tx_hex: str, verbosity: int = 1) -> Dict[str, Any]:
        """``decoderawtransaction``: decode a hex transaction (verbosity 1, 2 or 3 as in ``get_transaction``)."""
        return self._make_request("decoderawtransaction", {"hex": tx_hex, "verbosity": verbosity})

    def get_transaction_info(self, txid: str, verbosity: int = 3) -> DecodedTransaction:
        """
        ``gettransaction`` as a ``DecodedTransaction``. Verbosity 3 by default: every conditional output has its
        ``condition`` and live ``state``, every input its ``prevout`` and ``spend``, and ``revealed_secrets`` lists
        the secrets the transaction reveals.
        """
        return parse_decoded_transaction(self.get_transaction(txid, verbosity))

    def get_raw_transaction_info(self, txid: str, verbosity: int = 3) -> DecodedTransaction:
        """``getrawtransaction`` as a ``DecodedTransaction`` (verbosity 1, 2 or 3)."""
        return parse_decoded_transaction(self.get_raw_transaction(txid, verbosity))

    def decode_raw_transaction_info(self, tx_hex: str, verbosity: int = 2) -> DecodedTransaction:
        """``decoderawtransaction`` as a ``DecodedTransaction`` (verbosity 2 by default)."""
        return parse_decoded_transaction(self.decode_raw_transaction(tx_hex, verbosity))

    def get_conditional_outputs(self, txid: str, verbosity: int = 3) -> List[OutputInfo]:
        """The conditional (C1..C5) outputs of a transaction, with their conditions and live state."""
        return self.get_transaction_info(txid, verbosity).conditional_outputs

    def get_revealed_secrets(self, txid: str) -> List[str]:
        """
        The secrets a transaction reveals (inputs spending a C2, C3 or a C4/C5 redeem). This is how the second party
        of a swap learns the secret.
        """
        return self.get_transaction_info(txid, 3).revealed_secrets

    def create_raw_transaction(self, inputs: List[Dict[str, Any]], outputs: Dict[str, int]) -> str:
        """
        ``createrawtransaction``: an UNSIGNED standard transaction.

        Args:
            inputs:  ``[{"txid": "...", "vout": 0}, ...]``
            outputs: ``{"address": amount_in_tenos, ...}``  (the client converts to the TEC floats the node expects,
                     exactly, so that no Teno is lost to the node's float truncation)

        Returns:
            The raw transaction hex.
        """
        node_outputs = {addr: tenos_to_tec_float(int(tenos)) for addr, tenos in outputs.items()}
        result = self._make_request("createrawtransaction", {"inputs": inputs, "outputs": node_outputs})
        return result.get("hex", result.get("raw", "")) if isinstance(result, dict) else result

    # --- unsigned transactions with a conditional output 0 ---

    def create_timelock_output(self, from_address: str, to_address: str, amount: int, time_mode: int,
                               lock_time: int) -> CreatedOutputTransaction:
        """
        ``createtimelockoutput``: an UNSIGNED transaction paying ``amount`` Tenos to ``to_address`` behind a C1
        TIMELOCK (output 0), funded by the standard UTXOs of ``from_address`` (change goes back to it).

        ``time_mode`` is 1 (block height) or 2 (Unix timestamp).
        """
        return parse_created_output(self._make_request("createtimelockoutput", {
            "from_address": from_address, "to_address": to_address, "amount": amount,
            "time_mode": time_mode, "lock_time": lock_time}))

    def create_hashlock_output(self, from_address: str, to_address: str, amount: int,
                               secret_hash: str) -> CreatedOutputTransaction:
        """
        ``createhashlockoutput``: C2 HASHLOCK at output 0. ``secret_hash`` is the hex SHA-256 of the preimage
        (64 characters; ``hash_preimage(secret).hex()``).
        """
        return parse_created_output(self._make_request("createhashlockoutput", {
            "from_address": from_address, "to_address": to_address, "amount": amount,
            "secret_hash": secret_hash}))

    def create_conditional_output(self, from_address: str, to_address: str, amount: int, time_mode: int,
                                  lock_time: int, secret_hash: str) -> CreatedOutputTransaction:
        """``createconditionaloutput``: C3 TIMELOCK + HASHLOCK at output 0."""
        return parse_created_output(self._make_request("createconditionaloutput", {
            "from_address": from_address, "to_address": to_address, "amount": amount,
            "time_mode": time_mode, "lock_time": lock_time, "secret_hash": secret_hash}))

    def create_hashlock_expiry_output(self, from_address: str, to_address: str, refund_address: str,
                                      amount: int, secret_hash: str, time_mode: int,
                                      expiry_time: int) -> CreatedOutputTransaction:
        """
        ``createhashlockexpiryoutput``: C4 HASHLOCK + EXPIRY + REFUND at output 0. ``to_address`` is the REDEEM owner,
        ``refund_address`` the REFUND owner, ``expiry_time`` the last redeem block (or timestamp).
        """
        return parse_created_output(self._make_request("createhashlockexpiryoutput", {
            "from_address": from_address, "to_address": to_address, "refund_address": refund_address,
            "amount": amount, "secret_hash": secret_hash, "time_mode": time_mode, "expiry_time": expiry_time}))

    def create_full_lock_output(self, from_address: str, to_address: str, refund_address: str, amount: int,
                                secret_hash: str, time_mode: int, lock_time: int,
                                expiry_time: int) -> CreatedOutputTransaction:
        """
        ``createfulllockoutput``: C5 TIMELOCK + HASHLOCK + EXPIRY + REFUND at output 0 (LOCKED until ``lock_time``,
        REDEEM until ``expiry_time``, then REFUND). One ``time_mode`` for both times.
        """
        return parse_created_output(self._make_request("createfulllockoutput", {
            "from_address": from_address, "to_address": to_address, "refund_address": refund_address,
            "amount": amount, "secret_hash": secret_hash, "time_mode": time_mode, "lock_time": lock_time,
            "expiry_time": expiry_time}))

    def sign_raw_transaction(self, tx_hex: str, signers: Union[str, Sequence[str]],
                             allow_insecure: bool = False) -> SignRawTransactionResult:
        """
        ``signrawtransaction``: the node signs ``tx_hex`` with the private keys you give it (WIF or hex).

        **The keys are sent to the node.** Over plain HTTP to a remote host that would expose them, so the call is
        refused unless the node is on this machine, the connection uses TLS (``use_ssl=True``), or you pass
        ``allow_insecure=True``. Prefer signing locally (``TransactionSigner``, ``sign_conditional_input``,
        ``Wallet``): the keys never leave your process.

        Returns:
            ``SignRawTransactionResult`` (``.hex``, ``.complete``, ``.errors``, ``.raw``).
        """
        if not (allow_insecure or self.use_ssl or _is_loopback(self.host)):
            raise ValueError(
                "sign_raw_transaction() sends private keys to the node: refused over plain HTTP to a remote host. "
                "Sign locally, use use_ssl=True, or pass allow_insecure=True."
            )
        keys = [signers] if isinstance(signers, str) else list(signers)
        return SignRawTransactionResult(raw=self._make_request(
            "signrawtransaction", {"hex": tx_hex, "signers": keys}))

    # ------------------------------------------------------------------
    # Conditional outputs: checks you can run before you broadcast
    # ------------------------------------------------------------------

    def check_output_policy(self, tx_or_hex) -> List[tuple]:
        """
        Run the node's mempool OUTPUT policy for new C4/C5 outputs on a transaction before you broadcast it (see
        ``check_conditional_output_policy``): unsupported owner scripts, an expiry already in the past, a timestamp
        typed into a height field ...

        Args:
            tx_or_hex: a ``Transaction`` or raw hex.

        Returns:
            One ``(output_index, ok, reason)`` tuple for every C4/C5 output.
        """
        from ..transaction.conditional import check_conditional_output_policy
        from ..transaction.core import parse_transaction

        tx = parse_transaction(tx_or_hex) if isinstance(tx_or_hex, str) else tx_or_hex
        pos = self.get_chain_position()
        results = []
        for n, out in enumerate(tx.vout):
            if out.condition_flag in (0xC4, 0xC5):
                ok, why = check_conditional_output_policy(out, pos.next_height, pos.block_time)
                results.append((n, ok, why))
        return results

    # ------------------------------------------------------------------
    # Control
    # ------------------------------------------------------------------

    def decode_script(self, script_hex: str, scriptsig: str = None) -> Dict[str, Any]:
        """
        Decode a script. The node has no ``decodescript`` command any more: this runs
        ``tencoinlib.transaction.decode.describe_script`` locally and returns ``{asm, hex, type, address?}``.
        (``scriptsig`` is accepted for compatibility and decoded to ``scriptsig_asm`` when given.)
        """
        from ..transaction.decode import describe_script, script_to_asm

        info = describe_script(bytes.fromhex(script_hex))
        if scriptsig:
            info["scriptsig_asm"] = script_to_asm(bytes.fromhex(scriptsig))
        return info

    def get_info(self) -> Dict[str, Any]:
        """``getinfo``: version, blocks, connections, difficulty, ..."""
        return self._make_request("getinfo")

    def uptime(self) -> float:
        """``uptime``: seconds since the node started."""
        return self._make_request("uptime")

    def help(self, command: str = None) -> Any:
        """``help``: the command list, or the usage of one command."""
        return self._make_request("help", {"command": command})

    def get_commands(self) -> List[str]:
        """
        The command names the node announces. ``help`` answers with text; the names are the first word of every
        line that starts with a lower-case command name (a ``{"commands": [...]}`` object or a list, as older
        nodes send, is understood too).
        """
        import re

        result = self.help()
        if isinstance(result, dict):
            return list(result.get("commands", []))
        if isinstance(result, list):
            return [c if isinstance(c, str) else c.get("name", "") for c in result]
        names = []
        for line in str(result).splitlines():
            m = re.match(r"^([a-z][a-z0-9_]*)\b", line)
            if m and m.group(1) not in names:
                names.append(m.group(1))
        return names

    def stop(self) -> Any:
        """``stop``: shut the node down."""
        return self._make_request("stop")
