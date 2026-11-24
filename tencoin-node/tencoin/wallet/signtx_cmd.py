"""
signrawtransaction in the GUI console: the part that is not Qt (gui/console_widget.py only calls it).

The node's RPC signs with EXPLICIT private keys only (rpc/commands.sign_raw_transaction). The console intercepts the
command first, because it can see the OPEN wallet and so offers more:

    signrawtransaction "<hex>"                       same as adaptive
    signrawtransaction "<hex>" adaptive              every input the wallet owns, with the right key
    signrawtransaction "<hex>" label:savings         only the inputs of the addresses with that label
    signrawtransaction "<hex>" address:<addr>        only the inputs of that wallet address
    signrawtransaction "<hex>" <WIF | 64-hex key>    an explicit key (no wallet needed)
    signrawtransaction "<hex>" '["label:a", "<key>"]'   several signers (adaptive cannot be mixed)

Several passes can be made on the same hex: an input that already carries a correct signature is left alone, so
`label:a` and then `label:b` complete a transaction that two address groups fund. The command never broadcasts.

Private keys on the command line are replaced by ******** in the console echo and in the history
(importprivkey_cmd.mask_secrets).
"""

from typing import Any, Dict, Optional

from . import rawsign
from .timelock import chain_reference

HELP = """signrawtransaction "<hex>" ( signers )

Signs the inputs of a raw transaction and returns the (partially) signed hex. It never broadcasts; use
sendrawtransaction with the result once "complete" is true.

signers (omitted = adaptive; a string or a JSON array in single quotes):
  adaptive          every input that belongs to the OPEN wallet, signed with the key of its address
                    (HD addresses, imported keys, saved hash-lock secrets; cannot be combined with other signers)
  label:<name>      only the inputs of the wallet addresses carrying that label
  address:<addr>    only the inputs of that wallet address
  <private key>     WIF or 64 hex digits (also written privkey:<key>); works without a wallet

An input nobody given can sign is reported ("not_covered": it belongs to a wallet address you did not name;
"not_ours": it belongs to nobody here) and the rest is still signed, so run the command again with more signers.
Inputs that already carry a correct signature stay as they are.

Result: hex, complete, txid, size, total_inputs, signed_inputs, inputs[], errors[], warnings[].
A time lock that has not been reached yet is a warning, not an error: the node will refuse the transaction until then.
Keys typed here are hidden in the console echo and history. Over the node's HTTP RPC (tencoin-cli) only private keys
are accepted, because the node has no wallet.

Examples:
  signrawtransaction "0200..." adaptive
  signrawtransaction "0200..." label:savings
  signrawtransaction "0200..." '["label:a","KwDiBf89..."]'
"""


def run(wallet: Optional[dict], tx_hex: str, signers: Any, blockchain, mempool=None) -> Dict[str, Any]:
    """
    Sign `tx_hex` for the console. `wallet` is the open wallet (None is fine when only explicit keys are given).
    Returns the result dict of rawsign.sign_raw; raises rawsign.SignerError for a bad signers argument or a
    transaction that cannot be decoded. Nothing is logged; the secrets are dropped before returning.
    """
    if blockchain is None:
        raise rawsign.SignerError("signrawtransaction: the node is not running (it needs the chain and the UTXO set).")
    plan = None
    try:
        plan = rawsign.plan_from_wallet(wallet, rawsign.parse_signers(signers))
        lookup = rawsign.make_prevout_lookup(blockchain.utxo_set, mempool)
        return rawsign.sign_raw(tx_hex, plan, lookup, chain_reference(blockchain))
    finally:
        if plan is not None:
            plan.drop_secrets()
