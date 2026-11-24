"""
What File > My Secrets shows (no Qt, no files of its own): one row per saved (txid, vout) of the wallet's
.tcs, with a status that is computed live from the chain and the mempool and never stored.

    Pending       the transaction is in the mempool, not in a block yet
    Locked        confirmed, and the output is still unspent
    Spent         confirmed, and the output is gone from the UTXO set (the watcher removes the secret)
    Not on chain  neither in a block nor in the mempool (dropped / replaced): the user may delete it
    Mismatch      the saved secret does not hash to the output's secret_hash (or the output is not a
                  hash lock at all)
"""

from dataclasses import dataclass
from typing import List, Optional

from . import hashlock as hl
from .secret_watcher import (
    output_state, STATE_UNCONFIRMED, STATE_UNSPENT, STATE_SPENT,
)
from ..utils.constants import TENOS_PER_TEC

STATUS_PENDING = "pending"
STATUS_LOCKED = "locked"
STATUS_SPENT = "spent"
STATUS_NOT_ON_CHAIN = "not_on_chain"
STATUS_MISMATCH = "mismatch"

STATUS_TEXT = {
    STATUS_PENDING: "Pending",
    STATUS_LOCKED: "Locked",
    STATUS_SPENT: "Spent",
    STATUS_NOT_ON_CHAIN: "Not on chain",
    STATUS_MISMATCH: "Mismatch",
}

EMPTY_TEXT = ('No saved secrets. Secrets are saved when you send a hash-locked transaction '
              'with "Save Secret" turned on.')


@dataclass(frozen=True)
class SecretRow:
    txid: str
    vout: int
    secret: str
    created_at: int
    value: Optional[int]          # the locked output's value in Teno, when the chain / mempool knows it
    status: str

    @property
    def status_text(self) -> str:
        return STATUS_TEXT[self.status]

    @property
    def amount_text(self) -> str:
        return "" if self.value is None else f"{self.value / TENOS_PER_TEC:.8f}"

    @property
    def outpoint(self) -> str:
        return f"{self.txid}:{self.vout}"


def _matches(secret_text: str, secret_hash) -> bool:
    """True if `secret_text` (ends stripped, UTF-8) hashes to `secret_hash`."""
    try:
        stored = hl.utxo_secret_hash({"secret_hash": secret_hash})
        return hl.preimage_matches(secret_text.strip().encode("utf-8"), stored)
    except Exception:
        return False


def row_status(blockchain, mempool, saved: dict):
    """(status, value) of one saved secret (a row of TcsStore.list_entries())."""
    state, utxo = output_state(blockchain, saved["txid"], saved["vout"])
    if state == STATE_UNSPENT:
        flagged = int(utxo.get("condition_flag") or 0) in hl.SECRET_FLAGS
        ok = flagged and _matches(saved["secret"], utxo.get("secret_hash"))
        return (STATUS_LOCKED if ok else STATUS_MISMATCH), int(utxo.get("value") or 0)
    if state == STATE_SPENT:
        return STATUS_SPENT, None
    if state == STATE_UNCONFIRMED:
        tx = None
        try:
            tx = mempool.get_transaction(saved["txid"]) if mempool is not None else None
        except Exception:
            tx = None
        if tx is None:
            return STATUS_NOT_ON_CHAIN, None
        if saved["vout"] >= len(tx.vout):
            return STATUS_MISMATCH, None
        out = tx.vout[saved["vout"]]
        flagged = int(getattr(out, "condition_flag", 0) or 0) in hl.SECRET_FLAGS
        ok = flagged and _matches(saved["secret"], getattr(out, "secret_hash", None))
        return (STATUS_PENDING if ok else STATUS_MISMATCH), int(out.value)
    return STATUS_MISMATCH, None                      # confirmed, but the transaction has no such output


def build_rows(saved_rows: List[dict], blockchain, mempool) -> List[SecretRow]:
    """One SecretRow per saved secret, in the order given (TcsStore.list_entries(): newest first)."""
    rows = []
    for saved in saved_rows:
        status, value = row_status(blockchain, mempool, saved)
        rows.append(SecretRow(saved["txid"], saved["vout"], saved["secret"], saved["created_at"], value, status))
    return rows
