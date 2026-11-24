# Chain spending in Tencoin

*Parent -> child -> grandchild ...: spending an output that is not confirmed yet.*

This document describes what the node does, where each rule lives, which rules are **consensus** and which are only
**mempool policy**, and -- in the section [Protocol change notice](#protocol-change-notice) -- the one change that
affects the network rules.

Run the tests with `python scripts/test_chain_spending.py` (55 tests: consensus, mempool, dependencies, limits, block
assembly, reorg, RPC, orphans, compatibility) and `python scripts/test_units.py`.

---

## 1. Consensus (block validation) -- `blockchain/validation.py`

> A transaction may spend an output of another transaction **of the same block** only if that transaction comes
> **earlier** in the block.

Example block: `1 = A->B`, `4 = B->C`, `13 = C->D` is valid; putting `C->D` in front of `B->C` is not.

* A child is judged with the output of its parent exactly like a confirmed coin (`utxo_from_output`): **signature,
  amounts, time locks (C1/C3), hash lock / preimage (C2/C3), C4 and C5 paths and windows**. All of them are evaluated at
  the height and time of **the block that holds both transactions**.
* A transaction that comes later, or the transaction itself, never counts as a parent
  (`"... a parent must come before its child"`). The coinbase of the same block can never be spent.
* A coin created and spent inside one block is never in the UTXO set (`_apply_block` already handles this in order;
  `disconnect` undoes it in reverse order).
* There is **no chain-length limit** in consensus. A block may hold a chain of any length.

The rule applies from block height `constants.PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT` (default `0`). Below that
height the old, looser lookup is used unchanged. See the protocol notice.

## 2. Mempool -- `mempool/mempool.py`

`add_transaction()` accepts a child whose parent is in the mempool, and only when every rule holds. Parent outputs
are **not trusted**: `_input_utxo()` turns the parent's output into the same UTXO-style record a confirmed coin has,
and the same code path then checks coinbase maturity, time locks, preimage, the C4/C5 path **and its window (as a
candidate for the next block)**, the signature, the amount (fee = inputs - outputs, with the unconfirmed output as
input), the vout index, and double spends (first seen wins, also for outputs of mempool parents).

`check_transaction()` runs the very same rules without adding anything (used by `testmempoolaccept`).

**Policy limits (not consensus):** `MAX_MEMPOOL_ANCESTORS = 25` and `MAX_MEMPOOL_DESCENDANTS = 25` (both count the
transaction itself, like Bitcoin Core). They keep the dependency graph cheap to maintain. A block may exceed them.

**Acceptance is not a promise.** A transaction that is valid now can become invalid later (a C4 redeem window
closes, a chain reorganizes, a parent disappears). So the rules are applied again at every later step:
after each block (`remove_for_block` -> `revalidate`, `revalidate_c4`), after a rollback
(`_revalidate_after_rollback`), when a template is built (`get_block_candidates`), and by the block validator.

## 3. A parent leaves -> its descendants leave

| How the parent leaves | What happens to its descendants |
|---|---|
| expires (`MEMPOOL_EXPIRY_SECONDS`) | removed with it (`_clean_expired` -> `remove_with_descendants`); counted as expired |
| a block confirms a **conflicting** transaction | removed (`remove_for_block`: conflicts + descendants) |
| a block confirms the parent itself | **stay** -- their input is now a confirmed coin |
| an input of the parent is gone / it becomes invalid | removed (`revalidate` removes with descendants) |
| its C4/C5 window closes | removed with descendants (`revalidate_c4`) |
| removed by `remove_transactions()` | removed with descendants (`remove_transaction()` is the low-level single removal) |
| a rollback makes it invalid | removed (`_revalidate_after_rollback`), descendants follow |
| mempool file loaded after a restart | children of an expired / unreadable row are dropped (`_load_from_disk`) |

## 4. Block assembly -- `Mempool.get_block_candidates()`

1. Spends that no next block can hold (a C4/C5 spend whose window is closed) are left out **together with all
   their descendants** (a child of a left-out parent would spend an output the block does not contain).
2. Every transaction is ranked by the fee rate of its **package**: itself plus the ancestors that are not selected
   yet. A well-paying child pulls a cheap parent in (child-pays-for-parent); a rich parent is not held back by a poor
   child. After a package is chosen, the packages of its descendants are re-ranked (lazy max-heap).
3. A chosen package is appended **parents first** (depth-first post-order = topological order), so the list is
   always a valid block order. A package that does not fit into `limit` is skipped whole, never split.

`getblocktemplate` fills `depends` (1-based positions of the template transactions a transaction spends) and
`coinbasevalue` includes the fees of whole chains. `getrawmempool true` shows `ancestorcount`, `descendantcount`,
`depends`, `spentby`.

## 5. Conditional outputs (C1 - C5)

| Output | Spendable when | Judged |
|---|---|---|
| C1 time lock | height >= lock (or time >= lock) | mempool (against the tip: one block stricter), template, block (at the block's own height/time) |
| C2 hash lock | the preimage matches | mempool, block |
| C3 time + hash | both | mempool, block |
| C4 hash lock + expiry | redeem (owner + preimage) while height <= expiry; refund (refund owner) from expiry + 1 | mempool (as candidate for the next block), after every block, template, block |
| C5 time + hash + expiry | locked below lock; redeem lock..expiry; refund after expiry | same as C4 |

All of it also holds when the output being spent belongs to an unconfirmed parent or to an earlier transaction of
the same block.

## 6. Orphan transactions -- `p2p/orphans.py`, `p2p/p2p_node.py`

A child that arrives before its parent ("Missing UTXO") is **kept**, not rejected, and the sending peer is asked
(`GETDATA`) for the missing parent. When a parent enters the mempool -- from the network, from `sendrawtransaction`, or
through a block -- the orphans waiting for it are tried again (recursively, so a whole chain that arrives in reverse
order is assembled). Orphans go through `add_transaction` like any other transaction.

Bounds: `MAX_ORPHAN_TXS = 100` (oldest evicted), `MAX_ORPHAN_TX_BYTES = 100000`, `ORPHAN_TX_EXPIRY_SECONDS = 1200`,
orphans of a disconnecting peer are dropped, orphans a block confirms or conflicts with are dropped. A spend of an
output whose parent is **confirmed** but whose output is gone is a double spend, not an orphan: it is rejected.

## 7. Reorganization

Disconnected blocks are re-added oldest first through `add_transaction`: every transaction -- parent and child -- is
judged again against the shorter chain (maturity, time locks, C4/C5 windows, signatures, chain limits). Nothing is
re-added merely because it was valid on the old chain; a child whose parent is not re-added is not re-added. When the
new chain confirms a conflicting transaction, parent and descendants leave the mempool (section 3).

## 8. Protocol change notice

Before this change, `validate_transaction` looked for the parent of an in-block spend in the **whole** block, in any
order. A block with a child in front of its parent was therefore accepted -- and `_apply_block`, which works in
block order, then left a coin in the UTXO set that had already been spent (confirmed by
`a_chain_with_a_misordered_block_accepted_under_the_legacy_rule_is_reported_by_the_audit`).

The new rule ("parent before child") is **stricter**, so it is a **protocol change**, not a silent fix:

* it is switched on at `PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT` (`utils/constants.py`); blocks below that height are
  judged exactly as before;
* **forward compatible:** every block the new rule accepts is also accepted by the old rule (tested), and a node of
  this version never builds a block with a child in front of its parent;
* **not backward compatible:** a node without the rule would accept a misordered block that this version refuses.
  Upgrade miners first, and announce the activation height.
* **before release, audit the real chain** (this repository has no chain data, so it could not be done here):

      python scripts/audit_block_order.py <copy of the datadir>

  Exit code 0 = no block breaks the rule, keep the default `0`. Exit code 1 lists the blocks; set the constant above
  the highest one (the script prints the value).

The 25/25 chain limits and the orphan pool are local policy; they change nothing for the network.

## 9. Not included

* The GUI wallet still selects confirmed coins only. Spending the unconfirmed change of your own pending
  transaction from the Send tab is not implemented. Chains are made by signing raw transactions yourself and submitting
  them parent first with `sendrawtransaction` (or as a package to `testmempoolaccept`).
* Replace-by-fee does not exist: the first transaction that spends an outpoint wins.
* The 25/25 limits count transactions, not bytes.

---

## خلاصه (فارسی)

* **اجماع:** در یک بلاک، تراکنش فرزند فقط وقتی معتبر است که والدش **قبل از آن** در همان بلاک آمده باشد؛ همهٔ شرط‌ها
  (امضا، قفل زمانی، preimage، C1 تا C5) با ارتفاع و زمان همان بلاک سنجیده می‌شوند.
* **Mempool:** فرزندِ والدِ موجود در mempool پذیرفته می‌شود، ولی با همهٔ قوانین (امضا، مبلغ، شرط‌ها، پنجرهٔ C4/C5).
  سقف ۲۵ جد و ۲۵ نوه فقط سیاست mempool است، نه اجماع.
* **حذف:** هر راهی که والد را از mempool بردارد (انقضا، تعارض، نامعتبر شدن، بسته شدن پنجرهٔ C4/C5، rollback، بارگذاری مجدد)
  نوادگان را هم حذف می‌کند؛ اگر والد در بلاک بیاید، فرزند می‌ماند.
* **ساخت بلاک:** ترتیب topological (والد قبل از فرزند) + رتبه‌بندی کارمزد بر اساس بستهٔ تراکنش‌ها (CPFP).
* **تراکنش یتیم:** فرزندِ زودرس نگه داشته می‌شود، والد درخواست می‌شود و با رسیدن والد دوباره پردازش می‌شود.
* **تغییر پروتکل:** قانون «والد قبل از فرزند» سخت‌گیرانه‌تر از قبل است و با ارتفاع فعال‌سازی کنترل می‌شود؛
  قبل از انتشار، `scripts/audit_block_order.py` را روی زنجیرهٔ واقعی اجرا کنید.
