# Tencoin Core

**Tencoin Core** is a full-node implementation for the [Tencoin](https://tenoscan.io) network. It validates blocks and transactions, maintains the UTXO set, relays transactions over P2P, and exposes a Bitcoin Core–style JSON-RPC interface. An optional **PyQt5 GUI** (`tencoin-qt`) provides a desktop experience similar to Bitcoin Core.

| Item | Value |
|------|--------|
| Version | see `tencoin/release.py` (single source of truth; it holds the version and the About facts, no release notes) |
| License | MIT |
| Python | 3.9+ |
| Default P2P port | `10110` |
| Default RPC port | `10111` |
| Address HRP | `tc` |

---

## Table of contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [Quick start](#quick-start)
6. [Running the node](#running-the-node)
7. [Data directory](#data-directory)
8. [Configuration](#configuration)
9. [Logging](#logging)
10. [RPC reference](#rpc-reference)
11. [GUI guide](#gui-guide)
12. [Graceful shutdown](#graceful-shutdown)
13. [Scripts](#scripts)
14. [Testing](#testing)
15. [Building with PyInstaller](#building-with-pyinstaller)
16. [Project layout](#project-layout)
17. [Troubleshooting](#troubleshooting)

---

## Features

- Full blockchain validation (PoW, merkle root, coinbase rules, halving)
- Bitcoin-Core-style storage: segmented block files (`blocks/blkNNNNN.dat`, at most 128 MiB each), undo files (`revNNNNN.dat`), a LevelDB-format block index and a LevelDB-format chainstate (the UTXO set), with crash recovery and rollback (see [Storage](#storage-blocks-index-and-chainstate))
- Mempool with persistence, expiry, and fee tracking
- **Chain spending**: a transaction may spend an output of an unconfirmed (mempool) parent or of an earlier transaction of the same block; parents are always ordered before children when a block is assembled, a parent that leaves the mempool takes its descendants with it, and a child that arrives before its parent waits in a small orphan pool (see [CHAIN_SPENDING.md](CHAIN_SPENDING.md) -- includes a **protocol-change notice**)
- P2P networking: peer discovery (DNS seed), block sync, transaction relay
- JSON-RPC over HTTP (compatible command names with Bitcoin Core where applicable)
- Optional GUI: Overview, Information, Peers, Mempool, Console, Receive, Send, Settings (including **dark mode** and the display unit: Settings > Display > *Unit to show amounts in* -- TEC (default), mTEC, uTEC (bits), Teno)
- Safe shutdown: WAL checkpoint and ordered teardown to reduce database corruption risk
- Packaged builds supported via **PyInstaller** (`Tencoin-Qt.exe` on Windows)

---

## Architecture

The node is split into modules (refactored from a monolithic `node1.py`):

```
┌─────────────────────────────────────────────────────────────┐
│  Entry points: tencoind | tencoin-qt | tencoin-cli | run.py │
└───────────────────────────┬─────────────────────────────────┘
                            │
┌───────────────────────────▼─────────────────────────────────┐
│  NodeController — orchestrates all subsystems               │
├──────────────┬──────────────┬──────────────┬────────────────┤
│  Blockchain  │  Mempool     │  P2PNode     │  RPCServer     │
│  + UTXO      │  (SQLite)    │  + Peers     │  (HTTP JSON)   │
│  + Validator │              │              │                │
└──────────────┴──────────────┴──────────────┴────────────────┘
```

| Component | Role |
|-----------|------|
| `blockchain/` | Chain state machine, genesis, difficulty, halving, crash recovery, rollback |
| `storage/` | Block files (`blk*.dat`, `rev*.dat`), block index, and the pure-Python LevelDB-format engine |
| `utxo/` | Unspent output set, balances, coinbase maturity |
| `mempool/` | Unconfirmed transactions |
| `p2p/` | Wire protocol, sync, peer manager |
| `rpc/` | `RPCMethods` + central `dispatcher` (shared by HTTP and GUI console) |
| `node/` | `ConfigManager`, logging, graceful `shutdown` |
| `gui/` | PyQt5 main window, console, peers, settings, shutdown dialog |

All RPC calls go through `tencoin.rpc.dispatcher.execute_rpc()` so the GUI console, HTTP API, and future clients behave the same.

---

## Requirements

### Core (daemon / CLI)

- Python **3.9+**
- `ecdsa`, `base58`, `dnspython` (installed automatically)

### GUI (optional)

- **PyQt5** ≥ 5.15

```bash
pip install -e ".[gui]"
```

---

## Installation

### From source (recommended for development)

```bash
git clone <your-repo-url>
cd tencoin-node

# Core only
pip install -e .

# With GUI
pip install -e ".[gui]"
```

This registers console commands:

| Command | Description |
|---------|-------------|
| `tencoind` | Run headless daemon |
| `tencoin-qt` | Run GUI (no console window on Windows when built with PyInstaller) |
| `tencoin-cli` | RPC client |
| `tencoin` | Unified launcher (`python -m tencoin`) |

### Windows installer script

```powershell
cd tencoin-node
.\scripts\install.ps1
```

Creates `%APPDATA%\Tencoin`, copies default config, installs the package, runs smoke tests, and adds `start_daemon.bat` / `start_gui.bat` shortcuts.

### Linux / macOS

```bash
chmod +x scripts/install.sh
./scripts/install.sh
```

---

## Quick start

**GUI (desktop):**

```bash
python -m tencoin --gui
```

**Daemon (terminal, with status output):**

```bash
python -m tencoin --daemon
# or
tencoind
# or
python run.py
```

**One RPC call:**

```bash
tencoin-cli getblockchaininfo
# or from source tree without PATH:
python scripts/run_node.py --cli getblockchaininfo
```

---

## Running the node

### Unified module (`python -m tencoin`)

```bash
python -m tencoin [OPTIONS] [RPC_COMMAND ...]
```

| Option | Short | Description |
|--------|-------|-------------|
| `--help` | `-h` | Show help |
| `--version` | `-V` | Print version |
| `--daemon` | `-d` | Headless node (console logging enabled) |
| `--gui` | `-g` | PyQt5 GUI (console logging **disabled**) |
| `--cli` | `-c` | RPC client mode |
| `--datadir` | `-D` | Data directory path |
| `--port` | `-p` | P2P port (default `10110`) |
| `--rpcport` | `-r` | RPC port (default `10111`) |
| `--rpcbind` | | RPC bind address (default `127.0.0.1`) |
| `--maxconnections` | `-m` | Max peer connections |
| `--debug` | | Set log level to DEBUG |
| `--reindex` | | Rebuild the block index and chainstate from the block files (this start only) |
| `--reindex-chainstate` | | Rebuild only the chainstate (this start only) |

If no mode is given:

- **Windows** or systems with `DISPLAY`: starts **GUI**
- Otherwise: starts **daemon**

### Installed entry points

```bash
# Daemon
tencoind
tencoind --datadir=C:\TencoinData --rpcport=10112

# GUI
tencoin-qt
tencoin-qt --datadir=C:\TencoinData

# CLI
tencoin-cli getblockcount
tencoin-cli getblock <hash_or_height>
tencoin-cli sendrawtransaction <hex>
tencoin-cli help
```

### Helper script (no PATH required)

```bash
python scripts/run_node.py --daemon
python scripts/run_node.py --gui
python scripts/run_node.py --cli getmempoolinfo
python scripts/run_node.py -D /path/to/data --gui
```

### Simple launcher

```bash
python run.py
```

Runs the daemon with a live status line (height, peers, mempool, sync flag). Uses `Ctrl+C` for graceful shutdown.

---

## Data directory

Default locations:

| OS | Path |
|----|------|
| Windows | `%APPDATA%\Tencoin` |
| Linux / macOS | `~/.tencoin` |
| Override | Environment variable `TENCOIN_DATADIR` |

On first run, the node creates:

```
<datadir>/
├── tencoin.conf          # Main configuration
├── config.json           # Optional JSON overrides (on save)
├── blocks/
│   ├── blk00000.dat      # Blocks (at most 128 MiB per file, allocated in 16 MiB chunks)
│   ├── rev00000.dat      # Undo data (what each block spent), used for rollback
│   └── index/            # Block index (LevelDB format): *.ldb, *.log, CURRENT, LOCK, MANIFEST-*
├── chainstate/           # UTXO set (LevelDB format): *.ldb, *.log, CURRENT, LOCK, MANIFEST-*
├── legacy-backup/        # Only after an upgrade: the old blk00000.dat and utxo.db, kept untouched
├── mempool.db            # Mempool persistence
├── peers.db              # Known peers
├── tencoin.log           # Log file (always used in GUI mode)
└── indexes/              # Reserved for index files
```

Example config template: `scripts/tencoin.conf.example`

---

## Configuration

Edit `<datadir>/tencoin.conf`. Important keys:

```ini
# Network
p2p_port=10110
rpc_port=10111
rpc_bind=127.0.0.1
max_connections=8
dns_seed=seed.tencoin.org

# Logging
log_level=INFO            # console level (daemon mode)
log_file_enabled=1
log_file_name=tencoin.log
log_file_level=DEBUG      # level written to the file (DEBUG = everything)
log_max_mb=10             # rotate at this size ...
log_backups=5             # ... keeping tencoin.log.1 ... tencoin.log.5

# GUI
gui_enabled=1
gui_dark_mode=0
gui_display_unit=TEC     # TEC | mTEC | uTEC (bits) | Teno  (how amounts are shown; the node always works in Teno)

# Mempool
max_mempool_size_mb=300
mempool_expiry_hours=72
```

**Port changes** require a **node restart** (Settings → Save → restart, or stop/start `tencoind`).

RPC authentication uses a generated `rpc_token` (stored in config, not written back to `tencoin.conf` on save for security). Local GUI/console calls bypass HTTP and do not need the token.

---

## Logging

| Mode | Terminal / serial output | File log |
|------|--------------------------|----------|
| **GUI** (`--gui`, `tencoin-qt`) | **Off** (stdout/stderr are redirected into the log file) | `<datadir>/tencoin.log` |
| **Daemon** (`--daemon`, `tencoind`) | **On** | Optional (enabled by default) |
| **CLI** (`tencoin-cli`) | **On** (command output only) | N/A |

This keeps the GUI clean while preserving diagnostics in `tencoin.log`.

**What ends up in the log**

- Every session starts with a banner (version, Python, OS, data dir, config without secrets, file sizes).
- The file always records level `DEBUG` (setting `log_file_level`), independent of `log_level`.
- In GUI mode everything a `print()` or a traceback would have shown is captured (`Tencoin.stdout` / `Tencoin.stderr`), plus uncaught exceptions in any thread.
- Every rejected block is logged with the reason, the block header, our tip and the difficulty state (`BLOCK REJECTED ...`), and its raw hex is saved to `<datadir>/debug/rejected-<height>-<hash>.txt`.
- Sync: every request/response chunk, peer connect/disconnect (with reason), and a `[HEARTBEAT]` line every 30 s. If the height stops moving while a peer is ahead, a `[SYNC STALL]` error with a dump of all thread stacks is written.
- Native crashes are written to `<datadir>/tencoin-crash.log`.
- The file rotates at `log_max_mb` MB (`tencoin.log.1` is the previous one).

Useful searches: `BLOCK REJECTED`, `NO PROGRESS`, `STALLED`, `SYNC STALL`, `Traceback`, `[HEARTBEAT]`.

---

## RPC reference

RPC is **JSON-RPC 2.0** over **HTTP POST** to `http://<rpc_bind>:<rpc_port>/`.

The GUI **Console** tab and `NodeController.rpc_call()` use the same dispatcher as the HTTP server—no separate code paths.

### Blockchain

| Command | Parameters | Description |
|---------|------------|-------------|
| `getblockchaininfo` | — | Chain tip, difficulty, IBD/sync status (`headers` = the best height announced by the connected peers, never below `blocks`) |
| `getblockcount` | — | Current height (+1 style count) |
| `getbestblockhash` | — | Hash of tip block |
| `getblockhash` | `height` | Hash at height |
| `getblock` | `hash` or `height`, optional `verbosity` (0 = hex; 1 = summary with the txids and `conditional_outputs` `{c1,c2,c3,c4}`; 2 = every transaction fully decoded, as `gettransaction` level 2, with `hex`; 3 = as 2 plus `prevout` / `spend` of every input; `true`/`false` = 1/0) | Block data |
| `getblockheader` | `hash` | Header only |
| `getdifficulty` | — | Current difficulty (float) |
| `getblockstats` | `hash` or `height` | Block statistics |
| `getchaintips` | — | Active chain tips |
| `getchaintxstats` | `nblocks` (default 100) | Tx stats over recent blocks |
| `gettxoutsetinfo` | optional `hash_type` | UTXO set statistics |

### Mempool

| Command | Parameters | Description |
|---------|------------|-------------|
| `getmempoolinfo` | — | Size, bytes, fees |
| `getrawmempool` | optional `verbose` | List or map of mempool txids |
| `getmempool` | optional `verbose` | Alias (verbose default true) |
| `sendrawtransaction` | `hex` / `hex_string` | Broadcast raw tx |
| `testmempoolaccept` | `rawtxs` (array of hex) | Test acceptance without relay |
| `estimatefee` | optional `nblocks` (default 10, 1-100) | Fee rate from the last blocks that contain normal transactions (see below) |

#### `estimatefee`

Walks back from the chain tip and averages the fees of the last `nblocks` (default 10) blocks that contain
**non-coinbase transactions**:

- A block that holds only its coinbase is ignored and does **not** count towards `nblocks`.
- In every block only the coinbase is left out; every other transaction counts (TMSG message transactions
  included).
- For each transaction: `fee = inputs - outputs`, `size = ` the length of its **binary** serialization in
  bytes (not its hex text, which is twice as long). The unit is explicitly **Teno/byte**; this node has no
  separate virtual size, so if weight-discounted transactions are ever added the size model must change.
- `rate = sum(fee) / sum(size)` — size-weighted — computed with integers only and rounded up, never below the
  node's minimum rate (1 Teno/byte). With no usable data the default rate (5 Teno/byte) is returned and
  `fallback` is `true`.

Result: `feerate` (Teno/byte), `feerate_per_kb` (exact integer, Teno per 1000 bytes), `feerate_tec_per_kb`,
`levels` (`low` = x0.75, `normal` = the estimate, `high` = x1.5, all Teno/byte), and the numbers it was built
from (`blocks`, `txs`, `total_fee`, `total_size`, `skipped_txs`, `height`).

The wallet's Send tab uses the same estimate: the fee choice **Normal** (the default) pays the estimate as it
is, **Low** pays 0.75 x and **High** 1.5 x of it, and **Custom** / **Fixed fee** are unchanged.

### Network

| Command | Parameters | Description |
|---------|------------|-------------|
| `getnetworkinfo` | — | Connections, version, addresses |
| `getpeerinfo` | — | Per-peer details (Bitcoin-style array) |
| `addnode` | `node` (`ip:port`), `command` (`add`/`remove`) | Add or remove peer |
| `disconnectnode` | `node` | Disconnect peer |
| `getaddednodeinfo` | optional `node` | Manually added nodes |
| `setban` | `subnet`, `command` (`add`/`remove`), optional `bantime` (s, 0 = 24 h), `absolute` | Ban or unban an address / subnet |
| `listbanned` | — | Banned addresses (until, time left, reason) |
| `clearbanned` | — | Remove every ban |
| `getaddrmaninfo` | — | Address book size: new / tried / total |

### Mining

| Command | Parameters | Description |
|---------|------------|-------------|
| `getblocktemplate` | — | Block template for miners |
| `getwork` | — | Simplified work info |
| `submitblock` | `hex` | Submit mined block |

### Wallet / address (watch-only style)

| Command | Parameters | Description |
|---------|------------|-------------|
| `getbalance` | `address` | Balance in TEC |
| `getreceivedbyaddress` | `address` | Total received |
| `listunspent` | optional `addresses` | UTXO list |
| `validateaddress` | `address` | Validate a `tc` address, or a P2PK key given as `pk(<public_key_hex>)` / `<public_key_hex>` (result: `type: p2pk`, `pubkey`, `iscompressed`) |
| `getdescriptorinfo` | `descriptor` | Canonical form of a descriptor with its BIP-380 checksum, plus `isrange`, `issolvable`, `hasprivatekeys`. Supports `pk`, `pkh`, `wpkh`, `sh(wpkh)`, `addr`, `raw` (one non-ranged key; a WIF private key is accepted and removed from the answer). Example: `getdescriptorinfo "pk(0279be66...1798)"` returns `pk(0279be66...1798)#gn28ywm7`. |
| `getaddressinfo` | `address` | Address + balance info |
| `getpublickey` | `address` | Public key revealed on-chain for a P2PKH / P2WPKH address (for a P2PK key: the key itself). Only returns a key whose `hash160` matches the address exactly (never a guess); errors if the address was never spent from, or reports a conflict if two different keys verify. P2SH / P2WSH are not supported. |
| `scanhdaccount` | `xpub`, `type`, optional `account` (default 0), optional `gap_limit` (default 20, server cap 1000) | Watch-only BIP-32 gap-limit recovery scan. Derives receive (chain 0) and change (chain 1) addresses from an account **xpub** (non-hardened CKDpub; an `xprv` is rejected) and reports `active` / `balance` per address plus `last_active_index` and `next_unused_index`. `type`: `p2pkh`, `p2sh` (P2SH-P2WPKH), `p2wpkh` (`p2wsh-p2wpkh` is an alias); `p2wsh` is rejected. |

### Transactions

| Command | Parameters | Description |
|---------|------------|-------------|
| `gettransaction` | `txid`, optional `verbosity` (0 = hex, 1 = JSON default, 2, 3; see below) | Tx in chain or mempool. `confirmations` is `0` for a transaction still in the mempool (no `blockhash` / `blockheight` / `blocktime` yet), as in Bitcoin Core; there is no separate `in_mempool` flag |
| `getrawtransaction` | `txid`, optional `verbosity` (older name `verbose`): 0 / `false` = hex (default), 1 / `true` = JSON, 2, 3 | Raw or decoded tx, same levels as `gettransaction` |
| `decoderawtransaction` | `hex`, optional `verbosity` (1 default, 2; 0 acts like 1; 3 is refused, it needs the chain) | Decode without network |
| `createrawtransaction` | `inputs`, `outputs` | Build unsigned tx (hex) |
| `signrawtransaction` | `hex`, optional `signers` (older name `privkeys`): a private key (WIF or 64 hex digits) or an array of them | Signs the inputs of a raw transaction with the **given private keys** and returns `{hex, complete, txid, size, total_inputs, signed_inputs, inputs[], errors[], warnings[]}`. Previous outputs come from the UTXO set, then from the mempool. Inputs that already carry a correct signature are left alone (so several passes can be made), an input nobody can sign is reported per input (`missing_prevout`, `not_ours`, `missing_secret`, `unsupported_script`, `failed`) and the rest is still signed. It never broadcasts: use `sendrawtransaction` with the result once `complete` is `true`. The node has no wallet, so `adaptive`, `label:<n>` and `address:<addr>` work **only in the GUI console** (see *Wallet console commands*). A private key sent over HTTP travels in cleartext: use keys only against `127.0.0.1`. |

#### Verbosity levels of `gettransaction`, `getrawtransaction`, `decoderawtransaction` and the transactions of `getblock`

A higher level only **adds** to the lower ones; the default (1) is the layout every client already reads (`vout[].scriptPubKey`
is still a hex string there, so the TMSG inbox and other readers never see a change of type).

| Level | What you get |
|-------|--------------|
| **0** | The raw transaction, hex only. (`decoderawtransaction`: acts like 1.) |
| **1** (default) | `txid`, `version`, `locktime`, `size`, `has_witness`, `vin`, `vout` (value in **Teno**, `scriptPubKey` / `scriptSig` as hex) and `hex`. There is no separate `hash` field any more (`txid` only). An input that spends a hash-locked output (C2, C3 or a C4 redeem) also shows the `secret` it reveals, right after `scriptSig` (printable text such as `TCS-...`, else hex); a normal input has no `secret` field. `vout[].condition` is `null` for a normal output, else an object with its `type` and `flag` (`0xc1` timelock, `0xc2` hashlock, `0xc3` timelock+hashlock, `0xc4` hashlock+expiry+refund). A C4 `refund_address` is now also filled for a P2WSH refund owner (it used to be `null`). |
| **2** (decoded) | `scriptPubKey` becomes `{asm, hex, type, address}` and `scriptSig` becomes `{asm, hex}`. `type` is `pubkeyhash`, `scripthash`, `witness_v0_keyhash`, `witness_v0_scripthash`, `pubkey` (no `address`), `nulldata` or `nonstandard`; data pushes in `asm` are always hex. `condition` is complete: **C1** `spendable_when`; **C2** `hash_algo` (`sha256`), `preimage_size` `{min:1,max:64}`, `unlock_layout` (where the preimage sits: last push in scriptSig for P2PKH, second-to-last for P2SH, last witness item for P2WPKH, second-to-last for P2WSH); **C3** both; **C4** `redeem_scriptPubKey`, `refund_scriptPubKey` (objects as above), `paths` (`redeem`: `current <= expiry_time`, needs the preimage; `refund`: `current > expiry_time`, none), `preimage_size`, `expiry_datetime` (timestamp mode) and `owners` `[{role:"redeem",address}, {role:"refund",address}]` - the output's own `scriptPubKey` is only the redeem owner. |
| **3** (chain-aware) | Every input gets `prevout` `{value, scriptPubKey, condition}` (looked up on the chain and in the mempool) and, when it spends a C2 / C3 / C4 output, `spend` `{condition_type, path, preimage, preimage_sha256_matches}`: a C4 `path` (`redeem` / `refund`) is not marked on the wire, so it is read exactly as consensus reads it (`resolve_c4_spend_path`: the item in the preimage place hashes to `secret_hash` -> redeem, otherwise refund). `gettransaction` / `getrawtransaction` also give every output a `state`: `unspent` (the confirmed UTXO set; an output of an unconfirmed transaction counts as unspent), for a C4 `active_path` and, while redeem is open, `refund_opens_in` `{unit, value}`; for an unspent C1 / C3 `locked` and `unlocks_in`. Times are judged by the **next block** (tip height + 1) and the **tip block's time**, never the wall clock; `unit` is `blocks` or `seconds`; `refund_opens_in.value` counts from the next block to the first refund block (expiry + 1; the expiry itself is the last redeem block). A transaction inside `getblock` has no `state` (it is history). |

`getblock` levels: **0** hex; **1** the usual JSON plus `conditional_outputs` (how many C1..C5 outputs the block creates); **2** each
entry of `tx` is the level-2 description above (with `hex`) instead of just `{txid, hash, size, hex}`; **3** adds `prevout` / `spend`.
`getrawtransaction` and `gettransaction` still accept `true` / `false` (1 / 0). `tencoin-cli getrawtransaction <txid> 2`,
`tencoin-cli gettransaction <txid> 3`, `tencoin-cli decoderawtransaction <hex> 2`.

### Control

| Command | Parameters | Description |
|---------|------------|-------------|
| `getinfo` | — | General node summary |
| `uptime` | — | Uptime in seconds |
| `help` | optional `command` | List or describe commands |
| `stop` | — | Stop the node |

### `tencoin-cli`

`tencoin-cli` follows `bitcoin-cli` conventions. It is a standalone, standard-library-only client
(it does not load the node) and never creates or modifies files.

```
tencoin-cli [options] <command> [params]
tencoin-cli [options] -named <command> name=value ...
```

| Option | Meaning |
|--------|---------|
| `-datadir=<dir>` | Data directory (default: same resolution as the node, incl. the `datadir` pointer file) |
| `-rpcconnect=<ip>` / `-rpcport=<port>` | Node address / port (default: `rpc_bind` / `rpc_port` from `tencoin.conf`; the actual port is read from `<datadir>/rpc.port`) |
| `-rpcuser`, `-rpcpassword`, `-rpctoken` | Override the credentials read from `auth.json` |
| `-rpcwait` | Retry until the node is reachable |
| `-rpcclienttimeout=<s>` | Timeout (default 900, `0` = none) |
| `-named` | Pass parameters as `name=value` |
| `-stdin` | Read additional parameters from stdin, one per line |
| `-version`, `-help` | |

Output rules: results go to **stdout** only. Strings are printed raw, objects/arrays as indented JSON,
`null` prints nothing. Errors go to **stderr** as `error code: N` / `error message:` and the exit status is `1`.

```bash
tencoin-cli getblockcount
tencoin-cli getblock 0                 # height ...
tencoin-cli getblock <block_hash> 2    # ... or hash, then verbosity
tencoin-cli -named getblock height=100 verbosity=2
tencoin-cli getrawmempool true
tencoin-cli getbalance tc1q...
tencoin-cli validateaddress tc1q...
tencoin-cli addnode 203.0.113.10:10110 add
tencoin-cli listunspent 1 9999999 '["tc1q..."]'
tencoin-cli help
tencoin-cli help getblock
```

Parameter names, types and defaults live in one place, `tencoin/rpc_spec.py`; the CLI, the HTTP server,
the dispatcher, `help` and the GUI console autocomplete all use it. Add new RPCs there.

### HTTP example (curl)

```bash
curl -s -X POST http://127.0.0.1:10111/ \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"getblockchaininfo","params":{},"id":1}'
```

---

## GUI guide

Start:

```bash
python -m tencoin --gui
# or
tencoin-qt
```

### Tabs

| Tab | Purpose |
|-----|---------|
| **Overview** | Balances (top left) and a synchronization card (right): percent synchronized, status, the 3 latest blocks, and a **Manage** link that opens Information |
| **Information** | Like Bitcoin Core's Information page: client version, datadir, startup time, network/connections, block height and last block time, mempool usage, and a button to open the debug log |
| **Peers** | Connected peers table, add node, disconnect |
| **Mempool** | Transaction count, size, live tx table |
| **Console** | Local RPC console (same commands as `tencoin-cli`) |
| **Settings** | Open dialog: network ports, dark mode, paths, logging |

### Wallet: receiving addresses, labels and Restore Wallet

**Addresses are created one at a time.** A new wallet starts with its three account xpubs (p2pkh, p2sh, p2wpkh) and
**no addresses at all**. Receive > **Create new receiving address** gives index 0, then 1, 2, 3 ... of the chosen type;
nothing is derived in advance, so there is never a hidden buffer of unused addresses ahead of the one you were given.
The wallet only marks addresses as *used* once they appear on-chain.

**Edit label / Delete label** (Receive tab): right-click an entry of *Recent requests* and choose **Edit label** to rename
it or **Delete label** to remove the label (the address stays). The change is saved for the address and for all its
requests.

**File > Wallet > Restore Wallet**

| Option | What you give | What happens |
|--------|---------------|--------------|
| **Restore from file** | the `.tcw`, optionally its `.tcb`, the wallet password | The `.tcw` is decrypted. A `.tcb` you give is checked (it must belong to this wallet) and used under the **same name as the `.tcw`**, whatever it was called. Without a `.tcb`, it is rebuilt by scanning (below). |
| **Restore from Recovery Phrase** | wallet name, the 24 words, a new password | A new `.tcw` is written and the `.tcb` is rebuilt by scanning (below). |
| **Restore from private key** | wallet name, a private key (**WIF or 64 hex digits**), the wallet type (p2pkh / p2sh / p2wpkh), a new password | A new **non-HD** wallet is made (see "Wallets made from a private key" below). |

*The scan:* the three account-0 xpubs are derived from the seed; then, in order **p2pkh, p2sh, p2wpkh**, the node's
`scanhdaccount` runs with **gap limit 200**. If a scan ever ends on a used address (the node stopped early), it is
repeated with the gap limit doubled (400, 800, ... up to the node's maximum of 1000). **Only the addresses the node
reports as `active: true` are restored**, each under its real index and flagged *used*, for both the receive and the
change chain; addresses that were never used are not stored, and the wallet continues right after the last used one.
A complete UTXO query follows. The restored receive addresses are labelled **1, 2, 3 ...** in the order found (all
p2pkh, then p2sh, then p2wpkh; change addresses stay unlabelled) and listed in *Recent requests* so you can rename or
delete the labels. A wallet that is already in the wallets folder is not restored a second time. If the node is still
synchronizing you are warned first, because addresses used in blocks it has not downloaded yet cannot be found. A
failed or cancelled restore leaves no files behind.

**File > Wallet > Rescan** (also the **Rescan** button of the Receive tab)

Finds coins that were sent to addresses of your HD tree that this wallet never created (for example index 7 when the
wallet only handed out 0..3, because the same seed is used elsewhere). It is the Restore scan run on top of the existing
`.tcb`: the account xpubs are read from the `.tcb` (no password, no unlocking), and for **p2pkh, p2sh, p2wpkh** the node's
`scanhdaccount` runs with gap limit 200 (doubled, up to 1000, if a scan ends on a used address). Every `active` address is
**merged**: one the wallet already has is left alone (label and requests stay; it is only flagged *used*), a new one is
added under its real index, flagged *used*, **without a label**. Nothing is deleted or renamed, and the next address is
always `MAX(index)+1`, so it never repeats. Everything is written in one short transaction at the end, so a cancel or an
error changes nothing. The result lists the new addresses and the UTXOs/balance found; Overview, Receive and Send then
refresh. If the node is still synchronizing you are warned first.

### Change password, rename and delete a wallet

**File > Wallet > Open Wallet**, then **right click** on a wallet:

- **Change Password** asks for the current password, the new one and the new one again. The wallet is decrypted and
  everything in it is written into a *new* `.tcw` under the new password; the node checks that the new file holds exactly
  what the old one held and that it no longer opens with the old password, swaps it in, reads it back from its final
  place, and only then deletes the old file. A wrong or weak password, or any failure on the way, leaves the wallet file
  exactly as it was. (The `.tcb`, `.tcm`, `.tcs` and `.tch` do not depend on the password.)
- **Rename Wallet** asks for the new name and renames every file of that wallet (`.tcw`, `.tcb`, `.tcm`, `.tcs`, `.tch` and any
  SQLite side files); if one cannot be renamed, the ones already done are put back. A name that is already taken, or
  that contains characters other than letters, numbers, space, `-`, `_` and `.`, is refused. Another wallet whose name
  merely starts the same (`1` and `1_1`) is never touched.
- **Delete Wallet** shows a clear warning (back up the recovery phrase / private key first; without a backup the coins
  are lost for good) and deletes the wallet's files only after you have **typed `DELETE_<wallet name>` by hand**, for
  example `DELETE_1` (pasting is not possible, and it is case-sensitive).

If the wallet being renamed or deleted is the one that is open, it is closed first (open it again afterwards). Change
Password works on an open wallet as it is.

### Wallets made from a private key, and `importprivkey`

**Accepted keys.** *WIF* (Base58Check: version byte + 32-byte key [+ `01` when compressed] + checksum) or *Hex*
(exactly 64 hex digits, 32 bytes). The input is recognised automatically. Both are refused, and nothing is saved,
when: the WIF checksum is wrong; the WIF version byte is not `WIF_VERSION` (`utils/constants.py`) -- a key of another
network is never accepted by mistake; the hex string is not exactly 64 digits; or the value is not in `1 <= k < n` (the
secp256k1 order) -- 64 hex digits alone do not make a valid key. A WIF's trailing `01` decides compressed /
uncompressed; a raw Hex key is treated as compressed. An *uncompressed* WIF works for **p2pkh only** (it gives the
legacy address of the 65-byte public key); SegWit types (p2sh, p2wpkh) need a compressed key.

**File > Wallet > Restore Wallet > Restore from private key** creates `<name>.tcw` (the key, encrypted) + `<name>.tcb`
+ `<name>.tcm`. It is **not an HD wallet**: it has no seed and no xpub, so it has one address (fixed by key + type),
cannot make new addresses, has no recovery phrase, and needs no scan -- its coins are read straight from the UTXO set.
**Change never goes to a fresh address: what is left over by a payment returns to the address the coins came from**
(p2pkh, p2sh and p2wpkh alike; if the inputs come from several imported addresses, the one that contributed most).

**`importprivkey "<private_key>" "<type>" "<label>" "<compressed|uncompressed>"`** (console only, never over the RPC
port) adds a key to the **open** wallet -- an HD wallet or a key wallet. `type` is `p2pkh`, `p2sh`, `p2wpkh` or `p2pk`
(default `p2wpkh`), `label` is optional (`""` for none). The last argument chooses the form of the public key of a
**hex** key (default compressed; `uncompressed` works for p2pkh and p2pk). A **WIF** key already says which form it
is, so asking for the other one is refused. Examples: `importprivkey KEY p2pk "Old coins" uncompressed`,
`importprivkey KEY p2pk "" compressed`. The wallet password is asked for. The private key is saved (encrypted) in the wallet's own `.tcw`
(`imported_keys`); the address goes into the `.tcb` with the label and appears in the Receive tab's labels / Recent
requests; its coins show in the balance, File > UTXOs and Send like any other address. The `.tcw` is replaced safely:
the new file is written beside the old (`<n>.tcw.new`), read back with the password, the old one is copied to
`<n>.tcw.bak`, the new one takes its place and is read back again, the `.tcb` is updated, and **only then is the
previous version deleted**; any failure before that puts the previous file back byte for byte. The console shows and
remembers the key as `********`. In an HD wallet, a payment funded only by imported coins also returns its change to
the imported address; a payment that mixes HD and imported coins uses the normal HD change address.

### P2PK (pay to public key) and `getdescriptorinfo`

A P2PK output holds the public key itself (`<public key> OP_CHECKSIG`) instead of a hash of it. It has **no address
format**, so Tencoin Core writes it as its descriptor, **`pk(<public_key_hex>)`**, wherever an address is shown or stored
(history, UTXOs, RPC, the wallet's `.tcb`). The key may be **compressed** (33 bytes, 66 hex digits, starts `02`/`03`) or
**uncompressed** (65 bytes, 130 digits, starts `04`); the two forms of one key are two different outputs, and both are
different from the P2PKH address of the same key.

- **Send > Pay to** accepts exactly two spellings: `pk(<public_key_hex>)` or the bare `<public_key_hex>` (upper or lower
  case; `pk(...)#checksum` is checked when a checksum is given). Under the box the tab says what it recognised (P2PK,
  compressed / uncompressed) or what is wrong: odd digit count, wrong length, a first byte that does not fit the length,
  a hybrid key (`06`/`07`), a point that is not on secp256k1, a bad checksum. The same input works for the *refund address*
  of a refund lock, and in `createtransaction` files, `validateaddress` and the `create*output` RPCs.
- **Receiving and spending.** `importprivkey KEY p2pk "<label>" [compressed|uncompressed]` (or *Restore from private key*
  with the type *p2pk*) makes the key a wallet address like any other: the coins sent to its `pk(...)` text or bare key
  are found, counted, listed in File > UTXOs and spent by Send (`scriptSig = <sig>` only), `signrawtransaction`,
  `createtransaction`; change goes back to the same P2PK output. `dumpprivkey "pk(...)"` shows its key.
- **All conditional flags.** P2PK is accepted as the destination and as the owner of time locks (C1), hash locks (C2),
  dual locks (C3) and refund locks (C4, redeem and refund owner; the preimage follows the signature: `[sig][preimage]`).
- **No consensus change.** Nodes have always validated P2PK scripts; 1.5.8 only adds the wallet side. A P2PK output is 35
  (compressed) / 67 (uncompressed) bytes long, which the fee estimate counts.
- **`getdescriptorinfo "pk(0279be66...1798)"`** returns
  `{"descriptor": "pk(0279be66...1798)#gn28ywm7", "checksum": "gn28ywm7", "isrange": false, "issolvable": true,
  "hasprivatekeys": false}`. Extended keys (xpub / xprv), key origins, ranges (`/*`), `multi()`, taproot and miniscript are
  refused with a clear message. Code: `tencoin/utils/descriptors.py`; tests: `python scripts/test_p2pk.py`.

### Receive: no duplicate entries

**Create new receiving address** / **Request payment** refuse to create an entry whose label **and** amount already exist
(labels compared ignoring case and surrounding spaces; no amount = 0); the existing address is shown instead. An empty
label with an empty amount is not checked. An identical payment request is never stored twice.

### Start-up window

While the node starts, a **Tencoin Core** window shows what it is doing at that moment, like Bitcoin Core's. The line
at the bottom is not a fixed text: every step reports itself, in the order the node really does them, and a long step
adds a percentage:

```
Loading configuration...
Loading block index...
Loading chainstate...
Loading blocks... 42%
Verifying chainstate...
Loading mempool...
Loading P2P addresses...
Loading banlist...
Initializing P2P...
Initializing RPC server...
Loading user interface...
Starting P2P node...
Starting RPC server...
```

A start that has work to do says so: *Checking the databases after an unclean shutdown...*, *Verifying blocks...*,
*Rolling forward / Rolling back the chainstate...*, *Rebuilding the chainstate... 17%* and, with `--reindex`,
*Reindexing blocks on disk... 63%*. Wallets are not opened at start-up (you open one with **File > Open Wallet** and its
password), so there is no wallet step. If something goes wrong while starting, the window is replaced by an
*Error during initialization* message (the details are in `tencoin.log`).

Closing the window while the node is starting abandons the start: the databases are released like after a crash
(nothing is half-written as "clean"), and the next start runs the normal checks for an unclean shutdown.

Code: `tencoin/gui/startup_window.py` (the window), `tencoin/utils/startup.py` (the progress callback every component
calls). `NodeController(data_dir, config, progress=callback)` and `Blockchain(path, progress=callback)` take the
callback; without one nothing changes (daemon mode runs without a window).

### Help menu

**Help > About Tencoin Core** is a small classic dialog (the logo, the version, the copyright, where to contribute,
the source code and the MIT license), like Bitcoin Core's. It is built from `tencoin/release.py`.

### Windows menu

The main window has four tabs -- **Overview, Receive, Send, Inbox**. **Information, Peers, Mempool and Console** live
together in ONE shared window (title "Tencoin Core - Debug window") with a tab for each. The **Windows** menu (between
File and Help) opens that window on the tab you clicked; if it is already open it just switches tab and comes to the
front. Only the tab being looked at is refreshed.

**File > Sign Message** and **File > Verify Message** work the same way: one window with two tabs, opened on the tab you
clicked. Both windows are fully independent top-level windows (no owner, not modal), so the main window can be brought
to the front at any time -- a window that has a parent is "owned" and always stays on top of its owner on Windows.

All of these follow the **light / dark theme** chosen in Settings, including the Console (and the text already printed
in it).

### Console (Windows > Console)

The console works like the Bitcoin Core console:

| | |
|---|---|
| Both syntaxes | `getblockhash 0`   or   `getblockhash(0)` |
| Nested commands | `getblock(getblockhash(0) 1)` |
| Pick a result | `getblock(getblockhash(0) 1)[tx]`, `getblock(getblockhash(0),1)[tx][0]` |
| Separators | spaces or commas |
| Quoting | `"double"` (escapes `\"` `\\` `\n`), `'single'` (literal; use it for lists/objects: `listunspent 1 9999999 '["tc1q..."]'`) |
| Typed arguments | every word is converted with the parameter table (`tencoin/rpc_spec.py`), the same one `tencoin-cli` uses |
| History | Up / Down (the half-typed line comes back at the end) |
| Completion | a list of matching commands while you type; Tab completes (also nested and after `help`); Enter runs what you typed unless you picked an entry with the arrow keys |
| Hint | the usage line of the command being typed appears under the input |
| Help | `help`, `help <command>`, `help-console` |
| Screen | `clear`, Ctrl+L or the Clear console button; A- / A+ (or Ctrl+- / Ctrl++) change the font |
| Errors | `Error: <message> (code N)`, like bitcoin-qt |

`getxpub`, `importprivkey`, `dumpprivkey`, `createtransaction` and `verifychain` are answered by the console itself (see
below) and can only be used on their own, never nested. `signrawtransaction` is also a node command; the console answers it
itself so that it can use the open wallet (`adaptive`, `label:`, `address:`). The pure logic (parser, evaluation, history, completion, colours) is in `gui/console_core.py`
and is tested by `python scripts/test_console.py` without a display.

### Transaction history: the `.tch` file, Overview and the Transactions tab

Every wallet has a fourth file, **`MyWallet.tch`** (plain SQLite, no keys), next to the `.tcw`, `.tcb` and `.tcm`. It holds
every transaction that paid to or spent from the wallet. Wallets made before it existed get theirs the first time they
are opened, and it is filled from the blockchain.

**The history is built from the chain, not from what was done in this program.** A payment sent from another computer
that holds the same wallet shows up exactly like one sent here. The node keeps a ledger of the wallet's outputs; an
input that spends an entry of the ledger is a spend of the wallet, whichever device signed it, so no previous
transaction has to be fetched for that decision.

| Row | Rule | Icon |
|-----|------|------|
| Mined | coinbase paying the wallet (immature for the first 100 confirmations) | cube |
| Received | no input of the wallet, at least one output to it | arrow in |
| Sent | at least one input of the wallet, and an output that is not the wallet's | arrow out |
| Payment to yourself | every input and every output (OP_RETURN aside) is the wallet's | two arrows |

The amount shown is *(outputs to the wallet) - (inputs of the wallet)*; for a send it includes the fee. The fee is stored
only when every input is the wallet's (otherwise it cannot be known). **Change** (an output to the wallet inside a
transaction that spends wallet coins) is part of that amount, never a separate "received" row. TMSG transactions are
marked as such. Senders are read from **all** inputs, receivers are the outputs that are not the wallet's.

* **Overview**: a *Recent transactions* box (icon, date, description, amount; negative amounts red), under the balances.
  It uses all the height the window gives it and shows as many whole rows as fit (up to 10 in a tall window, fewer in a
  small one, never fewer than 2 when two squeezed rows fit), squeezing the rows a little before dropping one, so
  it never needs a scroll bar and never overlaps the synchronization card on its right. The ring around the
  arrow fills with the confirmations 0-6 (a mined coin: up to 101).
* **Transactions tab**: all rows, sortable, with filters for type, date, address / label / comment / transaction ID and
  minimum amount. Right click: copy the transaction ID, edit the comment, details; double click opens the details (inputs,
  outputs, fee, block, status).
* **What is scanned**: every new block and the mempool (every few seconds, in a background thread; a send made here
  is filed at once), and the **whole chain from block 0** whenever the wallet has an address that is already active on the
  chain but not yet in the history - after *Restore wallet* (a progress window is shown), *Rescan wallet*,
  *importprivkey* or when another computer's addresses appear. A brand-new address (Receive tab, change) has no past and is
  not scanned back. A transaction that vanishes from the mempool is marked *conflicted*; after a reorg the scan resumes
  at the fork and the affected rows are confirmed again.
* **Spends from another computer** with the same wallet: the change may go to an address this computer has not derived
  yet. When the history finds a spend of the wallet that this program did not make, it runs a wallet rescan once and then
  fills in the history of the addresses it finds.
* **Limits**: a payment *received* on an address this computer has not derived yet (one beyond its `.tcb`) is not seen
  until a *Rescan wallet*, the same limit the balance has. Only the open wallet is scanned; the others catch up when
  they are opened.
* **Backup**: the chain can rebuild the history but not your comments, so *Export Backup* also copies the `.tch` next to
  the backup file, and *Restore from file* takes a `.tch` with the same name from beside the `.tcw` (if it belongs to
  another wallet it is thrown away and rebuilt).

### Inbox: encrypted messages (TMSG) and the `.tcm` file

Every wallet now has three files side by side: `MyWallet.tcw` (encrypted seed), `MyWallet.tcb` (public bookkeeping) and
**`MyWallet.tcm`** (every message the wallet sent or received; plain SQLite, no keys). Wallets made before this existed get
their `.tcm` the first time they are opened.

A message is an ordinary transaction: `vout[0]` pays the recipient's address (default and minimum **0.00000001 TEC**),
`vout[1]` is an OP_RETURN holding the encrypted payload **whole and unchanged** (`6a 4d <len> 54 4d 53 47 01 ...` for a
full-size one), `vout[2]` is the change. The encryption is ECDH (secp256k1) + AES-256-GCM and is byte-compatible with the
standalone `Encryption.py` / `Decryption.py` tools. Fee: a fixed **655 Teno per byte** of the transaction.

**Size limit: 955 bytes of UTF-8 text** (counted exactly, so an emoji is 4, an Arabic letter 2). The envelope costs 66 bytes
(magic 4, version 1, ephemeral key 33, nonce 12, GCM tag 16) and the node counts an OP_RETURN as `len(script) - 1`, i.e.
including its 3-byte `OP_PUSHDATA2` header, against the 1024-byte limit: `1024 - 3 - 66 = 955`. (958 would make 1027 and be
rejected by the mempool and by block validation.) The constants are in `utils/constants.py` (`TMSG_*`).

**Inbox tab** (a chat app). The bar on top is the wallet address you chat as: one of your **labelled** receiving P2PKH /
P2WPKH addresses -- click it to switch. Each address is a separate account with its own chats. **New Message** asks for the
recipient address, the recipient's public key (type it, or press the magnifier: the node's `getpublickey` finds it) and the
text (live `n/955` counter); **Advanced** reveals Amount and the fee. Inside a chat, the *Message...* box and the send
button do the same without questions: the public key is already known (a message you receive carries the sender's key in
its first input, checked against the sender's address) or is looked up by the node; the details dialog still offers
Advanced so the Amount can be changed.

Inputs of a message: the **From address first** (always at least one of its coins, so the recipient can tell who sent it),
then, only if that is not enough, change-address coins. No other receiving address, index or label is ever used. The
leftover goes back to the From address (`TMSG_CHANGE_TO_SENDER`; set it to `False` for a fresh change address instead), so
the account keeps its funds, and a second message does not wait for the first: it spends its unconfirmed change.

**Receiving.** Every coin the wallet receives is checked with `gettransaction`; if its transaction carries a TMSG, the
payment output says which of your addresses it was sent to and input 0 says who sent it (the output it spends, which the
sender had to sign for), and a chat named after the sender's address is created if there was none. Messages are never
decrypted by themselves: click one, confirm, and it is decrypted with that address's key and shown that way from then on.
Right-click a **message** for **Details** (full TXID, sender and recipient, the time it was received / sent and the
transaction time, block height and hash, confirmations, amount, fee, size, and the payload exactly as it is on the
chain), Copy text, or Delete message. The page follows the light / dark theme of the application, shows day separators,
has a search box for the chat list, and sends with Enter (Shift+Enter is a new line). Right-click a **chat** to delete it (with a warning that this only removes it from this Inbox -- never from the blockchain)
or a **message** to delete it for yourself.

### Several recipients and *Use available balance* in the Send tab

**Add recipient** (under the Pay to / Amount / Advance block) adds another block of the same kind below it; the fee
choice and **Send** stay below the last block. A **-** beside the *Pay to* box of an added block removes it. All
recipients are paid in ONE transaction, with one fee for the whole transaction. Every block has its **own Advance
panel**: the locks of different recipients are never combined, each output carries only the lock of its own block (for
example the first output hash-locked and the second one time-locked). A problem is reported with the recipient's number
("Recipient 2: ..."), and the confirmation lists every recipient, the fee and each lock.

**Use available balance** (beside *Amount*, only while there is a single recipient) empties the wallet: the Amount box
gets everything the wallet can spend right now, minus the fee. The fee is the real size of the transaction (all those
inputs, this one output, no change output) times the chosen fee rate - or the exact *Fixed fee*. The amount keeps
following the fee choice (Low / Normal / High / Custom / Fixed fee), the address type of the recipient and the lock set in
*Advance* (a lock makes the transaction bigger), until you type an amount yourself: then the button pops back out and
the amount is yours. It is worked out again when you press **Send**, so what is sent is always the whole balance at that
moment. Coins that cannot be spent yet (time-locked, secret not entered, immature) stay. If more than 500 coins are
spendable, the largest 500 go in this transaction and a note says how many remain. Logic: `plan_sweep` /
`create_sweep_transaction` (and `create_multi_send_transaction`) in `wallet/send.py`.

### Time lock (C1) in the Send tab

Under each recipient of the **Send** tab there is an **Advance** button. It opens the optional **Time lock**
panel: tick the box, then choose how to lock the coins you are sending:

- **Block Height** - enter the height to unlock at. It must be a positive whole number greater than the current
  block height, otherwise `Lock height must be greater than the current block height.` is shown. The line under the
  box reads, for example, `Now: 12000 · Unlock at 1000 blocks later`.
- **Timestamp** - pick a date and time. By default it is read in **your computer's local time zone** and converted to
  UTC (the offset in force on that date, daylight saving included); switch the **UTC** button on and the date/time is
  taken as UTC exactly as typed. The panel shows the resulting `Unix Timestamp`, `Now: <latest block time> UTC ·
  Unlock at: <date> UTC` and `Remaining: 2 years 3 months 1 day 7 hours 12 minutes`. A local time that does not exist or
  occurs twice because of a daylight-saving change is refused.

"Now" is always taken from the **latest block** (the node compares a timestamp lock with the block time, never with the
computer's clock). A time lock is therefore only available while the node is connected and **fully synchronized**.
The confirmation dialog states the date you picked, the time zone it was read in and the resulting UTC moment.

Only the payment output is locked (a `0xC1` output); change is a normal output. The wallet never spends a time-locked
output before its lock is reached. On the **Overview** tab the balances read

```
Available:   spendable now
Pending:     unconfirmed, in the mempool
Locked:      confirmed, but not spendable yet: a time lock not reached, or a hash lock whose secret you have not entered
Total:       Available + Pending + Locked
```

Pending only counts money coming **in from elsewhere**. When you send a payment, the change that returns to your own
wallet is not pending income (it is part of a coin that is already counted in Available until the payment
confirms), so it is left out; what a transaction pays to another wallet in the same data directory is still
pending for that wallet.

Locked coins move to Available by themselves once the chain passes the lock. The rules live in
`tencoin/wallet/timelock.py`; tests are in `scripts/test_timelock.py`.

### Hash lock (C2) in the Send tab

In the same **Advance** panel choose **Hash lock** instead of **Time lock** and type a **Secret** (text, 1-64 bytes in
UTF-8, entered twice). The wallet locks `SHA-256(secret)` in the paid output (`0xC2`); the secret itself is never put on
the chain. The payment can only be spent by someone who knows the exact secret **and** controls the receiving address.
A hash lock does not depend on chain time, so it does not need a synchronized node. The confirmation dialog shows the
secret in full with a serious warning: if it is lost or written differently (case, spaces), nobody can ever spend
those coins. Give the secret to the receiver over a secure channel. To use both at once, see **Dual Lock** below.

Spending a hash-locked coin puts the secret **last** in the unlocking data: `witness = [sig, pubkey, preimage]` for
native SegWit and for P2SH nested SegWit (whose scriptSig stays `push(0014<pkh>)`), `scriptSig = [sig][pubkey][preimage]`
for legacy P2PKH, and `[sig..., preimage, redeemScript]` for classic P2SH. The node passes an `is_hashlock` flag from
`verify_transaction_script` to `verify_p2sh_script` (classic path: the preimage is taken off the stack before the
signatures are checked; nested path: the flag goes on to `verify_p2wpkh_script`), and checks the preimage itself
(size 1-64 bytes, SHA-256 equal to the stored hash) in `validate_hashlock_spend`. The mempool applies the same checks.

**Receiving** a hash-locked coin: it shows under **Locked**, not Available. Open **File > UTXOs**: every UTXO of the open
wallet is listed (normal, time lock, hash lock, ...) with its status. A hash-locked coin without a saved secret has a
**Spend** button; enter the secret there. The wallet checks that its SHA-256 equals the hash stored in the UTXO and, if it
does, saves the secret next to that UTXO in the wallet's `.tcb` file. The coin moves to **Available**, and from then on
the wallet spends it like any other coin and adds the secret to the transaction by itself. No wallet password is needed
for this step.

### Dual Lock (C3 = time lock + hash lock) in the Send tab

The **Advance** panel has a third button, **Dual Lock**, beside **Time lock** and **Hash lock**. It shows the boxes of
both: first the **Block Height / Timestamp** choice, exactly as for a time lock (height with `Now: ... · Unlock at N blocks
later`, or a date with the **UTC** button, `Unix Timestamp`, `Now`, `Unlock at`, `Remaining`), then the **Secret** boxes of a
hash lock. The paid output is `[value][0xC3][time_mode][lock_time 8B][secret_hash 32B][script_pubkey]`: the coins can be
spent only when **both** hold - the time has been reached (chain height, or the latest block's time) **and** the spender
provides the secret as the last element of the unlocking data (same placement as C2). Because of its time part it needs
a fully synchronized node. The confirmation dialog shows both conditions: the date and time zone check of a time lock and
the full secret with the serious warning of a hash lock.

**Receiving** a dual-locked coin: it shows under **Locked** and in **File > UTXOs** with a **Spend** button to enter the
secret, exactly as for C2; the secret is checked against the hash in the UTXO and saved with it. Unlike C2, the coin
**stays under Locked** after the right secret is saved, until its time arrives (and a coin whose time has come but whose
secret is missing stays Locked too). Once both hold it moves to **Available** by itself and the wallet spends it like any
other coin, adding the secret to the transaction automatically. The node's mempool refuses a spend before the time, or
with a wrong secret.

### Refund Lock (C4 = hash lock + expiry + refund) in the Send tab

The **Advance** panel has a fourth button, **Refund Lock**. It is a hash lock with an **expiry** and a **second owner**:

```
[value][0xC4][secret_hash 32B][time_mode 1B][expiry_time 8B][refund_script_len][refund_script][script_len][script_pubkey]
```

The coins can be spent in exactly one of two ways, and never both:

| path | who | when | unlocking data |
|---|---|---|---|
| **REDEEM** | the address you pay to (`script_pubkey`) | up to and **including** the expiry (`current <= expiry`: the expiry is the **last** redeem block) | signature **and the secret** (same placement as C2) |
| **REFUND** | the **Refund address** (`refund_script`) | **after** the expiry (`current > expiry`, i.e. from expiry + 1) | signature only, **no secret** |

`expiry_time` is a block height (`time_mode 0x01`) or a Unix timestamp (`0x02`) and is entered exactly like a time lock
(**Block Height / Timestamp**, with the UTC / local time zone check). After the **Secret** boxes comes the **Refund
address** box, with a **My wallet** button that lists the wallet's receiving addresses (unused ones first) so you pick one; any other address, even one that is not in this wallet, can simply be typed in the box. "Pay to" is the
redeem owner. The confirmation dialog names both owners and both paths, shows the expiry and the full secret with the
same serious warning as a hash lock. Because of the expiry it needs a fully synchronized node; the expiry must be after
the next block or later (an expiry equal to the next block leaves exactly one redeemable block), otherwise the receiver could never redeem.

There is no marker byte for the path: the node tests whether the item where a redeem preimage would sit hashes to
`secret_hash` (a match can only come from someone who knows the secret) and otherwise takes the refund path, whose
signature must then verify against `refund_script`. Block validation uses the height / timestamp of the block that holds
the spend; the mempool uses the **next** block (tip height + 1, the tip's timestamp), so at the boundary there is never a
block in which neither path is valid.

**Receiving.** The coin shows in **File > UTXOs** as **Refund Lock** for each owner, with the path that is open:

- redeem owner: `Locked - secret needed (redeem up to ...)` with a **Spend** button to enter the secret, then
  `Available - redeemable until ...`; after the expiry `Expired after ... - only the refund owner can spend it now`;
- refund owner: `Locked - refundable after ... (N blocks to go)` and, once the expiry block has passed, `Available - refundable`
  (no secret, no button: it is spent like any other coin from the Send tab).

A wallet that holds both addresses counts the coin once. Overview counts a refund-lock coin for each owner; it is
**Available** only while the path that owner holds is open. Chat (TMSG) can pay for a message with a refund-lock coin on its **redeem** path only (up to the expiry, with the secret saved in the wallet); a coin whose open path is the refund path is never used, because the recipient would then be shown the other owner as the sender.

**Consensus change.** `0xC4` outputs are new on the wire: a node older than 1.5.7 rejects a block that contains one, so
every miner and exchange node has to upgrade before such outputs are mined. Two related wire rules came with it and match
the reference node: a *standard* output whose script is 193-207 bytes long is always written with the 2-byte (`0xFD`)
length form so it can never be mistaken for a conditional flag, and a lock time / expiry above `2^63 - 1` is refused.

**RPC.** `createhashlockexpiryoutput` builds the unsigned transaction (`from_address`, `to_address` = redeem owner,
`refund_address`, `amount` in Tenos, `secret_hash`, `time_mode`, `expiry_time`) and applies the mempool's output policy
(redeem owner P2PKH / P2PK / P2SH / P2WPKH / P2WSH, expiry still ahead). `getrawtransaction`, `decoderawtransaction` and
`gettransaction` print a `condition` of type `hashlock_expiry_refund`; `listunspent` lists the coin for both owners with
`active_path`, `redeem_address`, `refund_address`, `requires_preimage`, `owner_role` and a path-aware `spendable`.
`getbalance` counts it for both owners. The mempool drops a redeem whose window just closed (and its children) when a
block arrives, and block templates never contain one.

The UTXO database gets a `refund_script` column and index (added to an existing database on first start; a node needs no
resync). Code: `tencoin/blockchain/validation.py` (`resolve_c4_spend_path`, `validate_c4_spend`,
`check_c4_output_policy`), `tencoin/wallet/hashlock.py` and `send.py`; tests in `scripts/test_refundlock.py`.

### Full Lock (C5 = time lock + hash lock + expiry + refund)

A C5 output is a C4 with a **start**: the coins are locked for everybody until `lock_time`, the receiver can redeem them
with the secret from then up to and including `expiry_time` (the last redeem block), and after the expiry the refund owner can take them back, no secret needed.

```
[value 8B][0xC5][time_mode 1B][lock_time 8B][secret_hash 32B][expiry_time 8B][refund_script_len varint][refund_script][script_len varint][script_pubkey]
```

| Zone | When (`current` = height or timestamp of the block that holds the spend) | Who can spend | What the spend carries |
|---|---|---|---|
| **LOCKED** | `current < lock_time` | nobody | -- |
| **REDEEM** | `lock_time <= current <= expiry_time` | the `script_pubkey` owner | signature + preimage (1..64 bytes, `SHA256(preimage) == secret_hash`) |
| **REFUND** | `current > expiry_time` | the `refund_script` owner | signature only |

* **One clock.** `time_mode` (`0x01` height, `0x02` timestamp; `0x00` is invalid) governs `lock_time` AND `expiry_time`. A
  height and a timestamp cannot be compared, so two clocks could leave the redeem window empty. With one clock the parser
  enforces `lock_time <= expiry_time` and rejects a violating output outright, so every accepted C5 output has a real redeem window (`lock_time == expiry_time` is a window of exactly one block / instant).
* **Path detection costs no extra byte:** if `SHA256` of the item at the preimage position equals `secret_hash` the spend is
  a REDEEM, otherwise a REFUND. The position is the same as for C4: after the signature (P2PKH / P2SH / P2WPKH / P2PK) or, for
  a P2WSH owner, the **second-to-last** witness item, right before the witness script.
* **Timing** is always judged against the block that holds the transaction (in the mempool: the next block). A redeem stops
  being valid once the expiry is passed, so the mempool drops one (with its children) when the block arrives, and block templates never contain one.
* **P2WSH owners** (C2, C3, C4 and C5): the witness is `[... signatures, preimage, witness_script]`. The preimage is taken off
  the argument stack before the witness script runs, so a multisig script is not confused by it. The HD wallet has no P2WSH keys,
  so it pays *to* a P2WSH owner and `SegWitSigner.sign_p2wsh_input` signs such a spend when `utxo["preimage"]` is given.
* **Wallet.** `hashlock.FullLock` (secret + lock + expiry + refund address) goes through the same `refundlock=` argument as a
  C4 `RefundLock`; coin selection never takes a LOCKED coin; File > UTXOs shows **Full Lock** with the zone that is open. The
  Send tab has a **Full Lock** button (see below); `createfulllockoutput`, a `createtransaction` file and the Python API build it too.
* **RPC.** `createfulllockoutput` (`from_address`, `to_address` = redeem owner, `refund_address`, `amount`, `secret_hash`,
  `time_mode`, `lock_time`, `expiry_time`); decoded transactions print a `condition` of type `timelock_hashlock_expiry_refund`;
  `listunspent` rows carry `lock_time`, `expiry_time` and `active_path` (`locked` / `redeem` / `refund`). `getblock` level 1 counts `c5`.
* **Transaction file:** `timelock_hashlock_expiry|to=..|refund_address=..|amount_tenos=..|secret_hash=..|time_mode=height|lock_time=..|expiry_time=..`.
* **Network and database.** Service bit `C5` (`1 << 15`, config `service_c5`). The coin encoding gets a new mask bit for
  `expiry_time` as a trailing field, so every existing coin decodes exactly as before and no resync is needed.

**Consensus change.** `0xC5` outputs are new on the wire, and a P2WSH multisig spend that carries a preimage is now valid
(it never was). A node without this change rejects a block that contains either, so every miner and exchange node has to
upgrade together. `0xC6..0xCF` stay reserved. Code: `tencoin/blockchain/validation.py` (`validate_c5_spend`,
`c5_active_zone`, `check_c5_output_policy`), `tencoin/transaction/script.py` (`verify_p2wsh_script`), `tencoin/wallet/hashlock.py`
and `send.py`; tests in `scripts/test_fulllock.py`.

#### Full Lock in the Send tab

The **Advance** panel has a fifth button, **Full Lock**, beside Time lock / Hash lock / Dual Lock / Refund Lock. It shows, top to bottom:
the **Block Height / Timestamp** choice (one clock for both points), the **Lock** (until then nobody can spend the coins; the redeem
window opens there), the **Expiry** box (where the redeem window closes and the refund path opens), the **Secret** boxes and the
**Refund address** box (with **My wallet**). "Pay to" is the redeem owner.

* **Lock** is entered exactly like a time lock (height with `Now: ... · Unlock at N blocks later`, or a date with the **UTC** button,
  `Unix Timestamp`, `Now`, `Unlock at`, `Remaining`). **Expiry** has the same two forms; a date is read in the zone the UTC button of
  the Lock says. Live, under the Expiry: `Now: 12000 · Expires at 1500 blocks later · redeem window: 501 blocks` (or the window as
  `3 days`), or what is wrong: the expiry must **not be before the lock** and not before the next block, otherwise the receiver would have no time
  to redeem.
* Like the other clocked locks it needs a fully synchronized node. The confirmation dialog (**Confirm Full-Locked Send**) spells out
  the three periods - LOCKED until the lock, REDEEM (owner, secret needed) up to and including the expiry, REFUND (refund address, no secret) after the
  expiry - with both dates and their time-zone check and the secret in full with the serious warning; **Save Secret** works as for the
  other hash locks. With several recipients each block keeps its own lock and the summary marks it `[Full lock]`.
* Code: `gui/send_widget.py` (`ExpiryPointBox`, `RecipientRow._collect_expiry` / `_collect_fulllock`), rules in `wallet/hashlock.py`
  (`parse_expiry_height`, `validate_expiry_timestamp`, `build_full_lock`); tests in `scripts/test_fulllock_gui.py` (real PyQt5, offscreen).

### Where the preimage sits (every owner script)

The position is decided by the type of the output being spent (and, for a P2SH output, by the shape of its scriptSig), never by the
contents of the items:

| Spent output | Unlocking data | Preimage |
|---|---|---|
| P2PKH / P2PK | scriptSig `<sig> [<pubkey>] <preimage>` | last push |
| classic P2SH (incl. multisig) | scriptSig `OP_0 <sig1>.. <preimage> <redeemScript>` | second-to-last push |
| P2WPKH | witness `[sig, pubkey, preimage]` | last witness item |
| P2SH-P2WPKH | scriptSig `push(0014<pkh>)`, witness `[sig, pubkey, preimage]` | last witness item |
| P2WSH (incl. multisig) | witness `["", sig1.., preimage, witnessScript]` | second-to-last witness item |
| **P2SH-P2WSH** | scriptSig = exactly **one** push of `0020<sha256(witnessScript)>`, witness `["", sig1.., preimage, witnessScript]` | second-to-last **witness** item |

A hash-locked P2SH-P2WSH spend whose scriptSig is anything but that single push is refused (so the node and the verifier always agree
where the preimage is). `SegWitSigner.sign_p2sh_p2wsh_input` and `LegacySigner.sign_p2sh_utxo` build it (UTXO dict: `witness_script`,
`value`, optional `preimage`; the program is checked against the output's script hash before signing); the classic P2SH signers now
put `utxo["preimage"]` before the redeem script too. **Consensus change:** a hash-locked P2SH-P2WSH spend is new (before, the node read
the witness script as the preimage), so every miner and exchange node has to upgrade together. Code: `blockchain/validation.py`
(`_find_hashlock_preimage`, `_extract_c4_redeem_candidate`), `transaction/script.py` (`verify_p2sh_script`); tests in
`scripts/test_preimage_position.py`.

### Tencoin secrets, the `.tcs` file and File > My Secrets

**Generate.** Next to the **Secret** box of a hash lock (and of a dual lock) there is a small button that fills **both**
Secret boxes with a new random **Tencoin secret** (if they already hold text, the wallet asks before replacing it). The
box stays editable: a secret you type yourself works exactly as before.

```
TCS-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXCCCCC
```

`TCS-` + 55 random characters (`A-Z`, `0-9`, from the operating system's secure random generator) + a 5-character
checksum = **64 characters**. The checksum is the first 5 hex digits (upper case) of `SHA-256("TCS-" + the 55 random
characters)`; it only catches typos. The hash lock covers the **whole** 64-character text and nothing changes on the
chain: it is still `SHA-256` of the UTF-8 bytes, and the spender must give all 64 characters (upper case, exactly).

**Typo check.** Text that starts with `TCS-` is checked before anything is built or sent: if it is not exactly 64
characters of `A-Z`/`0-9` the wallet says so, and if the checksum is wrong it says `Invalid Tencoin Secret: checksum
mismatch`. A correct one shows `Tencoin secret · checksum OK`. The receiver's **Spend** box in File > UTXOs runs the same
check, so a typo is reported as a typo instead of just "hash mismatch". A secret that starts with `tcs-` in lower or mixed
case is only warned about (secrets are case-sensitive). Any other text is an ordinary manual secret and is never checked
for a checksum.

**Save Secret.** The confirmation window of a hash-locked or dual-locked send has a **Save Secret** box, **on by default
every time**. After the node has accepted the transaction, the wallet stores the transaction ID and the secret in
**`<wallet name>.tcs`** (in the `wallets` folder, next to the `.tcw`, `.tcb` and `.tcm`; created with the wallet, and for
older wallets the first time they are opened). With the box off, nothing is written anywhere, and nothing is written for
a transaction the node refuses. If the file cannot be written the send is **not** reported as failed (the transaction is
already out): a window shows the secret so you can copy it.

**The file.** `.tcs` is plain, readable UTF-8 JSON and is **not encrypted** (anyone who can read your wallet folder can
read your saved secrets; a leaked secret does not let anyone spend the coins by itself, because the receiver's signature
is still needed, but it ends the secrecy of the lock). It is not part of **Export backup file**: copy it together with the
`.tcw` if you want a backup.

```json
{
  "format": "TCS",
  "version": 1,
  "entries": [
    { "txid": "9f2c...(64 hex)...", "created_at": 1760000000,
      "secrets": { "0": "TCS-7KQ2...", "3": "another secret" } }
  ]
}
```

One entry per transaction; `secrets` is keyed by output number. Fields the wallet does not know are kept when it rewrites
the file. A file that cannot be read is never overwritten: it is copied to `<name>.tcs.corrupt-<time>`, you are told once,
and a new empty file is started.

**Automatic clean-up.** Once a saved output is spent, its secret is public (it is in the spending input), so the full node
removes it from the `.tcs` by itself: for every new block it checks the outputs that are spent against the transactions
saved in `.tcs` files and removes a secret only when the block revealed exactly that secret (a hand-edited, different text
is kept and a warning is logged). When the last secret of a transaction goes, the entry goes with it. At start-up, and when
a wallet is opened, the node also checks every saved output against the chain and removes the ones that were spent while
it was off; a transaction that is not in a block yet is never touched. If a block is later disconnected by a chain
reorganisation, the removed secret is still recoverable from the spending input of the disconnected block.

**File > My Secrets** lists the secrets of the open wallet, newest first, sortable: created (local time, UTC in the
tooltip), TXID, Vout, the secret in full, the locked amount, and a status computed live: **Pending** (in the mempool),
**Locked** (confirmed, unspent), **Spent**, **Not on chain** (dropped from the mempool, you may delete it) or **Mismatch**
(the saved secret does not match the output's hash). The window follows the file every few seconds, so rows vanish when
the node cleans them. Right-click a row: **Copy Secret**, **Copy TXID**, **Delete Secret**. Deleting asks you to type
`DELETE SECRET` first, because if the receiver has not spent the coins yet and the secret is lost, nobody can unlock them.

### Console commands (built-in)

```
getblockchaininfo
getnetworkinfo
getpeerinfo
getmempoolinfo
getrawmempool
getblockcount
getdifficulty
getbestblockhash
getblock <height|hash>
getchaintxstats [nblocks]
gettxoutsetinfo
getbalance <address>
validateaddress <address>
getpublickey <address>
scanhdaccount <xpub> <type> [account] [gap_limit]
getxpub [account] [type]          (console only: uses the open wallet)
importprivkey "<private_key>" ["<type>" ["<label>" ["<compressed|uncompressed>"]]]   (console only: adds a key to the open wallet)
getdescriptorinfo "<descriptor>"
dumpprivkey "<address_or_label>"                       (console only: shows the private key of one wallet address)
createtransaction "<file.txt|file.json>"               (console only: builds an UNSIGNED transaction from a file)
signrawtransaction <hex> [<private_key> ...]           (console: also adaptive | label:<n> | address:<addr>)
addnode <ip:port>
disconnectnode <ip:port>
sendrawtransaction <hex>
getinfo
uptime
help
clear
```

### Links in messages (no previews, no proxy)

Links inside decrypted messages are clickable, and that is all: since **1.5.8** Tencoin Core has **no link previews and
no privacy proxy** (Settings > Privacy no longer exists), so the node never contacts a website by itself.

- **Clicking a link** (in a message bubble) always shows a very direct warning first: opening it connects your device
  directly to the website, which **reveals your IP address** (stronger wording for video / audio / streaming sites and
  for files). The default answer is Cancel; the link is opened in the system browser only after an explicit
  "Yes, open it and expose my IP".
- Only `http://` and `https://` links become clickable; the message text is always HTML-escaped.
- Settings files of older versions may still hold `privacy_link_previews` / `privacy_use_proxy` / `privacy_proxy_url`;
  they are ignored and removed the next time the settings are saved.

Code: `tencoin/utils/links.py` (finds and classifies links, no Qt, no network), `tencoin/gui/link_widgets.py` (the
warning and the confirmation). Tests: `python scripts/test_links.py`.

### Dark mode

**Settings → Appearance → Enable dark mode → Save**

### Sync status

The Overview synchronization card shows **Running** when the node is not catching up to peers. **Synchronizing** (with the percent) is shown while `sync_in_progress` is active or connected peers report a higher block height than the local chain.

---

## Graceful shutdown

Closing the GUI shuts the node down at once (no confirmation, like Bitcoin Core) and shows a **shutdown progress** window of its own (it has no parent window) that:

1. Stops P2P connections  
2. Stops the RPC server  
3. Flushes and closes the block files, the block index and the chainstate, and marks the shutdown *clean*; checkpoints the SQLite WAL (`mempool.db`, `peers.db`)  
4. Releases the database locks  

Use this instead of killing the process to reduce risk of corrupted databases.

The same graceful shutdown runs for every way of stopping the node: the `stop` RPC command (`tencoin-cli stop`, or `stop` in the GUI console), `Ctrl+C` or `SIGTERM` in the terminal (daemon, `run.py` and the GUI started from a terminal), and closing the GUI. Asking again while it is running changes nothing.

---

## Scripts

| Script | Description |
|--------|-------------|
| `scripts/install.ps1` | Windows install + datadir + tests |
| `scripts/install.sh` | Linux/macOS install |
| `scripts/run_node.py` | Run via `python -m tencoin` without PATH |
| `scripts/test_node.py` | Automated smoke tests |
| `scripts/build_windows.ps1` | Run tests + PyInstaller build |
| `scripts/create_desktop_entry.py` | Linux `.desktop` file |
| `scripts/tencoin.conf.example` | Sample configuration |
| `scripts/paths_helper.py` | Path utilities for scripts |

---

## Block validation and `verifychain`

A block is accepted only if the validator passes it: proof of work, links, merkle root, coinbase, every
transaction's signatures, hash/time locks, coinbase maturity and value conservation, the coinbase reward, and
that **no coin is spent twice** - not twice as inputs of one transaction, and not by two transactions of the same
block - and no transaction appears twice in a block.

`verifychain [checklevel 0-4] [nblocks] [verbose]` (default level 3, last 6 blocks; `nblocks` 0 = whole chain). The
arguments are checked strictly: a level outside 0-4 (for example `verifychain 300 0`) or a negative `nblocks` is an
**error**, never silently clamped:

| Level | Checks |
|-------|--------|
| 0 | every block serializes |
| 1 | parent link, timestamp, proof of work, merkle root, coinbase structure, no duplicate txids / empty txs / negative values |
| 2 | undo data exists and agrees with the UTXO set |
| 3 | the tip can be disconnected **and every block of the range is validated again in full** (the same `validate_block` that accepts new blocks: signatures, hash locks, time locks, maturity, value, reward, difficulty retarget, double spends) against a temporary UTXO view built from the chain itself; that view must end up identical to the live UTXO set. On top of that every block goes through the **independent conditional audit** described below |
| 4 | level 3 on the **whole chain** (`nblocks` is ignored), plus: every output ever created is unspent or was spent by a block, and the live UTXO set holds exactly the outputs the replay produced - same count, same total value (nothing missing, nothing invented) |

**Conditional audit (levels 3 and 4).** `blockchain/conditional_audit.py` is a second, separately written opinion on every
C1-C5 output and every spend of one, so a mistake in one implementation can not hide a bad spend in the other. It checks
every conditional output of the block (known flag, usable clock, 32-byte `secret_hash`, refund script, C5 `lock <= expiry`,
and that the output reads back from the wire unchanged) and every conditional input, with its comparisons written out in
plain integers against the height / header timestamp of the block that holds the spend:

| Kind | Must hold |
|---|---|
| C1 | `current >= lock_time` (never spent early) |
| C2 | the item at the preimage position hashes to `secret_hash`, 1..64 bytes |
| C3 | both of the above |
| C4 | REDEEM (matching preimage): `current <= expiry`; REFUND (no matching preimage): `current > expiry`; the signature is the owner of THAT path |
| C5 | nothing before `lock_time`; REDEEM `lock <= current <= expiry`; REFUND `current > expiry`; the signature is the owner of that path |

A spend that is too early, a redeem that is too late (even by one block), a refund before the expiry has passed, a wrong
secret, or a refund signed by the redeem owner (and the reverse) fails `verifychain` at that block with a reason naming the
transaction and the coin. A clean result also says what was audited (`conditional` in the verbose report, and `describe()`),
e.g. `Conditional audit: C4 outputs 2, C4 redeem 1, C4 refund 1`. Level 4 additionally compares every stored lock field of
every unspent coin with the block that created it, so a lock moved in the database is found too. Tests:
`scripts/test_verifychain_conditional.py` (every bad spend is also found with the consensus check switched off).

Levels 0-2 only look at structure and undo data; they cannot see an invalid signature or an inflated reward. Use level 3
or 4 to check the contents.

**A `true` answer is only as wide as the range that was checked.** The default call (`verifychain`, i.e. level 3, last 6
blocks) says nothing about older blocks. Use `verifychain 4 0 true` to verify everything. The result says what it covered
and, on failure, where and why: `verifychain 3 6 true` (RPC `verbose`) and the GUI console print `valid`, `checked`,
`range`, `full_chain` (and a `warning` when the range was partial) and, on failure, `error_height` and `reason` (also
written to the log). Without `verbose` the answer is exactly `true` when the chain is valid, and nothing else. When it is not, the answer is
`false` together with the reason: `{"valid": false, "error_height": <first faulty block>, "reason": "..."}`.

The heavy part (re-validating every block, signatures included) runs on a snapshot of the block list **without the chain
lock**, so the node keeps accepting blocks while a whole-chain check runs. Blocks that arrive meanwhile are verified too;
the last few, and every comparison that needs one consistent moment (the tip's outputs, the comparison with the live UTXO
set), run under the lock for a short time. When the node starts it still only checks the links and timestamps of the
stored blocks; run `verifychain 4 0 true` after restoring or copying a data directory you do not trust.

Difficulty: from height `BITCOIN_RETARGET_HEIGHT` the exact Bitcoin retarget is enforced, and `verifychain` re-checks it
for every block (inside a period against the bits of the block's parent, at a period boundary against the chain). Before
that height the bits are not enforced - the blocks only have to meet their own claimed target - because the early chain
used different rules; changing that would be a consensus change, so `verifychain` applies the same rule as the live node.

## Mempool and double spends

The mempool keeps an index of which unconfirmed transaction spends which coin. A transaction that spends a coin
another mempool transaction already spends is rejected (first seen wins, no replace-by-fee). When a block connects,
the node removes (1) the transactions the block contains, (2) every other transaction that spends a coin the block
spent - even though its txid is not in the block, because the coin is gone - together with the unconfirmed
transactions that depend on it, and (3) anything whose inputs no longer exist. The same clean-up runs when the node
starts, so a conflicting or stale entry left in `mempool.db` by an earlier session is removed.

### Blocks that are disconnected (rollback / reorg)

`Blockchain.disconnect_tip(mempool)` and `Blockchain.rollback_to_height(height, mempool)` give the transactions of
the disconnected blocks back to the mempool (`Mempool.add_disconnected_transactions`). They are re-added oldest
block first - so a transaction comes after the one whose output it spends - and each one is judged exactly like a
fresh transaction for the next block (new tip + 1): a coinbase is never re-added; a C4 / C5 REDEEM is accepted only
while `next block <= expiry`, a REFUND only from `next block > expiry`; a spend whose time lock the shorter chain has
not reached, or that conflicts with a mempool transaction, is dropped. Transactions that were already in the mempool
and no longer fit the shorter chain (an input that is gone, a coinbase that is no longer mature, a time lock or a
C4 / C5 window that no longer holds) are removed together with their descendants. Without the `mempool` argument the
methods behave as before. Covered by `scripts/test_reorg_mempool.py`.

## Peers and restarts

Known peers are saved in `peers.db`. On every start the node first dials **all** saved peers (best first, several
at a time, and again every 15 s while it has no connection at all); the DNS seed is only asked when nothing is saved
or none of the saved peers answers. A peer that connected successfully is kept even if it is offline for a while.
For inbound connections the node saves the port the peer *listens* on (announced in its VERSION message), never the
random source port of the connection.

### P2P in 1.5.9

| Part | What it does |
|---|---|
| **DNS seed** | `seed.tencoin.org`. Its A records are asked **only when the node has nobody to connect to** (nothing saved, or nothing saved answers, and no connection is up), at most every 10 minutes. A seed name saved by an older release is replaced on load. |
| **addrman** (`p2p/addrman.py`) | The address book: a `new` table (heard of) and a `tried` table (connected before), each split in buckets chosen by a secret keyed hash of the address and its /16 group (for `new`, also of the peer that told us). One peer cannot fill the book. Addresses carry timestamps (ADDR2); "terrible" ones (a month old, never worked after 3 tries, from the future) are dropped and never handed out. ADDR answers are a random sample of **routable** addresses only. |
| **connman** (`p2p/connman.py`) | 8 outbound connections, never two of one /16 (addnode peers excepted); `max_connections` (default 40) minus the outbound target is the inbound limit, at most 6 inbound per address; when inbound is full the least valuable inbound peer is evicted (the 4 best-ping and 4 longest-connected are protected). |
| **banman** (`p2p/banman.py`) | Ban score for protocol violations (malformed or oversized messages, INV before VERSION, floods); 100 = banned for 24 h. Bans are saved in `banlist.json`. RPC `setban`, `listbanned`, `clearbanned`; Peers tab right-click. |
| **Transaction relay** | `INV` (txid) -> `GETDATA` -> `TX`, then passed on to the other peers. A txid is never announced to a peer that already has it, and never requested twice at once. Nodes older than 1.5.9 do not know INV: they still receive the full `TX`. |
| **`mempool` message** | Once per start, when headers and blocks are in sync with the peers, the node asks up to 3 peers (those that announce `MEMPOOL`) for their mempool list, then fetches the transactions it does not have. Not repeated while the node keeps running. Answering is limited to one request per minute per address. |
| **Services** | The VERSION message announces every capability as a service bit: `NETWORK` or `NETWORK_LIMITED` (pruned), `P2P_V1`, `P2P_V2`, `RELAY_TX`, `RELAY_BLOCK`, `WITNESS`, `MEMPOOL`, `C1`, `C2`, `C3`, `C4`, `C5`, `P2PK`, `P2WSH`, `TMSG`. `getpeerinfo` returns `servicesnames` and `servicedetails`; each can be switched off with `service_<name>=0`. A peer that does not announce `P2P_V2` is treated as an older node. |
| **Peers tab** | Lists the peers only (no add-node box). Right-click a peer: Disconnect, Ban for 1 hour / 1 day / 1 week / 1 year, Copy address. The **Banned** view lists bans; right-click: Unban, Unban all. |

Compatibility: every new message type (`NOTFOUND`, `MEMPOOL`, `ADDR2`) is ignored by older nodes, the VERSION and
PING payloads only gained bytes at the end, and an older node's block download (a new connection per chunk, no
handshake) is still served, now with a per-address request limit.

Tests: `python scripts/test_p2p_v159.py` (addrman, banman, connman, messages, services, and two or three real
nodes exchanging INV / GETDATA / TX and the one-time mempool sync over local sockets) and `python scripts/test_peers.py`.

### getxpub (console only)

```
getxpub              all three types of account 0 (a bundle: type + path + xpub)
getxpub p2pkh        p2pkh xpub of account 0 (+ how to get other accounts)
getxpub 0            the three xpubs of account 0
getxpub 0 p2pkh      one xpub with its path
getxpub 1 p2pkh      another account: derived from the seed (the wallet must be open)
```

Account 0 is read from the wallet's `.tcb`; any other account is derived (`from_seed` > `derive_path` > `to_xpub`). There
is no single master xpub: the paths `m/44'/5353'/A'`, `m/49'/5353'/A'`, `m/84'/5353'/A'` are hardened, which a public key
cannot derive, so one xpub per type is returned. An xpub cannot spend but reveals every address and the balance.

### Wallet console commands

Four commands work on the **open wallet**, which only the GUI can see, so they are answered by the console and are not
available over the HTTP RPC port (`tencoin-cli`): `getxpub` (above), `importprivkey` (above), `dumpprivkey`,
`createtransaction`. `signrawtransaction` exists on both sides: the node signs with explicit private keys, the console
can also use the wallet. Private keys typed in the console (`importprivkey`, `signrawtransaction`) are replaced by
`********` in the echo and in the history; nothing here is ever written to a log.

A complete session:

```
> dumpprivkey savings
Label "savings" belongs to 2 addresses, so no key was shown. Run dumpprivkey with one of these addresses:
  tc1q....   p2wpkh   hd  m/84'/5353'/0'/0/2
  TCcc....   p2pkh    imported

> createtransaction "C:\Users\me\Desktop\transaction.txt"
{ "success": true, "status": "unsigned", "ready_to_sign": true, ... "transaction": { "hex": "0200...", ... },
  "next_step": "signrawtransaction \"<hex>\" adaptive" }

> signrawtransaction "0200..." adaptive
{ "hex": "0200...", "complete": true, "signed_inputs": 2, "total_inputs": 2, ... }

> sendrawtransaction "0200..."
"<txid>"
```

#### `dumpprivkey "address_or_label"`

Shows the private key (WIF) of one address of the open wallet. A valid address is looked up as an address; anything else
is a label (case-insensitive, surrounding spaces ignored; an empty label never matches). A label that belongs to **more
than one** address shows no key at all, only the list of its addresses (no password is asked): run the command again with
one of them. The wallet password is asked for again and the key is derived from the freshly decrypted wallet file; a key
that does not own its address is never shown. A watch-only wallet has no keys. The result:

```
{ "address": "...", "address_type": "p2wpkh", "label": "savings", "private_key": "<WIF>", "format": "WIF",
  "compressed": true, "source": "hd", "derivation_path": "m/84'/5353'/0'/0/2",
  "note": "Anyone who has this key can spend every coin sent to this address. Keep it secret. Re-import with: importprivkey \"<private_key>\" \"p2wpkh\"" }
```

`source` is `hd` or `imported` (`derivation_path` only for `hd`); `compressed` is `false` only for an imported key whose public
key is the uncompressed form (then the WIF is the 51-character form). `clear` wipes the console afterwards.

#### `signrawtransaction "<hex>" ( signers )`

| signers | meaning |
|---------|---------|
| *(omitted)* or `adaptive` | every input the open wallet owns, each signed with the key of its own address (HD addresses, imported keys, saved hash-lock secrets). Cannot be combined with other signers |
| `label:<name>` | only the inputs of the wallet addresses carrying that label |
| `address:<addr>` | only the inputs of that wallet address |
| `<WIF>`, `<64 hex>`, `privkey:<key>` | an explicit key; needs no wallet. A 64-hex key owns the three compressed address forms and the uncompressed P2PKH |

A string or a JSON array in single quotes: `signrawtransaction "0200..." '["label:a","address:tc1q..."]'`. An input that
belongs to a wallet address you did **not** name is `not_covered`; one that belongs to nobody given is `not_ours`; the rest
is still signed, so a second call with more signers completes the transaction (an input with a correct signature is kept,
whoever made it). A hash lock needs its secret saved in the wallet (File > UTXOs), a refund-lock coin is signed on the path
that is open now by the owner of that path, and a time lock that has not been reached is only a **warning** (the node will
refuse the transaction until then). Every signature is checked with the node's own verifier before it is reported.

#### `createtransaction "<file>"`

Reads a transaction description file, picks coins from the open wallet and returns an **unsigned** transaction with a full
report. It never signs and never broadcasts. The only things it writes are a reserved change address and, when the file holds
the secrets of hash-locked outputs, those secrets in the wallet's `.tcs` file (see *Secrets* below). The file is `.txt` or
`.json`, chosen by the extension, case-insensitive; nothing else is accepted. The path is taken exactly as typed: backslashes
and spaces are fine (`createtransaction C:\temp\new tx.txt`), and one pair of surrounding quotes is removed. Invisible
formatting characters are dropped from it, so a path pasted from Windows (Properties > Security, "Copy as path"), which can start with a hidden
U+202A mark, works from any folder; a relative path such as `pay.txt` is looked up in the node's working folder.

**Header fields**

| Field | Values | Default |
|-------|--------|---------|
| `version` | `1` | required |
| `network` | `main` | optional |
| `from` / `funding.sources` | `auto`, or `address:<addr>` / `label:<name>` items. Coins come **only** from these, never from other addresses | `auto` (the whole wallet) |
| `fee` | `auto` (the `estimatefee` value), `rate:<teno_per_byte>`, `fixed:<tenos>`. A rate above 5 times the *high* preset is refused | `auto` |
| `change` | `auto` (an unused internal address of the wallet is **reused**, a new one only if there is none), or an address | `auto` |
| `secrets_save` | `true` or `false` (in `.json`: a boolean). Whether the secrets the node knows are saved in the wallet's `.tcs` file | `true` (like the Send tab's *Save Secret*) |

**Output types** (amounts are integer Tenos, at least 546; a lock must still be in the future)

| `type` | required fields | creates |
|--------|-----------------|---------|
| `payment` | `to`, `amount_tenos` | an ordinary output |
| `timelock` | `to`, `amount_tenos`, `time_mode`, `lock_time` | C1 |
| `hashlock` | `to`, `amount_tenos`, *a secret* | C2 |
| `conditional` | `to`, `amount_tenos`, `time_mode`, `lock_time`, *a secret* | C3 |
| `hashlock_expiry` | `to`, `refund_address`, `amount_tenos`, *a secret*, `time_mode`, `expiry_time` | C4 |
| `timelock_hashlock_expiry` | `to`, `refund_address`, `amount_tenos`, *a secret*, `time_mode`, `lock_time`, `expiry_time` | C5 |

`time_mode` is the word `height` or `timestamp`. In `.json` the address field is `to_address`.
Every output may carry a `description` (at most 256 UTF-8 bytes, no control characters; absent or `""` means none). It is
echoed in the answer and is **not** part of the transaction; this wallet does not store it.

**TXT format**: blank lines and whole-line `#` comments are ignored; header lines `key=value` come first, then one output
per line, `type|field=value|...|description="text"`. The description is the last field; inside the quotes `\"` is a quote and
`\\` a backslash (no other escape), and it may contain spaces, `=` and `|`. A label with a comma or spaces at its ends cannot
be written in `from=`: use `address:` or JSON.

```
version=1
network=main

# funding sources: auto | address:<addr> | label:<name> (comma separated)
from=label:savings,address:tc1qexampleaddress0000000000000000000000
fee=auto
change=auto

payment|to=TRecipientAddress|amount_tenos=100000|description="Ordinary payment"
hashlock|to=THashlockAddress|amount_tenos=200000|secret_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|description="Release after secret verification"
timelock|to=TTimelockAddress|amount_tenos=300000|time_mode=height|lock_time=20000|description=""
conditional|to=TConditionalAddress|amount_tenos=400000|time_mode=timestamp|lock_time=1790000000|secret_hash=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789|description="Time and secret protected"
hashlock_expiry|to=TExpiryAddress|refund_address=TRefundAddress|amount_tenos=500000|secret_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|time_mode=timestamp|expiry_time=1790000000|description="Refund after expiry"
```

**JSON format** (unknown or duplicate keys are errors; amounts must be JSON integers):

```json
{
  "version": 1,
  "network": "main",
  "funding": { "sources": [ { "type": "label", "value": "savings" }, { "type": "address", "value": "tc1q..." } ] },
  "fee":    { "mode": "auto" },
  "change": { "address": "auto" },
  "outputs": [
    { "type": "payment", "to_address": "TRecipientAddress", "amount_tenos": 100000, "description": "Ordinary payment" },
    { "type": "timelock", "to_address": "TTimelockAddress", "amount_tenos": 300000, "time_mode": "height", "lock_time": 20000, "description": "" }
  ]
}
```

`funding.sources` is `"auto"` or a non-empty list; `fee` is `{"mode": "auto"}`, `{"mode": "rate", "value": "3.75"}` or
`{"mode": "fixed", "value": 2500}`. (The addresses above are placeholders; real ones must validate.)

**Secrets.** An output that carries a hash lock (`hashlock`, `conditional`, `hashlock_expiry`) names its secret in
**exactly one** of three ways; two of them, or none, is an error that names the output:

| Written as | Meaning |
|------------|---------|
| `secret_hash=<64 hex digits>` (`"secret_hash"` in `.json`) | the SHA-256 of a secret you hold. The node never sees the secret, so there is nothing for it to save |
| `secret=<text>` (`"secret"`) | the secret itself: 1 to 64 bytes, ends stripped, hashed exactly like the Send tab. Text that starts with `TCS-` must be a well-formed Tencoin secret with a correct checksum |
| `secret=<generate_new>` (`"secret": "<generate_new>"`) | the node makes a new secret, one per output, from the operating system's random generator (never `random`), in the 64-character `TCS-` format of the Send tab's *Generate* button |

A secret with a `|` in it cannot be written in a `.txt` file (use `.json`). A secret is never echoed in an error message.

`secrets_save` decides what happens to every secret the node **knows** (`secret=` and `secret=<generate_new>`):

* `true` (the default): the secrets are saved in the wallet's `.tcs` file under the transaction ID, vout by vout, the file
  that **File > My Secrets** shows and the node cleans when the coins are spent. They are also returned in the answer
  (the receiver needs the secret), with `"saved": true`. The `.tcs` file is not encrypted.
* `false`: nothing is saved. The secrets are returned in the answer with `"saved": false`, and each comes with a
  `SECRET_NOT_SAVED` warning: *back it up yourself*. For `hashlock` and `conditional` a lost secret means the output can
  **never** be spent (there is no refund path); for `hashlock_expiry` the receiver cannot redeem it, but the owner of the
  refund address can still reclaim the coins once the expiry is reached (that needs the private key of that address).
* an output given only a `secret_hash` is never an error: there is no secret to save, and when `secrets_save=true` is written
  in the file a note says so.

Nothing is saved unless the whole transaction was built successfully. A transaction with inputs that are not native p2wpkh
gets a new txid when it is signed, so a secret cannot yet be filed under it: that is reported as `"saved": false` (reason:
the transaction ID is not final) and the secret is in the answer, to be written down. Secrets are only ever shown in the
answer; the console keeps no log of it.

**Refund address** (`hashlock_expiry`). `refund_address=address:<addr>` is any valid address, including one that belongs
to **another wallet**: the wallet does not need its key to build the transaction, and a note says that reclaiming the coins
needs it. `refund_address=label:<name>` is a label of the **open wallet** (case-insensitive, like `from=`); it must name
exactly one address. A label that names none, or several, is an error (the node never picks one of several; it lists them
and asks for `address:<addr>`). In `.json`: `{ "type": "address", "value": "T..." }` or `{ "type": "label", "value": "recovery" }`.
A bare address (`refund_address=T...`, or a plain string in `.json`) still works.

```
version=1
secrets_save=true

hashlock|to=THashlockAddress|amount_tenos=200000|secret=<generate_new>|description="New generated secret"
conditional|to=TConditionalAddress|amount_tenos=300000|time_mode=height|lock_time=20000|secret=MySecret123|description="User supplied secret"
hashlock_expiry|to=TExpiryAddress|refund_address=label:refund-wallet|amount_tenos=400000|secret_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|time_mode=timestamp|expiry_time=1790000000|description="Existing hash with refund"
```

The first two outputs have a secret the node knows (and saves); the third has only a hash. The same in `.json`:

```json
{ "version": 1, "secrets_save": true,
  "outputs": [
    { "type": "hashlock", "to_address": "THashlockAddress", "amount_tenos": 200000, "secret": "<generate_new>" },
    { "type": "conditional", "to_address": "TConditionalAddress", "amount_tenos": 300000, "time_mode": "height", "lock_time": 20000, "secret": "MySecret123" },
    { "type": "hashlock_expiry", "to_address": "TExpiryAddress", "refund_address": { "type": "label", "value": "refund-wallet" },
      "amount_tenos": 400000, "secret_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "time_mode": "timestamp", "expiry_time": 1790000000 } ] }
```

A file is checked completely **before** anything is built, and the first problem is reported with its place:
`transaction.txt line 7: unknown field "amoun_tenos" for output type "payment"`, `$.outputs[2].lock_time: must be a positive
integer`, JSON syntax errors with line and column. Not enough funds in the named sources is an error that states what is
spendable (the node never takes coins from other addresses to cover a shortfall). Coins already spent by a pending
transaction, locked coins, immature coinbase and hash-locked coins without a saved secret are never selected.

**The answer** (every number is an integer in Tenos; `fee_rate_tenos_per_byte` is a decimal string):

```
{ "success": true, "status": "unsigned", "ready_to_sign": true, "source_file": "<absolute path>", "format": "txt", "network": "main",
  "transaction": { "hex": "<unsigned transaction>", "unsigned_txid": "...", "txid": null, "txid_is_final": false,
                   "size_unsigned_bytes": 312, "estimated_signed_size_bytes": 487, "fee_tenos": 2435,
                   "fee_rate_tenos_per_byte": "5", "total_input_tenos": 1500000, "total_output_tenos": 500000,
                   "change_tenos": 997565, "change_address": "tc1q...",
                   "inputs":  [ { "index": 0, "txid": "...", "vout": 0, "address": "...", "address_type": "p2wpkh", "amount_tenos": 1500000,
                                  "kind": "plain", "source": "label", "label": "savings", "signable": true } ],
                   "outputs": [ { "index": 0, "role": "payment", "type": "hashlock", "address": "...", "amount_tenos": 200000,
                                  "secret_hash": "...", "description": "..." },
                                { "index": 1, "role": "change", "type": "payment", "address": "tc1q...", "amount_tenos": 997565, "description": "" } ] },
  "signing_issues": [], "notes": [], "next_step": "signrawtransaction \"<hex>\" adaptive" }
```

When the node knows a secret, two more keys appear between `signing_issues` and `notes`:

```
  "secrets":  [ { "output_index": 0, "type": "hashlock", "secret": "TCS-...", "secret_hash": "<sha256 hex>",
                  "source": "generated", "saved": false } ],
  "warnings": [ { "code": "SECRET_NOT_SAVED", "output_index": 0, "reason": "secrets_save=false",
                  "message": "Output 0: its secret was not saved (secrets_save=false). Back it up securely. If it is lost, ..." } ],
```

`source` is `generated` or `provided`; `output_index` is the output's position in the transaction. A file with only
`secret_hash` outputs has neither key, exactly as before.

`total_input_tenos == total_output_tenos + change_tenos + fee_tenos` always; `fee_tenos` is the real fee of the transaction
(dust change folded into the fee included; then `change_tenos` is `0`), computed on the estimated **signed** size.
`txid` is only given (`txid_is_final: true`) when every input is native p2wpkh, because only then does signing leave the
txid unchanged. `ready_to_sign` is a report, not a failure: a watch-only wallet, a missing imported key or a hash lock
without its secret still gives a built transaction, with the reasons in `signing_issues`.

### Storage: blocks, index and chainstate

The node manages its block files itself, the way Bitcoin Core does, with Tencoin's own record format.

**Block files.** `blocks/blk00000.dat`, `blk00001.dat`, ... Each record is `magic(4) + size(4) + block`. A file never grows past
**128 MiB (134,217,728 bytes)**; the next block that would not fit starts the next file. Space is reserved in **16 MiB
(16,777,216 bytes)** chunks (`posix_fallocate`, or a sparse extension where that is not available), so a full disk is noticed
before a block is written, and a finished file is trimmed to its real size. The node computes all of this itself
(`utils/constants.py`: `MAX_BLOCKFILE_SIZE`, `BLOCKFILE_CHUNK_SIZE`). Undo data goes to the paired `revNNNNN.dat`
(1 MiB chunks); every undo record carries a double SHA-256 checksum.

**Block index** (`blocks/index/`). A LevelDB-format database: per block its hash, height, `nTx`, the file number and the
position of the block in `blk*.dat` and of its undo data in `rev*.dat`, the status (has data / has undo / failed /
disconnected), and the 80-byte header (which links it to its parent, so forks are kept); per file the block count, size
and the first and last height. The files are the ones a LevelDB directory has: `*.log`, `*.ldb`, `CURRENT`, `LOCK`,
`MANIFEST-*`.

**Chainstate** (`chainstate/`). The UTXO set, also in LevelDB format (not one `utxo.db`): every unspent output with all of
its Tencoin fields (conditional outputs C1-C5, secret hash, lock time, expiry time, refund script), the script indexes used by the wallet,
the address activity, and the height and hash of the last block applied.

The engine is a pure-Python implementation of the real LevelDB file format (write-ahead log, sorted tables with CRC32C,
MANIFEST/CURRENT, leveled compaction), so no native library is needed, and the files can be opened by real LevelDB.
`pip install crc32c` makes the checksums faster; it is optional.

**Crash safety.** A block is connected in this order: (1) the block is appended to `blk*.dat`; (2) its undo data to
`rev*.dat` and both are put in the index; (3) the block files and the index log are `fsync`ed; (4) **one atomic batch** updates
the chainstate (coins, address activity, "last applied block") and is `fsync`ed. The index is therefore never behind the
chainstate, and a power cut at any point leaves something the next start can repair:

| What was left behind | What the next start does |
|----------------------|--------------------------|
| A complete block that was written but not indexed | adopts it (it must extend a known block, have valid proof of work and merkle root) |
| A torn / half-written block record at the end of a file | zeroes it |
| Chainstate behind the chain (the block was stored, its batch did not commit) | rolls the chainstate **forward** |
| Chainstate ahead of the chain, or on a branch that lost | rolls the chainstate **back** with the undo data |
| Undo data missing, chainstate empty or damaged, index missing or damaged | rebuilds (a reindex) from the block files |
| A block that can not be read | cuts the chain just before it and keeps going |

A `dirty` flag is written when the databases are opened and replaced by `clean` only by a proper shutdown. After an unclean
shutdown both databases are verified end to end (every table is read back and its checksums are checked) and the newest blocks
are re-validated (`verifychain` level 3). What recovery did is logged (`Storage recovery: ...`) and kept in
`blockchain.recovery_log`. Damage to a file that is *at rest* after a clean shutdown (bit rot) is found when the damaged part
is first read; `--reindex-chainstate` or `--reindex` is the repair.

**Rollback.** `Blockchain.disconnect_tip()` and `rollback_to_height(h)` undo blocks with the undo data. The decision is
written to the index first (the block is marked *disconnected*), so a restart does not bring the block back, and a crash
half-way is finished by the next start.

**Command line options** (one-shot, never saved to `tencoin.conf`):

| Option | What it does |
|--------|--------------|
| `--reindex` | Rebuild the block index and the chainstate from the block files (the files are rewritten without orphans or torn tails) |
| `--reindex-chainstate` | Rebuild only the chainstate (the UTXO set) from the stored blocks |

(The environment variables `TENCOIN_REINDEX=1` and `TENCOIN_REINDEX_CHAINSTATE=1` do the same.) A reindex that is interrupted
is simply started again: the source files are kept until it finishes.

**Upgrading from the single-file layout.** A data directory with `blk00000.dat` and `utxo.db` (version 1.5.8 and older)
is migrated at the first start: the blocks are re-read, written into new files of at most 128 MiB, indexed, and the chainstate
is built. The old `blk00000.dat` and `utxo.db` are moved to `<datadir>/legacy-backup/` and left untouched; delete that folder
when you are satisfied. The first start takes about as long as a reindex.

**Limits to know about.** The chain (`Blockchain.blocks`) is still held in memory, as before; the block files are not read
lazily. Every block costs a few `fsync` calls. The Windows file-locking path of the engine (`LOCK`) has not been tested on
Windows.

## Testing

Run the full smoke test suite:

```bash
python scripts/test_node.py
```

Storage (block files, LevelDB engine, crash recovery, rollback, reindex, migration):

```bash
python scripts/test_storage.py           # 33 tests: simulated power cuts at every step, torn/corrupt files, rollback, reindex, legacy migration
```

Tests cover:

- Data directory layout  
- All major RPC methods via `dispatcher`  
- GUI mode (stdout suppressed, RPC still works)  

Wallet-side suites (run from the project root):

```bash
python scripts/test_timelock.py          # time lock (C1): input rules, UTC/local conversion, coin selection, Locked balance
python scripts/test_hashlock.py          # hash lock (C2): spend paths, secrets, File > UTXOs, Locked/Available, mempool
python scripts/test_duallock.py          # dual lock (C3): time AND secret, Send tab, File > UTXOs, full receive-and-spend story
python scripts/test_refundlock.py        # refund lock (C4): wire format, both paths on a real mined chain, mempool, wallet, RPC
python scripts/test_verifychain_conditional.py # verifychain's independent C1-C5 audit: bad spends found even with consensus switched off, damaged locks, the expiry boundary
python scripts/test_reorg_mempool.py     # disconnected blocks: their transactions return to the mempool (C4 refund/redeem boundaries, chained txs, maturity)
python scripts/test_preimage_position.py # where the preimage sits: P2SH, P2WSH, P2SH-P2WSH, signer, real chain, decoders
python scripts/test_fulllock_gui.py      # Send tab Full Lock button (needs PyQt5, runs offscreen)
python scripts/test_fulllock.py          # full lock (C5): three zones on both clocks, real chain, P2WSH multisig owners, mempool, wallet, txfile, RPC
python scripts/test_secrets.py           # Tencoin secrets, .tcs files, the secret watcher, File > My Secrets
python scripts/test_send_multi.py        # several recipients, send everything (Use available balance), gettransaction confirmations 0
python scripts/test_rpc_verbosity.py     # RPC verbosity 0-3 of the transaction commands and getblock, with C1/C2/C3/C4 and every script type
python scripts/test_message_window.py   # Sign/Verify Message window (fresh on reopen, cleared on wallet change, key-wallet addresses), dark debug window
python scripts/test_wallet_admin.py     # right click in Open Wallet: Change Password (checked, old file kept until proven), Rename Wallet, Delete Wallet (DELETE_<name>)
python scripts/test_overview_balances.py # Overview balances
python scripts/test_peers.py             # reconnecting to saved peers after a restart (local sockets)
python scripts/test_p2p_v159.py          # 1.5.9 P2P: addrman, banman, connman, INV relay, one-time mempool sync (local sockets)
python scripts/test_mempool_conflicts.py  # double spends in the mempool, clean-up when a block connects
python scripts/test_verifychain.py       # verifychain levels on a real mined chain; duplicate inputs / in-block double spends
python scripts/test_signing.py           # signing / full Send flow against the real Mempool
python scripts/test_history.py           # transaction history (.tch): kinds, pending, rescans, back-fill, reorg
python scripts/test_history_gui.py       # Overview box, Transactions tab, filters, comments (headless Qt)
python scripts/test_tmsg.py              # TMSG crypto + transaction + .tcm + the Inbox tab (headless Qt)
python scripts/test_console.py           # console parser / evaluation / history / completion / theme colours (no Qt needed)
python scripts/test_release.py           # version / About text / handshake user agent (no extra packages)
python scripts/test_startup.py           # start-up window: real progress steps, abandoned start, Help > About (headless Qt)
python scripts/test_rescan_getxpub.py    # Rescan (merge), getxpub, Receive duplicate guard, blocks directory
python scripts/test_restore.py           # no pre-derived addresses, Edit label, Restore Wallet (file / .tcb / recovery phrase)
python scripts/test_importprivkey.py     # WIF / Hex parsing + refusals, Restore from private key, change-to-own-address, importprivkey, safe save
python scripts/test_p2pk.py              # P2PK + getdescriptorinfo: parsing, signing, every conditional flag, importprivkey compressed|uncompressed
python scripts/test_links.py             # links in messages: finding, escaping, classifying (no previews, no network)
python scripts/test_dumpprivkey.py       # encode_wif round trip, dumpprivkey (HD + imported, labels, wrong password, watch-only)
python scripts/test_signrawtransaction.py   # signrawtransaction: keys / adaptive / label / address, locks, C4, masking, node RPC
python scripts/test_createtransaction.py    # createtransaction: TXT + JSON parser, builds, funding, fees, pipeline into the real mempool
python scripts/test_console_wallet_commands.py   # the console's dumpprivkey / createtransaction / signrawtransaction wiring (fake Qt, no display needed)
```

Expected output ends with:

```
All tests passed.
```

---

## Building with PyInstaller

**Prerequisites:** `pip install -e ".[gui]"` and `pip install pyinstaller`

**Windows (recommended):**

```powershell
.\scripts\build_windows.ps1
```

Or manually:

```powershell
pip install -e ".[gui]"
pip install pyinstaller
python scripts/test_node.py
pyinstaller --noconfirm --clean tencoin.spec
```

**Output:** `dist/Tencoin-Qt/Tencoin-Qt.exe` (windowed, no console)

The spec uses `launcher.py` as entry point and bundles hidden imports for PyQt5, `dns`, `ecdsa`, and all `tencoin` submodules.

**Runtime data** for packaged builds still uses `%APPDATA%\Tencoin` (not the install folder).

---

## Project layout

```
tencoin-node/
├── README.md                 # This file
├── setup.py                  # Package & entry points
├── run.py                    # Simple daemon launcher
├── launcher.py               # PyInstaller entry (GUI)
├── COPYING                   # MIT license text
├── tencoin.spec              # PyInstaller spec
├── node1.py                  # Legacy monolithic reference
├── scripts/                  # Install, test, build helpers
└── tencoin/
    ├── __main__.py           # CLI/GUI/daemon entry
    ├── node/
    │   ├── node_controller.py
    │   ├── config.py
    │   ├── logger.py
    │   └── shutdown.py
    ├── blockchain/
    ├── utxo/
    ├── mempool/
    ├── p2p/
    ├── rpc/
    │   ├── commands.py
    │   ├── dispatcher.py
    │   └── server.py
    ├── gui/
    ├── utils/
    │   ├── paths.py
    │   ├── console.py
    │   └── constants.py
    └── transaction/
```

---

## Troubleshooting

### `Connection refused` on port 10110

The node may be using a **different P2P port** after a config change, but `peers.db` still lists old `ip:10110` entries. Fix:

- Restart the node after changing `p2p_port` in `tencoin.conf`  
- Use `addnode <ip>:<correct_port>`  
- Or remove stale peers from `peers.db` (with node stopped)

### GUI console commands show no output

Ensure you are on a build that includes the `pyqtSignal`-based console fix. Commands should print their result in the Console window (Windows > Console). Check `tencoin.log` if something fails silently in GUI mode.

### `tencoin-cli` cannot connect

- Confirm the node is running (`tencoind` or GUI)  
- Match `--rpcport` / `rpc_port` in config (default `10111`)  
- Use the same `--datadir` as the running node  

### RPC port in use

The server tries ports `rpc_port` through `rpc_port + 10`. Check logs for `RPC server listening on ...`.

### PyInstaller missing modules

Rebuild with the provided `tencoin.spec` (hidden imports list). If a new submodule is added, append it to `hiddenimports` in the spec file.

### Wallet / signing

The node itself has no wallet: over the RPC port `signrawtransaction` signs with private keys you give it, and everything that needs the open wallet (`dumpprivkey`, `createtransaction`, `signrawtransaction ... adaptive|label:|address:`) lives in the GUI console. See *Wallet console commands*.

---

## Network parameters (reference)

| Parameter | Value |
|-----------|--------|
| Max supply | 10,000,000 TEC |
| Initial block reward | 50 TEC |
| Halving interval | 100,000 blocks |
| Coinbase maturity | 100 confirmations |
| Difficulty adjustment | Every 2016 blocks (from height 12096) |
| Target block time | 120s (early) / 300s (after difficulty start) |
| Dust limit | 546 tenos |

---

## License

MIT License — see the file `COPYING`. This software is provided as-is; use at your own risk when handling real funds.

---

## Contributing

1. Install with `pip install -e ".[gui]"`  
2. Run `python scripts/test_node.py` before submitting changes  
3. Match existing code style and keep RPC behavior consistent via `tencoin/rpc/dispatcher.py`
