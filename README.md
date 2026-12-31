# Tencoin (TEC)

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Network](https://img.shields.io/badge/Network-Mainnet-green.svg)](#network-parameters)
[![Latest release](https://img.shields.io/github/v/release/tencoinorg/tencoin)](https://github.com/tencoinorg/tencoin/releases/latest)

**Tencoin (TEC)** is a decentralized peer-to-peer cryptocurrency that combines Bitcoin's proven UTXO architecture with native consensus-enforced conditional transactions.

Tencoin enables secure value transfers, timelocks, hashlocks, refundable payments, and secret-based redemption directly at the transaction output level without requiring smart contracts, external execution environments, or trusted intermediaries.

🌐 Official website: https://tencoin.org

📄 Whitepaper: **[Tencoin Whitepaper](./whitepaper/tencoin.pdf)**

---

## Table of Contents

* [Network Parameters](#network-parameters)
* [Key Features](#key-features)
* [Download](#download)
* [Running a Node](#running-a-node)
* [Building from Source](#building-from-source)
* [Genesis Block](#genesis-block)
* [Contributing](#contributing)
* [Security](#security)
* [License](#license)

---

## Network Parameters

| Parameter            | Value                   |
| -------------------- | ----------------------- |
| Ticker               | TEC                     |
| Consensus            | Proof-of-Work (SHA-256) |
| Maximum Supply       | 10,000,000 TEC          |
| Block Time           | 5 minutes               |
| Initial Block Reward | 50 TEC                  |
| Halving Interval     | Every 100,000 blocks    |
| Smallest Unit        | Teno                    |
| P2P Port             | 10110                   |
| RPC Port             | 10111                   |

---

## Key Features

### Native Conditional Outputs

Coins can be spent only when predefined conditions are satisfied. Supported transaction types include:

* Standard UTXO transfers
* Timelock outputs
* Hashlock outputs
* Refundable transfers
* Secret-code protected payments

All conditions are validated by every full node and enforced by consensus.

### Proof-of-Work Security

Blocks are secured through SHA-256 Proof-of-Work. The valid chain with the greatest cumulative work is the authoritative one.

### UTXO-Based Architecture

Tencoin follows the UTXO model pioneered by Bitcoin, which gives deterministic validation, transparent ownership tracking and efficient transaction verification.

### JSON-RPC Interface

A JSON-RPC interface is available for wallet software, block explorers, monitoring tools, application integrations and node management.

---

## Download

Ready-made builds are on the [Releases page](https://github.com/tencoinorg/tencoin/releases/latest):

* **Windows 10/11 (64-bit):** `tencoin-core-<version>-win64-setup.exe`
* **Linux (x86_64):** `tencoin-core-<version>-linux-x86_64.tar.gz`

To verify a download, compare its SHA-256 hash with the `SHA256SUMS` file of the same release:

* Windows: `Get-FileHash <file>`
* Linux: `sha256sum <file>`

---

## Running a Node

| Program       | Purpose                                              |
| ------------- | ---------------------------------------------------- |
| `tencoin-qt`  | Graphical wallet with a built-in full node           |
| `tencoind`    | Full node without a graphical interface (for servers) |
| `tencoin-cli` | Command-line JSON-RPC client                         |

On a desktop, start **Tencoin Core** (`tencoin-qt`). The node runs inside the wallet.

On a server:

```bash
./tencoind
```

Then, in another terminal:

```bash
./tencoin-cli getblockchaininfo
```

Do not run `tencoind` and `tencoin-qt` at the same time on the same data directory.

| Operating system | Data directory       |
| ---------------- | -------------------- |
| Windows          | `%APPDATA%\Tencoin`  |
| Linux            | `~/.tencoin`         |

**Back up your wallet and recovery phrase.**

---

## Building from Source

The source code of Tencoin Core is in the [`core`](./core) directory. The Rust toolchain is pinned in `core/rust-toolchain.toml`, and [rustup](https://rustup.rs) installs it automatically.

```bash
git clone https://github.com/tencoinorg/tencoin.git
cd tencoin/core
```

### Windows

Install [Git](https://git-scm.com/download/win), [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) (with **Desktop development with C++**) and [rustup](https://rustup.rs), then run:

```powershell
cargo build --release --features gui
```

The programs are created in `target\release\`.

### Linux (Debian / Ubuntu)

```bash
sudo apt install build-essential curl git libx11-dev libxcb1-dev libxkbcommon-dev libgl1-mesa-dev
cargo build --release --features gui
```

The programs are created in `target/release/`.

To build only the node and the command-line client, leave out `--features gui`.

Installer and archive scripts, tests and benchmarks are described in [core/README.md](./core/README.md).

---

## Genesis Block

As in Bitcoin, the outputs of the genesis block are not part of the UTXO set and can never be spent.

Signed information about the genesis block is in [genesis_block.md](./genesis_block.md). To check its signature:

```bash
gpg --import KEYS.asc
gpg --verify genesis_block.md.sig genesis_block.md
```

---

## Contributing

Contributions, code reviews, bug reports, testing and protocol discussions are welcome. Please open an issue or submit a pull request.

## Security

Please report vulnerabilities privately through the [Security tab](https://github.com/tencoinorg/tencoin/security), not in a public issue.

---

## License

Tencoin Core is dual-licensed under either of the following, at your option:

* [Apache License, Version 2.0](./core/LICENSE-APACHE)
* [MIT License](./core/LICENSE-MIT)

SPDX-License-Identifier: `MIT OR Apache-2.0`

See [NOTICE](./core/NOTICE) for additional notices.