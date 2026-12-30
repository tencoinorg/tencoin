# Tencoin Core

Tencoin Core is the full node and wallet of the Tencoin (TEC) network, written in Rust.

| Program | Purpose |
|---|---|
| `tencoin-qt` | Graphical wallet with a built-in full node |
| `tencoind` | Full node without a graphical interface (servers) |
| `tencoin-cli` | Command-line JSON-RPC client |

## Download

Most users do not need to build anything. Get the latest version from the
[Releases page](https://github.com/tencoinorg/tencoin/releases/latest):

- **Windows 10/11 (64-bit):** Download `tencoin-core-<version>-win64-setup.exe` and run it.
- **Linux (x86_64):** Download `tencoin-core-<version>-linux-x86_64.tar.gz` and extract it.

To verify a download, compare its SHA-256 hash with `SHA256SUMS.txt` from the same release:

- Windows: `Get-FileHash <file>`
- Linux: `sha256sum <file>`

## Running

Start **Tencoin Core** from the Start menu (or run `tencoin-qt`). The node starts inside the wallet and synchronizes with the network.

Do not run `tencoind` at the same time on the same data directory.

On a server:

```sh
./tencoind
./tencoin-cli getblockchaininfo
```

| Item | Value |
|---|---|
| Data directory (Windows) | `%APPDATA%\Tencoin` |
| Data directory (Linux) | `~/.tencoin` |
| P2P port | 10110 |
| RPC port | 10111 |

**Back up your wallet and recovery phrase.** Uninstalling does not remove the data directory.

## Performance

Both tests include signature verification.

| Test | Blocks | Signatures | Threads | Time | Blocks per second |
|---|---:|---:|---:|---:|---:|
| Sync between two nodes | 18,390 | 72,437 | 12 | 2.82 s | about 6,500 |
| Block processing without network | 18,391 | 72,437 | 12 | 2.10 s | about 8,700 |

In the sync test, a new node downloaded the entire chain from a fully synchronized node.

Measurements were performed on Windows, with one run per test. Synchronization over the internet will usually be slower.

Detailed results:

- [sync_benchmark.json](sync_benchmark.json)
- [Benchmark.json](Benchmark.json)

### Running the sync benchmark

To measure performance on your own machine:

```sh
cargo run --release --example bench_sync -- --source <directory with blk00000.dat> --blocks 18000 --par 1,2,4,6,8,0 --workdir <directory on the disk to measure>
```

The benchmark feeds blocks through `NodeState::p2p_submit_block` into an empty data directory and compares two storage strategies:

1. Synchronization after every block.
2. Batched synchronization.

The resulting `Benchmark.json` includes execution time, fsync calls and duration, synchronization barriers, seconds per 1,000 blocks, and bottleneck hints.

## Building from source

The Rust toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it automatically.

Clone the repository:

```sh
git clone https://github.com/tencoinorg/tencoin.git
cd tencoin/core
```

### Windows

Requirements:

1. [Git](https://git-scm.com/download/win)
2. [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with **Desktop development with C++**
3. [rustup](https://rustup.rs)
4. [NSIS 3](https://nsis.sourceforge.io/) (only to make the installer)

Build the node and CLI:

```powershell
cargo build --release
```

Build the node, CLI and graphical wallet:

```powershell
cargo build --release --features gui
```

The resulting executables are located in `target\release\`.

Build the Windows installer:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
```

The installer is generated at:

```text
dist\tencoin-core-<version>-win64-setup.exe
```

### Linux (Debian / Ubuntu)

Install the required dependencies:

```sh
sudo apt install build-essential curl git libx11-6 libxcb1 libxkbcommon-x11-0 libgl1
```

Install Rust:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Build the node, CLI and graphical wallet:

```sh
bash scripts/build-linux.sh
```

Build without the graphical wallet:

```sh
bash scripts/build-linux.sh --no-gui
```

The executables are generated in `target/release/`, and the distributable archive is generated in `dist/`.

### Tests

Run the complete test suite:

```sh
bash scripts/test-all.sh
```

Run library tests:

```sh
cargo test --lib
```

Run storage bulk and crash-recovery tests:

```sh
cargo test --test storage_bulk
```

Run parallel signature verification tests:

```sh
cargo test --test sigpool_batch
```

## Security

Please report vulnerabilities privately through the
[Security tab](https://github.com/tencoinorg/tencoin/security), rather than disclosing them in a public issue.

## License

Copyright (c) 2026-2027 A.Sh

Tencoin Core is dual-licensed under either of the following licenses, at your option:

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

SPDX-License-Identifier: `MIT OR Apache-2.0`

The Apache-2.0 text in `LICENSE-APACHE` is the unmodified standard license text.

Conditional outputs are a first for this blockchain. The owner states that these mechanisms are patented and will publish the relevant patent information separately. See [NOTICE](NOTICE).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work, as defined in the Apache-2.0 license, is dual-licensed under the same licenses, without any additional terms or conditions.