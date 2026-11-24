#!/usr/bin/env python3
"""
Run Tencoin Core from source (no PATH entry required).

Examples:
  python scripts/run_node.py --daemon
  python scripts/run_node.py --gui
  python scripts/run_node.py --cli getblockchaininfo
  python scripts/run_node.py -D C:\\TencoinData --gui
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Run Tencoin Core (source tree)")
    parser.add_argument("--mode", "-m", choices=["daemon", "gui", "cli"], default="daemon")
    parser.add_argument("--datadir", "-D", type=str, default=None)
    parser.add_argument("--port", "-p", type=int, default=None)
    parser.add_argument("--rpcport", "-r", type=int, default=None)
    parser.add_argument("command", nargs="*", help="RPC command (cli mode)")
    args, extra = parser.parse_known_args()

    cmd = [sys.executable, "-m", "tencoin"]

    if args.mode == "gui":
        cmd.append("--gui")
    elif args.mode == "cli":
        cmd.append("--cli")
    else:
        cmd.append("--daemon")

    if args.datadir:
        cmd.extend(["--datadir", args.datadir])
    if args.port:
        cmd.extend(["--port", str(args.port)])
    if args.rpcport:
        cmd.extend(["--rpcport", str(args.rpcport)])

    if args.mode == "cli":
        rpc_cmd = args.command or extra
        if not rpc_cmd:
            rpc_cmd = ["help"]
        cmd.extend(rpc_cmd)
    elif extra:
        cmd.extend(extra)

    print("Running:", " ".join(cmd))
    raise SystemExit(subprocess.call(cmd, cwd=str(ROOT)))


if __name__ == "__main__":
    main()
