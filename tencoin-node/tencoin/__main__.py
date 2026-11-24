#!/usr/bin/env python3
"""
Tencoin Core - Main entry point
"""

import os
import sys
import argparse
import json
import socket
import time
from pathlib import Path

# Add parent directory to path if running directly
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent.parent))

from tencoin.utils.paths import get_default_data_dir, resolve_data_dir, ensure_data_layout
from tencoin.utils.console import configure_stdio_for_mode, restore_stdio


def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        prog="tencoin",
        description="Tencoin Core - Full node for Tencoin cryptocurrency",
        add_help=False
    )
    
    parser.add_argument("--help", "-h", action="store_true", help="Show this help message")
    parser.add_argument("--version", "-V", action="store_true", help="Print version and exit")
    
    # Mode selection
    parser.add_argument("--daemon", "-d", action="store_true", help="Run as daemon (no GUI)")
    parser.add_argument("--gui", "-g", action="store_true", help="Run with GUI (requires PyQt5)")
    parser.add_argument("--cli", "-c", action="store_true", help="Run as CLI client")
    
    # Data and network options
    parser.add_argument("--datadir", "-D", type=str, default=None, help="Specify data directory")
    parser.add_argument("--port", "-p", type=int, default=None, help="P2P port (default: 10110)")
    parser.add_argument("--rpcport", "-r", type=int, default=None, help="RPC port (default: 10111)")
    parser.add_argument("--rpcbind", type=str, default=None, help="Bind RPC to specific IP (default: 127.0.0.1)")
    parser.add_argument("--maxconnections", "-m", type=int, default=None, help="Maximum number of peer connections")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    parser.add_argument("--reindex", action="store_true",
                        help="Rebuild the block index (blocks/index) and the chainstate from the block files")
    parser.add_argument("--reindex-chainstate", action="store_true", dest="reindex_chainstate",
                        help="Rebuild only the chainstate (the UTXO set) from the stored blocks")
    
    # CLI command
    parser.add_argument("command", nargs="*", help="RPC command to execute (when using --cli)")
    
    return parser.parse_args()


def print_version():
    """Print version information"""
    from tencoin import release
    print(f"{release.PRODUCT_NAME} version {release.VERSION}")
    print(release.COPYRIGHT)
    print(f"License {release.LICENSE} - This is free software")


def print_help():
    """Print help message"""
    help_text = """
Tencoin Core - Full node for Tencoin cryptocurrency

Usage:
    python -m tencoin [OPTIONS]
    tencoind [OPTIONS]
    tencoin-qt [OPTIONS]
    tencoin-cli <command> [params]

Options:
    --help, -h          Show this help message
    --version, -V       Print version and exit
    
    --daemon, -d        Run as daemon (no GUI)
    --gui, -g           Run with GUI (requires PyQt5)
    --cli, -c           Run as CLI client
    
    --datadir, -D DIR   Specify data directory
    --port, -p PORT     P2P port (default: 10110)
    --rpcport, -r PORT  RPC port (default: 10111)
    --rpcbind IP        Bind RPC to specific IP (default: 127.0.0.1)
    --maxconnections, -m N  Maximum number of peer connections
    --debug             Enable debug logging
    --reindex           Rebuild the block index and the chainstate from the block files
    --reindex-chainstate  Rebuild only the chainstate (the UTXO set)

Examples:
    python -m tencoin --daemon
    python -m tencoin --gui
    python -m tencoin --cli getblockchaininfo
    tencoin-cli getblockcount
    tencoind --datadir=/path/to/data

RPC Commands (see: tencoin-cli help):
    Blockchain: getblockchaininfo, getblockcount, getbestblockhash, getblock,
                getblockhash, getdifficulty, getblockstats, getchaintips,
                getchaintxstats, gettxoutsetinfo
    Network: getnetworkinfo, getpeerinfo, addnode, disconnectnode
    Mempool: getmempoolinfo, getrawmempool, sendrawtransaction, estimatefee
    Transactions: decoderawtransaction, signrawtransaction (private keys given on the command line)
    Wallet: getbalance, validateaddress, listunspent, getpublickey, scanhdaccount
    Control: getinfo, uptime, stop, help

GUI console only (they need the open wallet, which the node's RPC cannot see):
    getxpub, importprivkey, dumpprivkey, createtransaction "<file>"
    and signrawtransaction with adaptive / label:<name> / address:<addr> signers
"""
    print(help_text)


def _prepare_config(args, *, gui: bool):
    from tencoin.node.config import ConfigManager

    data_dir = ensure_data_layout(resolve_data_dir(args.datadir))
    config = ConfigManager(data_dir)
    if args.port:
        config.config["p2p_port"] = args.port
    if args.rpcport:
        config.config["rpc_port"] = args.rpcport
    if args.rpcbind:
        config.config["rpc_bind"] = args.rpcbind
    if args.maxconnections:
        config.config["max_connections"] = args.maxconnections
    if args.debug:
        config.config["log_level"] = "DEBUG"
    config.config["daemon"] = not gui
    config.config["gui_enabled"] = gui
    config.save()
    # One-shot options: they apply to this start only and are deliberately NOT saved to tencoin.conf
    # (a saved --reindex would rebuild the whole database on every start).
    config.runtime = {
        "reindex": bool(getattr(args, "reindex", False)),
        "reindex_chainstate": bool(getattr(args, "reindex_chainstate", False)),
    }
    return data_dir, config


def run_daemon(args):
    """Run node as daemon (without GUI)"""
    from tencoin.node.node_controller import NodeController

    configure_stdio_for_mode("daemon")
    print("Starting Tencoin Core daemon...")

    data_dir, config = _prepare_config(args, gui=False)
    
    controller = NodeController(data_dir, config)

    try:
        controller.start()
        rpc_port = config.get("rpc_port")
        if controller.rpc_server and controller.rpc_server.actual_port:
            rpc_port = controller.rpc_server.actual_port

        print(f"\n{'=' * 50}")
        print("Tencoin Core Daemon Started")
        print(f"{'=' * 50}")
        print(f"Data directory: {data_dir}")
        print(f"P2P port: {config.get('p2p_port')}")
        print(f"RPC port: {rpc_port}")
        print("\nPress Ctrl+C to stop")
        print(f"{'=' * 50}\n")

        # Ctrl+C, SIGTERM and the "stop" RPC only request a shutdown; it is carried out here.
        while controller.running and not controller.wait_for_shutdown_request(1):
            pass

    except KeyboardInterrupt:
        pass

    print("\nShutting down...")
    controller.shutdown_gracefully()
    print("Node stopped")


def run_gui(args):
    """Run node with GUI (no terminal logging — see tencoin.log in datadir)."""
    configure_stdio_for_mode("gui")

    try:
        from PyQt5.QtWidgets import QApplication, QMessageBox
        from tencoin.gui.main_window import MainWindow
        from tencoin.gui.startup_window import StartupWindow
    except ImportError:
        restore_stdio()
        print("ERROR: PyQt5 is required for GUI mode")
        print("Install with: pip install -e \".[gui]\"")
        sys.exit(1)

    from tencoin.node.node_controller import NodeController
    from tencoin.gui.themes import apply_theme
    from tencoin.utils.startup import StartupAborted

    app = QApplication(sys.argv)
    app.setApplicationName("Tencoin Core")
    from tencoin.gui.resources import get_app_icon
    icon = get_app_icon()
    if icon:
        app.setWindowIcon(icon)

    # The start-up window tells, step by step, what the node is doing (see utils/startup.py).
    splash = StartupWindow()
    splash.show_centered()
    report = splash.report
    controller = None

    try:
        report("Loading configuration...")
        data_dir, config = _prepare_config(args, gui=True)
        apply_theme(app, bool(config.get("gui_dark_mode", False)))

        controller = NodeController(data_dir, config, progress=report)

        # Python only runs a signal handler (Ctrl+C in the terminal) when it gets control; this idle
        # timer gives it that regularly while Qt's event loop is running.
        from PyQt5.QtCore import QTimer
        app._signal_heartbeat = QTimer()
        app._signal_heartbeat.timeout.connect(lambda: None)
        app._signal_heartbeat.start(200)

        report("Loading user interface...")
        window = MainWindow(controller, data_dir)
        controller.start(progress=report)
    except StartupAborted:
        # the start-up window was closed: like a shutdown request, nothing is started
        splash.finish()
        _abandon_startup(controller)
        restore_stdio()
        sys.exit(0)
    except Exception as e:
        splash.finish()
        _abandon_startup(controller)
        try:
            from tencoin.node.logger import get_logger
            get_logger().exception("Error during initialization")
        except Exception:
            pass
        QMessageBox.critical(None, "Tencoin Core", f"Error during initialization:\n\n{e}")
        restore_stdio()
        sys.exit(1)

    window.show()
    splash.finish()

    code = app.exec_()
    restore_stdio()
    sys.exit(code)


def _abandon_startup(controller):
    """Start-up stopped half way: let go of the databases (best effort; the process exits right after)."""
    if controller is None:
        return
    for step in (controller.stop, getattr(controller.blockchain, "close", None)):
        try:
            if step:
                step()
        except Exception:
            pass


def run_cli(args):
    """Delegate to the standalone client (tencoin.cli), forwarding the old-style flags."""
    from tencoin.cli import main as cli_main

    argv = []
    if args.datadir:
        argv.append(f"-datadir={args.datadir}")
    if args.rpcport:
        argv.append(f"-rpcport={args.rpcport}")
    if args.rpcbind:
        argv.append(f"-rpcconnect={args.rpcbind}")
    argv += list(args.command or [])
    cli_main(argv)


def main():
    """Main entry point"""
    args = parse_arguments()
    
    if args.help:
        print_help()
        return
    
    if args.version:
        print_version()
        return
    
    if args.cli or (args.command and len(args.command) > 0):
        run_cli(args)
    elif args.gui:
        run_gui(args)
    elif args.daemon:
        run_daemon(args)
    else:
        if os.name == 'nt' or os.environ.get('DISPLAY'):
            print("No mode specified, starting with GUI...")
            run_gui(args)
        else:
            print("No display detected, running in daemon mode")
            run_daemon(args)


def run_daemon_entry():
    """Setuptools entry: tencoind"""
    configure_stdio_for_mode("daemon")
    args = parse_arguments()
    args.daemon = True
    args.gui = False
    if args.help:
        print_help()
        return
    if args.version:
        print_version()
        return
    if args.cli or (args.command and len(args.command) > 0):
        run_cli(args)
    else:
        run_daemon(args)


def run_gui_entry():
    """Setuptools entry: tencoin-qt"""
    args = parse_arguments()
    args.gui = True
    args.daemon = False
    if args.help:
        restore_stdio()
        print_help()
        return
    if args.version:
        restore_stdio()
        print_version()
        return
    if args.cli or (args.command and len(args.command) > 0):
        run_cli(args)
    else:
        run_gui(args)


def run_cli_entry():
    """Setuptools entry: tencoin-cli (kept for compatibility; prefer tencoin.cli:main)"""
    from tencoin.cli import main as cli_main
    cli_main()


if __name__ == "__main__":
    main()
