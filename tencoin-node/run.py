#!/usr/bin/env python3
"""Simple launcher for Tencoin Core (daemon with status line, or GUI with --gui)."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))


def main():
    if "--gui" in sys.argv:
        from tencoin.__main__ import parse_arguments, run_gui
        args = parse_arguments()
        args.gui = True
        args.daemon = False
        run_gui(args)
        return

    from tencoin.utils.paths import ensure_data_layout, resolve_data_dir
    from tencoin.utils.console import configure_stdio_for_mode
    from tencoin.node.node_controller import NodeController
    from tencoin.node.config import ConfigManager

    configure_stdio_for_mode("daemon")
    data_dir = ensure_data_layout(resolve_data_dir(None))

    print("=" * 50)
    print("Tencoin Core Node")
    print("=" * 50)
    print(f"Data directory: {data_dir}")
    print("=" * 50)

    config = ConfigManager(data_dir)
    config.config["daemon"] = True
    config.config["gui_enabled"] = False
    config.save()

    node = NodeController(data_dir, config)

    try:
        node.start()
        print("\nNode is running! Press Ctrl+C to stop.\n")

        while node.running:
            status = node.get_status()
            print(
                f"\rHeight: {status.get('height', 0)} | "
                f"Peers: {status.get('connections', 0)} | "
                f"Mempool: {status.get('mempool_count', 0)} | "
                f"Sync: {'yes' if status.get('syncing') else 'no'}",
                end="",
            )
            # Ctrl+C, SIGTERM and the "stop" RPC only request a shutdown; it is carried out here.
            if node.wait_for_shutdown_request(2):
                break

        print("\n\nShutting down safely...")
        node.shutdown_gracefully()
        print("Node stopped.")

    except KeyboardInterrupt:
        print("\n\nShutting down safely...")
        node.shutdown_gracefully()
        print("Node stopped.")
    except Exception as e:
        print(f"\nError: {e}")
        node.stop()


if __name__ == "__main__":
    main()
