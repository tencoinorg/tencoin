#!/usr/bin/env python3
"""
Entry point for tencoin-qt — always starts GUI (no console on Windows).
Use this instead of gui_scripts which may fall back to daemon on some installs.
"""

import sys


def main():
    import os
    os.environ["TENCOIN_GUI"] = "1"

    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.kernel32.FreeConsole()
        except Exception:
            pass

    from tencoin.utils.console import configure_stdio_for_mode, restore_stdio
    configure_stdio_for_mode("gui")

    from tencoin.__main__ import parse_arguments, print_help, print_version, run_gui, run_cli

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
        restore_stdio()
        configure_stdio_for_mode("cli")
        run_cli(args)
        return

    run_gui(args)


if __name__ == "__main__":
    main()
