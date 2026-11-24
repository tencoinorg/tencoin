"""
Tencoin Core RPC console -- modelled on the Bitcoin Core console.

  * both syntaxes:  getblockhash 0   /   getblockhash(0)   /   getblock(getblockhash(0) 1)[tx][0]
  * quoting like a shell, every word typed from the RPC table (gui/console_core.py, rpc_spec.py)
  * Up / Down history, Tab completion, a usage hint for the command being typed
  * Ctrl+L / Clear console, font size buttons, copy from the transcript
  * colours follow the application's light / dark theme (also for text already on screen)
  * `help`, `help <command>`, `help-console`; getxpub / importprivkey / dumpprivkey / createtransaction / verifychain
    are answered here, and signrawtransaction too (it can use the open wallet, which the node cannot see)
"""

import json
import queue
import threading
from typing import Dict, Any, List

try:
    from PyQt5.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QTextEdit, QLineEdit, QLabel, QListWidget, QListWidgetItem,
        QDialog, QProgressBar, QInputDialog, QPushButton, QShortcut,
    )
    from PyQt5.QtCore import Qt, pyqtSignal, pyqtSlot
    from PyQt5.QtGui import QFont, QTextCursor, QKeyEvent, QKeySequence
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from . import console_core as core
from . import themes
from .. import rpc_spec
from ..rpc.command_list import RPC_COMMANDS
from ..blockchain.replay import validate_verify_args
from ..wallet import xpub as wallet_xpub
from ..wallet import importprivkey_cmd
from ..wallet import dumpkey_cmd
from ..wallet import createtx
from ..wallet import signtx_cmd
from ..wallet import rawsign
from ..wallet import imported as wallet_imported
from ..wallet import privkey as wallet_privkey
from ..wallet.tcw import TCWAuthError, TCWError

# Commands the console answers itself (they need the open wallet, which the node's RPC knows nothing about).
# (signrawtransaction is NOT here: it is also a node RPC, which only the console can extend with the open wallet.)
LOCAL_COMMANDS = ("getxpub", "importprivkey", "dumpprivkey", "createtransaction")
CONSOLE_ONLY = ("clear", "help-console")
CONSOLE_COMMANDS = sorted(set(RPC_COMMANDS) | set(LOCAL_COMMANDS) | set(CONSOLE_ONLY))
LOCAL_USAGE = {
    "getxpub": "getxpub ( account type )",
    "importprivkey": 'importprivkey "private_key" ( "type" "label" "compressed|uncompressed" )',
    "dumpprivkey": 'dumpprivkey "address_or_label"',
    "createtransaction": 'createtransaction "file.txt | file.json"',
    "signrawtransaction": 'signrawtransaction "hex" ( adaptive | label:<n> | address:<addr> | private_key ... )',
    "clear": "clear",
    "help-console": "help-console",
}

MIN_FONT, MAX_FONT, DEFAULT_FONT = 7, 28, 10


class VerifyChainDialog(QDialog):
    """
    Small modeless progress window shown while `verifychain` runs, styled after
    Bitcoin Core's own block-verification splash: a short label, a progress bar,
    and nothing else -- it closes itself as soon as verification finishes.
    """

    def __init__(self, total_blocks: int, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Tencoin Core")
        self.setFixedSize(380, 110)
        self.setWindowModality(Qt.NonModal)
        self.setWindowFlags((self.windowFlags() | Qt.CustomizeWindowHint) & ~Qt.WindowCloseButtonHint)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        self.label = QLabel("Verifying blocks...")
        self.label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, max(1, total_blocks))
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        layout.addWidget(self.progress_bar)

        self.detail_label = QLabel("")
        self.detail_label.setAlignment(Qt.AlignCenter)
        self.detail_label.setStyleSheet("color: #888888; font-size: 9pt;")
        layout.addWidget(self.detail_label)

    def update_progress(self, checked: int, total: int, height: int):
        self.progress_bar.setRange(0, max(1, total))
        self.progress_bar.setValue(checked)
        self.detail_label.setText(f"Block {checked} of {total}  (height {height})")


class CommandLineEdit(QLineEdit):
    """The input line. Up / Down = history (or the suggestion list while it is open), Tab = complete, Ctrl+L = clear."""

    def __init__(self, parent_console):
        super().__init__(parent_console)
        self.parent_console = parent_console

    def keyPressEvent(self, event: QKeyEvent):
        console = self.parent_console
        key, mods = event.key(), event.modifiers()
        if key == Qt.Key_L and mods & Qt.ControlModifier:
            console.clear_screen()
            return
        if key == Qt.Key_Tab or key == Qt.Key_Backtab:
            console.complete_with_tab()
            return
        if console.suggestions_visible():
            if key == Qt.Key_Down:
                console.move_suggestion(1)
                return
            if key == Qt.Key_Up:
                console.move_suggestion(-1)
                return
            if key in (Qt.Key_Return, Qt.Key_Enter) and console.suggestion_selected():
                console.accept_suggestion()          # only when one was picked with the arrow keys
                return
            if key == Qt.Key_Escape:
                console.hide_suggestions()
                return
        if key == Qt.Key_Up:
            console.history_up()
            return
        if key == Qt.Key_Down:
            console.history_down()
            return
        super().keyPressEvent(event)


class ConsoleWidget(QWidget):
    output_ready = pyqtSignal(str, str)
    _verify_progress = pyqtSignal(int, int, int)
    _verify_finished = pyqtSignal(bool, str, int, int)
    _wallet_changed = pyqtSignal(object)         # importprivkey saved a key: the updated wallet payload

    def __init__(self, node_controller=None, parent=None):
        if not QT_AVAILABLE:
            raise ImportError("PyQt5 is required for GUI mode")

        super().__init__(parent)
        self.node_controller = node_controller
        # returns the open wallet (main_window.current_wallet); set by MainWindow. Used by getxpub.
        self.wallet_provider = lambda: None
        # also set by MainWindow, for importprivkey: where the wallets live, the node's UTXO set,
        # and what to call (on the GUI thread) with the updated wallet once a key has been saved
        self.data_dir_provider = lambda: None
        self.utxo_set_provider = lambda: None
        self.wallet_updated = lambda wallet: None
        self._importing = False
        self._busy = set()                           # wallet commands still running: dumpprivkey, createtransaction, signrawtransaction
        self._history = core.History()
        self._entries: List[tuple] = []              # (kind, text): what is on screen, so a theme change can redraw it
        self._font_size = DEFAULT_FONT
        self._suggestions: List[str] = []
        self._suggestion_start = 0
        self._suggestion_picked = False

        # RPC commands run one after the other, in the order they were typed, off the GUI thread
        self._jobs: "queue.Queue" = queue.Queue()
        threading.Thread(target=self._job_loop, daemon=True).start()

        self.output_ready.connect(self._print_output)
        self._wallet_changed.connect(self._on_wallet_changed)
        self._verify_dialog = None
        self._verify_progress.connect(self._on_verify_progress)
        self._verify_finished.connect(self._on_verify_finished)
        self._setup_ui()
        self._apply_theme()
        self._print_welcome()

    # ------------------------------------------------------------------ UI
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        bar = QHBoxLayout()
        bar.addStretch(1)
        self.smaller_btn = QPushButton("A\u2212")
        self.bigger_btn = QPushButton("A+")
        self.clear_btn = QPushButton("Clear console")
        self.smaller_btn.setToolTip("Smaller font (Ctrl+-)")
        self.bigger_btn.setToolTip("Bigger font (Ctrl++)")
        self.clear_btn.setToolTip("Clear the console (Ctrl+L)")
        for button in (self.smaller_btn, self.bigger_btn):
            button.setFixedWidth(38)
        for button in (self.smaller_btn, self.bigger_btn, self.clear_btn):
            button.setAutoDefault(False)
            button.setFocusPolicy(Qt.NoFocus)
            bar.addWidget(button)
        self.smaller_btn.clicked.connect(lambda: self.change_font(-1))
        self.bigger_btn.clicked.connect(lambda: self.change_font(1))
        self.clear_btn.clicked.connect(self.clear_screen)
        layout.addLayout(bar)

        self.output_area = QTextEdit()
        self.output_area.setObjectName("consoleOutput")
        self.output_area.setReadOnly(True)
        self.output_area.setContextMenuPolicy(Qt.CustomContextMenu)
        self.output_area.customContextMenuRequested.connect(self._output_menu)
        layout.addWidget(self.output_area, 1)

        self.suggestion_popup = QListWidget()
        self.suggestion_popup.setObjectName("consoleSuggestions")
        self.suggestion_popup.setMaximumHeight(130)
        self.suggestion_popup.setFocusPolicy(Qt.NoFocus)
        self.suggestion_popup.itemClicked.connect(self._on_suggestion_clicked)
        self.suggestion_popup.hide()
        layout.addWidget(self.suggestion_popup)

        row = QHBoxLayout()
        self.prompt_label = QLabel(">")
        self.prompt_label.setObjectName("consolePrompt")
        self.input_line = CommandLineEdit(self)
        self.input_line.setObjectName("consoleInput")
        self.input_line.setPlaceholderText("Type a command (Tab completes, \u2191\u2193 history, help-console for the syntax)")
        self.input_line.textChanged.connect(self._on_text_changed)
        self.input_line.returnPressed.connect(self._execute_command)
        row.addWidget(self.prompt_label)
        row.addWidget(self.input_line, 1)
        layout.addLayout(row)

        self.hint_label = QLabel("")
        self.hint_label.setObjectName("consoleHint")
        layout.addWidget(self.hint_label)

        self.setFocusProxy(self.input_line)
        for sequence, delta in (("Ctrl++", 1), ("Ctrl+=", 1), ("Ctrl+-", -1)):
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.setContext(Qt.WidgetWithChildrenShortcut)
            shortcut.activated.connect(lambda d=delta: self.change_font(d))
        self._apply_font()

    def _apply_font(self):
        font = QFont("Consolas", self._font_size)
        font.setStyleHint(QFont.Monospace)
        font.setFixedPitch(True)
        self.output_area.setFont(font)
        self.output_area.document().setDefaultFont(font)
        self.input_line.setFont(font)
        self.prompt_label.setFont(font)
        small = QFont(font)
        small.setPointSize(max(7, self._font_size - 1))
        self.hint_label.setFont(small)
        self.suggestion_popup.setFont(small)

    def change_font(self, delta: int):
        size = max(MIN_FONT, min(MAX_FONT, self._font_size + delta))
        if size != self._font_size:
            self._font_size = size
            self._apply_font()
            self._render()

    def focus_input(self):
        self.input_line.setFocus()

    def showEvent(self, event):
        super().showEvent(event)
        self.focus_input()

    # ------------------------------------------------------------------ theme
    def _apply_theme(self):
        self._palette = core.palette(themes.is_dark())
        self.setStyleSheet(core.stylesheet(self._palette))

    def on_theme_changed(self):
        """Called by themes.apply_theme: new colours for the widgets AND for the text already printed."""
        self._apply_theme()
        self._render()

    # ------------------------------------------------------------------ transcript
    def _render(self):
        self.output_area.clear()
        for kind, text in self._entries:
            self.output_area.append(core.entry_html(kind, text, self._palette))
        self._scroll_to_end()

    def _scroll_to_end(self):
        self.output_area.moveCursor(QTextCursor.End)
        bar = self.output_area.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _add(self, kind: str, text: str):
        self._entries.append((kind, text))
        if len(self._entries) > core.TRANSCRIPT_LIMIT + 200:
            del self._entries[:200]
            self._render()
            return
        self.output_area.append(core.entry_html(kind, text, self._palette))
        self._scroll_to_end()

    def _print_welcome(self):
        self._add("info", core.WELCOME)
        self._add("warning", core.WARNING)

    def clear_screen(self):
        self._entries = []
        self.output_area.clear()
        self._print_welcome()
        self.focus_input()

    def _output_menu(self, pos):
        menu = self.output_area.createStandardContextMenu()
        menu.addSeparator()
        menu.addAction("Clear console", self.clear_screen)
        menu.exec_(self.output_area.mapToGlobal(pos))

    @pyqtSlot(str, str)
    def _print_output(self, text: str, style: str = "normal"):
        """Add text to the transcript. style: error | command | result | info | warning | normal."""
        if text == "":
            return
        self._add("result" if style == "normal" else style, text)

    # ------------------------------------------------------------------ input line: hint, suggestions, history
    def _on_text_changed(self, text: str):
        self.hint_label.setText(core.signature_hint(text, LOCAL_USAGE))
        start, matches = core.completions(text, CONSOLE_COMMANDS)
        if matches:
            self._show_suggestions(start, matches)
        else:
            self.hide_suggestions()

    def _show_suggestions(self, start: int, matches: List[str]):
        self._suggestions = matches
        self._suggestion_start = start
        self._suggestion_picked = False
        self.suggestion_popup.clear()
        for m in matches:
            self.suggestion_popup.addItem(QListWidgetItem(m))
        self.suggestion_popup.setCurrentRow(-1)
        self.suggestion_popup.show()

    def hide_suggestions(self):
        self._suggestions = []
        self._suggestion_picked = False
        self.suggestion_popup.hide()

    def suggestions_visible(self) -> bool:
        return self.suggestion_popup.isVisible() and bool(self._suggestions)

    def suggestion_selected(self) -> bool:
        return self._suggestion_picked and self.suggestion_popup.currentRow() >= 0

    def move_suggestion(self, delta: int):
        if not self._suggestions:
            return
        row = self.suggestion_popup.currentRow()
        if row < 0:
            row = 0 if delta > 0 else len(self._suggestions) - 1
        else:
            row = max(0, min(len(self._suggestions) - 1, row + delta))
        self._suggestion_picked = True
        self.suggestion_popup.setCurrentRow(row)

    def _apply_completion(self, command: str):
        text = self.input_line.text()
        tail = " " if self._suggestion_start == 0 or text[:self._suggestion_start].strip().lower() == "help" else ""
        self.input_line.setText(text[:self._suggestion_start] + command + tail)
        self.hide_suggestions()
        self.input_line.setFocus()

    def accept_suggestion(self):
        row = self.suggestion_popup.currentRow()
        if 0 <= row < len(self._suggestions):
            self._apply_completion(self._suggestions[row])

    def _on_suggestion_clicked(self, item: QListWidgetItem):
        self._apply_completion(item.text())

    def complete_with_tab(self):
        text = self.input_line.text()
        start, matches = core.completions(text, CONSOLE_COMMANDS)
        if not matches:
            return
        if len(matches) == 1:
            self._suggestions, self._suggestion_start = matches, start
            self._apply_completion(matches[0])
            return
        common = core.common_prefix(matches)
        if len(common) > len(text) - start:
            self.input_line.setText(text[:start] + common)         # extends; the list stays for the next Tab
        else:
            self.move_suggestion(1)          # ambiguous: Tab walks through the matches, Enter applies the highlighted one

    def history_up(self):
        previous = self._history.previous(self.input_line.text())
        if previous is not None:
            self.input_line.setText(previous)

    def history_down(self):
        following = self._history.next()
        if following is not None:
            self.input_line.setText(following)

    # ------------------------------------------------------------------ running commands
    def _execute_command(self):
        text = self.input_line.text().strip()
        if not text:
            return

        # A private key is never echoed or remembered: it is replaced by ******** in both
        # (importprivkey's argument, and every key-shaped word of signrawtransaction).
        shown_text = importprivkey_cmd.mask_secrets(text)
        self._history.add(shown_text)
        self.input_line.clear()
        self.hide_suggestions()
        self._add("command", shown_text)

        first = text.split(None, 1)[0].lower()
        if first == "importprivkey":                 # its own parser (shlex); the key never goes through ours
            self._run_importprivkey(text)
            return
        if first == "dumpprivkey":                   # its own parser too: a label may hold spaces
            self._run_dumpprivkey(text)
            return
        if first == "createtransaction":             # the RAW line: a Windows path (C:\temp\new tx.txt) is not shell-quoted
            self._run_createtransaction(text)
            return

        try:
            call = core.parse(text)
        except core.ParseError as e:
            if first == "signrawtransaction":        # the line may hold a private key: never repeat any part of it
                self._add("error", "Parse error: the signrawtransaction command line is malformed (details are not "
                                   "shown because the line may contain a private key). Check the quotes and brackets.")
            else:
                self._add("error", str(e))
            return

        name = call.name.lower()
        words = [a.text for a in call.args if isinstance(a, core.Lit)]
        nested = any(isinstance(a, core.Call) for a in call.args)
        if name in ("clear", "help-console", "getxpub") and (nested or call.lookups):
            self._add("error", f"Error: '{name}' can only be used on its own")
            return

        if name == "signrawtransaction" and not nested and not call.lookups:
            self._run_signrawtransaction(call)       # adaptive / label: / address: need the open wallet; keys work anywhere
        elif name == "clear":
            self.clear_screen()
        elif name == "help-console":
            self._add("result", core.HELP_CONSOLE)
        elif name == "getxpub":
            self._run_getxpub(words)
        elif name == "help":
            self._show_help(words[0].lower() if words else "")
        elif name == "verifychain" and not nested and not call.lookups:
            try:
                params = core.build_params("verifychain", call.args)
            except core.RPCError as e:
                self._add("error", core.format_error(e.message, e.code))
                return
            self._run_verifychain(params.get("checklevel", 3), params.get("nblocks", 6), bool(params.get("verbose", False)))
        else:
            self._run_rpc(call)

    def _show_help(self, command: str):
        if not command:
            body, _, footer = rpc_spec.format_help().rpartition("\n")       # footer = 'Use "help <command>" ...'
            self._add("result", body + "\n\n== Wallet (console only) ==\n"
                      + LOCAL_USAGE["getxpub"] + "\n" + LOCAL_USAGE["importprivkey"] + "\n"
                      + LOCAL_USAGE["dumpprivkey"] + "\n" + LOCAL_USAGE["createtransaction"] + "\n"
                      + LOCAL_USAGE["signrawtransaction"] + "   (also a node command; here it can use the wallet)"
                      + "\n\n== Console ==\nclear\nhelp-console\n\n" + footer)
        elif command == "importprivkey":
            self._add("result", importprivkey_cmd.HELP)
        elif command == "dumpprivkey":
            self._add("result", dumpkey_cmd.HELP)
        elif command == "createtransaction":
            self._add("result", createtx.HELP)
        elif command == "signrawtransaction":
            self._add("result", signtx_cmd.HELP)
        elif command == "getxpub":
            self._add("result", wallet_xpub.HELP)
        elif command == "clear":
            self._add("result", "clear\n\nClears the console (Ctrl+L does the same).")
        elif command == "help-console":
            self._add("result", "help-console\n\nExplains the syntax this console accepts.")
        else:
            try:
                self._add("result", rpc_spec.format_help(command))
            except ValueError as e:
                self._add("error", core.format_error(str(e), -32602))

    def _run_rpc(self, call):
        if not self.node_controller:
            self._add("error", "Error: Node not connected")
            return
        self._jobs.put(call)

    def _invoke(self, name: str, params: Dict[str, Any]):
        node = self.node_controller
        if node is None:
            raise core.RPCError("Node not connected", None)
        result = node.rpc_call(name, params)
        if isinstance(result, dict) and result.get("error") and set(result) <= {"error", "code"}:
            raise core.RPCError(str(result["error"]), result.get("code"))
        return result

    def _job_loop(self):
        while True:
            call = self._jobs.get()
            try:
                value = core.evaluate(call, self._invoke, LOCAL_COMMANDS + CONSOLE_ONLY + ("help", "verifychain"))
                self.output_ready.emit(core.format_result(value), "result")
            except core.RPCError as e:
                self.output_ready.emit(core.format_error(e.message, e.code), "error")
            except Exception as e:                                   # never let one command kill the worker
                self.output_ready.emit(core.format_error(str(e), -32603), "error")

    def _run_getxpub(self, args: list):
        """getxpub [account] [type]: answered here, from the open wallet (see wallet/xpub.py)."""
        try:
            result = wallet_xpub.run(self.wallet_provider(), args)
        except wallet_xpub.GetXpubError as e:
            self._print_output(str(e), "error")
            return
        except Exception as e:
            self._print_output(f"getxpub failed: {e}", "error")
            return
        self._print_output(json.dumps(result, indent=2, ensure_ascii=False), "result")

    def _run_verifychain(self, checklevel: int, nblocks: int, verbose: bool = False):
        if not self.node_controller:
            self._print_output("Error: Node not connected", "error")
            return
        if self._verify_dialog is not None:
            self._print_output("verifychain is already running", "error")
            return

        try:
            checklevel, nblocks = validate_verify_args(checklevel, nblocks)
        except ValueError as e:
            self._print_output(f"verifychain: {e}", "error")
            return

        blockchain = self.node_controller.blockchain
        height = blockchain.get_height()
        total = height + 1 if (nblocks <= 0 or checklevel >= 4) else min(nblocks, height + 1)

        self._verify_verbose = verbose
        self._verify_dialog = VerifyChainDialog(total, self)
        self._verify_dialog.show()
        self.input_line.setEnabled(False)

        def on_progress(checked, total_blocks, block_height):
            self._verify_progress.emit(checked, total_blocks, block_height)

        def run():
            try:
                result = blockchain.verify_chain_detailed(checklevel, nblocks, progress_callback=on_progress)
                self._verify_finished.emit(bool(result), "", checklevel, nblocks)
            except Exception as e:
                self._verify_finished.emit(False, str(e), checklevel, nblocks)

        threading.Thread(target=run, daemon=True).start()

    @pyqtSlot(int, int, int)
    def _on_verify_progress(self, checked: int, total: int, height: int):
        if self._verify_dialog is not None:
            self._verify_dialog.update_progress(checked, total, height)

    @pyqtSlot(bool, str, int, int)
    def _on_verify_finished(self, ok: bool, error: str, checklevel: int, nblocks: int):
        if self._verify_dialog is not None:
            self._verify_dialog.close()
            self._verify_dialog = None
        self.input_line.setEnabled(True)
        self.input_line.setFocus()
        if error:
            self._print_output(error, "error")
        else:
            detail = getattr(self.node_controller.blockchain, "last_verify_result", None) if self.node_controller else None
            if getattr(self, "_verify_verbose", False) and detail is not None:
                report = detail.to_dict()                          # verbose=true: the full report, like the RPC
                report["valid"] = report.pop("ok")
                self._print_output(json.dumps(report, indent=2), "result" if ok else "error")
            elif ok:
                self._print_output("true", "result")              # success is just `true`, like the RPC
            else:
                report = {"valid": False}
                if detail is not None:
                    report["error_height"] = detail.error_height
                    report["reason"] = detail.reason
                self._print_output(json.dumps(report, indent=2), "error")

    @pyqtSlot(object)
    def _on_wallet_changed(self, wallet):
        self.wallet_updated(wallet)

    def _begin(self, name: str) -> bool:
        """One run of each wallet command at a time (they work in threads)."""
        if name in self._busy:
            self._print_output(f"{name}: the previous run is still working.", "error")
            return False
        self._busy.add(name)
        return True

    def _run_dumpprivkey(self, command_text: str):
        """
        dumpprivkey "address_or_label": shows the private key (WIF) of one address of the open wallet
        (see wallet/dumpkey_cmd.py). The target is resolved first, with no password and no secret (an ambiguous
        label stops right there); then the wallet password is asked for, and the slow part (decrypting the wallet
        file again) runs in a thread. The key is printed once, never logged, and `clear` wipes it.
        """
        try:
            argument = dumpkey_cmd.parse_command(command_text)
            wallet = self.wallet_provider()
            row = dumpkey_cmd.resolve_target(wallet, argument)
        except dumpkey_cmd.DumpKeyError as e:
            self._print_output(str(e), "error")
            return
        except Exception as e:
            self._print_output(f"dumpprivkey failed: {e}", "error")
            return

        name = (wallet or {}).get("_name") or (wallet or {}).get("name") or "this wallet"
        password, ok = QInputDialog.getText(
            self, "dumpprivkey",
            f"Password of wallet \"{name}\" (needed to show the private key of {row['address']}):",
            QLineEdit.Password)
        if not ok:
            self._print_output("dumpprivkey cancelled; nothing was shown.", "info")
            return
        if not password:
            self._print_output("dumpprivkey: the wallet password is needed. Nothing was shown.", "error")
            return
        if not self._begin("dumpprivkey"):
            return

        def work():
            try:
                result = dumpkey_cmd.dump_private_key(wallet, password, row)
            except TCWAuthError:
                self.output_ready.emit("dumpprivkey: wrong wallet password. Nothing was shown.", "error")
            except dumpkey_cmd.DumpKeyError as e:
                self.output_ready.emit(str(e), "error")
            except TCWError as e:
                self.output_ready.emit(f"dumpprivkey failed: {e}\nNothing was shown.", "error")
            except Exception as e:
                self.output_ready.emit(f"dumpprivkey failed: {e}\nNothing was shown.", "error")
            else:
                self.output_ready.emit(dumpkey_cmd.warning_line(), "info")
                self.output_ready.emit(json.dumps(result, indent=2, ensure_ascii=False), "result")
            finally:
                self._busy.discard("dumpprivkey")

        threading.Thread(target=work, daemon=True).start()

    def _run_createtransaction(self, command_text: str):
        """
        createtransaction "<file>": reads the file, picks coins from the open wallet and prints an UNSIGNED
        transaction with its report (see wallet/createtx.py). Reading the file and building run in a thread.
        Never signs, never broadcasts.
        """
        node = self.node_controller
        if node is None:
            self._print_output("Error: Node not connected", "error")
            return
        try:
            createtx.parse_console_path(command_text)           # a usage error is reported before any thread starts
        except createtx.CreateTxError as e:
            self._print_output(str(e), "error")
            return
        if not self._begin("createtransaction"):
            return
        wallet = self.wallet_provider()

        def work():
            try:
                result = createtx.run(command_text, wallet, getattr(node, "blockchain", None), getattr(node, "mempool", None))
            except createtx.CreateTxError as e:
                self.output_ready.emit(str(e), "error")
            except Exception as e:
                self.output_ready.emit(f"createtransaction failed: {e}", "error")
            else:
                self.output_ready.emit(json.dumps(result, indent=2, ensure_ascii=False), "result")
            finally:
                self._busy.discard("createtransaction")

        threading.Thread(target=work, daemon=True).start()

    def _run_signrawtransaction(self, call):
        """
        signrawtransaction "<hex>" ( signers ): signs with the open wallet (adaptive / label: / address:) and/or
        explicit private keys (see wallet/rawsign.py, wallet/signtx_cmd.py). Never broadcasts. The node's own RPC
        (tencoin-cli) takes explicit keys only; nothing here is sent to it.
        """
        node = self.node_controller
        if node is None:
            self._print_output("Error: Node not connected", "error")
            return
        try:
            params = core.build_params("signrawtransaction", call.args)
        except core.RPCError as e:
            self._add("error", core.format_error(e.message, e.code))
            return
        tx_hex = (params.get("hex") or params.get("hexstring") or params.get("hex_string")
                  or params.get("tx_hex") or params.get("rawtx") or "")
        signers = params.get("signers") if params.get("signers") is not None else params.get("privkeys")
        if not self._begin("signrawtransaction"):
            return
        wallet = self.wallet_provider()

        def work():
            try:
                result = signtx_cmd.run(wallet, tx_hex, signers, getattr(node, "blockchain", None), getattr(node, "mempool", None))
            except rawsign.SignerError as e:
                self.output_ready.emit(core.format_error(str(e), -32602), "error")
            except Exception as e:                          # a key is never part of any message
                self.output_ready.emit(core.format_error(f"signrawtransaction failed: {e}", -32603), "error")
            else:
                self.output_ready.emit(json.dumps(result, indent=2, ensure_ascii=False), "result")
            finally:
                self._busy.discard("signrawtransaction")

        threading.Thread(target=work, daemon=True).start()

    def _run_importprivkey(self, command_text: str):
        """
        importprivkey "<private_key>" "<type>" "<label>" "<compressed|uncompressed>": adds the key to the OPEN wallet (see
        wallet/imported.py). Answered here, not by the node: the key must not leave the GUI.
        The key is checked first (nothing is asked or saved for a bad one); then the wallet
        password is asked for, and the slow part (re-encrypting the wallet file) runs in a thread.
        """
        if self._importing:
            self._print_output("importprivkey: another import is still running.", "error")
            return
        try:
            key, type_text, label, compression_text = importprivkey_cmd.parse_command(command_text)
            compressed = wallet_privkey.normalize_compression(compression_text)
            parsed = wallet_privkey.apply_compression(wallet_privkey.parse_private_key(key), compressed)
            addr_type = wallet_privkey.normalize_import_type(type_text)
            wallet_privkey.derive_address(parsed, addr_type)        # e.g. uncompressed key + SegWit type
        except (importprivkey_cmd.ImportCommandError, wallet_privkey.PrivateKeyError) as e:
            self._print_output(str(e), "error")
            return

        wallet = self.wallet_provider()
        data_dir = self.data_dir_provider()
        name = (wallet or {}).get("_name") or (wallet or {}).get("name")
        if not wallet or not name or not wallet.get("_tcb_path") or data_dir is None:
            self._print_output(
                "importprivkey: no wallet is open. Open one first (File > Wallet > Open Wallet), "
                "or make a new wallet from this key with File > Wallet > Restore Wallet > "
                "Restore from private key.", "error")
            return

        password, ok = QInputDialog.getText(
            self, "importprivkey",
            f"Password of wallet \"{name}\" (the wallet file is saved again with the new key in it):",
            QLineEdit.Password)
        if not ok:
            self._print_output("importprivkey cancelled; nothing was saved.", "info")
            return
        if not password:
            self._print_output("importprivkey: the wallet password is needed. Nothing was saved.", "error")
            return

        utxo_set = self.utxo_set_provider()
        self._importing = True

        def work():
            try:
                result = wallet_imported.import_private_key(
                    data_dir, name, password, key, addr_type, label, utxo_set, compressed=compressed)
            except TCWAuthError:
                self.output_ready.emit("importprivkey: wrong wallet password. Nothing was saved.", "error")
            except (wallet_privkey.PrivateKeyError, wallet_imported.KeyImportError, TCWError) as e:
                self.output_ready.emit(f"importprivkey failed: {e}\nNothing was saved.", "error")
            except Exception as e:
                self.output_ready.emit(f"importprivkey failed: {e}\nThe wallet file was not changed.", "error")
            else:
                self.output_ready.emit(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), "result")
                self._wallet_changed.emit(result.wallet)
            finally:
                self._importing = False

        threading.Thread(target=work, daemon=True).start()
