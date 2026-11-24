"""
Logic of the RPC console, with no Qt in it (so it is unit-tested without a display).

The console follows the Bitcoin Core console. Both command syntaxes are accepted:

    getblockhash 0                          standard syntax: words separated by spaces or commas
    getblockhash(0)                         parenthesised syntax
    getblock(getblockhash(0) 1)             commands can be nested (parenthesised syntax only)
    getblock(getblockhash(0) 1)[tx]         a named result can be picked with [key]
    getblock(getblockhash(0),1)[tx][0]      ... and a list element with [index]

Quoting works like a shell: "double" quotes allow \\" \\\\ \\n \\t escapes, 'single' quotes keep
everything (so a JSON argument is written '["tc1q..."]'), and a backslash outside quotes takes the
next character literally.

Each word is converted to the type its parameter has in tencoin.rpc_spec (the same table the
server and tencoin-cli use), so `getblock 100 2` sends the integers 100 and 2 and
`getblock 000...f` sends a hash.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .. import rpc_spec

MAX_DEPTH = 8                     # nesting limit of name(name(name(...)))
HISTORY_LIMIT = 200
TRANSCRIPT_LIMIT = 2000           # entries kept on screen


class ParseError(Exception):
    """The command line is malformed."""


class RPCError(Exception):
    """A command failed (JSON-RPC style: message + code)."""

    def __init__(self, message: str, code: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.code = code


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class Lit:
    """A word typed by the user (still text)."""

    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = text

    def __repr__(self):
        return f"Lit({self.text!r})"

    def __eq__(self, other):
        return isinstance(other, Lit) and other.text == self.text


class Call:
    """name(args...)[lookup]..."""

    __slots__ = ("name", "args", "lookups", "paren")

    def __init__(self, name: str, args: Optional[list] = None, lookups: Optional[list] = None, paren: bool = False):
        self.name = name
        self.args: List[Union[Lit, "Call"]] = args or []
        self.lookups: List[str] = lookups or []
        self.paren = paren

    def __repr__(self):
        return f"Call({self.name!r}, {self.args!r}, {self.lookups!r})"

    def __eq__(self, other):
        return (isinstance(other, Call) and other.name == self.name and other.args == self.args
                and other.lookups == self.lookups)


_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_ESCAPES_DQ = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "'": "'"}


class _Parser:
    def __init__(self, text: str):
        self.s = text
        self.i = 0

    # -- helpers
    def eof(self) -> bool:
        return self.i >= len(self.s)

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def skip_space(self):
        while not self.eof() and self.s[self.i].isspace():
            self.i += 1

    def skip_separators(self):
        while not self.eof() and (self.s[self.i].isspace() or self.s[self.i] == ","):
            self.i += 1

    def read_name(self) -> str:
        m = _NAME_RE.match(self.s, self.i)
        if not m:
            return ""
        self.i = m.end()
        return m.group(0)

    def next_is_nested_call(self) -> bool:
        m = _NAME_RE.match(self.s, self.i)
        return bool(m) and m.end() < len(self.s) and self.s[m.end()] == "("

    # -- literal words
    def read_word(self, stop: str) -> str:
        """One word. `stop` = unquoted characters (besides whitespace and comma) that end it."""
        out: List[str] = []
        while not self.eof():
            ch = self.s[self.i]
            if ch.isspace() or ch == "," or ch in stop:
                break
            if ch == "\\":
                self.i += 1
                if self.eof():
                    raise ParseError("Parse error: a backslash needs a character after it")
                out.append(self.s[self.i])
                self.i += 1
            elif ch == "'":
                end = self.s.find("'", self.i + 1)
                if end < 0:
                    raise ParseError("Parse error: unterminated ' quote")
                out.append(self.s[self.i + 1:end])
                self.i = end + 1
            elif ch == '"':
                self.i += 1
                while True:
                    if self.eof():
                        raise ParseError('Parse error: unterminated " quote')
                    c = self.s[self.i]
                    if c == "\\":
                        self.i += 1
                        if self.eof():
                            raise ParseError('Parse error: unterminated " quote')
                        e = self.s[self.i]
                        out.append(_ESCAPES_DQ.get(e, "\\" + e))
                        self.i += 1
                    elif c == '"':
                        self.i += 1
                        break
                    else:
                        out.append(c)
                        self.i += 1
            else:
                out.append(ch)
                self.i += 1
        return "".join(out)

    def word_starts_here(self) -> bool:
        return not self.eof() and not self.s[self.i].isspace() and self.s[self.i] != ","

    # -- commands
    def parse_line(self) -> Call:
        self.skip_space()
        name = self.read_name()
        if not name:
            raise ParseError("Parse error: a command name was expected")
        if self.peek() == "(":
            call = self.parse_parenthesised(name, 1)
            self.skip_space()
            if not self.eof():
                raise ParseError(f"Parse error: unexpected text after the command: {self.s[self.i:self.i + 20]!r}")
            return call
        if self.peek() and not self.peek().isspace() and self.peek() != ",":
            raise ParseError(f"Parse error: unexpected character {self.peek()!r} after '{name}'")
        call = Call(name)
        while True:
            self.skip_separators()
            if self.eof():
                break
            call.args.append(Lit(self.read_word(stop="")))
        return call

    def parse_parenthesised(self, name: str, depth: int) -> Call:
        if depth > MAX_DEPTH:
            raise ParseError(f"Parse error: commands are nested more than {MAX_DEPTH} deep")
        assert self.peek() == "("
        self.i += 1
        call = Call(name, paren=True)
        while True:
            self.skip_separators()
            if self.eof():
                raise ParseError("Parse error: missing ) at the end of the command")
            if self.peek() == ")":
                self.i += 1
                break
            if self.next_is_nested_call():
                inner = self.read_name()
                call.args.append(self.parse_parenthesised(inner, depth + 1))
            else:
                if not self.word_starts_here():
                    raise ParseError("Parse error: an argument was expected")
                word = self.read_word(stop=")")
                call.args.append(Lit(word))
        while self.peek() == "[":
            end = self.s.find("]", self.i)
            if end < 0:
                raise ParseError("Parse error: missing ] in a result lookup")
            key = self.s[self.i + 1:end].strip()
            if not key:
                raise ParseError("Parse error: empty [] in a result lookup")
            call.lookups.append(key)
            self.i = end + 1
        return call


def parse(text: str) -> Call:
    """Parse one console line into a Call tree (raises ParseError)."""
    if not text or not text.strip():
        raise ParseError("Parse error: empty command")
    return _Parser(text).parse_line()


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

Invoke = Callable[[str, Dict[str, Any]], Any]


def build_params(name: str, args: List[Any]) -> Dict[str, Any]:
    """Typed, named params for `name`. Lit -> converted by the parameter's type; other values pass through."""
    typed: List[Any] = []
    for index, arg in enumerate(args):
        if isinstance(arg, Lit):
            try:
                typed.append(rpc_spec.convert_arg(name, index, arg.text))
            except ValueError as exc:
                raise RPCError(f"{exc}", -32602)
            except Exception as exc:                    # e.g. json.JSONDecodeError subclasses ValueError; be safe
                raise RPCError(f"argument {index + 1}: {exc}", -32602)
        else:
            typed.append(arg)
    try:
        return rpc_spec.positional_to_named(name.lower(), typed)
    except ValueError as exc:
        raise RPCError(str(exc), -32602)


def lookup(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        if key in value:
            return value[key]
        raise RPCError(f"The result has no key '{key}'", -1)
    if isinstance(value, list):
        try:
            index = int(key)
        except ValueError:
            raise RPCError(f"'{key}' is not a list index (the result is a list)", -1)
        if -len(value) <= index < len(value):
            return value[index]
        raise RPCError(f"Index {index} is out of range (the list has {len(value)} items)", -1)
    raise RPCError(f"Cannot look up [{key}] in a {type(value).__name__} result", -1)


def evaluate(call: Call, invoke: Invoke, local: Tuple[str, ...] = (), _depth: int = 0) -> Any:
    """Run `call`, innermost commands first, and apply its [lookups].

    `invoke(name, params)` performs one command and raises RPCError. `local` are console-only
    commands (getxpub, importprivkey...): they only work on their own, never nested.
    """
    values: List[Any] = []
    for arg in call.args:
        if isinstance(arg, Call):
            if arg.name.lower() in local:
                raise RPCError(f"'{arg.name}' can only be used on its own, not inside another command", -1)
            values.append(evaluate(arg, invoke, local, _depth + 1))
        else:
            values.append(arg)
    value = invoke(call.name.lower(), build_params(call.name.lower(), values))
    for key in call.lookups:
        value = lookup(value, key)
    return value


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def format_result(value: Any) -> str:
    """bitcoin-cli rules: strings raw, objects/arrays as indented JSON, null prints nothing."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    return json.dumps(value, indent=2, ensure_ascii=False)


def format_error(message: str, code: Optional[int] = None) -> str:
    """'Error: <first line> (code N)' followed by any further lines (usage hints) unchanged."""
    message = str(message or "").rstrip()
    head, sep, rest = message.partition("\n")
    line = f"Error: {head}" + (f" (code {code})" if code is not None else "")
    return line + (sep + rest if sep else "")


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------

class History:
    """Up / Down history. Keeps the half-typed line while you browse and gives it back."""

    def __init__(self, limit: int = HISTORY_LIMIT):
        self.limit = limit
        self.items: List[str] = []
        self._pos = 0
        self._draft = ""

    def add(self, text: str):
        text = text.strip()
        if text and (not self.items or self.items[-1] != text):
            self.items.append(text)
            if len(self.items) > self.limit:
                del self.items[: len(self.items) - self.limit]
        self.reset()

    def reset(self):
        self._pos = len(self.items)
        self._draft = ""

    def previous(self, current: str) -> Optional[str]:
        if not self.items:
            return None
        if self._pos >= len(self.items):
            self._draft = current
            self._pos = len(self.items)
        if self._pos > 0:
            self._pos -= 1
        return self.items[self._pos]

    def next(self) -> Optional[str]:
        if self._pos >= len(self.items):
            return None
        self._pos += 1
        if self._pos >= len(self.items):
            return self._draft
        return self.items[self._pos]


# ---------------------------------------------------------------------------
# Completion and parameter hint
# ---------------------------------------------------------------------------

def _scan(text: str) -> Tuple[int, int]:
    """(paren depth, start index of the word being typed) outside quotes."""
    depth = 0
    quote = ""
    start = 0
    for index, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
            start = index + 1
        elif ch == ")":
            depth = max(0, depth - 1)
            start = index + 1
        elif ch.isspace() or ch == ",":
            start = index + 1
    return depth, start


def completions(text: str, commands: List[str], limit: int = 12) -> Tuple[int, List[str]]:
    """(index where the replaced word starts, matching command names) for the word at the end of `text`.

    Commands complete as the first word, inside ( ... ) for nested commands, and as the argument of help.
    """
    depth, start = _scan(text)
    token = text[start:]
    if not token or not _NAME_RE.fullmatch(token):
        return start, []
    words = text[:start].split()
    first_word = depth == 0 and not text[:start].strip()
    after_help = depth == 0 and len(words) == 1 and words[0].lower() == "help"
    if not (first_word or depth > 0 or after_help):
        return start, []
    low = token.lower()
    matches = sorted(c for c in commands if c.startswith(low))
    if len(matches) == 1 and matches[0] == low:
        return start, []
    return start, matches[:limit]


def common_prefix(values: List[str]) -> str:
    if not values:
        return ""
    first, last = min(values), max(values)
    n = 0
    while n < len(first) and n < len(last) and first[n] == last[n]:
        n += 1
    return first[:n]


def signature_hint(text: str, local_usage: Optional[Dict[str, str]] = None) -> str:
    """Usage line of the command being typed (first word), e.g.  getblock "hash" ( verbosity )."""
    stripped = text.lstrip()
    m = _NAME_RE.match(stripped)
    if not m:
        return ""
    name = m.group(0).lower()
    rest = stripped[m.end():]
    if rest and not (rest[0].isspace() or rest[0] in ",("):
        return ""                                   # still typing the name itself
    if local_usage and name in local_usage:
        return local_usage[name]
    spec = rpc_spec.get_spec(name)
    return rpc_spec.usage_line(spec) if spec else ""


# ---------------------------------------------------------------------------
# Colours / HTML  (the console must follow the application's light / dark theme)
# ---------------------------------------------------------------------------

def palette(dark: bool) -> Dict[str, str]:
    """Same colours as the application's themes (gui/themes.py, gui/inbox_widget.py)."""
    if dark:
        return dict(bg="#1f2023", panel="#26272b", input_bg="#18191c", line="#3a3c42", text="#e4e6ea",
                    muted="#9aa0aa", accent="#6ea3ff", error="#ff8a80", warn="#f0b45a",
                    select="#264f78", hover="#383a40")
    return dict(bg="#ffffff", panel="#f3f4f6", input_bg="#ffffff", line="#d0d5dd", text="#1f2328",
                muted="#6b7280", accent="#2563eb", error="#b42318", warn="#9a6700",
                select="#dbeafe", hover="#eef2f6")


def _pre(text: str, color: str, extra: str = "") -> str:
    return (f'<pre style="color:{color}; margin:0px 0px 6px 0px; white-space:pre-wrap;{extra}">'
            f'{html.escape(text, quote=False)}</pre>')


def entry_html(kind: str, text: str, pal: Dict[str, str]) -> str:
    """HTML of one transcript entry. kinds: command, result, error, info, warning."""
    if kind == "command":
        return (f'<pre style="color:{pal["accent"]}; margin:6px 0px 2px 0px; white-space:pre-wrap;">'
                f'<b>&gt;</b> {html.escape(text, quote=False)}</pre>')
    if kind == "error":
        return _pre(text, pal["error"])
    if kind == "info":
        return _pre(text, pal["muted"])
    if kind == "warning":
        return _pre(text, pal["warn"])
    return _pre(text, pal["text"])


def stylesheet(pal: Dict[str, str]) -> str:
    """Widget-local style of the console, generated from the palette (so it can never disagree with the HTML)."""
    return f"""
QTextEdit#consoleOutput {{
    background: {pal['bg']}; color: {pal['text']};
    border: 1px solid {pal['line']}; border-radius: 4px;
    selection-background-color: {pal['select']}; selection-color: {pal['text']};
}}
QLineEdit#consoleInput {{
    background: {pal['input_bg']}; color: {pal['text']};
    border: 1px solid {pal['line']}; border-radius: 4px; padding: 5px 6px;
    selection-background-color: {pal['select']}; selection-color: {pal['text']};
}}
QLineEdit#consoleInput:focus {{ border: 1px solid {pal['accent']}; }}
QLabel#consolePrompt {{ color: {pal['accent']}; font-weight: bold; }}
QLabel#consoleHint {{ color: {pal['muted']}; }}
QListWidget#consoleSuggestions {{
    background: {pal['bg']}; color: {pal['text']}; border: 1px solid {pal['line']}; border-radius: 4px;
}}
QListWidget#consoleSuggestions::item {{ padding: 2px 8px; }}
QListWidget#consoleSuggestions::item:selected {{ background: {pal['select']}; color: {pal['text']}; }}
QListWidget#consoleSuggestions::item:hover {{ background: {pal['hover']}; }}
"""


# ---------------------------------------------------------------------------
# Texts
# ---------------------------------------------------------------------------

WELCOME = (
    "Welcome to the Tencoin Core RPC console.\n"
    "Use up and down arrows to navigate history, and Ctrl+L to clear screen.\n"
    "Type help for an overview of available commands.\n"
    "For more information on using this console type help-console."
)

WARNING = (
    "WARNING: Scammers have been active, telling users to type commands here, in order to steal "
    "their wallet contents. Do not use this console without fully understanding the ramifications "
    "of a command."
)

HELP_CONSOLE = """\
This console accepts RPC commands using the standard syntax.
   example:    getblockhash 0

This console can also accept RPC commands using the parenthesized syntax.
   example:    getblockhash(0)

Commands may be nested when specified with the parenthesized syntax.
   example:    getblock(getblockhash(0) 1)

A space or a comma can be used to delimit arguments for either syntax.
   example:    getblockhash 0
               getblockhash,0

Named results can be queried with a non-quoted key string in brackets using the parenthesized syntax.
   example:    getblock(getblockhash(0) 1)[tx]

Results without keys can be queried with an integer in brackets using the parenthesized syntax.
   example:    getblock(getblockhash(0),1)[tx][0]

Arguments that are lists or objects are written in single quotes.
   example:    listunspent 1 9999999 '["tc1q..."]'

Type "help" for an overview of available commands.
Type "help <command>" to get help for a specific command.
Type "clear" (or press Ctrl+L) to clear the screen.
Press Tab to complete a command name."""
