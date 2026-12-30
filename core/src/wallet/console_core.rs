// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Both command syntaxes of the Bitcoin Core console are accepted: `getblockhash 0` (words separated by spaces or commas),
//! `getblockhash(0)`, nested calls `getblock(getblockhash(0) 1)` and result lookups `getblock(getblockhash(0) 1)[tx][0]`. Quoting works like a
//! shell: `"double"` quotes allow `\" \\ \n \t`, `'single'` quotes keep everything, a backslash outside quotes takes the next character literally.
//! Each word is converted to the type its parameter has in `rpc::spec` (the table the server and `tencoin-cli` use).

use crate::rpc::convert::{convert_arg, Conv, Typed};
use crate::rpc::dispatch::{positional_to_named, RpcFailure};
use crate::rpc::json::{dumps_with, JsonValue};
use crate::rpc::spec::{get_spec, usage_line};
use super::payload::{textfmt, rust_str};

pub const MAX_DEPTH: usize = 8;
pub const HISTORY_LIMIT: usize = 200;
pub const TRANSCRIPT_LIMIT: usize = 2000;

/// `ParseError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// `RPCError`: a command failed (JSON-RPC style: message + code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub message: String,
    pub code: Option<i64>,
}

impl RpcError {
    #[must_use]
    pub fn new(message: impl Into<String>, code: Option<i64>) -> Self {
        Self { message: message.into(), code }
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RpcError {}

/// A word typed by the user (still text), or a nested call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    Lit(String),
    Call(Call),
}

/// `name(args...)[lookup]...`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub name: String,
    pub args: Vec<Arg>,
    pub lookups: Vec<String>,
    pub paren: bool,
}

impl Call {
    fn new(name: &str, paren: bool) -> Self {
        Self { name: name.to_owned(), args: Vec::new(), lookups: Vec::new(), paren }
    }
}

fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn is_space(c: char) -> bool {
    super::textutil::is_text_space(c)
}

struct Parser {
    s: Vec<char>,
    i: usize,
}

impl Parser {
    fn eof(&self) -> bool {
        self.i >= self.s.len()
    }

    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }

    fn skip_space(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.i += 1;
        }
    }

    fn skip_separators(&mut self) {
        while self.peek().is_some_and(|c| is_space(c) || c == ',') {
            self.i += 1;
        }
    }

    fn name_end(&self) -> Option<usize> {
        let first = self.peek()?;
        if !is_name_start(first) {
            return None;
        }
        let mut j = self.i + 1;
        while self.s.get(j).copied().is_some_and(is_name_char) {
            j += 1;
        }
        Some(j)
    }

    fn read_name(&mut self) -> String {
        match self.name_end() {
            Some(e) => {
                let n: String = self.s[self.i..e].iter().collect();
                self.i = e;
                n
            }
            None => String::new(),
        }
    }

    fn next_is_nested_call(&self) -> bool {
        self.name_end().is_some_and(|e| self.s.get(e) == Some(&'('))
    }

    fn word_starts_here(&self) -> bool {
        self.peek().is_some_and(|c| !is_space(c) && c != ',')
    }

    fn read_word(&mut self, stop: &str) -> Result<String, ParseError> {
        let mut out = String::new();
        while let Some(ch) = self.peek() {
            if is_space(ch) || ch == ',' || stop.contains(ch) {
                break;
            }
            match ch {
                '\\' => {
                    self.i += 1;
                    let Some(n) = self.peek() else { return Err(ParseError("Parse error: a backslash needs a character after it".into())) };
                    out.push(n);
                    self.i += 1;
                }
                '\'' => {
                    let Some(rel) = self.s[self.i + 1..].iter().position(|c| *c == '\'') else { return Err(ParseError("Parse error: unterminated ' quote".into())) };
                    out.extend(&self.s[self.i + 1..self.i + 1 + rel]);
                    self.i += rel + 2;
                }
                '"' => {
                    self.i += 1;
                    loop {
                        let Some(c) = self.peek() else { return Err(ParseError("Parse error: unterminated \" quote".into())) };
                        if c == '\\' {
                            self.i += 1;
                            let Some(e) = self.peek() else { return Err(ParseError("Parse error: unterminated \" quote".into())) };
                            match e {
                                'n' => out.push('\n'),
                                't' => out.push('\t'),
                                '"' | '\\' | '\'' => out.push(e),
                                other => {
                                    out.push('\\');
                                    out.push(other);
                                }
                            }
                            self.i += 1;
                        } else if c == '"' {
                            self.i += 1;
                            break;
                        } else {
                            out.push(c);
                            self.i += 1;
                        }
                    }
                }
                other => {
                    out.push(other);
                    self.i += 1;
                }
            }
        }
        Ok(out)
    }

    fn parse_line(&mut self) -> Result<Call, ParseError> {
        self.skip_space();
        let name = self.read_name();
        if name.is_empty() {
            return Err(ParseError("Parse error: a command name was expected".into()));
        }
        if self.peek() == Some('(') {
            let call = self.parse_parenthesised(&name, 1)?;
            self.skip_space();
            if !self.eof() {
                let rest: String = self.s[self.i..].iter().take(20).collect();
                return Err(ParseError(format!("Parse error: unexpected text after the command: {}", quoted_value(&rest))));
            }
            return Ok(call);
        }
        if let Some(c) = self.peek() {
            if !is_space(c) && c != ',' {
                return Err(ParseError(format!("Parse error: unexpected character {} after '{name}'", quoted_value(&c.to_string()))));
            }
        }
        let mut call = Call::new(&name, false);
        loop {
            self.skip_separators();
            if self.eof() {
                break;
            }
            call.args.push(Arg::Lit(self.read_word("")?));
        }
        Ok(call)
    }

    fn parse_parenthesised(&mut self, name: &str, depth: usize) -> Result<Call, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError(format!("Parse error: commands are nested more than {MAX_DEPTH} deep")));
        }
        self.i += 1; // the (
        let mut call = Call::new(name, true);
        loop {
            self.skip_separators();
            if self.eof() {
                return Err(ParseError("Parse error: missing ) at the end of the command".into()));
            }
            if self.peek() == Some(')') {
                self.i += 1;
                break;
            }
            if self.next_is_nested_call() {
                let inner = self.read_name();
                call.args.push(Arg::Call(self.parse_parenthesised(&inner, depth + 1)?));
            } else {
                if !self.word_starts_here() {
                    return Err(ParseError("Parse error: an argument was expected".into()));
                }
                call.args.push(Arg::Lit(self.read_word(")")?));
            }
        }
        while self.peek() == Some('[') {
            let Some(rel) = self.s[self.i..].iter().position(|c| *c == ']') else { return Err(ParseError("Parse error: missing ] in a result lookup".into())) };
            let key: String = self.s[self.i + 1..self.i + rel].iter().collect();
            let key = super::textutil::strip(&key).to_owned();
            if key.is_empty() {
                return Err(ParseError("Parse error: empty [] in a result lookup".into()));
            }
            call.lookups.push(key);
            self.i += rel + 1;
        }
        Ok(call)
    }
}

fn quoted_value(s: &str) -> String {
    super::hd_db::quoted_value(s)
}

/// Parses one console line into a [`Call`] tree.
///
/// # Errors
/// [`ParseError`] with the message.
pub fn parse(text: &str) -> Result<Call, ParseError> {
    if super::textutil::strip(text).is_empty() {
        return Err(ParseError("Parse error: empty command".into()));
    }
    Parser { s: text.chars().collect(), i: 0 }.parse_line()
}

// ---------------------------------------------------------------------------------------------------------------------------
// evaluation
// ---------------------------------------------------------------------------------------------------------------------------

/// Performs one command: `(name, named params)` -> result (or an error).
pub type Invoke<'a> = &'a mut dyn FnMut(&str, JsonValue) -> Result<JsonValue, RpcError>;

/// A value flowing between nested commands: a word still to convert, or a computed value.
enum Val {
    Lit(String),
    Value(JsonValue),
}

fn failure_text(f: &RpcFailure) -> (String, i64) {
    match f {
        RpcFailure::Unknown(m) => (rust_str(m), -32601),
        RpcFailure::Value(m) => (rust_str(m), -32602),
        RpcFailure::Other { message, .. } => (rust_str(message), -32603),
    }
}

/// `build_params`: typed, named params for `name`.
///
/// # Errors
/// [`RpcError`] (-32602) for a word that does not convert.
fn build_params(name: &str, args: Vec<Val>) -> Result<JsonValue, RpcError> {
    let mut typed: Vec<JsonValue> = Vec::with_capacity(args.len());
    for (index, a) in args.into_iter().enumerate() {
        match a {
            Val::Lit(text) => match convert_arg(name, index, &text) {
                Ok(t) => typed.push(Typed::to_json(&t)),
                Err(Conv::Error(m) | Conv::Raised(m)) => return Err(RpcError::new(m, Some(-32602))),
            },
            Val::Value(v) => typed.push(v),
        }
    }
    positional_to_named(name, &typed).map_err(|f| {
        let (m, c) = failure_text(&f);
        RpcError::new(m, Some(c))
    })
}

fn lookup(value: &JsonValue, key: &str) -> Result<JsonValue, RpcError> {
    match value {
        JsonValue::Dict(pairs) => {
            let k = textfmt(key);
            pairs.iter().find(|(pk, _)| *pk == k).map(|(_, v)| v.clone()).ok_or_else(|| RpcError::new(format!("The result has no key '{key}'"), Some(-1)))
        }
        JsonValue::List(items) => {
            let Ok(index) = super::textutil::strip(key).parse::<i64>() else {
                return Err(RpcError::new(format!("'{key}' is not a list index (the result is a list)"), Some(-1)));
            };
            let n = i64::try_from(items.len()).unwrap_or(i64::MAX);
            if -n <= index && index < n {
                let i = if index < 0 { index + n } else { index };
                return Ok(items[usize::try_from(i).unwrap_or(0)].clone());
            }
            Err(RpcError::new(format!("Index {index} is out of range (the list has {n} items)"), Some(-1)))
        }
        other => {
            let t = match other {
                JsonValue::Null => "null",
                JsonValue::Bool(_) => "boolean",
                JsonValue::Int(_) => "integer",
                JsonValue::Float(_) => "number",
                _ => "str",
            };
            Err(RpcError::new(format!("Cannot look up [{key}] in a {t} result"), Some(-1)))
        }
    }
}

/// Runs `call`, innermost commands first, and applies its `[lookups]`. `local` are console-only commands (getxpub, importprivkey ...): they
/// only work on their own, never nested.
///
/// # Errors
/// [`RpcError`].
pub fn evaluate(call: &Call, invoke: Invoke<'_>, local: &[&str]) -> Result<JsonValue, RpcError> {
    let mut values: Vec<Val> = Vec::with_capacity(call.args.len());
    for a in &call.args {
        match a {
            Arg::Call(inner) => {
                if local.contains(&inner.name.to_lowercase().as_str()) {
                    return Err(RpcError::new(format!("'{}' can only be used on its own, not inside another command", inner.name), Some(-1)));
                }
                values.push(Val::Value(evaluate(inner, invoke, local)?));
            }
            Arg::Lit(t) => values.push(Val::Lit(t.clone())),
        }
    }
    let name = call.name.to_lowercase();
    let params = build_params(&name, values)?;
    let mut value = invoke(&name, params)?;
    for key in &call.lookups {
        value = lookup(&value, key)?;
    }
    Ok(value)
}

// ---------------------------------------------------------------------------------------------------------------------------
// output
// ---------------------------------------------------------------------------------------------------------------------------

/// bitcoin-cli rules: strings raw, objects / arrays as indented JSON, null prints nothing.
#[must_use]
pub fn format_result(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => String::new(),
        JsonValue::Str(s) => rust_str(s),
        JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        other => dumps_with(other, Some(2), false).unwrap_or_default(),
    }
}

/// `Error: <first line> (code N)` followed by any further lines unchanged.
#[must_use]
pub fn format_error(message: &str, code: Option<i64>) -> String {
    let message = message.trim_end();
    let (head, rest) = match message.split_once('\n') {
        Some((h, r)) => (h, Some(r)),
        None => (message, None),
    };
    let mut line = format!("Error: {head}");
    if let Some(c) = code {
        line.push_str(&format!(" (code {c})"));
    }
    match rest {
        Some(r) => format!("{line}\n{r}"),
        None => line,
    }
}

/// Up / Down history. Keeps the half-typed line while you browse and gives it back.
#[derive(Debug, Clone)]
pub struct History {
    limit: usize,
    pub items: Vec<String>,
    pos: usize,
    draft: String,
}

impl Default for History {
    fn default() -> Self {
        Self::new(HISTORY_LIMIT)
    }
}

impl History {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self { limit, items: Vec::new(), pos: 0, draft: String::new() }
    }

    pub fn add(&mut self, text: &str) {
        let t = super::textutil::strip(text);
        if !t.is_empty() && self.items.last().map_or(true, |l| l != t) {
            self.items.push(t.to_owned());
            if self.items.len() > self.limit {
                let cut = self.items.len() - self.limit;
                self.items.drain(..cut);
            }
        }
        self.reset();
    }

    pub fn reset(&mut self) {
        self.pos = self.items.len();
        self.draft.clear();
    }

    pub fn previous(&mut self, current: &str) -> Option<String> {
        if self.items.is_empty() {
            return None;
        }
        if self.pos >= self.items.len() {
            self.draft = current.to_owned();
            self.pos = self.items.len();
        }
        if self.pos > 0 {
            self.pos -= 1;
        }
        Some(self.items[self.pos].clone())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<String> {
        if self.pos >= self.items.len() {
            return None;
        }
        self.pos += 1;
        if self.pos >= self.items.len() {
            return Some(self.draft.clone());
        }
        Some(self.items[self.pos].clone())
    }
}

/// `(paren depth, start index (in chars) of the word being typed)` outside quotes.
fn scan(text: &[char]) -> (usize, usize) {
    let (mut depth, mut start, mut quote) = (0_usize, 0_usize, None::<char>);
    for (i, &ch) in text.iter().enumerate() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' => {
                depth += 1;
                start = i + 1;
            }
            ')' => {
                depth = depth.saturating_sub(1);
                start = i + 1;
            }
            c if is_space(c) || c == ',' => start = i + 1,
            _ => {}
        }
    }
    (depth, start)
}

/// `(index in chars where the replaced word starts, matching command names)` for the word at the end of `text`.
#[must_use]
pub fn completions(text: &str, commands: &[String], limit: usize) -> (usize, Vec<String>) {
    let chars: Vec<char> = text.chars().collect();
    let (depth, start) = scan(&chars);
    let token: String = chars[start..].iter().collect();
    let valid = !token.is_empty() && token.chars().next().is_some_and(is_name_start) && token.chars().all(is_name_char);
    if !valid {
        return (start, Vec::new());
    }
    let before: String = chars[..start].iter().collect();
    let words: Vec<&str> = before.split_whitespace().collect();
    let first_word = depth == 0 && super::textutil::strip(&before).is_empty();
    let after_help = depth == 0 && words.len() == 1 && words[0].to_lowercase() == "help";
    if !(first_word || depth > 0 || after_help) {
        return (start, Vec::new());
    }
    let low = token.to_lowercase();
    let mut matches: Vec<String> = commands.iter().filter(|c| c.starts_with(&low)).cloned().collect();
    matches.sort();
    if matches.len() == 1 && matches[0] == low {
        return (start, Vec::new());
    }
    matches.truncate(limit);
    (start, matches)
}

#[must_use]
pub fn common_prefix(values: &[String]) -> String {
    let (Some(first), Some(last)) = (values.iter().min(), values.iter().max()) else { return String::new() };
    first.chars().zip(last.chars()).take_while(|(a, b)| a == b).map(|(a, _)| a).collect()
}

/// Usage line of the command being typed (first word); `local_usage` gives the console-only commands.
#[must_use]
pub fn signature_hint(text: &str, local_usage: &[(&str, &str)]) -> String {
    let stripped = text.trim_start();
    let chars: Vec<char> = stripped.chars().collect();
    if !chars.first().copied().is_some_and(is_name_start) {
        return String::new();
    }
    let end = chars.iter().position(|c| !is_name_char(*c)).unwrap_or(chars.len());
    let name: String = chars[..end].iter().collect::<String>().to_lowercase();
    if let Some(c) = chars.get(end) {
        if !(is_space(*c) || *c == ',' || *c == '(') {
            return String::new(); // still typing the name itself
        }
    }
    if let Some((_, u)) = local_usage.iter().find(|(n, _)| *n == name) {
        return (*u).to_owned();
    }
    get_spec(&name).map(usage_line).unwrap_or_default()
}

pub const WELCOME: &str = "Welcome to the Tencoin Core RPC console.\nUse up and down arrows to navigate history, and Ctrl+L to clear screen.\nType help for an overview of available commands.\nFor more information on using this console type help-console.";

pub const WARNING: &str = "WARNING: Scammers have been active, telling users to type commands here, in order to steal their wallet contents. Do not use this console without fully understanding the ramifications of a command.";

pub const HELP_CONSOLE: &str = "This console accepts RPC commands using the standard syntax.\n   example:    getblockhash 0\n\nThis console can also accept RPC commands using the parenthesized syntax.\n   example:    getblockhash(0)\n\nCommands may be nested when specified with the parenthesized syntax.\n   example:    getblock(getblockhash(0) 1)\n\nA space or a comma can be used to delimit arguments for either syntax.\n   example:    getblockhash 0\n               getblockhash,0\n\nNamed results can be queried with a non-quoted key string in brackets using the parenthesized syntax.\n   example:    getblock(getblockhash(0) 1)[tx]\n\nResults without keys can be queried with an integer in brackets using the parenthesized syntax.\n   example:    getblock(getblockhash(0),1)[tx][0]\n\nArguments that are lists or objects are written in single quotes.\n   example:    listunspent 1 9999999 '[\"tc1q...\"]'\n\nType \"help\" for an overview of available commands.\nType \"help <command>\" to get help for a specific command.\nType \"clear\" (or press Ctrl+L) to clear the screen.\nPress Tab to complete a command name.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        let c = parse("getblock(getblockhash(0) 1)[tx][0]").unwrap();
        assert_eq!(c.name, "getblock");
        assert!(c.paren && c.lookups == vec!["tx", "0"]);
        assert!(matches!(&c.args[0], Arg::Call(i) if i.name == "getblockhash"));
        let c = parse("getblockhash,0").unwrap();
        assert_eq!(c.args, vec![Arg::Lit("0".into())]);
        let c = parse("listunspent 1 9 '[\"tc1q\"]' \"a b\"").unwrap();
        assert_eq!(c.args[2], Arg::Lit("[\"tc1q\"]".into()));
        assert_eq!(c.args[3], Arg::Lit("a b".into()));
        assert!(parse("").is_err() && parse("(x)").is_err() && parse("a(b").is_err() && parse("a 'x").is_err());
        assert_eq!(parse("a(b)c").unwrap_err().0, "Parse error: unexpected text after the command: 'c'");
    }

    #[test]
    fn output_and_history() {
        assert_eq!(format_error("bad\nusage: x", Some(-32602)), "Error: bad (code -32602)\nusage: x");
        assert_eq!(format_error("bad", None), "Error: bad");
        assert_eq!(format_result(&JsonValue::Null), "");
        let mut h = History::new(2);
        for t in ["a", "b", "b", "c"] {
            h.add(t);
        }
        assert_eq!(h.items, vec!["b", "c"]);
        assert_eq!(h.previous("draft").as_deref(), Some("c"));
        assert_eq!(h.previous("").as_deref(), Some("b"));
        assert_eq!(h.next().as_deref(), Some("c"));
        assert_eq!(h.next().as_deref(), Some("draft"));
        assert_eq!(h.next(), None);
    }

    #[test]
    fn completion() {
        let cmds: Vec<String> = ["getblock", "getblockhash", "getbalance"].iter().map(ToString::to_string).collect();
        assert_eq!(completions("getb", &cmds, 12), (0, vec!["getbalance".into(), "getblock".into(), "getblockhash".into()]));
        assert_eq!(completions("getblock", &cmds, 12).1, vec!["getblock".to_owned(), "getblockhash".to_owned()]);
        assert!(completions("getblock 5", &cmds, 12).1.is_empty());
        assert_eq!(completions("getblock(getb", &cmds, 12).0, 9);
        assert_eq!(common_prefix(&["getblock".into(), "getblockhash".into()]), "getblock");
    }
}
