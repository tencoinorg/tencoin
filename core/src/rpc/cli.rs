// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Same option parser, same data-directory / credential / port lookup, same request (`POST /` with a `jsonrpc` envelope, a
//! token in the body or a `Basic` header), same output rules (raw strings, indented JSON, nothing for `null`) and the same
//! messages and exit status. It reads `auth.json`, `tencoin.conf`, `datadir` and `rpc.port` and never writes a file.
//!
//! `src/bin/tencoin-cli.rs` only connects it to the process.

use super::convert::{convert_named, convert_positional, Conv, Typed};
use super::json::{dumps, dumps_with, loads, JsonValue, Utext};
use super::textfmt::{to_text, is_truthy};
use super::spec::{get_spec, usage_line};
use crate::consensus::address::is_text_space;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CLI_VERSION: &str = "1.0.0";
pub const DEFAULT_RPC_PORT: u16 = 10111;
pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_TIMEOUT: u32 = 900;

const USAGE: &str = "\
Tencoin RPC client version {version}

Usage:
  tencoin-cli [options] <command> [params]   Send a command to the node
  tencoin-cli [options] -named <command> [name=value]...
  tencoin-cli [options] help                 List commands
  tencoin-cli [options] help <command>       Help for one command

Options:
  -datadir=<dir>        Data directory (default: as tencoind)
  -rpcconnect=<ip>      Node address (default: tencoin.conf rpc_bind, else 127.0.0.1)
  -rpcport=<port>       RPC port (default: tencoin.conf rpc_port, else {port})
  -rpcuser=<user>       Username (auth type \"userpass\")
  -rpcpassword=<pw>     Password (auth type \"userpass\")
  -rpctoken=<token>     Token (auth type \"token\")
  -rpcwait              Wait for the node to come up (retry until reachable)
  -rpcclienttimeout=<n> Timeout in seconds (default {timeout}, 0 = no limit)
  -named                Pass parameters as name=value pairs
  -stdin                Read extra parameters from standard input (one per line)
  -version              Print the version
  -help                 Print this message

Examples:
  tencoin-cli getblockcount
  tencoin-cli getblock 100 2
  tencoin-cli -named getblock height=100 verbosity=2
  tencoin-cli getrawmempool true
  tencoin-cli help getblock
";

/// What the process provides to the client besides its arguments.
#[derive(Debug, Clone, Default)]
pub struct CliEnv {
    /// `$TENCOIN_DATADIR`.
    pub tencoin_datadir: Option<String>,
    pub home: Option<String>,
    /// `%APPDATA%` (Windows only).
    pub appdata: Option<String>,
}

impl CliEnv {
    /// The environment of this process.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            tencoin_datadir: std::env::var("TENCOIN_DATADIR").ok(),
            home: std::env::var("HOME").ok().or_else(|| std::env::var("USERPROFILE").ok()),
            appdata: std::env::var("APPDATA").ok(),
        }
    }
}

/// The result of one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Fatal client-side error (`error: ...`).
struct CliError(String);

enum Failure {
    /// The node answered with a JSON-RPC error.
    Rpc { code: String, message: String },
    Cli(String),
    /// A transport failure (retried with `-rpcwait`).
    Connect(String),
}

impl From<CliError> for Failure {
    fn from(e: CliError) -> Self {
        Failure::Cli(e.0)
    }
}

/// The parsed options (`parse_args`).
#[derive(Debug, Default, Clone)]
pub struct Options {
    pub datadir: Option<String>,
    pub rpcport: Option<String>,
    pub rpcconnect: Option<String>,
    pub rpcuser: Option<String>,
    pub rpcpassword: Option<String>,
    pub rpctoken: Option<String>,
    pub rpcclienttimeout: Option<String>,
    pub named: bool,
    pub stdin: bool,
    pub rpcwait: bool,
    pub version: bool,
    pub help: bool,
}

fn alias(name: &str) -> &str {
    match name {
        "h" | "?" => "help",
        "V" => "version",
        "D" => "datadir",
        other => other,
    }
}

/// `parse_args`: the options, the command (`""` when there is none) and its words. Options end at the first non-option word.
fn parse_args(argv: &[String]) -> Result<(Options, String, Vec<String>), CliError> {
    let mut opts = Options::default();
    let mut i = 0;
    while let Some(word) = argv.get(i) {
        if !word.starts_with('-') || word == "-" {
            break;
        }
        if word == "--" {
            i += 1;
            break;
        }
        let body = word.trim_start_matches('-');
        let (raw_name, eq, value) = match body.split_once('=') {
            Some((n, v)) => (n, true, v.to_owned()),
            None => (body, false, String::new()),
        };
        let name = alias(raw_name);
        match name {
            "named" | "stdin" | "rpcwait" | "version" | "help" => {
                let flag = if eq {
                    !matches!(value.to_lowercase().as_str(), "0" | "false" | "no" | "")
                } else {
                    true
                };
                match name {
                    "named" => opts.named = flag,
                    "stdin" => opts.stdin = flag,
                    "rpcwait" => opts.rpcwait = flag,
                    "version" => opts.version = flag,
                    _ => opts.help = flag,
                }
            }
            "datadir" | "conf" | "rpcport" | "rpcconnect" | "rpcuser" | "rpcpassword"
            | "rpctoken" | "rpcclienttimeout" => {
                let mut value = value;
                if !eq {
                    i += 1;
                    value = argv
                        .get(i)
                        .ok_or_else(|| CliError(format!("option -{name} requires a value")))?
                        .clone();
                }
                match name {
                    "datadir" => opts.datadir = Some(value),
                    "rpcport" => opts.rpcport = Some(value),
                    "rpcconnect" => opts.rpcconnect = Some(value),
                    "rpcuser" => opts.rpcuser = Some(value),
                    "rpcpassword" => opts.rpcpassword = Some(value),
                    "rpctoken" => opts.rpctoken = Some(value),
                    "rpcclienttimeout" => opts.rpcclienttimeout = Some(value),
                    _ => {} // `-conf` is accepted and ignored
                }
            }
            _ => {
                return Err(CliError(format!(
                    "unknown option: {word}\nTry 'tencoin-cli -help'."
                )))
            }
        }
        i += 1;
    }
    let rest = argv.get(i..).unwrap_or_default();
    let command = rest.first().cloned().unwrap_or_default();
    let words = rest.get(1..).unwrap_or_default().to_vec();
    Ok((opts, command, words))
}

// ------------------------------------------------------------------------------------------ data directory, credentials, endpoint

/// `Path(text).expanduser()` for `~` and `~/...`.
fn expanduser(text: &str, env: &CliEnv) -> PathBuf {
    if text == "~" || text.starts_with("~/") {
        if let Some(home) = &env.home {
            let tail = text.get(1..).unwrap_or("").trim_start_matches('/');
            return if tail.is_empty() {
                PathBuf::from(home)
            } else {
                Path::new(home).join(tail)
            };
        }
    }
    PathBuf::from(text)
}

fn resolve(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| p.to_path_buf(), |d| d.join(p))
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    std::fs::canonicalize(&out).unwrap_or(out)
}

fn default_datadir(env: &CliEnv) -> PathBuf {
    if let Some(o) = env.tencoin_datadir.as_deref().filter(|o| !o.is_empty()) {
        return resolve(&expanduser(o, env));
    }
    if cfg!(windows) {
        let base = env.appdata.as_deref().filter(|a| !a.is_empty()).or(env.home.as_deref());
        return base.map_or_else(|| PathBuf::from("Tencoin"), |b| Path::new(b).join("Tencoin"));
    }
    match &env.home {
        Some(h) => Path::new(h).join(".tencoin"),
        None => PathBuf::from("~/.tencoin"),
    }
}

/// `-datadir` wins; else the pointer file written by the node; else the OS default.
fn resolve_datadir(explicit: Option<&str>, env: &CliEnv) -> PathBuf {
    if let Some(e) = explicit.filter(|e| !e.is_empty()) {
        return resolve(&expanduser(e, env));
    }
    let default = default_datadir(env);
    if let Ok(text) = std::fs::read_to_string(default.join("datadir")) {
        let t = text.trim_matches(is_text_space);
        if !t.is_empty() {
            return expanduser(t, env);
        }
    }
    default
}

/// `read_conf`: a minimal `key=value` reader (keys lower-cased).
fn read_conf(datadir: &Path) -> Vec<(String, String)> {
    let mut conf: Vec<(String, String)> = Vec::new();
    let Ok(text) = std::fs::read_to_string(datadir.join("tencoin.conf")) else {
        return conf;
    };
    for line in text.lines() {
        let line = line.trim_matches(is_text_space);
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim_matches(is_text_space).to_lowercase();
        let value = v.trim_matches(is_text_space).to_owned();
        match conf.iter_mut().find(|(ek, _)| *ek == key) {
            Some(slot) => slot.1 = value,
            None => conf.push((key, value)),
        }
    }
    conf
}

fn conf_get<'a>(conf: &'a [(String, String)], key: &str) -> Option<&'a str> {
    conf.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// `read_auth`: the pairs of `auth.json` when it holds an object, otherwise nothing.
fn read_auth(datadir: &Path) -> Vec<(Utext, JsonValue)> {
    let Ok(bytes) = std::fs::read(datadir.join("auth.json")) else {
        return Vec::new();
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Vec::new();
    };
    match loads(&text) {
        Ok(JsonValue::Dict(d)) => d,
        _ => Vec::new(),
    }
}

fn auth_get<'a>(auth: &'a [(Utext, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    let k: Utext = key.chars().map(u32::from).collect();
    // a repeated key keeps its last value (object)
    auth.iter().rev().find(|(ek, _)| *ek == k).map(|(_, v)| v)
}

fn parse_int_value(text: &str) -> Option<i64> {
    let t = text.trim_matches(is_text_space);
    let (neg, digits) = match t.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    let clean: String = digits.chars().filter(|c| *c != '_').collect();
    let v: i64 = clean.parse().ok()?;
    Some(if neg { -v } else { v })
}

enum Creds {
    UserPass { user: String, password: String },
    Token(JsonValue),
}

fn text_of(v: &JsonValue) -> String {
    to_text(v).map_or_else(
        |_| String::new(),
        |s| s.iter().filter_map(|c| char::from_u32(*c)).collect(),
    )
}

/// `build_endpoint`: the host, the candidate ports and the credentials.
fn build_endpoint(opts: &Options, env: &CliEnv) -> Result<(String, Vec<i64>, Creds), CliError> {
    let datadir = resolve_datadir(opts.datadir.as_deref(), env);
    let conf = read_conf(&datadir);

    let mut host = opts
        .rpcconnect
        .clone()
        .filter(|h| !h.is_empty())
        .or_else(|| {
            conf_get(&conf, "rpc_bind")
                .filter(|h| !h.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| DEFAULT_HOST.to_owned());
    if matches!(host.as_str(), "0.0.0.0" | "::" | "*" | "") {
        host = DEFAULT_HOST.to_owned();
    }

    let ports: Vec<i64> = if let Some(p) = &opts.rpcport {
        vec![parse_int_value(p).ok_or_else(|| CliError(format!("invalid -rpcport: {p}")))?]
    } else {
        let from_file = std::fs::read_to_string(datadir.join("rpc.port"))
            .ok()
            .and_then(|t| parse_int_value(&t));
        let from_conf = conf_get(&conf, "rpc_port").and_then(parse_int_value);
        let mut v: Vec<i64> = Vec::new();
        for c in [from_file, from_conf, Some(i64::from(DEFAULT_RPC_PORT))]
            .into_iter()
            .flatten()
        {
            if c != 0 && !v.contains(&c) {
                v.push(c);
            }
        }
        v
    };

    let creds = if opts.rpcuser.is_some() || opts.rpcpassword.is_some() {
        Creds::UserPass {
            user: opts.rpcuser.clone().unwrap_or_default(),
            password: opts.rpcpassword.clone().unwrap_or_default(),
        }
    } else if let Some(t) = opts.rpctoken.as_deref().filter(|t| !t.is_empty()) {
        Creds::Token(JsonValue::Str(t.chars().map(u32::from).collect()))
    } else {
        let auth = read_auth(&datadir);
        let is_userpass = auth_get(&auth, "rpc_auth_type")
            .is_some_and(|v| *v == JsonValue::Str("userpass".chars().map(u32::from).collect()));
        let field = |k: &str| auth_get(&auth, k).map_or_else(String::new, text_of);
        if is_userpass {
            Creds::UserPass {
                user: field("rpc_user"),
                password: field("rpc_password"),
            }
        } else if let Some(t) = auth_get(&auth, "rpc_token").filter(|t| is_truthy(t)) {
            Creds::Token(t.clone())
        } else {
            return Err(CliError(format!(
                "Could not locate RPC credentials.\nNo auth.json found in {}\nStart the node first, or pass -datadir / -rpcuser / -rpcpassword / -rpctoken.",
                datadir.display()
            )));
        }
    };
    Ok((host, ports, creds))
}

// --------------------------------------------------------------------------------------------------------------------- transport

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let at = |shift: u32| char::from(T[((n >> shift) & 63) as usize]);
        out.push(at(18));
        out.push(at(12));
        out.push(if chunk.len() > 1 { at(6) } else { '=' });
        out.push(if chunk.len() > 2 { at(0) } else { '=' });
    }
    out
}

fn os_error_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
        return "timed out".to_owned();
    }
    let full = e.to_string();
    if let Some(n) = e.raw_os_error() {
        let msg = full
            .strip_suffix(&format!(" (os error {n})"))
            .unwrap_or(&full);
        return format!("[Errno {n}] {msg}");
    }
    if full.contains("Name or service not known") {
        return "[Errno -2] Name or service not known".to_owned();
    }
    if full.contains("Temporary failure in name resolution") {
        return "[Errno -3] Temporary failure in name resolution".to_owned();
    }
    full
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

fn connect(host: &str, port: i64, timeout: Option<Duration>) -> Result<TcpStream, String> {
    let port16 = u16::try_from(port)
        .map_err(|_| "bind(): port must be 0-65535.".replace("bind", "connect"))?;
    let addrs: Vec<_> = (host, port16)
        .to_socket_addrs()
        .map_err(|e| os_error_text(&e))?
        .collect();
    let mut last = "[Errno -2] Name or service not known".to_owned();
    for a in addrs {
        let r = match timeout {
            Some(t) => TcpStream::connect_timeout(&a, t),
            None => TcpStream::connect(a),
        };
        match r {
            Ok(s) => return Ok(s),
            Err(e) => last = os_error_text(&e),
        }
    }
    Err(last)
}

fn read_line_limited(r: &mut impl BufRead) -> Result<Vec<u8>, String> {
    let mut line = Vec::new();
    r.by_ref()
        .take(65_537)
        .read_until(b'\n', &mut line)
        .map_err(|e| os_error_text(&e))?;
    Ok(line)
}

struct Answer {
    status: u32,
    body: Vec<u8>,
}

fn http_post(
    host: &str,
    port: i64,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Option<Duration>,
) -> Result<Answer, String> {
    let mut stream = connect(host, port, timeout)?;
    stream.set_read_timeout(timeout).map_err(|e| os_error_text(&e))?;
    stream.set_write_timeout(timeout).map_err(|e| os_error_text(&e))?;
    let host_header = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let host_value = if port == 80 {
        host_header
    } else {
        format!("{host_header}:{port}")
    };
    let mut head = format!("POST / HTTP/1.1\r\nHost: {host_value}\r\nAccept-Encoding: identity\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut wire = head.into_bytes();
    wire.extend_from_slice(body);
    stream.write_all(&wire).map_err(|e| os_error_text(&e))?;

    let mut reader = BufReader::new(stream);
    let (status, headers) = loop {
        let raw = read_line_limited(&mut reader)?;
        if raw.is_empty() {
            return Err("Remote end closed connection without response".to_owned());
        }
        let line = latin1(&raw);
        let mut parts = line.split_whitespace();
        let version = parts.next().unwrap_or("");
        let code = parts.next();
        let bad = || line.clone();
        if !version.starts_with("HTTP/") {
            return Err(bad());
        }
        let status: u32 = code
            .and_then(|c| c.parse().ok())
            .filter(|s| (100..=999).contains(s))
            .ok_or_else(bad)?;
        let mut hdrs: Vec<(String, String)> = Vec::new();
        loop {
            let h = read_line_limited(&mut reader)?;
            if h.len() > 65_536 {
                return Err("got more than 65536 bytes when reading header line".to_owned());
            }
            let text = latin1(&h);
            if matches!(text.as_str(), "\r\n" | "\n" | "") {
                break;
            }
            if hdrs.len() >= 100 {
                return Err("got more than 100 headers".to_owned());
            }
            if let Some((k, v)) = text.split_once(':') {
                hdrs.push((k.to_lowercase(), v.trim().to_owned()));
            }
        }
        if status == 100 {
            continue; // `Continue`: the real answer follows
        }
        break (status, hdrs);
    };
    let length: Option<usize> = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok());
    let body = if status == 204 || status == 304 || (100..200).contains(&status) {
        Vec::new()
    } else {
        let mut data = Vec::new();
        match length {
            Some(n) => {
                reader
                    .by_ref()
                    .take(n as u64)
                    .read_to_end(&mut data)
                    .map_err(|e| os_error_text(&e))?;
                if data.len() < n {
                    return Err(format!(
                        "IncompleteRead({} bytes read, {} more expected)",
                        data.len(),
                        n - data.len()
                    ));
                }
            }
            None => {
                reader
                    .read_to_end(&mut data)
                    .map_err(|e| os_error_text(&e))?;
            }
        }
        data
    };
    Ok(Answer { status, body })
}

fn utext_of(s: &str) -> Utext {
    s.chars().map(u32::from).collect()
}

fn rpc_request(
    host: &str,
    port: i64,
    creds: &Creds,
    method: &str,
    params: JsonValue,
    timeout: Option<Duration>,
) -> Result<JsonValue, Failure> {
    let mut payload = vec![
        (utext_of("jsonrpc"), JsonValue::Str(utext_of("2.0"))),
        (utext_of("method"), JsonValue::Str(utext_of(method))),
        (utext_of("params"), params),
        (utext_of("id"), JsonValue::Int(1.into())),
    ];
    let mut headers = vec![
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("Connection".to_owned(), "close".to_owned()),
    ];
    match creds {
        Creds::UserPass { user, password } => {
            let raw = format!("{user}:{password}");
            headers.push((
                "Authorization".to_owned(),
                format!("Basic {}", base64_encode(raw.as_bytes())),
            ));
        }
        Creds::Token(t) => payload.push((utext_of("token"), t.clone())),
    }
    let body = dumps(&JsonValue::Dict(payload), None)
        .map_err(|e| Failure::Cli(e.message))?
        .into_bytes();
    let answer = http_post(host, port, &headers, &body, timeout).map_err(Failure::Connect)?;

    let non_json = || {
        Failure::Cli(format!(
            "server returned HTTP {} with a non-JSON body",
            answer.status
        ))
    };
    let text = String::from_utf8(answer.body.clone()).map_err(|_| non_json())?;
    let reply = loads(&text).map_err(|_| non_json())?;

    if let JsonValue::Dict(d) = &reply {
        let get = |k: &str| {
            let key = utext_of(k);
            d.iter().rev().find(|(ek, _)| *ek == key).map(|(_, v)| v)
        };
        if let Some(err) = get("error").filter(|e| is_truthy(e)) {
            return Err(match err {
                JsonValue::Dict(ed) => {
                    let eget = |k: &str| {
                        let key = utext_of(k);
                        ed.iter().rev().find(|(ek, _)| *ek == key).map(|(_, v)| v)
                    };
                    Failure::Rpc {
                        code: eget("code").map_or_else(|| "-1".to_owned(), text_of),
                        message: eget("message").map_or_else(String::new, text_of),
                    }
                }
                other => Failure::Rpc {
                    code: "-1".to_owned(),
                    message: text_of(other),
                },
            });
        }
        if answer.status >= 400 {
            return Err(Failure::Cli(format!(
                "server returned HTTP {}",
                answer.status
            )));
        }
        return get("result")
            .cloned()
            .ok_or_else(|| Failure::Cli("malformed response from server".to_owned()));
    }
    if answer.status >= 400 {
        return Err(Failure::Cli(format!(
            "server returned HTTP {}",
            answer.status
        )));
    }
    Err(Failure::Cli("malformed response from server".to_owned()))
}

fn call_with_retry(
    host: &str,
    ports: &[i64],
    creds: &Creds,
    method: &str,
    params: &JsonValue,
    timeout: Option<Duration>,
    wait: bool,
) -> Result<JsonValue, Failure> {
    let mut last: Option<String> = None;
    loop {
        let mut refused: Option<Failure> = None;
        for port in ports {
            match rpc_request(host, *port, creds, method, params.clone(), timeout) {
                Err(Failure::Connect(m)) => last = Some(m),
                Err(Failure::Rpc { code, message }) if message.contains("Invalid token") || message.contains("Invalid credentials") => {
                    refused = Some(Failure::Rpc { code, message });
                }
                other => return other,
            }
        }
        if let Some(r) = refused {
            return Err(r);
        }
        if !wait {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let shown = match ports {
        [one] => one.to_string(),
        many => many
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("/"),
    };
    Err(Failure::Cli(format!(
        "Could not connect to the server {host}:{shown}{}\n\nMake sure tencoind (or tencoin-qt) is running and that you are connecting to the correct RPC port and data directory.",
        last.map_or_else(String::new, |l| format!(" ({l})"))
    )))
}

// ------------------------------------------------------------------------------------------------------------------------- output

/// `format_result`: raw strings, `true`/`false`, indented JSON, nothing for `null`.
fn format_result(result: &JsonValue) -> Result<String, String> {
    Ok(match result {
        JsonValue::Null => String::new(),
        JsonValue::Str(s) => s
            .iter()
            .map(|c| char::from_u32(*c).unwrap_or('\u{fffd}'))
            .collect(),
        JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        other => dumps_with(other, Some(2), false).map_err(|e| e.message)?,
    })
}

fn splitlines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(std::mem::take(&mut cur));
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => out.push(std::mem::take(&mut cur)),
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn run(
    argv: &[String],
    env: &CliEnv,
    stdin: &mut dyn FnMut() -> String,
    out: &mut CliOutput,
) -> Result<(), Failure> {
    let (opts, command, mut words) = parse_args(argv)?;
    let usage = USAGE
        .replace("{version}", CLI_VERSION)
        .replace("{port}", &DEFAULT_RPC_PORT.to_string())
        .replace("{timeout}", &DEFAULT_TIMEOUT.to_string());
    if opts.version {
        out.stdout.push_str(&format!("Tencoin RPC client version {CLI_VERSION}\n"));
        return Ok(());
    }
    if opts.help || command.is_empty() {
        let text = format!("{usage}\n");
        if opts.help {
            out.stdout.push_str(&text);
        } else {
            out.stderr.push_str(&text);
            out.code = 1;
        }
        return Ok(());
    }
    if opts.stdin {
        words.extend(
            splitlines(&stdin())
                .into_iter()
                .filter(|l| !l.trim_matches(is_text_space).is_empty()),
        );
    }

    let method = command.to_lowercase();
    let usage_suffix = || get_spec(&method).map_or_else(String::new, usage_line);
    let conv_failure = |c: Conv| match c {
        Conv::Error(m) => Failure::Cli(format!("{m}\n\n{}", usage_suffix())),
        Conv::Raised(m) => Failure::Cli(m),
    };
    let params: JsonValue = if opts.named {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for w in &words {
            let Some((k, v)) = w.split_once('=') else {
                return Err(Failure::Cli(format!(
                    "-named expects name=value, got '{w}'\n\n{}",
                    usage_suffix()
                )));
            };
            pairs.push((k.to_owned(), v.to_owned()));
        }
        let typed = convert_named(&method, &pairs).map_err(conv_failure)?;
        JsonValue::Dict(
            typed
                .into_iter()
                .map(|(k, v)| (utext_of(&k), Typed::to_json(&v)))
                .collect(),
        )
    } else {
        let typed = convert_positional(&method, &words).map_err(conv_failure)?;
        JsonValue::List(typed.iter().map(Typed::to_json).collect())
    };

    let timeout_text = opts
        .rpcclienttimeout
        .clone()
        .unwrap_or_else(|| DEFAULT_TIMEOUT.to_string());
    let seconds: f64 = timeout_text
        .trim_matches(is_text_space)
        .parse()
        .map_err(|_| Failure::Cli(format!("invalid -rpcclienttimeout: {timeout_text}")))?;
    let timeout = if seconds == 0.0 {
        None
    } else if seconds.is_finite() && seconds > 0.0 {
        Some(Duration::from_secs_f64(seconds))
    } else {
        return Err(Failure::Cli(format!(
            "invalid -rpcclienttimeout: {timeout_text}"
        )));
    };

    let (host, ports, creds) = build_endpoint(&opts, env)?;
    let result = call_with_retry(&host, &ports, &creds, &method, &params, timeout, opts.rpcwait)?;
    let text = format_result(&result).map_err(Failure::Cli)?;
    if !text.is_empty() {
        out.stdout.push_str(&text);
        out.stdout.push('\n');
    }
    Ok(())
}

/// The whole client: exit status, standard output and standard error of `tencoin-cli <argv>`.
pub fn run_cli(argv: &[String], env: &CliEnv, stdin: &mut dyn FnMut() -> String) -> CliOutput {
    let mut out = CliOutput::default();
    match run(argv, env, stdin, &mut out) {
        Ok(()) => {}
        Err(Failure::Rpc { code, message }) => {
            out.stderr
                .push_str(&format!("error code: {code}\nerror message:\n{message}\n"));
            out.code = 1;
        }
        Err(Failure::Cli(m) | Failure::Connect(m)) => {
            out.stderr.push_str(&format!("error: {m}\n"));
            out.code = 1;
        }
    }
    out
}
