// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Not reproduced (stated in `NODE_STATE_SPEC.md` section 24): the IP address allow-list sees the peer address of the socket only; the
//! random token of an unset `rpc_token` is read from the operating system; the bracketed-host and non-ASCII host checks of `urlsplit` for an
//! absolute-form request target.

use super::build::{jint, jstr, obj};
use super::convert::parse_int_value;
use super::dispatch::{execute_rpc, positional_to_named, lower_text, RpcBackend, RpcFailure};
use super::json::{dumps, loads, JsonValue, Utext};
use super::textfmt::to_text;
use std::io::{Read, Write};

pub const NODE_VERSION: &str = "1.0.1";

fn cps(s: &str) -> Utext {
    s.chars().map(u32::from).collect()
}

fn to_string(c: &[u32]) -> String {
    c.iter()
        .map(|x| char::from_u32(*x).unwrap_or('\u{fffd}'))
        .collect()
}

fn dget<'a>(d: &'a [(Utext, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    let k = cps(key);
    d.iter().find(|(name, _)| *name == k).map(|(_, v)| v)
}

fn truthy(v: &JsonValue) -> bool {
    super::textfmt::is_truthy(v)
}

// ------------------------------------------------------------------------------------------------ authenticator

/// The `rpc_*` keys of the configuration that `RPCAuthenticator` reads (`None` = key absent).
#[derive(Debug, Clone, PartialEq)]
pub struct AuthConfig {
    /// `rpc_auth_type` (default `token`; anything but `token` means user and password).
    pub auth_type: String,
    pub token: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    /// `rpc_allow_ip` (default `["127.0.0.1"]`).
    pub allowed_ips: Vec<String>,
    pub rate_limit_enabled: bool,
    pub rate_limit_requests: f64,
    pub rate_limit_seconds: f64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            auth_type: "token".to_owned(),
            token: None,
            user: None,
            password: None,
            allowed_ips: vec!["127.0.0.1".to_owned()],
            rate_limit_enabled: false,
            rate_limit_requests: 100.0,
            rate_limit_seconds: 60.0,
        }
    }
}

/// What `authenticate` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    Ok,
    Denied(String),
    Crash,
}

/// `RPCAuthenticator`.
#[derive(Debug)]
pub struct Authenticator {
    cfg: AuthConfig,
    token: String,
    user: String,
    password: String,
    history: Vec<(String, Vec<f64>)>,
}

fn random_token() -> String {
    let mut buf = [0_u8; 16];
    if getrandom::getrandom(&mut buf).is_err() {
        // the clock is the last resort: a token nobody sees is still not guessable by a client that does not know the second
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        buf.copy_from_slice(&t.to_le_bytes());
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

impl Authenticator {
    /// `RPCAuthenticator(config)`; a missing or empty token is replaced by a random one.
    #[must_use]
    pub fn new(cfg: AuthConfig) -> Self {
        let token = cfg
            .token
            .clone()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(random_token);
        let user = cfg
            .user
            .clone()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "tencoin".to_owned());
        let password = cfg.password.clone().unwrap_or_default();
        Self {
            cfg,
            token,
            user,
            password,
            history: Vec::new(),
        }
    }

    fn ip_allowed(&self, ip: &str) -> bool {
        let list = &self.cfg.allowed_ips;
        if list.iter().any(|x| x == "*" || x == "0.0.0.0") {
            return true;
        }
        if ip == "127.0.0.1" || ip == "::1" {
            return true;
        }
        list.iter().any(|x| x == ip)
    }

    fn rate_ok(&mut self, ip: &str, now: f64) -> bool {
        let pos = self.history.iter().position(|(k, _)| k == ip);
        let idx = pos.unwrap_or_else(|| {
            self.history.push((ip.to_owned(), Vec::new()));
            self.history.len().saturating_sub(1)
        });
        let (secs, max) = (self.cfg.rate_limit_seconds, self.cfg.rate_limit_requests);
        let Some((_, h)) = self.history.get_mut(idx) else {
            return true;
        };
        while h.first().is_some_and(|t| *t < now - secs) {
            h.remove(0);
        }
        if h.len() as f64 >= max {
            return false;
        }
        h.push(now);
        true
    }

    pub fn authenticate(
        &mut self,
        req: &[(Utext, JsonValue)],
        client_ip: &str,
        now: f64,
    ) -> AuthResult {
        if !self.ip_allowed(client_ip) {
            return AuthResult::Denied(format!("IP {client_ip} not allowed for RPC access"));
        }
        if self.cfg.rate_limit_enabled && !self.rate_ok(client_ip, now) {
            return AuthResult::Denied("Rate limit exceeded".to_owned());
        }
        let text = |key: &str| -> Option<Utext> {
            match dget(req, key) {
                Some(v) if truthy(v) => to_text(v).ok(),
                _ => Some(Vec::new()),
            }
        };
        let digest_equal = |a: &[u32], b: &[u32]| -> Option<bool> {
            if a.iter().chain(b).any(|c| *c >= 0x80) {
                None
            } else {
                Some(a == b)
            }
        };
        if self.cfg.auth_type == "token" {
            let Some(token) = text("token") else {
                return AuthResult::Crash;
            };
            match digest_equal(&token, &cps(&self.token)) {
                None => AuthResult::Crash,
                Some(true) => AuthResult::Ok,
                Some(false) => AuthResult::Denied("Invalid token".to_owned()),
            }
        } else {
            let user = match dget(req, "user") {
                Some(v) if truthy(v) => to_text(v).ok(),
                _ => text("username"),
            };
            let (Some(user), Some(password)) = (user, text("password")) else {
                return AuthResult::Crash;
            };
            let Some(user_ok) = digest_equal(&user, &cps(&self.user)) else {
                return AuthResult::Crash;
            };
            let Some(pass_ok) = digest_equal(&password, &cps(&self.password)) else {
                return AuthResult::Crash;
            };
            if user_ok && pass_ok {
                AuthResult::Ok
            } else {
                AuthResult::Denied("Invalid username or password".to_owned())
            }
        }
    }

    /// `get_auth_info()`.
    #[must_use]
    pub fn auth_info(&self) -> JsonValue {
        if self.cfg.auth_type == "token" {
            let chars: Vec<char> = self.token.chars().collect();
            let shown: String = if chars.len() > 16 {
                let head: String = chars.iter().take(8).collect();
                let tail: String = chars.iter().skip(chars.len().saturating_sub(8)).collect();
                format!("{head}...{tail}")
            } else {
                self.token.clone()
            };
            obj(vec![("type", jstr("token")), ("token", jstr(&shown))])
        } else {
            obj(vec![("type", jstr("userpass")), ("user", jstr(&self.user))])
        }
    }
}

// ------------------------------------------------------------------------------------------------ HTTP pieces

/// One parsed request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    /// Headers in order, names as sent.
    pub headers: Vec<(String, String)>,
    pub client_ip: String,
}

impl HttpRequest {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// What a request ended in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Response(HttpResponse),
    NoResponse,
}

fn days_to_civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `email.utils.formatdate(usegmt=True)`.
#[must_use]
pub fn http_date(secs: i64) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = days_to_civil(days);
    let wd = usize::try_from((days + 3).rem_euclid(7)).unwrap_or(0);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS.get(wd).copied().unwrap_or("Mon"),
        d,
        MONTHS
            .get(usize::try_from(m.saturating_sub(1)).unwrap_or(0))
            .copied()
            .unwrap_or("Jan"),
        y,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

impl HttpResponse {
    /// The bytes on the wire: status line, `Server`, `Date`, the headers, a blank line, the body.
    #[must_use]
    pub fn to_bytes(&self, now: f64) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {} {}\r\nServer: TencoinRPC/{NODE_VERSION} Rust\r\nDate: {}\r\n",
            self.status,
            self.reason,
            http_date(now.floor() as i64)
        );
        for (k, v) in &self.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

fn reason_of(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Content Too Large",
        414 => "URI Too Long",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        505 => "HTTP Version Not Supported",
        _ => "???",
    }
}

fn explain_of(status: u16) -> &'static str {
    match status {
        400 => "Bad request syntax or unsupported method",
        414 => "URI is too long",
        431 => "The server is unwilling to process the request because either an individual header field, or all the header fields collectively, are too large",
        501 => "Server does not support this operation",
        505 => "Cannot fulfill request",
        _ => "???",
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[must_use]
pub fn error_response(status: u16, message: Option<&str>, explain: Option<&str>) -> HttpResponse {
    let message = message.unwrap_or_else(|| reason_of(status));
    let explain = explain.unwrap_or_else(|| explain_of(status));
    let body = format!(
        "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: {status}</p>\n        <p>Message: {}.</p>\n        <p>Error code explanation: {status} - {}.</p>\n    </body>\n</html>\n",
        html_escape(message),
        html_escape(explain)
    )
    .into_bytes();
    HttpResponse {
        status,
        reason: message.to_owned(),
        headers: vec![
            ("Connection".to_owned(), "close".to_owned()),
            (
                "Content-Type".to_owned(),
                "text/html;charset=utf-8".to_owned(),
            ),
            ("Content-Length".to_owned(), body.len().to_string()),
        ],
        body,
    }
}

fn json_response(status: u16, data: &JsonValue) -> Outcome {
    let Ok(text) = dumps(data, None) else {
        return Outcome::NoResponse;
    };
    let body = text.into_bytes();
    Outcome::Response(HttpResponse {
        status,
        reason: reason_of(status).to_owned(),
        headers: vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Content-Length".to_owned(), body.len().to_string()),
            ("Connection".to_owned(), "close".to_owned()),
            ("Access-Control-Allow-Origin".to_owned(), "*".to_owned()),
        ],
        body,
    })
}

fn rpc_error(code: i64, message: &[u32], id: &JsonValue) -> JsonValue {
    obj(vec![
        ("jsonrpc", jstr("2.0")),
        (
            "error",
            obj(vec![
                ("code", jint(code)),
                ("message", JsonValue::Str(message.to_vec())),
            ]),
        ),
        ("id", id.clone()),
    ])
}

/// `urllib.parse.urlparse(url).path` (without the bracketed-host and non-ASCII host checks).
#[must_use]
pub fn url_path(url: &str) -> String {
    let mut url: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    if let Some(i) = url.find(':') {
        let first_ok = url.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
        if i > 0
            && first_ok
            && url
                .get(..i)
                .is_some_and(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)))
        {
            url = url.get(i + 1..).unwrap_or_default().to_owned();
        }
    }
    if url.starts_with("//") {
        let rest = url.get(2..).unwrap_or_default();
        let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        url = rest.get(cut..).unwrap_or_default().to_owned();
    }
    if let Some((a, _)) = url.split_once('#') {
        url = a.to_owned();
    }
    if let Some((a, _)) = url.split_once('?') {
        url = a.to_owned();
    }
    url
}

/// `base64.b64decode(text)` (not strict): characters outside the alphabet are skipped, padding ends the data, a dangling group is an error.
fn b64decode(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    let mut out = Vec::new();
    let (mut acc, mut quad, mut pads) = (0_u32, 0_u32, 0_u32);
    for b in text.bytes() {
        let v = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                if quad >= 2 {
                    pads += 1;
                    if quad + pads >= 4 {
                        return Some(out);
                    }
                }
                continue;
            }
            _ => continue,
        };
        if pads > 0 {
            continue;
        }
        acc = (acc << 6) | v;
        quad += 1;
        if quad == 4 {
            out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]);
            acc = 0;
            quad = 0;
        }
    }
    match quad {
        0 => Some(out),
        2 => {
            out.push((acc >> 4) as u8);
            None
        }
        3 => {
            out.push((acc >> 10) as u8);
            out.push((acc >> 2) as u8);
            None
        }
        _ => None,
    }
}

fn inject_basic_auth(req: &HttpRequest, request: &mut Vec<(Utext, JsonValue)>) {
    let header = req.header("Authorization").unwrap_or("");
    if !header.to_lowercase().starts_with("basic ") {
        return;
    }
    let Some((_, payload)) = header.split_once(' ') else {
        return;
    };
    let Some(bytes) = b64decode(payload) else {
        return;
    };
    let Ok(decoded) = String::from_utf8(bytes) else {
        return;
    };
    let Some((user, password)) = decoded.split_once(':') else {
        return;
    };
    for (k, v) in [("user", user), ("password", password)] {
        if dget(request, k).is_none() {
            request.push((cps(k), jstr(v)));
        }
    }
}

/// The text of an `RpcFailure` as the `except` clauses of `do_POST` print it.
fn failure_answer(f: &RpcFailure, id: &JsonValue) -> JsonValue {
    match f {
        RpcFailure::Unknown(m) => rpc_error(-32601, m, id),
        RpcFailure::Value(m) => rpc_error(-32602, m, id),
        RpcFailure::Other { message, .. } => {
            let mut msg = cps("Internal error: ");
            msg.extend(message);
            rpc_error(-32603, &msg, id)
        }
    }
}

fn do_get(req: &HttpRequest) -> Outcome {
    let path = url_path(&req.path);
    if path == "/" || path == "/status" {
        json_response(
            200,
            &obj(vec![
                ("status", jstr("running")),
                ("version", jstr(NODE_VERSION)),
            ]),
        )
    } else {
        json_response(404, &obj(vec![("error", jstr("Not Found"))]))
    }
}

fn do_options() -> Outcome {
    Outcome::Response(HttpResponse {
        status: 200,
        reason: "OK".to_owned(),
        headers: vec![
            ("Access-Control-Allow-Origin".to_owned(), "*".to_owned()),
            (
                "Access-Control-Allow-Methods".to_owned(),
                "POST, GET, OPTIONS".to_owned(),
            ),
            (
                "Access-Control-Allow-Headers".to_owned(),
                "Content-Type, Authorization".to_owned(),
            ),
            ("Content-Length".to_owned(), "0".to_owned()),
            ("Connection".to_owned(), "close".to_owned()),
        ],
        body: Vec::new(),
    })
}

pub type BodyReader<'a> = dyn FnMut(Option<usize>) -> Vec<u8> + 'a;

const MAX_BODY: i64 = 10 * 1024 * 1024;

fn do_post(
    req: &HttpRequest,
    read_body: &mut BodyReader<'_>,
    auth: &mut Authenticator,
    backend: &mut dyn RpcBackend,
    now: f64,
) -> Outcome {
    let path = url_path(&req.path);
    if path != "/" && !path.starts_with("/wallet/") {
        return json_response(404, &obj(vec![("error", jstr("Not Found"))]));
    }
    let length = match req.header("Content-Length") {
        None => 0_i64,
        Some(t) => match parse_int_value(t, false).and_then(|n| i64::try_from(n).ok()) {
            Some(n) => n,
            None => return Outcome::NoResponse,
        },
    };
    if length > MAX_BODY {
        return json_response(413, &obj(vec![("error", jstr("Request too large"))]));
    }
    let body = read_body(usize::try_from(length).ok());
    let Ok(text) = String::from_utf8(body) else {
        return Outcome::NoResponse;
    };
    let mut request = match loads(&text) {
        Ok(v) => v,
        Err(e) if e.is_value_error() => {
            return json_response(
                400,
                &obj(vec![
                    ("jsonrpc", jstr("2.0")),
                    (
                        "error",
                        obj(vec![("code", jint(-32700)), ("message", jstr("Parse error"))]),
                    ),
                    ("id", JsonValue::Null),
                ]),
            );
        }
        Err(_) => return Outcome::NoResponse,
    };
    let Some(mut dict) = request.take_dict() else {
        return Outcome::NoResponse;
    };
    inject_basic_auth(req, &mut dict);
    match auth.authenticate(&dict, &req.client_ip, now) {
        AuthResult::Ok => {}
        AuthResult::Crash => return Outcome::NoResponse,
        AuthResult::Denied(why) => {
            let id = dget(&dict, "id").cloned().unwrap_or(JsonValue::Null);
            let why = if why.is_empty() { "Auth failed".to_owned() } else { why };
            return json_response(403, &rpc_error(-18, &cps(&why), &id));
        }
    }
    let id = dget(&dict, "id").cloned().unwrap_or(JsonValue::Null);
    let first = dget(&dict, "method").filter(|v| truthy(v));
    let method = first
        .or_else(|| dget(&dict, "command"))
        .cloned()
        .unwrap_or(JsonValue::Null);
    let params = dget(&dict, "params").cloned().unwrap_or(JsonValue::Null);
    let answer = (|| -> Result<JsonValue, RpcFailure> {
        let params = match params {
            JsonValue::Null => JsonValue::Dict(vec![]),
            JsonValue::List(items) => {
                // `(method or "").lower()`
                let name: Utext = if truthy(&method) {
                    let JsonValue::Str(s) = &method else {
                        return Err(RpcFailure::other(
                            "AttributeError",
                            &format!("expected a string, got {}", method.type_name()),
                        ));
                    };
                    lower_text(s)
                } else {
                    Vec::new()
                };
                let name = if name.iter().all(|c| *c < 0x80) {
                    to_string(&name)
                } else {
                    "\u{fffd}".to_owned()
                };
                positional_to_named(&name, &items)?
            }
            other => other,
        };
        execute_rpc(&method, &params, backend)
    })();
    match answer {
        Ok(result) => {
            let ok = obj(vec![
                ("jsonrpc", jstr("2.0")),
                ("result", result),
                ("id", id.clone()),
            ]);
            // a result that cannot be encoded is an `Exception` of the `try`: `Internal error: <text>`
            match dumps(&ok, None) {
                Ok(_) => json_response(200, &ok),
                Err(e) => json_response(
                    200,
                    &rpc_error(-32603, &cps(&format!("Internal error: {}", e.message)), &id),
                ),
            }
        }
        Err(f) => json_response(200, &failure_answer(&f, &id)),
    }
}

pub fn handle(
    req: &HttpRequest,
    read_body: &mut BodyReader<'_>,
    auth: &mut Authenticator,
    backend: &mut dyn RpcBackend,
    now: f64,
) -> Outcome {
    match req.method.as_str() {
        "GET" => do_get(req),
        "OPTIONS" => do_options(),
        "POST" => do_post(req, read_body, auth, backend, now),
        other => Outcome::Response(error_response(
            501,
            Some(&format!("Unsupported method ({})", quoted_ascii(other))),
            None,
        )),
    }
}

/// `%r` of a command word (a `str` of Latin-1 characters).
fn quoted_ascii(s: &str) -> String {
    let cps: Vec<u32> = s.chars().map(u32::from).collect();
    super::textfmt::str_repr(&cps)
}

// ------------------------------------------------------------------------------------------------ the socket

/// What the socket reader found.
#[derive(Debug)]
pub enum Parsed {
    Request(HttpRequest, Vec<u8>),
    Reply(HttpResponse),
    /// The peer closed or sent nothing usable: no answer.
    Nothing,
}

const MAX_LINE: usize = 65_536;
const MAX_HEADERS: usize = 100;

fn read_line(stream: &mut impl Read, carry: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        if let Some(pos) = carry.iter().position(|b| *b == b'\n') {
            let rest = carry.split_off(pos + 1);
            let line = std::mem::replace(carry, rest);
            return Some(line);
        }
        if carry.len() > MAX_LINE {
            return Some(std::mem::take(carry));
        }
        let mut buf = [0_u8; 4096];
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => {
                return if carry.is_empty() {
                    None
                } else {
                    Some(std::mem::take(carry))
                };
            }
            Ok(n) => carry.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
    }
}

/// `carry` keeps the bytes read past the headers.
pub fn read_request(stream: &mut impl Read, client_ip: &str, carry: &mut Vec<u8>) -> Parsed {
    let Some(line) = read_line(stream, carry) else {
        return Parsed::Nothing;
    };
    if line.len() > MAX_LINE {
        return Parsed::Reply(error_response(414, None, None));
    }
    let latin: String = line.iter().map(|b| char::from(*b)).collect();
    let requestline = latin.trim_end_matches(['\r', '\n']).to_owned();
    let words: Vec<&str> = requestline.split_whitespace().collect();
    if words.is_empty() {
        return Parsed::Nothing;
    }
    if words.len() >= 3 {
        let version = words.last().copied().unwrap_or("");
        let numbers: Option<(u64, u64)> = version.strip_prefix("HTTP/").and_then(|v| {
            let parts: Vec<&str> = v.split('.').collect();
            let [a, b] = parts.as_slice() else {
                return None;
            };
            let ok = |p: &str| !p.is_empty() && p.len() <= 10 && p.bytes().all(|c| c.is_ascii_digit());
            (ok(a) && ok(b)).then(|| (a.parse().unwrap_or(0), b.parse().unwrap_or(0)))
        });
        let Some((major, _)) = numbers else {
            let msg = format!("Bad request version ({})", quoted_ascii(version));
            return Parsed::Reply(error_response(400, Some(&msg), None));
        };
        if major >= 2 {
            let base = version.split_once('/').map_or("", |(_, v)| v);
            let msg = format!("Invalid HTTP version ({base})");
            return Parsed::Reply(error_response(505, Some(&msg), None));
        }
    }
    if !(2..=3).contains(&words.len()) {
        let msg = format!("Bad request syntax ({})", quoted_ascii(&requestline));
        return Parsed::Reply(error_response(400, Some(&msg), None));
    }
    let (command, mut path) = (
        words.first().copied().unwrap_or(""),
        words.get(1).copied().unwrap_or("").to_owned(),
    );
    if words.len() == 2 && command != "GET" {
        let msg = format!("Bad HTTP/0.9 request type ({})", quoted_ascii(command));
        return Parsed::Reply(error_response(400, Some(&msg), None));
    }
    if path.starts_with("//") {
        path = format!("/{}", path.trim_start_matches('/'));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    if words.len() == 3 {
        loop {
            let Some(h) = read_line(stream, carry) else {
                break;
            };
            if h.len() > MAX_LINE {
                let m = "Line too long";
                return Parsed::Reply(error_response(431, Some(m), Some("got more than 65536 bytes")));
            }
            let text: String = h.iter().map(|b| char::from(*b)).collect();
            let text = text.trim_end_matches(['\r', '\n']);
            if text.is_empty() {
                break;
            }
            if headers.len() >= MAX_HEADERS {
                return Parsed::Reply(error_response(
                    431,
                    Some("Too many headers"),
                    Some("got more than 100 headers"),
                ));
            }
            if text.starts_with([' ', '\t']) {
                if let Some((_, v)) = headers.last_mut() {
                    v.push(' ');
                    v.push_str(text.trim());
                }
                continue;
            }
            if let Some((k, v)) = text.split_once(':') {
                headers.push((k.to_owned(), v.trim().to_owned()));
            }
        }
    }
    Parsed::Request(
        HttpRequest {
            method: command.to_owned(),
            path,
            headers,
            client_ip: client_ip.to_owned(),
        },
        std::mem::take(carry),
    )
}

/// What the server shares between connections.
pub struct ServerCtx {
    pub auth: Authenticator,
    pub backend: Box<dyn RpcBackend + Send>,
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Serves ONE request on `stream` (every answer closes the connection).
pub fn serve_connection<S: Read + Write>(
    mut stream: S,
    client_ip: &str,
    ctx: &std::sync::Mutex<ServerCtx>,
) {
    let mut carry = Vec::new();
    let (req, leftover) = match read_request(&mut stream, client_ip, &mut carry) {
        Parsed::Request(r, l) => (r, l),
        Parsed::Reply(resp) => {
            let _ = stream.write_all(&resp.to_bytes(now_secs()));
            return;
        }
        Parsed::Nothing => return,
    };
    if req
        .header("Expect")
        .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"))
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let mut pending = leftover;
    let outcome = {
        let Ok(mut guard) = ctx.lock() else {
            return;
        };
        let ServerCtx { auth, backend } = &mut *guard;
        let mut read_body = |n: Option<usize>| -> Vec<u8> {
            let mut body = std::mem::take(&mut pending);
            match n {
                Some(want) => {
                    while body.len() < want {
                        let mut buf = [0_u8; 8192];
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(k) => body.extend_from_slice(buf.get(..k).unwrap_or_default()),
                        }
                    }
                    body.truncate(want);
                }
                None => {
                    let mut rest = Vec::new();
                    let _ = stream.read_to_end(&mut rest);
                    body.extend_from_slice(&rest);
                }
            }
            body
        };
        handle(&req, &mut read_body, auth, backend.as_mut(), now_secs())
    };
    if let Outcome::Response(resp) = outcome {
        let _ = stream.write_all(&resp.to_bytes(now_secs()));
    }
}
