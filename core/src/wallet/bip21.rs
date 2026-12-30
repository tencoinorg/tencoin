// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use crate::consensus::params::TENOS_PER_TEC;

pub const SCHEME: &str = "tencoin";

#[must_use]
pub fn quote(text: &str, safe: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~') || (b.is_ascii() && safe.as_bytes().contains(&b)) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `build_payment_uri`: `amount_teno` is in Teno; it is written as a TEC amount trimmed of trailing zeros. Empty values are left out.
#[must_use]
pub fn build_payment_uri(address: &str, amount_teno: Option<i64>, label: &str, message: &str) -> String {
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(a) = amount_teno.filter(|a| *a != 0) {
        let tec = a as f64 / TENOS_PER_TEC as f64;
        let s = format!("{tec:.8}");
        let s = s.trim_end_matches('0').trim_end_matches('.').to_owned();
        params.push(("amount", s));
    }
    if !label.is_empty() {
        params.push(("label", label.to_owned()));
    }
    if !message.is_empty() {
        params.push(("message", message.to_owned()));
    }
    let mut uri = format!("{SCHEME}:{}", quote(address, "/"));
    if !params.is_empty() {
        let q: Vec<String> = params.iter().map(|(k, v)| format!("{}={}", quote(k, ""), quote(v, ""))).collect();
        uri.push('?');
        uri.push_str(&q.join("&"));
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris() {
        assert_eq!(build_payment_uri("tc1qabc", None, "", ""), "tencoin:tc1qabc");
        assert_eq!(build_payment_uri("tc1qabc", Some(150_000_000), "Shop & Co", "a b/c"), "tencoin:tc1qabc?amount=1.5&label=Shop%20%26%20Co&message=a%20b%2Fc");
        assert_eq!(build_payment_uri("x", Some(100_000_000), "", ""), "tencoin:x?amount=1");
        assert_eq!(build_payment_uri("x", Some(1), "", ""), "tencoin:x?amount=0.00000001");
        assert_eq!(quote("é", ""), "%C3%A9");
    }
}
