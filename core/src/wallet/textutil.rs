// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::casefold_table::CASEFOLD;

#[must_use]
pub fn is_text_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

#[must_use]
pub fn strip(text: &str) -> &str {
    text.trim_matches(is_text_space)
}

#[must_use]
pub fn casefold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let cp = u32::from(c);
        match CASEFOLD.binary_search_by_key(&cp, |(k, _)| *k) {
            Ok(i) => out.extend(CASEFOLD[i].1.iter().filter_map(|u| char::from_u32(*u))),
            Err(_) => out.push(c),
        }
    }
    out
}

/// # Errors
pub fn bytes_fromhex(text: &str) -> Result<Vec<u8>, String> {
    super::payload::from_hex(text)
}

#[must_use]
pub fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

#[must_use]
pub fn os_error_text(e: &std::io::Error, path: &str, second_path: Option<&str>) -> String {
    let (errno, text) = match e.raw_os_error() {
        Some(n) => (n, strerror(n, e)),
        None => (0, e.to_string()),
    };
    let mut s = format!("[Errno {errno}] {text}: '{path}'");
    if let Some(p) = second_path {
        s.push_str(&format!(" -> '{p}'"));
    }
    s
}

fn strerror(n: i32, e: &std::io::Error) -> String {
    match n {
        2 => "No such file or directory".to_owned(),
        13 => "Permission denied".to_owned(),
        21 => "Is a directory".to_owned(),
        20 => "Not a directory".to_owned(),
        _ => {
            // `std` formats `<text> (os error N)`
            let t = e.to_string();
            t.split(" (os error").next().unwrap_or(&t).to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_and_fold() {
        assert_eq!(strip("\u{a0} a b \u{1f}\n"), "a b");
        assert_eq!(casefold("Stra\u{df}e"), "strasse");
        assert_eq!(casefold("ABC"), "abc");
        assert_eq!(casefold("\u{130}"), "i\u{307}");
    }

    #[test]
    fn hex_and_time() {
        assert_eq!(bytes_fromhex("0a ff").unwrap(), vec![10, 255]);
        assert!(now_secs() > 1_700_000_000);
        let e = std::io::Error::from_raw_os_error(2);
        assert_eq!(os_error_text(&e, "x.txt", None), "[Errno 2] No such file or directory: 'x.txt'");
    }
}
