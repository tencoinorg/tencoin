// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The import itself is [`super::imported::import_private_key`].

use super::textutil::is_text_space;

pub const HELP: &str = "importprivkey \"<private_key>\" ( \"<type>\" \"<label>\" \"<compressed|uncompressed>\" )\n\nAdds a private key to the open wallet and saves it in the wallet file.\n\n  private_key   WIF or 64 hex digits (recognised automatically)\n  type          p2pkh (Legacy), p2sh (P2SH-SegWit), p2wpkh (Native SegWit) or p2pk (Pay-to-Public-Key);\n                default p2wpkh\n  label         a name for the address, shown in the Receive tab (\"\" for none)\n  compressed | uncompressed\n                the form of the public key. A 64-digit hex key has no flag of its own, so this decides\n                (default: compressed). A WIF key already says which it is: asking for the other form is\n                refused. Uncompressed is possible for p2pkh and p2pk only (SegWit needs compressed keys).\n\nA p2pk key has no address format: the wallet shows it as its descriptor, pk(<public_key_hex>). It can\nreceive and send like any other address of the wallet (coins sent to the pk(...) text, or to the bare\npublic key, are found by it), with time locks, hash locks, dual locks and refund locks too.\n\n  importprivkey \"PRIVATE_KEY\" \"p2pkh\" \"Cold Wallet\"\n  importprivkey \"PRIVATE_KEY\" \"p2wpkh\" \"Savings\"\n  importprivkey \"PRIVATE_KEY\" \"p2pk\" \"Old coins\" \"uncompressed\"\n  importprivkey \"PRIVATE_KEY\" \"p2pk\" \"\" \"compressed\"\n\nThe wallet password is asked for (the wallet file is re-encrypted with the new key in it).\nThe previous version of the file is deleted only after the new one has been read back\nsuccessfully. A key of another network, a bad checksum or an out-of-range value is refused\nand nothing is saved. Coins sent to the key's address are then part of the wallet; whatever\nis left over by a payment from them returns to the same address.";

/// `ImportCommandError`: the command line could not be understood (the text is meant for the user).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportCommandError(pub String);

impl std::fmt::Display for ImportCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ImportCommandError {}

/// `mask_command`: `importprivkey "KEY" ...` with the key replaced by `"********"` (the regex, by hand).
#[must_use]
pub fn mask_command(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() && is_text_space(chars[i]) {
        i += 1;
    }
    const WORD: &str = "importprivkey";
    let w: Vec<char> = WORD.chars().collect();
    if chars.len() < i + w.len() || !chars[i..i + w.len()].iter().zip(&w).all(|(a, b)| a.to_ascii_lowercase() == *b) {
        return text.to_owned();
    }
    i += w.len();
    let ws_start = i;
    while i < chars.len() && is_text_space(chars[i]) {
        i += 1;
    }
    if i == ws_start || i >= chars.len() {
        return text.to_owned(); // `\s+` needs at least one space, then an argument
    }
    let head: String = chars[..i].iter().collect();
    let end = match chars[i] {
        q @ ('"' | '\'') => match chars[i + 1..].iter().position(|c| *c == q) {
            Some(p) => i + 1 + p + 1,
            None => {
                let mut j = i;
                while j < chars.len() && !is_text_space(chars[j]) {
                    j += 1;
                }
                j
            }
        },
        _ => {
            let mut j = i;
            while j < chars.len() && !is_text_space(chars[j]) {
                j += 1;
            }
            j
        }
    };
    let rest: String = chars[end..].iter().collect();
    format!("{head}\"********\"{rest}")
}

const B58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The SHAPE of a private key: 51-52 base58 characters, or exactly 64 hex digits.
#[must_use]
pub fn looks_like_key(token: &str) -> bool {
    let n = token.chars().count();
    ((51..=52).contains(&n) && token.chars().all(|c| B58.contains(c))) || (n == 64 && token.chars().all(|c| c.is_ascii_hexdigit()))
}

fn is_token_char(c: char) -> bool {
    !(is_text_space(c) || matches!(c, '"' | '\'' | '[' | ']' | '{' | '}' | '(' | ')' | ','))
}

fn mask_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if token.is_empty() {
            return;
        }
        let lower: String = token.chars().take(8).collect::<String>().to_lowercase();
        if lower == "privkey:" {
            let rest: String = token.chars().skip(8).collect();
            let head: String = token.chars().take(8).collect();
            if looks_like_key(&rest) {
                out.push_str(&head);
                out.push_str("********");
            } else {
                out.push_str(token);
            }
        } else if looks_like_key(token) {
            out.push_str("********");
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for c in text.chars() {
        if is_token_char(c) {
            token.push(c);
        } else {
            flush(&mut token, &mut out);
            out.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

/// The command line with every private key hidden, for the console echo and the history.
#[must_use]
pub fn mask_secrets(text: &str) -> String {
    let t = text.trim_start_matches(is_text_space);
    let word: String = t.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect::<String>().to_lowercase();
    match word.as_str() {
        "importprivkey" => {
            let masked = mask_command(text);
            if masked == text {
                mask_tokens(text)
            } else {
                masked
            }
        }
        "signrawtransaction" => mask_tokens(text),
        _ => text.to_owned(),
    }
}

/// # Errors
#[must_use]
pub fn shlex_split(text: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            c if matches!(c, ' ' | '\t' | '\r' | '\n') => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match it.next() {
                        Some('\'') => break,
                        Some(ch) => cur.push(ch),
                        None => return None,
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match it.next() {
                        Some('"') => break,
                        Some('\\') => match it.next() {
                            Some(n @ ('"' | '\\')) => cur.push(n),
                            Some(n) => {
                                cur.push('\\');
                                cur.push(n);
                            }
                            None => return None,
                        },
                        Some(ch) => cur.push(ch),
                        None => return None,
                    }
                }
            }
            '\\' => {
                in_word = true;
                cur.push(it.next()?);
            }
            other => {
                in_word = true;
                cur.push(other);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    Some(out)
}

/// `(private_key, type_or_empty, label, compression_or_empty)` from the whole command line, quotes honoured.
///
/// # Errors
/// [`ImportCommandError`] with the messages.
pub fn parse_command(text: &str) -> Result<(String, String, String, String), ImportCommandError> {
    let Some(parts) = shlex_split(text) else {
        return Err(ImportCommandError(format!("The quotes in this command do not match. Put the label in double quotes.\n\n{HELP}")));
    };
    let args: Vec<&String> = parts.iter().skip(1).collect();
    if args.is_empty() {
        return Err(ImportCommandError(format!("Missing the private key.\n\n{HELP}")));
    }
    if args.len() > 4 {
        return Err(ImportCommandError(format!("Too many arguments. A label with spaces must be in quotes.\n\n{HELP}")));
    }
    let get = |i: usize| args.get(i).map_or_else(String::new, |s| (*s).clone());
    Ok((get(0), get(1), get(2), get(3)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn masking() {
        assert_eq!(mask_command(&format!("importprivkey \"{HEX}\" p2pkh \"Cold Wallet\"")), "importprivkey \"********\" p2pkh \"Cold Wallet\"");
        assert_eq!(mask_command(&format!("  ImportPrivKey {HEX}")), "  ImportPrivKey \"********\"");
        assert_eq!(mask_command("getxpub"), "getxpub");
        assert_eq!(mask_secrets(&format!("signrawtransaction \"0200\" privkey:{HEX} ['{HEX}']")), "signrawtransaction \"0200\" privkey:******** ['********']");
        assert_eq!(mask_secrets("getbalance"), "getbalance");
        assert_eq!(mask_secrets(&format!("importprivkey(\"{HEX}\")")), "importprivkey(\"********\")");
    }

    #[test]
    fn parsing() {
        assert_eq!(parse_command("importprivkey KEY p2pkh \"My label\" compressed").unwrap(), ("KEY".into(), "p2pkh".into(), "My label".into(), "compressed".into()));
        assert!(parse_command("importprivkey").unwrap_err().0.starts_with("Missing the private key."));
        assert!(parse_command("importprivkey a b c d e").unwrap_err().0.starts_with("Too many arguments."));
        assert!(parse_command("importprivkey \"a").unwrap_err().0.starts_with("The quotes in this command do not match."));
        assert_eq!(shlex_split("a 'b c' \"d\\\"e\" f\\ g").unwrap(), vec!["a", "b c", "d\"e", "f g"]);
    }
}
