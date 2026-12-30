// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Account 0 is read from the wallet's `.tcb` (no seed touched); any other account is derived on the spot from the seed (the
//! wallet must be open).
//!
//! There is no single master xpub: the wallet paths `m/44'/5353'/A'`, `m/49'/5353'/A'`, `m/84'/5353'/A'` are hardened, which a public
//! key cannot derive, so the answer is one xpub per type.

use serde_json::{json, Value};

use super::bip32::ExtendedPrivateKey;
use super::bip39::mnemonic_to_seed;
use super::hd::normalize_hd_address_type;
use super::hd_wallet::{account_path, ADDR_TYPES};
use super::payload::from_hex;
use super::privkey::is_non_hd;
use super::tcb::Tcb;

/// Account numbers are hardened levels: `0 ..= 2^31 - 1`.
pub const MAX_ACCOUNT: u64 = (1 << 31) - 1;

pub const HELP: &str = "getxpub ( account type )\n\nShows the extended public key(s) of the open wallet.\n\n  getxpub              all three types (p2pkh, p2sh, p2wpkh) of account 0\n  getxpub p2pkh        the p2pkh xpub of account 0\n  getxpub 0            the three xpubs of account 0\n  getxpub 0 p2pkh      one xpub with its derivation path\n  getxpub 1 p2pkh      another account (derived from the seed: the wallet must be open)\n\nAccount 0 is read from the wallet's .tcb file. Every other account is derived from the seed.\nThere is no single master xpub: the wallet's paths (m/44'/5353'/A', m/49'/5353'/A',\nm/84'/5353'/A') are hardened, which a public key cannot derive, so the answer is one xpub per type.\nAn xpub cannot spend, but it reveals every address and the balance of that account.";

/// `GetXpubError`: the text is meant for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetXpubError(pub String);

impl std::fmt::Display for GetXpubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GetXpubError {}

fn xerr<T>(m: impl Into<String>) -> Result<T, GetXpubError> {
    Err(GetXpubError(m.into()))
}

/// `(account, type)` from the words after `getxpub`, in either order.
///
/// # Errors
/// [`GetXpubError`] with the messages.
pub fn parse_args(args: &[&str]) -> Result<(Option<u32>, Option<&'static str>), GetXpubError> {
    let mut account: Option<u64> = None;
    let mut addr_type: Option<&'static str> = None;
    for word in args {
        if !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) {
            if account.is_some() {
                return xerr(format!("Only one account number can be given.\n\n{HELP}"));
            }
            let n = word.parse::<u64>().unwrap_or(u64::MAX);
            if n > MAX_ACCOUNT {
                return xerr(format!("The account number must be between 0 and {MAX_ACCOUNT}."));
            }
            account = Some(n);
            continue;
        }
        if addr_type.is_some() {
            return xerr(format!("Only one address type can be given.\n\n{HELP}"));
        }
        addr_type = Some(normalize_hd_address_type(word).map_err(|e| GetXpubError(format!("{e}\n\n{HELP}")))?);
    }
    Ok((account.and_then(|a| u32::try_from(a).ok()), addr_type))
}

fn seed_of(wallet: &Value) -> Option<Vec<u8>> {
    if let Some(h) = wallet.get("seed_hex").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return from_hex(h).ok();
    }
    let m = wallet.get("mnemonic").and_then(Value::as_str).unwrap_or("");
    let m = m.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ");
    (!m.is_empty()).then(|| mnemonic_to_seed(&m, "").to_vec())
}

fn derive_xpub(seed: &[u8], addr_type: &str, account: u32) -> Result<String, GetXpubError> {
    let path = account_path(addr_type, account).map_err(GetXpubError)?;
    let node = ExtendedPrivateKey::from_seed(seed).and_then(|m| m.derive_path(&path)).map_err(|e| GetXpubError(e.0))?;
    node.to_xpub().map_err(|e| GetXpubError(e.0))
}

fn entry(addr_type: &str, account: u32, xpub: &str, source: &str) -> Result<Value, GetXpubError> {
    Ok(json!({"type": addr_type, "account": account, "path": account_path(addr_type, account).map_err(GetXpubError)?, "xpub": xpub, "source": source}))
}

/// The answer of `getxpub [account] [type]`: `{"account", "xpubs": [{"type","account","path","xpub","source"}], "note"?}`.
///
/// # Errors
/// [`GetXpubError`] with the messages.
pub fn get_xpubs(wallet: Option<&Value>, account: Option<u32>, addr_type: Option<&str>) -> Result<Value, GetXpubError> {
    let Some(wallet) = wallet.filter(|w| w.get("_tcb_path").and_then(Value::as_str).is_some_and(|p| !p.is_empty())) else {
        return xerr("No wallet is open. Open one first (File > Wallet > Open Wallet).");
    };
    if is_non_hd(&super::payload::from_serde(wallet)) {
        return xerr("This wallet was made from a private key: it has no HD tree, so it has no xpub.");
    }
    let acct = account.unwrap_or(0);
    let types: Vec<&str> = addr_type.map_or_else(|| ADDR_TYPES.to_vec(), |t| vec![t]);
    let mut entries = Vec::new();
    if acct == 0 {
        let tcb_path = wallet.get("_tcb_path").and_then(Value::as_str).unwrap_or("");
        let stored: Vec<(String, String, i64)> = Tcb::open(std::path::Path::new(tcb_path)).and_then(|t| t.get_account_xpub_rows()).map_err(|e| GetXpubError(e.to_string()))?;
        let mut seed: Option<Vec<u8>> = None;
        for t in &types {
            let found = stored.iter().find(|(ty, _, a)| ty == t && *a == 0).map(|(_, x, _)| x.clone());
            let (xpub, source) = match found {
                Some(x) if !x.is_empty() => (x, "tcb"),
                _ => {
                    if seed.is_none() {
                        seed = seed_of(wallet);
                    }
                    let Some(s) = seed.as_deref() else { return xerr(format!("The wallet file has no stored {t} xpub for account 0.")) };
                    (derive_xpub(s, t, 0)?, "seed")
                }
            };
            entries.push(entry(t, 0, &xpub, source)?);
        }
    } else {
        let Some(seed) = seed_of(wallet) else {
            return xerr(format!(
                "Account {acct} is not stored in the wallet file; it has to be derived from the seed, and this wallet is not open (unlocked). Open it with File > Wallet > Open Wallet, then try again."
            ));
        };
        for t in &types {
            entries.push(entry(t, acct, &derive_xpub(&seed, t, acct)?, "seed")?);
        }
    }
    let mut result = json!({"account": acct, "xpubs": entries});
    if let (Some(t), None) = (addr_type, account) {
        result["note"] = json!(format!("This is account 0. For another account use: getxpub <account> {t} (the wallet must be open, the key is derived from the seed)."));
    } else if account.is_none() && addr_type.is_none() {
        result["note"] = json!("A single master xpub is not possible: the wallet paths are hardened, which a public key cannot derive. Each xpub above covers the complete receive + change tree of its type. Other accounts: getxpub <account> [type].");
    }
    Ok(result)
}

/// What the console calls with the words typed after `getxpub`.
///
/// # Errors
/// [`GetXpubError`].
pub fn run(wallet: Option<&Value>, args: &[&str]) -> Result<Value, GetXpubError> {
    let (account, addr_type) = parse_args(args)?;
    get_xpubs(wallet, account, addr_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args() {
        assert_eq!(parse_args(&[]).unwrap(), (None, None));
        assert_eq!(parse_args(&["p2pkh", "1"]).unwrap(), (Some(1), Some("p2pkh")));
        assert_eq!(parse_args(&["segwit"]).unwrap(), (None, Some("p2wpkh")));
        assert!(parse_args(&["1", "2"]).unwrap_err().0.starts_with("Only one account number can be given."));
        assert!(parse_args(&["p2pkh", "p2sh"]).is_err());
        assert!(parse_args(&["2147483648"]).is_err());
        assert!(get_xpubs(None, None, None).is_err());
    }
}
