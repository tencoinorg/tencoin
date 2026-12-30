// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Console only, never reachable over HTTP / CLI RPC.
//!
//! [`dump_private_key`] decrypts the `.tcw` AGAIN with the password (slow: run it in a worker thread), derives the key and
//! returns the result. The key is never logged.

use serde_json::{json, Value};

use super::hd_wallet::{address_path, CHAIN_IMPORTED};
use super::importprivkey_cmd::shlex_split;
use super::payload::from_serde;
use super::privkey::{encode_wif, imported_keys_of, signing_secret};
use super::tcb::{AddressRow, Tcb};
use super::tcw::{load_wallet, TcwError};
use crate::consensus::address::{validate_address, AddressKind, Network, Validation};
use crate::consensus::descriptors::p2pk_address;

pub const USAGE: &str = "dumpprivkey \"address_or_label\"";

pub const HELP: &str = "dumpprivkey \"address_or_label\"\n\nShows the private key (WIF) of one address of the OPEN wallet. Console only.\n\nArguments:\n  address_or_label   an address of the open wallet, or a label. A label that belongs to more than\n                     one address shows nothing but the list of its addresses: run the command again\n                     with one of them.\n\nYou are asked for the wallet password again. The result is secret: anyone who has the key can spend\nevery coin sent to the address. It is never written to the log or to the history; `clear` wipes the\nconsole. A wallet that is watch-only has no keys to show.\n\nResult:  address, address_type, label, private_key (WIF), format, compressed, source (hd|imported),\n         derivation_path (hd only), note.\n\nExamples:\n  dumpprivkey \"tc1q...\"\n  dumpprivkey \"savings\"\n  dumpprivkey \"pk(0279be66...1798)\"      (a p2pk key: its public key, as pk(...) or bare)\n";

pub const WARNING: &str = "WARNING: the private key below gives full control over this address. Keep it secret. Use `clear` to wipe this console when you are done.";

#[derive(Debug)]
pub enum DumpKeyError {
    Message(String),
    /// The label belongs to several addresses; the text lists them. No key was touched.
    AmbiguousLabel(String),
    /// A wrong wallet password and the other `.tcw` errors.
    Tcw(TcwError),
}

impl std::fmt::Display for DumpKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Message(m) | Self::AmbiguousLabel(m) => f.write_str(m),
            Self::Tcw(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DumpKeyError {}

impl From<TcwError> for DumpKeyError {
    fn from(e: TcwError) -> Self {
        Self::Tcw(e)
    }
}

fn derr<T>(m: impl Into<String>) -> Result<T, DumpKeyError> {
    Err(DumpKeyError::Message(m.into()))
}

/// `dumpprivkey "x"` -> `x`. Exactly one argument; quotes are optional (a label may contain spaces only when quoted).
///
/// # Errors
pub fn parse_command(text: &str) -> Result<String, DumpKeyError> {
    let line = super::textutil::strip(text);
    let body = if line.to_lowercase().starts_with("dumpprivkey") { &line["dumpprivkey".len()..] } else { line };
    let body = super::textutil::strip(body);
    if body.is_empty() {
        return derr(format!("Usage: {USAGE}"));
    }
    let Some(parts) = shlex_split(body) else { return derr(format!("Usage: {USAGE}   (unbalanced quotes)")) };
    if parts.len() != 1 || super::textutil::strip(&parts[0]).is_empty() {
        return derr(format!("Usage: {USAGE}   (give one address or one label; quote a label that has spaces)"));
    }
    Ok(super::textutil::strip(&parts[0]).to_owned())
}

fn is_imported(row: &AddressRow) -> bool {
    row.chain == CHAIN_IMPORTED
}

fn describe_row(row: &AddressRow) -> String {
    let where_ = if is_imported(row) {
        "imported".to_owned()
    } else {
        format!("hd  {}", address_path(&row.addr_type, row.chain, row.idx, 0).unwrap_or_default())
    };
    format!("{}   {:<7}  {where_}", row.address, row.addr_type)
}

fn norm_label(s: &str) -> String {
    super::textutil::casefold(super::textutil::strip(s))
}

/// The address row to dump. Needs the wallet to be open and able to hold keys; never touches a secret.
///
/// # Errors
/// [`DumpKeyError`] (`AmbiguousLabel` for a label with 2+ addresses).
pub fn resolve_target(wallet: Option<&Value>, argument: &str, net: &Network) -> Result<AddressRow, DumpKeyError> {
    let Some(tcb_path) = wallet.and_then(|w| w.get("_tcb_path")).and_then(Value::as_str).filter(|p| !p.is_empty()) else {
        return derr("dumpprivkey: no wallet is open. Open one first (File > Wallet > Open Wallet).");
    };
    if wallet.and_then(|w| w.get("is_watch_only")).and_then(Value::as_bool).unwrap_or(false) {
        return derr("dumpprivkey: this wallet is watch-only; it holds no private keys to show.");
    }
    let arg = super::textutil::strip(argument);
    if arg.is_empty() {
        return derr(format!("Usage: {USAGE}"));
    }
    let tcb = Tcb::open(std::path::Path::new(tcb_path)).map_err(|e| DumpKeyError::Message(e.to_string()))?;
    if let Validation::Valid(d) = validate_address(arg, net) {
        let lookup = if d.kind == AddressKind::P2pk { p2pk_address(&d.program) } else { arg.to_owned() }; // pk(<hex>) / bare key -> canonical text
        return match tcb.get_address_row(&lookup).map_err(|e| DumpKeyError::Message(e.to_string()))? {
            Some(r) => Ok(r),
            None => derr(format!("address {arg} is not in the open wallet")),
        };
    }
    let wanted = norm_label(arg);
    let mut matches: Vec<AddressRow> = tcb.list_addresses(None, None).map_err(|e| DumpKeyError::Message(e.to_string()))?.into_iter().filter(|r| !wanted.is_empty() && norm_label(&r.label) == wanted).collect();
    match matches.len() {
        0 => derr(format!("no address or label \"{arg}\" in the open wallet")),
        1 => Ok(matches.remove(0)),
        n => {
            matches.sort_by(|a, b| (&a.addr_type, a.chain, a.idx).cmp(&(&b.addr_type, b.chain, b.idx)));
            let mut lines = vec![format!("Label \"{arg}\" belongs to {n} addresses, so no key was shown. Run dumpprivkey with one of these addresses:")];
            lines.extend(matches.iter().map(|r| format!("  {}", describe_row(r))));
            Err(DumpKeyError::AmbiguousLabel(lines.join("\n")))
        }
    }
}

/// Decrypts the wallet file again with `password`, derives the key of `row` from the FRESH payload and returns the result. SLOW (the KDF):
/// run it in a thread.
///
/// # Errors
pub fn dump_private_key(wallet_path: &std::path::Path, password: &str, row: &AddressRow, net: &Network) -> Result<Value, DumpKeyError> {
    let payload = load_wallet(wallet_path, password)?;
    let pj = from_serde(&payload);
    let Some(ring) = signing_secret(&pj) else { return derr("dumpprivkey: this wallet holds no private keys (it is watch-only).") };
    let source = if is_imported(row) { "imported" } else { "hd" };
    let mut compressed = true; // HD-derived keys are always compressed
    if source == "imported" {
        let Some(e) = imported_keys_of(&pj).into_iter().find(|e| e.address == row.address) else {
            return derr(format!("the private key of {} is not in the wallet file", row.address));
        };
        compressed = e.compressed;
    }
    let addr_row = row.to_addr_row().ok_or_else(|| DumpKeyError::Message("the address row is damaged".to_owned()))?;
    let key = ring.private_key_for(&addr_row).map_err(|e| DumpKeyError::Message(e.0))?;
    // never show a key that does not own the address (a corrupt .tcb row, a wrong type, ...)
    let pubkey = super::ec::privkey_to_pubkey(key.as_ref(), compressed).map_err(|e| DumpKeyError::Message(e.0))?;
    let derived = super::hd::pubkey_to_address_for_type(&pubkey, &row.addr_type, net).map_err(|e| DumpKeyError::Message(e.0))?;
    if derived != row.address {
        return derr(format!("the key derived for {} does not match that address; nothing was shown", row.address));
    }
    let wif = encode_wif(key.as_ref(), compressed).map_err(|e| DumpKeyError::Message(e.0))?;
    let mut result = json!({
        "address": row.address,
        "address_type": row.addr_type,
        "label": row.label,
        "private_key": wif,
        "format": "WIF",
        "compressed": compressed,
        "source": source,
    });
    if source == "hd" {
        result["derivation_path"] = json!(address_path(&row.addr_type, row.chain, row.idx, 0).unwrap_or_default());
    }
    result["note"] = json!(format!("Anyone who has this key can spend every coin sent to this address. Keep it secret. Re-import with: importprivkey \"<private_key>\" \"{}\"", row.addr_type));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line() {
        assert_eq!(parse_command("dumpprivkey \"my label\"").unwrap(), "my label");
        assert_eq!(parse_command("dumpprivkey tc1qabc").unwrap(), "tc1qabc");
        assert!(parse_command("dumpprivkey").is_err());
        assert!(parse_command("dumpprivkey a b").is_err());
        assert!(parse_command("dumpprivkey \"a").unwrap_err().to_string().contains("unbalanced quotes"));
    }
}
