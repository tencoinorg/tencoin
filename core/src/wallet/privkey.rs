// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! [`super::imported`] builds `importprivkey` and "restore from private key" on top of it.
//!
//! Accepted input: WIF (Base58Check, version [`WIF_VERSION`], optional trailing `0x01` = compressed public key) or exactly 64 hex digits
//! (32 bytes, treated as compressed unless the importer says otherwise). The value must satisfy `1 <= k < n`.

use std::collections::BTreeMap;

use num_bigint::BigUint;

use super::hd::{normalize_hd_address_type, pubkey_to_address_for_type};
use super::hd_wallet::{AddressRow, KeyRing, CHAIN_IMPORTED};
use super::secret::{Secret32, SecretBytes};
use super::payload::{from_hex, get, get_str, jbool, jdict, jint, jstr, set, to_hex, truthy};
use super::tcb::Tcb;
use crate::consensus::address::{b58_decode, b58_encode, script_for_address, Network, ScriptLookup};
use crate::consensus::hash::sha256d;
use crate::consensus::params::WIF_VERSION;
use crate::rpc::json::JsonValue;

pub const IMPORT_ADDRESS_TYPES: [&str; 4] = ["p2pkh", "p2sh", "p2wpkh", "p2pk"];
pub const DEFAULT_IMPORT_TYPE: &str = "p2wpkh";
/// SegWit (p2sh / p2wpkh) needs a compressed public key.
pub const UNCOMPRESSED_OK_TYPES: [&str; 2] = ["p2pkh", "p2pk"];
/// `payload["wallet_type"]` of a wallet made from one key.
pub const WALLET_TYPE_IMPORTED: &str = "imported_key";

#[must_use]
pub fn type_name(addr_type: &str) -> &'static str {
    match addr_type {
        "p2pkh" => "p2pkh (Legacy)",
        "p2sh" => "p2sh (P2SH-SegWit)",
        "p2wpkh" => "p2wpkh (Native SegWit)",
        "p2pk" => "p2pk (Pay-to-Public-Key)",
        _ => "",
    }
}

/// Networks that use another WIF version byte than Tencoin (`FOREIGN_WIF_VERSIONS`).
#[must_use]
pub fn foreign_wif_network(version: u8) -> Option<&'static str> {
    match version {
        0x80 => Some("Bitcoin mainnet"),
        0xEF => Some("Bitcoin testnet / regtest"),
        0xB0 => Some("Litecoin"),
        0x9E => Some("Dogecoin"),
        0xCC => Some("Dash"),
        _ => None,
    }
}

/// The message is meant for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateKeyError(pub String);

impl std::fmt::Display for PrivateKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PrivateKeyError {}

fn perr<T>(m: impl Into<String>) -> Result<T, PrivateKeyError> {
    Err(PrivateKeyError(m.into()))
}

/// A validated private key.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedPrivateKey {
    pub key: [u8; 32],
    /// Does the public key use the 33-byte form?
    pub compressed: bool,
    /// `"wif"` or `"hex"`.
    pub source: &'static str,
    /// hex only: the importer said compressed / uncompressed themselves.
    pub explicit: bool,
}

impl std::fmt::Debug for ParsedPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ParsedPrivateKey({}, compressed: {})", self.source, self.compressed)
    }
}

impl Drop for ParsedPrivateKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

impl ParsedPrivateKey {
    #[must_use]
    pub fn description(&self) -> String {
        if self.source == "hex" {
            if self.explicit {
                return format!("Hex private key, {} public key", if self.compressed { "compressed" } else { "uncompressed" });
            }
            return "Hex private key (treated as a compressed key)".to_owned();
        }
        format!("WIF private key, {}", if self.compressed { "compressed" } else { "uncompressed" })
    }
}

fn order() -> BigUint {
    super::ec::order()
}

fn check_range(key: &[u8]) -> Result<(), PrivateKeyError> {
    let k = BigUint::from_bytes_be(key);
    if k < BigUint::from(1_u8) || k >= order() {
        return perr("This is not a valid private key: its value is outside the allowed range of the secp256k1 curve (it must be at least 1 and less than the curve order).");
    }
    Ok(())
}

fn to_key32(b: &[u8]) -> [u8; 32] {
    let mut k = [0_u8; 32];
    k.copy_from_slice(&b[..32]);
    k
}

/// Recognises and validates a private key given as WIF or as 64 hex digits. Nothing is stored.
///
/// # Errors
/// [`PrivateKeyError`] with a message ready to show.
pub fn parse_private_key(text: &str) -> Result<ParsedPrivateKey, PrivateKeyError> {
    let s = text.trim();
    if s.is_empty() {
        return perr("Enter the private key (WIF or 64 hex digits).");
    }
    let all_hex = s.bytes().all(|b| b.is_ascii_hexdigit()) && s.is_ascii();
    if all_hex && s.len() == 64 {
        let raw = from_hex(s).map_err(PrivateKeyError)?;
        check_range(&raw)?;
        return Ok(ParsedPrivateKey { key: to_key32(&raw), compressed: true, source: "hex", explicit: false });
    }
    if all_hex {
        return perr(format!("A hex private key must be exactly 64 hex digits (32 bytes); this one has {}.", s.chars().count()));
    }
    const B58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if !s.chars().all(|c| B58.contains(c)) {
        return perr("This is not a private key. Enter a WIF key (Base58, 51-52 characters) or exactly 64 hex digits.");
    }
    let Ok(raw) = b58_decode(s) else {
        return perr("This is not a valid Base58 string, so it cannot be a WIF private key.");
    };
    if raw.len() < 5 {
        return perr("This WIF private key is too short.");
    }
    let (body, checksum) = raw.split_at(raw.len() - 4);
    if sha256d(body)[..4] != *checksum {
        return perr("The WIF checksum is wrong: the key was mistyped or damaged.");
    }
    let (version, payload) = (body[0], &body[1..]);
    if version != WIF_VERSION {
        if let Some(other) = foreign_wif_network(version) {
            return perr(format!("This key belongs to another network ({other}), not Tencoin. It was not imported."));
        }
        return perr(format!("This key belongs to another network (WIF version byte 0x{version:02x}), not Tencoin. It was not imported."));
    }
    let (key, compressed) = if payload.len() == 33 && payload[32] == 0x01 {
        (&payload[..32], true)
    } else if payload.len() == 32 {
        (payload, false)
    } else {
        return perr("This WIF key has an unexpected length / compression flag, so it cannot be used.");
    };
    check_range(key)?;
    Ok(ParsedPrivateKey { key: to_key32(key), compressed, source: "wif", explicit: false })
}

/// The WIF text of a 32-byte private key: Base58Check(`WIF_VERSION || key [|| 0x01]`).
///
/// # Errors
/// [`PrivateKeyError`] for a key that is not 32 bytes or out of range.
pub fn encode_wif(key: &[u8], compressed: bool) -> Result<String, PrivateKeyError> {
    if key.len() != 32 {
        return perr("A private key must be exactly 32 bytes.");
    }
    check_range(key)?;
    let mut body = vec![WIF_VERSION];
    body.extend_from_slice(key);
    if compressed {
        body.push(0x01);
    }
    let mut full = body.clone();
    full.extend_from_slice(&sha256d(&body)[..4]);
    Ok(b58_encode(&full))
}

/// `'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2pk'` (a few aliases accepted).
///
/// # Errors
/// [`PrivateKeyError`] for an unknown type.
pub fn normalize_import_type(raw: Option<&str>) -> Result<&'static str, PrivateKeyError> {
    let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else { return Ok(DEFAULT_IMPORT_TYPE) };
    let word = raw.trim().to_lowercase();
    if matches!(word.as_str(), "p2pk" | "pk" | "pay-to-pubkey" | "pay-to-public-key") {
        return Ok("p2pk");
    }
    match normalize_hd_address_type(raw) {
        Ok(t) if IMPORT_ADDRESS_TYPES.contains(&t) => Ok(t),
        _ => perr(format!("Unknown wallet type \"{raw}\". Use p2pkh (Legacy), p2sh (P2SH-SegWit), p2wpkh (Native SegWit) or p2pk (Pay-to-Public-Key).")),
    }
}

/// The `compressed | uncompressed` argument of importprivkey; `None` when it was not given.
///
/// # Errors
/// [`PrivateKeyError`] for anything else.
pub fn normalize_compression(raw: Option<&str>) -> Result<Option<bool>, PrivateKeyError> {
    let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else { return Ok(None) };
    match raw.trim().to_lowercase().as_str() {
        "compressed" => Ok(Some(true)),
        "uncompressed" => Ok(Some(false)),
        _ => perr(format!("The last argument must be \"compressed\" or \"uncompressed\" (the form of the public key), got \"{raw}\".")),
    }
}

/// `parsed` with the requested public-key form. A WIF key already carries its form: asking for the other one is refused.
///
/// # Errors
/// [`PrivateKeyError`] for a contradiction with a WIF key.
pub fn apply_compression(parsed: ParsedPrivateKey, compressed: Option<bool>) -> Result<ParsedPrivateKey, PrivateKeyError> {
    let Some(want) = compressed else { return Ok(parsed) };
    if parsed.source == "wif" {
        if want != parsed.compressed {
            let have = if parsed.compressed { "compressed" } else { "uncompressed" };
            let wants = if want { "compressed" } else { "uncompressed" };
            return perr(format!("This WIF key is the {have} kind, so it cannot be imported as {wants}. A WIF key decides its own public-key form; to choose it yourself give the key as 64 hex digits."));
        }
        return Ok(parsed);
    }
    Ok(ParsedPrivateKey { key: parsed.key, compressed: want, source: "hex", explicit: true })
}

/// `(address, scriptPubKey, public key)` of this key for `addr_type`. For p2pk the "address" is its descriptor, `pk(<hex>)`.
///
/// # Errors
/// [`PrivateKeyError`].
pub fn derive_address(parsed: &ParsedPrivateKey, addr_type: &str, net: &Network) -> Result<(String, Vec<u8>, Vec<u8>), PrivateKeyError> {
    let addr_type = normalize_import_type(Some(addr_type))?;
    if !parsed.compressed && !UNCOMPRESSED_OK_TYPES.contains(&addr_type) {
        return perr("This key is the uncompressed kind, which cannot be used for SegWit addresses (p2sh / p2wpkh need a compressed key). Choose the p2pkh (Legacy) or p2pk type for it.");
    }
    let pubkey = super::ec::privkey_to_pubkey(&parsed.key, parsed.compressed).map_err(|e| PrivateKeyError(e.0))?;
    let address = pubkey_to_address_for_type(&pubkey, addr_type, net).map_err(|e| PrivateKeyError(e.0))?;
    let ScriptLookup::Script(script) = script_for_address(&address, net) else {
        return perr("Could not build the address of this key.");
    };
    Ok((address, script, pubkey))
}

// ---------------------------------------------------------------------------------------------------------------------------
// what a .tcw payload says about imported keys
// ---------------------------------------------------------------------------------------------------------------------------

/// One imported key as the payload stores it (`make_key_entry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub private_key_hex: String,
    pub compressed: bool,
    pub address_type: String,
    pub address: String,
    pub label: String,
    pub created_at: i64,
}

impl KeyEntry {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        jdict(vec![
            ("private_key_hex", jstr(&self.private_key_hex)),
            ("compressed", jbool(self.compressed)),
            ("address_type", jstr(&self.address_type)),
            ("address", jstr(&self.address)),
            ("label", jstr(&self.label)),
            ("created_at", jint(self.created_at)),
        ])
    }

    #[must_use]
    pub fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            private_key_hex: get_str(v, "private_key_hex")?,
            compressed: get(v, "compressed").map_or(true, truthy),
            address_type: get_str(v, "address_type")?,
            address: get_str(v, "address")?,
            label: get_str(v, "label").unwrap_or_default(),
            created_at: super::payload::get_int(v, "created_at").unwrap_or(0),
        })
    }
}

/// The imported-key entries of a decrypted .tcw payload (possibly none; malformed ones are skipped).
#[must_use]
pub fn imported_keys_of(payload: &JsonValue) -> Vec<KeyEntry> {
    match get(payload, "imported_keys") {
        Some(JsonValue::List(l)) => l.iter().filter_map(KeyEntry::from_json).collect(),
        _ => Vec::new(),
    }
}

#[must_use]
pub fn has_seed(payload: &JsonValue) -> bool {
    get(payload, "seed_hex").is_some_and(truthy)
}

/// True if the (decrypted) wallet holds any secret it can sign with: an HD seed or imported keys.
#[must_use]
pub fn can_sign(payload: &JsonValue) -> bool {
    if !truthy(payload) || get(payload, "is_watch_only").is_some_and(truthy) {
        return false;
    }
    has_seed(payload) || !imported_keys_of(payload).is_empty()
}

/// What the wallet code takes as its signing secret: a [`KeyRing`] (seed and / or imported keys), `None` if it cannot sign.
#[must_use]
pub fn signing_secret(payload: &JsonValue) -> Option<KeyRing> {
    if !can_sign(payload) {
        return None;
    }
    let seed = if has_seed(payload) { get_str(payload, "seed_hex").and_then(|h| from_hex(&h).ok()).map(SecretBytes::new) } else { None };
    let mut imported = BTreeMap::new();
    for e in imported_keys_of(payload) {
        if let Ok(b) = from_hex(&e.private_key_hex) {
            if b.len() == 32 {
                imported.insert(e.address.clone(), Secret32::from_slice(&b));
            }
        }
    }
    Some(KeyRing::new(seed, imported))
}

/// A wallet without an HD tree: made from a single private key (no seed, no new addresses).
#[must_use]
pub fn is_non_hd(payload: &JsonValue) -> bool {
    truthy(payload) && !has_seed(payload) && !imported_keys_of(payload).is_empty()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

#[must_use]
pub fn make_key_entry(parsed: &ParsedPrivateKey, addr_type: &str, address: &str, label: &str) -> KeyEntry {
    KeyEntry {
        private_key_hex: to_hex(&parsed.key),
        compressed: parsed.compressed,
        address_type: addr_type.to_owned(),
        address: address.to_owned(),
        label: label.trim().to_owned(),
        created_at: unix_now(),
    }
}

/// The payload of a wallet created from one private key (same field names as an HD payload).
#[must_use]
pub fn build_imported_payload(entry: &KeyEntry, public_key_hex: &str) -> JsonValue {
    let mut d = jdict(vec![
        ("format", jstr("TCW")),
        ("version", jint(1)),
        ("wallet_type", jstr(WALLET_TYPE_IMPORTED)),
        ("mnemonic", JsonValue::Null),
        ("seed_hex", JsonValue::Null),
        ("imported_xprv", JsonValue::Null),
        ("raw_private_key_hex", jstr(&entry.private_key_hex)),
        ("imported_xpub", JsonValue::Null),
        ("address", jstr(&entry.address)),
        ("public_key", jstr(public_key_hex)),
        ("derivation_path", JsonValue::Null),
        ("account_index", JsonValue::Null),
        ("change_index", JsonValue::Null),
        ("address_index", JsonValue::Null),
        ("address_type", jstr(&entry.address_type)),
        ("compressed", jbool(entry.compressed)),
        ("is_watch_only", jbool(false)),
    ]);
    set(&mut d, "imported_keys", JsonValue::List(vec![entry.to_json()]));
    d
}

// ---------------------------------------------------------------------------------------------------------------------------
// the .tcb side
// ---------------------------------------------------------------------------------------------------------------------------

/// Puts the address of an imported key into the .tcb (chain imported, flagged unused until it shows on-chain), with its label, plus
/// an entry in "Recent requests" so the label is listed in the Receive tab. `false` (nothing changed) if it is already there.
///
/// # Errors
/// [`PrivateKeyError`].
pub fn add_imported_address(tcb: &Tcb, entry: &KeyEntry, net: &Network) -> Result<bool, PrivateKeyError> {
    let db = |e: super::tcb::TcbError| PrivateKeyError(e.to_string());
    if tcb.get_address_row(&entry.address).map_err(db)?.is_some() {
        return Ok(false);
    }
    let ScriptLookup::Script(script) = script_for_address(&entry.address, net) else {
        return perr(format!("Could not build the script of {}.", entry.address));
    };
    let idx = tcb.next_index(&entry.address_type, CHAIN_IMPORTED).map_err(db)?;
    tcb.add_address(&entry.address_type, CHAIN_IMPORTED, idx, &entry.address, &to_hex(&script), &entry.label, false).map_err(db)?;
    tcb.add_request(&entry.address, &entry.label, None, "").map_err(db)?;
    Ok(true)
}

/// Makes sure every imported key of the payload has its address in the .tcb. Idempotent; returns how many were added.
///
/// # Errors
/// [`PrivateKeyError`].
pub fn ensure_imported_addresses(tcb: &Tcb, payload: &JsonValue, net: &Network) -> Result<usize, PrivateKeyError> {
    let mut added = 0;
    for e in imported_keys_of(payload) {
        if add_imported_address(tcb, &e, net)? {
            added += 1;
        }
    }
    Ok(added)
}

/// Does this wallet's .tcb carry account xpubs (an HD tree that can make new addresses)?
///
/// # Errors
/// [`PrivateKeyError`].
pub fn wallet_has_hd_tree(tcb: &Tcb) -> Result<bool, PrivateKeyError> {
    Ok(tcb.get_account_xpub("p2wpkh").map_err(|e| PrivateKeyError(e.to_string()))?.is_some())
}

/// The wallet's imported address of this type (else any imported address), or `None`.
///
/// # Errors
/// [`PrivateKeyError`].
pub fn pick_imported_receive_address(tcb: &Tcb, addr_type: &str) -> Result<Option<AddressRow>, PrivateKeyError> {
    let rows = tcb.list_addresses(None, Some(CHAIN_IMPORTED)).map_err(|e| PrivateKeyError(e.to_string()))?;
    let first = rows.first().cloned();
    Ok(rows.into_iter().find(|r| r.addr_type == addr_type).or(first))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn hex_and_wif_roundtrip() {
        let p = parse_private_key(HEX).unwrap();
        assert!(p.compressed && p.source == "hex" && !p.explicit);
        for compressed in [true, false] {
            let wif = encode_wif(&p.key, compressed).unwrap();
            let back = parse_private_key(&wif).unwrap();
            assert_eq!((back.key, back.compressed, back.source), (p.key, compressed, "wif"));
        }
    }

    #[test]
    fn refusals() {
        assert!(parse_private_key("").is_err());
        assert!(parse_private_key("abc").unwrap_err().0.starts_with("A hex private key must be exactly 64"));
        assert!(parse_private_key(&"0".repeat(64)).unwrap_err().0.contains("outside the allowed range"));
        assert!(parse_private_key("not a key!").unwrap_err().0.starts_with("This is not a private key."));
        let wif = encode_wif(&parse_private_key(HEX).unwrap().key, true).unwrap();
        let mut bad = wif.clone();
        bad.replace_range(5..6, if &wif[5..6] == "a" { "b" } else { "a" });
        assert!(parse_private_key(&bad).is_err());
    }

    #[test]
    fn compression_and_types() {
        let hex = parse_private_key(HEX).unwrap();
        let un = apply_compression(hex.clone(), Some(false)).unwrap();
        assert!(!un.compressed && un.explicit);
        let wif = parse_private_key(&encode_wif(&hex.key, true).unwrap()).unwrap();
        assert!(apply_compression(wif, Some(false)).is_err());
        assert_eq!(normalize_import_type(None).unwrap(), "p2wpkh");
        assert_eq!(normalize_import_type(Some("PK")).unwrap(), "p2pk");
        assert!(normalize_import_type(Some("p2wsh")).is_err());
        assert_eq!(normalize_compression(Some(" Compressed ")).unwrap(), Some(true));
        assert!(normalize_compression(Some("x")).is_err());
        let net = Network::MAINNET;
        assert!(derive_address(&un, "p2wpkh", &net).is_err());
        let (a, s, pk) = derive_address(&hex, "p2wpkh", &net).unwrap();
        assert!(a.starts_with(net.hrp) && !s.is_empty() && pk.len() == 33);
        let (_, _, pk65) = derive_address(&un, "p2pkh", &net).unwrap();
        assert_eq!(pk65.len(), 65);
    }

    #[test]
    fn payload_helpers() {
        let p = parse_private_key(HEX).unwrap();
        let (addr, _, pk) = derive_address(&p, "p2wpkh", &Network::MAINNET).unwrap();
        let e = make_key_entry(&p, "p2wpkh", &addr, "  lbl ");
        let payload = build_imported_payload(&e, &to_hex(&pk));
        assert!(can_sign(&payload) && is_non_hd(&payload) && !has_seed(&payload));
        assert_eq!(imported_keys_of(&payload), vec![e.clone()]);
        let ring = signing_secret(&payload).unwrap();
        assert_eq!(ring.imported.get(&addr).map(|k| *k.expose()), Some(p.key));
    }
}
