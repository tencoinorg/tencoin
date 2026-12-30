// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Layout: a 20 byte fixed header (also the AEAD associated data), a 32 byte salt, 4 bytes of Argon2id parameters, a 12 byte
//! nonce and `payload_len` bytes of AES-256-GCM ciphertext followed by the 16 byte tag. The payload is a UTF-8 JSON document.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use serde_json::Value;
use zeroize::Zeroize;

/// `MAGIC`.
pub const MAGIC: &[u8; 3] = b"TCW";
/// `FORMAT_VERSION`.
pub const FORMAT_VERSION: u8 = 0x01;
/// `FIXED_HEADER_LEN`.
pub const FIXED_HEADER_LEN: usize = 20;
/// `SALT_LEN`.
pub const SALT_LEN: usize = 32;
/// `NONCE_LEN`.
pub const NONCE_LEN: usize = 12;
/// `TAG_LEN`.
pub const TAG_LEN: usize = 16;
/// `KDF_PARAMS_LEN`.
pub const KDF_PARAMS_LEN: usize = 4;
/// `KDF_ID_ARGON2ID`.
pub const KDF_ID_ARGON2ID: u8 = 0x01;
/// `CIPHER_ID_AES256_GCM`.
pub const CIPHER_ID_AES256_GCM: u8 = 0x01;
const KEY_LEN: usize = 32;

#[derive(Debug)]
pub enum TcwError {
    /// `TCWFormatError`.
    Format(String),
    /// `TCWVersionError`.
    Version(String),
    /// `TCWAuthError`: wrong password, damaged or changed file.
    Auth(String),
    /// A file system error.
    Io(std::io::Error),
}

impl std::fmt::Display for TcwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(m) | Self::Version(m) | Self::Auth(m) => f.write_str(m),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TcwError {}

impl From<std::io::Error> for TcwError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// `KDFParams`: Argon2id time cost, log2 of the memory in KiB, parallelism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Iterations (1..=255).
    pub time_cost: u8,
    /// log2 of the memory in KiB (`0x10` = 64 MiB).
    pub mem_log2_kib: u8,
    /// Threads (1..=255).
    pub parallelism: u8,
}

impl KdfParams {
    #[must_use]
    pub const fn default_params() -> Self {
        Self { time_cost: 2, mem_log2_kib: 16, parallelism: 2 }
    }

    /// The four bytes stored in the header.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 4] {
        [self.time_cost, self.mem_log2_kib, self.parallelism, 0]
    }

    /// # Errors
    /// A length other than four.
    pub fn from_bytes(data: &[u8]) -> Result<Self, TcwError> {
        match data {
            [t, m, p, _] => Ok(Self { time_cost: *t, mem_log2_kib: *m, parallelism: *p }),
            _ => Err(TcwError::Format(format!("KDFParams requires exactly 4 bytes, got {}", data.len()))),
        }
    }
}

/// `derive_key`: Argon2id (version 0x13) of the UTF-8 password, 32 bytes.
///
/// # Errors
/// A wrong salt length or parameters that Argon2 refuses (memory above what a 32 bit size can hold).
pub fn derive_key(password: &str, salt: &[u8], params: KdfParams) -> Result<[u8; KEY_LEN], TcwError> {
    if salt.len() != SALT_LEN {
        return Err(TcwError::Format(format!("Salt must be {SALT_LEN} bytes, got {}", salt.len())));
    }
    let memory_kib = 1_u32
        .checked_shl(u32::from(params.mem_log2_kib))
        .ok_or_else(|| TcwError::Format("KDF memory parameter out of range".into()))?;
    let p = Params::new(memory_kib, u32::from(params.time_cost), u32::from(params.parallelism), Some(KEY_LEN))
        .map_err(|e| TcwError::Format(format!("invalid KDF parameters: {e}")))?;
    let mut key = [0_u8; KEY_LEN];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| TcwError::Format(format!("key derivation failed: {e}")))?;
    Ok(key)
}

/// `verify_password_strength`: at least eight characters.
///
/// # Errors
/// A shorter password.
pub fn verify_password_strength(password: &str) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err("Wallet password must be at least 8 characters".into());
    }
    Ok(())
}

/// The parsed fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcwHeader {
    /// Format version.
    pub version: u8,
    /// KDF id.
    pub kdf_id: u8,
    /// Cipher id.
    pub cipher_id: u8,
    /// Flags (must be 0).
    pub flags: u8,
    /// Salt length.
    pub salt_len: u8,
    /// Nonce length.
    pub nonce_len: u8,
    /// KDF parameter length.
    pub kdf_params_len: u16,
    /// Length of ciphertext plus tag.
    pub payload_len: u64,
}

impl TcwHeader {
    /// The 20 bytes of the wire format (also the associated data).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FIXED_HEADER_LEN] {
        let mut b = [0_u8; FIXED_HEADER_LEN];
        b[..3].copy_from_slice(MAGIC);
        b[3] = self.version;
        b[4] = self.kdf_id;
        b[5] = self.cipher_id;
        b[6] = self.flags;
        b[7] = self.salt_len;
        b[8] = self.nonce_len;
        b[9] = 0;
        b[10..12].copy_from_slice(&self.kdf_params_len.to_be_bytes());
        b[12..20].copy_from_slice(&self.payload_len.to_be_bytes());
        b
    }

    /// # Errors
    /// A short input or a wrong magic.
    pub fn from_bytes(data: &[u8]) -> Result<Self, TcwError> {
        if data.len() < FIXED_HEADER_LEN {
            return Err(TcwError::Format(format!(
                "File too short: expected at least {FIXED_HEADER_LEN} bytes, got {}",
                data.len()
            )));
        }
        if data.get(..3) != Some(&MAGIC[..]) {
            return Err(TcwError::Format(format!(
                "Not a TCW file (magic={:?}, expected {:?})",
                data.get(..3).unwrap_or(&[]),
                MAGIC
            )));
        }
        let be16 = |i: usize| u16::from_be_bytes([data[i], data[i + 1]]);
        let mut p = [0_u8; 8];
        p.copy_from_slice(&data[12..20]);
        Ok(Self {
            version: data[3],
            kdf_id: data[4],
            cipher_id: data[5],
            flags: data[6],
            salt_len: data[7],
            nonce_len: data[8],
            kdf_params_len: be16(10),
            payload_len: u64::from_be_bytes(p),
        })
    }

    fn validate(&self) -> Result<(), TcwError> {
        if self.version != FORMAT_VERSION {
            return Err(TcwError::Version(format!(
                "Unsupported TCW version: {} (only version {FORMAT_VERSION} is supported)",
                self.version
            )));
        }
        let bad = |what: &str, v: String| Err(TcwError::Format(format!("{what}: {v}")));
        if self.kdf_id != KDF_ID_ARGON2ID {
            return bad("Unknown KDF ID", format!("{:#04x}", self.kdf_id));
        }
        if self.cipher_id != CIPHER_ID_AES256_GCM {
            return bad("Unknown cipher ID", format!("{:#04x}", self.cipher_id));
        }
        if self.flags != 0 {
            return bad("Unknown flags", format!("{:#04x}", self.flags));
        }
        if usize::from(self.salt_len) != SALT_LEN {
            return bad("Unexpected salt length", self.salt_len.to_string());
        }
        if usize::from(self.nonce_len) != NONCE_LEN {
            return bad("Unexpected nonce length", self.nonce_len.to_string());
        }
        if usize::from(self.kdf_params_len) != KDF_PARAMS_LEN {
            return bad("Unexpected KDF params length", self.kdf_params_len.to_string());
        }
        if self.payload_len == 0 {
            return Err(TcwError::Format("Payload length is zero".into()));
        }
        Ok(())
    }
}

fn random<const N: usize>() -> Result<[u8; N], TcwError> {
    let mut b = [0_u8; N];
    getrandom::getrandom(&mut b).map_err(|e| TcwError::Io(std::io::Error::other(format!("no random numbers: {e}"))))?;
    Ok(b)
}

/// Encrypt `payload` with `password` into the bytes of a TCW v1 file, with the given salt, nonce and KDF parameters.
///
/// # Errors
/// [`TcwError`].
pub fn encode_wallet_with(
    payload: &Value,
    password: &str,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    params: KdfParams,
) -> Result<Vec<u8>, TcwError> {
    let mut plaintext = serde_json::to_vec(payload).map_err(|e| TcwError::Format(format!("payload is not serializable: {e}")))?;
    let mut key = derive_key(password, salt, params)?;
    let header = TcwHeader {
        version: FORMAT_VERSION,
        kdf_id: KDF_ID_ARGON2ID,
        cipher_id: CIPHER_ID_AES256_GCM,
        flags: 0,
        salt_len: SALT_LEN as u8,
        nonce_len: NONCE_LEN as u8,
        kdf_params_len: KDF_PARAMS_LEN as u16,
        payload_len: (plaintext.len() + TAG_LEN) as u64,
    };
    let aad = header.to_bytes();
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TcwError::Format("bad key length".into()))?;
    let sealed = cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: &plaintext, aad: &aad })
        .map_err(|_| TcwError::Format("encryption failed".into()));
    key.zeroize();
    plaintext.zeroize();
    let ciphertext = sealed?;
    let mut out = Vec::with_capacity(FIXED_HEADER_LEN + SALT_LEN + KDF_PARAMS_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(salt);
    out.extend_from_slice(&params.to_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// `save_wallet`: encrypt with a fresh salt and nonce and replace `path` atomically (a `.tmp` file, flushed to the disk, then renamed).
///
/// # Errors
/// [`TcwError`].
pub fn save_wallet(path: &Path, payload: &Value, password: &str) -> Result<(), TcwError> {
    let bytes = encode_wallet_with(payload, password, &random::<SALT_LEN>()?, &random::<NONCE_LEN>()?, KdfParams::default_params())?;
    let mut tmp = PathBuf::from(path);
    let mut name = tmp.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(".tmp");
    tmp.set_file_name(name);
    let written = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Decrypt the bytes of a TCW v1 file.
///
/// # Errors
/// [`TcwError::Format`], [`TcwError::Version`], [`TcwError::Auth`] as in `load_wallet`.
pub fn decode_wallet(raw: &[u8], password: &str) -> Result<Value, TcwError> {
    let header = TcwHeader::from_bytes(raw.get(..FIXED_HEADER_LEN).unwrap_or(raw))?;
    header.validate()?;
    let aad = &raw[..FIXED_HEADER_LEN];
    let take = |offset: usize, len: usize, name: &str| -> Result<&[u8], TcwError> {
        offset
            .checked_add(len)
            .and_then(|end| raw.get(offset..end))
            .ok_or_else(|| {
                TcwError::Format(format!(
                    "File truncated while reading '{name}': need {len} bytes at offset {offset}, file is {} bytes",
                    raw.len()
                ))
            })
    };
    let mut off = FIXED_HEADER_LEN;
    let salt = take(off, usize::from(header.salt_len), "salt")?;
    off += usize::from(header.salt_len);
    let kdf_raw = take(off, usize::from(header.kdf_params_len), "kdf_params")?;
    off += usize::from(header.kdf_params_len);
    let nonce = take(off, usize::from(header.nonce_len), "nonce")?;
    off += usize::from(header.nonce_len);
    let payload_len = usize::try_from(header.payload_len).unwrap_or(usize::MAX);
    let ciphertext = take(off, payload_len, "payload")?;
    off += payload_len;
    if off != raw.len() {
        return Err(TcwError::Format(format!("Unexpected trailing bytes: file is {} bytes, expected {off}", raw.len())));
    }
    if ciphertext.len() < TAG_LEN {
        return Err(TcwError::Format(format!(
            "Ciphertext too short: expected at least {TAG_LEN} bytes for the GCM tag, got {}",
            ciphertext.len()
        )));
    }
    let params = KdfParams::from_bytes(kdf_raw)?;
    let mut key = derive_key(password, salt, params)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| TcwError::Format("bad key length".into()))?;
    let opened = cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad });
    key.zeroize();
    let mut plaintext = opened.map_err(|_| TcwError::Auth("Wallet authentication failed: wrong password or corrupted file.".into()))?;
    let parsed = serde_json::from_slice::<Value>(&plaintext).map_err(|e| TcwError::Format(format!("Payload is not valid JSON: {e}")));
    plaintext.zeroize();
    parsed
}

/// `load_wallet`.
///
/// # Errors
/// [`TcwError`], including [`TcwError::Io`] for a missing file.
pub fn load_wallet(path: &Path, password: &str) -> Result<Value, TcwError> {
    decode_wallet(&fs::read(path)?, password)
}

/// `read_header`: the fixed header only (no password needed).
///
/// # Errors
/// [`TcwError`].
pub fn read_header(path: &Path) -> Result<TcwHeader, TcwError> {
    use std::io::Read;
    let mut buf = Vec::with_capacity(FIXED_HEADER_LEN);
    fs::File::open(path)?.take(FIXED_HEADER_LEN as u64).read_to_end(&mut buf)?;
    TcwHeader::from_bytes(&buf)
}
