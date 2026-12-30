// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Zeroizing holders for key material. They never print their content and wipe their memory when dropped.

use zeroize::Zeroize;

/// 32 secret bytes (a private key).
pub struct Secret32([u8; 32]);

impl Secret32 {
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// # Panics
    /// If `b` is shorter than 32 bytes (callers pass keys they have just derived).
    #[must_use]
    pub fn from_slice(b: &[u8]) -> Self {
        let mut k = [0_u8; 32];
        k.copy_from_slice(&b[..32]);
        Self(k)
    }

    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(self.0)
    }
}

impl AsRef<[u8]> for Secret32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret32(..)")
    }
}

impl PartialEq for Secret32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.iter().zip(other.0.iter()).fold(0_u8, |a, (x, y)| a | (x ^ y)) == 0
    }
}

impl Eq for Secret32 {}

/// Secret bytes of any length (a seed).
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_content() {
        let s = Secret32::new([7; 32]);
        assert_eq!(format!("{s:?}"), "Secret32(..)");
        assert_eq!(s.duplicate(), s);
        assert_eq!(s.as_ref().len(), 32);
        assert_eq!(format!("{:?}", SecretBytes::new(vec![1, 2])), "SecretBytes(..)");
    }
}
