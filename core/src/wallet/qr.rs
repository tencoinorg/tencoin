// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The mask the two libraries pick can differ, so the matrices need not be identical module for module; both are valid,
//! equivalent codes.

use qrcode::{Color, EcLevel, QrCode};

/// A 2D grid (`true` = dark module) for `data`, including a quiet-zone border of `box_border` modules on each side.
///
/// # Errors
/// The text of the encoder when `data` is too long for a QR code.
pub fn build_qr_matrix(data: &str, box_border: usize) -> Result<Vec<Vec<bool>>, String> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M).map_err(|e| e.to_string())?;
    let w = code.width();
    let colors = code.to_colors();
    let size = w + 2 * box_border;
    let mut m = vec![vec![false; size]; size];
    for y in 0..w {
        for x in 0..w {
            m[y + box_border][x + box_border] = colors[y * w + x] == Color::Dark;
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_is_square_with_border() {
        let m = build_qr_matrix("tencoin:tc1qexample?amount=1.5", 2).unwrap();
        assert!(m.len() >= 25 && m.iter().all(|r| r.len() == m.len()));
        assert!(m[0].iter().all(|b| !b) && m.iter().all(|r| !r[0]));
        assert!(m.iter().flatten().any(|b| *b));
    }
}
