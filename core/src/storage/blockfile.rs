// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A record is `magic(4) | size(4, little-endian) | payload`. The scan starts at `start` and repeats:
//! * at `pos`, if `pos + 8 <= end`, the head is read; with the magic and `0 < size <= max_size` the record is complete
//!   when `pos + 8 + size <= end` (otherwise the scan ENDS: a record cut short by a crash) and the scan continues after it;
//! * in every other case (zeros of the preallocation, garbage, a zero or absurd size) the scan moves to the next
//!   occurrence of the magic at or after `pos + 1` and ends when there is none.
//!
//! Zero-filled tails, damaged stretches and torn last records are therefore skipped. The true length of a file is not in the
//! file (preallocation), it is where the last complete record ends.

use std::io;
use std::path::Path;

/// `TENCOIN_MAGIC = 0x100e0d0a` as written to disk (little-endian u32).
pub const MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0e, 0x10];
/// `MAX_BLOCKFILE_SIZE`: 128 MiB. Also the largest record payload the scan accepts.
pub const MAX_BLOCKFILE_SIZE: usize = 134_217_728;
/// `RECORD_HEADER_SIZE`: magic and size.
pub const RECORD_HEADER_SIZE: usize = 8;

/// One complete record: where its payload starts and how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordPos {
    /// Offset of the payload (after the 8-byte header).
    pub payload_pos: usize,
    /// Payload length.
    pub len: usize,
}

impl RecordPos {
    /// Offset just after the record.
    #[must_use]
    pub fn end(&self) -> usize {
        self.payload_pos.saturating_add(self.len)
    }
}

fn find_magic(data: &[u8], from: usize) -> Option<usize> {
    let tail = data.get(from..)?;
    tail.windows(MAGIC.len())
        .position(|w| w == MAGIC)
        .and_then(|i| from.checked_add(i))
}

/// Every complete record of `data` from `start`, in file order (`scan_records`).
#[must_use]
pub fn scan_records(data: &[u8], start: usize, max_size: usize) -> Vec<RecordPos> {
    let end = data.len();
    let mut out = Vec::new();
    let mut pos = start;
    while pos
        .checked_add(RECORD_HEADER_SIZE)
        .is_some_and(|e| e <= end)
    {
        let head = data.get(pos..pos.saturating_add(RECORD_HEADER_SIZE));
        if let Some([m0, m1, m2, m3, s0, s1, s2, s3]) = head {
            if [*m0, *m1, *m2, *m3] == MAGIC {
                let size = usize::try_from(u32::from_le_bytes([*s0, *s1, *s2, *s3])).unwrap_or(0);
                if size > 0 && size <= max_size {
                    let payload_pos = pos.saturating_add(RECORD_HEADER_SIZE);
                    if payload_pos.checked_add(size).is_none_or(|e| e > end) {
                        return out; // cut short by a crash
                    }
                    out.push(RecordPos {
                        payload_pos,
                        len: size,
                    });
                    pos = payload_pos.saturating_add(size);
                    continue;
                }
            }
        }
        match find_magic(data, pos.saturating_add(1)) {
            Some(next) => pos = next,
            None => return out,
        }
    }
    out
}

/// The payload of a record found by [`scan_records`].
#[must_use]
pub fn payload<'a>(data: &'a [u8], r: &RecordPos) -> Option<&'a [u8]> {
    data.get(r.payload_pos..r.end())
}

/// A whole block file read into memory, with its records located.
#[derive(Debug, Clone)]
pub struct BlockFile {
    data: Vec<u8>,
    records: Vec<RecordPos>,
}

impl BlockFile {
    /// Read `path` (read-only) and scan it.
    ///
    /// # Errors
    /// The I/O error of reading the file.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self::from_bytes(std::fs::read(path)?))
    }

    /// Scan bytes already in memory.
    #[must_use]
    pub fn from_bytes(data: Vec<u8>) -> Self {
        let records = scan_records(&data, 0, MAX_BLOCKFILE_SIZE);
        Self { data, records }
    }

    /// The records, in file order.
    #[must_use]
    pub fn records(&self) -> &[RecordPos] {
        &self.records
    }

    /// The `i`-th payload.
    #[must_use]
    pub fn payload(&self, i: usize) -> Option<&[u8]> {
        payload(&self.data, self.records.get(i)?)
    }

    /// Offset just after the last complete record: the true size of the data in the file (the file itself may be longer).
    #[must_use]
    pub fn used_size(&self) -> usize {
        self.records.last().map_or(0, RecordPos::end)
    }

    /// Length of the file as read.
    #[must_use]
    pub fn file_len(&self) -> usize {
        self.data.len()
    }
}

/// `blkNNNNN.dat`.
#[must_use]
pub fn block_file_name(n: u32) -> String {
    format!("blk{n:05}.dat")
}

/// `revNNNNN.dat`.
#[must_use]
pub fn undo_file_name(n: u32) -> String {
    format!("rev{n:05}.dat")
}

/// The numbers of the `blkNNNNN.dat` files in `dir`, ascending (`block_file_numbers`).
///
/// # Errors
/// The I/O error of listing the directory.
pub fn block_file_numbers(dir: &Path) -> io::Result<Vec<u32>> {
    let mut nums = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(mid) = name
            .strip_prefix("blk")
            .and_then(|s| s.strip_suffix(".dat"))
        {
            if !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = mid.parse::<u32>() {
                    nums.push(n);
                }
            }
        }
    }
    nums.sort_unstable();
    Ok(nums)
}
