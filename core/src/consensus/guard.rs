// SPDX-License-Identifier: MIT OR Apache-2.0
//! Acceptance rules added in 1.0.1: the future time limit and the BIP141 witness commitment.

use super::block::Block;
use super::hash::sha256d;
use super::merkle::merkle_root;
use super::tx::Transaction;

/// A block may be at most 2 hours ahead of this node's clock. Gaps between blocks are not limited.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;
/// Blocks below this height were mined by 1.0.0 and carry no commitment.
pub const WITNESS_COMMITMENT_HEIGHT: u64 = 20_000;
#[must_use]
pub fn time_not_too_far(timestamp: u32) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    u64::from(timestamp) <= now.saturating_add(MAX_FUTURE_BLOCK_TIME)
}

/// OP_RETURN, push of 36 bytes, the BIP141 header `aa21a9ed`.
pub const COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
const COMMITMENT_LEN: usize = 38;

/// `SHA256d(witness root || reserved value)`. `others` excludes the coinbase, whose wtxid counts as 32 zero bytes.
#[must_use]
pub fn witness_commitment(others: &[Transaction], reserved: &[u8; 32]) -> [u8; 32] {
    let mut ids = vec![[0_u8; 32]];
    ids.extend(others.iter().map(Transaction::wtxid));
    // `merkle_root` answers in display order; BIP141 hashes the internal order
    let mut root = merkle_root(&ids);
    root.reverse();
    let mut joined = [0_u8; 64];
    let (left, right) = joined.split_at_mut(32);
    left.copy_from_slice(&root);
    right.copy_from_slice(reserved);
    sha256d(&joined)
}

/// The commitment output script for a block template (reserved value: 32 zero bytes).
#[must_use]
pub fn commitment_script(others: &[Transaction]) -> Vec<u8> {
    let mut script = COMMITMENT_PREFIX.to_vec();
    script.extend_from_slice(&witness_commitment(others, &[0_u8; 32]));
    script
}

fn has_witness_data(tx: &Transaction) -> bool {
    tx.vin.iter().any(|i| !i.witness.is_empty())
}

/// BIP141, from the activation height. With a commitment output (the last matching one counts): the coinbase witness is
/// exactly one 32-byte item and the commitment matches. Without one: no transaction may carry witness data.
#[must_use]
pub fn witness_committed(block: &Block, height: u64) -> bool {
    if height < WITNESS_COMMITMENT_HEIGHT {
        return true;
    }
    let Some((coinbase, others)) = block.transactions.split_first() else {
        return false;
    };
    let found = coinbase
        .vout
        .iter()
        .rev()
        .find(|o| o.script_pubkey.len() >= COMMITMENT_LEN && o.script_pubkey.starts_with(&COMMITMENT_PREFIX));
    let Some(output) = found else {
        return !block.transactions.iter().any(has_witness_data);
    };
    let [input] = coinbase.vin.as_slice() else {
        return false;
    };
    let [item] = input.witness.as_slice() else {
        return false;
    };
    let Ok(reserved) = <[u8; 32]>::try_from(item.as_slice()) else {
        return false;
    };
    output.script_pubkey.get(6..COMMITMENT_LEN) == Some(witness_commitment(others, &reserved).as_slice())
}

/// Checked before a block is stored: a copy that was altered without changing the block hash (witness data, or a repeated
/// transaction, which keeps the merkle root) must not mark that hash as failed.
#[must_use]
pub fn not_mutated(block: &Block, height: u64) -> bool {
    let distinct: std::collections::BTreeSet<[u8; 32]> = block.transactions.iter().map(Transaction::txid).collect();
    distinct.len() == block.transactions.len() && witness_committed(block, height)
}
