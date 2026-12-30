//! The difficulty rules of the main chain: the whole real chain passes them, and simulated periods move towards 5 minutes.

use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::difficulty::{chain_required_bits, check_chain_difficulty, POW_LIMIT_BITS, RETARGET_ENFORCED_HEIGHT};
use tencoin_core::consensus::pow::bits_to_target;

fn real_headers() -> Vec<(u32, u32, String, [u8; 32])> {
    let data = std::fs::read("mainnet_data/blk00000.dat").unwrap();
    let (mut pos, mut out) = (0, Vec::new());
    while pos + 8 <= data.len() && data[pos..pos + 4] == [0x0a, 0x0d, 0x0e, 0x10] {
        let n = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let block = Block::parse(&data[pos + 8..pos + 8 + n], 0, ParserFlavor::Storage).unwrap().0;
        let hash = block.hash();
        out.push((block.header.timestamp, block.header.bits, hash.iter().map(|b| format!("{b:02x}")).collect(), block.header.prev_block_hash));
        pos += 8 + n;
    }
    out
}

#[test]
fn every_block_of_the_real_chain_passes() {
    let chain = real_headers();
    assert!(chain.len() > 16_000);
    let header_at = |h: u64| chain.get(h as usize).map(|x| (x.0, x.1));
    for (height, (_, bits, hash, _)) in chain.iter().enumerate() {
        check_chain_difficulty(height as u64, hash, *bits, &header_at).unwrap_or_else(|e| panic!("height {height}: {e}"));
    }
}

#[test]
fn blocks_four_to_eight_are_pinned() {
    let chain = real_headers();
    let none = |_: u64| None;
    for h in 4..=8 {
        assert!(check_chain_difficulty(h, &chain[h as usize].2, chain[h as usize].1, &none).is_ok());
        assert!(check_chain_difficulty(h, &"0".repeat(64), POW_LIMIT_BITS, &none).is_err());
    }
    // the same easy bits anywhere else are refused
    assert!(check_chain_difficulty(9, &chain[4].2, chain[4].1, &none).is_err());
}

/// Mines `periods` retarget periods after the real chain with a constant hash rate, given as the number of seconds a block of
/// difficulty 1 takes; returns `(required difficulty, average seconds per block)` of each period.
fn simulate(periods: u64, seconds_at_difficulty_1: f64) -> Vec<(f64, f64)> {
    let mut chain: Vec<(u32, u32)> = real_headers().iter().map(|x| (x.0, x.1)).collect();
    // fill up to the next retarget height, one block every five minutes at difficulty 1
    while chain.len() % 2016 != 0 {
        chain.push((chain.last().unwrap().0 + 300, POW_LIMIT_BITS));
    }
    let limit = bits_to_target(POW_LIMIT_BITS);
    let difficulty = |bits: u32| {
        let ratio = &limit * 1_000_000_u32 / bits_to_target(bits);
        u64::try_from(ratio).unwrap() as f64 / 1e6
    };
    let mut result = Vec::new();
    for _ in 0..periods {
        let mut time = f64::from(chain.last().unwrap().0);
        let start = time;
        let mut required = 0;
        for _ in 0..2016 {
            let height = chain.len() as u64;
            required = chain_required_bits(height, &|h| chain.get(h as usize).copied()).unwrap();
            time += seconds_at_difficulty_1 * difficulty(required);
            let header_at = |h: u64| chain.get(h as usize).copied();
            assert!(check_chain_difficulty(height, "x", required, &header_at).is_ok());
            chain.push((time as u32, required));
        }
        result.push((difficulty(required), (time - start) / 2016.0));
    }
    result
}

#[test]
fn fast_miners_drive_the_difficulty_up_until_blocks_take_five_minutes() {
    // 1.5 s per block at difficulty 1: the equilibrium is difficulty 200
    let r = simulate(8, 1.5);
    for (i, (d, gap)) in r.iter().enumerate() {
        println!("period {}: difficulty {d:.2}, {gap:.0} s per block", i + 1);
    }
    let (difficulty, gap) = r[r.len() - 1];
    assert!((difficulty - 200.0).abs() < 8.0 && (gap - 300.0).abs() < 12.0, "{difficulty} {gap}");
    // at most four times harder from one period to the next
    assert!(r.windows(2).all(|w| w[1].0 <= w[0].0 * 4.01));
}

#[test]
fn slow_miners_stay_at_difficulty_one() {
    for (difficulty, _) in simulate(3, 3000.0) {
        assert!((difficulty - 1.0).abs() < 1e-3, "{difficulty}");
    }
}

#[test]
fn a_block_easier_than_required_is_refused_after_enforcement() {
    let mut chain: Vec<(u32, u32)> = Vec::new();
    // one period mined every 30 s at difficulty 1, far above the enforcement height
    let start = RETARGET_ENFORCED_HEIGHT;
    for h in 0..start + 2016 {
        chain.push((1_800_000_000 + h as u32 * 30, POW_LIMIT_BITS));
    }
    let header_at = |h: u64| chain.get(h as usize).copied();
    let next = chain.len() as u64;
    let required = chain_required_bits(next, &header_at).unwrap();
    assert!(bits_to_target(required) < bits_to_target(POW_LIMIT_BITS));
    assert!(check_chain_difficulty(next, "x", required, &header_at).is_ok());
    assert!(check_chain_difficulty(next, "x", POW_LIMIT_BITS, &header_at).is_err());
}

#[test]
fn a_single_very_hard_block_does_not_decide_the_next_period() {
    let mut chain: Vec<(u32, u32)> = (0..14_112_u32).map(|h| (1_800_000_000 + h * 300, POW_LIMIT_BITS)).collect();
    chain.last_mut().unwrap().1 = 0x1b00_ffff; // 65536 times harder, on the last block of the period
    let required = chain_required_bits(14_112, &|h| chain.get(h as usize).copied()).unwrap();
    assert!(bits_to_target(required) * 101_u32 > bits_to_target(POW_LIMIT_BITS) * 100_u32);
}
