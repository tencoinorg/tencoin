// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::protocol::rate_limit;
use super::session::TokenBucket;
use std::collections::BTreeMap;
use std::net::{IpAddr as StdIp, Ipv4Addr};
use std::sync::OnceLock;
use std::time::Instant;

#[must_use]
pub fn now() -> f64 {
    super::tcp::wall_clock()
}

#[must_use]
pub fn mono() -> f64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64()
}

/// Random bytes from the operating system when it has a device for it, otherwise from the keys the standard library seeds its hash maps with
/// (which the operating system provides), mixed with the clock. Used for node ids, nonces, the address-book key and peer selection. Not for
/// private keys.
#[must_use]
pub fn random_bytes(n: usize) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = vec![0_u8; n];
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut out = Vec::with_capacity(n + 8);
    let mut counter = 0_u64;
    while out.len() < n {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(counter);
        h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
        out.extend_from_slice(&h.finish().to_le_bytes());
        counter = counter.wrapping_add(1);
    }
    out.truncate(n);
    out
}

/// A small, fast, non-cryptographic generator (xorshift64*), seeded from [`random_bytes`]: peer selection and shuffles.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    #[must_use]
    pub fn new() -> Self {
        let b = random_bytes(8);
        let mut a = [0_u8; 8];
        a.copy_from_slice(&b[..8]);
        Self(u64::from_le_bytes(a) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1_u64 << 53) as f64
    }

    /// A number in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        (self.next_u64() % n as u64) as usize
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

impl Default for Rng {
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub fn is_valid_ip(ip: &str) -> bool {
    ip.parse::<StdIp>().is_ok()
}

#[must_use]
pub fn is_valid_port(port: i64) -> bool {
    port > 0 && port < 65_536
}

fn v4_global(a: Ipv4Addr) -> bool {
    let o = a.octets();
    let n = u32::from(a);
    let in_net = |base: [u8; 4], bits: u32| {
        let b = u32::from(Ipv4Addr::from(base));
        let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
        n & mask == b & mask
    };
    if o == [192, 0, 0, 9] || o == [192, 0, 0, 10] {
        return true;
    }
    let private = in_net([0, 0, 0, 0], 8)
        || in_net([10, 0, 0, 0], 8)
        || in_net([127, 0, 0, 0], 8)
        || in_net([169, 254, 0, 0], 16)
        || in_net([172, 16, 0, 0], 12)
        || in_net([192, 0, 0, 0], 29)
        || in_net([192, 0, 0, 170], 31)
        || in_net([192, 0, 2, 0], 24)
        || in_net([192, 168, 0, 0], 16)
        || in_net([198, 18, 0, 0], 15)
        || in_net([198, 51, 100, 0], 24)
        || in_net([203, 0, 113, 0], 24)
        || in_net([240, 0, 0, 0], 4)
        || n == u32::MAX;
    let shared = in_net([100, 64, 0, 0], 10);
    !private && !shared
}

/// `is_routable`: an address a stranger on the internet can reach (IPv6: global unicast `2000::/3` outside the documentation range).
#[must_use]
pub fn is_routable(ip: &str) -> bool {
    match ip.parse::<StdIp>() {
        Ok(StdIp::V4(a)) => v4_global(a) && !a.is_multicast(),
        Ok(StdIp::V6(a)) => {
            let s = a.segments();
            let global_unicast = s[0] & 0xe000 == 0x2000;
            let documentation = s[0] == 0x2001 && s[1] == 0x0db8;
            global_unicast && !documentation
        }
        Err(_) => false,
    }
}

#[must_use]
pub fn netgroup(ip: &str) -> String {
    match ip.parse::<StdIp>() {
        Ok(StdIp::V4(a)) => {
            let o = a.octets();
            format!("v4:{}.{}", o[0], o[1])
        }
        Ok(StdIp::V6(a)) => {
            let s = a.segments();
            format!("v6:{:04x}:{:04x}", s[0], s[1])
        }
        Err(_) => "invalid".to_owned(),
    }
}

/// `split_key("1.2.3.4:10110")`.
#[must_use]
pub fn split_key(key: &str) -> Option<(String, u16)> {
    let (ip, port) = key.rsplit_once(':')?;
    Some((ip.to_owned(), port.parse().ok()?))
}

/// The IP part of a peer key.
#[must_use]
pub fn key_ip(key: &str) -> &str {
    key.rsplit_once(':').map_or(key, |(ip, _)| ip)
}

/// `RateLimiter`: one token bucket per `(key, kind)`; a kind without a limit is always allowed.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: BTreeMap<(String, String), TokenBucket>,
}

impl RateLimiter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(&mut self, key: &str, kind: &str, cost: f64) -> bool {
        let Some((cap, rate)) = rate_limit(kind) else {
            return true;
        };
        if self.buckets.len() > 20_000 {
            self.buckets.clear();
        }
        let now = mono();
        self.buckets
            .entry((key.to_owned(), kind.to_owned()))
            .or_insert_with(|| TokenBucket::new(cap, rate, now))
            .take(cost, now)
    }

    pub fn forget(&mut self, key: &str) {
        self.buckets.retain(|(k, _), _| k != key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routable_and_groups() {
        assert!(is_routable("8.8.8.8"));
        for ip in ["10.0.0.1", "127.0.0.1", "192.168.1.1", "172.16.5.5", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "abc"] {
            assert!(!is_routable(ip), "{ip}");
        }
        assert!(is_routable("192.0.0.9"));
        assert_eq!(netgroup("1.2.3.4"), "v4:1.2");
        assert_eq!(netgroup("2001:4860:4860::8888"), "v6:2001:4860");
        assert_eq!(netgroup("x"), "invalid");
        assert_eq!(split_key("1.2.3.4:10110"), Some(("1.2.3.4".to_owned(), 10110)));
        assert_eq!(key_ip("1.2.3.4:10110"), "1.2.3.4");
    }

    #[test]
    fn rate_limiter_refuses_after_the_burst() {
        let mut r = RateLimiter::new();
        assert!(r.allow("1.2.3.4", "getaddr", 1.0));
        assert!(!r.allow("1.2.3.4", "getaddr", 1.0));
        assert!(r.allow("5.6.7.8", "getaddr", 1.0));
        assert!(r.allow("1.2.3.4", "unknown-kind", 100.0));
        r.forget("1.2.3.4");
        assert!(r.allow("1.2.3.4", "getaddr", 1.0));
    }

    #[test]
    fn rng_shuffles_and_stays_in_range() {
        let mut r = Rng::new();
        for _ in 0..1000 {
            assert!(r.below(7) < 7);
            let f = r.f64();
            assert!((0.0..1.0).contains(&f));
        }
        let mut v: Vec<u32> = (0..50).collect();
        r.shuffle(&mut v);
        let mut s = v.clone();
        s.sort_unstable();
        assert_eq!(s, (0..50).collect::<Vec<u32>>());
    }
}
