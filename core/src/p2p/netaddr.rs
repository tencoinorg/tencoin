// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

/// An IPv4 or IPv6 address (`value` holds 32 or 128 bits); an IPv6 address may carry a scope id (`fe80::1%eth0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAddr {
    pub v6: bool,
    pub value: u128,
    pub scope: Option<String>,
}

/// A network: the (masked) address and the prefix length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpNetwork {
    pub addr: IpAddr,
    pub prefix: u32,
}

const fn bits_of(v6: bool) -> u32 {
    if v6 {
        128
    } else {
        32
    }
}

fn all_ones(v6: bool) -> u128 {
    if v6 {
        u128::MAX
    } else {
        u128::from(u32::MAX)
    }
}

/// The netmask of `prefix` bits.
fn mask_of(v6: bool, prefix: u32) -> u128 {
    let host_bits = bits_of(v6).saturating_sub(prefix);
    let host = 1_u128
        .checked_shl(host_bits)
        .map_or(u128::MAX, |x| x.wrapping_sub(1));
    all_ones(v6) & !host
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `IPv4Address._ip_int_from_string` (text without a `/`).
fn parse_v4(text: &str) -> Option<u32> {
    if text.is_empty() {
        return None;
    }
    let octets: Vec<&str> = text.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    let mut value: u32 = 0;
    for o in octets {
        if !is_ascii_digits(o) || o.len() > 3 || (o != "0" && o.starts_with('0')) {
            return None;
        }
        let n: u32 = o.parse().ok()?;
        if n > 255 {
            return None;
        }
        value = value.checked_shl(8)? | n;
    }
    Some(value)
}

fn parse_hextet(s: &str) -> Option<u128> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(s, 16).ok()
}

fn shl(v: u128, n: u32) -> u128 {
    v.checked_shl(n).unwrap_or(0)
}

/// `IPv6Address._ip_int_from_string` (scope id already removed).
fn v6_int(text: &str) -> Option<u128> {
    if text.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = text.split(':').map(str::to_owned).collect();
    if parts.len() < 3 {
        return None;
    }
    if parts.last().is_some_and(|p| p.contains('.')) {
        let last = parts.pop()?;
        let v4 = parse_v4(&last)?;
        parts.push(format!("{:x}", v4 >> 16));
        parts.push(format!("{:x}", v4 & 0xFFFF));
    }
    if parts.len() > 9 {
        return None;
    }
    let last_index = parts.len().saturating_sub(1);
    let mut skip: Option<usize> = None;
    for i in 1..last_index {
        if parts.get(i).is_some_and(String::is_empty) {
            if skip.is_some() {
                return None;
            }
            skip = Some(i);
        }
    }
    let first_empty = parts.first().is_some_and(String::is_empty);
    let last_empty = parts.last().is_some_and(String::is_empty);
    let (hi, lo, skipped) = if let Some(s) = skip {
        let mut hi = s;
        let mut lo = parts.len().saturating_sub(s).saturating_sub(1);
        if first_empty {
            hi = hi.checked_sub(1)?;
            if hi != 0 {
                return None;
            }
        }
        if last_empty {
            lo = lo.checked_sub(1)?;
            if lo != 0 {
                return None;
            }
        }
        let skipped = 8_usize.checked_sub(hi.saturating_add(lo))?;
        if skipped < 1 {
            return None;
        }
        (hi, lo, skipped)
    } else {
        if parts.len() != 8 || first_empty || last_empty {
            return None;
        }
        (parts.len(), 0, 0)
    };
    let mut ip: u128 = 0;
    for p in parts.iter().take(hi) {
        ip = shl(ip, 16) | parse_hextet(p)?;
    }
    ip = shl(ip, u32::try_from(skipped.saturating_mul(16)).ok()?);
    let from = parts.len().saturating_sub(lo);
    for p in parts.iter().skip(from) {
        ip = shl(ip, 16) | parse_hextet(p)?;
    }
    Some(ip)
}

/// `IPv6Address(text)`: a scope id is kept.
fn parse_v6(text: &str) -> Option<IpAddr> {
    if text.contains('/') {
        return None;
    }
    let (body, scope) = match text.split_once('%') {
        None => (text, None),
        Some((b, s)) => {
            if s.is_empty() || s.contains('%') {
                return None;
            }
            (b, Some(s.to_owned()))
        }
    };
    Some(IpAddr {
        v6: true,
        value: v6_int(body)?,
        scope,
    })
}

fn parse_v4_addr(text: &str) -> Option<IpAddr> {
    if text.contains('/') {
        return None;
    }
    Some(IpAddr {
        v6: false,
        value: u128::from(parse_v4(text)?),
        scope: None,
    })
}

#[must_use]
pub fn ip_address(text: &str) -> Option<IpAddr> {
    parse_v4_addr(text).or_else(|| parse_v6(text))
}

impl IpAddr {
    #[must_use]
    pub fn text(&self) -> String {
        if !self.v6 {
            let v = u32::try_from(self.value).unwrap_or(0);
            return format!(
                "{}.{}.{}.{}",
                (v >> 24) & 0xFF,
                (v >> 16) & 0xFF,
                (v >> 8) & 0xFF,
                v & 0xFF
            );
        }
        let hextets: Vec<u16> = (0..8_u32)
            .map(|i| {
                let shift = 112_u32.saturating_sub(i.saturating_mul(16));
                u16::try_from((self.value >> shift) & 0xFFFF).unwrap_or(0)
            })
            .collect();
        // the longest run of zero hextets (the first one on a tie) is written `::` when it is longer than one
        let (mut best_start, mut best_len) = (0_usize, 0_usize);
        let (mut cur_start, mut cur_len) = (0_usize, 0_usize);
        for (i, h) in hextets.iter().enumerate() {
            if *h == 0 {
                if cur_len == 0 {
                    cur_start = i;
                }
                cur_len = cur_len.saturating_add(1);
                if cur_len > best_len {
                    best_len = cur_len;
                    best_start = cur_start;
                }
            } else {
                cur_len = 0;
            }
        }
        let hex = |s: &[u16]| {
            s.iter()
                .map(|h| format!("{h:x}"))
                .collect::<Vec<_>>()
                .join(":")
        };
        let mut out = if best_len > 1 {
            let end = best_start.saturating_add(best_len);
            let head = hextets.get(..best_start).unwrap_or_default();
            let tail = hextets.get(end..).unwrap_or_default();
            format!("{}::{}", hex(head), hex(tail))
        } else {
            hex(&hextets)
        };
        if let Some(s) = &self.scope {
            out.push('%');
            out.push_str(s);
        }
        out
    }
}

fn make_prefix(text: &str, v6: bool) -> Option<u32> {
    let max = bits_of(v6);
    if is_ascii_digits(text) {
        if let Ok(n) = text.parse::<u32>() {
            if n <= max {
                return Some(n);
            }
        }
    }
    if v6 {
        return None;
    }
    let ip = u128::from(parse_v4(text)?);
    prefix_from_int(ip, 32).or_else(|| prefix_from_int(ip ^ u128::from(u32::MAX), 32))
}

fn prefix_from_int(ip: u128, bits: u32) -> Option<u32> {
    let trailing = if ip == 0 {
        bits
    } else {
        ip.trailing_zeros().min(bits)
    };
    let prefix = bits.saturating_sub(trailing);
    let leading = ip.checked_shr(trailing).unwrap_or(0);
    let ones = 1_u128
        .checked_shl(prefix)
        .map_or(u128::MAX, |x| x.wrapping_sub(1));
    (leading == ones).then_some(prefix)
}

/// The address (host bits NOT cleared yet) and the prefix of `text` read as a network of one family.
fn network_parts(text: &str, v6: bool) -> Option<(IpAddr, u32)> {
    let mut it = text.split('/');
    let addr_text = it.next()?;
    let mask = it.next();
    if it.next().is_some() {
        return None;
    }
    let addr = if v6 {
        parse_v6(addr_text)?
    } else {
        parse_v4_addr(addr_text)?
    };
    let prefix = match mask {
        None => bits_of(v6),
        Some(m) => make_prefix(m, v6)?,
    };
    Some((addr, prefix))
}

fn network_of(text: &str, v6: bool) -> Option<IpNetwork> {
    let (addr, prefix) = network_parts(text, v6)?;
    let masked = addr.value & mask_of(v6, prefix);
    // a changed address loses its scope id
    let scope = if masked == addr.value {
        addr.scope
    } else {
        None
    };
    Some(IpNetwork {
        addr: IpAddr {
            v6,
            value: masked,
            scope,
        },
        prefix,
    })
}

#[must_use]
pub fn ip_network(text: &str) -> Option<IpNetwork> {
    network_of(text, false).or_else(|| network_of(text, true))
}

/// The IPv4 reading is tried first; an address that reads fine but has host bits set fails with `<address>/<prefix> has host
/// bits set`, anything else with `'<text>' does not appear to be an IPv4 or IPv6 network`.
///
/// # Errors
pub fn ip_network_strict(text: &str) -> Result<IpNetwork, String> {
    for v6 in [false, true] {
        if let Some((addr, prefix)) = network_parts(text, v6) {
            if addr.value & mask_of(v6, prefix) != addr.value {
                let shown = IpNetwork { addr, prefix };
                return Err(format!("{} has host bits set", shown.text()));
            }
            return network_of(text, v6).ok_or_else(|| network_error(text));
        }
    }
    Err(network_error(text))
}

#[must_use]
pub fn network_error(text: &str) -> String {
    let cps: Vec<u32> = text.chars().map(u32::from).collect();
    format!(
        "{} does not appear to be an IPv4 or IPv6 network",
        crate::rpc::textfmt::str_repr(&cps)
    )
}

impl IpNetwork {
    #[must_use]
    pub fn text(&self) -> String {
        format!("{}/{}", self.addr.text(), self.prefix)
    }

    /// `address in network` (a different family is never inside).
    #[must_use]
    pub fn contains(&self, addr: &IpAddr) -> bool {
        addr.v6 == self.addr.v6 && addr.value & mask_of(self.addr.v6, self.prefix) == self.addr.value
    }
}
