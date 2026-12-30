// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! It never looks for peers and never listens. Everything that decides anything is in [`super::session`] and [`super::shadow`];
//! this file only moves bytes and reads clocks.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::shadow::{Reaction, Shadow, SyncState};

const SOCKET_TIMEOUT_SECS: f64 = 30.0;

/// Seconds since the Unix epoch.
#[must_use]
pub fn wall_clock() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// How a run may end besides the peer's own doing.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_seconds: f64,
    /// Stop once our tip is at least this high.
    pub stop_at: Option<u64>,
}

/// Connect to `peer` ("host:port"), run the shadow until it is done, and say why it ended.
///
/// # Errors
/// The connection could not be opened.
pub fn run_blocking(
    shadow: &mut Shadow,
    peer: &str,
    mono_start: &Instant,
    limits: Limits,
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(peer)?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mono = || mono_start.elapsed().as_secs_f64();
    let write = |s: &mut TcpStream, r: &Reaction| r.send.is_empty() || s.write_all(&r.send).is_ok();
    let r = shadow.open(wall_clock());
    let mut ended = String::new();
    if !write(&mut stream, &r) {
        ended = "write failed".to_string();
    }
    let mut last_data = wall_clock();
    let mut buf = vec![0_u8; 256 * 1024];
    while ended.is_empty() {
        let r = match stream.read(&mut buf) {
            Ok(0) => {
                ended = "peer closed the connection".to_string();
                shadow.on_eof()
            }
            Ok(n) => {
                last_data = wall_clock();
                let got = buf.get(..n).unwrap_or(&[]);
                shadow.on_read(got, wall_clock(), mono())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                let idle = wall_clock() - last_data >= SOCKET_TIMEOUT_SECS;
                if idle {
                    last_data = wall_clock();
                }
                shadow.on_timer(wall_clock(), idle)
            }
            Err(e) => {
                ended = format!("read error: {e}");
                Reaction::default()
            }
        };
        if !write(&mut stream, &r) && ended.is_empty() {
            ended = "write failed".to_string();
        }
        if r.close && ended.is_empty() {
            ended = "the session closed the link".to_string();
        }
        if ended.is_empty() {
            match shadow.state() {
                SyncState::Complete => ended = "sync complete".to_string(),
                SyncState::Stalled => ended = "sync stalled".to_string(),
                _ => {}
            }
        }
        if ended.is_empty() {
            if let Some(why) = shadow.stopped() {
                ended = format!("storage error: {why}");
            }
        }
        if ended.is_empty() {
            if let (Some(h), Some(t)) = (limits.stop_at, shadow.node().tip()) {
                if t.height >= h {
                    ended = format!("stop height {h} reached");
                }
            }
        }
        if ended.is_empty() && mono_start.elapsed().as_secs_f64() > limits.max_seconds {
            ended = "time budget used up".to_string();
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    Ok(ended)
}
