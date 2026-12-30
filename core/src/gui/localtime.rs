// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Times in the operating system's time zone (daylight saving included, as it applies on that date).

use chrono::{Local, TimeZone};

/// `YYYY-MM-DD HH:MM:SS`.
#[must_use]
pub fn local_text(unix: i64) -> String {
    Local.timestamp_opt(unix, 0).earliest().map_or_else(|| "\u{2014}".to_owned(), |t| t.format("%Y-%m-%d %H:%M:%S").to_string())
}

/// `Sun Dec 27 17:22:17 2026` (the Node window's form).
#[must_use]
pub fn local_long(unix: i64) -> String {
    Local.timestamp_opt(unix, 0).earliest().map_or_else(|| "\u{2014}".to_owned(), |t| t.format("%a %b %-d %H:%M:%S %Y").to_string())
}

/// The UNIX (UTC) time of a local date and time. A time skipped by a daylight saving jump gives `None`.
#[must_use]
pub fn local_to_unix(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> Option<i64> {
    Local.with_ymd_and_hms(year, month, day, hour, minute, 0).earliest().map(|t| t.timestamp())
}

/// Every `YYYY-MM-DD HH:MM:SS UTC` in `text` rewritten as local time, without a label.
#[must_use]
pub fn utc_to_local_in(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(" UTC") {
        let head = &rest[..at];
        let stamp = head.len().checked_sub(19).and_then(|s| head.get(s..));
        match stamp.and_then(|s| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").ok()) {
            Some(t) => {
                out.push_str(&head[..head.len() - 19]);
                out.push_str(&local_text(t.and_utc().timestamp()));
            }
            None => out.push_str(&rest[..at + 4]),
        }
        rest = &rest[at + 4..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_and_back_is_the_same_minute() {
        let t = local_to_unix(2026, 12, 27, 17, 41).unwrap();
        assert_eq!(local_text(t), "2026-12-27 17:41:00");
        assert!(!utc_to_local_in("Now: 2026-12-27 10:00:00 UTC.").contains("UTC"));
    }
}
