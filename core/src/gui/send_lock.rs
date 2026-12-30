// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Every recipient has its own panel; the locks of different recipients are never combined.
//!
//! Kinds: 0 time, 1 hash, 2 dual, 3 refund, 4 full. The first time box is the LOCK for kinds 0, 2 and 4 and the EXPIRY for kind 3; a
//! full lock has a second box for its expiry on the same clock. The date and time are read in UTC (the UTC button on) or in the
//! computer's time zone (off; the offset the operating system reports now is used, see [`local_offset`]).

use std::path::Path;
use std::sync::OnceLock;

use eframe::egui::{self, RichText};

use super::theme::Palette;
use super::widgets::{error_text, muted};
use crate::consensus::address::{destination_error, normalize_destination, Network};
use crate::wallet::hashlock::{self as hl, HashLock, RefundLock};
use crate::wallet::hd_wallet::CHAIN_EXTERNAL;
use crate::wallet::secret_engine as se;
use crate::wallet::send::AnyRefund;
use crate::wallet::tcb::Tcb;
use crate::wallet::timelock::{self as tl, TimeLock, TimestampSelection};

/// A date and time as the five boxes of the picker.
#[derive(Clone, Copy, Debug)]
pub struct Dt {
    y: i64,
    mo: i64,
    d: i64,
    h: i64,
    mi: i64,
    set: bool,
}

impl Default for Dt {
    fn default() -> Self {
        Self { y: 2030, mo: 1, d: 1, h: 12, mi: 0, set: false }
    }
}

impl Dt {
    fn from_unix(ts: i64) -> Self {
        match tl::utc_fields(ts) {
            Some((y, mo, d, h, mi, _)) => Self { y, mo, d, h, mi, set: true },
            None => Self::default(),
        }
    }
}

/// The state of one recipient's Advance panel.
#[derive(Clone)]
pub struct LockSpec {
    pub open: bool,
    pub enabled: bool,
    pub kind: usize,
    pub by_height: bool,
    pub utc: bool,
    pub lock_height: String,
    pub lock_dt: Dt,
    pub expiry_height: String,
    pub expiry_dt: Dt,
    pub refund_address: String,
    /// the list of the wallet's own addresses is open
    pub pick_refund: bool,
    pub secret: String,
    pub secret_again: String,
    pub save_secret: bool,
}

impl Default for LockSpec {
    fn default() -> Self {
        Self {
            open: false,
            enabled: false,
            kind: 0,
            by_height: true,
            utc: true,
            lock_height: String::new(),
            lock_dt: Dt::default(),
            expiry_height: String::new(),
            expiry_dt: Dt::default(),
            refund_address: String::new(),
            pick_refund: false,
            secret: String::new(),
            secret_again: String::new(),
            save_secret: true,
        }
    }
}

impl LockSpec {
    fn uses_hash(&self) -> bool {
        self.kind != 0
    }

    fn uses_refund(&self) -> bool {
        self.kind >= 3
    }

    /// Does the lock of this recipient take effect?
    #[must_use]
    pub fn is_on(&self) -> bool {
        self.enabled
    }
}

/// The result of reading one recipient's panel for a send.
pub struct Collected {
    pub time: Option<TimeLock>,
    pub hash: Option<HashLock>,
    pub refund: Option<AnyRefund>,
    /// The secret as typed, when the lock has one (it is shown on the confirmation and may be saved).
    pub secret: Option<String>,
    pub save_secret: bool,
    /// The paragraph of the confirmation dialog describing this lock.
    pub confirmation: String,
}

impl Collected {
    fn none() -> Self {
        Self { time: None, hash: None, refund: None, secret: None, save_secret: false, confirmation: String::new() }
    }
}

// ------------------------------------------------------------------------------------------------- the local time zone

static LOCAL_OFFSET: OnceLock<Option<(i64, String)>> = OnceLock::new();

fn query_local_offset() -> Option<(i64, String)> {
    use std::process::Command;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = Command::new("powershell")
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[int][TimeZoneInfo]::Local.GetUtcOffset([DateTime]::UtcNow).TotalSeconds; [TimeZoneInfo]::Local.Id",
            ])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut lines = text.lines();
        let secs: i64 = lines.next()?.trim().parse().ok()?;
        let name = lines.next().unwrap_or("").trim().to_owned();
        Some((secs, name))
    }
    #[cfg(not(windows))]
    {
        let out = Command::new("date").arg("+%z").output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let t = text.trim();
        let sign = match t.chars().next()? {
            '+' => 1,
            '-' => -1,
            _ => return None,
        };
        let hh: i64 = t.get(1..3)?.parse().ok()?;
        let mm: i64 = t.get(3..5)?.parse().ok()?;
        Some((sign * (hh * 3600 + mm * 60), String::new()))
    }
}

/// The UTC offset (seconds east) and name of this computer's time zone, as the operating system reports them NOW. Asked once, in a
/// background thread started by [`warm_up`]; `None` when it cannot be found (then only UTC can be used).
#[must_use]
pub fn local_offset() -> Option<(i64, String)> {
    LOCAL_OFFSET.get_or_init(query_local_offset).clone()
}

/// Starts asking the operating system for the time zone, so that the UTC button never waits for it.
pub fn warm_up() {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_ok() {
        std::thread::spawn(|| {
            let _ = local_offset();
        });
    }
}

/// A summary line in the chosen time display: local time carries no "UTC".
fn shown(text: String, utc: bool) -> String {
    if utc { text } else { super::localtime::utc_to_local_in(&text) }
}

fn selection(dt: &Dt, utc: bool) -> Result<TimestampSelection, String> {
    if utc {
        return tl::selection_to_unix_utc(dt.y, dt.mo, dt.d, dt.h, dt.mi, 0).map_err(|e| e.0);
    }
    let name = local_offset().map_or_else(|| "local time".to_owned(), |x| x.1);
    let fields = tl::selection_to_unix_utc(dt.y, dt.mo, dt.d, dt.h, dt.mi, 0).map_err(|e| e.0)?;
    let minute = (u32::try_from(dt.mo), u32::try_from(dt.d), u32::try_from(dt.h), u32::try_from(dt.mi), i32::try_from(dt.y));
    let real = match minute {
        (Ok(mo), Ok(d), Ok(h), Ok(mi), Ok(y)) => super::localtime::local_to_unix(y, mo, d, h, mi),
        _ => None,
    };
    let Some(real) = real else { return Err(tl::MSG_LOCAL_CONVERSION_FAILED.to_owned()) };
    let offset = fields.unix - real;
    tl::selection_to_unix_with_offset(dt.y, dt.mo, dt.d, dt.h, dt.mi, 0, offset, &name).map_err(|e| e.0)
}

// ------------------------------------------------------------------------------------------------------- reading it

/// Which point a time box holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Lock,
    Expiry,
}

/// A value read from a time box: the height or Unix time, and the picked moment (timestamps only).
struct Point {
    value: i64,
    selection: Option<TimestampSelection>,
}

fn read_point(role: Role, by_height: bool, height_text: &str, dt: &Dt, utc: bool, lock: Option<&Point>, height: i64, block_time: i64) -> Result<Point, String> {
    if by_height {
        let lock_height = lock.map(|l| l.value);
        let value = match role {
            Role::Lock => tl::parse_lock_height(height_text, height).map_err(|e| e.0)?,
            Role::Expiry => hl::parse_expiry_height(height_text, height, lock_height).map_err(|e| e.0)?,
        };
        return Ok(Point { value, selection: None });
    }
    let sel = selection(dt, utc)?;
    let value = match role {
        Role::Lock => tl::validate_lock_timestamp(sel.unix, block_time).map_err(|e| e.0)?,
        Role::Expiry => hl::validate_expiry_timestamp(sel.unix, block_time, lock.map(|l| l.value)).map_err(|e| e.0)?,
    };
    Ok(Point { value, selection: Some(sel) })
}

fn time_lock(by_height: bool, value: i64) -> Result<TimeLock, String> {
    TimeLock::new(if by_height { 1 } else { 2 }, value).map_err(|e| e.0)
}

/// `Ok` with nothing set when the lock is off.
///
/// # Errors
/// The text to show the user; the send stops.
pub fn collect(s: &LockSpec, redeem_address: &str, height: i64, block_time: i64, net: &Network) -> Result<Collected, String> {
    if !s.enabled {
        return Ok(Collected::none());
    }
    let mut out = Collected::none();
    // the secret first.
    let hash = if s.uses_hash() {
        se::check_secret(&s.secret).map_err(|e| e.to_string())?;
        let lock = HashLock::from_text(&s.secret).map_err(|e| e.0)?;
        if s.secret_again.trim() != s.secret.trim() {
            return Err(hl::MSG_SECRETS_DIFFER.to_owned());
        }
        out.secret = Some(s.secret.clone());
        out.save_secret = s.save_secret;
        Some(lock)
    } else {
        None
    };
    // the first time box: the lock (kinds 0, 2, 4) or the expiry (kind 3)
    let primary_role = if s.kind == 3 { Role::Expiry } else { Role::Lock };
    let primary = if s.kind == 1 {
        None
    } else {
        Some(read_point(primary_role, s.by_height, &s.lock_height, &s.lock_dt, s.utc, None, height, block_time)?)
    };
    let refund_address = if s.uses_refund() {
        let text = s.refund_address.trim();
        if text.is_empty() {
            return Err("Enter the refund address.".to_owned());
        }
        if let Some(problem) = destination_error(text, net) {
            return Err(problem.message());
        }
        Some(normalize_destination(text).map_err(|e| e.message())?)
    } else {
        None
    };
    match s.kind {
        0 => {
            let p = primary.ok_or_else(|| "Enter the lock.".to_owned())?;
            let lock = time_lock(s.by_height, p.value)?;
            out.confirmation = tl::confirmation_text(&lock, height, block_time, p.selection.as_ref());
            out.time = Some(lock);
        }
        1 => {
            let h = hash.ok_or_else(|| hl::MSG_SECRET_EMPTY.to_owned())?;
            out.confirmation = hl::confirmation_text(&h);
            out.hash = Some(h);
        }
        2 => {
            let p = primary.ok_or_else(|| "Enter the lock.".to_owned())?;
            let lock = time_lock(s.by_height, p.value)?;
            let h = hash.ok_or_else(|| hl::MSG_SECRET_EMPTY.to_owned())?;
            out.confirmation = hl::dual_confirmation_text(&lock, &h, height, block_time, p.selection.as_ref());
            out.time = Some(lock);
            out.hash = Some(h);
        }
        3 => {
            let p = primary.ok_or_else(|| "Enter the expiry.".to_owned())?;
            let expiry = time_lock(s.by_height, p.value)?;
            let h = hash.ok_or_else(|| hl::MSG_SECRET_EMPTY.to_owned())?;
            let refund = RefundLock::new(h, expiry, refund_address.as_deref().unwrap_or("")).map_err(|e| e.0)?;
            refund.check_expiry_ahead(height, block_time).map_err(|e| e.0)?;
            out.confirmation = hl::refund_confirmation_text(&refund, redeem_address, height, block_time, p.selection.as_ref());
            out.refund = Some(AnyRefund::Refund(refund));
        }
        _ => {
            let p = primary.ok_or_else(|| "Enter the lock.".to_owned())?;
            let lock = time_lock(s.by_height, p.value)?;
            let e = read_point(Role::Expiry, s.by_height, &s.expiry_height, &s.expiry_dt, s.utc, Some(&p), height, block_time)?;
            let expiry = time_lock(s.by_height, e.value)?;
            let h = hash.ok_or_else(|| hl::MSG_SECRET_EMPTY.to_owned())?;
            let full = hl::build_full_lock(h, lock, expiry, refund_address.as_deref().unwrap_or(""), height, block_time).map_err(|e| e.0)?;
            out.confirmation = hl::full_confirmation_text(&full, redeem_address, height, block_time, p.selection.as_ref(), e.selection.as_ref());
            out.refund = Some(AnyRefund::Full(full));
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------------------ drawing

fn dt_boxes(ui: &mut egui::Ui, dt: &mut Dt) {
    ui.horizontal(|ui| {
        ui.add(egui::DragValue::new(&mut dt.y).range(tl::MIN_PICKER_YEAR..=tl::MAX_PICKER_YEAR).speed(0.1));
        ui.label("-");
        ui.add(egui::DragValue::new(&mut dt.mo).range(1..=12).speed(0.1).custom_formatter(|n, _| format!("{:02}", n as i64)));
        ui.label("-");
        ui.add(egui::DragValue::new(&mut dt.d).range(1..=31).speed(0.1).custom_formatter(|n, _| format!("{:02}", n as i64)));
        ui.add_space(8.0);
        ui.add(egui::DragValue::new(&mut dt.h).range(0..=23).speed(0.1).custom_formatter(|n, _| format!("{:02}", n as i64)));
        ui.label(":");
        ui.add(egui::DragValue::new(&mut dt.mi).range(0..=59).speed(0.1).custom_formatter(|n, _| format!("{:02}", n as i64)));
    });
}

/// One time box: the Block Height / Timestamp choice (only where `choice` is true), the height or the date, and the live feedback.
#[allow(clippy::too_many_arguments)]
fn time_box(ui: &mut egui::Ui, p: &Palette, s: &mut LockSpec, role: Role, choice: bool, lock: Option<&Point>, height: i64, block_time: i64, salt: &str) {
    if choice {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut s.by_height, true, "Block Height");
            ui.selectable_value(&mut s.by_height, false, "Timestamp");
        });
    }
    let by_height = s.by_height;
    let utc = s.utc;
    let (text, dt) = match role {
        Role::Lock => (&mut s.lock_height, &mut s.lock_dt),
        Role::Expiry => (&mut s.expiry_height, &mut s.expiry_dt),
    };
    let is_expiry = role == Role::Expiry || s.kind == 3;
    if by_height {
        let hint = match (role, s.kind) {
            (Role::Expiry, _) => "Block height of the expiry, e.g. 13500",
            (_, 3) => "Block height of the expiry (the last block at which the receiver can redeem), e.g. 13500",
            (_, 4) => "Block height of the lock, e.g. 13000",
            _ => "Block height to unlock at, e.g. 13000",
        };
        ui.add(egui::TextEdit::singleline(text).hint_text(hint).desired_width(420.0));
        let lock_height = lock.map(|l| l.value);
        let parsed = if text.trim().is_empty() {
            None
        } else if is_expiry {
            Some(hl::parse_expiry_height(text, height, lock_height).map_err(|e| e.0))
        } else {
            Some(tl::parse_lock_height(text, height).map_err(|e| e.0))
        };
        let target = parsed.as_ref().and_then(|r| r.as_ref().ok()).copied();
        let summary = if is_expiry { hl::expiry_height_summary(height, lock_height, target) } else { tl::height_summary(height, target) };
        ui.label(muted(p, summary));
        if let Some(Err(e)) = parsed {
            ui.label(error_text(p, e));
        }
        return;
    }
    // the default date needs the last block's time: until it is known, nothing is fixed
    if !dt.set && block_time > 0 {
        let shift = if s.utc { 0 } else { local_offset().map_or(0, |x| x.0) };
        *dt = Dt::from_unix(block_time.max(0).saturating_add(86_400 + shift));
    }
    let _ = salt;
    dt_boxes(ui, dt);
    let dt_copy = *dt;
    match selection(&dt_copy, utc) {
        Err(e) => {
            ui.label(muted(p, "Unix Timestamp: \u{2014}"));
            ui.label(error_text(p, e));
        }
        Ok(sel) => {
            ui.label(muted(p, format!("Unix Timestamp: {}", sel.unix)));
            let verdict = if is_expiry {
                hl::validate_expiry_timestamp(sel.unix, block_time, lock.map(|l| l.value)).map_err(|e| e.0)
            } else {
                tl::validate_lock_timestamp(sel.unix, block_time).map_err(|e| e.0)
            };
            match verdict {
                Err(e) => {
                    ui.label(muted(p, shown(tl::timestamp_summary(block_time, None), utc)));
                    ui.label(error_text(p, e));
                }
                Ok(v) => {
                    let summary = if is_expiry {
                        hl::expiry_time_summary(block_time, lock.map(|l| l.value), Some(v))
                    } else {
                        tl::timestamp_summary(block_time, Some(v))
                    };
                    ui.label(muted(p, shown(summary, utc)));
                    ui.label(muted(p, format!("Remaining: {}", tl::format_remaining(block_time, v))));
                }
            }
        }
    }
}

/// The Advance button and, when open, the panel. `redeem_address` is the Pay To of the recipient (the receiver of a refund or full lock).
#[allow(clippy::too_many_arguments)]
pub fn show(ui: &mut egui::Ui, p: &Palette, s: &mut LockSpec, height: i64, block_time: i64, tcb_path: &Path, net: &Network, salt: &str) {
    warm_up();
    ui.horizontal(|ui| {
        if ui.button("Advance").on_hover_text("Advanced options: lock the coins you send until a block height or a date").clicked() {
            s.open = !s.open;
        }
        if s.enabled && !s.open {
            let text = ["Time lock: ON", "Hash lock: ON", "Dual lock: ON", "Refund lock: ON", "Full lock: ON"][s.kind.min(4)];
            ui.label(RichText::new(text).color(p.accent).family(super::theme::semibold()));
        }
    });
    if !s.open {
        return;
    }
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.checkbox(&mut s.enabled, "Lock the coins I send");
        if !s.enabled {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut s.kind, 0, "Time Lock").on_hover_text("The coins cannot be spent until a block height or a date");
            ui.selectable_value(&mut s.kind, 1, "Hash Lock").on_hover_text("The coins can only be spent by whoever knows a secret");
            ui.selectable_value(&mut s.kind, 2, "Dual Lock").on_hover_text("Time lock AND hash lock together: spendable only after the chosen height / date, and only with the secret");
            ui.selectable_value(&mut s.kind, 3, "Refund Lock").on_hover_text("Hash lock with an expiry and a refund address: the receiver can spend the coins up to and including the expiry with the secret; after the expiry only the refund address can spend them, without a secret");
            ui.selectable_value(&mut s.kind, 4, "Full Lock").on_hover_text("Time lock + hash lock + expiry + refund address: nobody can spend the coins until the Lock; from then up to and including the Expiry the receiver can spend them with the secret; after the Expiry only the refund address can spend them, without a secret");
        });
        ui.separator();
        // the time part
        if s.kind != 1 {
            match s.kind {
                4 => {
                    ui.label("Lock \u{2014} until then nobody can spend the coins; the redeem window opens here:");
                }
                3 => {
                    ui.label("Expiry \u{2014} the last point at which the receiver can redeem; after it the refund address can take the coins back:");
                }
                _ => {}
            }
            time_box(ui, p, s, Role::Lock, true, None, height, block_time, salt);
            // the zone of the picker, for timestamps
            if !s.by_height {
                ui.horizontal(|ui| {
                    let local_ok = local_offset().is_some();
                    ui.add_enabled_ui(local_ok || !s.utc, |ui| {
                        ui.selectable_value(&mut s.utc, true, "UTC").on_hover_text("On: the date and time you entered are already UTC and are used exactly as typed.\nOff: they are in this computer's local time zone and are converted to UTC.");
                    });
                    ui.add_enabled_ui(local_ok, |ui| {
                        ui.selectable_value(&mut s.utc, false, "Local time");
                    });
                    match (s.utc, local_offset()) {
                        (true, _) => ui.label(muted(p, "Read as UTC.")),
                        (false, Some((off, name))) => ui.label(muted(p, format!("Read in this computer's time zone ({}{}) as it is now.", tl::format_offset(off), if name.is_empty() { String::new() } else { format!(", {name}") }))),
                        (false, None) => ui.label(error_text(p, tl::MSG_LOCAL_CONVERSION_FAILED)),
                    };
                });
            }
        }
        // the secret
        if s.uses_hash() {
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Secret:");
                ui.add(egui::TextEdit::singleline(&mut s.secret).desired_width(520.0));
                if ui.button("Generate").on_hover_text("Fill both boxes with a new random Tencoin secret").clicked() {
                    if let Ok(secret) = se::generate_secret() {
                        s.secret = secret.clone();
                        s.secret_again = secret;
                    }
                }
            });
            ui.add(egui::TextEdit::singleline(&mut s.secret_again).hint_text("Repeat the secret").desired_width(520.0));
            if !s.secret.trim().is_empty() {
                match se::check_secret(&s.secret).map_err(|e| e.to_string()).and_then(|()| HashLock::from_text(&s.secret).map_err(|e| e.0)) {
                    Err(e) => {
                        ui.label(error_text(p, e));
                    }
                    Ok(lock) => {
                        if se::is_valid_tencoin_secret(&s.secret) {
                            ui.label(muted(p, "Tencoin secret \u{b7} checksum OK"));
                        }
                        let hex: String = lock.secret_hash().iter().map(|b| format!("{b:02x}")).collect();
                        ui.label(muted(p, format!("Secret: {} bytes \u{b7} SHA-256 locked on-chain: {hex}", s.secret.len())));
                        for w in se::soft_warnings(&s.secret) {
                            ui.label(muted(p, w));
                        }
                        if !s.secret_again.trim().is_empty() && s.secret_again.trim() != s.secret.trim() {
                            ui.label(error_text(p, hl::MSG_SECRETS_DIFFER));
                        }
                    }
                }
            }
            ui.checkbox(&mut s.save_secret, "Save Secret (File \u{2192} My Secrets)");
        }
        // the refund address
        if s.uses_refund() {
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Refund address:");
                ui.add(egui::TextEdit::singleline(&mut s.refund_address).hint_text("Address that gets the coins back after the expiry").desired_width(360.0));
                if ui.button("My Wallets").on_hover_text("Choose one of this wallet's addresses").clicked() {
                    s.pick_refund = !s.pick_refund;
                }
            });
            if s.pick_refund {
                let rows = Tcb::open(tcb_path).and_then(|t| t.list_addresses(None, None)).unwrap_or_default();
                ui.group(|ui| {
                    ui.label(muted(p, format!("{} addresses in this wallet", rows.len())));
                    egui::ScrollArea::vertical().id_salt((salt, "refundpick")).max_height(170.0).show(ui, |ui| {
                        for r in &rows {
                            let kind = if r.chain == CHAIN_EXTERNAL { "receiving" } else if r.chain == 1 { "change" } else { "imported" };
                            let line = format!("{}   {} \u{b7} {kind}   {}", r.address, r.addr_type, r.label);
                            if ui.selectable_label(s.refund_address == r.address, egui::RichText::new(line).monospace()).clicked() {
                                s.refund_address = r.address.clone();
                                s.pick_refund = false;
                            }
                        }
                    });
                });
            }
            let text = s.refund_address.trim().to_owned();
            if !text.is_empty() {
                if let Some(problem) = destination_error(&text, net) {
                    ui.label(error_text(p, problem.message()));
                } else {
                    let mine = normalize_destination(&text).ok().and_then(|n| Tcb::open(tcb_path).ok().and_then(|t| t.get_address_row(&n).ok().flatten())).is_some();
                    ui.label(muted(p, if mine { "This is an address of this wallet." } else { "This address is NOT in this wallet: only whoever holds its key can take the coins back." }));
                }
            }
        }
        // the expiry of a full lock
        if s.kind == 4 {
            ui.separator();
            ui.label("Expiry \u{2014} the last point at which the receiver can redeem; after it the refund address can take the coins back:");
            let lock = read_point(Role::Lock, s.by_height, &s.lock_height, &s.lock_dt, s.utc, None, height, block_time).ok();
            time_box(ui, p, s, Role::Expiry, false, lock.as_ref(), height, block_time, salt);
        }
    });
}
