// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use eframe::egui::{self, RichText};

use super::jv;
use super::theme::Palette;
use super::units;
use super::wallet::{TxLine, WalletData};
use super::widgets::{col, col_right, column_widths, muted, table_header, table_row, Cell, OsWin};
use crate::node::daemon::RunningNode;
use crate::wallet::history::{open_tch, script_to_address, HistoryChain, HistoryMempool};

#[derive(Default)]
pub struct TxsState {
    search: String,
    filter: usize,
    date: usize,
    minimum: String,
    /// (column, ascending); `None` is the Qt default: newest first
    sort: Option<(usize, bool)>,
    selected: Option<String>,
    comment_edit: String,
    /// the transaction whose comment is being edited
    comment_for: Option<String>,
    /// `(txid, text)` of the open "Transaction details" window
    details: Option<(String, String)>,
}

const KINDS: [&str; 5] = ["All", "Received", "Sent", "To yourself", "Mined"];
const DATES: [&str; 6] = ["All", "Today", "This week", "This month", "Last month", "This year"];

/// Days since 1970-01-01 -> (year, month, day), proleptic Gregorian.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if month > 2 { month - 3 } else { month + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// Days are counted in UTC, the time zone the dates of this table are shown in.
fn date_range(name: &str, now: i64) -> (i64, i64) {
    let day = now.div_euclid(86_400);
    let midnight = day * 86_400;
    let (year, month, _) = civil_from_days(day);
    match name {
        "Today" => (midnight, 0),
        "This week" => (midnight - (day + 3).rem_euclid(7) * 86_400, 0), // 1970-01-01 was a Thursday, Monday = 0
        "This month" => (days_from_civil(year, month, 1) * 86_400, 0),
        "Last month" => {
            let (py, pm) = if month == 1 { (year - 1, 12) } else { (year, month - 1) };
            (days_from_civil(py, pm, 1) * 86_400, days_from_civil(year, month, 1) * 86_400)
        }
        "This year" => (days_from_civil(year, 1, 1) * 86_400, 0),
        _ => (0, 0),
    }
}

struct Filter<'a> {
    kind: usize,
    needle: &'a str,
    since: i64,
    until: i64,
    min_amount: u64,
}

fn matches(l: &TxLine, f: &Filter<'_>) -> bool {
    let kind_ok = match f.kind {
        1 => l.kind_key == "receive",
        2 => l.kind_key == "send",
        3 => l.kind_key == "self",
        4 => l.kind_key == "mined",
        _ => true,
    };
    if !kind_ok || (f.since != 0 && l.time < f.since) || (f.until != 0 && l.time >= f.until) || (f.min_amount != 0 && l.net.unsigned_abs() < f.min_amount) {
        return false;
    }
    let q = f.needle.trim().to_lowercase();
    q.is_empty() || l.txid.to_lowercase().contains(&q) || l.text.to_lowercase().contains(&q) || l.comment.to_lowercase().contains(&q) || l.from.iter().chain(l.to.iter()).any(|a| a.to_lowercase().contains(&q))
}

fn status_text(l: &TxLine) -> String {
    if l.status == "pending" {
        "Unconfirmed".to_owned()
    } else if l.status == "conflicted" {
        "Conflicted".to_owned()
    } else if l.immature {
        format!("Immature ({} confirmations)", l.confirmations)
    } else {
        format!("{} confirmations", l.confirmations)
    }
}

/// The ring with an arrow of the first column (`paint_tx_icon`): in for received, out for sent, both for a payment to yourself, a
/// cube for mined coins; the ring fills up with the first six confirmations.
fn paint_icon(painter: &egui::Painter, p: &Palette, centre: egui::Pos2, l: &TxLine) {
    let r = 11.0_f32;
    let conflicted = l.status == "conflicted";
    let done = l.status != "pending" && !conflicted && l.confirmations >= 6 && !l.immature;
    let ink = if conflicted { p.muted } else { p.text };
    painter.circle_stroke(centre, r, egui::Stroke::new(1.8_f32, if done { ink } else { p.input_border }));
    if !done && !conflicted && l.status != "pending" {
        let part = (l.confirmations as f32 / if l.kind_key == "mined" { 101.0 } else { 6.0 }).clamp(0.0, 1.0);
        let points: Vec<egui::Pos2> = (0..=32).map(|i| {
            let a = -std::f32::consts::FRAC_PI_2 + std::f32::consts::TAU * part * i as f32 / 32.0;
            centre + egui::vec2(a.cos(), a.sin()) * r
        }).collect();
        painter.add(egui::Shape::line(points, egui::Stroke::new(2.4_f32, p.link)));
    }
    let stroke = egui::Stroke::new(1.8_f32, ink);
    let a = 4.6_f32;
    let arrow = |from: egui::Vec2, to: egui::Vec2| {
        let (tail, tip) = (centre + from, centre + to);
        painter.line_segment([tail, tip], stroke);
        let back = (tail - tip).normalized() * 4.0;
        for turn in [0.7_f32, -0.7] {
            let v = egui::vec2(back.x * turn.cos() - back.y * turn.sin(), back.x * turn.sin() + back.y * turn.cos());
            painter.line_segment([tip, tip + v], stroke);
        }
    };
    match l.kind_key.as_str() {
        "send" => arrow(egui::vec2(-a, a), egui::vec2(a, -a)),
        "receive" => arrow(egui::vec2(a, -a), egui::vec2(-a, a)),
        "self" => {
            arrow(egui::vec2(-a, -2.5), egui::vec2(a, -2.5));
            arrow(egui::vec2(a, 2.5), egui::vec2(-a, 2.5));
        }
        _ => {
            let c = |x: f32, y: f32| centre + egui::vec2(x, y);
            for face in [[c(0.0, -a), c(a, -a / 2.0), c(0.0, 0.0), c(-a, -a / 2.0)], [c(-a, -a / 2.0), c(0.0, 0.0), c(0.0, a), c(-a, a / 2.0)], [c(a, -a / 2.0), c(0.0, 0.0), c(0.0, a), c(a, a / 2.0)]] {
                painter.add(egui::Shape::closed_line(face.to_vec(), egui::Stroke::new(1.3_f32, ink)));
            }
        }
    }
    if conflicted {
        painter.line_segment([centre + egui::vec2(-7.0, 7.0), centre + egui::vec2(7.0, -7.0)], egui::Stroke::new(2.0_f32, p.error));
    }
}

fn details_text(l: &TxLine, labels: &std::collections::BTreeMap<String, String>, node: &RunningNode, tcb_path: &std::path::Path) -> String {
    let amount = |v: i64| units::format_amount(i128::from(v));
    let mut lines = vec![
        format!("Transaction ID : {}", l.txid),
        format!("Status         : {}", status_text(l)),
        format!("Date           : {}", jv::utc_text(l.time)),
        format!("Type           : {}{}", l.kind, if l.is_tmsg { "   (carries a TMSG message)" } else { "" }),
        format!("Amount         : {}{}", amount(l.net), if l.kind_key == "send" || l.kind_key == "self" { "   (received minus spent; for a send this includes the fee)" } else { "" }),
        format!("Fee            : {}", l.fee.map_or_else(|| "not known (some inputs belong to someone else)".to_owned(), amount)),
    ];
    if let Some(h) = l.height {
        lines.push(format!("Block          : height {}   {}", super::widgets::thousands(h), l.block_hash));
    }
    if !l.comment.trim().is_empty() {
        lines.push(format!("Comment        : {}", l.comment));
    }
    let named = |a: &String| labels.get(a).filter(|t| !t.is_empty()).map_or_else(|| a.clone(), |t| format!("{a} ({t})"));
    if !l.own.is_empty() {
        lines.push(format!("To the wallet  : {}", l.own.iter().map(named).collect::<Vec<_>>().join(", ")));
    }
    if !l.from.is_empty() {
        lines.push(format!("From           : {}", l.from.join(", ")));
    }
    if !l.to.is_empty() {
        lines.push(format!("To             : {}", l.to.join(", ")));
    }
    let mine = crate::wallet::balances::wallet_scripts(Some(tcb_path));
    let mut state = super::host::lock(&node.state);
    state.prepare_history();
    let view = state.history_view();
    let find = |id: &str| view.find_transaction(id).or_else(|| HistoryMempool::get_transaction(&view, id));
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let Some(tx) = find(&l.txid) else {
        lines.push("\n(The transaction itself is not in this node's blockchain or mempool right now.)".to_owned());
        return lines.join("\n");
    };
    lines.push(format!("\nInputs ({})", tx.vin.len()));
    for (i, input) in tx.vin.iter().enumerate() {
        if input.prev_txid == [0_u8; 32] {
            lines.push(format!("  {i}: coinbase"));
            continue;
        }
        let id = hex(&input.prev_txid);
        let out = find(&id).and_then(|prev| prev.vout.get(input.vout as usize).cloned());
        let (address, value) = out.map_or_else(|| ("?".to_owned(), "amount unknown".to_owned()), |o| (script_to_address(&o.script_pubkey).unwrap_or_else(|| "(no address)".to_owned()), units::format_amount(i128::from(o.value))));
        lines.push(format!("  {i}: {address}   {value}   <- {}...:{}", &id[..16], input.vout));
    }
    lines.push(format!("\nOutputs ({})", tx.vout.len()));
    for (n, out) in tx.vout.iter().enumerate() {
        if out.script_pubkey.first() == Some(&0x6a) {
            lines.push(format!("  {n}: OP_RETURN (data, {} bytes)", out.script_pubkey.len()));
            continue;
        }
        let address = script_to_address(&out.script_pubkey).unwrap_or_else(|| "(no address)".to_owned());
        let wallet = if mine.contains(&out.script_pubkey) { "   [wallet]" } else { "" };
        let condition = match &out.condition {
            crate::consensus::tx::Condition::None => "",
            crate::consensus::tx::Condition::TimeLock { .. } => "   [time lock]",
            crate::consensus::tx::Condition::HashLock { .. } => "   [hash lock]",
            crate::consensus::tx::Condition::TimeLockHashLock { .. } => "   [time + hash lock]",
            crate::consensus::tx::Condition::HashLockExpiry { .. } => "   [refund lock]",
            crate::consensus::tx::Condition::Full { .. } => "   [full lock]",
        };
        lines.push(format!("  {n}: {address}   {}{wallet}{condition}", units::format_amount(i128::from(out.value))));
    }
    lines.join("\n")
}

fn save_comment(tch_path: Option<&std::path::Path>, txid: &str, comment: &str) -> bool {
    let Some(tch) = tch_path.and_then(|p| open_tch(p).ok()) else { return false };
    let ok = tch.set_comment(txid, comment).is_ok();
    let _ = tch.db.commit();
    tch.close();
    ok
}

/// What a click in the table asked for.
enum Act {
    Details(TxLine),
    Comment(TxLine),
}

#[allow(clippy::too_many_arguments)]
pub fn show(ui: &mut egui::Ui, p: &Palette, st: &mut TxsState, d: &WalletData, has_wallet: bool, tch_path: Option<&std::path::Path>, tcb_path: Option<&std::path::Path>, node: &RunningNode) -> bool {
    let mut poke = false;
    if !has_wallet {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| ui.label(muted(p, "Open or create a wallet first (File \u{2192} Wallet).")));
        return false;
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("txfilter").width(110.0).selected_text(KINDS[st.filter]).show_ui(ui, |ui| {
            for (i, f) in KINDS.iter().enumerate() {
                ui.selectable_value(&mut st.filter, i, *f);
            }
        });
        egui::ComboBox::from_id_salt("txdate").width(110.0).selected_text(DATES[st.date]).show_ui(ui, |ui| {
            for (i, f) in DATES.iter().enumerate() {
                ui.selectable_value(&mut st.date, i, *f);
            }
        });
        let minimum_width = 150.0;
        let search_width = (ui.available_width() - minimum_width - ui.spacing().item_spacing.x - 24.0).max(140.0);
        ui.add(egui::TextEdit::singleline(&mut st.search).hint_text("Address, label, comment or transaction ID").desired_width(search_width));
        ui.add(egui::TextEdit::singleline(&mut st.minimum).hint_text(format!("Min amount ({})", units::suffix())).desired_width(minimum_width));
    });
    ui.add_space(4.0);
    let (since, until) = date_range(DATES[st.date], jv::now());
    let filter = Filter { kind: st.filter, needle: &st.search, since, until, min_amount: units::parse_amount(&st.minimum).unwrap_or(0) };
    let mut lines: Vec<&TxLine> = d.lines.iter().filter(|l| matches(l, &filter)).collect();
    let (column, ascending) = st.sort.unwrap_or((1, false));
    lines.sort_by(|a, b| {
        let o = match column {
            0 => a.confirmations.cmp(&b.confirmations),
            2 => a.kind.cmp(&b.kind),
            3 => a.text.cmp(&b.text),
            4 => a.net.cmp(&b.net),
            _ => a.time.cmp(&b.time),
        };
        if ascending { o } else { o.reverse() }
    });
    let cols = [col("", 46.0), col("Date", 170.0), col("Type", 110.0), col("Label / Address", 0.0), col_right("Amount", 190.0)];
    let widths = column_widths(ui.available_width() - 12.0, &cols);
    ui.spacing_mut().item_spacing.y = 0.0;
    if let Some(i) = table_header(ui, p, &cols, &widths, Some((column, ascending))) {
        st.sort = Some((i, if column == i { !ascending } else { i == 3 }));
    }
    let mut act = None;
    let footer = 24.0;
    egui::ScrollArea::vertical().auto_shrink([false, false]).max_height((ui.available_height() - footer).max(60.0)).show_rows(ui, 36.0, lines.len(), |ui, range| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for index in range {
            let l = lines[index];
            let selected = st.selected.as_deref() == Some(l.txid.as_str());
            let faded = l.immature || l.status == "conflicted";
            let amount = units::format_amount(i128::from(l.net));
            let cells = [
                Cell::default(),
                Cell::new(jv::utc_text(l.time)),
                Cell::new(l.kind.clone()),
                Cell::new(if l.comment.is_empty() { l.text.clone() } else { format!("{}   \u{2014} {}", l.text, l.comment) }),
                Cell::new(if l.net > 0 { format!("+{amount}") } else { amount }).mono().color(if faded { p.muted } else if l.net < 0 { p.error } else { p.ok }),
            ];
            let r = table_row(ui, p, &cols, &widths, index, selected, 36.0, &cells);
            paint_icon(ui.painter(), p, egui::pos2(r.rect.left() + widths[0] / 2.0, r.rect.center().y), l);
            if r.clicked() || r.secondary_clicked() {
                st.selected = Some(l.txid.clone());
            }
            if r.double_clicked() {
                act = Some(Act::Details(l.clone()));
            }
            let r = r.on_hover_text(format!("{}\n{}\nDouble-click for details", status_text(l), l.txid));
            r.context_menu(|ui| {
                if ui.button("Show transaction details").clicked() {
                    act = Some(Act::Details(l.clone()));
                    ui.close_menu();
                }
                ui.separator();
                if ui.button("Copy transaction ID").clicked() {
                    ui.ctx().copy_text(l.txid.clone());
                    ui.close_menu();
                }
                if ui.button("Copy address").clicked() {
                    ui.ctx().copy_text(l.own.first().or_else(|| l.to.first()).cloned().unwrap_or_default());
                    ui.close_menu();
                }
                if ui.button("Copy amount").clicked() {
                    ui.ctx().copy_text(units::format_plain(i128::from(l.net)));
                    ui.close_menu();
                }
                if ui.button("Edit comment").clicked() {
                    act = Some(Act::Comment(l.clone()));
                    ui.close_menu();
                }
            });
        }
    });
    if lines.is_empty() {
        ui.label(muted(p, if d.scanning { "Reading the chain for this wallet\u{2026}" } else { "No transactions." }));
    } else {
        ui.label(muted(p, format!("{} transactions \u{b7} double-click a line for its details", lines.len())));
    }
    match act {
        Some(Act::Details(l)) => {
            if let Some(tcb) = tcb_path {
                st.details = Some((l.txid.clone(), details_text(&l, &d.labels, node, tcb)));
            }
        }
        Some(Act::Comment(l)) => {
            st.comment_edit = l.comment.clone();
            st.comment_for = Some(l.txid);
        }
        None => {}
    }
    let ctx = ui.ctx().clone();
    if let Some((txid, text)) = st.details.clone() {
        let closed = OsWin::new("Transaction details", [820.0, 560.0]).min([520.0, 300.0]).show(&ctx, |ui| {
            egui::ScrollArea::horizontal().id_salt("txtext").show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(&text).monospace()).extend());
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Copy txid").clicked() {
                    ui.ctx().copy_text(txid.clone());
                }
                if ui.button("Copy all").clicked() {
                    ui.ctx().copy_text(text.clone());
                }
                if ui.button("Close").clicked() {
                    st.details = None;
                }
            });
        });
        if closed {
            st.details = None;
        }
    }
    if let Some(txid) = st.comment_for.clone() {
        let closed = OsWin::new("Edit comment", [460.0, 140.0]).show(&ctx, |ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut st.comment_edit).desired_width(f32::INFINITY));
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() || enter {
                    poke |= save_comment(tch_path, &txid, &st.comment_edit);
                    st.comment_for = None;
                }
                if ui.button("Cancel").clicked() {
                    st.comment_for = None;
                }
            });
        });
        if closed {
            st.comment_for = None;
        }
    }
    poke
}
