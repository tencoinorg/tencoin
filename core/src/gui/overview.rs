// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, Pos2, RichText, Sense, Stroke, Vec2};

use super::host::{BlockInfo, Snapshot};
use super::theme::Palette;
use super::units;
use super::wallet::{TxLine, WalletData};
use super::widgets::{card, group, link, muted, thousands};
use super::jv;

struct SlideRow {
    b: BlockInfo,
    y: f32,
    target: f32,
    leaving: bool,
}

#[derive(Default)]
pub struct OverviewState {
    shown: Option<f64>,
    rows: Vec<SlideRow>,
}

const SLOT_H: f32 = 76.0;

/// Moves the rows towards their slots; `true` while something still moves.
fn update_rows(rows: &mut Vec<SlideRow>, blocks: &[BlockInfo], dt: f32) -> bool {
    let n = blocks.len();
    let first = rows.is_empty(); // the first list simply appears; only later changes slide
    for (i, b) in blocks.iter().enumerate() {
        match rows.iter_mut().find(|r| r.b.hash == b.hash && r.b.height == b.height) {
            Some(r) => {
                r.target = i as f32;
                r.leaving = false;
                r.b = b.clone();
            }
            None => rows.push(SlideRow { b: b.clone(), y: if first { i as f32 } else { -1.0 }, target: i as f32, leaving: false }),
        }
    }
    for r in rows.iter_mut() {
        if !blocks.iter().any(|b| b.hash == r.b.hash && b.height == r.b.height) {
            r.leaving = true;
            r.target = n as f32;
        }
    }
    // exponential ease-out: about 95 % of the way after 0.27 s, done after ~0.46 s
    let k = 1.0 - (-dt.clamp(0.001, 0.1) * 11.0).exp();
    let mut moving = false;
    for r in rows.iter_mut() {
        let d = r.target - r.y;
        if d.abs() < 0.004 {
            r.y = r.target;
        } else {
            r.y += d * k;
            moving = true;
        }
    }
    rows.retain(|r| !(r.leaving && r.y >= n as f32 - 0.02));
    moving
}

#[derive(PartialEq, Eq)]
pub enum OverviewAction {
    None,
    OpenInformation,
    OpenTransactions,
}

fn format_percent(v: f64) -> String {
    if v >= 99.995 {
        "100%".to_owned()
    } else {
        format!("{v:.2}%")
    }
}

/// The badge of one block: a round plate with a shaded cube and the line to its neighbours.
fn block_icon(ui: &mut egui::Ui, p: &Palette, top: bool, bottom: bool, latest: bool, row_h: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(54.0, row_h), Sense::hover());
    let painter = ui.painter_at(rect);
    let c = rect.center();
    let radius = 25.0;
    let line = Stroke::new(2.0_f32, p.block_line);
    if top {
        painter.line_segment([Pos2::new(c.x, rect.top()), Pos2::new(c.x, c.y - radius)], line);
    }
    if bottom {
        painter.line_segment([Pos2::new(c.x, c.y + radius), Pos2::new(c.x, rect.bottom())], line);
    }
    let cube = if p.dark { Color32::from_rgb(0x8b, 0x7d, 0xff) } else { Color32::from_rgb(0x5b, 0x4b, 0xdb) };
    painter.circle(c, radius, p.block_circle, Stroke::new(if latest { 2.0_f32 } else { 1.2_f32 }, cube.gamma_multiply(if latest { 0.75 } else { 0.32 })));
    let s = 15.0_f32;
    let k = 0.866 * s;
    let pt = |x: f32, y: f32| Pos2::new(c.x + x, c.y + y);
    let top_face = vec![pt(0.0, -s), pt(k, -s / 2.0), pt(0.0, 0.0), pt(-k, -s / 2.0)];
    let left_face = vec![pt(-k, -s / 2.0), pt(0.0, 0.0), pt(0.0, s), pt(-k, s / 2.0)];
    let right_face = vec![pt(k, -s / 2.0), pt(0.0, 0.0), pt(0.0, s), pt(k, s / 2.0)];
    painter.add(egui::Shape::convex_polygon(top_face, cube.gamma_multiply(0.55).to_opaque_blend(p.block_circle), Stroke::NONE));
    painter.add(egui::Shape::convex_polygon(left_face, cube, Stroke::NONE));
    painter.add(egui::Shape::convex_polygon(right_face, cube.gamma_multiply(0.72).to_opaque_blend(p.block_circle), Stroke::new(0.8_f32, Color32::from_white_alpha(70))));
}

trait Blend {
    fn to_opaque_blend(self, under: Color32) -> Color32;
}

impl Blend for Color32 {
    fn to_opaque_blend(self, under: Color32) -> Color32 {
        let a = f32::from(self.a()) / 255.0;
        let mix = |f: u8, u: u8| (f32::from(f) * a + f32::from(u) * (1.0 - a)).round() as u8;
        Color32::from_rgb(mix(self.r(), under.r()), mix(self.g(), under.g()), mix(self.b(), under.b()))
    }
}

fn sync_card(ui: &mut egui::Ui, p: &Palette, st: &mut OverviewState, snap: &Snapshot, logo: Option<&egui::TextureHandle>, now: i64) -> OverviewAction {
    let mut action = OverviewAction::None;
    let (target, ibd) = snap.sync();
    let shown = st.shown.get_or_insert(target);
    let diff = target - *shown;
    if diff.abs() < 0.004 {
        *shown = target;
    } else {
        *shown += diff * 0.16;
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(16));
    }
    let shown_value = *shown;
    card(ui, p, 10, |ui| {
        ui.set_min_width(300.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(format_percent(shown_value)).size(40.0).family(super::theme::bold()));
                ui.label(muted(p, "Synchronized"));
                if ibd && snap.headers() > snap.height() {
                    ui.label(muted(p, format!("Blocks {}  \u{b7}  Headers {}", thousands(snap.height()), thousands(snap.headers()))));
                }
                ui.add_space(6.0);
                let (dot, text) = if ibd { (p.warn, "Synchronizing") } else { (p.ok, "Running") };
                ui.horizontal(|ui| {
                    ui.label(RichText::new("\u{25cf}").color(dot));
                    ui.label(muted(p, text));
                });
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if let Some(t) = logo {
                    ui.add(egui::Image::new(t).fit_to_exact_size(Vec2::splat(56.0)));
                }
            });
        });
        ui.add_space(10.0);
        let blocks = &snap.blocks;
        let n = blocks.len();
        let dt = ui.input(|i| i.stable_dt);
        if update_rows(&mut st.rows, blocks, dt) {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(16));
        }
        let (list, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), SLOT_H * n.max(3) as f32), Sense::hover());
        for r in &st.rows {
            let top_y = list.top() + r.y * SLOT_H;
            let row_rect = egui::Rect::from_min_size(Pos2::new(list.left(), top_y), Vec2::new(list.width(), SLOT_H));
            if row_rect.bottom() < list.top() || row_rect.top() > list.bottom() {
                continue;
            }
            let idx = r.target.round() as usize;
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(row_rect).layout(Layout::left_to_right(Align::Min)));
            child.set_clip_rect(list.intersect(ui.clip_rect()));
            child.horizontal(|ui| {
                block_icon(ui, p, idx > 0, !r.leaving && idx + 1 < n, idx == 0 && !r.leaving, SLOT_H);
                ui.vertical(|ui| {
                    ui.add_space(16.0);
                    ui.label(RichText::new(format!("Block {}", thousands(r.b.height))).size(14.5).family(super::theme::semibold()));
                    ui.label(muted(p, format!("{} transaction{}", r.b.ntx, if r.b.ntx == 1 { "" } else { "s" })));
                });
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    ui.add_space(0.0);
                    ui.label(muted(p, jv::time_ago(r.b.time, now)));
                });
            });
        }
        if blocks.is_empty() {
            ui.label(muted(p, "Waiting for the node\u{2026}"));
        }
        ui.add_space(6.0);
        if link(ui, p, "Manage").on_hover_text("Open the Information tab").clicked() {
            action = OverviewAction::OpenInformation;
        }
    });
    action
}

fn balances_box(ui: &mut egui::Ui, p: &Palette, d: &WalletData) {
    group(ui, p, "Balances", |ui| {
        // the amounts end in one column; a thin line separates the total (the Qt window draws it the same way)
        let width = ui.available_width().min(360.0);
        let row = |ui: &mut egui::Ui, caption: &str, value: u64, tip: Option<&str>| {
            ui.allocate_ui_with_layout(Vec2::new(width, 28.0), Layout::left_to_right(Align::Center), |ui| {
                let r = ui.label(caption);
                if let Some(t) = tip {
                    r.on_hover_text(t);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(units::format_amount(i128::from(value))).monospace().size(16.0));
                });
            });
        };
        row(ui, "Available:", d.available, None);
        row(ui, "Pending:", d.pending, None);
        row(ui, "Locked:", d.locked, Some("Coins in your wallet that cannot be spent yet: time-lock coins whose block height / time has not been reached, hash-lock coins whose secret you have not entered yet (File > UTXOs > Spend), and dual-lock coins until both are met."));
        ui.add_space(4.0);
        let (line, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), Sense::hover());
        ui.painter().hline(line.x_range(), line.center().y, Stroke::new(1.0_f32, p.card_border));
        ui.add_space(4.0);
        ui.allocate_ui_with_layout(Vec2::new(width, 34.0), Layout::left_to_right(Align::Center), |ui| {
            ui.label(RichText::new("Total:").size(17.0).family(super::theme::bold()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(units::format_amount(i128::from(d.total))).family(super::theme::mono_bold()).size(21.0));
            });
        });
    });
}

/// One transaction line in a list: arrow, title, time, text, amount.
pub fn tx_row(ui: &mut egui::Ui, p: &Palette, l: &TxLine, now: i64) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
        let (glyph, color) = match l.kind_key.as_str() {
            "send" => ("\u{2191}", p.error),
            "receive" => ("\u{2193}", p.ok),
            "mined" => ("\u{26cf}", p.ok),
            _ => ("\u{21c4}", p.muted),
        };
        ui.painter().circle_filled(rect.center(), 16.0, color.gamma_multiply(0.18));
        ui.painter().text(rect.center(), Align2::CENTER_CENTER, glyph, FontId::proportional(17.0), color);
        ui.vertical(|ui| {
            let status = if l.status == "pending" { "  \u{b7} unconfirmed" } else if l.immature { "  \u{b7} immature" } else { "" };
            ui.label(RichText::new(format!("{}{status}", l.kind)).family(super::theme::semibold()));
            ui.label(muted(p, super::widgets::short(&l.text, 28)));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let amount = i128::from(l.net);
            let c = if amount < 0 { p.error } else { p.ok };
            ui.vertical(|ui| {
                ui.with_layout(Layout::top_down(Align::Max), |ui| {
                    ui.label(RichText::new(format!("{}{}", if amount > 0 { "+" } else { "" }, units::format_amount(amount))).monospace().color(c));
                    ui.label(muted(p, jv::time_ago(l.time, now)));
                });
            });
        });
    });
}

pub fn show(ui: &mut egui::Ui, p: &Palette, st: &mut OverviewState, snap: &Snapshot, d: &WalletData, logo: Option<&egui::TextureHandle>, has_wallet: bool) -> OverviewAction {
    let now = jv::now();
    let mut action = OverviewAction::None;
    ui.add_space(4.0);
    ui.columns(2, |cols| {
        let left = &mut cols[0];
        balances_box(left, p, d);
        let height = left.available_height();
        group(left, p, "Recent transactions", |ui| {
            ui.set_min_height((height - 62.0).max(120.0));
            if !has_wallet {
                ui.centered_and_justified(|ui| ui.label(muted(p, "No wallet is open.")));
            } else if d.lines.is_empty() {
                ui.centered_and_justified(|ui| ui.label(muted(p, if d.scanning { "Reading the chain for this wallet\u{2026}" } else { "No transactions yet." })));
            } else {
                let room = ((ui.available_height() - 40.0) / 52.0).floor().max(3.0) as usize;
                for l in d.lines.iter().take(room.min(8)) {
                    tx_row(ui, p, l, now);
                    ui.add_space(2.0);
                }
                if link(ui, p, "Show all").clicked() {
                    action = OverviewAction::OpenTransactions;
                }
            }
        });
        let right = &mut cols[1];
        let a = sync_card(right, p, st, snap, logo, now);
        if a != OverviewAction::None {
            action = a;
        }
    });
    action
}
