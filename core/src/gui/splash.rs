// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, Shape, Stroke, Vec2};

pub const WIDTH: f32 = 480.0;
pub const HEIGHT: f32 = 320.0;
const DESIGN_WIDTH: f32 = 740.0;
const CIRCLE: (f32, f32, f32) = (118.0, 142.0, 265.0);
/// The T of the logo, split into two convex parts (the bar and the stem).
const T_BAR: [(f32, f32); 5] = [(27.5, 73.0), (277.5, 43.5), (263.5, 98.5), (107.5, 117.0), (14.5, 126.5)];
// the stem starts INSIDE the bar so no seam shows where the two parts meet
const T_STEM: [(f32, f32); 4] = [(171.5, 100.0), (123.5, 303.0), (59.0, 326.5), (109.35, 109.0)];
const T_ROUNDING: f32 = 3.0;

const BACKGROUND: Color32 = Color32::from_rgb(0xfa, 0xfa, 0xfa);
const INK: Color32 = Color32::from_rgb(0x0f, 0x11, 0x14);
const MUTED: Color32 = Color32::from_rgb(0x4b, 0x55, 0x63);
const STATUS: Color32 = Color32::from_rgb(0x1f, 0x29, 0x37);

/// `status_text(message, percent)`.
#[must_use]
pub fn status_text(message: &str, percent: Option<u8>) -> String {
    match percent {
        Some(p) => format!("{message} {p}%"),
        None => message.to_owned(),
    }
}

/// A convex polygon whose corners are rounded a little.
fn rounded(points: &[(f32, f32)], radius: f32, map: &dyn Fn(f32, f32) -> Pos2) -> Vec<Pos2> {
    let n = points.len();
    let mut out = Vec::new();
    for i in 0..n {
        let (x, y) = points[i];
        let (px, py) = points[(i + n - 1) % n];
        let (nx, ny) = points[(i + 1) % n];
        let dp = ((px - x).powi(2) + (py - y).powi(2)).sqrt();
        let dn = ((nx - x).powi(2) + (ny - y).powi(2)).sqrt();
        let before = (x + (px - x) / dp * radius, y + (py - y) / dp * radius);
        let after = (x + (nx - x) / dn * radius, y + (ny - y) / dn * radius);
        for k in 0..=6 {
            let t = k as f32 / 6.0;
            let a = 1.0 - t;
            let qx = a * a * before.0 + 2.0 * a * t * x + t * t * after.0;
            let qy = a * a * before.1 + 2.0 * a * t * y + t * t * after.1;
            out.push(map(qx, qy));
        }
    }
    out
}

fn text_fit(ui: &egui::Ui, text: &str, design_px: f32, max_width: f32, scale: f32) -> FontId {
    let mut px = design_px;
    loop {
        let font = FontId::proportional(px * scale);
        let w = ui.painter().layout_no_wrap(text.to_owned(), font.clone(), Color32::BLACK).size().x;
        if px <= 10.0 || w <= max_width * scale {
            return font;
        }
        px -= 1.0;
    }
}

/// Paints the whole window.
pub fn paint(ui: &mut egui::Ui, message: &str, percent: Option<u8>, version: &str, product: &str, copyright: &str) {
    let rect = ui.max_rect();
    // the design is fitted inside the window (both directions) and centred, so that a maximised window keeps every line on screen
    let design_height = DESIGN_WIDTH * HEIGHT / WIDTH;
    let scale = (rect.width() / DESIGN_WIDTH).min(rect.height() / design_height);
    let origin = rect.min + (rect.size() - Vec2::new(DESIGN_WIDTH, design_height) * scale) * 0.5;
    let map = move |x: f32, y: f32| origin + Vec2::new(x, y) * scale;
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, BACKGROUND);
    // a soft shadow on the side that faces the text
    let (cx, cy, r) = CIRCLE;
    for k in 0..10 {
        let grow = 26.0 - k as f32 * 2.6;
        painter.circle_filled(map(cx + 8.0, cy + 10.0), (r + grow) * scale, Color32::from_black_alpha(5));
    }
    painter.circle_filled(map(cx, cy), r * scale, Color32::from_rgb(0x13, 0x15, 0x19));
    for part in [&T_BAR[..], &T_STEM[..]] {
        let pts = rounded(part, T_ROUNDING, &map);
        painter.add(Shape::convex_polygon(pts, Color32::WHITE, Stroke::NONE));
    }
    let left = 401.0;
    let room = DESIGN_WIDTH - left - 22.0;
    let title_font = text_fit(ui, product, 46.0, room, scale);
    for dx in [0.0_f32, 0.6] {
        painter.text(map(left, 83.0) + Vec2::new(dx, 0.0), Align2::LEFT_BOTTOM, product, title_font.clone(), INK);
    }
    let version_line = format!("Version {version}");
    painter.text(map(left, 119.0), Align2::LEFT_BOTTOM, &version_line, text_fit(ui, &version_line, 24.0, room, scale), MUTED);
    painter.text(map(left, 158.0), Align2::LEFT_BOTTOM, copyright, text_fit(ui, copyright, 17.0, room, scale), MUTED);
    let status = status_text(message, percent);
    let area = Rect::from_min_max(map(20.0, 424.0), map(DESIGN_WIDTH - 20.0, 460.0));
    painter.text(area.center(), Align2::CENTER_CENTER, &status, text_fit(ui, &status, 17.0, DESIGN_WIDTH - 40.0, scale), STATUS);
    let _ = Pos2::ZERO;
}
