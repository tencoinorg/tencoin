// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Small building blocks shared by the tabs: cards, group boxes, buttons, a background task.

use std::sync::{Arc, Mutex};

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};

use super::theme::Palette;

/// A job on its own thread whose answer is picked up later (blocking calls must never run on the window's thread).
pub struct Task<T> {
    slot: Arc<Mutex<Option<T>>>,
}

impl<T: Send + 'static> Task<T> {
    pub fn spawn(ctx: &egui::Context, f: impl FnOnce() -> T + Send + 'static) -> Self {
        let slot = Arc::new(Mutex::new(None));
        let (s2, c2) = (Arc::clone(&slot), ctx.clone());
        let _ = std::thread::Builder::new().name("gui-task".to_owned()).spawn(move || {
            let r = f();
            *s2.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r);
            c2.request_repaint();
        });
        Self { slot }
    }

    /// The answer once, when it is there.
    pub fn take(&self) -> Option<T> {
        self.slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
    }
}

/// A white (dark: grey) rounded box with a thin border (`QFrame#syncCard`).
pub fn card<R>(ui: &mut egui::Ui, p: &Palette, radius: u8, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new().fill(p.card).stroke(Stroke::new(1.0_f32, p.card_border)).corner_radius(CornerRadius::same(radius)).inner_margin(Margin::same(16)).show(ui, add).inner
}

/// `QGroupBox`: a rounded box whose title sits in the top edge, with the page showing through behind the title like Qt draws it.
pub fn group<R>(ui: &mut egui::Ui, p: &Palette, title: &str, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let color = if p.dark { Color32::from_rgb(0x9c, 0xc3, 0xf5) } else { Color32::from_rgb(0x37, 0x41, 0x51) };
    let galley = ui.painter().layout_no_wrap(title.to_owned(), egui::FontId::new(14.5, super::theme::semibold()), color);
    let title_h = galley.size().y;
    let background = ui.painter().add(egui::Shape::Noop);
    let width = ui.available_width();
    let top = (title_h / 2.0 + 12.0) as i8;
    let framed = egui::Frame::new().inner_margin(Margin { left: 18, right: 18, top, bottom: 16 }).show(ui, |ui| {
        ui.set_width((width - 36.0).max(40.0));
        add(ui)
    });
    let outer = framed.response.rect;
    let border = egui::Rect::from_min_max(egui::pos2(outer.left(), outer.top() + title_h / 2.0), outer.right_bottom());
    ui.painter().set(background, egui::epaint::RectShape::new(border, CornerRadius::same(8), p.card, Stroke::new(1.0_f32, p.card_border), egui::StrokeKind::Inside));
    let legend = egui::Rect::from_min_size(egui::pos2(outer.left() + 14.0, outer.top()), egui::vec2(galley.size().x + 12.0, title_h));
    ui.painter().rect_filled(legend, 0.0, p.card);
    ui.painter().galley(egui::pos2(legend.left() + 6.0, outer.top()), galley, color);
    ui.add_space(6.0);
    framed.inner
}

/// 18144 -> "18,144" (the Qt GUI formats heights and counts with a thousands separator).
#[must_use]
pub fn thousands(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

/// The accent button of a primary action (`QPushButton#primaryBtn`).
pub fn primary(ui: &mut egui::Ui, p: &Palette, text: &str) -> egui::Response {
    ui.add(egui::Button::new(RichText::new(text).family(super::theme::semibold()).color(Color32::WHITE)).fill(p.accent).stroke(Stroke::new(1.0_f32, p.accent)))
}

/// A flat link-like button (`QPushButton#manageBtn`).
pub fn link(ui: &mut egui::Ui, p: &Palette, text: &str) -> egui::Response {
    ui.add(egui::Label::new(RichText::new(text).family(super::theme::semibold()).color(p.link)).sense(egui::Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn muted(p: &Palette, text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(p.muted)
}

pub fn error_text(p: &Palette, text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(p.error)
}

/// A selectable text that copies on click.
pub fn copy_label(ui: &mut egui::Ui, text: &str, mono: bool) {
    let rt = if mono { RichText::new(text).monospace() } else { RichText::new(text) };
    if ui.add(egui::Label::new(rt).sense(egui::Sense::click())).on_hover_text("Click to copy").clicked() {
        ui.ctx().copy_text(text.to_owned());
    }
}

/// `datadir` as text for the RPC client.
#[must_use]
pub fn short(text: &str, keep: usize) -> String {
    let n = text.chars().count();
    if n <= keep * 2 + 3 {
        return text.to_owned();
    }
    let head: String = text.chars().take(keep).collect();
    let tail: String = text.chars().skip(n - keep).collect();
    format!("{head}\u{2026}{tail}")
}

/// A real operating-system window: its own title bar with minimise / maximise / close, resizable, movable to another screen and
/// independent of the size of the main window (the Qt original opens `QDialog`s and a `Qt.Window` the same way).
/// It is drawn inside the caller's frame (egui "immediate viewport"), so the closure can borrow the caller's state like a panel.
/// Where the windowing backend cannot open a second window it falls back to a floating panel with a close button.
pub struct OsWin {
    key: String,
    title: String,
    size: [f32; 2],
    min: [f32; 2],
    scroll: bool,
}

impl OsWin {
    #[must_use]
    pub fn new(title: &str, size: [f32; 2]) -> Self {
        Self { key: title.to_owned(), title: title.to_owned(), size, min: [320.0, 160.0], scroll: true }
    }

    /// Brings an already open window of this title to the front.
    pub fn focus(ctx: &egui::Context, title: &str) {
        let id = egui::ViewportId::from_hash_of(("tencoin-os-window", title));
        ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }

    /// The smallest size the window can be dragged to.
    #[must_use]
    pub fn min(mut self, min: [f32; 2]) -> Self {
        self.min = min;
        self
    }

    /// For pages that lay out their own scroll areas (the console keeps its input line at the bottom).
    #[must_use]
    pub fn no_scroll(mut self) -> Self {
        self.scroll = false;
        self
    }

    /// Draws the window; `true` when the person closed it with its close button.
    ///
    /// A dialog (`scroll`) opens centred over the main window and as high as its content needs; it may grow when the content grows
    /// (another settings tab, an error message) but is never shrunk again once the person has had time to resize it.
    pub fn show(self, ctx: &egui::Context, mut body: impl FnMut(&mut egui::Ui)) -> bool {
        #[derive(Clone, Copy)]
        struct Seen {
            last: f64,
            frames: u32,
        }
        let id = egui::ViewportId::from_hash_of(("tencoin-os-window", self.key.as_str()));
        let state_id = egui::Id::new(("tencoin-os-window-state", self.key.as_str()));
        let (title, size, min, scroll) = (self.title.clone(), self.size, self.min, self.scroll);
        let now = ctx.input(|i| i.time);
        // a window that was not drawn for a while is being opened again
        let seen = ctx.data_mut(|d| {
            let s = d.get_temp::<Seen>(state_id).filter(|s| now - s.last < 5.0).unwrap_or(Seen { last: now, frames: 0 });
            d.insert_temp(state_id, Seen { last: now, frames: s.frames + 1 });
            s
        });
        let first_frames = seen.frames < 3;
        let mut builder = egui::ViewportBuilder::default().with_title(self.title).with_inner_size(size).with_min_inner_size(min).with_resizable(true);
        {
            // centred over the main window, decided once (a changing position would drag the window back while it is moved)
            let pos_id = egui::Id::new(("tencoin-os-window-pos", self.key.as_str()));
            let main_rect = ctx.input(|i| i.viewport().outer_rect); // read before `data_mut`: nesting the two locks would deadlock
            let pos = ctx.data_mut(|d| {
                if first_frames {
                    d.remove::<egui::Pos2>(pos_id);
                }
                d.get_temp::<egui::Pos2>(pos_id).or_else(|| {
                    let main = main_rect?;
                    let p = egui::pos2((main.center().x - size[0] / 2.0).max(0.0), (main.center().y - size[1] / 2.0).max(0.0));
                    d.insert_temp(pos_id, p);
                    Some(p)
                })
            });
            if let Some(p) = pos {
                builder = builder.with_position(p);
            }
        }
        ctx.show_viewport_immediate(id, builder, |ctx, class| {
            if class == egui::ViewportClass::Embedded {
                let mut open = true;
                egui::Window::new(title.clone()).open(&mut open).default_size(size).show(ctx, |ui| body(ui));
                return !open;
            }
            // A new window learns the screen's scale factor only after it is shown: without further frames its text stays the
            // blurry one of the first frame.
            if seen.frames < 12 {
                ctx.request_repaint();
            }
            let mut content_height = None;
            egui::CentralPanel::default().show(ctx, |ui| {
                if scroll {
                    let out = egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| body(ui));
                    content_height = Some(out.content_size.y);
                } else {
                    body(ui);
                }
            });
            if let Some(h) = content_height {
                let wanted = (h + 26.0).clamp(min[1], 900.0);
                let current = ctx.input(|i| i.viewport().inner_rect).map_or(size[1], |r| r.height());
                if (first_frames && (wanted - current).abs() > 1.0) || wanted > current + 1.0 {
                    let width = ctx.input(|i| i.viewport().inner_rect).map_or(size[0], |r| r.width());
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(width.round(), wanted.ceil())));
                }
            }
            ctx.input(|i| i.viewport().close_requested())
        })
    }
}

// ------------------------------------------------------------------------------------------------------------------- table

/// One column of [`table_header`] / [`table_row`]; a `width` of 0 takes the space the fixed columns leave.
pub struct Col {
    pub title: &'static str,
    pub width: f32,
    pub right: bool,
}

#[must_use]
pub const fn col(title: &'static str, width: f32) -> Col {
    Col { title, width, right: false }
}

#[must_use]
pub const fn col_right(title: &'static str, width: f32) -> Col {
    Col { title, width, right: true }
}

/// The text of one cell.
#[derive(Default)]
pub struct Cell {
    pub text: String,
    pub color: Option<Color32>,
    pub mono: bool,
}

impl Cell {
    pub fn new(text: impl Into<String>) -> Self {
        Self { text: text.into(), color: None, mono: false }
    }

    #[must_use]
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    #[must_use]
    pub fn color(mut self, c: Color32) -> Self {
        self.color = Some(c);
        self
    }
}

/// The widths of the columns inside `total` points.
#[must_use]
pub fn column_widths(total: f32, cols: &[Col]) -> Vec<f32> {
    let fixed: f32 = cols.iter().map(|c| c.width).sum();
    let stretch = cols.iter().filter(|c| c.width == 0.0).count().max(1) as f32;
    let free = ((total - fixed) / stretch).max(90.0);
    cols.iter().map(|c| if c.width == 0.0 { free } else { c.width }).collect()
}

fn cell_text(ui: &egui::Ui, rect: egui::Rect, text: &str, font: egui::FontId, color: Color32, right: bool) {
    if text.is_empty() {
        return;
    }
    let inner = rect.shrink2(egui::vec2(8.0, 0.0));
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(inner.width().max(8.0));
    let galley = ui.fonts(|f| f.layout_job(job));
    let x = if right { inner.right() - galley.size().x } else { inner.left() };
    ui.painter().with_clip_rect(rect.intersect(ui.clip_rect())).galley(egui::pos2(x, rect.center().y - galley.size().y / 2.0), galley, color);
}

/// The header line; returns the column that was clicked.
pub fn table_header(ui: &mut egui::Ui, p: &Palette, cols: &[Col], widths: &[f32], sort: Option<(usize, bool)>) -> Option<usize> {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(widths.iter().sum(), 28.0), egui::Sense::click());
    ui.painter().rect_filled(rect, 0.0, p.page);
    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, p.input_border));
    let mut x = rect.left();
    let mut clicked = None;
    for (i, (c, w)) in cols.iter().zip(widths).enumerate() {
        let r = egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(*w, rect.height()));
        let arrow = match sort {
            Some((s, asc)) if s == i => {
                if asc {
                    " \u{25b2}"
                } else {
                    " \u{25bc}"
                }
            }
            _ => "",
        };
        cell_text(ui, r, &format!("{}{arrow}", c.title), egui::FontId::new(13.5, super::theme::semibold()), p.text, c.right);
        if i + 1 < cols.len() {
            ui.painter().vline(r.right(), r.y_range().shrink(6.0), Stroke::new(1.0_f32, p.card_border));
        }
        if resp.clicked() && resp.interact_pointer_pos().is_some_and(|pos| r.contains(pos)) {
            clicked = Some(i);
        }
        x += w;
    }
    clicked
}

/// One striped, selectable row; the whole line takes the click, the double click and the context menu.
pub fn table_row(ui: &mut egui::Ui, p: &Palette, cols: &[Col], widths: &[f32], index: usize, selected: bool, height: f32, cells: &[Cell]) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(widths.iter().sum(), height), egui::Sense::click());
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let fill = if selected {
        p.selection
    } else if resp.hovered() {
        p.hover_bg
    } else if index % 2 == 1 {
        p.stripe
    } else {
        p.card
    };
    ui.painter().rect_filled(rect, 0.0, fill);
    let mut x = rect.left();
    for ((c, w), cell) in cols.iter().zip(widths).zip(cells) {
        let r = egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(*w, height));
        let font = if cell.mono { egui::FontId::monospace(13.0) } else { egui::FontId::proportional(13.5) };
        cell_text(ui, r, &cell.text, font, cell.color.unwrap_or(p.text), c.right);
        x += w;
    }
    resp
}

pub fn address_book_button(ui: &mut egui::Ui) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(30.0, 26.0), egui::Sense::click());
    let visuals = ui.style().interact(&resp);
    ui.painter().rect(rect, CornerRadius::same(4), visuals.weak_bg_fill, visuals.bg_stroke, egui::StrokeKind::Inside);
    let ink = Stroke::new(1.4_f32, visuals.fg_stroke.color);
    let cover = egui::Rect::from_center_size(rect.center() + egui::vec2(1.5, 0.0), egui::vec2(13.0, 17.0));
    ui.painter().rect_stroke(cover, CornerRadius::same(2), ink, egui::StrokeKind::Middle);
    for k in 0..3 {
        let y = cover.top() + 4.0 + k as f32 * 4.5;
        ui.painter().line_segment([egui::pos2(cover.left() - 2.5, y), egui::pos2(cover.left() + 2.0, y)], ink);
        ui.painter().line_segment([egui::pos2(cover.left() + 4.5, y), egui::pos2(cover.right() - 2.5, y)], ink);
    }
    resp.on_hover_text("Address book").on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// "5 s", "12 m", "3 h 4 m", "2 d 5 h" (Bitcoin Core's age and duration columns).
#[must_use]
pub fn age_text(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} m", s / 60)
    } else if s < 86_400 {
        format!("{} h {} m", s / 3600, s % 3600 / 60)
    } else {
        format!("{} d {} h", s / 86_400, s % 86_400 / 3600)
    }
}

/// Text for display: without the invisible joiners and variation selectors this toolkit would draw as empty boxes.
#[must_use]
pub fn display_text(text: &str) -> String {
    text.chars().filter(|c| !matches!(*c, '\u{200d}' | '\u{fe0e}' | '\u{fe0f}')).collect()
}
