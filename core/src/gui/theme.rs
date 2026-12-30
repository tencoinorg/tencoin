// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, TextStyle};

/// The colours both themes are made of (the stylesheet's values).
#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub page: Color32,
    pub card: Color32,
    pub card_border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub input_bg: Color32,
    pub input_border: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub link: Color32,
    pub hover_bg: Color32,
    pub selection: Color32,
    pub stripe: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub error: Color32,
    pub block_circle: Color32,
    pub block_line: Color32,
}

fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb(((hex >> 16) & 0xff) as u8, ((hex >> 8) & 0xff) as u8, (hex & 0xff) as u8)
}

impl Palette {
    #[must_use]
    pub fn light() -> Self {
        Self {
            dark: false,
            page: rgb(0xf3f4f6),
            card: rgb(0xffffff),
            card_border: rgb(0xe5e7eb),
            text: rgb(0x1f2328),
            muted: rgb(0x6b7280),
            input_bg: rgb(0xffffff),
            input_border: rgb(0xc4c9d1),
            accent: rgb(0x2563eb),
            accent_hover: rgb(0x1d4ed8),
            link: rgb(0x5b4bdb),
            hover_bg: rgb(0xeef2ff),
            selection: rgb(0xdbeafe),
            stripe: rgb(0xf8f9fb),
            ok: rgb(0x2fb36d),
            warn: rgb(0xe0a030),
            error: rgb(0xc62828),
            block_circle: rgb(0xeef2ff),
            block_line: rgb(0xe5e7eb),
        }
    }

    #[must_use]
    pub fn dark() -> Self {
        Self {
            dark: true,
            page: rgb(0x26272b),
            card: rgb(0x2a2c31),
            card_border: rgb(0x3a3c42),
            text: rgb(0xe4e6ea),
            muted: rgb(0xa9afb9),
            input_bg: rgb(0x18191c),
            input_border: rgb(0x43454c),
            accent: rgb(0x2f6fdd),
            accent_hover: rgb(0x3b7df0),
            link: rgb(0xa39bff),
            hover_bg: rgb(0x32343a),
            selection: rgb(0x264f78),
            stripe: rgb(0x232427),
            ok: rgb(0x2fb36d),
            warn: rgb(0xe0a030),
            error: rgb(0xf48771),
            block_circle: rgb(0x2b3f66),
            block_line: rgb(0x3a3c42),
        }
    }

    #[must_use]
    pub fn of(dark: bool) -> Self {
        if dark {
            Self::dark()
        } else {
            Self::light()
        }
    }
}

/// `apply_theme(app, dark)`.
pub fn apply(ctx: &egui::Context, dark: bool) {
    let p = Palette::of(dark);
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.page;
    v.window_fill = p.page;
    v.faint_bg_color = p.stripe;
    v.extreme_bg_color = p.input_bg;
    v.override_text_color = Some(p.text);
    v.widgets.noninteractive.weak_bg_fill = p.card; // `weak` text and the placeholders of the text boxes fade towards the card colour: light grey like the Qt stylesheet
    v.hyperlink_color = p.link;
    v.selection.bg_fill = p.selection;
    v.selection.stroke = Stroke::new(1.0_f32, if dark { Color32::WHITE } else { rgb(0x111827) });
    v.window_stroke = Stroke::new(1.0_f32, p.card_border);
    v.window_corner_radius = CornerRadius::same(6);
    v.menu_corner_radius = CornerRadius::same(4);
    let radius = CornerRadius::same(4);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.card_border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    v.widgets.noninteractive.corner_radius = radius;
    v.widgets.inactive.bg_fill = p.card;
    v.widgets.inactive.weak_bg_fill = p.card;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.input_border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    v.widgets.inactive.corner_radius = radius;
    v.widgets.hovered.bg_fill = p.hover_bg;
    v.widgets.hovered.weak_bg_fill = p.hover_bg;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    v.widgets.hovered.corner_radius = radius;
    v.widgets.active.bg_fill = p.selection;
    v.widgets.active.weak_bg_fill = p.selection;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    v.widgets.active.corner_radius = radius;
    v.widgets.open.bg_fill = p.hover_bg;
    v.widgets.open.weak_bg_fill = p.hover_bg;
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 7.0);
        s.spacing.button_padding = egui::vec2(12.0, 4.0);
        s.spacing.interact_size.y = 26.0;
        s.text_styles.insert(TextStyle::Body, egui::FontId::new(14.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Button, egui::FontId::new(14.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Heading, egui::FontId::new(21.0, FontFamily::Proportional));
        s.text_styles.insert(TextStyle::Monospace, egui::FontId::new(13.5, FontFamily::Monospace));
        s.text_styles.insert(TextStyle::Small, egui::FontId::new(12.0, FontFamily::Proportional));
    });
}

#[must_use]
pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

#[must_use]
pub fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

/// Bold Consolas, for the total of the balances.
#[must_use]
pub fn mono_bold() -> FontFamily {
    FontFamily::Name("mono-bold".into())
}

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let dirs = [
        "C:\\Windows\\Fonts",
        "/usr/share/fonts/truetype/dejavu",
        "/usr/share/fonts/TTF",
        "/Library/Fonts",
        "/System/Library/Fonts/Supplemental",
    ];
    let load = |names: &[&str]| -> Option<Vec<u8>> {
        for d in dirs {
            for n in names {
                if let Ok(b) = std::fs::read(std::path::Path::new(d).join(n)) {
                    return Some(b);
                }
            }
        }
        None
    };
    let add = |fonts: &mut FontDefinitions, key: &str, names: &[&str]| -> bool {
        match load(names) {
            Some(b) => {
                fonts.font_data.insert(key.to_owned(), std::sync::Arc::new(FontData::from_owned(b)));
                true
            }
            None => false,
        }
    };
    let has_ui = add(&mut fonts, "ui", &["segoeui.ttf", "DejaVuSans.ttf"]);
    if has_ui {
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "ui".to_owned());
    }
    let has_mono = add(&mut fonts, "mono", &["consola.ttf", "DejaVuSansMono.ttf"]);
    if has_mono {
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "mono".to_owned());
    }
    // emoji and symbols from the system, before the small built-in set (whose private glyphs would otherwise win)
    for (key, file) in [("emoji", "seguiemj.ttf"), ("symbols", "seguisym.ttf")] {
        if add(&mut fonts, key, &[file]) {
            for family in [FontFamily::Proportional, FontFamily::Monospace] {
                let list = fonts.families.entry(family).or_default();
                let at = usize::from(!list.is_empty());
                list.insert(at, key.to_owned());
            }
        }
    }
    // Arabic / Persian text (messages, labels) when Windows has a font for it
    if add(&mut fonts, "fallback", &["tahoma.ttf", "arial.ttf"]) {
        fonts.families.entry(FontFamily::Proportional).or_default().push("fallback".to_owned());
        fonts.families.entry(FontFamily::Monospace).or_default().push("fallback".to_owned());
    }
    // weights: the family of a weight lists its own font first and then the regular families (symbols such as the dot and the arrows)
    let regular = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mono_regular = fonts.families.get(&FontFamily::Monospace).cloned().unwrap_or_default();
    let with_first = |first: Option<&str>, rest: &[String]| -> Vec<String> {
        let mut v: Vec<String> = first.into_iter().map(str::to_owned).collect();
        v.extend(rest.iter().cloned());
        v
    };
    let semi = add(&mut fonts, "ui-semibold", &["seguisb.ttf", "segoeuib.ttf", "DejaVuSans-Bold.ttf"]);
    let bld = add(&mut fonts, "ui-bold", &["segoeuib.ttf", "DejaVuSans-Bold.ttf"]);
    let mbold = add(&mut fonts, "mono-bold", &["consolab.ttf", "DejaVuSansMono-Bold.ttf"]);
    fonts.families.insert(semibold(), with_first(semi.then_some("ui-semibold"), &regular));
    fonts.families.insert(bold(), with_first(bld.then_some("ui-bold"), &regular));
    fonts.families.insert(mono_bold(), with_first(mbold.then_some("mono-bold"), &mono_regular));
    ctx.set_fonts(fonts);
}
