// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use eframe::egui::{self, Color32, RichText, Vec2};

use super::theme::Palette;
use super::units;
use super::wallet::OpenWallet;
use super::widgets::{copy_label, error_text, muted, primary};
use crate::consensus::address::Network;
use crate::wallet::hd_wallet::{get_or_create_next_address, CHAIN_EXTERNAL};
use crate::wallet::privkey::{pick_imported_receive_address, wallet_has_hd_tree};
use crate::wallet::qr::build_qr_matrix;
use crate::wallet::tcb::{RequestRow, Tcb};
use crate::wallet::bip21;

/// `TYPE_LABELS`.
const TYPE_LABELS: [(&str, &str); 3] = [("p2wpkh", "Bech32 (SegWit)"), ("p2pkh", "Base58 (Legacy)"), ("p2sh", "Base58 (P2SH)")];
/// Every request is listed (SQLite: a negative LIMIT is no limit). Only the visible rows are drawn.
const REQUEST_LIST_LIMIT: i64 = -1;
/// How old the cached request list may get when nothing was clicked (a restore or rescan can add entries).
const REQUEST_LIST_TTL: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Default)]
pub struct ReceiveState {
    label: String,
    amount: String,
    message: String,
    /// The address shown (`current_address`).
    address: String,
    addr_type: usize,
    error: String,
    notice: String,
    /// The payment URI whose QR code is shown.
    qr_uri: Option<String>,
    /// Edit label: `(address, text being typed)`.
    editing: Option<(String, String)>,
    /// The "Recent requests" list, so that thousands of rows are not read from the database on every frame.
    requests: Vec<RequestRow>,
    /// Which `.tcb` the list was read from, and when; `None` reads it again.
    requests_read: Option<(std::path::PathBuf, std::time::Instant)>,
}

pub enum ReceiveAction {
    None,
    Rescan,
}

fn read_fields(st: &ReceiveState) -> Result<(String, Option<i64>, String), String> {
    let amount = if st.amount.trim().is_empty() {
        None
    } else {
        Some(
            units::parse_amount(&st.amount)
                .and_then(|a| i64::try_from(a).ok())
                .ok_or_else(|| "Amount must be a number that is not negative".to_owned())?,
        )
    };
    Ok((st.label.trim().to_owned(), amount, st.message.trim().to_owned()))
}

/// `Ok(None)` when an existing request was shown instead.
fn new_address_for_form(st: &mut ReceiveState, w: &OpenWallet, net: &Network, label: &str, amount: Option<i64>, message: &str) -> Result<Option<String>, String> {
    let t = Tcb::open(&w.tcb_path).map_err(|e| e.to_string())?;
    if !label.is_empty() || amount.unwrap_or(0) != 0 {
        if let Some((address, dup_label, dup_amount)) = t.find_duplicate_request(label, amount).map_err(|e| e.to_string())? {
            let amount_text = match dup_amount.filter(|a| *a != 0) {
                Some(a) => units::format_amount(i128::from(a)),
                None => "no amount".to_owned(),
            };
            let shown = if dup_label.is_empty() { "(no label)".to_owned() } else { dup_label };
            st.notice = format!("A receiving address with the label \"{shown}\" and {amount_text} already exists:\n\n{address}\n\nChange the label or the amount to create another one.");
            st.address = address;
            st.qr_uri = st.qr_uri.take().map(|_| bip21::build_payment_uri(&st.address, None, "", ""));
            return Ok(None);
        }
    }
    let wanted = TYPE_LABELS.get(st.addr_type).map_or("p2wpkh", |t| t.0);
    let has_tree = wallet_has_hd_tree(&t).map_err(|e| e.to_string())?;
    let row = if has_tree {
        get_or_create_next_address(&t, wanted, CHAIN_EXTERNAL, label, net)?
    } else {
        // a wallet made from a private key cannot make new addresses: its own address is shown
        let row = pick_imported_receive_address(&t, wanted).map_err(|e| e.to_string())?.ok_or_else(|| "This wallet has no address to receive on.".to_owned())?;
        if row.addr_type != wanted {
            st.notice = format!("This wallet was made from a private key, so it cannot create new addresses. Its address is of type {}; that address is shown.", row.addr_type);
        }
        row
    };
    if !label.is_empty() || amount.unwrap_or(0) != 0 {
        t.add_request(&row.address, label, amount, message).map_err(|e| e.to_string())?;
    }
    st.address = row.address.clone();
    st.qr_uri = st.qr_uri.take().map(|_| bip21::build_payment_uri(&st.address, None, "", ""));
    Ok(Some(row.address))
}

fn draw_qr(ui: &mut egui::Ui, uri: &str, size: f32) {
    if let Ok(m) = build_qr_matrix(uri, 2) {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
        let cell = rect.width() / m.len() as f32;
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::WHITE);
        for (y, row) in m.iter().enumerate() {
            for (x, dark) in row.iter().enumerate() {
                if *dark {
                    let p = rect.min + Vec2::new(x as f32 * cell, y as f32 * cell);
                    painter.rect_filled(egui::Rect::from_min_size(p, Vec2::splat(cell + 0.5)), 0.0, Color32::BLACK);
                }
            }
        }
    }
}

pub fn show(ui: &mut egui::Ui, p: &Palette, st: &mut ReceiveState, wallet: Option<&OpenWallet>, net: &Network) -> ReceiveAction {
    let mut action = ReceiveAction::None;
    let Some(w) = wallet else {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| ui.label(muted(p, "Open or create a wallet first (File \u{2192} Wallet).")));
        return action;
    };
    if st.requests_read.as_ref().is_none_or(|(path, at)| *path != w.tcb_path || at.elapsed() >= REQUEST_LIST_TTL) {
        st.requests = Tcb::open(&w.tcb_path).and_then(|t| t.list_requests(REQUEST_LIST_LIMIT)).unwrap_or_default();
        st.requests_read = Some((w.tcb_path.clone(), std::time::Instant::now()));
    }
    let requests = std::mem::take(&mut st.requests);
    ui.add_space(6.0);
    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        ui.label(RichText::new("Request payment").family(super::theme::semibold()).size(16.0));
        egui::Grid::new("recv_form").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Label:");
            ui.add(egui::TextEdit::singleline(&mut st.label).desired_width(300.0));
            ui.end_row();
            ui.label(format!("Amount ({}):", units::suffix()));
            ui.add(egui::TextEdit::singleline(&mut st.amount).desired_width(300.0).hint_text(format!("Optional, in {}", units::suffix())));
            ui.end_row();
            ui.label("Type:");
            egui::ComboBox::from_id_salt("recv_type").selected_text(TYPE_LABELS[st.addr_type.min(2)].1).show_ui(ui, |ui| {
                for (i, (_, name)) in TYPE_LABELS.iter().enumerate() {
                    ui.selectable_value(&mut st.addr_type, i, *name);
                }
            });
            ui.end_row();
            ui.label("Message:");
            ui.add(egui::TextEdit::singleline(&mut st.message).desired_width(300.0).hint_text("Optional"));
            ui.end_row();
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if primary(ui, p, "Create new receiving address").clicked() {
                st.error.clear();
                st.notice.clear();
                match read_fields(st) {
                    Err(e) => st.error = e,
                    Ok((label, amount, message)) => {
                        if let Err(e) = new_address_for_form(st, w, net, &label, amount, &message) {
                            st.error = e;
                        }
                    }
                }
            }
            if ui.button("Request payment").clicked() {
                st.error.clear();
                st.notice.clear();
                match read_fields(st) {
                    Err(e) => st.error = e,
                    Ok((label, amount, message)) => {
                        let mut proceed = true;
                        if st.address.is_empty() {
                            match new_address_for_form(st, w, net, &label, amount, &message) {
                                Ok(Some(address)) => {
                                    if label.is_empty() && amount.unwrap_or(0) == 0 {
                                        // a plain request still gets its history entry
                                        if let Ok(t) = Tcb::open(&w.tcb_path) {
                                            let _ = t.add_request(&address, &label, amount, &message);
                                        }
                                    }
                                }
                                Ok(None) => proceed = false,
                                Err(e) => {
                                    st.error = e;
                                    proceed = false;
                                }
                            }
                        } else if let Ok(t) = Tcb::open(&w.tcb_path) {
                            if !t.has_identical_request(&st.address, &label, amount, &message).unwrap_or(false) {
                                let _ = t.add_request(&st.address, &label, amount, &message);
                            }
                        }
                        if proceed {
                            st.qr_uri = Some(bip21::build_payment_uri(&st.address, amount, &label, &message));
                        }
                    }
                }
            }
            if ui.button("Rescan").on_hover_text("Look for coins on the addresses of this wallet again").clicked() {
                action = ReceiveAction::Rescan;
            }
        });
        if !st.error.is_empty() {
            ui.label(error_text(p, &st.error));
        }
        if !st.notice.is_empty() {
            ui.label(muted(p, &st.notice));
        }
        ui.add_space(8.0);
        if st.address.is_empty() {
            ui.label(muted(p, "No address generated yet"));
        } else {
            ui.label(muted(p, "Address"));
            copy_label(ui, &st.address, true);
        }
        ui.horizontal(|ui| {
            if ui.button("Copy address").clicked() {
                if st.address.is_empty() {
                    st.notice = "Create an address or select a recent request first.".to_owned();
                } else {
                    ui.ctx().copy_text(st.address.clone());
                }
            }
            if ui.button("Show QR Code").clicked() {
                if st.address.is_empty() {
                    st.notice = "Create an address or select a recent request first.".to_owned();
                } else {
                    st.qr_uri = Some(bip21::build_payment_uri(&st.address, None, "", ""));
                }
            }
            if st.qr_uri.is_some() && ui.button("Hide QR Code").clicked() {
                st.qr_uri = None;
            }
            if ui.button("Clear").clicked() {
                st.label.clear();
                st.amount.clear();
                st.message.clear();
                st.address.clear();
                st.qr_uri = None;
                st.error.clear();
                st.notice.clear();
            }
        });
        if let Some(uri) = st.qr_uri.clone() {
            ui.label(muted(p, "Payment URI"));
            copy_label(ui, &uri, true);
            ui.add_space(6.0);
            draw_qr(ui, &uri, 230.0);
        }
        let ui = &mut cols[1];
        ui.label(RichText::new("Recent requests").family(super::theme::semibold()).size(16.0));
        ui.label(muted(p, "Right-click on an entry: Edit label / Delete label."));
        let row_height = ui.spacing().interact_size.y;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_height, requests.len(), |ui, range| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
            for r in &requests[range] {
                let mut text = r.address.clone();
                if !r.label.trim().is_empty() {
                    text.push_str(&format!("  ({})", r.label.trim()));
                }
                if let Some(a) = r.amount.filter(|a| *a != 0) {
                    text.push_str(&format!("  {}", units::format_amount(i128::from(a))));
                }
                let resp = ui.selectable_label(r.address == st.address, text);
                if resp.clicked() {
                    st.address = r.address.clone();
                    st.label = r.label.trim().to_owned();
                    st.amount = r.amount.filter(|a| *a != 0).map(|a| units::format_plain(i128::from(a)).replace(',', "")).unwrap_or_default();
                    st.message = r.message.clone();
                    st.qr_uri = None;
                }
                resp.context_menu(|ui| {
                    if ui.button("Edit label").clicked() {
                        st.editing = Some((r.address.clone(), r.label.clone()));
                        ui.close_menu();
                    }
                    if ui.add_enabled(!r.label.trim().is_empty(), egui::Button::new("Delete label")).clicked() {
                        if let Ok(mut t) = Tcb::open(&w.tcb_path) {
                            match t.set_address_label(&r.address, "") {
                                Ok(true) => {}
                                Ok(false) => st.error = "This address does not belong to the open wallet.".to_owned(),
                                Err(e) => st.error = e.to_string(),
                            }
                        }
                        ui.close_menu();
                    }
                });
            }
        });
    });
    // Edit Label
    let mut close_edit = false;
    if let Some((address, text)) = &mut st.editing {
        let mut save = false;
        close_edit |= super::widgets::OsWin::new("Edit Label", [520.0, 150.0]).show(ui.ctx(), |ui| {
            ui.label(format!("Label for {address}:"));
            ui.add(egui::TextEdit::singleline(text).desired_width(420.0));
            ui.horizontal(|ui| {
                if primary(ui, p, "OK").clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    close_edit = true;
                }
            });
        });
        if save {
            if let Ok(mut t) = Tcb::open(&w.tcb_path) {
                match t.set_address_label(address, text.trim()) {
                    Ok(true) => {}
                    Ok(false) => st.error = "This address does not belong to the open wallet.".to_owned(),
                    Err(e) => st.error = format!("Could Not Save Label: {e}"),
                }
            }
            close_edit = true;
        }
    }
    if close_edit {
        st.editing = None;
        st.requests_read = None;
    }
    st.requests = requests;
    // a click or Enter may have changed the list: read it again on the next frame
    if ui.input(|i| i.pointer.any_click() || i.key_pressed(egui::Key::Enter)) {
        st.requests_read = None;
        ui.ctx().request_repaint();
    }
    action
}
