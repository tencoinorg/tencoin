// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::collections::BTreeSet;
use std::sync::Arc;

use eframe::egui::{self, Align, Layout, RichText};

use super::host::lock;
use super::jv;
use super::rpc::RpcClient;
use super::theme::Palette;
use super::units;
use super::wallet::{LockedChain, OpenWallet};
use super::widgets::{error_text, muted, primary, short, OsWin, Task};
use crate::consensus::params::{TMSG_MAX_MESSAGE_BYTES, TMSG_MIN_AMOUNT};
use crate::consensus::tx::Transaction;
use crate::node::daemon::RunningNode;
use crate::rpc::json::JsonValue;
use crate::wallet::hd_db::UtxoSource;
use crate::wallet::history::{row_int, row_text};
use crate::wallet::tcb::Tcb;
use crate::wallet::tcm::{Row, Tcm};
use crate::wallet::tmsg_crypto::message_size;
use crate::wallet::tmsg_inbox::{
    decrypt_message, list_accounts, mempool_tmsg_txids, prepare_message, preview_plan, pubkey_matches_address, refresh_pending,
    resolve_public_key, scan_inbox, submit_message, MempoolView, PrepareArgs,
};

#[derive(Default)]
pub struct InboxState {
    account: Option<String>,
    chat: Option<i64>,
    scan: Option<Task<Result<usize, String>>>,
    last_scan: Option<std::time::Instant>,
    pub unread: i64,
    message: String,
    search: String,
    composer: String,
    compose: Option<Compose>,
    details: Option<String>,
    confirm_delete: Option<(bool, i64)>,
}

/// The "New Message" / "Send Message" window.
struct Compose {
    reply: bool,
    from: String,
    to: String,
    key: String,
    text: String,
    amount: String,
    advanced: bool,
    error: String,
    /// what the fee line shows, and the input it was computed for
    fee: (String, String),
    send_anyway: bool,
    confirming: bool,
    lookup: Option<Task<Result<String, String>>>,
    sending: Option<Task<Result<i64, String>>>,
}

impl Compose {
    fn new(from: &str, to: &str, key: &str, text: &str) -> Self {
        Self {
            reply: !to.is_empty(),
            from: from.to_owned(),
            to: to.to_owned(),
            key: key.to_owned(),
            text: text.to_owned(),
            amount: units::format_plain(i128::from(TMSG_MIN_AMOUNT)),
            advanced: false,
            error: String::new(),
            fee: (String::new(), String::new()),
            send_anyway: false,
            confirming: false,
            lookup: None,
            sending: None,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    crate::wallet::payload::from_hex(text).ok()?.try_into().ok()
}

/// The node's mempool as the sending code asks for it; a transaction is handed over through `sendrawtransaction`, which also
/// relays it to the peers.
struct NodeMempool {
    node: Arc<RunningNode>,
    rpc: RpcClient,
}

impl MempoolView for NodeMempool {
    fn spent_inputs(&self) -> BTreeSet<(String, u32)> {
        lock(&self.node.state).pool().spent_inputs().into_iter().map(|(txid, vout)| (hex(&txid), vout)).collect()
    }

    fn transaction(&self, txid: &str) -> Option<Transaction> {
        let id = unhex32(txid)?;
        lock(&self.node.state).pool().get_transaction(&id).cloned()
    }

    fn add_transaction(&mut self, tx: &Transaction, _utxo_set: &dyn UtxoSource, _height: i64, _block_time: i64) -> (bool, String) {
        match self.rpc.call_words("sendrawtransaction", &[hex(&tx.serialize())]) {
            Ok(_) => (true, String::new()),
            Err(e) => (false, e.message),
        }
    }
}

pub fn tick(ctx: &egui::Context, st: &mut InboxState, wallet: Option<&OpenWallet>, node: &Arc<RunningNode>, rpc: &RpcClient) {
    let Some(w) = wallet else { return };
    if let Some(r) = st.scan.as_ref().and_then(Task::take) {
        st.scan = None;
        if let Err(e) = r {
            st.message = e;
        }
    }
    if let Ok(tcm) = Tcm::open(&w.tcm_path) {
        st.unread = tcm.unread_total().unwrap_or(0);
    }
    let due = st.last_scan.is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(15));
    if st.scan.is_none() && due {
        st.last_scan = Some(std::time::Instant::now());
        let (w2, n2, r2) = (w.clone(), Arc::clone(node), rpc.clone());
        st.scan = Some(Task::spawn(ctx, move || {
            let tcb = Tcb::open(&w2.tcb_path).map_err(|e| e.to_string())?;
            let tcm = Tcm::open(&w2.tcm_path).map_err(|e| e.to_string())?;
            let get_tx = |txid: &str| r2.call_words("getrawtransaction", &[txid.to_owned(), "true".to_owned()]).ok();
            // messages still waiting in the mempool are shown at once
            let waiting: Vec<(String, Transaction)> = {
                let state = lock(&n2.state);
                let pool = state.pool();
                pool.txids_in_order().into_iter().filter_map(|id| pool.get_transaction(&id).map(|t| (hex(&id), t.clone()))).collect()
            };
            let extra = mempool_tmsg_txids(&waiting);
            let chain = LockedChain(n2);
            let found = scan_inbox(&tcb, &tcm, &chain, &get_tx, &extra, 200).map(|r| r.new_messages.len()).map_err(|e| e.message)?;
            refresh_pending(&tcm, &get_tx, None).map_err(|e| e.message)?;
            Ok(found)
        }));
    }
}

fn tip(node: &RunningNode) -> (i64, i64) {
    lock(&node.state).node().tip_context()
}

/// Draws one message as a bubble: sent ones on the right, received ones on the left.
fn bubble(ui: &mut egui::Ui, p: &Palette, m: &Row) -> egui::Response {
    let sent = row_text(m, "direction").as_deref() == Some("sent");
    let decrypted = row_int(m, "decrypted").unwrap_or(0) != 0;
    let body = if decrypted { row_text(m, "plaintext").unwrap_or_default() } else { "\u{1f512} Encrypted message \u{2014} click to decrypt".to_owned() };
    let status = row_text(m, "status").unwrap_or_default();
    let meta = format!("{}{}", jv::utc_text(row_int(m, "timestamp").unwrap_or(0)), if status == "confirmed" { String::new() } else { format!("  \u{b7}  {status}") });
    let (fill, ink) = if sent { (p.accent, egui::Color32::WHITE) } else { (p.card, p.text) };
    let full = ui.available_width() - 10.0;
    let wrap = (full * 0.7).max(160.0);
    let text = ui.painter().layout(body, egui::FontId::proportional(14.0), ink, wrap);
    let small = ui.painter().layout_no_wrap(meta, egui::FontId::proportional(11.0), if sent { egui::Color32::from_white_alpha(190) } else { p.muted });
    let size = egui::vec2(text.size().x.max(small.size().x) + 24.0, text.size().y + small.size().y + 20.0);
    let (row, resp) = ui.allocate_exact_size(egui::vec2(full, size.y), egui::Sense::click());
    let left = if sent { row.right() - size.x } else { row.left() };
    let rect = egui::Rect::from_min_size(egui::pos2(left, row.top()), size);
    let border = egui::Stroke::new(1.0_f32, if sent { p.accent } else { p.input_border });
    ui.painter().rect(rect, egui::CornerRadius::same(10), fill, border, egui::StrokeKind::Inside);
    let text_height = text.size().y;
    ui.painter().galley(rect.min + egui::vec2(12.0, 8.0), text, ink);
    ui.painter().galley(rect.min + egui::vec2(size.x - 12.0 - small.size().x, 12.0 + text_height), small, ink);
    resp
}

fn details_text(m: &Row) -> String {
    let t = |k: &str| row_text(m, k).unwrap_or_default();
    let money = |k: &str| row_int(m, k).map_or_else(|| "not known".to_owned(), |v| units::format_amount(i128::from(v)));
    format!(
        "Direction : {}\nStatus    : {}\nDate      : {}\nBlock     : {}\nFrom      : {}\nTo        : {}\nAmount    : {}\nFee       : {}\nTXID      : {}\n\nPayload (exactly as stored in the OP_RETURN output):\n{}",
        t("direction"),
        t("status"),
        jv::utc_text(row_int(m, "timestamp").unwrap_or(0)),
        row_int(m, "height").map_or_else(|| "not in a block yet".to_owned(), |h| h.to_string()),
        t("sender_address"),
        t("recipient_address"),
        money("amount"),
        money("fee"),
        t("txid"),
        t("payload_hex"),
    )
}

pub fn show(ui: &mut egui::Ui, p: &Palette, st: &mut InboxState, wallet: Option<&OpenWallet>, node: &Arc<RunningNode>, rpc: &RpcClient) {
    let Some(w) = wallet else {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| ui.label(muted(p, "Open or create a wallet first (File \u{2192} Wallet).")));
        return;
    };
    let (Ok(tcb), Ok(tcm)) = (Tcb::open(&w.tcb_path), Tcm::open(&w.tcm_path)) else {
        ui.label(error_text(p, "The message file of this wallet cannot be opened."));
        return;
    };
    let accounts = list_accounts(&tcb, false).unwrap_or_default();
    if st.account.as_ref().is_none_or(|a| !accounts.iter().any(|x| &x.address == a)) {
        // the address with the most recent conversation, else the first one
        st.account = accounts.iter().find(|a| tcm.list_chats(&a.address).is_ok_and(|c| !c.is_empty())).or_else(|| accounts.first()).map(|a| a.address.clone());
        st.chat = None;
    }
    let unread = tcm.unread_by_account().unwrap_or_default();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label("Address:");
        egui::ComboBox::from_id_salt("inbox_account").width(440.0).selected_text(st.account.clone().unwrap_or_else(|| "(none)".to_owned())).show_ui(ui, |ui| {
            for a in &accounts {
                let mut label = if a.label.trim().is_empty() { a.address.clone() } else { format!("{}  ({})", a.label.trim(), a.address) };
                if let Some(n) = unread.get(&a.address) {
                    label = format!("{label}   \u{25cf} {n}");
                }
                if ui.selectable_value(&mut st.account, Some(a.address.clone()), label).clicked() {
                    st.chat = None;
                }
            }
        });
        if st.account.is_some() && ui.button("Copy").clicked() {
            ui.ctx().copy_text(st.account.clone().unwrap_or_default());
        }
        if ui.button("Refresh").clicked() {
            st.last_scan = None;
            st.message.clear();
        }
        if st.scan.is_some() {
            ui.spinner();
        }
    });
    if !st.message.is_empty() {
        ui.label(error_text(p, &st.message));
    }
    ui.separator();
    let Some(account) = st.account.clone() else {
        ui.label(muted(p, "This wallet has no receiving addresses yet. Create one in the Receive tab."));
        return;
    };
    let chats = tcm.list_chats(&account).unwrap_or_default();

    egui::SidePanel::left("inbox_chats").resizable(true).default_width(290.0).width_range(220.0..=420.0).show_inside(ui, |ui| {
        if ui.add_sized([ui.available_width(), 32.0], egui::Button::new(RichText::new("\u{270f}  New Message").family(super::theme::semibold()).color(egui::Color32::WHITE)).fill(p.accent)).clicked() {
            st.compose = Some(Compose::new(&account, "", "", ""));
        }
        ui.add(egui::TextEdit::singleline(&mut st.search).hint_text("Search chats").desired_width(f32::INFINITY));
        egui::ScrollArea::vertical().id_salt("chats").auto_shrink([false, false]).show(ui, |ui| {
            if chats.is_empty() {
                ui.label(muted(p, "No conversations yet."));
            }
            let needle = st.search.trim().to_lowercase();
            for c in &chats {
                let id = row_int(c, "id").unwrap_or(0);
                let new = row_int(c, "unread").unwrap_or(0);
                let peer = row_text(c, "peer_address").unwrap_or_default();
                let last = row_text(c, "last_text").unwrap_or_else(|| "\u{1f512} encrypted".to_owned()).replace('\n', " ");
                if !needle.is_empty() && !peer.to_lowercase().contains(&needle) && !last.to_lowercase().contains(&needle) {
                    continue;
                }
                let (rect, r) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 48.0), egui::Sense::click());
                let fill = if st.chat == Some(id) { p.selection } else if r.hovered() { p.hover_bg } else { p.card };
                ui.painter().rect_filled(rect, 6.0, fill);
                let painter = ui.painter().with_clip_rect(rect.shrink2(egui::vec2(8.0, 0.0)));
                painter.text(rect.min + egui::vec2(10.0, 8.0), egui::Align2::LEFT_TOP, short(&peer, 9), egui::FontId::new(14.0, super::theme::semibold()), p.text);
                painter.text(rect.min + egui::vec2(10.0, 28.0), egui::Align2::LEFT_TOP, short(&last, 18), egui::FontId::proportional(12.5), p.muted);
                if new > 0 {
                    let centre = egui::pos2(rect.right() - 18.0, rect.center().y);
                    painter.circle_filled(centre, 10.0, p.accent);
                    painter.text(centre, egui::Align2::CENTER_CENTER, new.to_string(), egui::FontId::proportional(11.5), egui::Color32::WHITE);
                }
                if r.clicked() {
                    st.chat = Some(id);
                    st.composer.clear();
                    let _ = tcm.mark_chat_read(id);
                }
                r.context_menu(|ui| {
                    if ui.button("Copy address").clicked() {
                        ui.ctx().copy_text(peer.clone());
                        ui.close_menu();
                    }
                    if ui.button("Delete chat").clicked() {
                        st.confirm_delete = Some((true, id));
                        ui.close_menu();
                    }
                });
            }
        });
    });

    egui::CentralPanel::default().show_inside(ui, |ui| {
        let Some(chat) = st.chat.and_then(|id| chats.iter().find(|c| row_int(c, "id") == Some(id))) else {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| ui.label(muted(p, "Select a conversation, or write a New Message.")));
            return;
        };
        let chat_id = row_int(chat, "id").unwrap_or(0);
        let peer = row_text(chat, "peer_address").unwrap_or_default();
        let peer_key = row_text(chat, "peer_pubkey").unwrap_or_default();
        ui.horizontal(|ui| {
            ui.label(RichText::new(&peer).family(super::theme::semibold()));
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(peer.clone());
            }
        });
        ui.separator();
        egui::TopBottomPanel::bottom("inbox_composer").show_inside(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let width = ui.available_width() - 90.0;
                ui.add(egui::TextEdit::multiline(&mut st.composer).hint_text("Message\u{2026}").desired_rows(2).desired_width(width));
                if ui.add_enabled(!st.composer.trim().is_empty(), egui::Button::new(RichText::new("Send").color(egui::Color32::WHITE)).fill(p.accent).min_size(egui::vec2(70.0, 34.0))).clicked() {
                    st.compose = Some(Compose::new(&account, &peer, &peer_key, &st.composer));
                }
            });
            if !st.composer.is_empty() {
                ui.label(muted(p, format!("{}/{TMSG_MAX_MESSAGE_BYTES} bytes", message_size(&st.composer))));
            }
        });
        egui::ScrollArea::vertical().id_salt("msgs").stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
            for m in tcm.list_messages(chat_id).unwrap_or_default() {
                let id = row_int(&m, "id").unwrap_or(0);
                let decrypted = row_int(&m, "decrypted").unwrap_or(0) != 0;
                let r = bubble(ui, p, &m);
                if r.clicked() && !decrypted {
                    match w.key_ring() {
                        Some(keys) => {
                            if let Err(e) = decrypt_message(&tcb, &tcm, &keys, id) {
                                st.message = e.message;
                            }
                        }
                        None => st.message = "This wallet has no private keys, so it cannot decrypt messages.".to_owned(),
                    }
                }
                r.context_menu(|ui| {
                    if ui.button("Details").clicked() {
                        st.details = Some(details_text(&m));
                        ui.close_menu();
                    }
                    if ui.add_enabled(decrypted, egui::Button::new("Copy text")).clicked() {
                        ui.ctx().copy_text(row_text(&m, "plaintext").unwrap_or_default());
                        ui.close_menu();
                    }
                    if ui.button("Delete message").clicked() {
                        st.confirm_delete = Some((false, id));
                        ui.close_menu();
                    }
                });
                ui.add_space(4.0);
            }
        });
    });

    let ctx = ui.ctx().clone();
    if let Some((whole_chat, id)) = st.confirm_delete {
        let what = if whole_chat { "this whole conversation" } else { "this message" };
        let closed = OsWin::new("Delete", [420.0, 130.0]).show(&ctx, |ui| {
            ui.label(format!("Delete {what} from this computer? It stays on the block chain."));
            ui.horizontal(|ui| {
                if ui.button("Delete").clicked() {
                    let done = if whole_chat { tcm.delete_chat(id) } else { tcm.delete_message(id) };
                    if let Err(e) = done {
                        st.message = e.to_string();
                    }
                    if whole_chat && st.chat == Some(id) {
                        st.chat = None;
                    }
                    st.confirm_delete = None;
                }
                if ui.button("Cancel").clicked() {
                    st.confirm_delete = None;
                }
            });
        });
        if closed {
            st.confirm_delete = None;
        }
    }
    if let Some(text) = st.details.clone() {
        let closed = OsWin::new("Message Details", [720.0, 460.0]).show(&ctx, |ui| {
            ui.add(egui::Label::new(RichText::new(&text).monospace()).wrap());
            if ui.button("Copy all details").clicked() {
                ui.ctx().copy_text(text.clone());
            }
        });
        if closed {
            st.details = None;
        }
    }
    compose_window(&ctx, p, st, w, node, rpc, &tcb, &tcm);
}

/// Checks the form; `Ok((recipient public key, amount))`.
fn check(c: &Compose) -> Result<(Vec<u8>, u64), String> {
    crate::wallet::tmsg_send::check_message_address(c.to.trim(), "recipient address", &crate::consensus::address::Network::MAINNET).map_err(|e| e.message)?;
    if c.key.trim().is_empty() {
        return Err("Enter the recipient's public key, or press \"Look up\" to find it.".to_owned());
    }
    let key = crate::wallet::payload::from_hex(c.key.trim()).map_err(|_| "The public key must be hexadecimal.".to_owned())?;
    crate::wallet::tmsg_inbox::check_text(&c.text).map_err(|e| e.message)?;
    let amount = units::parse_amount(&c.amount).filter(|a| *a >= TMSG_MIN_AMOUNT).ok_or_else(|| "Enter a valid amount.".to_owned())?;
    Ok((key, amount))
}

#[allow(clippy::too_many_arguments)]
fn compose_window(ctx: &egui::Context, p: &Palette, st: &mut InboxState, w: &OpenWallet, node: &Arc<RunningNode>, rpc: &RpcClient, tcb: &Tcb, tcm: &Tcm) {
    let Some(c) = &mut st.compose else { return };
    if let Some(r) = c.lookup.as_ref().and_then(Task::take) {
        c.lookup = None;
        match r {
            Ok(key) => c.key = key,
            Err(e) => c.error = e,
        }
    }
    let mut sent = None;
    if let Some(r) = c.sending.as_ref().and_then(Task::take) {
        c.sending = None;
        match r {
            Ok(chat_id) => sent = Some(chat_id),
            Err(e) => c.error = e,
        }
    }
    let mut cancel = false;
    let title = if c.reply { "Send Message" } else { "New Message" };
    let closed = OsWin::new(title, [680.0, 520.0]).show(ctx, |ui| {
        let busy = c.sending.is_some();
        egui::Grid::new("compose").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("From:");
            ui.label(RichText::new(&c.from).monospace());
            ui.end_row();
            ui.label("To:");
            ui.add_enabled(!c.reply && !busy, egui::TextEdit::singleline(&mut c.to).desired_width(520.0).hint_text("Recipient address (P2PKH or P2WPKH)"));
            ui.end_row();
            ui.label("Public key:");
            ui.horizontal(|ui| {
                ui.add_enabled(!busy, egui::TextEdit::singleline(&mut c.key).desired_width(420.0).hint_text("Recipient public key (hex)"));
                if ui.add_enabled(c.lookup.is_none() && !c.to.trim().is_empty(), egui::Button::new("Look up")).clicked() {
                    c.error.clear();
                    let (to, from, rpc, tcb_path, tcm_path) = (c.to.trim().to_owned(), c.from.clone(), rpc.clone(), w.tcb_path.clone(), w.tcm_path.clone());
                    let keys = w.key_ring();
                    c.lookup = Some(Task::spawn(ui.ctx(), move || {
                        let tcb = Tcb::open(&tcb_path).map_err(|e| e.to_string())?;
                        let tcm = Tcm::open(&tcm_path).map_err(|e| e.to_string())?;
                        let call = |method: &str, address: &str| rpc.call_words(method, &[address.to_owned()]).unwrap_or(JsonValue::Null);
                        resolve_public_key(&to, Some(&tcb), keys.as_ref(), Some(&tcm), Some(&from), Some(&call)).map(|k| hex(&k)).map_err(|e| e.message)
                    }));
                }
                if c.lookup.is_some() {
                    ui.spinner();
                }
            });
            ui.end_row();
        });
        ui.label("Message:");
        ui.add_enabled(!busy, egui::TextEdit::multiline(&mut c.text).hint_text("Write your message \u{2026}").desired_rows(6).desired_width(f32::INFINITY));
        let size = message_size(&c.text);
        ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
            let t = format!("{size}/{TMSG_MAX_MESSAGE_BYTES}");
            ui.label(if size > TMSG_MAX_MESSAGE_BYTES { error_text(p, t) } else { muted(p, t) });
        });
        ui.checkbox(&mut c.advanced, "Advanced");
        if c.advanced {
            ui.horizontal(|ui| {
                ui.label(format!("Amount ({}):", units::suffix()));
                ui.add(egui::TextEdit::singleline(&mut c.amount).desired_width(160.0));
            });
            let input = format!("{}|{}|{}", c.to, c.text, c.amount);
            if c.fee.0 != input {
                let (height, time) = tip(node);
                let pool = NodeMempool { node: Arc::clone(node), rpc: rpc.clone() };
                let chain = LockedChain(Arc::clone(node));
                let amount = units::parse_amount(&c.amount).unwrap_or(TMSG_MIN_AMOUNT);
                let line = if c.text.trim().is_empty() {
                    "Write a message to see its fee.".to_owned()
                } else {
                    match preview_plan(tcb, Some(tcm), &chain, Some(&pool), &c.from, c.to.trim(), &c.text, amount, height, time) {
                        Ok(plan) => format!("Fee: {}  ({} bytes, {} input(s))", units::format_amount(plan.fee), plan.size, plan.utxos.len()),
                        Err(e) => e.message,
                    }
                };
                c.fee = (input, line);
            }
            ui.label(muted(p, &c.fee.1));
        }
        let key = crate::wallet::payload::from_hex(c.key.trim()).unwrap_or_default();
        let mismatch = !key.is_empty() && !c.to.trim().is_empty() && !pubkey_matches_address(&key, c.to.trim());
        if mismatch {
            ui.label(error_text(p, "This public key does not belong to the recipient address: the recipient would not be able to read the message."));
            ui.checkbox(&mut c.send_anyway, "Send anyway");
        }
        if !c.error.is_empty() {
            ui.label(error_text(p, &c.error));
        }
        let mut go = false;
        ui.horizontal(|ui| {
            if c.confirming {
                ui.label(format!("Send this encrypted message ({size} bytes) to {}?", short(c.to.trim(), 8)));
                go = primary(ui, p, "Yes, send").clicked();
                if ui.button("Back").clicked() {
                    c.confirming = false;
                }
            } else {
                if ui.add_enabled(!busy && (!mismatch || c.send_anyway), egui::Button::new("Send")).clicked() {
                    c.error.clear();
                    match check(c) {
                        Ok(_) => c.confirming = true,
                        Err(e) => c.error = e,
                    }
                }
                cancel = ui.button("Cancel").clicked();
            }
            if busy {
                ui.spinner();
            }
        });
        if go {
            c.confirming = false;
            match (check(c), w.key_ring()) {
                (Err(e), _) => c.error = e,
                (_, None) => c.error = "This wallet has no private keys, so it cannot send.".to_owned(),
                (Ok((key, amount)), Some(keys)) => {
                    let (node, rpc, tcb_path, tcm_path) = (Arc::clone(node), rpc.clone(), w.tcb_path.clone(), w.tcm_path.clone());
                    let (from, to, text) = (c.from.clone(), c.to.trim().to_owned(), c.text.clone());
                    c.sending = Some(Task::spawn(ui.ctx(), move || {
                        let tcb = Tcb::open(&tcb_path).map_err(|e| e.to_string())?;
                        let tcm = Tcm::open(&tcm_path).map_err(|e| e.to_string())?;
                        let (height, block_time) = tip(&node);
                        let chain = LockedChain(Arc::clone(&node));
                        let mut pool = NodeMempool { node, rpc };
                        let args = PrepareArgs { from_address: &from, to_address: &to, recipient_pubkey: &key, text: &text, amount, height, block_time };
                        let encrypt = |plain: &[u8], pubkey: &[u8]| crate::wallet::tmsg_crypto::encrypt_message(plain, pubkey, None);
                        let prepared = prepare_message(&tcb, Some(&tcm), &keys, &chain, Some(&pool), &args, &encrypt).map_err(|e| e.message)?;
                        submit_message(&prepared, &tcb, &tcm, &mut pool, &chain, None, height, block_time, None).map(|s| s.chat_id).map_err(|e| e.message)
                    }));
                }
            }
        }
    });
    if let Some(chat_id) = sent {
        st.account = Some(c.from.clone());
        st.chat = Some(chat_id);
        st.composer.clear();
        st.compose = None;
    } else if closed || cancel {
        st.compose = None;
    }
}
