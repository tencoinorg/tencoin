// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::sync::Arc;

use eframe::egui::{self, RichText};

use super::host::lock;
use super::rpc::RpcClient;
use super::theme::Palette;
use super::units;
use super::wallet::{OpenWallet, WalletData};
use super::widgets::{error_text, group, muted, primary, Task};
use crate::consensus::address::Network;
use crate::consensus::tx::TxOut;
use crate::mempool::fee::fee_levels_per_kb;
use crate::node::daemon::RunningNode;
use crate::wallet::hd_db::wallet_utxos;
use crate::wallet::send::{create_multi_send_transaction, fee_for_size, preview_output, recommended_fee_rates, script_of, select_coins_for_outputs, Built, Payment, Rate, MAX_SEND_INPUTS};
use crate::wallet::tcb::Tcb;
use crate::wallet::tcs::TcsStore;
use super::send_lock::{collect, show as show_lock, Collected, LockSpec};

#[derive(Clone, Default)]
pub struct Recipient {
    /// "Use available balance" is on: the amount follows the fee and the transaction size.
    use_all: bool,
    pub address: String,
    pub amount: String,
    /// The Advance panel of this recipient (its own lock; locks of different recipients are never combined).
    pub lock: LockSpec,
}

struct Confirm {
    /// every secret of the transaction: (recipient, secret)
    shown: Vec<(usize, String)>,
    built: Built,
    hex: String,
    payments: Vec<(String, u64)>,
    /// The confirmation paragraph of each recipient that has a lock.
    locks: Vec<String>,
    /// `(output index, secret)` of the locks whose secret is to be saved after the send.
    secrets: Vec<(u64, String)>,
}

pub struct SendState {
    /// the spendable coins as `(address type, value)`, for the tip height and balance they were read at
    spendable: Option<((i64, u64), Vec<(String, u64)>)>,
    pub recipients: Vec<Recipient>,
    fixed: bool,
    preset: usize,
    custom_rate: String,
    /// The fee box: the computed fee in "Fee rate" mode, the person's own number in "Fixed fee" mode.
    fixed_fee: String,
    /// What the running or shown computation was made for.
    fee_key: Option<String>,
    fee_calc: Option<Task<Result<i128, String>>>,
    fee_error: Option<String>,
    normal_per_kb: i128,
    fee_task: Option<Task<Option<i128>>>,
    /// Chain height of the last `estimatefee` request: a new block means a new estimate.
    fee_height: Option<i64>,
    build: Option<Task<Result<Confirm, String>>>,
    confirm: Option<Confirm>,
    broadcast: Option<(Task<Result<String, String>>, Vec<(u64, String)>)>,
    message: Option<(bool, String)>,
}

impl Default for SendState {
    fn default() -> Self {
        Self {
            spendable: None,
            recipients: vec![Recipient::default()],
            fixed: false,
            preset: 1,
            custom_rate: String::new(),
            fixed_fee: String::new(),
            fee_key: None,
            fee_calc: None,
            fee_error: None,
            normal_per_kb: 5000,
            fee_task: None,
            fee_height: None,
            build: None,
            confirm: None,
            broadcast: None,
            message: None,
        }
    }
}

pub enum SendAction {
    None,
    Sent(String),
}

impl SendState {
    fn rates(&self) -> (Rate, Rate, Rate) {
        recommended_fee_rates(fee_levels_per_kb(self.normal_per_kb))
    }

    fn chosen_rate(&self) -> Result<Rate, String> {
        let (low, normal, high) = self.rates();
        match self.preset {
            0 => Ok(low),
            1 => Ok(normal),
            2 => Ok(high),
            _ => {
                let t = self.custom_rate.trim();
                let (w, f) = t.split_once('.').unwrap_or((t, ""));
                if t.is_empty() || !w.chars().all(|c| c.is_ascii_digit()) || !f.chars().all(|c| c.is_ascii_digit()) || f.len() > 6 {
                    return Err("Enter the fee rate in Teno per byte (for example 5 or 7.5).".to_owned());
                }
                let den = 10_i128.pow(u32::try_from(f.len()).unwrap_or(0));
                let num: i128 = format!("{w}{f}").parse().map_err(|_| "The fee rate is not a number.".to_owned())?;
                Rate::new(num, den).filter(Rate::is_positive).ok_or_else(|| "The fee rate must be positive.".to_owned())
            }
        }
    }
}

/// The payment outputs as far as they are filled in, for sizing only. A lock is sized by its kind, so it counts before its
/// details are complete. `None` while an amount is missing.
fn preview_outputs(recipients: &[Recipient], net: &Network) -> Option<Vec<TxOut>> {
    recipients
        .iter()
        .map(|r| {
            let value = units::parse_amount(&r.amount).filter(|a| *a > 0)?;
            let kind = r.lock.enabled.then(|| ["time", "hash", "dual", "refund", "full"][r.lock.kind.min(4)]);
            let destination = script_of(r.address.trim(), net);
            let refund = script_of(r.lock.refund_address.trim(), net);
            let mut out = preview_output(kind, destination.as_deref(), refund.as_deref());
            out.value = value;
            Some(out)
        })
        .collect()
}

/// "Fee rate" mode only: keeps the fee box equal to the fee of the transaction as it is now (the coin selection of the real send,
/// without signing).
fn update_fee(ctx: &egui::Context, st: &mut SendState, wallet: &OpenWallet, node: &Arc<RunningNode>, net: &Network, wd: &WalletData) {
    if st.fixed {
        return;
    }
    if let Some(result) = st.fee_calc.as_ref().and_then(Task::take) {
        st.fee_calc = None;
        match result {
            Ok(fee) => {
                st.fixed_fee = units::format_plain(fee);
                st.fee_error = None;
            }
            Err(e) => {
                st.fixed_fee.clear();
                st.fee_error = Some(e);
            }
        }
    }
    let (Ok(rate), Some(outputs)) = (st.chosen_rate(), preview_outputs(&st.recipients, net)) else {
        st.fixed_fee.clear();
        st.fee_key = None;
        st.fee_calc = None;
        st.fee_error = None;
        return;
    };
    let key = format!("{rate:?} {outputs:?} {} {} {}", wd.tip_height, wd.revision, units::suffix());
    if st.fee_calc.is_some() || st.fee_key.as_ref() == Some(&key) {
        return;
    }
    st.fee_key = Some(key);
    let (w, node) = (wallet.clone(), Arc::clone(node));
    st.fee_calc = Some(Task::spawn(ctx, move || -> Result<i128, String> {
        let tcb = Tcb::open(&w.tcb_path).map_err(|e| e.to_string())?;
        let (utxos, height, time) = {
            let st = lock(&node.state);
            let (h, t) = st.node().tip_context();
            (wallet_utxos(&tcb, st.node().chainstate())?, h, t)
        };
        select_coins_for_outputs(&utxos, &outputs, &rate, height, time, MAX_SEND_INPUTS).map(|s| s.fee).map_err(|e| e.message)
    }));
}

#[allow(clippy::too_many_arguments)]
fn start_build(ctx: &egui::Context, st: &mut SendState, wallet: &OpenWallet, node: &Arc<RunningNode>, net: &Network, tip: (i64, i64)) {
    st.message = None;
    let mut payments_in = Vec::new();
    let mut collected: Vec<Collected> = Vec::new();
    for (i, r) in st.recipients.iter().enumerate() {
        let address = r.address.trim().to_owned();
        if address.is_empty() {
            st.message = Some((false, format!("Recipient {}: enter the destination address.", i + 1)));
            return;
        }
        let Some(amount) = units::parse_amount(&r.amount).filter(|a| *a > 0) else {
            st.message = Some((false, format!("Recipient {}: enter an amount in {} (up to {} decimals).", i + 1, units::suffix(), units::decimals())));
            return;
        };
        let locked = match collect(&r.lock, &address, tip.0, tip.1, net) {
            Ok(c) => c,
            Err(e) => {
                st.message = Some((false, format!("Recipient {}: {e}", i + 1)));
                return;
            }
        };
        payments_in.push((address, amount));
        collected.push(locked);
    }
    let mut lock_texts = Vec::new();
    let mut secrets = Vec::new();
    let mut shown = Vec::new();
    for (i, c) in collected.iter().enumerate() {
        if !c.confirmation.is_empty() {
            let utc = st.recipients.get(i).is_none_or(|r| r.lock.utc);
            let text = if utc { c.confirmation.clone() } else { super::localtime::utc_to_local_in(&c.confirmation) };
            lock_texts.push(format!("Recipient {}:\n{text}", i + 1));
        }
        if let Some(secret) = &c.secret {
            shown.push((i + 1, secret.clone()));
        }
        if let (Some(secret), true) = (&c.secret, c.save_secret) {
            secrets.push((i as u64, secret.clone()));
        }
    }
    let (rate, fixed) = if st.fixed {
        match units::parse_amount(&st.fixed_fee).filter(|f| *f > 0) {
            Some(f) => (None, Some(i128::from(f))),
            None => {
                st.message = Some((false, format!("Enter the fixed fee in {}.", units::suffix())));
                return;
            }
        }
    } else {
        match st.chosen_rate() {
            Ok(r) => (Some(r), None),
            Err(e) => {
                st.message = Some((false, e));
                return;
            }
        }
    };
    let (w, node, net) = (wallet.clone(), Arc::clone(node), net.clone());
    st.build = Some(Task::spawn(ctx, move || -> Result<Confirm, String> {
        let keys = w.key_ring().ok_or_else(|| "This wallet cannot sign (watch-only).".to_owned())?;
        let tcb = Tcb::open(&w.tcb_path).map_err(|e| e.to_string())?;
        let (utxos, height, time_now) = {
            let st = lock(&node.state);
            let chain = st.node().chainstate();
            let (h, t) = st.node().tip_context();
            (wallet_utxos(&tcb, chain)?, h, t)
        };
        let payments: Vec<Payment> = payments_in
            .iter()
            .zip(collected.iter())
            .map(|((a, v), c)| Payment { address: a.clone(), amount: *v, timelock: c.time.clone(), hashlock: c.hash.clone(), refundlock: c.refund.clone() })
            .collect();
        let built = create_multi_send_transaction(&tcb, &keys, &utxos, &payments, height, time_now, rate, fixed, &net).map_err(|e| e.message)?;
        let hex = built.tx.serialize().iter().map(|b| format!("{b:02x}")).collect::<String>();
        Ok(Confirm { built, hex, payments: payments_in, locks: lock_texts, secrets, shown })
    }));
}

fn spendable(w: &OpenWallet, node: &Arc<RunningNode>) -> Vec<(String, u64)> {
    let chain = super::wallet::LockedChain(Arc::clone(node));
    let (height, time) = {
        let state = super::host::lock(&node.state);
        state.node().tip_context()
    };
    let coins = crate::wallet::tcb::Tcb::open(&w.tcb_path).ok().and_then(|t| crate::wallet::hd_db::wallet_utxos(&t, &chain).ok()).unwrap_or_default();
    coins
        .iter()
        .filter(|u| crate::wallet::send::is_utxo_spendable_now(u, height, time))
        .map(|u| (u.wallet_address.as_ref().map_or_else(|| "p2wpkh".to_owned(), |a| a.addr_type.clone()), u.prev.value))
        .collect()
}

/// Everything spendable minus the fee of the transaction that spends it all to this recipient, lock included.
fn sweep_amount(coins: &[(String, u64)], r: &Recipient, fixed_fee: Option<u64>, rate: Option<&Rate>) -> String {
    let total: u64 = coins.iter().map(|c| c.1).sum();
    let types: Vec<String> = coins.iter().map(|c| c.0.clone()).collect();
    let address = r.address.trim();
    let script_len = if address.starts_with("tc1") { if address.len() > 50 { 34 } else { 22 } } else { 25 };
    let kind = r.lock.enabled.then(|| ["time", "hash", "dual", "refund", "full"].get(r.lock.kind).copied()).flatten();
    let refund = [0_u8; 25];
    let output = crate::wallet::send::preview_output(kind, Some(&vec![0_u8; script_len]), Some(&refund));
    let size = crate::wallet::send::estimate_size_for_outputs(&types, &[output], &vec![0; types.len()], true, 25);
    let fee = fixed_fee.unwrap_or_else(|| rate.map_or(0, |x| fee_for_size(i128::try_from(size).unwrap_or(i128::MAX), x).max(0) as u64));
    units::format_plain(i128::from(total.saturating_sub(fee))).replace(',', "")
}

pub fn show(ui: &mut egui::Ui, p: &Palette, st: &mut SendState, wallet: Option<&OpenWallet>, wd: &WalletData, node: &Arc<RunningNode>, rpc: &RpcClient, net: &Network) -> SendAction {
    let ctx = ui.ctx().clone();
    let mut action = SendAction::None;
    let Some(w) = wallet else {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| ui.label(muted(p, "Open or create a wallet first (File \u{2192} Wallet).")));
        return action;
    };
    if st.fee_task.is_none() && st.fee_height != Some(wd.tip_height) {
        st.fee_height = Some(wd.tip_height);
        let r = rpc.clone();
        st.fee_task = Some(Task::spawn(&ctx, move || r.call("estimatefee").ok().and_then(|v| super::jv::get(&v, "feerate_per_kb").and_then(super::jv::int)).filter(|f| *f > 0).map(i128::from)));
    }
    if let Some(t) = &st.fee_task {
        if let Some(v) = t.take() {
            if let Some(per_kb) = v {
                st.normal_per_kb = per_kb;
            }
            st.fee_task = None;
        }
    }
    if let Some(t) = &st.build {
        if let Some(r) = t.take() {
            st.build = None;
            match r {
                Ok(c) => st.confirm = Some(c),
                Err(e) => st.message = Some((false, e)),
            }
        }
    }
    let mut finished = None;
    if let Some((t, meta)) = &st.broadcast {
        if let Some(r) = t.take() {
            finished = Some((r, meta.clone()));
        }
    }
    if let Some((r, meta)) = finished {
        st.broadcast = None;
        match r {
            Ok(txid) => {
                if !meta.is_empty() {
                    let _ = TcsStore::new(w.tcb_path.with_extension("tcs")).add_entry(&txid, &meta, None);
                }
                st.message = Some((true, format!("Transaction sent: {txid}")));
                st.recipients = vec![Recipient::default()];
                action = SendAction::Sent(txid);
            }
            Err(e) => st.message = Some((false, e)),
        }
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("Balance: {}", units::format_amount(i128::from(wd.available)))).size(16.0).family(super::theme::semibold()));
        if wd.locked > 0 {
            ui.label(muted(p, format!("   ({} locked)", units::format_amount(i128::from(wd.locked)))));
        }
    });
    if !w.can_sign() {
        ui.label(error_text(p, "This is a watch-only wallet: it cannot send."));
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        let mut remove = None;
        let count = st.recipients.len();
        // the amount of "Use available balance" is worked out again on every frame from the outputs and the fee as they are now
        if count == 1 && st.recipients.first().is_some_and(|r| r.use_all) {
            let key = (wd.tip_height, wd.available);
            if st.spendable.as_ref().is_none_or(|c| c.0 != key) {
                st.spendable = Some((key, spendable(w, node)));
            }
            let fixed = st.fixed.then(|| units::parse_amount(&st.fixed_fee).unwrap_or(0).max(0) as u64);
            let rate = st.chosen_rate().ok();
            if let (Some((_, coins)), Some(r)) = (&st.spendable, st.recipients.first_mut()) {
                r.amount = sweep_amount(coins, r, fixed, rate.as_ref());
            }
        }
        for (i, r) in st.recipients.iter_mut().enumerate() {
            group(ui, p, &format!("Recipient {}", i + 1), |ui| {
                egui::Grid::new(format!("rcpt{i}")).num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label("Pay To:");
                    ui.add(egui::TextEdit::singleline(&mut r.address).desired_width(520.0).hint_text("Destination address"));
                    ui.end_row();
                    ui.label(format!("Amount ({}):", units::suffix()));
                    ui.horizontal(|ui| {
                        if ui.add(egui::TextEdit::singleline(&mut r.amount).desired_width(200.0)).changed() {
                            r.use_all = false;
                        }
                        if ui.add(egui::Button::new("Use available balance").selected(r.use_all)).clicked() && count == 1 {
                            r.use_all = !r.use_all;
                        }
                        if count > 1 && ui.button("\u{2212}").on_hover_text("Remove this recipient").clicked() {
                            remove = Some(i);
                        }
                    });
                    ui.end_row();
                });
                show_lock(ui, p, &mut r.lock, wd.tip_height, wd.tip_time, &w.tcb_path, net, &format!("lock{i}"));
            });
        }
        if let Some(i) = remove {
            st.recipients.remove(i);
        }
        if st.recipients.len() < 50 && ui.button("Add recipient").clicked() {
            st.recipients.push(Recipient::default());
        }
        update_fee(&ctx, st, w, node, net, wd);
        group(ui, p, "Fee", |ui| {
            ui.horizontal(|ui| {
                if ui.radio_value(&mut st.fixed, false, "Fee rate").changed() {
                    st.fee_key = None;
                    st.fee_calc = None;
                }
                // chosen by hand: the computed fee is removed, the person types their own
                if ui.radio_value(&mut st.fixed, true, "Fixed fee").changed() {
                    st.fixed_fee.clear();
                    st.fee_calc = None;
                    st.fee_error = None;
                }
            });
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!st.fixed, |ui| {
                    egui::ComboBox::from_id_salt("preset").width(90.0).selected_text(["Low", "Normal", "High", "Custom"][st.preset]).show_ui(ui, |ui| {
                        for (i, n) in ["Low", "Normal", "High", "Custom"].iter().enumerate() {
                            ui.selectable_value(&mut st.preset, i, *n);
                        }
                    });
                });
                if !st.fixed && st.preset == 3 {
                    ui.add(egui::TextEdit::singleline(&mut st.custom_rate).hint_text("Teno/byte").desired_width(100.0));
                }
                let fee_box = ui.add(egui::TextEdit::singleline(&mut st.fixed_fee).hint_text("Fee").desired_width(160.0));
                ui.label(units::suffix());
                // clicking into the computed fee to change it makes it a fixed fee, starting from that number
                if !st.fixed && (fee_box.clicked() || fee_box.changed()) {
                    st.fixed = true;
                    st.fee_calc = None;
                    st.fee_error = None;
                }
            });
            if let Some(e) = &st.fee_error {
                ui.label(error_text(p, e));
            }
        });
        ui.add_space(6.0);
        let busy = st.build.is_some() || st.broadcast.is_some();
        ui.horizontal(|ui| {
            if ui.add_enabled(w.can_sign() && !busy, egui::Button::new(RichText::new("Send").family(super::theme::semibold()).color(egui::Color32::WHITE)).fill(p.accent).min_size(egui::vec2(120.0, 30.0))).clicked() {
                start_build(&ctx, st, w, node, net, (wd.tip_height, wd.tip_time));
            }
            if busy {
                ui.spinner();
            }
            if ui.button("Clear All").clicked() {
                st.recipients = vec![Recipient::default()];
                st.message = None;
            }
        });
        if let Some((ok, m)) = &st.message {
            ui.label(if *ok { RichText::new(m).color(p.ok) } else { error_text(p, m) });
        }
    });
    // the confirmation window
    let mut do_send = false;
    let mut cancel = false;
    if let Some(c) = &st.confirm {
        cancel |= super::widgets::OsWin::new("Confirm sending", [580.0, 340.0]).show(&ctx, |ui| {
            ui.label("Are you sure you want to send?");
            ui.add_space(6.0);
            for (a, v) in &c.payments {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(units::format_amount(i128::from(*v))).family(super::theme::semibold()));
                    ui.label("to");
                    ui.label(RichText::new(a).monospace());
                });
            }
            for (n, secret) in &c.shown {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("Secret (recipient {n}):")).family(super::theme::semibold()));
                    ui.add(egui::Label::new(RichText::new(super::widgets::display_text(secret)).monospace()).wrap());
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(secret.clone());
                    }
                });
            }
            if !c.locks.is_empty() {
                ui.separator();
                egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                    for text in &c.locks {
                        ui.label(RichText::new(text).size(12.5));
                        ui.add_space(6.0);
                    }
                });
            }
            ui.separator();
            ui.label(format!("Fee: {}", units::format_amount(c.built.selection.fee)));
            ui.label(format!("Inputs: {}", c.built.selection.utxos.len()));
            let total: i128 = c.payments.iter().map(|(_, v)| i128::from(*v)).sum::<i128>() + c.built.selection.fee;
            ui.label(RichText::new(format!("Total amount: {}", units::format_amount(total))).family(super::theme::semibold()));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if primary(ui, p, "Send").clicked() {
                    do_send = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
    }
    if cancel {
        st.confirm = None;
    }
    if do_send {
        if let Some(c) = st.confirm.take() {
            let r = rpc.clone();
            let hex = c.hex.clone();
            let meta = c.secrets.clone();
            st.broadcast = Some((Task::spawn(&ctx, move || r.call_words("sendrawtransaction", &[hex]).map(|v| super::jv::text(&v)).map_err(|e| e.message)), meta));
        }
    }
    action
}
