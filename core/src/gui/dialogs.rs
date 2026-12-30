// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use eframe::egui::{self, RichText};

use super::host::lock;
use super::theme::Palette;
use super::units;
use super::wallet::{scan_in_process, LockedChain, OpenWallet};
use super::widgets::{col, column_widths, table_header, table_row, Cell, address_book_button, copy_label, error_text, link, muted, primary, OsWin, Task};
use crate::consensus::address::Network;
use crate::node::config::{write_datadir_pointer, ConfigManager, Value};
use crate::node::daemon::RunningNode;
use crate::wallet::hd_db::wallet_utxos;
use crate::wallet::manager::{create_wallet, list_wallets, open_wallet};
use crate::wallet::tcb::Tcb;
use crate::wallet::tcs::TcsStore;
use crate::wallet::{message_signing, rescan, restore, utxo_view, wallet_admin};

pub struct DialogEnv<'a> {
    pub p: &'a Palette,
    pub data_dir: &'a std::path::Path,
    pub net: &'a Network,
    pub node: &'a Arc<RunningNode>,
    pub wallet: Option<&'a OpenWallet>,
    pub dark: bool,
    pub logo: Option<&'a egui::TextureHandle>,
}

pub enum DialogAction {
    None,
    WalletOpened(serde_json::Value),
    Toast(String),
    Settings { dark: bool, unit: String, note: String },
    RescanDone,
    /// The open wallet is about to be renamed or deleted: its files must be released.
    CloseWallet,
}

#[derive(Default)]
pub struct CreateState {
    name: String,
    pw: String,
    pw2: String,
    error: String,
    created: Option<(String, String, String)>,
}

#[derive(Default)]
pub struct OpenState {
    selected: Option<String>,
    pw: String,
    error: String,
    manage: Option<Manage>,
    note: String,
}

/// What the right-click menu of a wallet in "Open Wallet" started.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ManageKind {
    Password,
    Rename,
    Delete,
}

struct Manage {
    kind: ManageKind,
    name: String,
    old: String,
    new: String,
    again: String,
    error: String,
}

/// One line of the wallet list: a wallet icon, the name and whether it is the open one.
fn wallet_row(ui: &mut egui::Ui, p: &Palette, name: &str, selected: bool, is_open: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 42.0), egui::Sense::click());
    let fill = if selected { p.selection } else if resp.hovered() { p.hover_bg } else { p.card };
    ui.painter().rect(rect.shrink(1.0), egui::CornerRadius::same(6), fill, egui::Stroke::new(1.0_f32, if selected { p.accent } else { p.card_border }), egui::StrokeKind::Inside);
    let body = egui::Rect::from_center_size(egui::pos2(rect.left() + 26.0, rect.center().y), egui::vec2(24.0, 18.0));
    ui.painter().rect_filled(body, egui::CornerRadius::same(4), p.accent);
    let flap = egui::Rect::from_min_max(egui::pos2(body.center().x + 1.0, body.center().y - 3.5), egui::pos2(body.right() + 1.0, body.center().y + 3.5));
    ui.painter().rect_filled(flap, egui::CornerRadius::same(2), egui::Color32::WHITE);
    ui.painter().circle_filled(flap.center(), 1.6, p.accent);
    ui.painter().text(egui::pos2(rect.left() + 50.0, rect.center().y), egui::Align2::LEFT_CENTER, name, egui::FontId::new(14.5, super::theme::semibold()), p.text);
    if is_open {
        ui.painter().text(egui::pos2(rect.right() - 12.0, rect.center().y), egui::Align2::RIGHT_CENTER, "\u{25cf} open", egui::FontId::proportional(12.5), p.ok);
    }
    resp
}

/// "Browse..." next to a path box: the operating system's own file window.
fn browse_file(ui: &mut egui::Ui, path: &mut String, what: &str, extension: &str) {
    if ui.button("Browse\u{2026}").clicked() {
        if let Some(f) = rfd::FileDialog::new().set_title(what).add_filter(what, &[extension]).add_filter("All files", &["*"]).pick_file() {
            *path = f.display().to_string();
        }
    }
}

pub struct Job {
    task: Task<Result<serde_json::Value, String>>,
    progress: Arc<Mutex<String>>,
    cancel: Arc<AtomicBool>,
}

pub struct RestoreState {
    name: String,
    pw: String,
    mnemonic: String,
    gap: String,
    path: String,
    tcb_path: String,
    from_file: bool,
    error: String,
    job: Option<Job>,
    /// "Restore from private key": a wallet made from one key (WIF or 64 hex digits), not an HD wallet
    private_key: bool,
    key: String,
    key_type: &'static str,
    confirm: String,
    show_key: bool,
}

impl RestoreState {
    #[must_use]
    pub fn new(from_file: bool) -> Self {
        Self {
            name: String::new(),
            pw: String::new(),
            mnemonic: String::new(),
            gap: crate::wallet::restore::RESTORE_GAP_LIMIT.to_string(),
            path: String::new(),
            tcb_path: String::new(),
            from_file,
            error: String::new(),
            job: None,
            private_key: false,
            key: String::new(),
            key_type: "p2wpkh",
            confirm: String::new(),
            show_key: false,
        }
    }

    /// The dialog of File > Wallet > Restore Wallet > Restore from private key.
    #[must_use]
    pub fn private_key() -> Self {
        Self { private_key: true, ..Self::new(false) }
    }
}

const KEY_TYPES: [(&str, &str); 4] = [
    ("p2wpkh", "p2wpkh \u{2014} Native SegWit (tc1\u{2026})"),
    ("p2sh", "p2sh \u{2014} P2SH-SegWit (M\u{2026})"),
    ("p2pkh", "p2pkh \u{2014} Legacy (T\u{2026})"),
    ("p2pk", "p2pk \u{2014} Pay-to-Public-Key (pk(\u{2026}))"),
];

/// What the typed key is recognised as and the address it gives with the chosen type (so a wrong type is noticed before restoring).
fn key_preview(key: &str, addr_type: &str, net: &Network) -> Result<String, String> {
    let parsed = crate::wallet::privkey::parse_private_key(key.trim()).map_err(|e| e.to_string())?;
    let (address, _script, _pubkey) = crate::wallet::privkey::derive_address(&parsed, addr_type, net).map_err(|e| e.to_string())?;
    let kind = if parsed.source == "wif" { "WIF private key" } else { "Hex private key" };
    let public = if parsed.compressed { "compressed public key" } else { "uncompressed public key" };
    Ok(format!("{kind}, {public}\nAddress: {address}"))
}

#[derive(Default)]
pub struct ExportState {
    pw: String,
    error: String,
    mnemonic: Option<String>,
}

#[derive(Default)]
pub struct UtxoState {
    rows: Vec<utxo_view::UtxoRow>,
    loaded: bool,
    secret: String,
    selected: Option<usize>,
    message: String,
}

#[derive(Default)]
pub struct SignState {
    picker: Option<Vec<(String, String)>>,
    address: String,
    message: String,
    signature: String,
    error: String,
}

#[derive(Default)]
pub struct VerifyState {
    address: String,
    message: String,
    signature: String,
    result: Option<Result<bool, String>>,
}

const SETTINGS_TABS: [&str; 5] = ["Network", "RPC", "Data", "Display", "Advanced"];
const LOG_LEVELS: [&str; 5] = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"];

pub struct SettingsState {
    tab: usize,
    dark: bool,
    unit: usize,
    p2p_port: String,
    rpc_port: String,
    rpc_bind: String,
    max_connections: String,
    dns_seed: String,
    data_dir: String,
    prune: bool,
    prune_size: String,
    log_level: usize,
    max_mempool: String,
    expiry: String,
    /// `par`: threads that check signatures (0 = automatic, negative = cores left free).
    par: String,
    token_auth: bool,
    token: String,
    user: String,
    password: String,
    show_secrets: bool,
    error: String,
    old_dir: PathBuf,
}

/// An absolute path without the `\\?\` prefix of Windows' `canonicalize`.
fn plain_path(p: &std::path::Path) -> String {
    let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let text = abs.display().to_string();
    text.strip_prefix(r"\\?\").map_or(text.clone(), str::to_owned)
}

fn random_token_hex() -> String {
    let mut b = [0_u8; 24];
    if getrandom::getrandom(&mut b).is_err() {
        return String::new();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Validates the fields, writes them to the configuration of the data directory in use (and, when the data directory changes, to the
/// new one as well, plus the pointer file `tencoin-cli` follows) and says what the user has to do next.
fn apply_settings(st: &SettingsState) -> Result<String, String> {
    fn whole(name: &str, text: &str) -> Result<i64, String> {
        text.trim().parse::<i64>().map_err(|_| format!("{name} must be a whole number."))
    }
    let p2p = whole("The P2P port", &st.p2p_port)?;
    let rpc = whole("The RPC port", &st.rpc_port)?;
    let max_conn = whole("Max connections", &st.max_connections)?;
    let prune_mb = whole("The prune size", &st.prune_size)?;
    let mempool_mb = whole("The mempool size", &st.max_mempool)?;
    let expiry_h = whole("The transaction expiry", &st.expiry)?;
    let par = whole("The number of signature threads (par)", &st.par)?;
    let dir_text = st.data_dir.trim();
    if dir_text.is_empty() {
        return Err("The data directory cannot be empty.".to_owned());
    }
    if st.token_auth && st.token.trim().is_empty() {
        return Err("The RPC token cannot be empty (use Generate).".to_owned());
    }
    if !st.token_auth && st.password.trim().is_empty() {
        return Err("The RPC password cannot be empty.".to_owned());
    }
    let new_dir = PathBuf::from(dir_text);
    std::fs::create_dir_all(&new_dir).map_err(|e| format!("Cannot create {}: {e}", new_dir.display()))?;
    let new_abs = plain_path(&new_dir);
    let changed = new_abs != plain_path(&st.old_dir);
    let fill = |cfg: &mut ConfigManager| {
        cfg.set_value("p2p_port", Value::Int(p2p));
        cfg.set_value("rpc_port", Value::Int(rpc));
        cfg.set_value("rpc_bind", Value::Str(if st.rpc_bind.trim().is_empty() { "127.0.0.1".to_owned() } else { st.rpc_bind.trim().to_owned() }));
        cfg.set_value("max_connections", Value::Int(max_conn));
        cfg.set_value("dns_seed", Value::Str(st.dns_seed.trim().to_owned()));
        cfg.set_value("data_dir", Value::Str(new_abs.clone()));
        cfg.set_value("prune_enabled", Value::Bool(st.prune));
        cfg.set_value("prune_size_mb", Value::Int(prune_mb));
        cfg.set_value("log_level", Value::Str(LOG_LEVELS[st.log_level.min(LOG_LEVELS.len() - 1)].to_owned()));
        cfg.set_value("max_mempool_size_mb", Value::Int(mempool_mb));
        cfg.set_value("mempool_expiry_hours", Value::Int(expiry_h));
        cfg.set_value("par", Value::Int(par));
        cfg.set_value("rpc_auth_type", Value::Str(if st.token_auth { "token" } else { "userpass" }.to_owned()));
        cfg.set_value("rpc_token", Value::Str(st.token.trim().to_owned()));
        cfg.set_value("rpc_user", Value::Str(if st.user.trim().is_empty() { "tencoin".to_owned() } else { st.user.trim().to_owned() }));
        cfg.set_value("rpc_password", Value::Str(st.password.trim().to_owned()));
    };
    let mut cfg = ConfigManager::new(&st.old_dir).map_err(|e| format!("configuration: {e}"))?;
    fill(&mut cfg);
    let problems = cfg.validate();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    cfg.save().map_err(|e| format!("Cannot save the settings: {e}"))?;
    if changed {
        let mut other = ConfigManager::new(&new_dir).map_err(|e| format!("configuration of the new data directory: {e}"))?;
        fill(&mut other);
        other.save_in(&new_dir).map_err(|e| format!("Cannot save the settings in the new data directory: {e}"))?;
        // the directory the program starts from has to name the new one, else it would keep leading to the old one
        cfg.save_in(&st.old_dir).map_err(|e| format!("Cannot save the settings: {e}"))?;
        write_datadir_pointer(&new_dir).map_err(|e| format!("Cannot remember the new data directory: {e}"))?;
        Ok("Settings saved. The node will use the new data directory the next time it starts; restart Tencoin Core.".to_owned())
    } else {
        Ok("Settings saved. Restart Tencoin Core to apply port, network and RPC changes.".to_owned())
    }
}

#[derive(Default)]
pub struct BackupState {
    dir: String,
    message: String,
}

#[derive(Default)]
pub struct RescanState {
    job: Option<Job>,
    gap: String,
    result: Option<Result<String, String>>,
}

pub enum Dialog {
    Create(CreateState),
    Open(OpenState),
    Restore(RestoreState),
    Export(ExportState),
    Utxos(UtxoState),
    Secrets,
    Sign(SignState),
    Verify(VerifyState),
    Settings(SettingsState),
    Backup(BackupState),
    Rescan(RescanState),
    About,
    Info(String, String),
}

impl Dialog {
    #[must_use]
    pub fn settings(dark: bool, data_dir: &std::path::Path) -> Self {
        let cfg = ConfigManager::new(data_dir).ok();
        let int = |k: &str, d: i64| cfg.as_ref().map_or(d, |c| c.get_int(k, d)).to_string();
        let text = |k: &str, d: &str| cfg.as_ref().map_or_else(|| d.to_owned(), |c| c.get_str(k, d));
        let flag = |k: &str, d: bool| cfg.as_ref().map_or(d, |c| c.get_bool(k, d));
        let level = text("log_level", "INFO");
        Self::Settings(SettingsState {
            tab: 0,
            dark,
            unit: units::UNITS.iter().position(|u| u.0 == units::current_name()).unwrap_or(0),
            p2p_port: int("p2p_port", 10110),
            rpc_port: int("rpc_port", 10111),
            rpc_bind: text("rpc_bind", "127.0.0.1"),
            max_connections: int("max_connections", 8),
            dns_seed: text("dns_seed", ""),
            data_dir: text("data_dir", &data_dir.display().to_string()),
            prune: flag("prune_enabled", false),
            prune_size: int("prune_size_mb", 10000),
            log_level: LOG_LEVELS.iter().position(|l| l.eq_ignore_ascii_case(&level)).unwrap_or(1),
            max_mempool: int("max_mempool_size_mb", 300),
            expiry: int("mempool_expiry_hours", 72),
            par: int("par", 0),
            token_auth: text("rpc_auth_type", "token") == "token",
            token: text("rpc_token", ""),
            user: text("rpc_user", "tencoin"),
            password: text("rpc_password", ""),
            show_secrets: false,
            error: String::new(),
            old_dir: data_dir.to_path_buf(),
        })
    }
}

/// A dialog as its own operating-system window (see [`OsWin`]); `width` is the width of the content, the height follows the dialog.
fn window(_ctx: &egui::Context, title: &str, width: f32) -> OsWin {
    let height = match title {
        "Recovery phrase" => 340.0,
        "Create Wallet" => 380.0,
        "Open Wallet" => 330.0,
        "Export Mnemonic" => 340.0,
        "Settings" => 620.0,
        "Export backup file" => 360.0,
        "Rescan" => 300.0,
        t if t.starts_with("About") => 340.0,
        _ => 460.0,
    };
    OsWin::new(title, [width + 40.0, height]).min([(width * 0.8).max(360.0), 110.0])
}

fn job_status(ui: &mut egui::Ui, job: &Job) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(lock(&job.progress).clone());
    });
}

fn run_restore(ctx: &egui::Context, st: &RestoreState, env: &DialogEnv<'_>) -> Result<Job, String> {
    if st.private_key {
        let name = st.name.trim().to_owned();
        if name.is_empty() {
            return Err("Enter a name for the wallet.".to_owned());
        }
        if st.key.trim().is_empty() {
            return Err("Enter the private key.".to_owned());
        }
        key_preview(&st.key, st.key_type, env.net)?;
        if st.pw != st.confirm {
            return Err("The two passwords do not match.".to_owned());
        }
        if st.pw.chars().count() < 8 {
            return Err("The password must be at least 8 characters.".to_owned());
        }
        let (progress, cancel) = (Arc::new(Mutex::new("Starting\u{2026}".to_owned())), Arc::new(AtomicBool::new(false)));
        let (p2, c2, node, net, dir) = (Arc::clone(&progress), Arc::clone(&cancel), Arc::clone(env.node), env.net.clone(), env.data_dir.to_path_buf());
        let (pw, key, key_type) = (st.pw.clone(), st.key.trim().to_owned(), st.key_type);
        let task = Task::spawn(ctx, move || {
            let say = |t: &str| *lock(&p2) = t.to_owned();
            let cancelled = || c2.load(Ordering::SeqCst);
            let chain = LockedChain(Arc::clone(&node));
            crate::wallet::imported::restore_from_private_key(&dir, &net, &name, &pw, &key, key_type, Some(&chain), Some(&say), Some(&cancelled), None)
                .map(|x| x.wallet)
                .map_err(|e| e.to_string())
        });
        return Ok(Job { task, progress, cancel });
    }
    let gap: i64 = st.gap.trim().parse().map_err(|_| "The gap limit must be a whole number.".to_owned())?;
    let (progress, cancel) = (Arc::new(Mutex::new("Starting\u{2026}".to_owned())), Arc::new(AtomicBool::new(false)));
    let (p2, c2, node, net, dir) = (Arc::clone(&progress), Arc::clone(&cancel), Arc::clone(env.node), env.net.clone(), env.data_dir.to_path_buf());
    let (name, pw, mn, path, tcb, from_file) = (st.name.clone(), st.pw.clone(), st.mnemonic.clone(), st.path.clone(), st.tcb_path.clone(), st.from_file);
    let task = Task::spawn(ctx, move || {
        let say = |t: &str| *lock(&p2) = t.to_owned();
        let cancelled = || c2.load(Ordering::SeqCst);
        let n2 = Arc::clone(&node);
        let scan = move |xpub: &str, t: &str, account: u32, gap: u32| scan_in_process(&n2, xpub, t, account, gap);
        let chain = LockedChain(Arc::clone(&node));
        let r = if from_file {
            let tcb_source = (!tcb.trim().is_empty()).then(|| PathBuf::from(tcb.trim()));
            restore::restore_from_file(&dir, &net, std::path::Path::new(path.trim()), &pw, Some(&scan), &chain, tcb_source.as_deref(), gap, Some(&say), Some(&cancelled))
        } else {
            restore::restore_from_mnemonic(&dir, &net, &name, &pw, &mn, Some(&scan), &chain, gap, Some(&say), Some(&cancelled))
        };
        r.map(|x| x.wallet).map_err(|e| e.to_string())
    });
    Ok(Job { task, progress, cancel })
}

pub fn show(ctx: &egui::Context, dialog: &mut Option<Dialog>, env: &DialogEnv<'_>) -> DialogAction {
    let mut action = DialogAction::None;
    let mut close = false;
    let Some(d) = dialog.as_mut() else { return action };
    let p = env.p;
    match d {
        Dialog::Create(st) => {
            if let Some((name, mnemonic, pw)) = st.created.clone() {
                close |= window(ctx, "Recovery phrase", 560.0).show(ctx, |ui| {
                    ui.label(RichText::new(format!("Wallet \"{name}\" was created.")).family(super::theme::semibold()));
                    ui.label(error_text(p, "WRITE DOWN YOUR RECOVERY PHRASE NOW. It is the only way to get your coins back if this computer is lost."));
                    ui.add_space(6.0);
                    ui.label(RichText::new(&mnemonic).monospace().size(16.0));
                    ui.horizontal(|ui| {
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(mnemonic.clone());
                        }
                        if primary(ui, p, "I have written it down").clicked() {
                            match open_wallet(env.data_dir, &name, &pw) {
                                Ok(w) => action = DialogAction::WalletOpened(w),
                                Err(e) => action = DialogAction::Toast(e.to_string()),
                            }
                            close = true;
                        }
                    });
                });
            } else {
                close |= window(ctx, "Create Wallet", 420.0).show(ctx, |ui| {
                    egui::Grid::new("create").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                        ui.label("Wallet name:");
                        ui.text_edit_singleline(&mut st.name);
                        ui.end_row();
                        ui.label("Password:");
                        ui.add(egui::TextEdit::singleline(&mut st.pw).password(true));
                        ui.end_row();
                        ui.label("Repeat password:");
                        ui.add(egui::TextEdit::singleline(&mut st.pw2).password(true));
                        ui.end_row();
                    });
                    ui.label(muted(p, "At least 8 characters. The password encrypts the wallet file; there is no way to recover it."));
                    if !st.error.is_empty() {
                        ui.label(error_text(p, &st.error));
                    }
                    ui.horizontal(|ui| {
                        if primary(ui, p, "Create").clicked() {
                            if st.pw != st.pw2 {
                                st.error = "The two passwords are not identical.".to_owned();
                            } else {
                                match create_wallet(env.data_dir, &st.name, &st.pw, env.net) {
                                    Ok(w) => st.created = Some((w.name, w.mnemonic, st.pw.clone())),
                                    Err(e) => st.error = e.to_string(),
                                }
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            }
        }
        Dialog::Open(st) => {
            let wallets = list_wallets(env.data_dir).unwrap_or_default();
            if st.selected.as_ref().is_none_or(|n| !wallets.contains(n)) {
                st.selected = wallets.first().cloned();
            }
            close |= window(ctx, "Open Wallet", 460.0).show(ctx, |ui| {
                if let Some(m) = &mut st.manage {
                    let title = match m.kind {
                        ManageKind::Password => format!("Change the password of \"{}\"", m.name),
                        ManageKind::Rename => format!("Rename the wallet \"{}\"", m.name),
                        ManageKind::Delete => format!("Delete the wallet \"{}\"?", m.name),
                    };
                    ui.label(RichText::new(title).family(super::theme::semibold()).size(16.0));
                    ui.add_space(6.0);
                    let secret = |ui: &mut egui::Ui, label: &str, text: &mut String| {
                        ui.label(label);
                        ui.add(egui::TextEdit::singleline(text).password(true).desired_width(f32::INFINITY));
                    };
                    let required = wallet_admin::delete_confirmation_text(&m.name);
                    let (button, ready) = match m.kind {
                        ManageKind::Password => {
                            secret(ui, "Current password:", &mut m.old);
                            secret(ui, "New password:", &mut m.new);
                            secret(ui, "Repeat the new password:", &mut m.again);
                            ("Change password", !m.old.is_empty() && !m.new.is_empty())
                        }
                        ManageKind::Rename => {
                            ui.label("New name:");
                            ui.add(egui::TextEdit::singleline(&mut m.new).desired_width(f32::INFINITY));
                            ("Rename", !m.new.trim().is_empty() && m.new.trim() != m.name)
                        }
                        ManageKind::Delete => {
                            ui.label(error_text(p, "This permanently deletes the wallet and all of its files (.tcw .tcb .tcm .tcs .tch). Without a backup of the recovery phrase or private key, every coin in it is lost forever."));
                            ui.label(format!("To confirm, type exactly:  {required}"));
                            ui.add(egui::TextEdit::singleline(&mut m.new).desired_width(f32::INFINITY));
                            ("Delete Wallet", m.new.trim() == required)
                        }
                    };
                    if !m.error.is_empty() {
                        ui.label(error_text(p, &m.error));
                    }
                    let mut finished = None;
                    let mut cancel = false;
                    ui.horizontal(|ui| {
                        if ui.add_enabled(ready, egui::Button::new(button)).clicked() {
                            let done = match m.kind {
                                ManageKind::Password if m.new != m.again => Err("The new password and its repetition are not the same.".to_owned()),
                                ManageKind::Password => wallet_admin::change_password(env.data_dir, &m.name, &m.old, &m.new).map(|()| "The password was changed.".to_owned()).map_err(|e| e.to_string()),
                                ManageKind::Rename => wallet_admin::rename_wallet(env.data_dir, &m.name, m.new.trim()).map(|n| format!("The wallet is now called \"{n}\".")).map_err(|e| e.to_string()),
                                ManageKind::Delete => wallet_admin::delete_wallet(env.data_dir, &m.name).map(|_| format!("The wallet \"{}\" was deleted.", m.name)).map_err(|e| e.to_string()),
                            };
                            match done {
                                Ok(text) => finished = Some(text),
                                Err(e) => m.error = e,
                            }
                        }
                        cancel = ui.button("Cancel").clicked();
                    });
                    if let Some(text) = finished {
                        st.note = text;
                        st.manage = None;
                    } else if cancel {
                        st.manage = None;
                    }
                    return;
                }
                if wallets.is_empty() {
                    ui.label(muted(p, "There are no wallets yet. Use File \u{2192} Wallet \u{2192} Create."));
                } else {
                    ui.label(muted(p, "Right-click a wallet to rename it, change its password or delete it."));
                }
                let mut open_now = false;
                egui::ScrollArea::vertical().id_salt("walletlist").max_height(230.0).show(ui, |ui| {
                    for w in &wallets {
                        let is_open = env.wallet.is_some_and(|o| &o.name == w);
                        let r = wallet_row(ui, p, w, st.selected.as_ref() == Some(w), is_open);
                        if r.clicked() || r.secondary_clicked() {
                            st.selected = Some(w.clone());
                        }
                        open_now |= r.double_clicked() && !st.pw.is_empty();
                        r.context_menu(|ui| {
                            for (kind, label) in [(ManageKind::Password, "Change Password"), (ManageKind::Rename, "Rename Wallet"), (ManageKind::Delete, "Delete Wallet")] {
                                if ui.button(label).clicked() {
                                    let new = if kind == ManageKind::Rename { w.clone() } else { String::new() };
                                    st.manage = Some(Manage { kind, name: w.clone(), old: String::new(), new, again: String::new(), error: String::new() });
                                    st.note.clear();
                                    if is_open && kind != ManageKind::Password {
                                        action = DialogAction::CloseWallet;
                                    }
                                    ui.close_menu();
                                }
                            }
                        });
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Password:");
                    let r = ui.add(egui::TextEdit::singleline(&mut st.pw).password(true).desired_width(f32::INFINITY));
                    open_now |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                });
                if !st.note.is_empty() {
                    ui.label(RichText::new(&st.note).color(p.ok));
                }
                if !st.error.is_empty() {
                    ui.label(error_text(p, &st.error));
                }
                ui.horizontal(|ui| {
                    open_now |= primary(ui, p, "Open").clicked();
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
                if open_now {
                    st.error.clear();
                    if let Some(n) = &st.selected {
                        match open_wallet(env.data_dir, n, &st.pw) {
                            Ok(w) => {
                                action = DialogAction::WalletOpened(w);
                                close = true;
                            }
                            Err(e) => st.error = e.to_string(),
                        }
                    }
                }
            });
        }
        Dialog::Restore(st) => {
            if let Some(job) = &st.job {
                if let Some(r) = job.task.take() {
                    st.job = None;
                    match r {
                        Ok(w) => {
                            action = DialogAction::WalletOpened(w);
                            close = true;
                        }
                        Err(e) => st.error = e,
                    }
                }
            }
            let title = if st.private_key {
                "Restore Wallet from Private Key"
            } else if st.from_file {
                "Restore from file"
            } else {
                "Restore from Recovery Phrase"
            };
            close |= window(ctx, title, 580.0).show(ctx, |ui| {
                if st.private_key {
                    ui.label(muted(
                        p,
                        "Enter a private key (WIF, or 64 hex digits) and choose the wallet type. A wallet made from a single key is not an HD wallet: it has this one address only, and whatever is left over by a payment returns to that same address.",
                    ));
                    ui.add_space(4.0);
                    egui::Grid::new("restore-key").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                        ui.label("Wallet name:");
                        ui.add(egui::TextEdit::singleline(&mut st.name).desired_width(340.0).hint_text("e.g. MyWallet"));
                        ui.end_row();
                        ui.label("Private key:");
                        let show = st.show_key;
                        ui.add(egui::TextEdit::singleline(&mut st.key).password(!show).desired_width(340.0).hint_text("WIF or 64 hex digits"));
                        ui.end_row();
                        ui.label("");
                        ui.checkbox(&mut st.show_key, "Show the key");
                        ui.end_row();
                        ui.label("Wallet type:");
                        egui::ComboBox::from_id_salt("restore-key-type")
                            .width(340.0)
                            .selected_text(KEY_TYPES.iter().find(|(t, _)| *t == st.key_type).map_or("", |(_, label)| *label))
                            .show_ui(ui, |ui| {
                                for (t, label) in KEY_TYPES {
                                    ui.selectable_value(&mut st.key_type, t, label);
                                }
                            });
                        ui.end_row();
                        ui.label("New password:");
                        ui.add(egui::TextEdit::singleline(&mut st.pw).password(true).desired_width(340.0));
                        ui.end_row();
                        ui.label("Confirm password:");
                        ui.add(egui::TextEdit::singleline(&mut st.confirm).password(true).desired_width(340.0));
                        ui.end_row();
                    });
                    if !st.key.trim().is_empty() {
                        match key_preview(&st.key, st.key_type, env.net) {
                            Ok(text) => {
                                ui.label(text);
                            }
                            Err(e) => {
                                ui.label(error_text(p, e));
                            }
                        }
                    }
                    if !st.error.is_empty() {
                        ui.label(error_text(p, &st.error));
                    }
                    if let Some(job) = &st.job {
                        job_status(ui, job);
                        if ui.button("Cancel").clicked() {
                            job.cancel.store(true, Ordering::SeqCst);
                        }
                    } else {
                        ui.horizontal(|ui| {
                            if primary(ui, p, "Restore").clicked() {
                                st.error.clear();
                                match run_restore(ctx, st, env) {
                                    Ok(j) => st.job = Some(j),
                                    Err(e) => st.error = e,
                                }
                            }
                            if ui.button("Close").clicked() {
                                close = true;
                            }
                        });
                    }
                    return;
                }
                egui::Grid::new("restore").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    if st.from_file {
                        ui.label("Wallet file (.tcw):");
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut st.path).desired_width(300.0).hint_text("C:\\path\\to\\wallet.tcw"));
                            browse_file(ui, &mut st.path, "Tencoin wallet file", "tcw");
                        });
                        ui.end_row();
                        ui.label("Metadata (.tcb), optional:");
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut st.tcb_path).desired_width(300.0).hint_text("Leave empty to rebuild it automatically"));
                            browse_file(ui, &mut st.tcb_path, "Wallet address file", "tcb");
                        });
                        ui.end_row();
                    } else {
                        ui.label("New wallet name:");
                        ui.add(egui::TextEdit::singleline(&mut st.name).desired_width(340.0));
                        ui.end_row();
                        ui.label("Recovery phrase:");
                        ui.add(egui::TextEdit::multiline(&mut st.mnemonic).desired_width(340.0).desired_rows(3));
                        ui.end_row();
                    }
                    ui.label("Password:");
                    ui.add(egui::TextEdit::singleline(&mut st.pw).password(true).desired_width(340.0));
                    ui.end_row();
                    ui.label("Gap limit:");
                    ui.add(egui::TextEdit::singleline(&mut st.gap).desired_width(80.0));
                    ui.end_row();
                });
                if !st.error.is_empty() {
                    ui.label(error_text(p, &st.error));
                }
                if let Some(job) = &st.job {
                    job_status(ui, job);
                    if ui.button("Cancel").clicked() {
                        job.cancel.store(true, Ordering::SeqCst);
                    }
                } else {
                    ui.horizontal(|ui| {
                        if primary(ui, p, "Restore").clicked() {
                            st.error.clear();
                            match run_restore(ctx, st, env) {
                                Ok(j) => st.job = Some(j),
                                Err(e) => st.error = e,
                            }
                        }
                        if ui.button("Close").clicked() {
                            close = true;
                        }
                    });
                }
            });
        }
        Dialog::Export(st) => {
            close |= window(ctx, "Export Mnemonic", 480.0).show(ctx, |ui| {
                if let Some(m) = &st.mnemonic {
                    ui.label(error_text(p, "Anyone who sees these words can take your coins. Do not share or photograph them."));
                    ui.label(RichText::new(m).monospace().size(16.0));
                    ui.horizontal(|ui| {
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(m.clone());
                        }
                        if ui.button("Close").clicked() {
                            close = true;
                        }
                    });
                } else if let Some(w) = env.wallet {
                    ui.label("Enter the wallet password to show the recovery phrase.");
                    ui.add(egui::TextEdit::singleline(&mut st.pw).password(true));
                    if !st.error.is_empty() {
                        ui.label(error_text(p, &st.error));
                    }
                    ui.horizontal(|ui| {
                        if primary(ui, p, "Show").clicked() {
                            match open_wallet(env.data_dir, &w.name, &st.pw) {
                                Ok(v) => match v.get("mnemonic").and_then(|m| m.as_str()) {
                                    Some(m) if !m.is_empty() => st.mnemonic = Some(m.to_owned()),
                                    _ => st.error = "This wallet has no recovery phrase.".to_owned(),
                                },
                                Err(e) => st.error = e.to_string(),
                            }
                            st.pw.clear();
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                } else {
                    ui.label("Open a wallet first.");
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                }
            });
        }
        Dialog::Utxos(st) => {
            if let (false, Some(w)) = (st.loaded, env.wallet) {
                st.loaded = true;
                if let Ok(tcb) = Tcb::open(&w.tcb_path) {
                    let guard = lock(&env.node.state);
                    let chain = guard.node().chainstate();
                    let (h, t) = guard.node().tip_context();
                    if let Ok(u) = wallet_utxos(&tcb, chain) {
                        st.rows = utxo_view::build_rows(&u, h, t);
                    }
                }
            }
            let open = !OsWin::new("UTXOs", [900.0, 460.0]).show(ctx, |ui| {
                if env.wallet.is_none() {
                    ui.label("Open a wallet first.");
                    return;
                }
                let (a, l, immature) = utxo_view::totals(&st.rows);
                let amount = |v: u64| units::format_amount(i128::from(v));
                ui.label(format!("Spendable: {}   Locked: {}   Immature: {}   Total: {}", amount(a), amount(l), amount(immature), amount(a.saturating_add(l).saturating_add(immature))));
                if ui.button("Refresh").clicked() {
                    st.loaded = false;
                }
                egui::ScrollArea::both().auto_shrink([false, false]).max_height(300.0).show(ui, |ui| {
                    egui::Grid::new("utxos").striped(true).num_columns(7).spacing([16.0, 6.0]).show(ui, |ui| {
                        for h in ["Amount", "Type", "Status", "Details", "Address", "Conf.", ""] {
                            ui.label(RichText::new(h).family(super::theme::semibold()));
                        }
                        ui.end_row();
                        for (i, r) in st.rows.iter().enumerate() {
                            ui.label(RichText::new(units::format_amount(i128::from(r.value))).monospace());
                            ui.label(r.kind_label);
                            ui.label(&r.status_text);
                            ui.label(&r.detail);
                            copy_label(ui, &super::widgets::short(&r.address, 10), true);
                            ui.label(r.confirmations.to_string());
                            if r.needs_secret && ui.button("Spend").clicked() {
                                st.selected = Some(i);
                                st.secret.clear();
                                st.message.clear();
                            }
                            ui.end_row();
                        }
                    });
                });
                if let (Some(i), Some(w)) = (st.selected, env.wallet) {
                    if let Some(row) = st.rows.get(i) {
                        ui.separator();
                        ui.label(format!("Enter the secret for {}:{}", super::widgets::short(&row.txid, 8), row.vout));
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut st.secret).password(true));
                            if primary(ui, p, "Save secret").clicked() {
                                st.message = match Tcb::open(&w.tcb_path).map_err(|e| e.to_string()).and_then(|t| utxo_view::enter_secret(&t, &row.utxo, &st.secret)) {
                                    Ok(_) => {
                                        st.loaded = false;
                                        st.secret.clear();
                                        st.selected = None;
                                        action = DialogAction::RescanDone;
                                        "Secret saved: the coin can be spent now.".to_owned()
                                    }
                                    Err(e) => e,
                                };
                            }
                        });
                    }
                }
                if !st.message.is_empty() {
                    ui.label(&st.message);
                }
            });
            if !open {
                close = true;
            }
        }
        Dialog::Secrets => {
            let open = !OsWin::new("My Secrets", [860.0, 380.0]).show(ctx, |ui| {
                let Some(w) = env.wallet else {
                    ui.label("Open a wallet first.");
                    return;
                };
                let store = TcsStore::new(w.tcb_path.with_extension("tcs"));
                match store.list_entries() {
                    Ok(rows) if !rows.is_empty() => {
                        ui.label(muted(p, "Right-click a row to copy or delete."));
                        let cols = [col("Transaction", 190.0), col("Output", 60.0), col("Secret", 0.0), col("Saved", 178.0)];
                        let widths = column_widths(ui.available_width() - 12.0, &cols);
                        ui.spacing_mut().item_spacing.y = 0.0;
                        table_header(ui, p, &cols, &widths, None);
                        for (i, r) in rows.iter().enumerate() {
                            let cells = [Cell::new(r.txid.clone()).mono(), Cell::new(r.vout.to_string()), Cell::new(super::widgets::display_text(&r.secret)), Cell::new(super::localtime::local_text(r.created_at))];
                            table_row(ui, p, &cols, &widths, i, false, 30.0, &cells).context_menu(|ui| {
                                for (label, text) in [("Copy Secret", r.secret.clone()), ("Copy TXID", r.txid.clone()), ("Copy Output (TXID:n)", format!("{}:{}", r.txid, r.vout))] {
                                    if ui.button(label).clicked() {
                                        ui.ctx().copy_text(text);
                                        ui.close_menu();
                                    }
                                }
                                ui.menu_button("Delete Secret", |ui| {
                                    if ui.button("Delete permanently (the coin may become unspendable)").clicked() {
                                        let _ = store.remove_secret(&r.txid, r.vout);
                                        ui.close_menu();
                                    }
                                });
                            });
                        }
                    }
                    Ok(_) => {
                        ui.label(muted(p, "No saved secrets."));
                    }
                    Err(e) => {
                        ui.label(error_text(p, e.to_string()));
                    }
                }
            });
            if !open {
                close = true;
            }
        }
        Dialog::Sign(st) => {
            let open = !OsWin::new("Sign Message", [620.0, 420.0]).show(ctx, |ui| {
                ui.label("You can sign messages with your addresses to prove you own them.");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut st.address).hint_text("Address to sign with (Legacy, starts with T)").desired_width(ui.available_width() - 40.0));
                    if address_book_button(ui).clicked() {
                        st.error.clear();
                        if st.picker.take().is_none() {
                            match env.wallet.map(|w| Tcb::open(&w.tcb_path).and_then(|t| t.list_addresses(Some("p2pkh"), None))) {
                                None => st.error = "Open a wallet first.".to_owned(),
                                Some(Err(e)) => st.error = e.to_string(),
                                Some(Ok(rows)) => {
                                    let rows: Vec<(String, String)> = rows.into_iter().filter(|r| r.chain == 2 || (r.chain == 0 && !r.label.trim().is_empty())).map(|r| (r.label, r.address)).collect();
                                    if rows.is_empty() {
                                        st.error = "This wallet has no labelled Legacy (P2PKH) address yet. In the Receive tab, enter a Label, choose the type \"Base58 (Legacy)\" and create a new receiving address.".to_owned();
                                    } else {
                                        st.picker = Some(rows);
                                    }
                                }
                            }
                        }
                    }
                });
                let mut chosen = None;
                if let Some(rows) = &st.picker {
                    ui.group(|ui| {
                        ui.label(muted(p, "Choose an address:"));
                        egui::ScrollArea::vertical().id_salt("picker").max_height(130.0).show(ui, |ui| {
                            for (label, address) in rows {
                                let text = if label.trim().is_empty() { address.clone() } else { format!("{address}    {label}") };
                                if ui.selectable_label(st.address == *address, RichText::new(text).monospace()).clicked() {
                                    chosen = Some(address.clone());
                                }
                            }
                        });
                    });
                }
                if let Some(a) = chosen {
                    st.address = a;
                    st.picker = None;
                    st.signature.clear();
                }
                ui.add(egui::TextEdit::multiline(&mut st.message).hint_text("Message to sign").desired_width(f32::INFINITY).desired_rows(4));
                if primary(ui, p, "Sign Message").clicked() {
                    st.error.clear();
                    st.signature.clear();
                    match env.wallet.and_then(|w| w.key_ring().map(|k| (w, k))) {
                        Some((w, keys)) => match Tcb::open(&w.tcb_path).map_err(|e| e.to_string()).and_then(|t| message_signing::sign_message_with_keys(&t, &keys, st.address.trim(), &st.message, env.net).map_err(|e| e.0)) {
                            Ok(s) => st.signature = s,
                            Err(e) => st.error = e,
                        },
                        None => st.error = "Open a wallet that holds private keys first (a watch-only wallet cannot sign).".to_owned(),
                    }
                }
                if !st.error.is_empty() {
                    ui.label(error_text(p, &st.error));
                }
                if !st.signature.is_empty() {
                    ui.label(muted(p, "Signature"));
                    copy_label(ui, &st.signature, true);
                    if ui.button("Copy signature").clicked() {
                        ui.ctx().copy_text(st.signature.clone());
                    }
                }
            });
            if !open {
                close = true;
            }
        }
        Dialog::Verify(st) => {
            let open = !OsWin::new("Verify Message", [620.0, 440.0]).show(ctx, |ui| {
                ui.label("Enter the signing address, message and signature to verify.");
                ui.add(egui::TextEdit::singleline(&mut st.address).hint_text("Address").desired_width(f32::INFINITY));
                ui.add(egui::TextEdit::multiline(&mut st.message).hint_text("Message").desired_width(f32::INFINITY).desired_rows(4));
                ui.add(egui::TextEdit::singleline(&mut st.signature).hint_text("Signature").desired_width(f32::INFINITY));
                if primary(ui, p, "Verify Message").clicked() {
                    st.result = Some(message_signing::verify_message(st.address.trim(), &st.message, st.signature.trim(), env.net).map_err(|e| e.0));
                }
                match &st.result {
                    Some(Ok(true)) => {
                        ui.label(RichText::new("Message verified.").color(p.ok));
                    }
                    Some(Ok(false)) => {
                        ui.label(error_text(p, "Message verification failed."));
                    }
                    Some(Err(e)) => {
                        ui.label(error_text(p, e));
                    }
                    None => {}
                }
            });
            if !open {
                close = true;
            }
        }
        Dialog::Settings(st) => {
            close |= window(ctx, "Settings", 500.0).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for (i, name) in SETTINGS_TABS.iter().enumerate() {
                        ui.selectable_value(&mut st.tab, i, *name);
                    }
                });
                ui.separator();
                let field = |ui: &mut egui::Ui, text: &mut String, width: f32| {
                    ui.add(egui::TextEdit::singleline(text).desired_width(width));
                };
                match st.tab {
                    0 => {
                        egui::Grid::new("settings_network").num_columns(2).spacing([14.0, 10.0]).show(ui, |ui| {
                            ui.label("P2P port");
                            field(ui, &mut st.p2p_port, 110.0);
                            ui.end_row();
                            ui.label("Max connections");
                            field(ui, &mut st.max_connections, 110.0);
                            ui.end_row();
                            ui.label("DNS seed");
                            field(ui, &mut st.dns_seed, 260.0);
                            ui.end_row();
                        });
                        ui.add_space(6.0);
                        ui.label(muted(p, "The P2P port is where other nodes connect to you; the DNS seed is asked for peers when none is known."));
                    }
                    1 => {
                        egui::Grid::new("settings_rpc").num_columns(2).spacing([14.0, 10.0]).show(ui, |ui| {
                            ui.label("RPC port");
                            field(ui, &mut st.rpc_port, 110.0);
                            ui.end_row();
                            ui.label("RPC bind address");
                            field(ui, &mut st.rpc_bind, 180.0);
                            ui.end_row();
                            ui.label("Authentication");
                            ui.horizontal(|ui| {
                                ui.selectable_value(&mut st.token_auth, true, "Token");
                                ui.selectable_value(&mut st.token_auth, false, "User and password");
                            });
                            ui.end_row();
                            if st.token_auth {
                                ui.label("RPC token");
                                ui.horizontal(|ui| {
                                    ui.add(egui::TextEdit::singleline(&mut st.token).password(!st.show_secrets).desired_width(230.0));
                                    if ui.button("Generate").clicked() {
                                        st.token = random_token_hex();
                                    }
                                });
                                ui.end_row();
                            } else {
                                ui.label("RPC user");
                                field(ui, &mut st.user, 180.0);
                                ui.end_row();
                                ui.label("RPC password");
                                ui.add(egui::TextEdit::singleline(&mut st.password).password(!st.show_secrets).desired_width(230.0));
                                ui.end_row();
                            }
                        });
                        ui.checkbox(&mut st.show_secrets, "Show the secret");
                        ui.add_space(4.0);
                        ui.label(muted(p, "tencoin-cli and other programs need these values (they read them from auth.json). This window always uses the live ones of the node it runs."));
                    }
                    2 => {
                        ui.label("Data directory");
                        ui.add(egui::TextEdit::singleline(&mut st.data_dir).desired_width(f32::INFINITY));
                        ui.horizontal(|ui| {
                            if ui.button("Use default").clicked() {
                                st.data_dir = crate::node::config::default_data_dir().display().to_string();
                            }
                        });
                        ui.add_space(6.0);
                        ui.checkbox(&mut st.prune, "Prune old blocks");
                        ui.horizontal(|ui| {
                            ui.label("Prune target (MB)");
                            field(ui, &mut st.prune_size, 90.0);
                        });
                        ui.add_space(6.0);
                        ui.label(muted(p, "A new data directory is used from the next start."));
                    }
                    3 => {
                        ui.checkbox(&mut st.dark, "Dark mode");
                        ui.horizontal(|ui| {
                            ui.label("Unit to show amounts in:");
                            egui::ComboBox::from_id_salt("unit").selected_text(units::UNITS[st.unit].0).show_ui(ui, |ui| {
                                for (i, u) in units::UNITS.iter().enumerate() {
                                    ui.selectable_value(&mut st.unit, i, u.0);
                                }
                            });
                        });
                        ui.add_space(6.0);
                        ui.label(muted(p, "The node itself always works in Teno; this only changes how amounts are shown and typed."));
                    }
                    _ => {
                        egui::Grid::new("settings_adv").num_columns(2).spacing([14.0, 10.0]).show(ui, |ui| {
                            ui.label("Log level");
                            egui::ComboBox::from_id_salt("loglevel").selected_text(LOG_LEVELS[st.log_level.min(LOG_LEVELS.len() - 1)]).show_ui(ui, |ui| {
                                for (i, l) in LOG_LEVELS.iter().enumerate() {
                                    ui.selectable_value(&mut st.log_level, i, *l);
                                }
                            });
                            ui.end_row();
                            ui.label("Max mempool size (MB)");
                            field(ui, &mut st.max_mempool, 90.0);
                            ui.end_row();
                            ui.label("Transaction expiry (hours)");
                            field(ui, &mut st.expiry, 90.0);
                            ui.end_row();
                            ui.label("Signature threads (par)");
                            field(ui, &mut st.par, 90.0);
                            ui.end_row();
                        });
                        ui.add_space(4.0);
                        ui.label(muted(p, "par: 0 = one thread per core (automatic), N = N threads, -N = leave N cores free, 1 = no parallel checking. Applies at the next start."));
                    }
                }
                if !st.error.is_empty() {
                    ui.add_space(6.0);
                    ui.label(error_text(p, st.error.clone()));
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if primary(ui, p, "OK").clicked() {
                        match apply_settings(st) {
                            Ok(note) => {
                                action = DialogAction::Settings { dark: st.dark, unit: units::UNITS[st.unit].0.to_owned(), note };
                                close = true;
                            }
                            Err(e) => st.error = e,
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        }
        Dialog::Backup(st) => {
            close |= window(ctx, "Export backup file", 520.0).show(ctx, |ui| {
                let Some(w) = env.wallet else {
                    ui.label("Open a wallet first.");
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                    return;
                };
                ui.label("Folder to copy the wallet files (.tcw .tcb .tch .tcm .tcs) into:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut st.dir).desired_width(390.0).hint_text("C:\\Backups"));
                    if ui.button("Browse\u{2026}").clicked() {
                        if let Some(d) = rfd::FileDialog::new().set_title("Export backup file").pick_folder() {
                            st.dir = d.display().to_string();
                        }
                    }
                });
                if !st.message.is_empty() {
                    ui.label(&st.message);
                }
                ui.horizontal(|ui| {
                    if primary(ui, p, "Export").clicked() {
                        let dir = PathBuf::from(st.dir.trim());
                        st.message = match std::fs::create_dir_all(&dir).map_err(|e| e.to_string()).and_then(|()| {
                            let mut n = 0;
                            for ext in ["tcw", "tcb", "tch", "tcm", "tcs"] {
                                let src = w.tcb_path.with_extension(ext);
                                if src.is_file() {
                                    std::fs::copy(&src, dir.join(src.file_name().unwrap_or_default())).map_err(|e| e.to_string())?;
                                    n += 1;
                                }
                            }
                            Ok(n)
                        }) {
                            Ok(n) => format!("{n} files copied to {}", dir.display()),
                            Err(e) => e,
                        };
                    }
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                });
            });
        }
        Dialog::Rescan(st) => {
            if let Some(job) = &st.job {
                if let Some(r) = job.task.take() {
                    st.job = None;
                    st.result = Some(r.map(|v| v.as_str().unwrap_or("").to_owned()));
                    action = DialogAction::RescanDone;
                }
            }
            close |= window(ctx, "Rescan", 480.0).show(ctx, |ui| {
                let Some(w) = env.wallet else {
                    ui.label("Open a wallet first.");
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                    return;
                };
                if st.gap.is_empty() {
                    st.gap = crate::wallet::restore::RESTORE_GAP_LIMIT.to_string();
                }
                ui.label("Look for coins and used addresses of this wallet on the chain again.");
                ui.horizontal(|ui| {
                    ui.label("Gap limit:");
                    ui.add(egui::TextEdit::singleline(&mut st.gap).desired_width(70.0));
                });
                if let Some(job) = &st.job {
                    job_status(ui, job);
                    if ui.button("Cancel").clicked() {
                        job.cancel.store(true, Ordering::SeqCst);
                    }
                } else {
                    match &st.result {
                        Some(Ok(t)) => {
                            ui.label(RichText::new(t).color(p.ok));
                        }
                        Some(Err(e)) => {
                            ui.label(error_text(p, e));
                        }
                        None => {}
                    }
                    ui.horizontal(|ui| {
                        if primary(ui, p, "Start").clicked() {
                            let gap: i64 = st.gap.trim().parse().unwrap_or(i64::from(crate::wallet::restore::RESTORE_GAP_LIMIT));
                            let (progress, cancel) = (Arc::new(Mutex::new("Starting\u{2026}".to_owned())), Arc::new(AtomicBool::new(false)));
                            let (p2, c2, node, net, tcb) = (Arc::clone(&progress), Arc::clone(&cancel), Arc::clone(env.node), env.net.clone(), w.tcb_path.clone());
                            let task = Task::spawn(ctx, move || {
                                let say = |t: &str| *lock(&p2) = t.to_owned();
                                let cancelled = || c2.load(Ordering::SeqCst);
                                let n2 = Arc::clone(&node);
                                let scan = move |xpub: &str, t: &str, account: u32, gap: u32| scan_in_process(&n2, xpub, t, account, gap);
                                let chain = LockedChain(node);
                                rescan::rescan_wallet(&tcb, &net, Some(&scan), &chain, gap, Some(&say), Some(&cancelled))
                                    .map(|r| serde_json::Value::String(format!("{} new addresses, {} marked used; {} UTXOs ({} new, {}).", r.new_addresses, r.marked_used, r.utxo_count, r.new_utxo_count, units::format_amount(i128::from(r.new_utxo_value)))))
                                    .map_err(|e| e.to_string())
                            });
                            st.job = Some(Job { task, progress, cancel });
                            st.result = None;
                        }
                        if ui.button("Close").clicked() {
                            close = true;
                        }
                    });
                }
            });
        }
        Dialog::About => {
            close |= window(ctx, &format!("About {}", super::PRODUCT_NAME), 700.0).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(t) = env.logo {
                        ui.add(egui::Image::new(t).fit_to_exact_size(egui::Vec2::splat(96.0)));
                    }
                    ui.vertical(|ui| {
                        ui.label(format!("{} version {}", super::PRODUCT_NAME, crate::rpc::server::NODE_VERSION));
                        ui.add_space(6.0);
                        ui.label(format!("Copyright (C) {} {}", super::COPYRIGHT_YEARS, super::COPYRIGHT_HOLDER));
                        ui.add_space(6.0);
                        ui.label(format!("Please contribute if you find {} useful.", super::PRODUCT_NAME));
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Visit");
                            ui.hyperlink(super::WEBSITE_URL);
                            ui.label("for further information about the software.");
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label("The source code is available from");
                            ui.hyperlink(super::SOURCE_URL);
                        });
                        ui.add_space(6.0);
                        ui.label("This is experimental software.");
                        ui.label("Distributed under the MIT software license, see the accompanying file COPYING.");
                    });
                });
                ui.add_space(8.0);
                if link(ui, p, "OK").clicked() {
                    close = true;
                }
            });
        }
        Dialog::Info(title, text) => {
            close |= window(ctx, title, 420.0).show(ctx, |ui| {
                ui.label(text.as_str());
                if ui.button("OK").clicked() {
                    close = true;
                }
            });
        }
    }
    if close {
        *dialog = None;
    }
    action
}
