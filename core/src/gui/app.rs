// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Layout, RichText, Vec2, ViewportCommand};

use super::dialogs::{self, Dialog, DialogAction, DialogEnv};
use super::host::{lock, spawn_poller, spawn_shutdown, spawn_start, ShutdownShared, Snapshot, StartupShared};
use super::inbox::{self, InboxState};
use super::overview::{self, OverviewAction, OverviewState};
use super::receive::{self, ReceiveAction, ReceiveState};
use super::rpc::RpcClient;
use super::send::{self, SendState};
use super::theme::{self, Palette};
use super::tools::{self, ToolAction, ToolPage, ToolsEnv, ToolsState};
use super::txs::{self, TxsState};
use super::units;
use super::wallet::{spawn_worker, OpenWallet, WalletData, WalletWorker};
use super::{jv, splash};
use crate::consensus::address::Network;
use crate::node::config::default_data_dir;
use crate::node::daemon::{Options, RunningNode};
use crate::rpc::server::NODE_VERSION;

const LOGO_PNG: &[u8] = include_bytes!("../../assets/tencoin-256.png");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Receive,
    Send,
    Transactions,
    Inbox,
}

enum Phase {
    Starting,
    Failed(String),
    Running,
    ShuttingDown,
}

/// What Settings remembers between runs (`gui_dark_mode`, `gui_display_unit`).
fn settings_path(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("gui_settings.json")
}

fn load_settings(data_dir: &std::path::Path) -> (bool, String) {
    let v: Option<serde_json::Value> = std::fs::read_to_string(settings_path(data_dir)).ok().and_then(|t| serde_json::from_str(&t).ok());
    let dark = v.as_ref().and_then(|v| v.get("gui_dark_mode")).and_then(serde_json::Value::as_bool).unwrap_or(false);
    let unit = v.as_ref().and_then(|v| v.get("gui_display_unit")).and_then(|u| u.as_str()).unwrap_or("TEC").to_owned();
    (dark, unit)
}

fn save_settings(data_dir: &std::path::Path, dark: bool, unit: &str) {
    let _ = std::fs::create_dir_all(data_dir);
    let v = serde_json::json!({ "gui_dark_mode": dark, "gui_display_unit": unit });
    let _ = std::fs::write(settings_path(data_dir), serde_json::to_string_pretty(&v).unwrap_or_default());
}

pub struct App {
    phase: Phase,
    options: Options,
    data_dir: PathBuf,
    startup: Arc<Mutex<StartupShared>>,
    node: Option<Arc<RunningNode>>,
    snap_shared: Option<Arc<Mutex<Snapshot>>>,
    snapshot: Snapshot,
    snap_rev: u64,
    shutdown: Option<Arc<Mutex<ShutdownShared>>>,
    shutdown_started: Option<Instant>,
    allow_close: bool,
    dark: bool,
    net: Network,
    rpc: RpcClient,
    logo: Option<egui::TextureHandle>,
    tab: Tab,
    wallet: Option<OpenWallet>,
    worker: Option<WalletWorker>,
    wdata: WalletData,
    wrev: u64,
    overview: OverviewState,
    receive: ReceiveState,
    send: SendState,
    txs: TxsState,
    inbox: InboxState,
    tools: ToolsState,
    dialog: Option<Dialog>,
    toast: Option<(String, Instant)>,
    status: String,
}

fn parse_args() -> Options {
    let mut o = Options::default();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
            None => (a.clone(), None),
        };
        let mut value = || inline.clone().or_else(|| it.next());
        match key.trim_start_matches('-') {
            "datadir" | "D" => o.datadir = value().map(PathBuf::from),
            "port" | "p" => o.port = value().and_then(|v| v.parse().ok()),
            "rpcport" | "r" => o.rpcport = value().and_then(|v| v.parse().ok()),
            "rpcbind" => o.rpcbind = value(),
            "maxconnections" | "m" => o.maxconnections = value().and_then(|v| v.parse().ok()),
            "debug" => o.debug = true,
            "reindex" => o.reindex = true,
            "reindex-chainstate" => o.reindex_chainstate = true,
            _ => {}
        }
    }
    o
}

/// Area-averaging (box filter) resize of straight-alpha RGBA: the logo is drawn far smaller than its 256 px, and the GPU's plain
/// bilinear filter then skips most source pixels (shimmering, soft edges). Averaging them first gives a clean small image.
fn area_resize(src: &[u8], w: usize, h: usize, nw: usize, nh: usize) -> Vec<u8> {
    let mut out = vec![0_u8; nw * nh * 4];
    for oy in 0..nh {
        let y0 = oy as f32 * h as f32 / nh as f32;
        let y1 = (oy + 1) as f32 * h as f32 / nh as f32;
        for ox in 0..nw {
            let x0 = ox as f32 * w as f32 / nw as f32;
            let x1 = (ox + 1) as f32 * w as f32 / nw as f32;
            let (mut r, mut g, mut b, mut a, mut total) = (0.0_f32, 0.0_f32, 0.0_f32, 0.0_f32, 0.0_f32);
            let mut sy = y0.floor() as usize;
            while (sy as f32) < y1 && sy < h {
                let wy = ((sy + 1) as f32).min(y1) - (sy as f32).max(y0);
                let mut sx = x0.floor() as usize;
                while (sx as f32) < x1 && sx < w {
                    let wx = ((sx + 1) as f32).min(x1) - (sx as f32).max(x0);
                    let weight = wx * wy;
                    let i = (sy * w + sx) * 4;
                    let alpha = f32::from(src[i + 3]) / 255.0;
                    r += f32::from(src[i]) * alpha * weight;
                    g += f32::from(src[i + 1]) * alpha * weight;
                    b += f32::from(src[i + 2]) * alpha * weight;
                    a += alpha * weight;
                    total += weight;
                    sx += 1;
                }
                sy += 1;
            }
            let o = (oy * nw + ox) * 4;
            if a > 0.0 && total > 0.0 {
                out[o] = (r / a).round().clamp(0.0, 255.0) as u8;
                out[o + 1] = (g / a).round().clamp(0.0, 255.0) as u8;
                out[o + 2] = (b / a).round().clamp(0.0, 255.0) as u8;
                out[o + 3] = (a / total * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

fn load_logo(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let icon = eframe::icon_data::from_png_bytes(LOGO_PNG).ok()?;
    let (w, h) = (icon.width as usize, icon.height as usize);
    // the largest place the logo is drawn is 96 points (About); make the texture exactly that many PHYSICAL pixels
    let side = ((96.0 * ctx.pixels_per_point()).ceil() as usize).clamp(64, w);
    let (rgba, size) = if side < w { (area_resize(&icon.rgba, w, h, side, side * h / w), [side, side * h / w]) } else { (icon.rgba.clone(), [w, h]) };
    let image = egui::ColorImage::from_rgba_unmultiplied(size, &rgba);
    Some(ctx.load_texture("logo", image, egui::TextureOptions::LINEAR))
}

impl App {
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let options = parse_args();
        let data_dir = options.datadir.clone().unwrap_or_else(default_data_dir);
        let (dark, unit) = load_settings(&data_dir);
        units::set_unit(&unit);
        theme::install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx, false);
        let startup = spawn_start(&cc.egui_ctx, options.clone());
        Self {
            phase: Phase::Starting,
            options,
            rpc: RpcClient::new(Some(data_dir.display().to_string())),
            data_dir,
            startup,
            node: None,
            snap_shared: None,
            snapshot: Snapshot::default(),
            snap_rev: 0,
            shutdown: None,
            shutdown_started: None,
            allow_close: false,
            dark,
            net: Network::MAINNET,
            logo: load_logo(&cc.egui_ctx),
            tab: Tab::Overview,
            wallet: None,
            worker: None,
            wdata: WalletData::default(),
            wrev: 0,
            overview: OverviewState::default(),
            receive: ReceiveState::default(),
            send: SendState::default(),
            txs: TxsState::default(),
            inbox: InboxState::default(),
            tools: ToolsState::default(),
            dialog: None,
            toast: None,
            status: "Starting...".to_owned(),
        }
    }

    fn toast(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), Instant::now()));
    }

    fn set_wallet(&mut self, ctx: &egui::Context, payload: serde_json::Value) {
        let Some(w) = OpenWallet::from_payload(payload) else {
            self.toast("The wallet could not be opened.");
            return;
        };
        self.worker = None;
        self.wdata = WalletData::default();
        self.wrev = 0;
        self.receive = ReceiveState::default();
        self.send = SendState::default();
        self.txs = TxsState::default();
        self.inbox = InboxState::default();
        if let Some(node) = &self.node {
            self.worker = Some(spawn_worker(ctx, node, &w));
        }
        self.toast(format!("Wallet \"{}\" opened", w.name));
        self.wallet = Some(w);
    }

    fn close_wallet(&mut self) {
        let Some(w) = self.wallet.take() else { return };
        self.worker = None; // its thread stops
        self.wdata = WalletData::default();
        self.wrev = 0;
        self.receive = ReceiveState::default();
        self.send = SendState::default();
        self.txs = TxsState::default();
        self.inbox = InboxState::default();
        self.toast(format!("Wallet \"{}\" closed", w.name));
    }

    fn poke(&self) {
        if let Some(w) = &self.worker {
            w.poke.store(true, Ordering::SeqCst);
        }
    }

    // ------------------------------------------------------------------------------------------------------------ start-up
    fn starting(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            let mut s = lock(&self.startup);
            if s.result.is_none() {
                s.abort = true;
                s.message = "Shutting down...".to_owned();
                s.percent = None;
            } else {
                drop(s);
                self.allow_close = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
        let (message, percent, result) = {
            let mut s = lock(&self.startup);
            (s.message.clone(), s.percent, s.result.take())
        };
        if let Some(r) = result {
            match r {
                Ok(node) => {
                    self.rpc = RpcClient::for_node(&node);
                    self.data_dir = node.data_dir.clone();
                    let (dark, unit) = load_settings(&self.data_dir);
                    self.dark = dark;
                    units::set_unit(&unit);
                    theme::apply(ctx, dark);
                    self.snap_shared = Some(spawn_poller(ctx, &node));
                    self.node = Some(node);
                    self.phase = Phase::Running;
                    ctx.send_viewport_cmd(ViewportCommand::Resizable(true));
                    ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(Vec2::new(960.0, 640.0)));
                    ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(1050.0, 720.0)));
                    if let Some(cmd) = ViewportCommand::center_on_screen(ctx) {
                        ctx.send_viewport_cmd(cmd);
                    }
                    return;
                }
                Err(e) if e == "Start-up abandoned" => {
                    self.allow_close = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                    return;
                }
                Err(e) => {
                    self.phase = Phase::Failed(e);
                    return;
                }
            }
        }
        egui::CentralPanel::default().frame(egui::Frame::NONE).show(ctx, |ui| {
            splash::paint(ui, &message, percent, NODE_VERSION, super::PRODUCT_NAME, &format!("\u{a9} {} {}", super::COPYRIGHT_YEARS, super::COPYRIGHT_HOLDER));
        });
    }

    fn failed(&mut self, ctx: &egui::Context, error: &str) {
        if ctx.input(|i| i.viewport().close_requested()) {
            self.allow_close = true;
        }
        let p = Palette::light();
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.page).inner_margin(egui::Margin::same(16))).show(ctx, |ui| {
            ui.label(RichText::new("Tencoin Core could not start").family(super::theme::semibold()).size(18.0));
            ui.add_space(8.0);
            egui::ScrollArea::vertical().max_height(190.0).show(ui, |ui| ui.label(error));
            ui.add_space(8.0);
            if ui.button("Close").clicked() {
                self.allow_close = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        });
    }

    // ------------------------------------------------------------------------------------------------------------ shutdown
    fn begin_shutdown(&mut self, ctx: &egui::Context) {
        let Some(node) = self.node.clone() else { return };
        node.request_stop();
        self.shutdown = Some(spawn_shutdown(ctx, node));
        self.shutdown_started = Some(Instant::now());
        self.phase = Phase::ShuttingDown;
        self.worker = None;
        ctx.send_viewport_cmd(ViewportCommand::Title("Shutting down Tencoin Core".to_owned()));
        ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(Vec2::new(480.0, 160.0)));
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(480.0, 160.0)));
        ctx.send_viewport_cmd(ViewportCommand::Resizable(false));
        if let Some(cmd) = ViewportCommand::center_on_screen(ctx) {
            ctx.send_viewport_cmd(cmd);
        }
    }

    fn shutting_down(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        }
        let (message, percent, finished) = self.shutdown.as_ref().map_or_else(|| (String::new(), 0, None), |s| {
            let s = lock(s);
            (s.message.clone(), s.percent, s.finished)
        });
        let p = Palette::of(self.dark);
        let mut force = false;
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.page).inner_margin(egui::Margin::same(14))).show(ctx, |ui| {
            ui.label("Please wait while Tencoin Core saves data and disconnects from the network.\nDo not force-close \u{2014} this prevents database corruption.");
            ui.add_space(6.0);
            ui.label(match finished {
                Some(true) => "Shutdown complete.".to_owned(),
                Some(false) => "Shutdown finished with warnings.".to_owned(),
                None => message,
            });
            ui.add(egui::ProgressBar::new(if finished.is_some() { 1.0 } else { f32::from(percent) / 100.0 }).show_percentage());
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if ui.add_enabled(finished.is_none(), egui::Button::new("Force quit (unsafe)")).clicked() {
                    force = true;
                }
            });
        });
        if force || finished.is_some() {
            self.allow_close = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    // ------------------------------------------------------------------------------------------------------------ main window
    fn refresh_data(&mut self) {
        if let Some(s) = &self.snap_shared {
            let rev = lock(s).revision;
            if rev != self.snap_rev {
                self.snapshot = lock(s).clone();
                self.snap_rev = rev;
            }
        }
        if let Some(w) = &self.worker {
            let rev = lock(&w.data).revision;
            if rev != self.wrev || lock(&w.data).scanning != self.wdata.scanning {
                self.wdata = lock(&w.data).clone();
                self.wrev = rev;
            }
        }
    }

    /// The wallet dialogs behave like the Qt `exec()` dialogs: while one is open the main window cannot be used. The utilities
    /// (UTXOs, My Secrets, Sign / Verify Message) stay usable next to the main window.
    fn modal_dialog_open(&self) -> bool {
        matches!(
            &self.dialog,
            Some(Dialog::Create(_) | Dialog::Open(_) | Dialog::Restore(_) | Dialog::Export(_) | Dialog::Settings(_) | Dialog::Backup(_) | Dialog::Rescan(_) | Dialog::Info(..) | Dialog::About)
        )
    }

    fn menu_bar(&mut self, ctx: &egui::Context) {
        let modal = self.modal_dialog_open();
        egui::TopBottomPanel::top("menu").show(ctx, |ui| {
            if modal {
                ui.disable();
            }
            egui::menu::bar(ui, |ui| {
                ui.menu_button("File", |ui| {
                    ui.menu_button("Wallet", |ui| {
                        if ui.button("Create").clicked() {
                            self.dialog = Some(Dialog::Create(dialogs::CreateState::default()));
                            ui.close_menu();
                        }
                        if ui.button("Open Wallet").clicked() {
                            self.dialog = Some(Dialog::Open(dialogs::OpenState::default()));
                            ui.close_menu();
                        }
                        ui.menu_button("Restore Wallet", |ui| {
                            if ui.button("Restore from file").clicked() {
                                self.dialog = Some(Dialog::Restore(dialogs::RestoreState::new(true)));
                                ui.close_menu();
                            }
                            if ui.button("Restore from Recovery Phrase").clicked() {
                                self.dialog = Some(Dialog::Restore(dialogs::RestoreState::new(false)));
                                ui.close_menu();
                            }
                            if ui.button("Restore from private key").clicked() {
                                self.dialog = Some(Dialog::Restore(dialogs::RestoreState::private_key()));
                                ui.close_menu();
                            }
                        });
                        if ui.button("Rescan").clicked() {
                            self.dialog = Some(Dialog::Rescan(dialogs::RescanState::default()));
                            ui.close_menu();
                        }
                        if ui.button("Export backup file").clicked() {
                            self.dialog = Some(Dialog::Backup(dialogs::BackupState::default()));
                            ui.close_menu();
                        }
                        if ui.button("Export Mnemonic").clicked() {
                            self.dialog = Some(Dialog::Export(dialogs::ExportState::default()));
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.add_enabled(self.wallet.is_some(), egui::Button::new("Close Wallet")).clicked() {
                            self.close_wallet();
                            self.dialog = None;
                            ui.close_menu();
                        }
                    });
                    if ui.button("UTXOs").clicked() {
                        self.dialog = Some(Dialog::Utxos(dialogs::UtxoState::default()));
                        ui.close_menu();
                    }
                    if ui.button("My Secrets").clicked() {
                        self.dialog = Some(Dialog::Secrets);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Sign Message").clicked() {
                        self.dialog = Some(Dialog::Sign(dialogs::SignState::default()));
                        ui.close_menu();
                    }
                    if ui.button("Verify Message").clicked() {
                        self.dialog = Some(Dialog::Verify(dialogs::VerifyState::default()));
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Settings...").clicked() {
                        self.dialog = Some(Dialog::settings(self.dark, &self.data_dir));
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.add(egui::Button::new("Exit").shortcut_text("Ctrl+Q")).clicked() {
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                        ui.close_menu();
                    }
                });
                ui.menu_button("Windows", |ui| {
                    for (page, name) in [(ToolPage::Information, "Information"), (ToolPage::Console, "Console"), (ToolPage::Mempool, "Mempool"), (ToolPage::Peers, "Peers")] {
                        if ui.button(name).clicked() {
                            self.tools.open_page(page);
                            super::widgets::OsWin::focus(ctx, tools::NODE_WINDOW);
                            ui.close_menu();
                        }
                    }
                });
                ui.menu_button("Help", |ui| {
                    if ui.button("About Tencoin Core").clicked() {
                        self.dialog = Some(Dialog::About);
                        ui.close_menu();
                    }
                });
            });
        });
    }

    fn status_bar(&mut self, ctx: &egui::Context) {
        let p = Palette::of(self.dark);
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let toast = self.toast.as_ref().filter(|(_, t)| t.elapsed() < Duration::from_secs(6)).map(|(m, _)| m.clone());
                let (percent, ibd) = self.snapshot.sync();
                let text = if let Some(t) = toast {
                    t
                } else if !self.snapshot.reachable && self.snap_rev > 0 {
                    "Node not reachable".to_owned()
                } else if ibd {
                    format!("Synchronizing with network... {percent:.2}%")
                } else {
                    "Node running".to_owned()
                };
                self.status = text.clone();
                ui.label(text);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(format!("Connections: {}", self.snapshot.connections()));
                    ui.separator();
                    ui.label(format!("Blocks: {}", super::widgets::thousands(self.snapshot.height())));
                    if self.wdata.scanning {
                        ui.separator();
                        ui.label(super::widgets::muted(&p, "Reading wallet history\u{2026}"));
                    }
                });
            });
        });
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            for (tab, name) in [(Tab::Overview, "Overview".to_owned()), (Tab::Receive, "Receive".to_owned()), (Tab::Send, "Send".to_owned()), (Tab::Transactions, "Transactions".to_owned()), (Tab::Inbox, if self.inbox.unread > 0 { format!("Tenogram ({})", self.inbox.unread) } else { "Tenogram".to_owned() })] {
                let selected = self.tab == tab;
                let r = ui.add(egui::Label::new(RichText::new(name).size(15.0).color(if selected { p.text } else { p.muted })).sense(egui::Sense::click()).selectable(false));
                let rect = r.rect.expand2(Vec2::new(8.0, 3.0));
                if selected {
                    ui.painter().line_segment([rect.left_bottom(), rect.right_bottom()], egui::Stroke::new(2.0_f32, p.accent));
                } else if r.hovered() {
                    ui.painter().rect_filled(rect, 4.0, p.hover_bg.gamma_multiply(0.6));
                }
                if r.clicked() {
                    self.tab = tab;
                }
                ui.add_space(14.0);
            }
        });
        ui.add_space(4.0);
    }

    fn running(&mut self, ctx: &egui::Context) {
        let Some(node) = self.node.clone() else { return };
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.begin_shutdown(ctx);
            return;
        }
        if node.stop.load(Ordering::SeqCst) {
            // the `stop` RPC (or the console) asked for it
            self.begin_shutdown(ctx);
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Q)) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        self.refresh_data();
        inbox::tick(ctx, &mut self.inbox, self.wallet.as_ref(), &node, &self.rpc);
        ctx.request_repaint_after(Duration::from_millis(500));
        let p = Palette::of(self.dark);
        self.menu_bar(ctx);
        self.status_bar(ctx);
        let mut poke = false;
        let modal = self.modal_dialog_open();
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.page).inner_margin(egui::Margin::symmetric(14, 8))).show(ctx, |ui| {
            if modal {
                ui.disable();
            }
            self.tab_bar(ui, &p);
            // the tab pages sit in one bordered, rounded white pane (`QTabWidget::pane`)
            let pane = egui::Frame::new().fill(p.card).stroke(egui::Stroke::new(1.0_f32, p.input_border)).corner_radius(egui::CornerRadius::same(6)).inner_margin(egui::Margin::same(14));
            let size = ui.available_size();
            pane.show(ui, |ui| {
            ui.set_min_size(egui::vec2((size.x - 30.0).max(100.0), (size.y - 42.0).max(100.0)));
            match self.tab {
                Tab::Overview => {
                    match overview::show(ui, &p, &mut self.overview, &self.snapshot, &self.wdata, self.logo.as_ref(), self.wallet.is_some()) {
                        OverviewAction::OpenInformation => {
                            self.tools.open_page(ToolPage::Information);
                            super::widgets::OsWin::focus(ctx, tools::NODE_WINDOW);
                        }
                        OverviewAction::OpenTransactions => self.tab = Tab::Transactions,
                        OverviewAction::None => {}
                    }
                }
                Tab::Receive => {
                    if let ReceiveAction::Rescan = receive::show(ui, &p, &mut self.receive, self.wallet.as_ref(), &self.net) {
                        self.dialog = Some(Dialog::Rescan(dialogs::RescanState::default()));
                    }
                }
                Tab::Send => {
                    if let send::SendAction::Sent(txid) = send::show(ui, &p, &mut self.send, self.wallet.as_ref(), &self.wdata, &node, &self.rpc, &self.net) {
                        self.toast(format!("Sent {txid}"));
                        poke = true;
                    }
                }
                Tab::Transactions => {
                    let tch = self.wallet.as_ref().map(|w| w.tch_path.clone());
                    let tcb = self.wallet.as_ref().map(|w| w.tcb_path.clone());
                    if txs::show(ui, &p, &mut self.txs, &self.wdata, self.wallet.is_some(), tch.as_deref(), tcb.as_deref(), &node) {
                        poke = true;
                    }
                }
                Tab::Inbox => inbox::show(ui, &p, &mut self.inbox, self.wallet.as_ref(), &node, &self.rpc),
            }
            });
        });
        if poke {
            self.poke();
        }
        if self.tools.open {
            let env = ToolsEnv { node: &node, p: &p, snap: &self.snapshot, rpc: &self.rpc, data_dir: &self.data_dir, started: node.started, started_unix: node.started_unix, wallet: self.wallet.as_ref().map(|w| &w.payload) };
            match tools::show(ctx, &mut self.tools, &env) {
                ToolAction::Toast(t) => self.toast(t),
                ToolAction::WalletUpdated(payload) => {
                    self.set_wallet(ctx, payload);
                }
                ToolAction::None => {}
            }
        }
        let env = DialogEnv { p: &p, data_dir: &self.data_dir, net: &self.net, node: &node, wallet: self.wallet.as_ref(), dark: self.dark, logo: self.logo.as_ref() };
        match dialogs::show(ctx, &mut self.dialog, &env) {
            DialogAction::WalletOpened(w) => self.set_wallet(ctx, w),
            DialogAction::CloseWallet => self.close_wallet(),
            DialogAction::Toast(t) => self.toast(t),
            DialogAction::Settings { dark, unit, note } => {
                self.dark = dark;
                units::set_unit(&unit);
                save_settings(&self.data_dir, dark, &unit);
                theme::apply(ctx, dark);
                self.toast(note);
            }
            DialogAction::RescanDone => self.poke(),
            DialogAction::None => {}
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let _ = &self.options;
        match &self.phase {
            Phase::Starting => self.starting(ctx),
            Phase::Failed(e) => {
                let e = e.clone();
                self.failed(ctx, &e);
            }
            Phase::Running => self.running(ctx),
            Phase::ShuttingDown => self.shutting_down(ctx),
        }
        let _ = jv::now;
    }
}

/// Starts the window.
///
/// # Errors
/// The windowing system's error text.
pub fn run() -> Result<(), String> {
    let mut viewport = egui::ViewportBuilder::default().with_inner_size([splash::WIDTH, splash::HEIGHT]).with_resizable(false).with_title(super::PRODUCT_NAME);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(LOGO_PNG) {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    // No multisampling: with it, black wedges flickered over the main window on Windows while a second window (console, dialog)
    // was open behind it. egui already smooths the edges of its own shapes.
    let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    eframe::run_native(super::PRODUCT_NAME, options, Box::new(|cc| Ok(Box::new(App::new(cc))))).map_err(|e| e.to_string())
}
