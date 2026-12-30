// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use eframe::egui::{self, Color32, RichText};

use super::host::Snapshot;
use super::jv;
use super::rpc::RpcClient;
use super::theme::Palette;
use super::units;
use super::widgets::{age_text, col, col_right, column_widths, muted, table_header, table_row, Cell, Col, Task};
use crate::rpc::json::JsonValue;
use crate::rpc::spec::command_names;
use crate::wallet::console_core::{self, History};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToolPage {
    Information,
    Peers,
    Mempool,
    Console,
}

const LOCAL_COMMANDS: [&str; 5] = ["getxpub", "signmessage", "verifymessage", "clear", "help-console"];

pub struct ToolsState {
    /// a console command waiting for the wallet password, and what was typed so far
    pending: Option<String>,
    password: String,
    /// a console command changed the wallet
    updated: Option<serde_json::Value>,
    pub open: bool,
    pub page: ToolPage,
    /// `addr` of the peer whose details are shown
    selected_peer: Option<String>,
    peer_sort: Option<(usize, bool)>,
    mempool_selected: Option<String>,
    mempool_sort: Option<(usize, bool)>,
    mempool_search: String,
    /// `getrawtransaction` of the selected mempool entry: `(txid, answer)`
    mempool_tx: Option<(String, Task<String>)>,
    mempool_tx_text: (String, String),
    /// where the suggestion list was drawn in the last frame (a click on it takes the focus from the input first)
    popup: Option<egui::Rect>,
    pub console_log: Vec<(String, String)>,
    console_input: String,
    history: History,
    commands: Vec<String>,
    running: Option<Task<Vec<(String, String)>>>,
    focus_console: bool,
    /// The highlighted entry of the suggestion list under the console input.
    complete_sel: usize,
}

impl Default for ToolsState {
    fn default() -> Self {
        let mut commands: Vec<String> = command_names().into_iter().map(str::to_owned).collect();
        commands.extend(LOCAL_COMMANDS.iter().map(|s| (*s).to_owned()));
        commands.sort();
        commands.dedup();
        Self {
            open: false,
            page: ToolPage::Information,
            pending: None,
            password: String::new(),
            updated: None,
            selected_peer: None,
            peer_sort: None,
            mempool_selected: None,
            mempool_sort: None,
            mempool_search: String::new(),
            mempool_tx: None,
            mempool_tx_text: (String::new(), String::new()),
            popup: None,
            console_log: vec![("info".to_owned(), console_core::WELCOME.to_owned()), ("warning".to_owned(), console_core::WARNING.to_owned())],
            console_input: String::new(),
            history: History::default(),
            commands,
            running: None,
            focus_console: false,
            complete_sel: 0,
        }
    }
}

impl ToolsState {
    pub fn open_page(&mut self, page: ToolPage) {
        self.open = true;
        self.page = page;
        self.focus_console = page == ToolPage::Console;
    }
}

/// What the page asks the application to do.
/// The title (and identity) of the node's own window.
pub const NODE_WINDOW: &str = "Node window";

/// What a click asked the main window to do.
#[allow(clippy::large_enum_variant)]
pub enum ToolAction {
    None,
    Toast(String),
    /// A console command changed the open wallet (an imported key): its payload.
    WalletUpdated(serde_json::Value),
}

pub struct ToolsEnv<'a> {
    pub node: &'a std::sync::Arc<crate::node::daemon::RunningNode>,
    pub p: &'a Palette,
    pub snap: &'a Snapshot,
    pub rpc: &'a RpcClient,
    pub data_dir: &'a std::path::Path,
    pub started: std::time::Instant,
    /// UNIX time at which the node started (fixed; see `RunningNode::started_unix`).
    pub started_unix: i64,
    pub wallet: Option<&'a serde_json::Value>,
}

fn open_with_default_program(path: &std::path::Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("cmd").args(["/C", "start", ""]).arg(path).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

/// Bitcoin Core's "Information" page: compact rows, everything visible without scrolling.
fn info_page(ui: &mut egui::Ui, env: &ToolsEnv<'_>) {
    let s = env.snap;
    let net = s.network.as_ref();
    let chain = s.chain.as_ref();
    let na = || super::NA.to_owned();
    // dense rows, as in a desktop dialog: the whole page fits the window without scrolling
    ui.spacing_mut().interact_size.y = 16.0;
    ui.spacing_mut().button_padding.y = 1.0;
    for style in [egui::TextStyle::Body, egui::TextStyle::Button] {
        ui.style_mut().text_styles.insert(style, egui::FontId::proportional(13.0));
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        egui::Grid::new("node_information").num_columns(2).spacing([16.0, 3.0]).min_col_width(200.0).min_row_height(16.0).show(ui, |ui| {
            let section = |ui: &mut egui::Ui, t: &str| {
                ui.label(RichText::new(t).family(super::theme::semibold()));
                ui.end_row();
            };
            let field = |ui: &mut egui::Ui, k: &str, v: String| {
                ui.label(k);
                ui.add(egui::Label::new(v).truncate().selectable(true));
                ui.end_row();
            };
            section(ui, "General");
            field(ui, "Client version", net.map_or_else(na, |n| {
                let v = jv::i(n, "version");
                format!("v{}.{}.{}", v / 10_000, (v / 100) % 100, v % 100)
            }));
            field(ui, "    User Agent", net.map_or_else(na, |n| jv::s(n, "subversion")));
            field(ui, "Datadir", env.data_dir.display().to_string());
            field(ui, "Blocksdir", crate::node::daemon::storage_dir_for(env.data_dir).join("blocks").display().to_string());
            field(ui, "Startup time", super::localtime::local_long(env.started_unix));
            section(ui, "Network");
            field(ui, "Name", chain.map_or_else(na, |c| jv::s(c, "chain")));
            let inbound = s.peers.iter().filter(|p| jv::get(p, "inbound").is_some_and(jv::boolean)).count();
            field(ui, "Number of connections", format!("{} (In: {} / Out: {})", s.connections(), inbound, s.peers.len() - inbound));
            let addrs = net.and_then(|n| jv::get(n, "localaddresses")).map(|l| jv::list(l).iter().map(|a| format!("{}:{}", jv::s(a, "address"), jv::i(a, "port"))).collect::<Vec<_>>().join(", ")).filter(|t| !t.is_empty());
            field(ui, "Local Addresses", addrs.unwrap_or_else(|| "None".to_owned()));
            section(ui, "Block chain");
            field(ui, "Current block height", s.height().to_string());
            field(ui, "Last block time", super::localtime::local_long(s.tip_time()));
            field(ui, "Difficulty", chain.map_or_else(na, |c| format!("{:.8}", jv::f(c, "difficulty"))));
            section(ui, "Memory Pool");
            let mp = s.mempool_info.as_ref();
            field(ui, "Current number of transactions", mp.map_or_else(na, |m| jv::i(m, "size").to_string()));
            field(ui, "Memory usage", mp.map_or_else(na, |m| format!("{:.2} kB / {:.2} MB", jv::f(m, "usage") / 1000.0, jv::f(m, "maxmempool") / 1_000_000.0)));
            ui.label("Debug log file");
            if ui.button("Open").on_hover_text("Open the debug log file with the default program").clicked() {
                open_with_default_program(&env.data_dir.join("tencoin.log"));
            }
            ui.end_row();
        });
    });
}

fn fmt_bytes(n: i64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.2} KB", n as f64 / 1024.0)
    } else {
        format!("{:.2} MB", n as f64 / (1024.0 * 1024.0))
    }
}

fn fmt_ping(peer: &JsonValue, key: &str) -> String {
    match jv::get(peer, key) {
        Some(v) if !matches!(v, JsonValue::Null) => format!("{:.1} ms", jv::float(v).unwrap_or(0.0) * 1000.0),
        _ => "\u{2014}".to_owned(),
    }
}

fn fmt_time(ts: i64) -> String {
    if ts <= 0 {
        "\u{2014}".to_owned()
    } else {
        jv::utc_text(ts)
    }
}

fn fmt_left(secs: i64) -> String {
    let s = secs.max(0);
    let (d, h, m) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

fn dash_if_empty(text: String) -> String {
    if text.is_empty() {
        "\u{2014}".to_owned()
    } else {
        text
    }
}

fn yes_no(peer: &JsonValue, key: &str) -> String {
    if jv::get(peer, key).is_some_and(jv::boolean) { "Yes" } else { "No" }.to_owned()
}

/// `connection_type`, else inbound / outbound.
fn direction_of(peer: &JsonValue) -> String {
    let t = jv::s(peer, "connection_type");
    if !t.is_empty() {
        t
    } else if jv::get(peer, "inbound").is_some_and(jv::boolean) {
        "inbound".to_owned()
    } else {
        "outbound".to_owned()
    }
}

fn services_of(peer: &JsonValue) -> String {
    jv::get(peer, "servicesnames").map(|v| jv::list(v).iter().map(jv::text).collect::<Vec<_>>().join(", ")).unwrap_or_default()
}

/// Right-hand column of the Peers and Mempool pages: caption / value lines.
fn detail_rows(ui: &mut egui::Ui, p: &Palette, id: &str, title: &str, rows: &[(&str, String)]) {
    ui.add_space(8.0);
    ui.label(RichText::new(title).family(super::theme::semibold()).color(p.accent));
    ui.push_id(id, |ui| {
        for (k, v) in rows {
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(egui::vec2(125.0, 16.0), egui::Layout::left_to_right(egui::Align::Min), |ui| {
                    ui.set_min_width(125.0);
                    ui.label(muted(p, *k));
                });
                ui.add(egui::Label::new(v).wrap());
            });
        }
    });
}

fn peer_cells(peer: &JsonValue, number: usize, now: i64) -> [Cell; 8] {
    let inbound = jv::get(peer, "inbound").is_some_and(jv::boolean);
    let connected = jv::i(peer, "conntime");
    [
        Cell::new(number.to_string()),
        Cell::new(if connected > 0 { age_text(now - connected) } else { "\u{2014}".to_owned() }),
        Cell::new(jv::s(peer, "addr")).mono(),
        Cell::new(if inbound { "\u{2193} Inbound" } else { "\u{2191} Outbound" }),
        Cell::new(fmt_ping(peer, "pingtime")),
        Cell::new(fmt_bytes(jv::i(peer, "bytessent"))),
        Cell::new(fmt_bytes(jv::i(peer, "bytesrecv"))),
        Cell::new(jv::s(peer, "subver")),
    ]
}

fn sort_value(peer: &JsonValue, column: usize) -> (i64, String) {
    let number = |v: i64| (v, String::new());
    match column {
        0 => number(jv::i(peer, "id")),
        1 => number(-jv::i(peer, "conntime")),
        2 => (0, jv::s(peer, "addr")),
        3 => number(i64::from(jv::get(peer, "inbound").is_some_and(jv::boolean))),
        4 => number((jv::get(peer, "pingtime").and_then(jv::float).unwrap_or(f64::MAX / 1e9) * 1e6) as i64),
        5 => number(jv::i(peer, "bytessent")),
        6 => number(jv::i(peer, "bytesrecv")),
        _ => (0, jv::s(peer, "subver")),
    }
}

/// Bitcoin Core's "Peers" page: the table of connections, the banned addresses below it, the selected peer on the right.
fn peers_page(ui: &mut egui::Ui, st: &mut ToolsState, env: &ToolsEnv<'_>, ctx: &egui::Context) -> ToolAction {
    let mut action = ToolAction::None;
    let p = env.p;
    let selected = st.selected_peer.as_ref().and_then(|a| env.snap.peers.iter().find(|x| &jv::s(x, "addr") == a));
    // no panel (and no placeholder text) until a row is selected
    if let Some(peer) = selected {
        egui::SidePanel::right("peer_detail").resizable(true).default_width(300.0).width_range(240.0..=460.0).show_inside(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("peerdetail").auto_shrink([false, false]).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(jv::s(peer, "addr")).family(super::theme::semibold()).size(15.0));
                    if ui.button("Close").clicked() {
                        st.selected_peer = None;
                    }
                });
                let sv = |k: &str| dash_if_empty(jv::s(peer, k));
                detail_rows(ui, p, "pd_general", "General", &[
                    ("Peer Id", dash_if_empty(jv::get(peer, "id").map(jv::text).unwrap_or_default())),
                    ("Permissions", if jv::get(peer, "whitelisted").is_some_and(jv::boolean) { "Whitelisted".to_owned() } else { "N/A".to_owned() }),
                    ("Direction/Type", direction_of(peer)),
                    ("Version", jv::i(peer, "version").to_string()),
                    ("User Agent", sv("subver")),
                    ("Services", dash_if_empty(services_of(peer))),
                    ("Relays transactions", yes_no(peer, "relaytxes")),
                    ("Network", sv("network")),
                    ("Bind address", sv("addrbind")),
                    ("Local address", sv("addrlocal")),
                    ("Added manually", yes_no(peer, "addnode")),
                ]);
                detail_rows(ui, p, "pd_chain", "Block chain", &[
                    ("Starting Block", jv::i(peer, "startingheight").to_string()),
                    ("Synced Headers", jv::i(peer, "synced_headers").to_string()),
                    ("Synced Blocks", jv::i(peer, "synced_blocks").to_string()),
                    ("Ban score", jv::i(peer, "banscore").to_string()),
                ]);
                detail_rows(ui, p, "pd_time", "Connection", &[
                    ("Connection Time", fmt_time(jv::i(peer, "conntime"))),
                    ("Last Send", fmt_time(jv::i(peer, "lastsend"))),
                    ("Last Receive", fmt_time(jv::i(peer, "lastrecv"))),
                    ("Sent", fmt_bytes(jv::i(peer, "bytessent"))),
                    ("Received", fmt_bytes(jv::i(peer, "bytesrecv"))),
                    ("Ping Time", fmt_ping(peer, "pingtime")),
                    ("Min Ping", fmt_ping(peer, "minping")),
                    ("Time Offset", format!("{} s", jv::i(peer, "timeoffset"))),
                    ("Min fee filter", dash_if_empty(jv::get(peer, "minfeefilter").map(jv::text).unwrap_or_default())),
                ]);
            });
        });
    }
    egui::CentralPanel::default().show_inside(ui, |ui| {
        let banned = env.snap.banned.len();
        let banned_height = if banned == 0 { 0.0 } else { (banned as f32 * 28.0 + 60.0).min(190.0) };
        ui.label(RichText::new(format!("Peers ({})", env.snap.peers.len())).family(super::theme::semibold()).size(15.0));
        let cols: [Col; 8] = [col("Peer", 52.0), col("Age", 62.0), col("Address", 170.0), col("Direction", 98.0), col_right("Ping", 62.0), col_right("Sent", 76.0), col_right("Received", 80.0), col("User Agent", 0.0)];
        let height = (ui.available_height() - banned_height).max(80.0);
        egui::ScrollArea::horizontal().id_salt("peers_h").show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let widths = column_widths(ui.available_width() - 12.0, &cols);
            if let Some(i) = table_header(ui, p, &cols, &widths, st.peer_sort) {
                st.peer_sort = Some((i, st.peer_sort != Some((i, true))));
            }
            let mut peers: Vec<&JsonValue> = env.snap.peers.iter().collect();
            if let Some((column, ascending)) = st.peer_sort {
                peers.sort_by_key(|x| sort_value(x, column));
                if !ascending {
                    peers.reverse();
                }
            }
            egui::ScrollArea::vertical().id_salt("peers_v").max_height(height - 40.0).auto_shrink([false, false]).show(ui, |ui| {
                if peers.is_empty() {
                    ui.add_space(14.0);
                    ui.label(muted(p, "No peers connected."));
                }
                let now = jv::now();
                for (index, peer) in peers.into_iter().enumerate() {
                    let addr = jv::s(peer, "addr");
                    let r = table_row(ui, p, &cols, &widths, index, st.selected_peer.as_deref() == Some(addr.as_str()), 30.0, &peer_cells(peer, index + 1, now));
                    if r.clicked() || r.secondary_clicked() {
                        st.selected_peer = Some(addr.clone());
                    }
                    r.context_menu(|ui| {
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(addr.clone());
                            ui.close_menu();
                        }
                        if ui.button("Disconnect").clicked() {
                            let rpc = env.rpc.clone();
                            let a = addr.clone();
                            let _ = Task::spawn(ctx, move || rpc.call_words("disconnectnode", &[a]));
                            ui.close_menu();
                        }
                        ui.separator();
                        for (label, secs) in [("Ban for 1 hour", 3600_i64), ("Ban for 1 day", 86_400), ("Ban for 1 week", 604_800), ("Ban for 1 year", 31_536_000)] {
                            if ui.button(label).clicked() {
                                let rpc = env.rpc.clone();
                                let host = addr.rsplit_once(':').map_or(addr.clone(), |(h, _)| h.to_owned());
                                let _ = Task::spawn(ctx, move || rpc.call_words("setban", &[host, "add".to_owned(), secs.to_string()]));
                                action = ToolAction::Toast(format!("{addr} banned"));
                                ui.close_menu();
                            }
                        }
                    });
                }
            });
        });
        if banned > 0 {
            ui.add_space(8.0);
            ui.label(RichText::new(format!("Banned peers ({banned})")).family(super::theme::semibold()).size(15.0));
            let cols = [col("IP / Netmask", 0.0), col("Banned until", 180.0), col("Time left", 90.0), col("Reason", 160.0)];
            let widths = column_widths(ui.available_width() - 12.0, &cols);
            ui.spacing_mut().item_spacing.y = 0.0;
            table_header(ui, p, &cols, &widths, None);
            egui::ScrollArea::vertical().id_salt("banned").auto_shrink([false, false]).show(ui, |ui| {
                for (index, b) in env.snap.banned.iter().enumerate() {
                    let until = jv::i(b, "banned_until");
                    let left = if jv::get(b, "time_remaining").is_some() { jv::i(b, "time_remaining") } else { until - jv::now() };
                    let addr = jv::s(b, "address");
                    let cells = [Cell::new(addr.clone()).mono(), Cell::new(fmt_time(until)), Cell::new(fmt_left(left)), Cell::new(jv::s(b, "ban_reason"))];
                    table_row(ui, p, &cols, &widths, index, false, 28.0, &cells).on_hover_text("Right-click to unban").context_menu(|ui| {
                        if ui.button("Unban").clicked() {
                            let rpc = env.rpc.clone();
                            let a = addr.clone();
                            let _ = Task::spawn(ctx, move || rpc.call_words("setban", &[a, "remove".to_owned()]));
                            ui.close_menu();
                        }
                    });
                }
            });
        }
    });
    action
}

/// `(size, fee in Teno, time)` of one `getrawmempool true` entry.
fn mempool_numbers(v: &JsonValue) -> (i64, i64, i64) {
    let fee = (jv::get(v, "fee").and_then(jv::float).unwrap_or(0.0) * 1e8).round() as i64;
    (jv::i(v, "size"), fee, jv::i(v, "time"))
}

fn stat_box(ui: &mut egui::Ui, p: &Palette, width: f32, title: &str, value: &str) {
    egui::Frame::new().fill(p.page).stroke(egui::Stroke::new(1.0_f32, p.card_border)).corner_radius(6.0).inner_margin(egui::Margin::symmetric(12, 8)).show(ui, |ui| {
        ui.set_width(width);
        ui.vertical(|ui| {
            ui.label(muted(p, title));
            ui.label(RichText::new(value).family(super::theme::semibold()).size(17.0));
        });
    });
}

/// The memory pool in the same style: totals on top, a sortable table, the selected transaction on the right.
fn mempool_page(ui: &mut egui::Ui, st: &mut ToolsState, env: &ToolsEnv<'_>, ctx: &egui::Context) {
    let (p, s) = (env.p, env.snap);
    let info = s.mempool_info.as_ref();
    let total_fee: i64 = s.mempool.iter().map(|(_, v)| mempool_numbers(v).1).sum();
    let width = ((ui.available_width() - 4.0 * 26.0 - 3.0 * 8.0) / 4.0).max(100.0);
    ui.horizontal(|ui| {
        stat_box(ui, p, width, "Transactions", &info.map_or(0, |m| jv::i(m, "size")).to_string());
        stat_box(ui, p, width, "Total fees", &units::format_amount(i128::from(total_fee)));
        stat_box(ui, p, width, "Total size", &fmt_bytes(info.map_or(0, |m| jv::i(m, "bytes"))));
        let bytes: i64 = s.mempool.iter().map(|(_, v)| mempool_numbers(v).0).sum();
        stat_box(ui, p, width, "Average fee rate", &format!("{:.2} Teno/byte", total_fee as f64 / bytes.max(1) as f64));
    });
    ui.add_space(6.0);
    ui.add(egui::TextEdit::singleline(&mut st.mempool_search).hint_text("Search by transaction ID").desired_width(f32::INFINITY));
    if let Some((id, task)) = &st.mempool_tx {
        if let Some(text) = task.take() {
            st.mempool_tx_text = (id.clone(), text);
            st.mempool_tx = None;
        }
    }
    let selected = st.mempool_selected.as_ref().and_then(|id| s.mempool.iter().find(|(t, _)| t == id));
    // no panel (and no placeholder text) until a row is selected
    if let Some((txid, v)) = selected {
        egui::SidePanel::right("mempool_detail").resizable(true).default_width(330.0).width_range(260.0..=520.0).show_inside(ui, |ui| {
            let (size, fee, time) = mempool_numbers(v);
            egui::ScrollArea::vertical().id_salt("mpdetail").auto_shrink([false, false]).show(ui, |ui| {
                ui.label(RichText::new("Transaction ID").family(super::theme::semibold()));
                ui.add(egui::Label::new(RichText::new(txid).monospace()).wrap());
                ui.horizontal(|ui| {
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(txid.clone());
                    }
                    if ui.button("Close").clicked() {
                        st.mempool_selected = None;
                    }
                });
                detail_rows(ui, p, "mp_general", "General", &[
                    ("Size", format!("{size} bytes")),
                    ("Fee", units::format_amount(i128::from(fee))),
                    ("Fee rate", format!("{:.2} Teno/byte", fee as f64 / size.max(1) as f64)),
                    ("Entered", fmt_time(time)),
                    ("Waiting", if time > 0 { age_text(jv::now() - time) } else { "\u{2014}".to_owned() }),
                ]);
                if st.mempool_tx_text.0 == *txid {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Decoded transaction").family(super::theme::semibold()).color(p.accent));
                    ui.add(egui::Label::new(RichText::new(&st.mempool_tx_text.1).monospace().size(12.0)).wrap());
                }
            });
        });
    }
    egui::CentralPanel::default().show_inside(ui, |ui| {
        let cols = [col("Transaction ID", 0.0), col_right("Size", 70.0), col_right("Fee", 130.0), col_right("Teno/byte", 98.0), col_right("Age", 80.0)];
        let widths = column_widths(ui.available_width() - 12.0, &cols);
        ui.spacing_mut().item_spacing.y = 0.0;
        let (column, ascending) = st.mempool_sort.unwrap_or((4, true));
        if let Some(i) = table_header(ui, p, &cols, &widths, Some((column, ascending))) {
            st.mempool_sort = Some((i, if i == column { !ascending } else { i == 0 }));
        }
        let needle = st.mempool_search.trim().to_lowercase();
        let now = jv::now();
        let mut rows: Vec<(&String, (i64, i64, i64))> = s.mempool.iter().filter(|(t, _)| t.contains(&needle)).map(|(t, v)| (t, mempool_numbers(v))).collect();
        let rate = |n: (i64, i64, i64)| n.1.saturating_mul(1000) / n.0.max(1);
        rows.sort_by(|a, b| {
            let o = match column {
                0 => a.0.cmp(b.0),
                1 => a.1 .0.cmp(&b.1 .0),
                2 => a.1 .1.cmp(&b.1 .1),
                3 => rate(a.1).cmp(&rate(b.1)),
                _ => b.1 .2.cmp(&a.1 .2),
            };
            if ascending { o } else { o.reverse() }
        });
        egui::ScrollArea::vertical().id_salt("mempool").auto_shrink([false, false]).show_rows(ui, 30.0, rows.len(), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for index in range {
                let (txid, (size, fee, time)) = rows[index];
                let cells = [
                    Cell::new(txid.clone()).mono(),
                    Cell::new(size.to_string()),
                    Cell::new(units::format_amount(i128::from(fee))).mono(),
                    Cell::new(format!("{:.2}", fee as f64 / size.max(1) as f64)),
                    Cell::new(if time > 0 { age_text(now - time) } else { "\u{2014}".to_owned() }),
                ];
                let r = table_row(ui, p, &cols, &widths, index, st.mempool_selected.as_ref() == Some(txid), 30.0, &cells);
                if r.clicked() || r.secondary_clicked() {
                    st.mempool_selected = Some(txid.clone());
                    let (rpc, id) = (env.rpc.clone(), txid.clone());
                    st.mempool_tx = Some((txid.clone(), Task::spawn(ctx, move || match rpc.call_words("getrawtransaction", &[id, "true".to_owned()]) {
                        Ok(v) => console_core::format_result(&v),
                        Err(e) => e.message,
                    })));
                }
                r.context_menu(|ui| {
                    if ui.button("Copy transaction ID").clicked() {
                        ui.ctx().copy_text(txid.clone());
                        ui.close_menu();
                    }
                });
            }
        });
        if rows.is_empty() {
            ui.label(muted(p, "The memory pool is empty."));
        }
    });
}

/// `createtransaction <file>`: builds (and signs) the transaction a text file describes.
fn create_from_file(env: &ToolsEnv<'_>, line: &str) -> (String, String) {
    let Some(wallet) = env.wallet else { return ("error".to_owned(), "Open a wallet first.".to_owned()) };
    let chain = super::wallet::LockedChain(std::sync::Arc::clone(env.node));
    let (height, block_time, mempool_spent) = {
        let state = super::host::lock(&env.node.state);
        let spent = state.pool().spent_inputs().into_iter().map(|(t, n)| (t.iter().map(|b| format!("{b:02x}")).collect::<String>(), n)).collect();
        {
            let (h, t) = state.node().tip_context();
            (h, t, spent)
        }
    };
    let levels = crate::mempool::fee::recommended_rates_per_kb(None, 6).unwrap_or((1000, 2000, 5000));
    let make = crate::wallet::createtx::CreateTxEnv { height, block_time, utxo_set: &chain, fee_levels_per_kb: levels, mempool_spent };
    let mut choose = |n: usize| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() as usize % n.max(1));
    match crate::wallet::createtx::run(line, &crate::wallet::payload::from_serde(wallet), Some(&make), true, &mut choose) {
        Ok(v) => ("result".to_owned(), console_core::format_result(&v)),
        Err(e) => ("error".to_owned(), e),
    }
}

/// `dumpprivkey` / `importprivkey` once the password is typed.
fn run_with_password(st: &mut ToolsState, env: &ToolsEnv<'_>, line: &str, password: &str) -> Result<String, String> {
    let net = crate::consensus::address::Network::MAINNET;
    let wallet = env.wallet.ok_or("Open a wallet first.")?;
    let path = std::path::PathBuf::from(wallet.get("_path").and_then(serde_json::Value::as_str).ok_or("The wallet file is not known.")?);
    if line.trim().to_lowercase().starts_with("dump") {
        let argument = crate::wallet::dumpkey_cmd::parse_command(line).map_err(|e| e.to_string())?;
        let row = crate::wallet::dumpkey_cmd::resolve_target(Some(wallet), &argument, &net).map_err(|e| e.to_string())?;
        let out = crate::wallet::dumpkey_cmd::dump_private_key(&path, password, &row, &net).map_err(|e| e.to_string())?;
        return Ok(serde_json::to_string_pretty(&out).unwrap_or_default());
    }
    let (key, addr_type, label, compression) = crate::wallet::importprivkey_cmd::parse_command(line).map_err(|e| e.to_string())?;
    let name = path.file_stem().and_then(|n| n.to_str()).ok_or("The wallet file is not known.")?;
    let chain = super::wallet::LockedChain(std::sync::Arc::clone(env.node));
    let compressed = match compression.as_str() {
        "compressed" => Some(true),
        "uncompressed" => Some(false),
        _ => None,
    };
    let done = crate::wallet::imported::import_private_key(env.data_dir, &net, name, password, &key, Some(addr_type.as_str()).filter(|t| !t.is_empty()), &label, Some(&chain), None, compressed).map_err(|e| e.to_string())?;
    st.updated = Some(done.wallet);
    Ok(format!("Imported {} ({}): {} unspent output(s).", done.address, done.addr_type, done.utxo_count))
}

fn run_console_line(st: &mut ToolsState, env: &ToolsEnv<'_>, ctx: &egui::Context, line: &str) {
    let text = crate::wallet::importprivkey_cmd::mask_secrets(line);
    if line.trim().is_empty() {
        return;
    }
    st.history.add(&text);
    st.console_log.push(("command".to_owned(), text));
    let lower = line.trim().to_lowercase();
    match lower.split_whitespace().next().unwrap_or("") {
        "clear" => {
            st.console_log.clear();
            return;
        }
        "help-console" => {
            st.console_log.push(("info".to_owned(), console_core::HELP_CONSOLE.to_owned()));
            return;
        }
        "dumpprivkey" | "importprivkey" => {
            let checked = if lower.starts_with("dump") {
                crate::wallet::dumpkey_cmd::parse_command(line).map(|_| ()).map_err(|e| e.to_string())
            } else {
                crate::wallet::importprivkey_cmd::parse_command(line).map(|_| ()).map_err(|e| e.to_string())
            };
            match checked {
                Err(e) => st.console_log.push(("error".to_owned(), e)),
                Ok(()) if env.wallet.is_none() => st.console_log.push(("error".to_owned(), "Open a wallet first.".to_owned())),
                Ok(()) => {
                    st.pending = Some(line.to_owned());
                    st.password.clear();
                    st.console_log.push(("info".to_owned(), "Enter the wallet password and press Enter (Esc cancels).".to_owned()));
                }
            }
            return;
        }
        "createtransaction" => {
            let out = create_from_file(env, line);
            st.console_log.push(out);
            return;
        }
        "getxpub" => {
            let words: Vec<&str> = line.split_whitespace().skip(1).collect();
            match crate::wallet::xpub::run(env.wallet, &words) {
                Ok(v) => st.console_log.push(("result".to_owned(), serde_json::to_string_pretty(&v).unwrap_or_default())),
                Err(e) => st.console_log.push(("error".to_owned(), console_core::format_error(&e.0, None))),
            }
            return;
        }
        _ => {}
    }
    let call = match console_core::parse(line) {
        Ok(c) => c,
        Err(e) => {
            st.console_log.push(("error".to_owned(), e.0));
            return;
        }
    };
    let rpc = env.rpc.clone();
    st.running = Some(Task::spawn(ctx, move || {
        let mut invoke = |name: &str, params: JsonValue| -> Result<JsonValue, console_core::RpcError> { rpc.call_named(name, &params).map_err(|e| console_core::RpcError::new(e.message, e.code)) };
        match console_core::evaluate(&call, &mut invoke, &LOCAL_COMMANDS) {
            Ok(v) => {
                let out = console_core::format_result(&v);
                if out.is_empty() { Vec::new() } else { vec![("result".to_owned(), out)] }
            }
            Err(e) => vec![("error".to_owned(), console_core::format_error(&e.message, e.code))],
        }
    }));
}

fn console_page(ui: &mut egui::Ui, st: &mut ToolsState, env: &ToolsEnv<'_>, ctx: &egui::Context) {
    if let Some(t) = &st.running {
        if let Some(lines) = t.take() {
            st.console_log.extend(lines);
            st.running = None;
        }
    }
    if st.console_log.len() > console_core::TRANSCRIPT_LIMIT {
        let cut = st.console_log.len() - console_core::TRANSCRIPT_LIMIT;
        st.console_log.drain(..cut);
    }
    let hint = console_core::signature_hint(&st.console_input, &[("getxpub", "getxpub ( account type )"), ("signmessage", "signmessage \"address\" \"message\"")]);
    egui::ScrollArea::vertical().stick_to_bottom(true).auto_shrink([false, false]).max_height((ui.available_height() - 70.0).max(80.0)).show(ui, |ui| {
        for (kind, text) in &st.console_log {
            let color = match kind.as_str() {
                "command" => Color32::from_rgb(110, 163, 255),
                "error" => env.p.error,
                "warning" => env.p.warn,
                "info" => env.p.muted,
                _ => env.p.text,
            };
            let shown = if kind == "command" { format!("> {text}") } else { text.clone() };
            ui.label(RichText::new(shown).monospace().color(color));
        }
    });
    ui.label(muted(env.p, hint));
    if let Some(line) = st.pending.clone() {
        let r = ui.add(egui::TextEdit::singleline(&mut st.password).password(true).desired_width(f32::INFINITY).hint_text("Wallet password"));
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            st.pending = None;
            st.password.clear();
        } else if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            let password = std::mem::take(&mut st.password);
            st.pending = None;
            st.focus_console = true;
            match run_with_password(st, env, &line, &password) {
                Ok(out) => st.console_log.push(("result".to_owned(), out)),
                Err(e) => st.console_log.push(("error".to_owned(), e)),
            }
        } else {
            r.request_focus();
        }
        return;
    }
    let input_id = egui::Id::new("tencoin_console_input");
    let resp = ui.add(egui::TextEdit::singleline(&mut st.console_input).id(input_id).desired_width(f32::INFINITY).hint_text("Type help for an overview of available commands"));
    if st.focus_console {
        resp.request_focus();
        st.focus_console = false;
    }
    // live suggestions (Bitcoin Core style): the commands that start with the word being typed
    // pressing the mouse on the list takes the focus from the input before the click is complete: the list must stay meanwhile
    let over_popup = st.popup.is_some_and(|r| ui.input(|i| i.pointer.interact_pos().is_some_and(|pos| r.contains(pos))));
    let (word_start, matches) = if resp.has_focus() || over_popup { console_core::completions(&st.console_input, &st.commands, 8) } else { (0, Vec::new()) };
    if matches.is_empty() || st.complete_sel >= matches.len() {
        st.complete_sel = 0;
    }
    let mut picked: Option<String> = None;
    if resp.has_focus() {
        let (up, down, tab, clear) = ui.input(|i| (i.key_pressed(egui::Key::ArrowUp), i.key_pressed(egui::Key::ArrowDown), i.key_pressed(egui::Key::Tab), i.modifiers.ctrl && i.key_pressed(egui::Key::L)));
        if !matches.is_empty() {
            if up {
                st.complete_sel = if st.complete_sel == 0 { matches.len() - 1 } else { st.complete_sel - 1 };
            }
            if down {
                st.complete_sel = (st.complete_sel + 1) % matches.len();
            }
            if tab {
                picked = matches.get(st.complete_sel).cloned();
            }
        } else {
            if up {
                if let Some(t) = st.history.previous(&st.console_input) {
                    st.console_input = t;
                }
            }
            if down {
                if let Some(t) = st.history.next() {
                    st.console_input = t;
                }
            }
        }
        if clear {
            st.console_log.clear();
        }
        if tab {
            resp.request_focus();
        }
    }
    if !matches.is_empty() {
        let screen = ui.ctx().screen_rect();
        let wanted = 26.0 * matches.len() as f32 + 14.0;
        let (below, above) = (screen.bottom() - resp.rect.bottom() - 4.0, resp.rect.top() - screen.top() - 4.0);
        let under = below >= wanted || below >= above;
        let room = (if under { below } else { above } - 14.0).max(40.0);
        let (pivot, pos) = if under { (egui::Align2::LEFT_TOP, resp.rect.left_bottom() + egui::vec2(0.0, 2.0)) } else { (egui::Align2::LEFT_BOTTOM, resp.rect.left_top() - egui::vec2(0.0, 2.0)) };
        let shown = egui::Area::new(egui::Id::new("console_suggestions")).order(egui::Order::Foreground).pivot(pivot).fixed_pos(pos).show(ctx, |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                egui::ScrollArea::vertical().max_height(room).show(ui, |ui| {
                ui.set_min_width(220.0);
                for (i, m) in matches.iter().enumerate() {
                    if ui.selectable_label(i == st.complete_sel, RichText::new(m).monospace()).clicked() {
                        picked = Some(m.clone());
                    }
                }
                });
            });
        });
        st.popup = Some(shown.response.rect);
    } else {
        st.popup = None;
    }
    if let Some(m) = picked {
        let head: String = st.console_input.chars().take(word_start).collect();
        st.console_input = format!("{head}{m} ");
        st.complete_sel = 0;
        st.popup = None;
        // back to the input, with the cursor after the completed word
        let mut state = egui::TextEdit::load_state(ui.ctx(), input_id).unwrap_or_default();
        state.cursor.set_char_range(Some(egui::text::CCursorRange::one(egui::text::CCursor::new(st.console_input.chars().count()))));
        state.store(ui.ctx(), input_id);
        resp.request_focus();
    }
    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
        let line = std::mem::take(&mut st.console_input);
        run_console_line(st, env, ctx, &line);
        resp.request_focus();
    }
}

/// The window.
pub fn show(ctx: &egui::Context, st: &mut ToolsState, env: &ToolsEnv<'_>) -> ToolAction {
    let mut action = st.updated.take().map_or(ToolAction::None, ToolAction::WalletUpdated);
    let open = !super::widgets::OsWin::new(NODE_WINDOW, [680.0, 440.0]).min([640.0, 420.0]).no_scroll().show(ctx, |ui| {
        ui.horizontal(|ui| {
            for (page, name) in [(ToolPage::Information, "Information"), (ToolPage::Console, "Console"), (ToolPage::Mempool, "Mempool"), (ToolPage::Peers, "Peers")] {
                if ui.selectable_label(st.page == page, RichText::new(name).size(15.0)).clicked() {
                    st.page = page;
                    st.focus_console = page == ToolPage::Console;
                }
            }
        });
        ui.separator();
        match st.page {
            ToolPage::Information => info_page(ui, env),
            ToolPage::Peers => action = peers_page(ui, st, env, ctx),
            ToolPage::Mempool => mempool_page(ui, st, env, ctx),
            ToolPage::Console => console_page(ui, st, env, ctx),
        }
    });
    st.open = open;
    action
}