#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::Arc;
use std::thread;

use appmover_core::backup::BackupCompression;
use appmover_core::format;
use appmover_core::native;
use appmover_core::{
    AppMoveEngine, AppMoverSettings, BackupArchiveService, BatchMoveItem, BatchQueueRunner,
    CompanionDataFinder, DestinationNameHelper, DiscoveredJunction, DriveInfoModel,
    FileSystemScanner, InstalledAppInfo, InstalledAppScanner, JunctionManagerService,
    KnownUserFolderInfo, LinkHealthStatus, MoveHistoryStore, MoveRecordWithHealth,
    OfflineAppInfo, OfflineWindowsInstall, OfflineWindowsService, SettingsStore, SpaceScanEntry,
    UwpAndKnownFolderService, UwpAppInfo,
};
use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("App Mover 2.0")
            .with_inner_size([1240.0, 800.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "App Mover 2.0",
        options,
        Box::new(|cc| {
            configure_theme(&cc.egui_ctx);
            Ok(Box::new(AppMoverApp::new()))
        }),
    )
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = egui::Color32::from_rgb(18, 21, 28);
    visuals.window_fill = egui::Color32::from_rgb(24, 28, 36);
    visuals.extreme_bg_color = egui::Color32::from_rgb(13, 15, 20);
    visuals.selection.bg_fill = egui::Color32::from_rgb(56, 132, 244);
    ctx.set_visuals(visuals);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Apps,
    Drives,
    Queue,
    History,
    Junctions,
    StoreAndFolders,
    Offline,
    Backup,
    Settings,
}

enum WorkerMsg {
    Status(String),
    Progress(f32, String),
    Apps(Vec<InstalledAppInfo>),
    Subfolders(Vec<SpaceScanEntry>),
    Companions(String, Vec<appmover_core::CompanionDataFolder>),
    Junctions(Vec<DiscoveredJunction>),
    UwpApps(Vec<UwpAppInfo>, Option<String>),
    UserFolders(Vec<KnownUserFolderInfo>),
    OfflineInstalls(Vec<OfflineWindowsInstall>),
    OfflineApps(Vec<OfflineAppInfo>),
    QueueDone(Vec<BatchMoveItem>, String),
    Done(String, bool),
}

struct AppMoverApp {
    tab: Tab,
    settings_store: SettingsStore,
    settings: AppMoverSettings,
    history_store: MoveHistoryStore,
    drives: Vec<DriveInfoModel>,
    apps: Vec<InstalledAppInfo>,
    selected_apps: HashSet<String>,
    app_filter: String,
    app_drive_filter: String,
    app_min_mb: String,
    exact_sizes: bool,

    // Companions modal/panel
    companion_title: String,
    companions: Vec<appmover_core::CompanionDataFolder>,

    // Drives & subfolder scan
    scan_root: String,
    scan_results: Vec<SpaceScanEntry>,

    // Queue
    queue: Vec<BatchMoveItem>,
    dest_root: String,
    dry_run: bool,
    verify_hashes: bool,
    continue_on_error: bool,

    // History
    history: Vec<MoveRecordWithHealth>,

    // Junctions
    junction_root: String,
    junction_depth: String,
    junctions: Vec<DiscoveredJunction>,
    relink_path: String,
    relink_target: String,
    remap_old: String,
    remap_new: String,

    // Store & Known Folders
    uwp_apps: Vec<UwpAppInfo>,
    uwp_target_drive: String,
    uwp_error: String,
    user_folders: Vec<KnownUserFolderInfo>,
    user_folder_dest: String,

    // Offline OS
    offline_installs: Vec<OfflineWindowsInstall>,
    offline_root: String,
    offline_apps: Vec<OfflineAppInfo>,
    offline_dest: String,
    offline_move: bool,
    offline_boot_target: String,

    // Backup
    backup_src: String,
    backup_out: String,
    backup_name: String,
    backup_password: String,
    backup_level: usize,
    restore_archive: String,
    restore_dest: String,
    restore_password: String,
    restore_overwrite: bool,

    // Settings input
    new_custom_dir: String,

    // Async state
    busy: bool,
    progress_frac: f32,
    status_text: String,
    status_is_error: bool,
    cancel: Arc<AtomicBool>,
    rx: Option<Receiver<WorkerMsg>>,
    is_admin: bool,
}

impl AppMoverApp {
    fn new() -> Self {
        let settings_store = SettingsStore::default();
        let settings = settings_store.load();
        let history_store = MoveHistoryStore::default();
        let drives = FileSystemScanner::new().get_drives();
        let history = history_store.get_all_with_health();
        let default_dest = if !settings.default_destination_folder.is_empty() {
            settings.default_destination_folder.clone()
        } else {
            drives
                .iter()
                .nth(1)
                .or_else(|| drives.first())
                .map(|d| format!("{}MovedApps", d.name))
                .unwrap_or_default()
        };
        let default_scan = drives
            .first()
            .map(|d| d.name.clone())
            .unwrap_or_else(|| ".".to_string());

        Self {
            tab: Tab::Apps,
            settings_store,
            settings,
            history_store,
            drives,
            apps: Vec::new(),
            selected_apps: HashSet::new(),
            app_filter: String::new(),
            app_drive_filter: String::new(),
            app_min_mb: String::new(),
            exact_sizes: false,
            companion_title: String::new(),
            companions: Vec::new(),
            scan_root: default_scan.clone(),
            scan_results: Vec::new(),
            queue: Vec::new(),
            dest_root: default_dest,
            dry_run: false,
            verify_hashes: false,
            continue_on_error: true,
            history,
            junction_root: default_scan,
            junction_depth: "4".to_string(),
            junctions: Vec::new(),
            relink_path: String::new(),
            relink_target: String::new(),
            remap_old: "F".to_string(),
            remap_new: "G".to_string(),
            uwp_apps: Vec::new(),
            uwp_target_drive: "D:\\".to_string(),
            uwp_error: String::new(),
            user_folders: Vec::new(),
            user_folder_dest: String::new(),
            offline_installs: Vec::new(),
            offline_root: String::new(),
            offline_apps: Vec::new(),
            offline_dest: String::new(),
            offline_move: false,
            offline_boot_target: String::new(),
            backup_src: String::new(),
            backup_out: String::new(),
            backup_name: String::new(),
            backup_password: String::new(),
            backup_level: 2,
            restore_archive: String::new(),
            restore_dest: String::new(),
            restore_password: String::new(),
            restore_overwrite: false,
            new_custom_dir: String::new(),
            busy: false,
            progress_frac: 0.0,
            status_text: "Ready.".to_string(),
            status_is_error: false,
            cancel: Arc::new(AtomicBool::new(false)),
            rx: None,
            is_admin: native::privilege::is_administrator(),
        }
    }

    fn spawn_job(&mut self, msg: &str, f: impl FnOnce(std::sync::mpsc::Sender<WorkerMsg>, Arc<AtomicBool>) + Send + 'static) {
        if self.busy {
            return;
        }
        let (tx, rx) = channel();
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        self.rx = Some(rx);
        self.busy = true;
        self.progress_frac = 0.0;
        self.status_text = msg.to_string();
        self.status_is_error = false;
        thread::spawn(move || f(tx, cancel));
    }

    fn poll_worker(&mut self) {
        let mut finished = false;
        let mut refresh = false;
        if let Some(rx) = self.rx.as_ref() {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    WorkerMsg::Status(s) => self.status_text = s,
                    WorkerMsg::Progress(p, s) => {
                        self.progress_frac = p;
                        self.status_text = s;
                    }
                    WorkerMsg::Apps(apps) => {
                        let count = apps.len();
                        self.apps = apps;
                        self.status_text = format!("Found {count} installed app(s).");
                        finished = true;
                    }
                    WorkerMsg::Subfolders(entries) => {
                        let count = entries.len();
                        self.scan_results = entries;
                        self.status_text = format!("Scanned {count} subfolder(s).");
                        finished = true;
                    }
                    WorkerMsg::Companions(title, list) => {
                        self.status_text = format!("Found {} companion folder(s) for '{title}'.", list.len());
                        self.companion_title = title;
                        self.companions = list;
                        finished = true;
                    }
                    WorkerMsg::Junctions(list) => {
                        let broken = list.iter().filter(|j| !j.is_target_valid).count();
                        self.status_text = format!("Found {} junction(s) ({broken} broken).", list.len());
                        self.junctions = list;
                        finished = true;
                    }
                    WorkerMsg::UwpApps(list, err) => {
                        self.uwp_error = err.clone().unwrap_or_default();
                        self.status_text = err.unwrap_or_else(|| format!("Found {} Store app(s).", list.len()));
                        self.uwp_apps = list;
                        finished = true;
                    }
                    WorkerMsg::UserFolders(list) => {
                        self.status_text = format!("Loaded {} user folder(s).", list.len());
                        self.user_folders = list;
                        finished = true;
                    }
                    WorkerMsg::OfflineInstalls(list) => {
                        if let Some(first) = list.first()
                            && self.offline_root.is_empty()
                        {
                            self.offline_root = first.root_path.clone();
                        }
                        self.status_text = format!("Detected {} offline Windows install(s).", list.len());
                        self.offline_installs = list;
                        finished = true;
                    }
                    WorkerMsg::OfflineApps(list) => {
                        self.status_text = format!("Found {} offline app(s).", list.len());
                        self.offline_apps = list;
                        finished = true;
                    }
                    WorkerMsg::QueueDone(items, summary) => {
                        self.queue = items;
                        self.status_text = summary;
                        refresh = true;
                        finished = true;
                    }
                    WorkerMsg::Done(msg, is_err) => {
                        self.status_text = msg;
                        self.status_is_error = is_err;
                        refresh = true;
                        finished = true;
                    }
                }
            }
        }
        if refresh {
            self.refresh_drives_and_history();
        }
        if finished {
            self.busy = false;
            self.rx = None;
            self.progress_frac = 0.0;
        }
    }

    fn refresh_drives_and_history(&mut self) {
        self.drives = FileSystemScanner::new().get_drives();
        self.history = self.history_store.get_all_with_health();
    }

    fn enqueue_path(&mut self, name: &str, source_path: &str, size: Option<u64>) {
        if self.dest_root.trim().is_empty() {
            self.status_text = "Set a Destination folder first in the Queue tab.".to_string();
            self.status_is_error = true;
            return;
        }
        let reserved: Vec<String> = self
            .queue
            .iter()
            .map(|q| q.destination_path.clone())
            .collect();
        let dest = DestinationNameHelper::build_unique_destination_path(
            &self.dest_root,
            source_path,
            Some(name),
            &reserved,
        );
        self.queue
            .push(BatchMoveItem::new(name, source_path, dest, size));
        self.status_text = format!("Queued '{name}' -> {}", self.dest_root);
        self.status_is_error = false;
    }
}

impl eframe::App for AppMoverApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_worker();
        if self.busy {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(80));
        }

        // Top bar
        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("App Mover 2.0");
                ui.label(egui::RichText::new("Rust").small().color(egui::Color32::from_rgb(130, 185, 255)));
                ui.separator();
                let priv_text = if self.is_admin {
                    egui::RichText::new("Administrator").color(egui::Color32::from_rgb(120, 220, 140))
                } else {
                    egui::RichText::new("Standard User").color(egui::Color32::GRAY)
                };
                ui.label(priv_text);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.busy && ui.button("Cancel").clicked() {
                        self.cancel.store(true, Ordering::Relaxed);
                    }
                    if ui.button("Refresh Drives").clicked() {
                        self.refresh_drives_and_history();
                    }
                });
            });
        });

        // Bottom status bar
        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                let color = if self.status_is_error {
                    egui::Color32::from_rgb(245, 110, 110)
                } else {
                    egui::Color32::LIGHT_GRAY
                };
                ui.label(egui::RichText::new(&self.status_text).color(color));
                if self.busy {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(egui::Spinner::new());
                        if self.progress_frac > 0.0 {
                            ui.add(egui::ProgressBar::new(self.progress_frac).desired_width(180.0));
                        }
                    });
                }
            });
        });

        // Left navigation rail
        egui::Panel::left("nav_rail").resizable(false).default_size(170.0).show(ui, |ui| {
            ui.add_space(6.0);
            let nav_items = [
                (Tab::Apps, "Installed Apps"),
                (Tab::Drives, "Drives & Scan"),
                (Tab::Queue, "Queue & Move"),
                (Tab::History, "Move History"),
                (Tab::Junctions, "Junction Repair"),
                (Tab::StoreAndFolders, "Store & Folders"),
                (Tab::Offline, "Offline OS"),
                (Tab::Backup, "Backup & Encrypt"),
                (Tab::Settings, "Settings"),
            ];
            for (t, label) in nav_items {
                let text = if t == Tab::Queue && !self.queue.is_empty() {
                    format!("{label} ({})", self.queue.len())
                } else {
                    label.to_string()
                };
                if ui.selectable_label(self.tab == t, text).clicked() {
                    self.tab = t;
                }
            }
        });

        // Main panel
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Apps => self.ui_apps(ui),
            Tab::Drives => self.ui_drives(ui),
            Tab::Queue => self.ui_queue(ui),
            Tab::History => self.ui_history(ui),
            Tab::Junctions => self.ui_junctions(ui),
            Tab::StoreAndFolders => self.ui_store_and_folders(ui),
            Tab::Offline => self.ui_offline(ui),
            Tab::Backup => self.ui_backup(ui),
            Tab::Settings => self.ui_settings(ui),
        });
    }
}

impl AppMoverApp {
    fn ui_apps(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Installed Apps & Games");
            ui.checkbox(&mut self.exact_sizes, "Calculate exact sizes");
            if ui.add_enabled(!self.busy, egui::Button::new("Scan Apps")).clicked() {
                let exact = self.exact_sizes;
                let custom = self.settings.custom_scan_folders.clone();
                let start_menu = self.settings.scan_start_menu_shortcuts;
                self.spawn_job("Scanning installed apps...", move |tx, cancel| {
                    let apps = InstalledAppScanner::new().scan_installed_apps(
                        exact,
                        &custom,
                        start_menu,
                        Some(&cancel),
                        Some(&|m| {
                            let _ = tx.send(WorkerMsg::Status(m.to_string()));
                        }),
                    );
                    let _ = tx.send(WorkerMsg::Apps(apps));
                });
            }
            if !self.selected_apps.is_empty()
                && ui.button(format!("Queue Selected ({})", self.selected_apps.len())).clicked()
            {
                let to_queue: Vec<(String, String, Option<u64>)> = self
                    .apps
                    .iter()
                    .filter(|a| self.selected_apps.contains(&a.install_location) && !a.is_already_moved)
                    .map(|a| (a.name.clone(), a.install_location.clone(), a.size_bytes))
                    .collect();
                for (n, p, sz) in to_queue {
                    self.enqueue_path(&n, &p, sz);
                }
                self.selected_apps.clear();
            }
        });

        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.app_filter);
            ui.label("Drive:");
            ui.add(egui::TextEdit::singleline(&mut self.app_drive_filter).desired_width(60.0));
            ui.label("Min MB:");
            ui.add(egui::TextEdit::singleline(&mut self.app_min_mb).desired_width(70.0));
        });

        ui.separator();

        let filter_l = self.app_filter.to_ascii_lowercase();
        let drive_l = self.app_drive_filter.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        let min_bytes: u64 = self
            .app_min_mb
            .parse::<f64>()
            .ok()
            .filter(|&m| m > 0.0)
            .map(|m| (m * 1024.0 * 1024.0) as u64)
            .unwrap_or(0);

        let mut companion_req: Option<InstalledAppInfo> = None;
        let mut queue_req: Option<(String, String, Option<u64>)> = None;
        let mut backup_req: Option<(String, String)> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("apps_grid")
                .striped(true)
                .num_columns(6)
                .show(ui, |ui| {
                    ui.strong("");
                    ui.strong("Name");
                    ui.strong("Source");
                    ui.strong("Size");
                    ui.strong("Status");
                    ui.strong("Actions");
                    ui.end_row();

                    for app in &self.apps {
                        if !filter_l.is_empty()
                            && !app.name.to_ascii_lowercase().contains(&filter_l)
                            && !app.source.to_ascii_lowercase().contains(&filter_l)
                            && !app.install_location.to_ascii_lowercase().contains(&filter_l)
                        {
                            continue;
                        }
                        if !drive_l.is_empty()
                            && !app.install_location.to_ascii_lowercase().starts_with(&drive_l)
                        {
                            continue;
                        }
                        if min_bytes > 0 && app.size_bytes.unwrap_or(0) < min_bytes {
                            continue;
                        }

                        let mut checked = self.selected_apps.contains(&app.install_location);
                        if ui.checkbox(&mut checked, "").changed() {
                            if checked {
                                self.selected_apps.insert(app.install_location.clone());
                            } else {
                                self.selected_apps.remove(&app.install_location);
                            }
                        }
                        ui.label(&app.name).on_hover_text(&app.install_location);
                        ui.label(&app.source);
                        ui.label(
                            app.size_bytes
                                .map(format::format_bytes)
                                .unwrap_or_else(|| "—".to_string()),
                        );
                        ui.label(if app.is_already_moved {
                            "Moved"
                        } else if app.requires_elevation {
                            "Admin"
                        } else {
                            "Ready"
                        });
                        ui.horizontal(|ui| {
                            if !app.is_already_moved && ui.small_button("Queue").clicked() {
                                queue_req = Some((
                                    app.name.clone(),
                                    app.install_location.clone(),
                                    app.size_bytes,
                                ));
                            }
                            if ui.small_button("Companions").clicked() {
                                companion_req = Some(app.clone());
                            }
                            if ui.small_button("Backup").clicked() {
                                backup_req = Some((app.name.clone(), app.install_location.clone()));
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some((n, p, sz)) = queue_req {
            self.enqueue_path(&n, &p, sz);
        }
        if let Some(app) = companion_req {
            let name = app.name.clone();
            self.spawn_job(&format!("Finding companions for '{name}'..."), move |tx, cancel| {
                let list = CompanionDataFinder::new(None).find_for_app(&app, Some(&cancel));
                let _ = tx.send(WorkerMsg::Companions(name, list));
            });
        }
        if let Some((n, p)) = backup_req {
            self.backup_name = n;
            self.backup_src = p;
            self.tab = Tab::Backup;
        }

        if !self.companions.is_empty() {
            ui.separator();
            ui.horizontal(|ui| {
                ui.strong(format!("Companion data for '{}'", self.companion_title));
                if ui.small_button("Close").clicked() {
                    self.companions.clear();
                }
            });
            let mut add_comp: Option<(String, String, u64)> = None;
            for c in &self.companions {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} [{}] — {}",
                        c.name,
                        c.category,
                        format::format_bytes(c.size_bytes)
                    ));
                    ui.label(egui::RichText::new(&c.full_path).weak());
                    if !c.is_junction && ui.small_button("Queue").clicked() {
                        add_comp = Some((c.name.clone(), c.full_path.clone(), c.size_bytes));
                    }
                });
            }
            if let Some((n, p, sz)) = add_comp {
                self.enqueue_path(&n, &p, Some(sz));
            }
        }
    }

    fn ui_drives(&mut self, ui: &mut egui::Ui) {
        ui.heading("Drives");
        for d in &self.drives {
            ui.horizontal(|ui| {
                let label = if d.volume_label.is_empty() {
                    "(Local Disk)"
                } else {
                    &d.volume_label
                };
                ui.strong(format!("{} {label}", d.name));
                let frac = (d.used_percent() / 100.0) as f32;
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_width(240.0)
                        .text(format!(
                            "{:.1}% used — {} free / {}",
                            d.used_percent(),
                            format::format_bytes(d.free_bytes),
                            format::format_bytes(d.total_bytes)
                        )),
                );
                ui.label(&d.drive_format);
            });
        }

        ui.separator();
        ui.heading("Folder Size Analyzer");
        ui.horizontal(|ui| {
            ui.text_edit_singleline(&mut self.scan_root);
            if ui.button("Browse").clicked()
                && let Some(p) = rfd::FileDialog::new().pick_folder()
            {
                self.scan_root = p.to_string_lossy().into_owned();
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Scan")).clicked() {
                let root = self.scan_root.clone();
                self.spawn_job(&format!("Scanning '{root}'..."), move |tx, cancel| {
                    let list = FileSystemScanner::new().scan_subfolders(
                        &root,
                        30,
                        Some(&cancel),
                        Some(&|m| {
                            let _ = tx.send(WorkerMsg::Status(m.to_string()));
                        }),
                    );
                    let _ = tx.send(WorkerMsg::Subfolders(list));
                });
            }
        });

        let mut add_item: Option<(String, String, u64)> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("scan_grid").striped(true).num_columns(4).show(ui, |ui| {
                ui.strong("Size");
                ui.strong("Files");
                ui.strong("Folder");
                ui.strong("Action");
                ui.end_row();
                for e in &self.scan_results {
                    ui.label(format::format_bytes(e.size_bytes));
                    ui.label(format::format_thousands(e.file_count));
                    ui.label(&e.name).on_hover_text(&e.full_path);
                    if e.is_junction {
                        ui.label(format!("[Junction -> {}]", e.junction_target.as_deref().unwrap_or("")));
                    } else if ui.small_button("Queue Move").clicked() {
                        add_item = Some((e.name.clone(), e.full_path.clone(), e.size_bytes));
                    }
                    ui.end_row();
                }
            });
        });
        if let Some((n, p, sz)) = add_item {
            self.enqueue_path(&n, &p, Some(sz));
        }
    }

    fn ui_queue(&mut self, ui: &mut egui::Ui) {
        ui.heading("Batch Move Queue");
        ui.horizontal(|ui| {
            ui.label("Destination root:");
            ui.text_edit_singleline(&mut self.dest_root);
            if ui.button("Browse").clicked()
                && let Some(p) = rfd::FileDialog::new().pick_folder()
            {
                self.dest_root = p.to_string_lossy().into_owned();
            }
            if ui.button("Add Custom Folder").clicked()
                && let Some(p) = rfd::FileDialog::new().pick_folder()
            {
                let s = p.to_string_lossy().into_owned();
                let name = format::file_name_of(&s);
                self.enqueue_path(&name, &s, None);
            }
        });

        ui.horizontal(|ui| {
            ui.checkbox(&mut self.dry_run, "Dry run");
            ui.checkbox(&mut self.verify_hashes, "Verify SHA-256");
            ui.checkbox(&mut self.continue_on_error, "Continue on error");
            if ui.add_enabled(!self.busy && !self.queue.is_empty(), egui::Button::new("Run Queue")).clicked() {
                let mut items = self.queue.clone();
                let dry = self.dry_run;
                let verify = self.verify_hashes;
                let cont = self.continue_on_error;
                let hist = self.history_store.clone();
                self.spawn_job("Running move queue...", move |tx, cancel| {
                    let engine = AppMoveEngine::new(Some(hist), None);
                    let runner = BatchQueueRunner::new(&engine);
                    let mut on_state = |item: &BatchMoveItem| {
                        let _ = tx.send(WorkerMsg::Status(format!(
                            "[{}] {}: {}",
                            item.status, item.display_name, item.status_message
                        )));
                    };
                    let summary = runner.run(
                        &mut items,
                        dry,
                        verify,
                        cont,
                        Some(&cancel),
                        None,
                        Some(&mut on_state),
                    );
                    let _ = tx.send(WorkerMsg::QueueDone(
                        items,
                        format!(
                            "Queue done: {} succeeded, {} failed, {} skipped.",
                            summary.succeeded, summary.failed, summary.skipped
                        ),
                    ));
                });
            }
            if ui.button("Clear").clicked() {
                self.queue.clear();
            }
        });

        let proj = AppMoveEngine::calculate_space_projections(&self.queue, &self.drives);
        if !proj.is_empty() {
            ui.separator();
            ui.strong("Projected Drive Free Space:");
            ui.horizontal(|ui| {
                for p in &proj {
                    let sign = if p.delta_bytes >= 0 { "+" } else { "" };
                    let color = if p.has_insufficient_space() {
                        egui::Color32::from_rgb(245, 110, 110)
                    } else {
                        egui::Color32::LIGHT_GREEN
                    };
                    ui.label(
                        egui::RichText::new(format!(
                            "{} {sign}{} -> {} free",
                            p.drive_name,
                            format::format_bytes_signed(p.delta_bytes),
                            format::format_bytes_signed(p.projected_free_bytes())
                        ))
                        .color(color),
                    );
                }
            });
        }

        ui.separator();
        let mut remove_idx: Option<usize> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, item) in self.queue.iter().enumerate() {
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong(&item.display_name);
                        ui.label(format!("[{}]", item.status));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !self.busy && ui.small_button("Remove").clicked() {
                                remove_idx = Some(i);
                            }
                        });
                    });
                    ui.label(egui::RichText::new(format!("{} -> {}", item.source_path, item.destination_path)).weak());
                    ui.label(&item.status_message);
                });
            }
        });
        if let Some(i) = remove_idx {
            self.queue.remove(i);
        }
    }

    fn ui_history(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Move History & Health");
            if ui.button("Refresh").clicked() {
                self.history = self.history_store.get_all_with_health();
            }
        });
        ui.separator();

        let mut restore_req: Option<appmover_core::MoveRecord> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for entry in &self.history {
                let r = &entry.record;
                let color = match entry.health {
                    LinkHealthStatus::Healthy => egui::Color32::from_rgb(120, 220, 140),
                    LinkHealthStatus::Restored => egui::Color32::GRAY,
                    _ => egui::Color32::from_rgb(245, 110, 110),
                };
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong(&r.display_name);
                        ui.label(egui::RichText::new(entry.health.to_string()).color(color));
                        ui.label(format!("({})", format::format_bytes(r.size_bytes)));
                        if entry.can_restore()
                            && ui.add_enabled(!self.busy, egui::Button::new("Restore")).clicked()
                        {
                            restore_req = Some(r.clone());
                        }
                    });
                    ui.label(egui::RichText::new(format!("Original: {}", r.original_path)).weak());
                    ui.label(egui::RichText::new(format!("Moved to: {}", r.destination_path)).weak());
                    ui.label(&entry.health_details);
                });
            }
        });
        if let Some(rec) = restore_req {
            let hist = self.history_store.clone();
            let verify = self.verify_hashes;
            self.spawn_job(&format!("Restoring '{}'...", rec.display_name), move |tx, cancel| {
                let res = AppMoveEngine::new(Some(hist), None).restore_record(
                    &rec,
                    false,
                    verify,
                    Some(&cancel),
                    Some(&|p| {
                        let _ = tx.send(WorkerMsg::Progress(
                            (p.percent_complete() / 100.0) as f32,
                            p.message.clone(),
                        ));
                    }),
                );
                let _ = tx.send(WorkerMsg::Done(res.message, !res.success));
            });
        }
    }

    fn ui_junctions(&mut self, ui: &mut egui::Ui) {
        ui.heading("NTFS Junction Scanner & Repair");
        ui.horizontal(|ui| {
            ui.label("Root:");
            ui.text_edit_singleline(&mut self.junction_root);
            ui.label("Depth:");
            ui.add(egui::TextEdit::singleline(&mut self.junction_depth).desired_width(40.0));
            if ui.add_enabled(!self.busy, egui::Button::new("Scan Junctions")).clicked() {
                let root = self.junction_root.clone();
                let depth = self.junction_depth.parse().unwrap_or(4);
                let hist = self.history_store.clone();
                self.spawn_job("Scanning NTFS junctions...", move |tx, cancel| {
                    let list = JunctionManagerService::new(Some(hist)).scan_junctions(
                        &root,
                        depth,
                        Some(&cancel),
                        Some(&|m| {
                            let _ = tx.send(WorkerMsg::Status(m.to_string()));
                        }),
                    );
                    let _ = tx.send(WorkerMsg::Junctions(list));
                });
            }
        });

        ui.horizontal(|ui| {
            ui.label("Bulk remap drive letter:");
            ui.add(egui::TextEdit::singleline(&mut self.remap_old).desired_width(30.0));
            ui.label("->");
            ui.add(egui::TextEdit::singleline(&mut self.remap_new).desired_width(30.0));
            if ui.add_enabled(!self.busy && !self.junctions.is_empty(), egui::Button::new("Remap")).clicked()
                && let (Some(old_c), Some(new_c)) = (self.remap_old.chars().next(), self.remap_new.chars().next())
            {
                let list = self.junctions.clone();
                let hist = self.history_store.clone();
                self.spawn_job("Remapping drive letters...", move |tx, _cancel| {
                    let (ok, skip, _) = JunctionManagerService::new(Some(hist))
                        .bulk_remap_drive_letter(&list, old_c, new_c);
                    let _ = tx.send(WorkerMsg::Done(
                        format!("Drive remap complete: {ok} repaired, {skip} skipped."),
                        false,
                    ));
                });
            }
        });

        ui.horizontal(|ui| {
            ui.label("Re-link:");
            ui.text_edit_singleline(&mut self.relink_path);
            ui.label("->");
            ui.text_edit_singleline(&mut self.relink_target);
            if ui.button("Apply").clicked() {
                let res = JunctionManagerService::new(Some(self.history_store.clone()))
                    .relink_junction(&self.relink_path, &self.relink_target);
                self.status_text = res.message;
                self.status_is_error = !res.success;
            }
        });

        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for j in &self.junctions {
                let color = if j.is_target_valid {
                    egui::Color32::from_rgb(120, 220, 140)
                } else {
                    egui::Color32::from_rgb(245, 110, 110)
                };
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(j.status()).color(color));
                    ui.label(&j.junction_path);
                    ui.label("->");
                    ui.label(&j.target_path);
                    if ui.small_button("Load").clicked() {
                        self.relink_path = j.junction_path.clone();
                        self.relink_target = j.target_path.clone();
                    }
                });
            }
        });
    }

    fn ui_store_and_folders(&mut self, ui: &mut egui::Ui) {
        ui.heading("Microsoft Store / UWP Apps");
        ui.horizontal(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("List Store Apps")).clicked() {
                self.spawn_job("Listing Store apps...", move |tx, _cancel| {
                    let (list, err) = UwpAndKnownFolderService::new(None).list_movable_uwp_apps();
                    let _ = tx.send(WorkerMsg::UwpApps(list, err));
                });
            }
            ui.label("Target drive:");
            ui.add(egui::TextEdit::singleline(&mut self.uwp_target_drive).desired_width(60.0));
        });
        if !self.uwp_error.is_empty() {
            ui.label(egui::RichText::new(&self.uwp_error).color(egui::Color32::from_rgb(245, 170, 90)));
        }
        let mut uwp_move_pkg: Option<String> = None;
        for a in &self.uwp_apps {
            ui.horizontal(|ui| {
                ui.label(format!("{} [{}]", a.name, a.volume_name));
                if ui.small_button("Move").clicked() {
                    uwp_move_pkg = Some(a.package_full_name.clone());
                }
            });
        }
        if let Some(pkg) = uwp_move_pkg {
            let drv = self.uwp_target_drive.clone();
            self.spawn_job(&format!("Moving {pkg}..."), move |tx, _cancel| {
                let res = UwpAndKnownFolderService::new(None).move_uwp_app_to_drive(&pkg, &drv, None);
                let _ = tx.send(WorkerMsg::Done(res.message, !res.success));
            });
        }

        ui.separator();
        ui.heading("Windows Standard User Folders");
        ui.horizontal(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("Load Folders")).clicked() {
                self.spawn_job("Loading user folders...", move |tx, cancel| {
                    let list = UwpAndKnownFolderService::new(None)
                        .get_known_user_folders(true, Some(&cancel));
                    let _ = tx.send(WorkerMsg::UserFolders(list));
                });
            }
            ui.label("New path:");
            ui.text_edit_singleline(&mut self.user_folder_dest);
        });
        let mut relocate_f: Option<KnownUserFolderInfo> = None;
        for f in &self.user_folders {
            ui.horizontal(|ui| {
                let sz = f.size_bytes.map(format::format_bytes).unwrap_or_else(|| "—".into());
                ui.strong(&f.display_name);
                ui.label(sz);
                ui.label(egui::RichText::new(&f.current_path).weak());
                if !self.user_folder_dest.trim().is_empty() && ui.small_button("Relocate").clicked() {
                    relocate_f = Some(f.clone());
                }
            });
        }
        if let Some(folder) = relocate_f {
            let dest = self.user_folder_dest.clone();
            self.spawn_job(&format!("Relocating {}...", folder.display_name), move |tx, cancel| {
                let res = UwpAndKnownFolderService::new(None).relocate_known_user_folder(
                    &folder,
                    &dest,
                    true,
                    Some(&cancel),
                    None,
                );
                let _ = tx.send(WorkerMsg::Done(res.message, !res.success));
            });
        }
    }

    fn ui_offline(&mut self, ui: &mut egui::Ui) {
        ui.heading("Offline Windows Installations");
        ui.horizontal(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("Auto-Detect")).clicked() {
                let hist = self.history_store.clone();
                self.spawn_job("Detecting offline Windows drives...", move |tx, _cancel| {
                    let list = OfflineWindowsService::new(
                        Some(AppMoveEngine::new(Some(hist), None)),
                        None,
                    )
                    .detect_offline_installs();
                    let _ = tx.send(WorkerMsg::OfflineInstalls(list));
                });
            }
            ui.label("Root:");
            ui.text_edit_singleline(&mut self.offline_root);
            if ui.add_enabled(!self.busy, egui::Button::new("Scan Offline Apps")).clicked() {
                let root = self.offline_root.clone();
                let hist = self.history_store.clone();
                self.spawn_job(&format!("Scanning offline OS '{root}'..."), move |tx, cancel| {
                    let svc = OfflineWindowsService::new(
                        Some(AppMoveEngine::new(Some(hist), None)),
                        None,
                    );
                    if let Some(inst) = svc.inspect_offline_root(&root) {
                        let list = svc.scan_offline_apps(&inst, false, Some(&cancel), None);
                        let _ = tx.send(WorkerMsg::OfflineApps(list));
                    } else {
                        let _ = tx.send(WorkerMsg::Done(
                            format!("No Windows installation found at '{root}'."),
                            true,
                        ));
                    }
                });
            }
        });

        ui.horizontal(|ui| {
            ui.label("Destination:");
            ui.text_edit_singleline(&mut self.offline_dest);
            ui.checkbox(&mut self.offline_move, "Move (not copy)");
            ui.label("Boot-time link target:");
            ui.text_edit_singleline(&mut self.offline_boot_target);
        });

        ui.separator();
        let mut transfer_req: Option<OfflineAppInfo> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for a in &self.offline_apps {
                ui.horizontal(|ui| {
                    ui.strong(&a.name);
                    ui.label(&a.source);
                    ui.label(egui::RichText::new(&a.full_path).weak());
                    if !self.offline_dest.trim().is_empty() && ui.small_button("Transfer").clicked() {
                        transfer_req = Some(a.clone());
                    }
                });
            }
        });
        if let Some(app) = transfer_req {
            let dest = DestinationNameHelper::build_unique_destination_path(
                &self.offline_dest,
                &app.full_path,
                Some(&app.name),
                &[],
            );
            let mv = self.offline_move;
            let boot = if self.offline_boot_target.trim().is_empty() {
                None
            } else {
                Some(self.offline_boot_target.clone())
            };
            let hist = self.history_store.clone();
            self.spawn_job(&format!("Transferring '{}'...", app.name), move |tx, cancel| {
                let svc = OfflineWindowsService::new(
                    Some(AppMoveEngine::new(Some(hist), None)),
                    None,
                );
                let res = svc.transfer_from_offline(
                    &app.full_path,
                    &dest,
                    mv,
                    boot.is_some(),
                    boot.as_deref(),
                    Some(&app.name),
                    Some(&cancel),
                    None,
                );
                let _ = tx.send(WorkerMsg::Done(res.message, !res.success));
            });
        }
    }

    fn ui_backup(&mut self, ui: &mut egui::Ui) {
        ui.heading("Create Backup (.zip or AES-256-GCM .amenc)");
        egui::Grid::new("backup_grid").num_columns(2).show(ui, |ui| {
            ui.label("Source folder:");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.backup_src);
                if ui.button("Browse").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_folder()
                {
                    self.backup_src = p.to_string_lossy().into_owned();
                }
            });
            ui.end_row();
            ui.label("Output file:");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.backup_out);
                if ui.button("Browse").clicked()
                    && let Some(p) = rfd::FileDialog::new().save_file()
                {
                    self.backup_out = p.to_string_lossy().into_owned();
                }
            });
            ui.end_row();
            ui.label("Label (optional):");
            ui.text_edit_singleline(&mut self.backup_name);
            ui.end_row();
            ui.label("Password (optional):");
            ui.add(egui::TextEdit::singleline(&mut self.backup_password).password(true));
            ui.end_row();
            ui.label("Compression:");
            egui::ComboBox::from_id_salt("comp_level")
                .selected_text(["None", "Fastest", "Optimal", "Smallest"][self.backup_level])
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.backup_level, 0, "None");
                    ui.selectable_value(&mut self.backup_level, 1, "Fastest");
                    ui.selectable_value(&mut self.backup_level, 2, "Optimal");
                    ui.selectable_value(&mut self.backup_level, 3, "Smallest");
                });
            ui.end_row();
        });
        if ui.add_enabled(!self.busy, egui::Button::new("Create Backup")).clicked() {
            let src = self.backup_src.clone();
            let out = self.backup_out.clone();
            let name = if self.backup_name.trim().is_empty() { None } else { Some(self.backup_name.clone()) };
            let pw = if self.backup_password.is_empty() { None } else { Some(self.backup_password.clone()) };
            let level = [
                BackupCompression::None,
                BackupCompression::Fastest,
                BackupCompression::Optimal,
                BackupCompression::Smallest,
            ][self.backup_level];
            self.spawn_job("Creating backup archive...", move |tx, cancel| {
                let res = BackupArchiveService::new().backup_folder(
                    &src,
                    &out,
                    name.as_deref(),
                    pw.as_deref(),
                    level,
                    Some(&cancel),
                    Some(&|p| {
                        let _ = tx.send(WorkerMsg::Progress(
                            (p.percent_complete() / 100.0) as f32,
                            p.message.clone(),
                        ));
                    }),
                );
                let _ = tx.send(WorkerMsg::Done(res.message, !res.success));
            });
        }

        ui.separator();
        ui.heading("Inspect / Restore Backup");
        egui::Grid::new("restore_grid").num_columns(2).show(ui, |ui| {
            ui.label("Archive file:");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.restore_archive);
                if ui.button("Browse").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_file()
                {
                    self.restore_archive = p.to_string_lossy().into_owned();
                }
            });
            ui.end_row();
            ui.label("Destination (optional):");
            ui.text_edit_singleline(&mut self.restore_dest);
            ui.end_row();
            ui.label("Password (if encrypted):");
            ui.add(egui::TextEdit::singleline(&mut self.restore_password).password(true));
            ui.end_row();
        });
        ui.checkbox(&mut self.restore_overwrite, "Overwrite existing destination");
        ui.horizontal(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("Inspect & Verify")).clicked() {
                let arch = self.restore_archive.clone();
                let pw = if self.restore_password.is_empty() { None } else { Some(self.restore_password.clone()) };
                self.spawn_job("Verifying archive...", move |tx, cancel| {
                    let res = BackupArchiveService::new().inspect_archive(&arch, pw.as_deref(), Some(&cancel));
                    let _ = tx.send(WorkerMsg::Done(res.message, !res.success));
                });
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Restore Archive")).clicked() {
                let arch = self.restore_archive.clone();
                let dest = if self.restore_dest.trim().is_empty() { None } else { Some(self.restore_dest.clone()) };
                let pw = if self.restore_password.is_empty() { None } else { Some(self.restore_password.clone()) };
                let overwrite = self.restore_overwrite;
                self.spawn_job("Restoring archive...", move |tx, cancel| {
                    let res = BackupArchiveService::new().restore_from_archive(
                        &arch,
                        dest.as_deref(),
                        pw.as_deref(),
                        overwrite,
                        Some(&cancel),
                        None,
                    );
                    let _ = tx.send(WorkerMsg::Done(res.message, !res.success));
                });
            }
        });
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        ui.checkbox(&mut self.settings.scan_start_menu_shortcuts, "Scan Start Menu .lnk shortcuts");
        ui.horizontal(|ui| {
            ui.label("Default destination:");
            ui.text_edit_singleline(&mut self.settings.default_destination_folder);
        });
        ui.separator();
        ui.strong("Custom Scan Folders:");
        let mut rem_idx: Option<usize> = None;
        for (i, dir) in self.settings.custom_scan_folders.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(dir);
                if ui.small_button("Remove").clicked() {
                    rem_idx = Some(i);
                }
            });
        }
        if let Some(i) = rem_idx {
            self.settings.custom_scan_folders.remove(i);
        }
        ui.horizontal(|ui| {
            ui.text_edit_singleline(&mut self.new_custom_dir);
            if ui.button("Add").clicked() && !self.new_custom_dir.trim().is_empty() {
                self.settings
                    .custom_scan_folders
                    .push(self.new_custom_dir.trim().to_string());
                self.new_custom_dir.clear();
            }
        });
        ui.add_space(8.0);
        if ui.button("Save Settings").clicked() {
            match self.settings_store.save(&self.settings) {
                Ok(()) => {
                    self.status_text = format!("Saved settings to {}", self.settings_store.path().display());
                    self.status_is_error = false;
                }
                Err(e) => {
                    self.status_text = e;
                    self.status_is_error = true;
                }
            }
        }
        ui.separator();
        ui.label(format!("History file: {}", self.history_store.store_file_path().display()));
        ui.label(format!("App Mover version: {}", env!("CARGO_PKG_VERSION")));
    }
}
