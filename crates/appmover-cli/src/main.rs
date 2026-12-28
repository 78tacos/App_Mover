use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use appmover_core::backup::BackupCompression;
use appmover_core::format;
use appmover_core::native;
use appmover_core::{
    AppMoveEngine, BackupArchiveService, BatchFileEntry, BatchItemStatus, BatchMoveItem,
    BatchQueueRunner, CompanionDataFinder, FileSystemScanner, InstalledAppScanner,
    JunctionManagerService, MoveHistoryStore, MoveProgress, MoveRecordStatus,
    OfflineWindowsService, SafetyCheckResult, SafetyValidator, SettingsStore,
    UwpAndKnownFolderService,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || is_help(&args[0]) {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("App Mover {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let cmd = args[0].trim().to_ascii_lowercase();
    let rest = &args[1..];

    let history_path = get_opt(rest, "--history");
    let settings_store = SettingsStore::default();
    let history_store = MoveHistoryStore::new(history_path.as_deref().map(Path::new));
    let scanner = FileSystemScanner::new();
    let validator = SafetyValidator::new(Some(scanner.clone()));
    let engine = AppMoveEngine::new(Some(history_store.clone()), Some(validator.clone()));

    let code = match cmd.as_str() {
        "drives" => run_drives(&scanner),
        "apps" => run_apps(rest, &settings_store),
        "scan" => run_scan(rest, &scanner),
        "companions" => run_companions(rest),
        "check" => run_check(rest, &validator),
        "close-locks" => run_close_locks(rest),
        "move" => run_move(rest, &engine),
        "batch" => run_batch(rest, &engine),
        "history" => run_history(rest, &history_store),
        "restore" => run_restore(rest, &history_store, &engine),
        "junctions" => run_junctions(rest, &history_store),
        "relink" => run_relink(rest, &history_store),
        "remap-drive" => run_remap_drive(rest, &history_store),
        "uwp-list" => run_uwp_list(),
        "uwp-move" => run_uwp_move(rest),
        "user-folders" => run_user_folders(rest),
        "move-user-folder" => run_move_user_folder(rest),
        "offline-detect" => run_offline_detect(&engine),
        "offline-scan" => run_offline_scan(rest, &engine),
        "offline-from" => run_offline_from(rest, &engine),
        "offline-to" => run_offline_to(rest, &engine),
        "backup" => run_backup(rest),
        "inspect-backup" => run_inspect_backup(rest),
        "unbackup" => run_unbackup(rest),
        "help" => {
            print_usage();
            0
        }
        other => {
            eprintln!("Unknown command '{other}'. Run 'appmover-cli help' for usage.");
            1
        }
    };

    ExitCode::from(code as u8)
}

fn run_drives(scanner: &FileSystemScanner) -> i32 {
    let drives = scanner.get_drives();
    let elevated = if native::privilege::is_administrator() {
        "Yes (Admin)"
    } else {
        "No (Standard User)"
    };
    println!("Drives ({})   [Elevated: {elevated}]\n", drives.len());
    for d in &drives {
        let bar = format::render_bar(d.used_percent(), 22);
        let label = if d.volume_label.trim().is_empty() {
            "(Local Disk)"
        } else {
            &d.volume_label
        };
        let fs_tag = if d.is_ntfs() {
            "NTFS".to_string()
        } else {
            format!("{} (non-NTFS)", d.drive_format)
        };
        println!(
            "  {:<4} {:<18} [{bar}] {:5.1}%  Free: {:>10} / {:>10}  [{fs_tag}]",
            d.name,
            label,
            d.used_percent(),
            format::format_bytes(d.free_bytes),
            format::format_bytes(d.total_bytes),
        );
    }
    0
}

fn run_apps(args: &[String], settings_store: &SettingsStore) -> i32 {
    let exact_sizes = has_flag(args, "--sizes");
    let no_start_menu = has_flag(args, "--no-start-menu");
    let filter = get_opt(args, "--filter");
    let drive_filter = get_opt(args, "--drive");
    let min_mb: f64 = get_opt(args, "--min-mb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let extra_dir = get_opt(args, "--custom-dir");

    let settings = settings_store.load();
    let mut custom_dirs = settings.custom_scan_folders;
    if let Some(dir) = extra_dir {
        custom_dirs.push(dir);
    }

    println!(
        "{}",
        if exact_sizes {
            "Scanning installed apps & games (calculating exact folder sizes)..."
        } else {
            "Scanning installed apps & games..."
        }
    );

    let scanner = InstalledAppScanner::new();
    let mut apps = scanner.scan_installed_apps(
        exact_sizes,
        &custom_dirs,
        !no_start_menu && settings.scan_start_menu_shortcuts,
        None,
        None,
    );

    if let Some(ref f) = filter {
        let fl = f.to_ascii_lowercase();
        apps.retain(|a| {
            a.name.to_ascii_lowercase().contains(&fl)
                || a.publisher.to_ascii_lowercase().contains(&fl)
                || a.source.to_ascii_lowercase().contains(&fl)
                || a.install_location.to_ascii_lowercase().contains(&fl)
        });
    }
    if let Some(ref df) = drive_filter {
        let prefix = format!("{}\\", df.trim_end_matches(['\\', '/']).to_ascii_lowercase());
        apps.retain(|a| a.install_location.to_ascii_lowercase().starts_with(&prefix));
    }
    if min_mb > 0.0 {
        let min_bytes = (min_mb * 1024.0 * 1024.0) as u64;
        apps.retain(|a| a.size_bytes.unwrap_or(0) >= min_bytes);
    }

    println!("\nFound {} movable installed app(s):\n", apps.len());
    println!(
        "  {:<28} {:<24} {:>10}  {:<11}  Install Location",
        "Name", "Source", "Size", "Status"
    );
    println!("  {}", "-".repeat(114));
    for a in &apps {
        let sz = a
            .size_bytes
            .map(format::format_bytes)
            .unwrap_or_else(|| "—".to_string());
        let status = if a.is_already_moved {
            "Moved"
        } else if a.requires_elevation {
            "Needs Admin"
        } else {
            "Ready"
        };
        println!(
            "  {:<28} {:<24} {:>10}  {:<11}  {}",
            format::truncate(&a.name, 28),
            format::truncate(&a.source, 24),
            sz,
            status,
            a.install_location
        );
        if a.is_already_moved
            && let Some(ref t) = a.junction_target
        {
            println!("      -> Junction target: {t}");
        }
    }
    0
}

fn run_scan(args: &[String], scanner: &FileSystemScanner) -> i32 {
    let pos = get_positional(args, &["--top", "--history"]);
    let Some(target) = pos.first() else {
        eprintln!("Usage: appmover-cli scan <folder-path> [--top <count>]");
        return 1;
    };
    let top: usize = get_opt(args, "--top")
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(25);
    if !Path::new(target).is_dir() {
        eprintln!("Directory does not exist: {target}");
        return 1;
    }
    println!("Scanning largest subfolders in '{}'...\n", format::normalize_path(target));
    let entries = scanner.scan_subfolders(target, top, None, None);
    let total: u64 = entries.iter().map(|e| e.size_bytes).sum();
    println!(
        "Top {} subfolder(s) ({} shown):\n",
        entries.len(),
        format::format_bytes(total)
    );
    println!("  {:>10}  {:>9}  {:<34}  Path / Link", "Size", "Files", "Folder");
    println!("  {}", "-".repeat(96));
    for e in &entries {
        let info = if e.is_junction {
            format!("[JUNCTION -> {}]", e.junction_target.as_deref().unwrap_or("unknown"))
        } else {
            e.full_path.clone()
        };
        let denied = if e.access_denied { " (partial)" } else { "" };
        println!(
            "  {:>10}  {:>9}  {:<34}  {info}{denied}",
            format::format_bytes(e.size_bytes),
            format::format_thousands(e.file_count),
            format::truncate(&e.name, 34),
        );
    }
    0
}

fn run_companions(args: &[String]) -> i32 {
    let pos = get_positional(args, &["--history"]);
    let Some(query) = pos.first() else {
        eprintln!("Usage: appmover-cli companions <app-name-or-install-path>");
        return 1;
    };
    let (name, loc) = if Path::new(query).is_dir() {
        (format::file_name_of(query), query.as_str())
    } else {
        (query.clone(), "")
    };
    println!("Searching for companion data folders for '{name}'...\n");
    let finder = CompanionDataFinder::new(None);
    let items = finder.find_companions(&name, None, loc, None, None, None, None, None);
    if items.is_empty() {
        println!("No accompanying data folders found.");
        return 0;
    }
    println!("Found {} companion folder(s):\n", items.len());
    for item in &items {
        let size = if item.is_junction {
            format!("[JUNCTION -> {}]", item.junction_target.as_deref().unwrap_or("unknown"))
        } else {
            format!(
                "{} ({} files)",
                format::format_bytes(item.size_bytes),
                format::format_thousands(item.file_count)
            )
        };
        println!("  {:<24} [{:<22}]  {size}", item.name, item.category);
        println!("      {}", item.full_path);
    }
    0
}

fn run_check(args: &[String], validator: &SafetyValidator) -> i32 {
    let pos = get_positional(args, &["--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli check <source-folder> <destination-folder>");
        return 1;
    }
    println!("Running pre-flight safety checks...");
    let check = validator.validate_move(&pos[0], &pos[1], None);
    print_safety_check(&check);
    if check.is_safe() { 0 } else { 1 }
}

fn run_close_locks(args: &[String]) -> i32 {
    let pos = get_positional(args, &["--history"]);
    let Some(folder) = pos.first() else {
        eprintln!("Usage: appmover-cli close-locks <folder-path> [--force]");
        return 1;
    };
    let force = has_flag(args, "--force");
    let locking = native::restart_manager::find_locking_processes(folder);
    if locking.is_empty() {
        println!("No locking processes detected in that folder.");
        return 0;
    }
    println!("Closing {} locking process(es)...", locking.len());
    let pids: Vec<u32> = locking.iter().map(|p| p.process_id).collect();
    let (closed, failures) = native::restart_manager::close_processes(&pids, force);
    println!("Closed {closed} process(es).");
    for f in &failures {
        eprintln!("  {f}");
    }
    if failures.is_empty() { 0 } else { 1 }
}

fn run_move(args: &[String], engine: &AppMoveEngine) -> i32 {
    let pos = get_positional(args, &["--name", "--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli move <source-folder> <destination-folder> [--name <label>] [--dry-run] [--verify-hash]");
        return 1;
    }
    let name = get_opt(args, "--name");
    let dry_run = has_flag(args, "--dry-run");
    let verify_hash = has_flag(args, "--verify-hash");
    println!(
        "{}",
        if dry_run {
            format!("Dry Run Move: '{}' -> '{}'", pos[0], pos[1])
        } else {
            format!("Moving '{}' -> '{}'", pos[0], pos[1])
        }
    );
    let res = engine.move_folder(
        &pos[0],
        &pos[1],
        name.as_deref(),
        dry_run,
        verify_hash,
        None,
        Some(&print_progress),
    );
    println!();
    if let Some(ref c) = res.safety_check
        && (!res.success || !c.warnings.is_empty())
    {
        print_safety_check(c);
    }
    if res.success {
        println!("{}", res.message);
        if let Some(r) = res.record {
            println!("  Move ID: {}  (Restore with: appmover-cli restore {})", r.id, r.id);
        }
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_batch(args: &[String], engine: &AppMoveEngine) -> i32 {
    let pos = get_positional(args, &["--history"]);
    let Some(file_path) = pos.first() else {
        eprintln!("Usage: appmover-cli batch <queue.json> [--dry-run] [--verify-hash] [--stop-on-error]");
        return 1;
    };
    let Ok(raw) = fs::read_to_string(file_path) else {
        eprintln!("Batch file not found: {file_path}");
        return 1;
    };
    let entries: Vec<BatchFileEntry> = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Invalid batch JSON: {e}");
            return 1;
        }
    };
    if entries.is_empty() {
        println!("Batch file contains no items.");
        return 0;
    }

    let dry_run = has_flag(args, "--dry-run");
    let verify_hash = has_flag(args, "--verify-hash");
    let continue_on_error = !has_flag(args, "--stop-on-error");

    let mut items: Vec<BatchMoveItem> = entries
        .into_iter()
        .map(|e| {
            let name = e
                .name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format::file_name_of(&e.source));
            BatchMoveItem::new(name, e.source, e.destination, None)
        })
        .collect();

    println!(
        "{} ({} item(s))",
        if dry_run { "Batch Dry Run" } else { "Running Batch Move Queue" },
        items.len()
    );
    let runner = BatchQueueRunner::new(engine);
    let mut on_state = |item: &BatchMoveItem| {
        let tag = format!("{:?}", item.status).to_ascii_uppercase();
        if matches!(
            item.status,
            BatchItemStatus::Completed | BatchItemStatus::DryRunPassed
        ) {
            println!("  [{tag}] {}: {}", item.display_name, item.status_message);
        } else if item.status == BatchItemStatus::Failed {
            eprintln!("  [{tag}] {}: {}", item.display_name, item.status_message);
        } else {
            println!(
                "  [{tag}] {}: {} -> {}",
                item.display_name, item.source_path, item.destination_path
            );
        }
    };
    let summary = runner.run(
        &mut items,
        dry_run,
        verify_hash,
        continue_on_error,
        None,
        None,
        Some(&mut on_state),
    );
    println!(
        "\nBatch summary: {} succeeded, {} failed, {} skipped (of {}).",
        summary.succeeded, summary.failed, summary.skipped, summary.total
    );
    if summary.failed == 0 && !summary.was_cancelled { 0 } else { 1 }
}

fn run_history(args: &[String], store: &MoveHistoryStore) -> i32 {
    let active_only = has_flag(args, "--active");
    let mut items = store.get_all_with_health();
    if active_only {
        items.retain(|i| i.record.status == MoveRecordStatus::Active);
    }
    println!("Move History ({})\n", items.len());
    if items.is_empty() {
        println!("No moved items recorded yet.");
        return 0;
    }
    for entry in &items {
        let r = &entry.record;
        println!(
            "  ID: {}  |  {}  ({}, {} files)  |  Health: {}",
            r.id,
            r.display_name,
            format::format_bytes(r.size_bytes),
            format::format_thousands(r.file_count),
            entry.health
        );
        println!("      Original:    {}", r.original_path);
        println!("      Destination: {}", r.destination_path);
        println!(
            "      Moved At:    {}  |  {}",
            r.moved_at_utc.format("%Y-%m-%d %H:%M UTC"),
            entry.health_details
        );
    }
    0
}

fn run_restore(args: &[String], store: &MoveHistoryStore, engine: &AppMoveEngine) -> i32 {
    let pos = get_positional(args, &["--history"]);
    let Some(query) = pos.first() else {
        eprintln!("Usage: appmover-cli restore <move-id-or-path> [--dry-run] [--verify-hash]");
        return 1;
    };
    let Some(record) = store.find_by_id_or_path(query) else {
        eprintln!("No move record found matching '{query}'.");
        return 1;
    };
    let dry_run = has_flag(args, "--dry-run");
    let verify_hash = has_flag(args, "--verify-hash");
    println!(
        "{}",
        if dry_run {
            format!("Dry Run Restore: '{}' ({})", record.display_name, record.id)
        } else {
            format!("Restoring '{}' ({})", record.display_name, record.id)
        }
    );
    let res = engine.restore_record(&record, dry_run, verify_hash, None, Some(&print_progress));
    println!();
    if res.success {
        println!("{}", res.message);
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_junctions(args: &[String], store: &MoveHistoryStore) -> i32 {
    let pos = get_positional(args, &["--depth", "--history"]);
    let root = pos.first().map(String::as_str).unwrap_or(if cfg!(windows) { r"C:\" } else { "." });
    let depth: usize = get_opt(args, "--depth")
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    println!("Scanning NTFS junctions under '{root}' (max depth {depth})...");
    let svc = JunctionManagerService::new(Some(store.clone()));
    let list = svc.scan_junctions(root, depth, None, None);
    println!("Found {} junction(s):\n", list.len());
    for j in &list {
        let tag = if j.is_target_valid { "[OK]    " } else { "[BROKEN]" };
        let tracked = j
            .tracked_record_id
            .as_deref()
            .map(|id| format!("  (Tracked ID: {id})"))
            .unwrap_or_default();
        println!("  {tag} {}", j.junction_path);
        println!("           -> {}{tracked}", j.target_path);
    }
    0
}

fn run_relink(args: &[String], store: &MoveHistoryStore) -> i32 {
    let pos = get_positional(args, &["--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli relink <junction-path> <new-target-path>");
        return 1;
    }
    let svc = JunctionManagerService::new(Some(store.clone()));
    let res = svc.relink_junction(&pos[0], &pos[1]);
    if res.success {
        println!("{}", res.message);
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_remap_drive(args: &[String], store: &MoveHistoryStore) -> i32 {
    let pos = get_positional(args, &["--depth", "--history"]);
    if pos.len() < 3 {
        eprintln!("Usage: appmover-cli remap-drive <scan-root> <old-drive-letter> <new-drive-letter>");
        return 1;
    }
    let (Some(old_c), Some(new_c)) = (pos[1].chars().next(), pos[2].chars().next()) else {
        eprintln!("Invalid drive letters.");
        return 1;
    };
    let svc = JunctionManagerService::new(Some(store.clone()));
    let list = svc.scan_junctions(&pos[0], 4, None, None);
    let (repaired, skipped, msgs) = svc.bulk_remap_drive_letter(&list, old_c, new_c);
    for m in &msgs {
        println!("  {m}");
    }
    println!("Drive remap complete: {repaired} repaired, {skipped} skipped.");
    0
}

fn run_uwp_list() -> i32 {
    let svc = UwpAndKnownFolderService::new(None);
    let (apps, err) = svc.list_movable_uwp_apps();
    if let Some(e) = err {
        eprintln!("{e}");
        return 1;
    }
    println!("Found {} Microsoft Store app(s):\n", apps.len());
    for a in &apps {
        println!(
            "  {:<36} [{:<4}]  {}",
            format::truncate(&a.name, 36),
            a.volume_name,
            a.package_full_name
        );
    }
    0
}

fn run_uwp_move(args: &[String]) -> i32 {
    let pos = get_positional(args, &["--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli uwp-move <PackageFullName> <target-drive-e.g.-D:\\>");
        return 1;
    }
    let svc = UwpAndKnownFolderService::new(None);
    let res = svc.move_uwp_app_to_drive(&pos[0], &pos[1], Some(&print_progress));
    println!();
    if res.success {
        println!("{}", res.message);
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_user_folders(args: &[String]) -> i32 {
    let sizes = has_flag(args, "--sizes");
    let svc = UwpAndKnownFolderService::new(None);
    let folders = svc.get_known_user_folders(sizes, None);
    println!("Windows Standard User Folders\n");
    for f in &folders {
        let sz = f
            .size_bytes
            .map(format::format_bytes)
            .unwrap_or_else(|| "—".to_string());
        println!("  {:<12} {:>10}  {}", f.display_name, sz, f.current_path);
    }
    0
}

fn run_move_user_folder(args: &[String]) -> i32 {
    let pos = get_positional(args, &["--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli move-user-folder <Downloads|Documents|Pictures|Videos|Music|Desktop> <new-destination>");
        return 1;
    }
    let svc = UwpAndKnownFolderService::new(None);
    let folders = svc.get_known_user_folders(false, None);
    let Some(match_f) = folders.iter().find(|f| f.id.eq_ignore_ascii_case(&pos[0])) else {
        eprintln!("Unknown user folder '{}'. Choose: Downloads, Documents, Pictures, Videos, Music, Desktop.", pos[0]);
        return 1;
    };
    let res = svc.relocate_known_user_folder(match_f, &pos[1], true, None, Some(&print_progress));
    println!();
    if res.success {
        println!("{}", res.message);
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_offline_detect(engine: &AppMoveEngine) -> i32 {
    let svc = OfflineWindowsService::new(Some(AppMoveEngine::new(Some(engine.history().clone()), None)), None);
    let installs = svc.detect_offline_installs();
    println!("Offline Windows Installations ({})\n", installs.len());
    if installs.is_empty() {
        println!("No offline Windows drives detected automatically. Pass any root path to 'offline-scan <path>'.");
        return 0;
    }
    for inst in &installs {
        println!("  {}", inst.display_summary());
        let users = if inst.user_profiles.is_empty() {
            "(none)".to_string()
        } else {
            inst.user_profiles.join(", ")
        };
        println!(
            "      Users: {users}  |  SOFTWARE Hive: {}",
            if inst.registry_hive_exists { "Found" } else { "Missing" }
        );
    }
    0
}

fn run_offline_scan(args: &[String], engine: &AppMoveEngine) -> i32 {
    let pos = get_positional(args, &["--history"]);
    let Some(root) = pos.first() else {
        eprintln!("Usage: appmover-cli offline-scan <offline-windows-root-e.g.-E:\\> [--sizes]");
        return 1;
    };
    let sizes = has_flag(args, "--sizes");
    let svc = OfflineWindowsService::new(Some(AppMoveEngine::new(Some(engine.history().clone()), None)), None);
    let Some(inst) = svc.inspect_offline_root(root) else {
        eprintln!("No Windows installation found at '{root}'.");
        return 1;
    };
    println!("Scanning offline Windows install: {}...\n", inst.display_summary());
    let apps = svc.scan_offline_apps(&inst, sizes, None, None);
    println!("Found {} offline app(s):\n", apps.len());
    for a in &apps {
        let sz = a.size_bytes.map(format::format_bytes).unwrap_or_else(|| "—".to_string());
        println!(
            "  {:<28} {:<24} {:>10}  {}",
            format::truncate(&a.name, 28),
            format::truncate(&a.source, 24),
            sz,
            a.full_path
        );
    }
    0
}

fn run_offline_from(args: &[String], engine: &AppMoveEngine) -> i32 {
    let pos = get_positional(args, &["--link-target", "--name", "--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli offline-from <offline-app-path> <live-destination> [--move] [--link-target <boot-time-path>] [--name <label>]");
        return 1;
    }
    let mv = has_flag(args, "--move");
    let link_target = get_opt(args, "--link-target");
    let name = get_opt(args, "--name");
    let svc = OfflineWindowsService::new(Some(AppMoveEngine::new(Some(engine.history().clone()), None)), None);
    let res = svc.transfer_from_offline(
        &pos[0],
        &pos[1],
        mv,
        link_target.is_some(),
        link_target.as_deref(),
        name.as_deref(),
        None,
        Some(&print_progress),
    );
    println!();
    if res.success {
        println!("{}", res.message);
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_offline_to(args: &[String], engine: &AppMoveEngine) -> i32 {
    let pos = get_positional(args, &["--name", "--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli offline-to <live-app-path> <offline-destination> [--move-with-junction] [--verify-hash] [--name <label>]");
        return 1;
    }
    let mv = has_flag(args, "--move-with-junction");
    let verify = has_flag(args, "--verify-hash");
    let name = get_opt(args, "--name");
    let svc = OfflineWindowsService::new(Some(AppMoveEngine::new(Some(engine.history().clone()), None)), None);
    let res = svc.transfer_to_offline(
        &pos[0],
        &pos[1],
        mv,
        name.as_deref(),
        verify,
        None,
        Some(&print_progress),
    );
    println!();
    if res.success {
        println!("{}", res.message);
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_backup(args: &[String]) -> i32 {
    let pos = get_positional(args, &["--password", "--level", "--name", "--history"]);
    if pos.len() < 2 {
        eprintln!("Usage: appmover-cli backup <source-folder> <output.zip|.amenc> [--password <pw>] [--level fastest|optimal|smallest] [--name <label>]");
        return 1;
    }
    let pw = get_opt(args, "--password");
    let name = get_opt(args, "--name");
    let level = get_opt(args, "--level")
        .as_deref()
        .map(BackupCompression::parse)
        .unwrap_or(BackupCompression::Optimal);

    let svc = BackupArchiveService::new();
    let res = svc.backup_folder(
        &pos[0],
        &pos[1],
        name.as_deref(),
        pw.as_deref(),
        level,
        None,
        Some(&print_progress),
    );
    println!();
    if res.success {
        println!("{}", res.message);
        println!("  Space saved by compression: {:.1}%", res.compression_savings_percent());
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_inspect_backup(args: &[String]) -> i32 {
    let pos = get_positional(args, &["--password", "--history"]);
    let Some(archive) = pos.first() else {
        eprintln!("Usage: appmover-cli inspect-backup <archive-file> [--password <pw>]");
        return 1;
    };
    let pw = get_opt(args, "--password");
    let svc = BackupArchiveService::new();
    let res = svc.inspect_archive(archive, pw.as_deref(), None);
    if res.success
        && let Some(ref m) = res.manifest
    {
        println!("{}", res.message);
        println!("  Original Path: {}", m.original_path);
        println!("  Created UTC:   {}", m.created_at_utc.format("%Y-%m-%d %H:%M:%S UTC"));
        println!("  Archive Size:  {}", format::format_bytes(res.archive_bytes));
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn run_unbackup(args: &[String]) -> i32 {
    let pos = get_positional(args, &["--password", "--history"]);
    let Some(archive) = pos.first() else {
        eprintln!("Usage: appmover-cli unbackup <archive-file> [destination-folder] [--password <pw>] [--overwrite]");
        return 1;
    };
    let dest = pos.get(1).map(String::as_str);
    let pw = get_opt(args, "--password");
    let overwrite = has_flag(args, "--overwrite");
    let svc = BackupArchiveService::new();
    let res = svc.restore_from_archive(
        archive,
        dest,
        pw.as_deref(),
        overwrite,
        None,
        Some(&print_progress),
    );
    println!();
    if res.success {
        println!("{}", res.message);
        0
    } else {
        eprintln!("{}", res.message);
        1
    }
}

fn print_safety_check(check: &SafetyCheckResult) {
    println!("  Source:        {}", check.source_path);
    println!("  Destination:   {}", check.destination_path);
    println!(
        "  Size:          {} ({} files)",
        format::format_bytes(check.estimated_bytes),
        format::format_thousands(check.estimated_file_count)
    );
    println!("  Dest Free:     {}", format::format_bytes(check.destination_free_bytes));
    println!(
        "  Needs Admin:   {}",
        if check.requires_elevation { "Yes" } else { "No" }
    );
    for w in &check.warnings {
        println!("  [WARN]  {w}");
    }
    for p in &check.locking_processes {
        eprintln!("  [LOCK]  {} (PID {}) - {}", p.process_name, p.process_id, p.reason);
    }
    for e in &check.errors {
        eprintln!("  [BLOCK] {e}");
    }
    if check.is_safe() {
        println!("  [OK]    All safety checks passed.");
    }
}

fn print_progress(p: &MoveProgress) {
    let bar = format::render_bar(p.percent_complete(), 18);
    let speed = p.speed_and_eta_summary();
    let speed_str = if speed.is_empty() {
        String::new()
    } else {
        format!(" | {speed}")
    };
    print!(
        "\r[{bar}] {:5.1}% | {:<11}{speed_str} | {:<34}",
        p.percent_complete(),
        p.phase,
        format::truncate(&p.message, 34)
    );
    let _ = io::stdout().flush();
}

fn is_help(arg: &str) -> bool {
    matches!(arg, "-h" | "--help" | "/?" | "help")
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a.eq_ignore_ascii_case(flag))
}

fn get_opt(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i].eq_ignore_ascii_case(flag) && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn get_positional(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if value_flags.iter().any(|f| a.eq_ignore_ascii_case(f)) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

fn print_usage() {
    println!(
        r#"App Mover 2.0 (Rust) — Safe NTFS junction app & folder relocation

Usage: appmover-cli <command> [options]

Discovery & Analysis:
  drives                                      List fixed drives & free space
  apps [--sizes] [--filter <q>] [--drive D:]  Discover installed apps & games
  scan <folder> [--top <n>]                   Rank largest subfolders
  companions <name-or-path>                   Find related AppData/model/cache folders
  check <source> <destination>                Run pre-flight safety checks
  close-locks <folder> [--force]              Close processes locking a folder

Move & Restore:
  move <src> <dst> [--name <l>] [--dry-run] [--verify-hash]
  batch <queue.json> [--dry-run] [--verify-hash] [--stop-on-error]
  history [--active]                          Show move history & junction health
  restore <id-or-path> [--dry-run] [--verify-hash]

Junction Manager:
  junctions [root] [--depth <n>]              Scan for NTFS junctions
  relink <junction> <new-target>              Re-link a junction atomically
  remap-drive <root> <old-ltr> <new-ltr>      Bulk-remap drive letter targets

Microsoft Store / UWP & Known Folders:
  uwp-list                                    List movable Store/UWP packages
  uwp-move <PackageFullName> <drive-root>     Move a Store package
  user-folders [--sizes]                      Show standard Windows user folders
  move-user-folder <id> <destination>         Relocate Downloads/Documents/etc.

Offline Windows OS:
  offline-detect                              Auto-detect secondary Windows drives
  offline-scan <root> [--sizes]               Scan apps on an offline Windows OS
  offline-from <src> <dst> [--move] [--link-target <path>] [--name <l>]
  offline-to <src> <dst> [--move-with-junction] [--verify-hash] [--name <l>]

Backups (ZIP & AES-256-GCM .amenc):
  backup <src> <out.zip|.amenc> [--password <pw>] [--level fastest|optimal|smallest] [--name <l>]
  inspect-backup <archive> [--password <pw>]
  unbackup <archive> [dest] [--password <pw>] [--overwrite]

Global Options:
  --history <path>                            Override history.json path
  --version                                   Show version
"#
    );
}
