use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::app_scanner::InstalledAppScanner;
use crate::engine::{AppMoveEngine, ProgressCb, force_delete_dir};
use crate::format;
use crate::models::{
    InstalledAppInfo, MoveOperationResult, MovePhase, MoveProgress, OfflineAppInfo,
    OfflineWindowsInstall,
};
use crate::native;
use crate::scanner::FileSystemScanner;

const EXCLUDED_USERS: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "defaultuser0",
    "wdagutilityaccount",
];

pub struct OfflineWindowsService {
    engine: AppMoveEngine,
    scanner: FileSystemScanner,
}

impl OfflineWindowsService {
    pub fn new(engine: Option<AppMoveEngine>, scanner: Option<FileSystemScanner>) -> Self {
        Self {
            engine: engine.unwrap_or_default(),
            scanner: scanner.unwrap_or_default(),
        }
    }

    pub fn detect_offline_installs(&self) -> Vec<OfflineWindowsInstall> {
        let mut results = Vec::new();
        let live_root = native::windows_dir()
            .and_then(|w| format::path_root(&w))
            .unwrap_or_else(|| "C:\\".to_string());

        for drive in native::list_drives() {
            if drive.name.eq_ignore_ascii_case(&live_root) {
                continue;
            }
            if let Some(inst) = self.inspect_offline_root(&drive.name) {
                results.push(inst);
            }
        }
        results
    }

    pub fn inspect_offline_root(&self, root_path: &str) -> Option<OfflineWindowsInstall> {
        let norm_root = format::normalize_path(root_path);
        if norm_root.is_empty() || !Path::new(&norm_root).is_dir() {
            return None;
        }
        let win_dir = PathBuf::from(&norm_root).join("Windows");
        let software_hive = win_dir.join("System32").join("config").join("SOFTWARE");
        let has_windows = win_dir.is_dir()
            && (software_hive.is_file() || win_dir.join("explorer.exe").is_file());
        if !has_windows {
            return None;
        }

        #[allow(unused_mut)]
        let mut os_name = "Offline Windows".to_string();
        #[allow(unused_mut)]
        let mut os_version = String::new();

        #[cfg(windows)]
        if software_hive.is_file() && native::privilege::is_administrator() {
            if let Some((name, ver)) = read_offline_os_version(&software_hive) {
                if !name.is_empty() {
                    os_name = name;
                }
                os_version = ver;
            }
        }

        let mut users = Vec::new();
        let users_dir = PathBuf::from(&norm_root).join("Users");
        if let Ok(rd) = fs::read_dir(&users_dir) {
            for entry in rd.flatten() {
                if !entry.path().is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.is_empty() && !EXCLUDED_USERS.contains(&name.to_ascii_lowercase().as_str()) {
                    users.push(name);
                }
            }
        }
        users.sort();

        Some(OfflineWindowsInstall {
            root_path: norm_root,
            windows_path: win_dir.to_string_lossy().into_owned(),
            os_name,
            os_version,
            user_profiles: users,
            registry_hive_exists: software_hive.is_file(),
        })
    }

    pub fn scan_offline_apps(
        &self,
        install: &OfflineWindowsInstall,
        calculate_exact_sizes: bool,
        cancel: Option<&AtomicBool>,
        progress: Option<&dyn Fn(&str)>,
    ) -> Vec<OfflineAppInfo> {
        let mut found: HashMap<String, InstalledAppInfo> = HashMap::new();
        let root = Path::new(&install.root_path);

        let pf = root.join("Program Files");
        if pf.is_dir() {
            if let Some(cb) = progress {
                cb("Scanning offline Program Files...");
            }
            InstalledAppScanner::scan_programs_container(
                &pf,
                "Offline Program Files",
                &mut found,
                true,
                false,
                cancel,
            );
        }

        let pf86 = root.join("Program Files (x86)");
        if pf86.is_dir() {
            if let Some(cb) = progress {
                cb("Scanning offline Program Files (x86)...");
            }
            InstalledAppScanner::scan_programs_container(
                &pf86,
                "Offline Program Files (x86)",
                &mut found,
                true,
                false,
                cancel,
            );
        }

        let games = root.join("Games");
        if games.is_dir() {
            InstalledAppScanner::scan_programs_container(
                &games,
                "Offline Games",
                &mut found,
                false,
                true,
                cancel,
            );
        }

        for user in &install.user_profiles {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            if let Some(cb) = progress {
                cb(&format!("Scanning offline user profile '{user}'..."));
            }
            let u_root = root.join("Users").join(user);
            let local = u_root.join("AppData").join("Local");
            let roaming = u_root.join("AppData").join("Roaming");
            InstalledAppScanner::scan_appdata_locations(
                Some(&local.to_string_lossy()),
                Some(&roaming.to_string_lossy()),
                &mut found,
                cancel,
            );
        }

        let mut apps: Vec<OfflineAppInfo> = found
            .into_values()
            .map(|a| {
                let rel = format::relative_path_str(root, Path::new(&a.install_location));
                let user_name = extract_offline_user_name(&rel);
                OfflineAppInfo {
                    name: a.name,
                    publisher: a.publisher,
                    version: a.version,
                    full_path: a.install_location,
                    relative_os_path: rel,
                    source: a.source,
                    user_profile_name: user_name,
                    size_bytes: a.size_bytes,
                    is_junction: a.is_already_moved,
                    junction_target: a.junction_target,
                }
            })
            .collect();

        if calculate_exact_sizes {
            let total = apps.len();
            for (idx, app) in apps.iter_mut().enumerate() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    break;
                }
                if let Some(cb) = progress {
                    cb(&format!("Sizing {}/{total}: {}", idx + 1, app.name));
                }
                if !app.is_junction {
                    let (bytes, _, _) = self
                        .scanner
                        .calculate_directory_size(Path::new(&app.full_path), cancel);
                    app.size_bytes = Some(bytes);
                }
            }
        }

        apps.sort_by(|a, b| {
            b.size_bytes
                .unwrap_or(0)
                .cmp(&a.size_bytes.unwrap_or(0))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        apps
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transfer_from_offline(
        &self,
        offline_source_path: &str,
        live_destination_path: &str,
        move_instead_of_copy: bool,
        create_junction_on_offline_os: bool,
        offline_boot_target_path: Option<&str>,
        display_name: Option<&str>,
        cancel: Option<&AtomicBool>,
        progress: ProgressCb<'_>,
    ) -> MoveOperationResult {
        let norm_src = format::normalize_path(offline_source_path);
        let norm_dst = format::normalize_path(live_destination_path);
        let src_p = Path::new(&norm_src);
        let dst_p = Path::new(&norm_dst);

        if !src_p.is_dir() && !native::junction::is_junction(src_p) {
            return fail(format!("Offline app folder does not exist: {norm_src}"));
        }
        if native::junction::is_junction(src_p) {
            let target = native::junction::get_target(src_p).unwrap_or_default();
            return fail(format!(
                "Offline path is already a junction pointing to '{target}'."
            ));
        }
        if format::paths_equal(&norm_src, &norm_dst)
            || format::is_sub_path_of(&norm_dst, &norm_src)
        {
            return fail("Destination cannot be the same as or inside the offline source folder.");
        }
        if dst_p.is_dir()
            && fs::read_dir(dst_p)
                .map(|mut it| it.next().is_some())
                .unwrap_or(false)
        {
            return fail(format!(
                "Destination folder already exists and is not empty: {norm_dst}"
            ));
        }

        let label = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format::file_name_of(&norm_src));

        let Some(dst_drive) = native::drive_info_for_path(&norm_dst) else {
            return fail(format!("Destination drive is not ready: {norm_dst}"));
        };
        let (total_bytes, total_files, _) = self.scanner.calculate_directory_size(src_p, cancel);
        if dst_drive.free_bytes < total_bytes.saturating_add(10 * 1024 * 1024) {
            return fail(format!(
                "Insufficient free space on {}. Need {}, available {}.",
                dst_drive.name,
                format::format_bytes(total_bytes),
                format::format_bytes(dst_drive.free_bytes)
            ));
        }

        let op_id = &Uuid::new_v4().simple().to_string()[..8];
        let backup_path = format!("{norm_src}.__appmover_offline_bak_{op_id}");
        let mut copied = false;
        let mut renamed_backup = false;
        let mut junction_created = false;

        let res: Result<(), String> = (|| {
            copied = true;
            copy_tree_with_progress(src_p, dst_p, total_bytes, total_files, cancel, progress)?;

            if let Some(cb) = progress {
                cb(&MoveProgress::simple(
                    MovePhase::Verifying,
                    "Verifying transferred files...",
                ));
            }
            let (dst_bytes, dst_files, _) = self.scanner.calculate_directory_size(dst_p, cancel);
            if dst_files < total_files || dst_bytes != total_bytes {
                return Err(format!(
                    "Verification mismatch: expected {total_files} files ({total_bytes} B), found {dst_files} files ({dst_bytes} B)."
                ));
            }

            if move_instead_of_copy {
                if let Some(cb) = progress {
                    cb(&MoveProgress::simple(
                        MovePhase::Swapping,
                        "Finalizing move on offline Windows drive...",
                    ));
                }
                fs::rename(&norm_src, &backup_path)
                    .map_err(|e| format!("Failed to stage offline source: {e}"))?;
                renamed_backup = true;

                if create_junction_on_offline_os {
                    let target = offline_boot_target_path
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(format::normalize_path)
                        .unwrap_or_else(|| norm_dst.clone());
                    if let Some(cb) = progress {
                        cb(&MoveProgress::simple(
                            MovePhase::Linking,
                            format!("Creating offline junction -> '{target}'..."),
                        ));
                    }
                    native::junction::create(src_p, Path::new(&target))?;
                    junction_created = true;
                }

                if let Some(cb) = progress {
                    cb(&MoveProgress::simple(
                        MovePhase::CleaningUp,
                        "Removing offline backup copy...",
                    ));
                }
                let _ = force_delete_dir(Path::new(&backup_path));
            }

            Ok(())
        })();

        match res {
            Ok(()) => {
                let action = if !move_instead_of_copy {
                    "Copied (imported)"
                } else if create_junction_on_offline_os {
                    "Moved + linked"
                } else {
                    "Moved"
                };
                let msg = format!(
                    "{action} offline app '{label}' ({}) to '{norm_dst}'.",
                    format::format_bytes(total_bytes)
                );
                if let Some(cb) = progress {
                    cb(&MoveProgress::simple(MovePhase::Completed, &msg));
                }
                MoveOperationResult {
                    success: true,
                    dry_run: false,
                    message: msg,
                    record: None,
                    safety_check: None,
                }
            }
            Err(err) => {
                if junction_created && native::junction::is_junction(src_p) {
                    let _ = native::junction::delete(src_p);
                }
                if renamed_backup && Path::new(&backup_path).exists() && !src_p.exists() {
                    let _ = fs::rename(&backup_path, src_p);
                }
                if copied && dst_p.exists() {
                    let _ = force_delete_dir(dst_p);
                }
                fail(format!("Offline transfer failed and rolled back cleanly: {err}"))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transfer_to_offline(
        &self,
        live_source_path: &str,
        offline_destination_path: &str,
        move_with_live_junction: bool,
        display_name: Option<&str>,
        verify_hashes: bool,
        cancel: Option<&AtomicBool>,
        progress: ProgressCb<'_>,
    ) -> MoveOperationResult {
        if move_with_live_junction {
            return self.engine.move_folder(
                live_source_path,
                offline_destination_path,
                display_name,
                false,
                verify_hashes,
                cancel,
                progress,
            );
        }
        self.transfer_from_offline(
            live_source_path,
            offline_destination_path,
            false,
            false,
            None,
            display_name,
            cancel,
            progress,
        )
    }
}

fn extract_offline_user_name(rel_path: &str) -> String {
    let mut parts = rel_path.split(['\\', '/']).filter(|s| !s.is_empty());
    if let (Some(first), Some(second)) = (parts.next(), parts.next())
        && first.eq_ignore_ascii_case("users")
    {
        return second.to_string();
    }
    String::new()
}

fn copy_tree_with_progress(
    src_root: &Path,
    dst_root: &Path,
    total_bytes: u64,
    total_files: u64,
    cancel: Option<&AtomicBool>,
    progress: ProgressCb<'_>,
) -> Result<(), String> {
    fs::create_dir_all(dst_root).map_err(|e| format!("Cannot create destination dir: {e}"))?;
    let mut buf = vec![0u8; 81920];
    let mut copied_bytes = 0u64;
    let mut copied_files = 0u64;
    let start = Instant::now();
    let mut last_report = Instant::now() - Duration::from_secs(1);

    let mut stack = vec![src_root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Transfer cancelled by user.".to_string());
        }
        let rel = format::relative_path_str(src_root, &cur);
        let target_dir = if rel.is_empty() || rel == "." {
            dst_root.to_path_buf()
        } else {
            dst_root.join(&rel)
        };
        fs::create_dir_all(&target_dir).map_err(|e| format!("mkdir failed: {e}"))?;

        let rd = fs::read_dir(&cur).map_err(|e| format!("read_dir failed: {e}"))?;
        for entry in rd.flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("Transfer cancelled by user.".to_string());
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || native::junction::is_reparse_point(&p) {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
                continue;
            }
            if meta.is_file() {
                let dst_file = target_dir.join(entry.file_name());
                let mut reader = File::open(&p).map_err(|e| format!("open src failed: {e}"))?;
                let mut writer = File::create(&dst_file).map_err(|e| format!("create dst failed: {e}"))?;
                loop {
                    let n = reader.read(&mut buf).map_err(|e| format!("read failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&buf[..n]).map_err(|e| format!("write failed: {e}"))?;
                    copied_bytes = copied_bytes.saturating_add(n as u64);
                }
                copied_files += 1;
                if last_report.elapsed() >= Duration::from_millis(120) || copied_files == total_files {
                    last_report = Instant::now();
                    if let Some(cb) = progress {
                        let secs = start.elapsed().as_secs_f64();
                        let bps = if secs > 0.1 { copied_bytes as f64 / secs } else { 0.0 };
                        let eta = if bps > 1.0 && total_bytes > copied_bytes {
                            Some((total_bytes - copied_bytes) as f64 / bps)
                        } else {
                            None
                        };
                        cb(&MoveProgress {
                            phase: MovePhase::Copying,
                            message: format!(
                                "Copied {}/{} files",
                                format::format_thousands(copied_files),
                                format::format_thousands(total_files)
                            ),
                            current_file: entry.file_name().to_string_lossy().into_owned(),
                            files_processed: copied_files,
                            total_files,
                            bytes_processed: copied_bytes,
                            total_bytes,
                            bytes_per_second: bps,
                            estimated_remaining_secs: eta,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn fail(message: impl Into<String>) -> MoveOperationResult {
    MoveOperationResult {
        success: false,
        dry_run: false,
        message: message.into(),
        record: None,
        safety_check: None,
    }
}

#[cfg(windows)]
fn read_offline_os_version(software_hive: &Path) -> Option<(String, String)> {
    use std::process::Command;
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    let mount_name = format!("AppMoverOffline_{}", &Uuid::new_v4().simple().to_string()[..8]);
    let target = format!(r"HKLM\{mount_name}");
    let loaded = Command::new("reg.exe")
        .args(["load", &target, &software_hive.to_string_lossy()])
        .output()
        .ok()
        .is_some_and(|o| o.status.success());
    if !loaded {
        return None;
    }

    let info = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"{mount_name}\Microsoft\Windows NT\CurrentVersion"))
        .ok()
        .map(|k| {
            let name = k.get_value::<String, _>("ProductName").unwrap_or_default();
            let disp = k.get_value::<String, _>("DisplayVersion").unwrap_or_default();
            let build = k.get_value::<String, _>("CurrentBuild").unwrap_or_default();
            let ver = if disp.is_empty() {
                build
            } else {
                format!("{disp} (Build {build})")
            };
            (name, ver)
        });

    let _ = Command::new("reg.exe").args(["unload", &target]).output();
    info
}
