use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crate::format;
use crate::models::{LockedProcessInfo, MoveRecord, MoveRecordStatus, SafetyCheckResult};
use crate::native;
use crate::scanner::FileSystemScanner;

#[derive(Debug, Default, Clone)]
pub struct SafetyValidator {
    scanner: FileSystemScanner,
}

impl SafetyValidator {
    pub fn new(scanner: Option<FileSystemScanner>) -> Self {
        Self {
            scanner: scanner.unwrap_or_default(),
        }
    }

    pub fn is_protected_system_path(path: &str) -> Result<(), String> {
        if path.trim().is_empty() {
            return Err("Path is empty.".to_string());
        }
        let normalized = format::normalize_path(path);
        if normalized.is_empty() {
            return Err("Path is not a valid filesystem path.".to_string());
        }
        if let Some(root) = format::path_root(&normalized)
            && normalized.eq_ignore_ascii_case(&root)
        {
            return Err(format!("Cannot move an entire drive root ({root})."));
        }

        if exact_protected_paths().contains(&normalized.to_ascii_lowercase()) {
            return Err(format!(
                "'{normalized}' is a protected Windows root folder. Move a specific app or subfolder inside it instead."
            ));
        }

        for protected in subtree_protected_paths() {
            if format::paths_equal(&normalized, &protected)
                || format::is_sub_path_of(&normalized, &protected)
            {
                return Err(format!(
                    "'{normalized}' is inside a protected Windows/system location ({protected})."
                ));
            }
        }

        Ok(())
    }

    pub fn validate_move(
        &self,
        source_path: &str,
        destination_path: &str,
        cancel: Option<&AtomicBool>,
    ) -> SafetyCheckResult {
        let norm_src = format::normalize_path(source_path);
        let norm_dst = format::normalize_path(destination_path);

        let mut res = SafetyCheckResult {
            source_path: norm_src.clone(),
            destination_path: norm_dst.clone(),
            ..Default::default()
        };

        if norm_src.is_empty() {
            res.errors.push("Source path is required.".to_string());
        }
        if norm_dst.is_empty() {
            res.errors.push("Destination path is required.".to_string());
        }
        if !res.errors.is_empty() {
            return res;
        }

        let src_p = Path::new(&norm_src);
        let dst_p = Path::new(&norm_dst);

        if src_p.symlink_metadata().is_err() || (!src_p.is_dir() && !native::junction::is_junction(src_p)) {
            res.errors
                .push(format!("Source folder does not exist: {norm_src}"));
            return res;
        }

        // Protected path guard
        if let Err(reason) = Self::is_protected_system_path(&norm_src) {
            res.errors.push(reason);
        }

        // Existing junction / reparse check
        if native::junction::is_junction(src_p) {
            let target = native::junction::get_target(src_p).unwrap_or_else(|| "unknown".into());
            res.errors.push(format!(
                "Source is already an NTFS junction pointing to '{target}'. Restore it first before moving again."
            ));
        } else if native::junction::is_reparse_point(src_p) {
            res.errors.push(format!(
                "Source '{norm_src}' is already a symbolic link or reparse point."
            ));
        }

        // Overlap / nesting check
        if format::paths_equal(&norm_src, &norm_dst) {
            res.errors
                .push("Source and destination paths cannot be the same.".to_string());
        } else if format::is_sub_path_of(&norm_dst, &norm_src) {
            res.errors
                .push("Destination cannot be inside the source folder.".to_string());
        } else if format::is_sub_path_of(&norm_src, &norm_dst) {
            res.errors
                .push("Source cannot be inside the destination folder.".to_string());
        }

        // Destination existence check
        if dst_p.is_file() {
            res.errors.push(format!(
                "A file already exists at the destination path: {norm_dst}"
            ));
        } else if dst_p.is_dir() {
            match fs::read_dir(dst_p) {
                Ok(mut it) => {
                    if it.next().is_some() {
                        res.errors.push(format!(
                            "Destination folder already exists and is not empty: {norm_dst}"
                        ));
                    }
                }
                Err(_) => {
                    res.errors.push(format!(
                        "Cannot inspect existing destination folder: {norm_dst}"
                    ));
                }
            }
        }

        // Drive / filesystem checks
        if let Some(src_drive) = native::drive_info_for_path(&norm_src) {
            #[cfg(windows)]
            if !src_drive.is_ntfs() {
                res.errors.push(format!(
                    "Source drive ({}) is formatted as {}. NTFS is required to create a directory junction at the original location.",
                    src_drive.name, src_drive.drive_format
                ));
            }
            #[cfg(not(windows))]
            let _ = src_drive;
        } else {
            res.errors
                .push(format!("Source drive is not accessible: {norm_src}"));
        }

        if let Some(dst_drive) = native::drive_info_for_path(&norm_dst) {
            res.destination_free_bytes = dst_drive.free_bytes;
            #[cfg(windows)]
            if !dst_drive.is_ntfs() {
                res.warnings.push(format!(
                    "Destination drive ({}) is {} rather than NTFS. Some apps may require NTFS permissions or files larger than 4 GB.",
                    dst_drive.name, dst_drive.drive_format
                ));
            }
        } else {
            res.errors.push(format!(
                "Destination drive does not exist or is not ready: {norm_dst}"
            ));
        }

        // Write permissions / elevation
        if let Some(src_parent) = format::parent_of(&norm_src) {
            let can_write = native::privilege::can_write_to_directory(Path::new(&src_parent));
            res.requires_elevation =
                native::privilege::path_likely_requires_elevation(&norm_src) || !can_write;
            if !can_write {
                if !native::privilege::is_administrator() {
                    res.errors.push(format!(
                        "Administrator privileges are required to modify '{src_parent}'. Restart App Mover as Administrator."
                    ));
                } else {
                    res.errors.push(format!(
                        "Write access denied to source parent directory '{src_parent}'."
                    ));
                }
            }
        }

        if let Some(dst_existing) = find_nearest_existing_dir(dst_p)
            && !native::privilege::can_write_to_directory(&dst_existing)
        {
            if !native::privilege::is_administrator() {
                res.errors.push(format!(
                    "Administrator privileges are required to write to '{}'.",
                    dst_existing.display()
                ));
            } else {
                res.errors.push(format!(
                    "Write access denied to destination directory '{}'.",
                    dst_existing.display()
                ));
            }
        }

        // Size & free space check
        if res.errors.is_empty() || res.destination_free_bytes > 0 {
            let (bytes, files, denied) = self.scanner.calculate_directory_size(src_p, cancel);
            res.estimated_bytes = bytes;
            res.estimated_file_count = files;
            if denied {
                res.warnings.push(
                    "Some subfolders could not be read during size calculation; Administrator privileges may be needed for a complete move."
                        .to_string(),
                );
            }
            let margin = calculate_safety_margin(bytes);
            if res.destination_free_bytes > 0 && res.destination_free_bytes < bytes.saturating_add(margin) {
                res.errors.push(format!(
                    "Insufficient free space on destination drive. Need {} (+ {} buffer), but only {} is available.",
                    format::format_bytes(bytes),
                    format::format_bytes(margin),
                    format::format_bytes(res.destination_free_bytes)
                ));
            }
        }

        // Locking processes
        res.locking_processes = native::restart_manager::find_locking_processes(&norm_src);
        res
    }

    pub fn validate_restore(
        &self,
        record: &MoveRecord,
        cancel: Option<&AtomicBool>,
    ) -> SafetyCheckResult {
        let orig = format::normalize_path(&record.original_path);
        let dest = format::normalize_path(&record.destination_path);
        let mut res = SafetyCheckResult {
            source_path: dest.clone(),
            destination_path: orig.clone(),
            requires_elevation: native::privilege::path_likely_requires_elevation(&orig),
            ..Default::default()
        };

        if record.status == MoveRecordStatus::Restored {
            res.errors
                .push("This move record has already been restored.".to_string());
        }

        let dest_p = Path::new(&dest);
        let orig_p = Path::new(&orig);

        if !dest_p.is_dir() {
            res.errors
                .push(format!("Moved data folder no longer exists at destination: {dest}"));
        }

        if orig_p.symlink_metadata().is_err() {
            res.errors
                .push(format!("Original junction is missing at: {orig}"));
        } else if !native::junction::is_junction(orig_p) {
            res.errors.push(format!(
                "Original path '{orig}' is not an NTFS junction. Refusing to overwrite a real folder."
            ));
        } else {
            let target = native::junction::get_target(orig_p);
            if !target
                .as_deref()
                .is_some_and(|t| format::paths_equal(t, &dest))
            {
                res.errors.push(format!(
                    "Junction at '{orig}' points to '{}' instead of expected '{dest}'.",
                    target.as_deref().unwrap_or("unknown")
                ));
            }
        }

        if let Some(orig_drive) = native::drive_info_for_path(&orig) {
            res.destination_free_bytes = orig_drive.free_bytes;
        } else {
            res.errors
                .push(format!("Original drive is not accessible: {orig}"));
        }

        if let Some(orig_parent) = format::parent_of(&orig)
            && !native::privilege::can_write_to_directory(Path::new(&orig_parent))
        {
            res.requires_elevation = true;
            if native::privilege::is_administrator() {
                res.errors.push(format!(
                    "Write access denied to original parent folder '{orig_parent}'."
                ));
            } else {
                res.errors.push(format!(
                    "Administrator privileges are required to restore to '{orig_parent}'. Restart App Mover as Administrator."
                ));
            }
        }

        if dest_p.is_dir() {
            let (bytes, files, denied) = self.scanner.calculate_directory_size(dest_p, cancel);
            res.estimated_bytes = bytes;
            res.estimated_file_count = files;
            if denied {
                res.warnings
                    .push("Some subfolders in the moved destination could not be read.".to_string());
            }
            let margin = calculate_safety_margin(bytes);
            if res.destination_free_bytes > 0 && res.destination_free_bytes < bytes.saturating_add(margin) {
                res.errors.push(format!(
                    "Insufficient free space on original drive to restore. Need {} (+ {} buffer), available: {}.",
                    format::format_bytes(bytes),
                    format::format_bytes(margin),
                    format::format_bytes(res.destination_free_bytes)
                ));
            }

            let mut locked_dest = native::restart_manager::find_locking_processes(&dest);
            let locked_orig = native::restart_manager::find_locking_processes(&orig);
            let mut seen = HashSet::new();
            locked_dest.extend(locked_orig);
            let merged: Vec<LockedProcessInfo> = locked_dest
                .into_iter()
                .filter(|p| seen.insert(p.process_id))
                .collect();
            res.locking_processes = merged;
        }

        res
    }
}

fn calculate_safety_margin(payload_bytes: u64) -> u64 {
    (payload_bytes / 20).clamp(1024 * 1024, 100 * 1024 * 1024)
}

fn find_nearest_existing_dir(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

fn exact_protected_paths() -> HashSet<String> {
    let mut set = HashSet::new();
    let mut add = |p: Option<String>| {
        if let Some(s) = p {
            let n = format::normalize_path(&s);
            if !n.is_empty() {
                set.insert(n.to_ascii_lowercase());
            }
        }
    };

    add(native::program_files_dir());
    add(native::program_files_x86_dir());
    add(native::program_data_dir());
    if let Some(up) = native::user_profile_dir() {
        add(format::parent_of(&up));
        add(Some(format!("{up}\\Desktop")));
        add(Some(format!("{up}\\Documents")));
        add(Some(up));
    }
    add(native::roaming_app_data_dir());
    if let Some(local) = native::local_app_data_dir() {
        add(Some(format!("{local}\\Programs")));
        add(Some(format!("{local}\\Temp")));
        add(Some(local));
    }
    add(native::system_dir());
    set
}

fn subtree_protected_paths() -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |p: String| {
        let n = format::normalize_path(&p);
        if !n.is_empty() {
            out.push(n);
        }
    };

    if let Some(win) = native::windows_dir() {
        let sys_drive = format::path_root(&win).unwrap_or_else(|| "C:\\".to_string());
        add(win);
        add(format!("{sys_drive}Recovery"));
        add(format!("{sys_drive}$Recycle.Bin"));
        add(format!("{sys_drive}System Volume Information"));
        add(format!("{sys_drive}PerfLogs"));
    }
    if let Some(pd) = native::program_data_dir() {
        add(format!("{pd}\\Microsoft"));
        add(format!("{pd}\\Package Cache"));
    }
    if let Some(local) = native::local_app_data_dir() {
        add(format!("{local}\\Microsoft"));
        add(format!("{local}\\Packages"));
        add(format!("{local}\\Package Cache"));
    }
    if let Some(roaming) = native::roaming_app_data_dir() {
        add(format!("{roaming}\\Microsoft"));
    }
    if let Some(pf) = native::program_files_dir() {
        for sub in [
            "WindowsApps",
            "Common Files",
            "Windows Defender",
            "Windows NT",
            "WindowsPowerShell",
            "ModifiableWindowsApps",
        ] {
            add(format!("{pf}\\{sub}"));
        }
    }
    if let Some(pf86) = native::program_files_x86_dir() {
        for sub in ["Common Files", "Windows Defender", "Windows NT"] {
            add(format!("{pf86}\\{sub}"));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        add(dir.to_string_lossy().into_owned());
    }
    out
}
