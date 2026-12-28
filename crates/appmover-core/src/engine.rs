use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::format;
use crate::history::MoveHistoryStore;
use crate::models::{
    BatchItemStatus, BatchMoveItem, DriveInfoModel, DriveSpaceProjection, MoveOperationResult,
    MovePhase, MoveProgress, MoveRecord, SafetyCheckResult,
};
use crate::native;
use crate::safety::SafetyValidator;

pub type ProgressCb<'a> = Option<&'a dyn Fn(&MoveProgress)>;
pub type HookFn = Box<dyn Fn() -> Result<(), String> + Send + Sync>;

pub struct AppMoveEngine {
    history: MoveHistoryStore,
    validator: SafetyValidator,
    /// Optional diagnostic hook invoked right after backup rename and before junction creation.
    pub on_after_backup_rename: Option<HookFn>,
}

impl AppMoveEngine {
    pub fn new(history: Option<MoveHistoryStore>, validator: Option<SafetyValidator>) -> Self {
        Self {
            history: history.unwrap_or_default(),
            validator: validator.unwrap_or_default(),
            on_after_backup_rename: None,
        }
    }

    pub fn history(&self) -> &MoveHistoryStore {
        &self.history
    }

    pub fn validator(&self) -> &SafetyValidator {
        &self.validator
    }

    pub fn move_folder(
        &self,
        source_path: &str,
        destination_path: &str,
        display_name: Option<&str>,
        dry_run: bool,
        verify_hashes: bool,
        cancel: Option<&AtomicBool>,
        progress: ProgressCb<'_>,
    ) -> MoveOperationResult {
        report(progress, MovePhase::Validating, "Running pre-flight safety checks...");
        let check = self.validator.validate_move(source_path, destination_path, cancel);

        if !check.is_safe() {
            let err = build_safety_error_summary(&check);
            report(progress, MovePhase::Failed, &err);
            return MoveOperationResult {
                success: false,
                dry_run,
                message: err,
                record: None,
                safety_check: Some(check),
            };
        }

        let norm_src = check.source_path.clone();
        let norm_dst = check.destination_path.clone();
        let item_label = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format::file_name_of(&norm_src));

        if dry_run {
            let msg = format!(
                "[Dry Run] Ready to move '{item_label}' ({}, {} files) from '{norm_src}' to '{norm_dst}' and create NTFS junction.",
                format::format_bytes(check.estimated_bytes),
                format::format_thousands(check.estimated_file_count)
            );
            report_full(
                progress,
                MovePhase::Completed,
                &msg,
                "",
                check.estimated_file_count,
                check.estimated_file_count,
                check.estimated_bytes,
                check.estimated_bytes,
                0.0,
                None,
            );
            return MoveOperationResult {
                success: true,
                dry_run: true,
                message: msg,
                record: None,
                safety_check: Some(check),
            };
        }

        let op_id = &Uuid::new_v4().simple().to_string()[..10];
        let backup_path = format!("{norm_src}.__appmover_backup_{op_id}");

        let mut copied_to_dest = false;
        let mut renamed_to_backup = false;
        let mut junction_created = false;

        let outcome: Result<MoveRecord, (bool, String)> = (|| {
            // Phase 1: Scan
            report(
                progress,
                MovePhase::Scanning,
                &format!("Scanning files in '{item_label}'..."),
            );
            let manifest = build_manifest(Path::new(&norm_src), cancel)?;

            // Phase 2: Copy
            copied_to_dest = true;
            copy_manifest(
                &manifest,
                Path::new(&norm_src),
                Path::new(&norm_dst),
                cancel,
                progress,
            )?;

            // Phase 3: Verify
            let vmsg = if verify_hashes {
                format!(
                    "Verifying {} files (SHA-256)...",
                    format::format_thousands(manifest.files.len() as u64)
                )
            } else {
                format!(
                    "Verifying {} files...",
                    format::format_thousands(manifest.files.len() as u64)
                )
            };
            report_full(
                progress,
                MovePhase::Verifying,
                &vmsg,
                "",
                0,
                manifest.files.len() as u64,
                0,
                manifest.total_bytes,
                0.0,
                None,
            );
            verify_manifest(
                &manifest,
                Path::new(&norm_src),
                Path::new(&norm_dst),
                verify_hashes,
                cancel,
                progress,
            )?;

            check_cancel(cancel)?;

            // Phase 4: Atomic rename original -> backup
            report(
                progress,
                MovePhase::Swapping,
                "Atomically staging original folder as backup...",
            );
            fs::rename(&norm_src, &backup_path)
                .map_err(|e| (false, format!("Failed to stage original folder (files may be locked): {e}")))?;
            renamed_to_backup = true;

            if let Some(ref hook) = self.on_after_backup_rename {
                hook().map_err(|e| (false, e))?;
            }

            // Phase 5: Create junction
            report(
                progress,
                MovePhase::Linking,
                &format!("Creating NTFS junction at '{norm_src}'..."),
            );
            native::junction::create(Path::new(&norm_src), Path::new(&norm_dst))
                .map_err(|e| (false, e))?;
            junction_created = true;

            // Verify junction target
            let resolved = native::junction::get_target(Path::new(&norm_src));
            if !resolved
                .as_deref()
                .is_some_and(|t| format::paths_equal(t, &norm_dst))
            {
                return Err((
                    false,
                    format!(
                        "Created junction target verification failed. Expected '{norm_dst}', got '{}'.",
                        resolved.as_deref().unwrap_or("null")
                    ),
                ));
            }

            // Phase 6: Persist history record before deleting backup
            let record = MoveRecord::new(
                &item_label,
                &norm_src,
                &norm_dst,
                manifest.total_bytes,
                manifest.files.len() as u64,
            );
            self.history
                .add_or_update(&record)
                .map_err(|e| (false, e))?;

            // Phase 7: Delete backup
            report(
                progress,
                MovePhase::CleaningUp,
                "Removing original backup folder...",
            );
            if let Err(cleanup_err) = force_delete_dir(Path::new(&backup_path)) {
                let warn_msg = format!(
                    "Moved '{item_label}' successfully, but could not delete temporary backup '{backup_path}': {cleanup_err}"
                );
                report_full(
                    progress,
                    MovePhase::Completed,
                    &warn_msg,
                    "",
                    record.file_count,
                    record.file_count,
                    record.size_bytes,
                    record.size_bytes,
                    0.0,
                    None,
                );
                return Ok(record);
            }

            Ok(record)
        })();

        match outcome {
            Ok(record) => {
                let done_msg = format!(
                    "Successfully moved '{item_label}' ({}) to '{norm_dst}'.",
                    format::format_bytes(record.size_bytes)
                );
                report_full(
                    progress,
                    MovePhase::Completed,
                    &done_msg,
                    "",
                    record.file_count,
                    record.file_count,
                    record.size_bytes,
                    record.size_bytes,
                    0.0,
                    None,
                );
                MoveOperationResult {
                    success: true,
                    dry_run: false,
                    message: done_msg,
                    record: Some(record),
                    safety_check: Some(check),
                }
            }
            Err((true, _)) => {
                rollback_move(
                    &norm_src,
                    &norm_dst,
                    &backup_path,
                    copied_to_dest,
                    renamed_to_backup,
                    junction_created,
                    progress,
                );
                let msg = "Move was cancelled by user. Original folder was preserved untouched."
                    .to_string();
                report(progress, MovePhase::Cancelled, &msg);
                MoveOperationResult {
                    success: false,
                    dry_run: false,
                    message: msg,
                    record: None,
                    safety_check: Some(check),
                }
            }
            Err((false, err)) => {
                rollback_move(
                    &norm_src,
                    &norm_dst,
                    &backup_path,
                    copied_to_dest,
                    renamed_to_backup,
                    junction_created,
                    progress,
                );
                let msg = format!("Move failed and rolled back cleanly: {err}");
                report(progress, MovePhase::Failed, &msg);
                MoveOperationResult {
                    success: false,
                    dry_run: false,
                    message: msg,
                    record: None,
                    safety_check: Some(check),
                }
            }
        }
    }

    pub fn restore_record(
        &self,
        record: &MoveRecord,
        dry_run: bool,
        verify_hashes: bool,
        cancel: Option<&AtomicBool>,
        progress: ProgressCb<'_>,
    ) -> MoveOperationResult {
        report(progress, MovePhase::Validating, "Validating restore pre-flight checks...");
        let check = self.validator.validate_restore(record, cancel);

        if !check.is_safe() {
            let err = build_safety_error_summary(&check);
            report(progress, MovePhase::Failed, &err);
            return MoveOperationResult {
                success: false,
                dry_run,
                message: err,
                record: Some(record.clone()),
                safety_check: Some(check),
            };
        }

        let norm_orig = format::normalize_path(&record.original_path);
        let norm_dest = format::normalize_path(&record.destination_path);

        if dry_run {
            let msg = format!(
                "[Dry Run] Ready to restore '{}' ({}) from '{norm_dest}' back to '{norm_orig}'.",
                record.display_name,
                format::format_bytes(check.estimated_bytes)
            );
            report(progress, MovePhase::Completed, &msg);
            return MoveOperationResult {
                success: true,
                dry_run: true,
                message: msg,
                record: Some(record.clone()),
                safety_check: Some(check),
            };
        }

        let op_id = &Uuid::new_v4().simple().to_string()[..10];
        let staging_path = format!("{norm_orig}.__appmover_restore_{op_id}");

        let mut staging_created = false;
        let mut junction_removed = false;
        let mut restored_in_place = false;

        let outcome: Result<MoveRecord, (bool, String)> = (|| {
            report(
                progress,
                MovePhase::Scanning,
                &format!("Scanning files in '{norm_dest}'..."),
            );
            let manifest = build_manifest(Path::new(&norm_dest), cancel)?;

            staging_created = true;
            copy_manifest(
                &manifest,
                Path::new(&norm_dest),
                Path::new(&staging_path),
                cancel,
                progress,
            )?;

            report_full(
                progress,
                MovePhase::Verifying,
                "Verifying restored files...",
                "",
                0,
                manifest.files.len() as u64,
                0,
                manifest.total_bytes,
                0.0,
                None,
            );
            verify_manifest(
                &manifest,
                Path::new(&norm_dest),
                Path::new(&staging_path),
                verify_hashes,
                cancel,
                progress,
            )?;

            check_cancel(cancel)?;

            report(
                progress,
                MovePhase::Swapping,
                "Removing NTFS junction and restoring original folder...",
            );
            native::junction::delete(Path::new(&norm_orig)).map_err(|e| (false, e))?;
            junction_removed = true;

            fs::rename(&staging_path, &norm_orig)
                .map_err(|e| (false, format!("Failed to rename staging folder into place: {e}")))?;
            restored_in_place = true;

            self.history
                .mark_restored(&record.id)
                .map_err(|e| (false, e))?;
            let mut updated = record.clone();
            updated.status = crate::models::MoveRecordStatus::Restored;
            updated.restored_at_utc = Some(chrono::Utc::now());

            report(
                progress,
                MovePhase::CleaningUp,
                "Removing old copy at destination...",
            );
            let _ = force_delete_dir(Path::new(&norm_dest));
            Ok(updated)
        })();

        match outcome {
            Ok(updated) => {
                let ok_msg = format!(
                    "Successfully restored '{}' back to '{norm_orig}'.",
                    record.display_name
                );
                report_full(
                    progress,
                    MovePhase::Completed,
                    &ok_msg,
                    "",
                    updated.file_count,
                    updated.file_count,
                    updated.size_bytes,
                    updated.size_bytes,
                    0.0,
                    None,
                );
                MoveOperationResult {
                    success: true,
                    dry_run: false,
                    message: ok_msg,
                    record: Some(updated),
                    safety_check: Some(check),
                }
            }
            Err((true, _)) => {
                rollback_restore(
                    &norm_orig,
                    &norm_dest,
                    &staging_path,
                    staging_created,
                    junction_removed,
                    restored_in_place,
                    progress,
                );
                let msg = "Restore was cancelled. Junction and destination data remain intact."
                    .to_string();
                report(progress, MovePhase::Cancelled, &msg);
                MoveOperationResult {
                    success: false,
                    dry_run: false,
                    message: msg,
                    record: Some(record.clone()),
                    safety_check: Some(check),
                }
            }
            Err((false, err)) => {
                rollback_restore(
                    &norm_orig,
                    &norm_dest,
                    &staging_path,
                    staging_created,
                    junction_removed,
                    restored_in_place,
                    progress,
                );
                let msg = format!("Restore failed and rolled back cleanly: {err}");
                report(progress, MovePhase::Failed, &msg);
                MoveOperationResult {
                    success: false,
                    dry_run: false,
                    message: msg,
                    record: Some(record.clone()),
                    safety_check: Some(check),
                }
            }
        }
    }

    pub fn calculate_space_projections(
        queue_items: &[BatchMoveItem],
        drives: &[DriveInfoModel],
    ) -> Vec<DriveSpaceProjection> {
        let mut deltas: HashMap<String, i128> = HashMap::new();
        for item in queue_items {
            if matches!(
                item.status,
                BatchItemStatus::Completed | BatchItemStatus::Skipped
            ) {
                continue;
            }
            let size = item.estimated_bytes.unwrap_or(0) as i128;
            if size <= 0 {
                continue;
            }
            let (Some(src_root), Some(dst_root)) = (
                format::path_root(&item.source_path),
                format::path_root(&item.destination_path),
            ) else {
                continue;
            };
            if src_root.eq_ignore_ascii_case(&dst_root) {
                continue;
            }
            *deltas.entry(src_root.to_ascii_uppercase()).or_insert(0) += size;
            *deltas.entry(dst_root.to_ascii_uppercase()).or_insert(0) -= size;
        }

        let mut out = Vec::new();
        for d in drives {
            if let Some(&delta) = deltas.get(&d.name.to_ascii_uppercase())
                && delta != 0
            {
                out.push(DriveSpaceProjection {
                    drive_name: d.name.clone(),
                    total_bytes: d.total_bytes,
                    current_free_bytes: d.free_bytes,
                    delta_bytes: delta,
                });
            }
        }
        out
    }
}

impl Default for AppMoveEngine {
    fn default() -> Self {
        Self::new(None, None)
    }
}

struct CopyManifest {
    relative_dirs: Vec<String>,
    files: Vec<(String, u64)>,
    nested_links: Vec<(String, String, bool)>,
    total_bytes: u64,
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<(), (bool, String)> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        Err((true, "Cancelled by user".to_string()))
    } else {
        Ok(())
    }
}

fn build_manifest(root: &Path, cancel: Option<&AtomicBool>) -> Result<CopyManifest, (bool, String)> {
    let mut manifest = CopyManifest {
        relative_dirs: Vec::new(),
        files: Vec::new(),
        nested_links: Vec::new(),
        total_bytes: 0,
    };
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        check_cancel(cancel)?;
        let rel_dir = format::relative_path_str(root, &dir);
        if !rel_dir.is_empty() && rel_dir != "." {
            manifest.relative_dirs.push(rel_dir);
        }

        let rd = fs::read_dir(&dir)
            .map_err(|e| (false, format!("Cannot enumerate '{}': {e}", dir.display())))?;
        for entry in rd {
            check_cancel(cancel)?;
            let entry = entry.map_err(|e| (false, format!("Directory entry error: {e}")))?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| (false, format!("Cannot stat '{}': {e}", p.display())))?;
            let rel = format::relative_path_str(root, &p);

            if meta.file_type().is_symlink() || native::junction::is_reparse_point(&p) {
                let is_j = native::junction::is_junction(&p);
                let target = native::junction::get_target(&p)
                    .or_else(|| fs::read_link(&p).ok().map(|t| t.to_string_lossy().into_owned()));
                if let Some(t) = target
                    && !t.is_empty()
                {
                    manifest.nested_links.push((rel, t, is_j));
                }
                continue;
            }

            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                manifest.total_bytes = manifest.total_bytes.saturating_add(meta.len());
                manifest.files.push((rel, meta.len()));
            }
        }
    }

    Ok(manifest)
}

fn copy_manifest(
    manifest: &CopyManifest,
    src_root: &Path,
    dst_root: &Path,
    cancel: Option<&AtomicBool>,
    progress: ProgressCb<'_>,
) -> Result<(), (bool, String)> {
    fs::create_dir_all(dst_root)
        .map_err(|e| (false, format!("Cannot create destination '{}': {e}", dst_root.display())))?;

    for rel_dir in &manifest.relative_dirs {
        check_cancel(cancel)?;
        let dst_dir = dst_root.join(rel_dir);
        fs::create_dir_all(&dst_dir)
            .map_err(|e| (false, format!("Cannot create subdir '{}': {e}", dst_dir.display())))?;
    }

    let mut buf = vec![0u8; 81920];
    let mut files_copied = 0u64;
    let mut bytes_copied = 0u64;
    let total_files = manifest.files.len() as u64;
    let start = Instant::now();
    let mut last_report = Instant::now() - Duration::from_secs(1);

    for (rel_file, _) in &manifest.files {
        check_cancel(cancel)?;
        let src_file = src_root.join(rel_file);
        let dst_file = dst_root.join(rel_file);
        if let Some(parent) = dst_file.parent() {
            fs::create_dir_all(parent).map_err(|e| (false, format!("mkdir error: {e}")))?;
        }

        let mut reader = File::open(&src_file)
            .map_err(|e| (false, format!("Cannot open source '{}': {e}", src_file.display())))?;
        let mut writer = File::create(&dst_file)
            .map_err(|e| (false, format!("Cannot create dest '{}': {e}", dst_file.display())))?;

        loop {
            check_cancel(cancel)?;
            let n = reader
                .read(&mut buf)
                .map_err(|e| (false, format!("Read error on '{rel_file}': {e}")))?;
            if n == 0 {
                break;
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| (false, format!("Write error on '{rel_file}': {e}")))?;
            bytes_copied = bytes_copied.saturating_add(n as u64);

            if last_report.elapsed() >= Duration::from_millis(120) {
                last_report = Instant::now();
                let secs = start.elapsed().as_secs_f64();
                let bps = if secs > 0.1 {
                    bytes_copied as f64 / secs
                } else {
                    0.0
                };
                let eta = if bps > 1.0 && manifest.total_bytes > bytes_copied {
                    Some((manifest.total_bytes - bytes_copied) as f64 / bps)
                } else {
                    None
                };
                report_full(
                    progress,
                    MovePhase::Copying,
                    &format!("Copying {rel_file}"),
                    rel_file,
                    files_copied,
                    total_files,
                    bytes_copied,
                    manifest.total_bytes,
                    bps,
                    eta,
                );
            }
        }

        // Preserve read-only / permissions best effort
        if let Ok(meta) = fs::metadata(&src_file) {
            let _ = fs::set_permissions(&dst_file, meta.permissions());
        }

        files_copied += 1;
        if last_report.elapsed() >= Duration::from_millis(120) || files_copied == total_files {
            last_report = Instant::now();
            let secs = start.elapsed().as_secs_f64();
            let bps = if secs > 0.1 {
                bytes_copied as f64 / secs
            } else {
                0.0
            };
            let eta = if bps > 1.0 && manifest.total_bytes > bytes_copied {
                Some((manifest.total_bytes - bytes_copied) as f64 / bps)
            } else {
                None
            };
            report_full(
                progress,
                MovePhase::Copying,
                &format!(
                    "Copied {}/{} files",
                    format::format_thousands(files_copied),
                    format::format_thousands(total_files)
                ),
                rel_file,
                files_copied,
                total_files,
                bytes_copied,
                manifest.total_bytes,
                bps,
                eta,
            );
        }
    }

    // Recreate nested junctions / symlinks
    for (rel_path, target, is_junction) in &manifest.nested_links {
        check_cancel(cancel)?;
        let dst_link = dst_root.join(rel_path);
        if let Some(parent) = dst_link.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if *is_junction {
            native::junction::create(&dst_link, Path::new(target))
                .map_err(|e| (false, format!("Failed to recreate nested junction '{rel_path}': {e}")))?;
        }
    }

    Ok(())
}

fn verify_manifest(
    manifest: &CopyManifest,
    src_root: &Path,
    dst_root: &Path,
    verify_hashes: bool,
    cancel: Option<&AtomicBool>,
    progress: ProgressCb<'_>,
) -> Result<(), (bool, String)> {
    let mut verified = 0u64;
    let mut bytes_verified = 0u64;
    let total_files = manifest.files.len() as u64;

    for (rel_file, expected_len) in &manifest.files {
        check_cancel(cancel)?;
        let src_file = src_root.join(rel_file);
        let dst_file = dst_root.join(rel_file);

        let meta = fs::metadata(&dst_file).map_err(|_| {
            (
                false,
                format!("Verification failed: missing file '{rel_file}' in destination."),
            )
        })?;
        if meta.len() != *expected_len {
            return Err((
                false,
                format!(
                    "Verification failed: size mismatch for '{rel_file}' (expected {expected_len} bytes, got {} bytes).",
                    meta.len()
                ),
            ));
        }

        if verify_hashes {
            let src_hash = sha256_file(&src_file).map_err(|e| (false, e))?;
            let dst_hash = sha256_file(&dst_file).map_err(|e| (false, e))?;
            if src_hash != dst_hash {
                return Err((
                    false,
                    format!("Verification failed: SHA-256 hash mismatch for '{rel_file}'."),
                ));
            }
        }

        verified += 1;
        bytes_verified = bytes_verified.saturating_add(*expected_len);
        if verified % 100 == 0 || verified == total_files {
            report_full(
                progress,
                MovePhase::Verifying,
                &format!(
                    "Verified {}/{} files",
                    format::format_thousands(verified),
                    format::format_thousands(total_files)
                ),
                rel_file,
                verified,
                total_files,
                bytes_verified,
                manifest.total_bytes,
                0.0,
                None,
            );
        }
    }

    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let mut file =
        File::open(path).map_err(|e| format!("Cannot open '{}' for hashing: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Read error while hashing '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn rollback_move(
    norm_src: &str,
    norm_dst: &str,
    backup_path: &str,
    copied_to_dest: bool,
    renamed_to_backup: bool,
    junction_created: bool,
    progress: ProgressCb<'_>,
) {
    report(
        progress,
        MovePhase::RollingBack,
        "Rolling back partial move...",
    );
    if junction_created && native::junction::is_junction(Path::new(norm_src)) {
        let _ = native::junction::delete(Path::new(norm_src));
    }
    if renamed_to_backup
        && Path::new(backup_path).exists()
        && Path::new(norm_src).symlink_metadata().is_err()
    {
        let _ = fs::rename(backup_path, norm_src);
    }
    if copied_to_dest && Path::new(norm_dst).exists() {
        let _ = force_delete_dir(Path::new(norm_dst));
    }
}

fn rollback_restore(
    norm_orig: &str,
    norm_dest: &str,
    staging_path: &str,
    staging_created: bool,
    junction_removed: bool,
    restored_in_place: bool,
    progress: ProgressCb<'_>,
) {
    report(
        progress,
        MovePhase::RollingBack,
        "Rolling back partial restore...",
    );
    if restored_in_place
        && Path::new(norm_orig).exists()
        && !native::junction::is_junction(Path::new(norm_orig))
    {
        let _ = force_delete_dir(Path::new(norm_orig));
    }
    if junction_removed
        && Path::new(norm_orig).symlink_metadata().is_err()
        && Path::new(norm_dest).is_dir()
    {
        let _ = native::junction::create(Path::new(norm_orig), Path::new(norm_dest));
    }
    if staging_created && Path::new(staging_path).exists() {
        let _ = force_delete_dir(Path::new(staging_path));
    }
}

/// Safely deletes a directory tree without ever recursing into junctions or symlinks.
/// Clears read-only flags before unlinking files.
pub fn force_delete_dir(path: &Path) -> Result<(), String> {
    if path.symlink_metadata().is_err() {
        return Ok(());
    }
    if native::junction::is_junction(path) {
        return native::junction::delete(path);
    }
    if native::junction::is_reparse_point(path) {
        return fs::remove_file(path)
            .or_else(|_| fs::remove_dir(path))
            .map_err(|e| format!("Failed to remove link '{}': {e}", path.display()));
    }

    let rd = fs::read_dir(path)
        .map_err(|e| format!("Cannot read '{}' during cleanup: {e}", path.display()))?;
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if native::junction::is_junction(&p) {
            native::junction::delete(&p)?;
        } else if meta.file_type().is_symlink() || native::junction::is_reparse_point(&p) {
            fs::remove_file(&p)
                .or_else(|_| fs::remove_dir(&p))
                .map_err(|e| format!("Failed to remove link '{}': {e}", p.display()))?;
        } else if meta.is_dir() {
            force_delete_dir(&p)?;
        } else {
            clear_readonly(&p);
            fs::remove_file(&p)
                .map_err(|e| format!("Failed to delete file '{}': {e}", p.display()))?;
        }
    }

    clear_readonly(path);
    fs::remove_dir(path)
        .map_err(|e| format!("Failed to delete dir '{}': {e}", path.display()))
}

fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[cfg(windows)]
            {
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
            #[cfg(not(windows))]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = perms.mode() | 0o200;
                perms.set_mode(mode);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
}

fn build_safety_error_summary(check: &SafetyCheckResult) -> String {
    let mut parts = check.errors.clone();
    if !check.locking_processes.is_empty() {
        let procs: Vec<String> = check
            .locking_processes
            .iter()
            .map(|p| format!("{} (PID {})", p.process_name, p.process_id))
            .collect();
        parts.push(format!(
            "Files are currently in use by running process(es): {}. Close them and retry.",
            procs.join(", ")
        ));
    }
    parts.join(" ")
}

fn report(progress: ProgressCb<'_>, phase: MovePhase, message: &str) {
    if let Some(cb) = progress {
        cb(&MoveProgress::simple(phase, message));
    }
}

#[allow(clippy::too_many_arguments)]
fn report_full(
    progress: ProgressCb<'_>,
    phase: MovePhase,
    message: &str,
    current_file: &str,
    files_processed: u64,
    total_files: u64,
    bytes_processed: u64,
    total_bytes: u64,
    bytes_per_second: f64,
    estimated_remaining_secs: Option<f64>,
) {
    if let Some(cb) = progress {
        cb(&MoveProgress {
            phase,
            message: message.to_string(),
            current_file: current_file.to_string(),
            files_processed,
            total_files,
            bytes_processed,
            total_bytes,
            bytes_per_second,
            estimated_remaining_secs,
        });
    }
}
