use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::format;
use crate::history::MoveHistoryStore;
use crate::models::{DiscoveredJunction, MoveOperationResult, MoveRecordStatus};
use crate::native;

pub struct JunctionManagerService {
    history: MoveHistoryStore,
}

impl JunctionManagerService {
    pub fn new(history: Option<MoveHistoryStore>) -> Self {
        Self {
            history: history.unwrap_or_default(),
        }
    }

    pub fn scan_junctions(
        &self,
        root_path: &str,
        max_depth: usize,
        cancel: Option<&AtomicBool>,
        progress: Option<&dyn Fn(&str)>,
    ) -> Vec<DiscoveredJunction> {
        let mut results = Vec::new();
        let norm_root = format::normalize_path(root_path);
        if norm_root.is_empty() || !Path::new(&norm_root).is_dir() {
            return results;
        }

        let tracked: HashMap<String, String> = self
            .history
            .get_all()
            .into_iter()
            .filter(|r| r.status == MoveRecordStatus::Active)
            .map(|r| (format::normalize_path(&r.original_path).to_ascii_lowercase(), r.id))
            .collect();

        let win_dir = native::windows_dir().map(|w| format::normalize_path(&w));
        let mut stack = vec![(norm_root, 0usize)];
        let mut dirs_scanned = 0usize;

        while let Some((current, depth)) = stack.pop() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            dirs_scanned += 1;
            if dirs_scanned.is_multiple_of(50)
                && let Some(cb) = progress
            {
                cb(&format!(
                    "Scanned {} folders ({} junction(s) found)...",
                    format::format_thousands(dirs_scanned as u64),
                    results.len()
                ));
            }

            let Ok(rd) = fs::read_dir(&current) else {
                continue;
            };
            for entry in rd.flatten() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    break;
                }
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if matches!(
                    name.to_ascii_lowercase().as_str(),
                    "$recycle.bin" | "system volume information" | "winsxs" | "node_modules" | ".git"
                ) {
                    continue;
                }

                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.is_dir() && !meta.file_type().is_symlink() && !native::junction::is_reparse_point(&p) {
                    continue;
                }

                let norm_sub = format::normalize_path(&p.to_string_lossy());
                if let Some(ref wd) = win_dir
                    && format::paths_equal(&norm_sub, wd)
                {
                    continue;
                }

                if native::junction::is_junction(&p) {
                    let target = native::junction::get_target(&p).unwrap_or_default();
                    let is_valid = !target.is_empty() && Path::new(&target).is_dir();
                    let tracked_id = tracked.get(&norm_sub.to_ascii_lowercase()).cloned();
                    results.push(DiscoveredJunction {
                        junction_path: norm_sub,
                        target_path: target,
                        is_target_valid: is_valid,
                        tracked_record_id: tracked_id,
                    });
                    continue;
                }

                if native::junction::is_reparse_point(&p) || meta.file_type().is_symlink() {
                    continue;
                }

                if depth < max_depth {
                    stack.push((norm_sub, depth + 1));
                }
            }
        }

        results.sort_by(|a, b| {
            a.is_target_valid.cmp(&b.is_target_valid).then_with(|| {
                a.junction_path
                    .to_ascii_lowercase()
                    .cmp(&b.junction_path.to_ascii_lowercase())
            })
        });
        results
    }

    pub fn relink_junction(&self, junction_path: &str, new_target_path: &str) -> MoveOperationResult {
        let norm_j = format::normalize_path(junction_path);
        let norm_t = format::normalize_path(new_target_path);

        if !native::junction::is_junction(Path::new(&norm_j)) {
            return MoveOperationResult {
                success: false,
                dry_run: false,
                message: format!("'{norm_j}' is not an NTFS junction."),
                record: None,
                safety_check: None,
            };
        }
        if !Path::new(&norm_t).is_dir() {
            return MoveOperationResult {
                success: false,
                dry_run: false,
                message: format!("New target directory does not exist: '{norm_t}'."),
                record: None,
                safety_check: None,
            };
        }

        let prev_target = native::junction::get_target(Path::new(&norm_j));
        let res = (|| -> Result<(), String> {
            native::junction::delete(Path::new(&norm_j))?;
            native::junction::create(Path::new(&norm_j), Path::new(&norm_t))?;
            Ok(())
        })();

        if let Err(err) = res {
            if Path::new(&norm_j).symlink_metadata().is_err()
                && let Some(prev) = prev_target
            {
                let _ = native::junction::create(Path::new(&norm_j), Path::new(&prev));
            }
            return MoveOperationResult {
                success: false,
                dry_run: false,
                message: format!("Failed to re-link junction: {err}"),
                record: None,
                safety_check: None,
            };
        }

        if let Some(mut rec) = self.history.find_by_id_or_path(&norm_j)
            && rec.status == MoveRecordStatus::Active
            && format::paths_equal(&rec.original_path, &norm_j)
        {
            rec.destination_path = norm_t.clone();
            let _ = self.history.add_or_update(&rec);
        }

        MoveOperationResult {
            success: true,
            dry_run: false,
            message: format!("Re-linked '{norm_j}' -> '{norm_t}'."),
            record: None,
            safety_check: None,
        }
    }

    pub fn bulk_remap_drive_letter(
        &self,
        junctions: &[DiscoveredJunction],
        old_drive_letter: char,
        new_drive_letter: char,
    ) -> (usize, usize, Vec<String>) {
        let mut repaired = 0usize;
        let mut skipped = 0usize;
        let mut messages = Vec::new();
        let old_prefix = format!("{}:\\", old_drive_letter.to_ascii_uppercase());
        let new_prefix = format!("{}:\\", new_drive_letter.to_ascii_uppercase());

        for j in junctions {
            if j.target_path.len() < old_prefix.len()
                || !j.target_path[..old_prefix.len()].eq_ignore_ascii_case(&old_prefix)
            {
                skipped += 1;
                continue;
            }
            let candidate = format!("{new_prefix}{}", &j.target_path[old_prefix.len()..]);
            if !Path::new(&candidate).is_dir() {
                skipped += 1;
                messages.push(format!(
                    "Skipped '{}': '{candidate}' does not exist.",
                    j.junction_path
                ));
                continue;
            }
            let res = self.relink_junction(&j.junction_path, &candidate);
            if res.success {
                repaired += 1;
            } else {
                skipped += 1;
            }
            messages.push(res.message);
        }

        (repaired, skipped, messages)
    }
}
