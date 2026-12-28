use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::format;
use crate::models::{DriveInfoModel, SpaceScanEntry};
use crate::native;

#[derive(Debug, Default, Clone)]
pub struct FileSystemScanner;

impl FileSystemScanner {
    pub fn new() -> Self {
        Self
    }

    pub fn get_drives(&self) -> Vec<DriveInfoModel> {
        native::list_drives()
    }

    /// Cycle-safe directory size calculation that skips junctions/reparse points.
    /// Returns `(total_bytes, file_count, access_denied)`.
    pub fn calculate_directory_size(
        &self,
        dir_path: &Path,
        cancel: Option<&AtomicBool>,
    ) -> (u64, u64, bool) {
        let mut total_bytes = 0u64;
        let mut file_count = 0u64;
        let mut access_denied = false;
        let mut stack = vec![dir_path.to_path_buf()];

        while let Some(dir) = stack.pop() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let rd = match fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => {
                    access_denied = true;
                    continue;
                }
            };
            for entry in rd {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    break;
                }
                let entry = match entry {
                    Ok(e) => e,
                    Err(_) => {
                        access_denied = true;
                        continue;
                    }
                };
                let p = entry.path();
                let meta = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(_) => {
                        access_denied = true;
                        continue;
                    }
                };
                if meta.file_type().is_symlink() || native::junction::is_reparse_point(&p) {
                    continue;
                }
                if meta.is_file() {
                    total_bytes = total_bytes.saturating_add(meta.len());
                    file_count = file_count.saturating_add(1);
                } else if meta.is_dir() {
                    stack.push(p);
                }
            }
        }

        (total_bytes, file_count, access_denied)
    }

    pub fn scan_subfolders(
        &self,
        root_path: &str,
        max_results: usize,
        cancel: Option<&AtomicBool>,
        progress: Option<&dyn Fn(&str)>,
    ) -> Vec<SpaceScanEntry> {
        let norm = format::normalize_path(root_path);
        let Ok(rd) = fs::read_dir(&norm) else {
            return Vec::new();
        };

        let mut entries = Vec::new();
        for entry in rd.flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let is_junction = native::junction::is_junction(&p);
            if !meta.is_dir() && !is_junction {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(cb) = progress {
                cb(&format!("Scanning {name}..."));
            }

            if is_junction {
                entries.push(SpaceScanEntry {
                    full_path: format::normalize_path(&p.to_string_lossy()),
                    name,
                    size_bytes: 0,
                    file_count: 0,
                    is_junction: true,
                    junction_target: native::junction::get_target(&p),
                    access_denied: false,
                });
            } else {
                let (bytes, files, denied) = self.calculate_directory_size(&p, cancel);
                entries.push(SpaceScanEntry {
                    full_path: format::normalize_path(&p.to_string_lossy()),
                    name,
                    size_bytes: bytes,
                    file_count: files,
                    is_junction: false,
                    junction_target: None,
                    access_denied: denied,
                });
            }
        }

        entries.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        if max_results > 0 && entries.len() > max_results {
            entries.truncate(max_results);
        }
        entries
    }
}
