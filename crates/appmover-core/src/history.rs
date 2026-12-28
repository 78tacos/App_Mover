use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;

use crate::format;
use crate::models::{LinkHealthStatus, MoveRecord, MoveRecordStatus, MoveRecordWithHealth};
use crate::native;

#[derive(Debug, Clone)]
pub struct MoveHistoryStore {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl MoveHistoryStore {
    pub fn new(store_path: Option<&Path>) -> Self {
        let path = match store_path {
            Some(p) => p.to_path_buf(),
            None => Self::default_store_path(),
        };
        Self {
            path,
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn default_store_path() -> PathBuf {
        native::app_data_dir().join("history.json")
    }

    pub fn store_file_path(&self) -> &Path {
        &self.path
    }

    pub fn get_all(&self) -> Vec<MoveRecord> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut records = self.load_internal();
        records.sort_by(|a, b| b.moved_at_utc.cmp(&a.moved_at_utc));
        records
    }

    pub fn get_all_with_health(&self) -> Vec<MoveRecordWithHealth> {
        self.get_all()
            .into_iter()
            .map(Self::evaluate_health)
            .collect()
    }

    pub fn find_by_id_or_path(&self, query: &str) -> Option<MoveRecord> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return None;
        }
        let all = self.get_all();
        if let Some(r) = all.iter().find(|r| r.id.eq_ignore_ascii_case(trimmed)) {
            return Some(r.clone());
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(r) = all
            .iter()
            .find(|r| r.id.to_ascii_lowercase().starts_with(&lower))
        {
            return Some(r.clone());
        }
        if let Some(r) = all.iter().find(|r| {
            r.status == MoveRecordStatus::Active
                && (format::paths_equal(&r.original_path, trimmed)
                    || format::paths_equal(&r.destination_path, trimmed))
        }) {
            return Some(r.clone());
        }
        all.into_iter().find(|r| {
            format::paths_equal(&r.original_path, trimmed)
                || format::paths_equal(&r.destination_path, trimmed)
        })
    }

    pub fn add_or_update(&self, record: &MoveRecord) -> Result<(), String> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut records = self.load_internal();
        if let Some(existing) = records
            .iter_mut()
            .find(|r| r.id.eq_ignore_ascii_case(&record.id))
        {
            *existing = record.clone();
        } else {
            records.push(record.clone());
        }
        self.save_internal(&records)
    }

    pub fn mark_restored(&self, id: &str) -> Result<(), String> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut records = self.load_internal();
        if let Some(existing) = records.iter_mut().find(|r| r.id.eq_ignore_ascii_case(id)) {
            existing.status = MoveRecordStatus::Restored;
            existing.restored_at_utc = Some(Utc::now());
            self.save_internal(&records)?;
        }
        Ok(())
    }

    pub fn remove(&self, id: &str) -> bool {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut records = self.load_internal();
        let before = records.len();
        records.retain(|r| !r.id.eq_ignore_ascii_case(id));
        if records.len() < before {
            let _ = self.save_internal(&records);
            true
        } else {
            false
        }
    }

    pub fn evaluate_health(record: MoveRecord) -> MoveRecordWithHealth {
        if record.status == MoveRecordStatus::Restored {
            let details = match record.restored_at_utc {
                Some(dt) => format!("Restored on {}", dt.format("%Y-%m-%d %H:%M UTC")),
                None => "Restored to original location".to_string(),
            };
            return MoveRecordWithHealth {
                record,
                health: LinkHealthStatus::Restored,
                health_details: details,
            };
        }

        let dest_exists = Path::new(&record.destination_path).is_dir();
        let orig_exists = Path::new(&record.original_path).symlink_metadata().is_ok();

        if !dest_exists {
            let details = format!("Destination folder is missing: {}", record.destination_path);
            return MoveRecordWithHealth {
                record,
                health: LinkHealthStatus::DestinationMissing,
                health_details: details,
            };
        }

        if !orig_exists {
            let details = format!(
                "Junction is missing at original path: {}",
                record.original_path
            );
            return MoveRecordWithHealth {
                record,
                health: LinkHealthStatus::JunctionMissing,
                health_details: details,
            };
        }

        if !native::junction::is_junction(Path::new(&record.original_path)) {
            return MoveRecordWithHealth {
                record,
                health: LinkHealthStatus::OriginalIsNotJunction,
                health_details: "Original path is a regular directory rather than a junction."
                    .to_string(),
            };
        }

        let target = native::junction::get_target(Path::new(&record.original_path));
        match target {
            Some(ref t) if format::paths_equal(t, &record.destination_path) => {
                MoveRecordWithHealth {
                    record,
                    health: LinkHealthStatus::Healthy,
                    health_details: "Junction active and destination verified".to_string(),
                }
            }
            other => {
                let details = format!(
                    "Junction points to '{}' instead of '{}'.",
                    other.as_deref().unwrap_or("unknown"),
                    record.destination_path
                );
                MoveRecordWithHealth {
                    record,
                    health: LinkHealthStatus::JunctionTargetMismatch,
                    health_details: details,
                }
            }
        }
    }

    fn load_internal(&self) -> Vec<MoveRecord> {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save_internal(&self, records: &[MoveRecord]) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Cannot create history dir: {e}"))?;
        }
        let json = serde_json::to_string_pretty(records)
            .map_err(|e| format!("Cannot serialize history: {e}"))?;
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| format!("Cannot write history temp file: {e}"))?;
        fs::rename(&tmp, &self.path).map_err(|e| format!("Cannot finalize history file: {e}"))?;
        Ok(())
    }
}

impl Default for MoveHistoryStore {
    fn default() -> Self {
        Self::new(None)
    }
}
