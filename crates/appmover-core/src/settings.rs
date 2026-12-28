use std::fs;
use std::path::{Path, PathBuf};

use crate::models::AppMoverSettings;
use crate::native;

#[derive(Debug, Clone)]
pub struct SettingsStore {
    path: PathBuf,
}

impl SettingsStore {
    pub fn new(custom_path: Option<&Path>) -> Self {
        let path = match custom_path {
            Some(p) => p.to_path_buf(),
            None => Self::default_path(),
        };
        Self { path }
    }

    pub fn default_path() -> PathBuf {
        native::app_data_dir().join("settings.json")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> AppMoverSettings {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return AppMoverSettings::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, settings: &AppMoverSettings) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Cannot create settings dir: {e}"))?;
        }
        let json = serde_json::to_string_pretty(settings)
            .map_err(|e| format!("Cannot serialize settings: {e}"))?;
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| format!("Cannot write settings temp file: {e}"))?;
        fs::rename(&tmp, &self.path).map_err(|e| format!("Cannot finalize settings file: {e}"))?;
        Ok(())
    }
}

impl Default for SettingsStore {
    fn default() -> Self {
        Self::new(None)
    }
}
