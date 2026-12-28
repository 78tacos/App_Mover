use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use regex::Regex;

use crate::format;
use crate::models::{CompanionDataFolder, InstalledAppInfo};
use crate::native;
use crate::safety::SafetyValidator;
use crate::scanner::FileSystemScanner;

const KNOWN_COMPANIONS: &[(&str, &[&str])] = &[
    ("ollama", &[".ollama"]),
    ("lm studio", &[".lmstudio", ".cache/lm-studio"]),
    ("lm-studio", &[".lmstudio", ".cache/lm-studio"]),
    ("docker", &["AppData/Local/Docker", "AppData/Roaming/Docker"]),
    ("vortex", &["AppData/Roaming/Vortex"]),
    ("r2modman", &["AppData/Roaming/r2modmanPlus-local"]),
    ("unity", &["AppData/Local/Unity", "AppData/Roaming/UnityHub"]),
    ("cursor", &[".cursor", "AppData/Roaming/Cursor"]),
    ("antigravity", &[".gemini/antigravity", "AppData/Roaming/Antigravity"]),
    ("visual studio code", &[".vscode", "AppData/Roaming/Code"]),
    ("discord", &["AppData/Roaming/discord"]),
    ("spotify", &["AppData/Local/Spotify"]),
    ("brave", &["AppData/Local/BraveSoftware"]),
    ("obsidian", &["AppData/Roaming/obsidian"]),
    ("blender", &["AppData/Roaming/Blender Foundation"]),
    ("android", &[".android", ".gradle", "AppData/Local/Android"]),
    ("jetbrains", &["AppData/Local/JetBrains", "AppData/Roaming/JetBrains"]),
];

#[derive(Debug, Default, Clone)]
pub struct CompanionDataFinder {
    scanner: FileSystemScanner,
}

impl CompanionDataFinder {
    pub fn new(scanner: Option<FileSystemScanner>) -> Self {
        Self {
            scanner: scanner.unwrap_or_default(),
        }
    }

    pub fn find_for_app(
        &self,
        app: &InstalledAppInfo,
        cancel: Option<&AtomicBool>,
    ) -> Vec<CompanionDataFolder> {
        self.find_companions(
            &app.name,
            Some(&app.publisher),
            &app.install_location,
            cancel,
            None,
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn find_companions(
        &self,
        app_name: &str,
        publisher: Option<&str>,
        install_location: &str,
        cancel: Option<&AtomicBool>,
        override_user_profile: Option<&str>,
        override_local_appdata: Option<&str>,
        override_roaming_appdata: Option<&str>,
        override_program_data: Option<&str>,
    ) -> Vec<CompanionDataFolder> {
        let user_profile = override_user_profile
            .map(str::to_string)
            .or_else(native::user_profile_dir)
            .unwrap_or_default();
        let local_appdata = override_local_appdata
            .map(str::to_string)
            .or_else(native::local_app_data_dir)
            .unwrap_or_default();
        let roaming_appdata = override_roaming_appdata
            .map(str::to_string)
            .or_else(native::roaming_app_data_dir)
            .unwrap_or_default();
        let program_data = override_program_data
            .map(str::to_string)
            .or_else(native::program_data_dir)
            .unwrap_or_default();
        let local_low = if user_profile.is_empty() {
            String::new()
        } else {
            PathBuf::from(&user_profile)
                .join("AppData")
                .join("LocalLow")
                .to_string_lossy()
                .into_owned()
        };

        let norm_install = if install_location.trim().is_empty() {
            String::new()
        } else {
            format::normalize_path(install_location)
        };

        let mut seen = HashSet::new();
        let mut results = Vec::new();

        let mut try_add = |candidate: &Path, category: &str| {
            if !candidate.is_dir() && !native::junction::is_junction(candidate) {
                return;
            }
            let norm = format::normalize_path(&candidate.to_string_lossy());
            if !seen.insert(norm.to_ascii_lowercase()) {
                return;
            }
            if !norm_install.is_empty()
                && (format::paths_equal(&norm, &norm_install)
                    || format::is_sub_path_of(&norm, &norm_install)
                    || format::is_sub_path_of(&norm_install, &norm))
            {
                return;
            }
            if SafetyValidator::is_protected_system_path(&norm).is_err() {
                return;
            }
            let is_j = native::junction::is_junction(candidate);
            let target = if is_j {
                native::junction::get_target(candidate)
            } else {
                None
            };
            let (bytes, files) = if is_j {
                (0, 0)
            } else {
                let (b, f, _) = self.scanner.calculate_directory_size(candidate, cancel);
                (b, f)
            };
            if !is_j && bytes == 0 && files == 0 {
                return;
            }
            results.push(CompanionDataFolder {
                name: format::file_name_of(&norm),
                full_path: norm,
                category: category.to_string(),
                size_bytes: bytes,
                file_count: files,
                is_junction: is_j,
                junction_target: target,
            });
        };

        let app_lower = app_name.to_ascii_lowercase();
        let inst_lower = norm_install.to_ascii_lowercase();
        if !user_profile.is_empty() {
            for (key, rels) in KNOWN_COMPANIONS {
                if app_lower.contains(key) || inst_lower.contains(key) {
                    for rel in *rels {
                        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            return results;
                        }
                        let cand = PathBuf::from(&user_profile).join(rel);
                        try_add(&cand, "Known App Data / Models");
                    }
                }
            }
        }

        let tokens = extract_search_tokens(app_name, publisher, &norm_install);
        for (root, category) in [
            (&roaming_appdata, "AppData (Roaming)"),
            (&local_appdata, "AppData (Local)"),
            (&local_low, "AppData (LocalLow)"),
            (&program_data, "ProgramData"),
        ] {
            if root.is_empty() {
                continue;
            }
            let Ok(rd) = fs::read_dir(root) else {
                continue;
            };
            for entry in rd.flatten() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return results;
                }
                let p = entry.path();
                if !p.is_dir() && !native::junction::is_junction(&p) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if is_strong_token_match(&name, &tokens) {
                    try_add(&p, category);
                }
            }
        }

        if !user_profile.is_empty() {
            for token in &tokens {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    break;
                }
                let dot_dir = PathBuf::from(&user_profile).join(format!(".{}", token.to_ascii_lowercase()));
                if dot_dir.is_dir() {
                    try_add(&dot_dir, "User Profile Data");
                }
            }
        }

        results.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
        results
    }
}

fn extract_search_tokens(
    app_name: &str,
    publisher: Option<&str>,
    install_location: &str,
) -> Vec<String> {
    let strip_re = Regex::new(
        r"(?i)\b(version|v?\d+(\.\d+)+|x64|x86|64-bit|32-bit|user|preview|desktop|inc\.?|llc|ltd\.?|corp\.?|corporation|gmbh)\b",
    )
    .unwrap();
    let mut set = HashSet::new();
    let mut add_clean = |raw: &str| {
        if raw.trim().is_empty() {
            return;
        }
        let cleaned = strip_re
            .replace_all(raw, "")
            .replace(['(', ')'], "")
            .trim_matches([' ', '-', '_', ','])
            .to_string();
        if cleaned.len() >= 4 {
            set.insert(cleaned.clone());
        }
        let compact = cleaned.replace(' ', "");
        if compact.len() >= 4 {
            set.insert(compact);
        }
        if let Some(first) = cleaned.split_whitespace().next()
            && first.len() >= 4
            && !is_generic_word(first)
        {
            set.insert(first.to_string());
        }
    };

    add_clean(app_name);
    if !install_location.is_empty() {
        add_clean(&format::file_name_of(install_location));
    }
    if let Some(pub_name) = publisher
        && !is_generic_publisher(pub_name)
    {
        add_clean(pub_name);
    }

    set.into_iter().collect()
}

fn is_strong_token_match(folder_name: &str, tokens: &[String]) -> bool {
    if folder_name.trim().len() < 3 {
        return false;
    }
    let f_lower = folder_name.to_ascii_lowercase();
    tokens.iter().any(|t| {
        let t_lower = t.to_ascii_lowercase();
        f_lower == t_lower
            || (t_lower.len() >= 5 && f_lower.contains(&t_lower))
            || (f_lower.len() >= 5 && t_lower.contains(&f_lower))
    })
}

fn is_generic_word(w: &str) -> bool {
    matches!(
        w.to_ascii_lowercase().as_str(),
        "microsoft" | "windows" | "google" | "adobe" | "app" | "live" | "application" | "software" | "games"
    )
}

fn is_generic_publisher(p: &str) -> bool {
    let lower = p.to_ascii_lowercase();
    lower.contains("microsoft")
        || lower.contains("google")
        || lower.contains("valve")
        || lower.contains("epic games")
}
