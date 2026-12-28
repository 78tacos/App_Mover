use std::collections::HashSet;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::format;

const GENERIC_LEAF_NAMES: &[&str] = &[
    "live",
    "bin",
    "bin64",
    "app",
    "application",
    "current",
    "client",
    "game",
    "release",
    "retail",
    "win64",
    "win32",
    "x64",
    "x86",
    "data",
    "files",
    "content",
    "program",
    "programs",
    "launcher",
    "icons",
];

pub struct DestinationNameHelper;

impl DestinationNameHelper {
    pub fn build_unique_destination_path(
        destination_root: &str,
        source_path: &str,
        display_name: Option<&str>,
        reserved_destinations: &[String],
    ) -> String {
        let norm_root = format::normalize_path(destination_root);
        let norm_src = format::normalize_path(source_path);
        let base_name = Self::choose_smart_folder_name(&norm_src, display_name);

        let reserved: HashSet<String> = reserved_destinations
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| format::normalize_path(s).to_ascii_lowercase())
            .collect();

        let candidate = PathBuf::from(&norm_root).join(&base_name);
        let candidate_str = candidate.to_string_lossy().into_owned();
        if !is_occupied(&candidate_str, &reserved) {
            return candidate_str;
        }

        for suffix in 2..1000 {
            let next = PathBuf::from(&norm_root).join(format!("{base_name}_{suffix}"));
            let next_str = next.to_string_lossy().into_owned();
            if !is_occupied(&next_str, &reserved) {
                return next_str;
            }
        }

        let short = &Uuid::new_v4().simple().to_string()[..6];
        PathBuf::from(&norm_root)
            .join(format!("{base_name}_{short}"))
            .to_string_lossy()
            .into_owned()
    }

    pub fn choose_smart_folder_name(normalized_source_path: &str, display_name: Option<&str>) -> String {
        let leaf = format::file_name_of(normalized_source_path);
        let parent_name = format::parent_of(normalized_source_path)
            .map(|p| format::file_name_of(&p))
            .unwrap_or_default();

        let is_generic = GENERIC_LEAF_NAMES
            .iter()
            .any(|g| g.eq_ignore_ascii_case(&leaf));
        let lower_leaf = leaf.to_ascii_lowercase();
        let display_trimmed = display_name.map(str::trim).filter(|s| !s.is_empty());

        let preferred = if let Some(dn) = display_trimmed
            && (is_generic || lower_leaf.starts_with("app-") || leaf.len() <= 2)
        {
            dn.to_string()
        } else if is_generic && !parent_name.is_empty() {
            format!("{parent_name}_{leaf}")
        } else if let Some(dn) = display_trimmed
            && lower_leaf.starts_with("_crx_")
        {
            dn.to_string()
        } else if !leaf.is_empty() {
            leaf
        } else {
            display_trimmed.unwrap_or("MovedApp").to_string()
        };

        Self::sanitize_folder_name(&preferred)
    }

    pub fn sanitize_folder_name(raw: &str) -> String {
        if raw.trim().is_empty() {
            return "MovedApp".to_string();
        }
        let cleaned: String = raw
            .trim()
            .chars()
            .map(|c| {
                if c.is_control()
                    || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let mut cleaned = cleaned.trim_matches([' ', '.', '_']).to_string();
        while cleaned.contains("  ") {
            cleaned = cleaned.replace("  ", " ");
        }
        if cleaned.chars().count() > 80 {
            cleaned = cleaned.chars().take(80).collect::<String>();
            cleaned = cleaned.trim_matches([' ', '.', '_']).to_string();
        }
        if cleaned.is_empty() {
            "MovedApp".to_string()
        } else {
            cleaned
        }
    }
}

fn is_occupied(candidate_path: &str, reserved: &HashSet<String>) -> bool {
    let norm = format::normalize_path(candidate_path).to_ascii_lowercase();
    if reserved.contains(&norm) {
        return true;
    }
    let p = Path::new(candidate_path);
    if p.is_file() {
        return true;
    }
    if p.is_dir() {
        return match std::fs::read_dir(p) {
            Ok(mut it) => it.next().is_some(),
            Err(_) => true,
        };
    }
    false
}
