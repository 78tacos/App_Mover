use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use regex::Regex;

use crate::format;
use crate::models::InstalledAppInfo;
use crate::native;
use crate::safety::SafetyValidator;
use crate::scanner::FileSystemScanner;

const EXCLUDED_APPDATA_FOLDERS: &[&str] = &[
    "programs",
    "temp",
    "packages",
    "package cache",
    "microsoft",
    "windows",
    "appmover",
    "crashdumps",
    "d3dscache",
    "diagnostics",
    "elevateddiagnostics",
    "fontcache",
    "iconcache",
    "comms",
    "connecteddevicesplatform",
    "peerdistrepub",
    "placeholdertilelogofolder",
    "publishers",
    "speech",
    "virtualstore",
    "squirreltemp",
    "nuget",
    "npm-cache",
    "pip",
    "cache",
    "caches",
    "nvidia",
    "nvidia corporation",
    "amd",
    "intel",
    "identities",
];

const EXCLUDED_PROGRAM_FILES_FOLDERS: &[&str] = &[
    "common files",
    "windowsapps",
    "modifiablewindowsapps",
    "windows defender",
    "windows defender advanced threat protection",
    "windows mail",
    "windows media player",
    "windows multimedia platform",
    "windows nt",
    "windows photo viewer",
    "windows portable devices",
    "windows security",
    "windows sidebar",
    "windowspowershell",
    "internet explorer",
    "reference assemblies",
    "msbuild",
    "dotnet",
    "uninstall information",
    "microsoft update health tools",
];

const IGNORED_EXE_PREFIXES: &[&str] = &[
    "unins",
    "uninstall",
    "setup",
    "install",
    "crashpad",
    "crashreporter",
    "createdump",
    "squirrel",
];

const MULTI_DRIVE_CONTAINERS: &[(&str, &str, bool)] = &[
    ("Program Files", "Program Files", false),
    ("Program Files (x86)", "Program Files (x86)", false),
    ("Games", "Games Folder", true),
    ("XboxGames", "Xbox Games", true),
    ("GOG Games", "GOG Games", true),
    ("Riot Games", "Riot Games", true),
    ("EA Games", "EA Games", true),
    ("Origin Games", "EA / Origin Games", true),
    ("Battle.net", "Battle.net Games", true),
    ("Epic Games", "Epic Games", true),
    (r"Ubisoft\Ubisoft Game Launcher\games", "Ubisoft Games", true),
    ("Apps", "Custom Apps Folder", false),
    ("Programs", "Custom Programs Folder", false),
    ("Portable", "Portable Apps", false),
    ("PortableApps", "PortableApps", false),
    ("Tools", "Tools Folder", false),
    ("Software", "Software Folder", false),
];

#[derive(Debug, Default, Clone)]
pub struct InstalledAppScanner;

impl InstalledAppScanner {
    pub fn new() -> Self {
        Self
    }

    pub fn scan_installed_apps(
        &self,
        calculate_exact_sizes: bool,
        custom_scan_folders: &[String],
        scan_start_menu_shortcuts: bool,
        cancel: Option<&AtomicBool>,
        progress: Option<&dyn Fn(&str)>,
    ) -> Vec<InstalledAppInfo> {
        let mut found: HashMap<String, InstalledAppInfo> = HashMap::new();

        // 1. Windows Registry uninstall entries (64/32-bit HKLM & HKCU)
        #[cfg(windows)]
        {
            scan_registry_all(&mut found, cancel);
        }

        // 2. Steam libraries & Epic Games manifests
        Self::scan_steam_libraries(&mut found, cancel);
        if let Some(pd) = native::program_data_dir() {
            let epic = PathBuf::from(pd)
                .join("Epic")
                .join("EpicGamesLauncher")
                .join("Data")
                .join("Manifests");
            Self::scan_epic_manifests_dir(&epic, &mut found, cancel);
        }

        // 3. AppData locations
        Self::scan_appdata_locations(
            native::local_app_data_dir().as_deref(),
            native::roaming_app_data_dir().as_deref(),
            &mut found,
            cancel,
        );

        // 4. Scoop user apps
        if let Some(up) = native::user_profile_dir() {
            let scoop = PathBuf::from(up).join("scoop").join("apps");
            if scoop.is_dir() {
                Self::scan_programs_container(&scoop, "Scoop", &mut found, false, true, cancel);
            }
        }

        // 5. All fixed drives
        for drive in native::list_drives() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            for (rel, label, is_game_lib) in MULTI_DRIVE_CONTAINERS {
                let candidate = PathBuf::from(&drive.name).join(rel);
                if candidate.is_dir() {
                    let is_pf = rel.to_ascii_lowercase().starts_with("program files");
                    Self::scan_programs_container(
                        &candidate,
                        label,
                        &mut found,
                        is_pf,
                        *is_game_lib,
                        cancel,
                    );
                }
            }
        }

        // 6. Custom scan folders
        for custom in custom_scan_folders {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let p = Path::new(custom);
            if p.is_dir() {
                Self::scan_programs_container(p, "Custom Folder", &mut found, false, true, cancel);
            }
        }

        // 7. Start Menu shortcuts
        #[cfg(windows)]
        if scan_start_menu_shortcuts {
            let mut roots = Vec::new();
            if let Ok(pd) = std::env::var("ProgramData") {
                roots.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu"));
            }
            if let Ok(ad) = std::env::var("APPDATA") {
                roots.push(PathBuf::from(ad).join(r"Microsoft\Windows\Start Menu"));
            }
            Self::scan_start_menu_shortcuts(&roots, &mut found, cancel);
        }
        #[cfg(not(windows))]
        let _ = scan_start_menu_shortcuts;

        let mut apps: Vec<InstalledAppInfo> = found.into_values().collect();
        sort_apps(&mut apps);

        if calculate_exact_sizes {
            let scanner = FileSystemScanner::new();
            let total = apps.len();
            for (idx, app) in apps.iter_mut().enumerate() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    break;
                }
                if let Some(cb) = progress {
                    cb(&format!("Sizing {}/{total}: {}", idx + 1, app.name));
                }
                let target = if app.is_already_moved {
                    app.junction_target.as_deref()
                } else {
                    Some(app.install_location.as_str())
                };
                if let Some(t) = target
                    && Path::new(t).is_dir()
                {
                    let (bytes, _, _) = scanner.calculate_directory_size(Path::new(t), cancel);
                    if bytes > 0 {
                        app.size_bytes = Some(bytes);
                    }
                }
            }
            sort_apps(&mut apps);
        }

        apps
    }

    pub fn parse_steam_library_folders_vdf(vdf_path: &Path) -> Vec<String> {
        let Ok(content) = fs::read_to_string(vdf_path) else {
            return Vec::new();
        };
        let mut libs = Vec::new();
        let mut seen = HashSet::new();
        let path_re = Regex::new(r#"(?i)"path"\s+"([^"]+)""#).unwrap();
        let legacy_re = Regex::new(r#"(?i)"\d+"\s+"([A-Za-z]:[^"]+)""#).unwrap();

        for cap in path_re.captures_iter(&content).chain(legacy_re.captures_iter(&content)) {
            let raw = cap[1].replace(r"\\", r"\");
            let p = Path::new(&raw);
            if p.is_dir() {
                let norm = format::normalize_path(&raw);
                if seen.insert(norm.to_ascii_lowercase()) {
                    libs.push(norm);
                }
            }
        }
        libs
    }

    fn scan_steam_libraries(found: &mut HashMap<String, InstalledAppInfo>, cancel: Option<&AtomicBool>) {
        let mut steam_roots = HashSet::new();
        #[cfg(windows)]
        {
            use winreg::RegKey;
            use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY};
            if let Ok(hkcu) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(r"Software\Valve\Steam")
                && let Ok(p) = hkcu.get_value::<String, _>("SteamPath")
            {
                let cleaned = p.trim().trim_matches('"').replace('/', "\\");
                if Path::new(&cleaned).is_dir() {
                    steam_roots.insert(format::normalize_path(&cleaned));
                }
            }
            if let Ok(hklm) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(r"SOFTWARE\Valve\Steam", KEY_READ | KEY_WOW64_32KEY)
                && let Ok(p) = hklm.get_value::<String, _>("InstallPath")
            {
                let cleaned = p.trim().trim_matches('"').replace('/', "\\");
                if Path::new(&cleaned).is_dir() {
                    steam_roots.insert(format::normalize_path(&cleaned));
                }
            }
        }
        if let Some(pf86) = native::program_files_x86_dir() {
            let candidate = format!("{pf86}\\Steam");
            if Path::new(&candidate).is_dir() {
                steam_roots.insert(format::normalize_path(&candidate));
            }
        }

        let mut libs = HashSet::new();
        for root in steam_roots {
            let vdf = PathBuf::from(&root).join("steamapps").join("libraryfolders.vdf");
            for lib in Self::parse_steam_library_folders_vdf(&vdf) {
                libs.insert(lib);
            }
            libs.insert(root);
        }
        for drive in native::list_drives() {
            let lib = PathBuf::from(&drive.name).join("SteamLibrary");
            if lib.join("steamapps").is_dir() {
                libs.insert(format::normalize_path(&lib.to_string_lossy()));
            }
        }

        for lib in libs {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            Self::scan_steam_library_path(Path::new(&lib), found, cancel);
        }
    }

    pub fn scan_steam_library_path(
        library_root: &Path,
        found: &mut HashMap<String, InstalledAppInfo>,
        cancel: Option<&AtomicBool>,
    ) {
        let steam_apps = library_root.join("steamapps");
        let common = steam_apps.join("common");
        if !steam_apps.is_dir() {
            return;
        }

        let kv_re = Regex::new(r#""([A-Za-z0-9_]+)"\s+"([^"]*)""#).unwrap();
        if let Ok(rd) = fs::read_dir(&steam_apps) {
            for entry in rd.flatten() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    break;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with("appmanifest_") || !name.ends_with(".acf") {
                    continue;
                }
                let Ok(text) = fs::read_to_string(entry.path()) else {
                    continue;
                };
                let mut app_name: Option<String> = None;
                let mut install_dir: Option<String> = None;
                let mut size_on_disk: Option<u64> = None;

                for cap in kv_re.captures_iter(&text) {
                    let k = cap[1].to_ascii_lowercase();
                    let v = cap[2].trim();
                    match k.as_str() {
                        "name" => app_name = Some(v.to_string()),
                        "installdir" => install_dir = Some(v.to_string()),
                        "sizeondisk" => {
                            if let Ok(n) = v.parse::<u64>()
                                && n > 0
                            {
                                size_on_disk = Some(n);
                            }
                        }
                        _ => {}
                    }
                }

                let Some(inst) = install_dir.filter(|s| !s.is_empty()) else {
                    continue;
                };
                let full_game = common.join(&inst);
                if !full_game.is_dir() && !native::junction::is_junction(&full_game) {
                    continue;
                }
                let norm = format::normalize_path(&full_game.to_string_lossy());
                let key = norm.to_ascii_lowercase();
                if let Some(existing) = found.get_mut(&key) {
                    if existing.size_bytes.is_none() {
                        existing.size_bytes = size_on_disk;
                    }
                    continue;
                }

                let is_j = native::junction::is_junction(&full_game);
                found.insert(
                    key,
                    InstalledAppInfo {
                        name: app_name.filter(|s| !s.is_empty()).unwrap_or(inst),
                        publisher: "Steam".to_string(),
                        version: String::new(),
                        install_location: norm.clone(),
                        source: "Steam Library".to_string(),
                        size_bytes: size_on_disk,
                        is_already_moved: is_j,
                        junction_target: if is_j {
                            native::junction::get_target(&full_game)
                        } else {
                            None
                        },
                        requires_elevation: native::privilege::path_likely_requires_elevation(&norm),
                    },
                );
            }
        }

        if common.is_dir() {
            Self::scan_programs_container(&common, "Steam Library", found, false, true, cancel);
        }
    }

    pub fn scan_epic_manifests_dir(
        manifests_dir: &Path,
        found: &mut HashMap<String, InstalledAppInfo>,
        cancel: Option<&AtomicBool>,
    ) {
        let Ok(rd) = fs::read_dir(manifests_dir) else {
            return;
        };
        for entry in rd.flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()).map(|s| s.eq_ignore_ascii_case("item")) != Some(true) {
                continue;
            }
            let Ok(text) = fs::read_to_string(&p) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let Some(loc) = val.get("InstallLocation").and_then(|v| v.as_str()) else {
                continue;
            };
            let loc_p = Path::new(loc);
            if !loc_p.is_dir() && !native::junction::is_junction(loc_p) {
                continue;
            }
            if SafetyValidator::is_protected_system_path(loc).is_err() {
                continue;
            }
            let norm = format::normalize_path(loc);
            let size = val.get("InstallSize").and_then(|v| v.as_u64()).filter(|&n| n > 0);
            let key = norm.to_ascii_lowercase();
            if let Some(existing) = found.get_mut(&key) {
                if existing.size_bytes.is_none() {
                    existing.size_bytes = size;
                }
                continue;
            }
            let name = val
                .get("DisplayName")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format::file_name_of(&norm));
            let version = val
                .get("AppVersionString")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let is_j = native::junction::is_junction(loc_p);
            found.insert(
                key,
                InstalledAppInfo {
                    name,
                    publisher: "Epic Games".to_string(),
                    version,
                    install_location: norm.clone(),
                    source: "Epic Games".to_string(),
                    size_bytes: size,
                    is_already_moved: is_j,
                    junction_target: if is_j {
                        native::junction::get_target(loc_p)
                    } else {
                        None
                    },
                    requires_elevation: native::privilege::path_likely_requires_elevation(&norm),
                },
            );
        }
    }

    pub fn scan_appdata_locations(
        local_appdata: Option<&str>,
        roaming_appdata: Option<&str>,
        found: &mut HashMap<String, InstalledAppInfo>,
        cancel: Option<&AtomicBool>,
    ) {
        if let Some(local) = local_appdata
            && !local.trim().is_empty()
        {
            let programs = PathBuf::from(local).join("Programs");
            if programs.is_dir() {
                Self::scan_programs_container(
                    &programs,
                    r"AppData (Local\Programs)",
                    found,
                    false,
                    false,
                    cancel,
                );
            }
            let local_p = Path::new(local);
            if local_p.is_dir() {
                scan_direct_appdata_root(local_p, "AppData (Local)", found, cancel);
            }
        }
        if let Some(roaming) = roaming_appdata
            && !roaming.trim().is_empty()
        {
            let roaming_p = Path::new(roaming);
            if roaming_p.is_dir() {
                scan_direct_appdata_root(roaming_p, "AppData (Roaming)", found, cancel);
            }
        }
    }

    pub fn scan_start_menu_shortcuts(
        roots: &[PathBuf],
        found: &mut HashMap<String, InstalledAppInfo>,
        cancel: Option<&AtomicBool>,
    ) {
        for root in roots {
            if !root.is_dir() {
                continue;
            }
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return;
                }
                let Ok(rd) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() && !native::junction::is_reparse_point(&p) {
                        stack.push(p);
                        continue;
                    }
                    if p.extension().and_then(|e| e.to_str()).map(|s| s.eq_ignore_ascii_case("lnk")) != Some(true) {
                        continue;
                    }
                    let stem = p
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    if IGNORED_EXE_PREFIXES.iter().any(|pfx| stem.starts_with(pfx)) {
                        continue;
                    }
                    let Some(target) = native::shell_link::try_resolve_target_path(&p) else {
                        continue;
                    };
                    if !target.to_ascii_lowercase().ends_with(".exe") || !Path::new(&target).is_file() {
                        continue;
                    }
                    let Some(parent) = format::parent_of(&target) else {
                        continue;
                    };
                    if !Path::new(&parent).is_dir()
                        || SafetyValidator::is_protected_system_path(&parent).is_err()
                        || is_already_tracked_or_overlapping(&parent, found)
                    {
                        continue;
                    }
                    add_discovered_app(&parent, "Start Menu Shortcut", found);
                }
            }
        }
    }

    pub fn scan_programs_container(
        programs_root: &Path,
        source_label: &str,
        found: &mut HashMap<String, InstalledAppInfo>,
        skip_pf_system_folders: bool,
        allow_depth2_subdirs: bool,
        cancel: Option<&AtomicBool>,
    ) {
        let Ok(rd) = fs::read_dir(programs_root) else {
            return;
        };
        for entry in rd.flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let dir = entry.path();
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if !meta.is_dir() && !native::junction::is_junction(&dir) {
                continue;
            }
            let folder_name = entry.file_name().to_string_lossy().into_owned();
            let lower = folder_name.to_ascii_lowercase();
            if folder_name.is_empty() || folder_name.starts_with('.') || lower.ends_with("-updater") {
                continue;
            }
            if skip_pf_system_folders && EXCLUDED_PROGRAM_FILES_FOLDERS.contains(&lower.as_str()) {
                continue;
            }
            let dir_str = dir.to_string_lossy().into_owned();
            if SafetyValidator::is_protected_system_path(&dir_str).is_err() {
                continue;
            }
            let norm = format::normalize_path(&dir_str);
            if is_already_tracked_or_overlapping(&norm, found) {
                continue;
            }

            if find_primary_executable(&dir, 0).is_some() {
                add_discovered_app(&norm, source_label, found);
                continue;
            }

            if allow_depth2_subdirs {
                if find_primary_executable(&dir, 3).is_some() {
                    add_discovered_app(&norm, source_label, found);
                }
                continue;
            }

            let mut found_child = false;
            if !native::junction::is_reparse_point(&dir)
                && let Ok(sub_rd) = fs::read_dir(&dir)
            {
                for sub in sub_rd.flatten() {
                    let sub_p = sub.path();
                    if !sub_p.is_dir() {
                        continue;
                    }
                    let sub_name = sub.file_name().to_string_lossy().to_ascii_lowercase();
                    if matches!(
                        sub_name.as_str(),
                        "bin" | "app" | "application" | "resources" | "current"
                    ) || sub_name.starts_with("app-")
                    {
                        continue;
                    }
                    let norm_sub = format::normalize_path(&sub_p.to_string_lossy());
                    if is_already_tracked_or_overlapping(&norm_sub, found) {
                        continue;
                    }
                    if find_primary_executable(&sub_p, 1).is_some() {
                        add_discovered_app(&norm_sub, source_label, found);
                        found_child = true;
                    }
                }
            }

            if !found_child && find_primary_executable(&dir, 2).is_some() {
                add_discovered_app(&norm, source_label, found);
            }
        }
    }
}

fn scan_direct_appdata_root(
    root: &Path,
    source_label: &str,
    found: &mut HashMap<String, InstalledAppInfo>,
    cancel: Option<&AtomicBool>,
) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let dir = entry.path();
        if !dir.is_dir() && !native::junction::is_junction(&dir) {
            continue;
        }
        let folder_name = entry.file_name().to_string_lossy().into_owned();
        let lower = folder_name.to_ascii_lowercase();
        if folder_name.is_empty()
            || folder_name.starts_with('.')
            || lower.ends_with("-updater")
            || EXCLUDED_APPDATA_FOLDERS.contains(&lower.as_str())
        {
            continue;
        }
        let dir_str = dir.to_string_lossy().into_owned();
        if SafetyValidator::is_protected_system_path(&dir_str).is_err() {
            continue;
        }
        let norm = format::normalize_path(&dir_str);
        if is_already_tracked_or_overlapping(&norm, found) {
            continue;
        }
        if find_primary_executable(&dir, 2).is_some() {
            add_discovered_app(&norm, source_label, found);
        }
    }
}

fn add_discovered_app(
    norm_dir: &str,
    source_label: &str,
    found: &mut HashMap<String, InstalledAppInfo>,
) {
    let p = Path::new(norm_dir);
    let is_j = native::junction::is_junction(p);
    let target = if is_j {
        native::junction::get_target(p)
    } else {
        None
    };
    found.insert(
        norm_dir.to_ascii_lowercase(),
        InstalledAppInfo {
            name: format::file_name_of(norm_dir),
            publisher: String::new(),
            version: String::new(),
            install_location: norm_dir.to_string(),
            source: source_label.to_string(),
            size_bytes: None,
            is_already_moved: is_j,
            junction_target: target,
            requires_elevation: native::privilege::path_likely_requires_elevation(norm_dir),
        },
    );
}

fn is_already_tracked_or_overlapping(
    norm_dir: &str,
    found: &HashMap<String, InstalledAppInfo>,
) -> bool {
    let lower = norm_dir.to_ascii_lowercase();
    if found.contains_key(&lower) {
        return true;
    }
    found.values().any(|existing| {
        format::is_sub_path_of(norm_dir, &existing.install_location)
            || format::is_sub_path_of(&existing.install_location, norm_dir)
    })
}

fn find_primary_executable(root_dir: &Path, max_depth: usize) -> Option<PathBuf> {
    let folder_name = root_dir
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut best: Option<(i32, PathBuf)> = None;
    let mut queue = VecDeque::new();
    queue.push_back((root_dir.to_path_buf(), 0usize));
    let mut visited = 0usize;

    while let Some((dir, depth)) = queue.pop_front() {
        if visited >= 45 {
            break;
        }
        visited += 1;
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                if depth < max_depth && !meta.file_type().is_symlink() && !native::junction::is_reparse_point(&p) {
                    queue.push_back((p, depth + 1));
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let ext_ok = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
            if !ext_ok {
                continue;
            }
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if IGNORED_EXE_PREFIXES.iter().any(|pfx| stem.starts_with(pfx)) {
                continue;
            }
            let mut score = if depth == 0 { 10 } else { 10 - depth as i32 * 2 };
            if stem == folder_name {
                score += 100;
            } else if !folder_name.is_empty() && (stem.contains(&folder_name) || folder_name.contains(&stem)) {
                score += 40;
            }
            if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
                best = Some((score, p));
            }
        }
    }

    best.map(|(_, p)| p)
}

fn sort_apps(apps: &mut [InstalledAppInfo]) {
    apps.sort_by(|a, b| {
        b.size_bytes
            .unwrap_or(0)
            .cmp(&a.size_bytes.unwrap_or(0))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
}

#[cfg(windows)]
fn scan_registry_all(found: &mut HashMap<String, InstalledAppInfo>, cancel: Option<&AtomicBool>) {
    use winreg::RegKey;
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };

    const SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let hives = [
        (HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_64KEY, "Machine (64-bit)"),
        (HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_32KEY, "Machine (32-bit)"),
        (HKEY_CURRENT_USER, KEY_READ | KEY_WOW64_64KEY, "Current User"),
        (HKEY_CURRENT_USER, KEY_READ | KEY_WOW64_32KEY, "Current User (32-bit)"),
    ];

    for (hive, flags, label) in hives {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let Ok(uninstall) = RegKey::predef(hive).open_subkey_with_flags(SUBKEY, flags) else {
            continue;
        };
        for sub_name in uninstall.enum_keys().flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let Ok(app_key) = uninstall.open_subkey_with_flags(&sub_name, flags) else {
                continue;
            };
            if app_key.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                continue;
            }
            if app_key
                .get_value::<String, _>("ParentKeyName")
                .is_ok_and(|s| !s.trim().is_empty())
            {
                continue;
            }
            let Ok(display_name) = app_key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            let display_name = display_name.trim().to_string();
            if display_name.is_empty() {
                continue;
            }
            let raw_loc = app_key
                .get_value::<String, _>("InstallLocation")
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .to_string();
            if raw_loc.is_empty() {
                continue;
            }
            let loc_p = Path::new(&raw_loc);
            if !loc_p.is_dir() && !native::junction::is_junction(loc_p) {
                continue;
            }
            if SafetyValidator::is_protected_system_path(&raw_loc).is_err() {
                continue;
            }
            let norm = format::normalize_path(&raw_loc);
            let key = norm.to_ascii_lowercase();
            if found.contains_key(&key) {
                continue;
            }
            let est_bytes = app_key
                .get_value::<u32, _>("EstimatedSize")
                .ok()
                .filter(|&kb| kb > 0)
                .map(|kb| kb as u64 * 1024);
            let is_j = native::junction::is_junction(loc_p);
            found.insert(
                key,
                InstalledAppInfo {
                    name: display_name,
                    publisher: app_key
                        .get_value::<String, _>("Publisher")
                        .unwrap_or_default()
                        .trim()
                        .to_string(),
                    version: app_key
                        .get_value::<String, _>("DisplayVersion")
                        .unwrap_or_default()
                        .trim()
                        .to_string(),
                    install_location: norm.clone(),
                    source: label.to_string(),
                    size_bytes: est_bytes,
                    is_already_moved: is_j,
                    junction_target: if is_j {
                        native::junction::get_target(loc_p)
                    } else {
                        None
                    },
                    requires_elevation: native::privilege::path_likely_requires_elevation(&norm),
                },
            );
        }
    }
}
