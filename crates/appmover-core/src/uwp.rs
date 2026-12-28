use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::engine::{ProgressCb, force_delete_dir};
use crate::format;
use crate::models::{KnownUserFolderInfo, MoveOperationResult, MovePhase, MoveProgress, UwpAppInfo};
use crate::native;
use crate::scanner::FileSystemScanner;

#[derive(Debug, Default, Clone)]
pub struct UwpAndKnownFolderService {
    scanner: FileSystemScanner,
}

impl UwpAndKnownFolderService {
    pub fn new(scanner: Option<FileSystemScanner>) -> Self {
        Self {
            scanner: scanner.unwrap_or_default(),
        }
    }

    pub fn get_known_user_folders(
        &self,
        calculate_sizes: bool,
        cancel: Option<&AtomicBool>,
    ) -> Vec<KnownUserFolderInfo> {
        let mut out = Vec::new();
        for (id, display_name, guid) in native::known_folders::MOVABLE_USER_FOLDERS {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let Some(current) = native::known_folders::get_path(guid) else {
                continue;
            };
            let norm = format::normalize_path(&current);
            let size = if calculate_sizes && Path::new(&norm).is_dir() {
                let (bytes, _, _) = self.scanner.calculate_directory_size(Path::new(&norm), cancel);
                Some(bytes)
            } else {
                None
            };
            out.push(KnownUserFolderInfo {
                id: (*id).to_string(),
                display_name: (*display_name).to_string(),
                folder_guid: (*guid).to_string(),
                current_path: norm,
                size_bytes: size,
            });
        }
        out
    }

    pub fn relocate_known_user_folder(
        &self,
        folder: &KnownUserFolderInfo,
        new_destination_path: &str,
        move_existing_files: bool,
        cancel: Option<&AtomicBool>,
        progress: ProgressCb<'_>,
    ) -> MoveOperationResult {
        let norm_src = format::normalize_path(&folder.current_path);
        let norm_dst = format::normalize_path(new_destination_path);

        if format::paths_equal(&norm_src, &norm_dst) {
            return fail("Destination is already the current folder location.");
        }
        if format::is_sub_path_of(&norm_dst, &norm_src) || format::is_sub_path_of(&norm_src, &norm_dst) {
            return fail("Destination cannot be nested inside the current folder (or vice versa).");
        }
        let Some(dst_drive) = native::drive_info_for_path(&norm_dst) else {
            return fail(format!("Destination drive is not ready: {norm_dst}"));
        };

        if let Err(e) = fs::create_dir_all(&norm_dst) {
            return fail(format!("Failed to create destination folder: {e}"));
        }

        if move_existing_files && Path::new(&norm_src).is_dir() {
            let (bytes, file_count, _) = self
                .scanner
                .calculate_directory_size(Path::new(&norm_src), cancel);
            if dst_drive.free_bytes < bytes.saturating_add(50 * 1024 * 1024) {
                return fail(format!(
                    "Insufficient free space on {}. Need {}, available {}.",
                    dst_drive.name,
                    format::format_bytes(bytes),
                    format::format_bytes(dst_drive.free_bytes)
                ));
            }
            if let Some(cb) = progress {
                cb(&MoveProgress::simple(
                    MovePhase::Copying,
                    format!(
                        "Copying {} ({}, {} files)...",
                        folder.display_name,
                        format::format_bytes(bytes),
                        format::format_thousands(file_count)
                    ),
                ));
            }
            if let Err(e) = copy_dir_skip_desktop_ini(Path::new(&norm_src), Path::new(&norm_dst), cancel) {
                return fail(format!("Failed to copy files: {e}"));
            }
        }

        if let Some(cb) = progress {
            cb(&MoveProgress::simple(
                MovePhase::Linking,
                format!("Updating Windows Shell path for {}...", folder.display_name),
            ));
        }
        if let Err(e) = native::known_folders::set_path(&folder.folder_guid, &norm_dst) {
            return fail(format!("Failed to relocate '{}': {e}", folder.display_name));
        }

        if move_existing_files && Path::new(&norm_src).is_dir() {
            if let Some(cb) = progress {
                cb(&MoveProgress::simple(
                    MovePhase::CleaningUp,
                    format!("Cleaning up old files in '{norm_src}'..."),
                ));
            }
            cleanup_skip_desktop_ini(Path::new(&norm_src));
        }

        let msg = format!(
            "Relocated Windows '{}' folder from '{norm_src}' to '{norm_dst}'.",
            folder.display_name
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

    pub fn list_movable_uwp_apps(&self) -> (Vec<UwpAppInfo>, Option<String>) {
        if !cfg!(windows) {
            return (
                Vec::new(),
                Some("Microsoft Store / UWP package listing is only supported on Windows.".to_string()),
            );
        }

        let script = r#"
$ErrorActionPreference = 'Stop'
$pkgs = Get-AppxPackage | Where-Object {
    -not $_.IsFramework -and
    -not $_.NonRemovable -and
    -not $_.IsResourcePackage -and
    $_.SignatureKind -ne 'System' -and
    -not [string]::IsNullOrWhiteSpace($_.InstallLocation)
} | Select-Object Name, PackageFullName, Publisher, Version, InstallLocation
if ($null -eq $pkgs) { '[]' } else { @($pkgs) | ConvertTo-Json -Compress }
"#;

        let (code, stdout, stderr) = match run_powershell(script) {
            Ok(v) => v,
            Err(e) => return (Vec::new(), Some(e)),
        };
        if code != 0 {
            let msg = if stderr.trim().is_empty() {
                "Failed to query Microsoft Store apps.".to_string()
            } else {
                stderr.trim().to_string()
            };
            return (Vec::new(), Some(msg));
        }

        let trimmed = stdout.trim();
        if trimmed.is_empty() || trimmed == "[]" {
            return (Vec::new(), None);
        }

        let parsed: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => return (Vec::new(), Some(format!("Failed to parse Store apps output: {e}"))),
        };
        let items: Vec<&serde_json::Value> = match &parsed {
            serde_json::Value::Array(arr) => arr.iter().collect(),
            obj => vec![obj],
        };

        let mut apps = Vec::new();
        for el in items {
            let full_name = el
                .get("PackageFullName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if full_name.is_empty() {
                continue;
            }
            let loc = el
                .get("InstallLocation")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            apps.push(UwpAppInfo {
                name: el.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                package_full_name: full_name,
                publisher: el.get("Publisher").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                version: el.get("Version").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                volume_name: format::path_root(&loc).unwrap_or_default(),
                install_location: loc,
            });
        }
        apps.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
        (apps, None)
    }

    pub fn move_uwp_app_to_drive(
        &self,
        package_full_name: &str,
        target_drive_root: &str,
        progress: ProgressCb<'_>,
    ) -> MoveOperationResult {
        if !cfg!(windows) {
            return fail("Microsoft Store / UWP package relocation is only supported on Windows.");
        }
        if package_full_name.trim().is_empty() {
            return fail("PackageFullName is required.");
        }
        let drive_root = format::path_root(target_drive_root)
            .unwrap_or_else(|| target_drive_root.to_string());
        if !Path::new(&drive_root).is_dir() {
            return fail(format!("Target drive is not accessible: {target_drive_root}"));
        }

        let escaped_pkg = package_full_name.replace('\'', "''");
        let escaped_drive = format!("{}\\", drive_root.trim_end_matches(['\\', '/']).replace('\'', "''"));

        if let Some(cb) = progress {
            cb(&MoveProgress::simple(
                MovePhase::Copying,
                format!("Moving Microsoft Store package '{package_full_name}' to {escaped_drive}..."),
            ));
        }

        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
$drive = '{escaped_drive}'
$vol = Get-AppxVolume | Where-Object {{ $_.PackageStorePath -like "$drive*" }} | Select-Object -First 1
if ($null -eq $vol) {{
    $vol = Add-AppxVolume -Path "${{drive}}WpSystem"
}}
Move-AppxPackage -Package '{escaped_pkg}' -Volume $vol
Write-Output "MOVED_OK:$($vol.PackageStorePath)"
"#
        );

        let (code, stdout, stderr) = match run_powershell(&script) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        if code == 0 && stdout.contains("MOVED_OK:") {
            let msg = format!(
                "Moved Microsoft Store package '{package_full_name}' to {escaped_drive}."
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
        } else {
            let err = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            fail(format!(
                "Failed to move Microsoft Store app (note: some Store apps block moving or require Administrator): {err}"
            ))
        }
    }
}

fn run_powershell(script: &str) -> Result<(i32, String, String), String> {
    let utf16_bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let encoded = STANDARD.encode(utf16_bytes);
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .output()
        .map_err(|e| format!("Could not start Windows PowerShell: {e}"))?;
    Ok((
        output.status.code().unwrap_or(1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn copy_dir_skip_desktop_ini(src: &Path, dst: &Path, cancel: Option<&AtomicBool>) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let rd = fs::read_dir(src).map_err(|e| e.to_string())?;
    for entry in rd.flatten() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Cancelled by user.".to_string());
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || native::junction::is_reparse_point(&p) {
            continue;
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_skip_desktop_ini(&p, &target, cancel)?;
        } else if meta.is_file() {
            fs::copy(&p, &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn cleanup_skip_desktop_ini(folder: &Path) {
    let Ok(rd) = fs::read_dir(folder) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        if native::junction::is_junction(&p) {
            let _ = native::junction::delete(&p);
        } else if p.is_dir() {
            let _ = force_delete_dir(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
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
