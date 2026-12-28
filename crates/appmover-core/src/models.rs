use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MoveRecordStatus {
    #[default]
    Active,
    Restored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkHealthStatus {
    Healthy,
    Restored,
    JunctionMissing,
    JunctionTargetMismatch,
    DestinationMissing,
    OriginalIsNotJunction,
}

impl std::fmt::Display for LinkHealthStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Healthy => write!(f, "Healthy"),
            Self::Restored => write!(f, "Restored"),
            Self::JunctionMissing => write!(f, "JunctionMissing"),
            Self::JunctionTargetMismatch => write!(f, "JunctionTargetMismatch"),
            Self::DestinationMissing => write!(f, "DestinationMissing"),
            Self::OriginalIsNotJunction => write!(f, "OriginalIsNotJunction"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MoveRecord {
    #[serde(default = "new_record_id")]
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub original_path: String,
    #[serde(default)]
    pub destination_path: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub file_count: u64,
    #[serde(default = "Utc::now")]
    pub moved_at_utc: DateTime<Utc>,
    #[serde(default)]
    pub restored_at_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub status: MoveRecordStatus,
    #[serde(default = "default_link_type")]
    pub link_type: String,
}

pub fn new_record_id() -> String {
    Uuid::new_v4().simple().to_string()[..12].to_string()
}

pub fn new_short_id() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

fn default_link_type() -> String {
    "NTFS Junction".to_string()
}

impl MoveRecord {
    pub fn new(
        display_name: impl Into<String>,
        original_path: impl Into<String>,
        destination_path: impl Into<String>,
        size_bytes: u64,
        file_count: u64,
    ) -> Self {
        Self {
            id: new_record_id(),
            display_name: display_name.into(),
            original_path: original_path.into(),
            destination_path: destination_path.into(),
            size_bytes,
            file_count,
            moved_at_utc: Utc::now(),
            restored_at_utc: None,
            status: MoveRecordStatus::Active,
            link_type: default_link_type(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveRecordWithHealth {
    pub record: MoveRecord,
    pub health: LinkHealthStatus,
    pub health_details: String,
}

impl MoveRecordWithHealth {
    pub fn can_restore(&self) -> bool {
        self.record.status == MoveRecordStatus::Active && self.health == LinkHealthStatus::Healthy
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfoModel {
    pub name: String,
    pub volume_label: String,
    pub drive_format: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_ready: bool,
}

impl DriveInfoModel {
    pub fn is_ntfs(&self) -> bool {
        self.drive_format.eq_ignore_ascii_case("NTFS")
    }

    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }

    pub fn used_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes() as f64 / self.total_bytes as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledAppInfo {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_location: String,
    pub source: String,
    pub size_bytes: Option<u64>,
    pub is_already_moved: bool,
    pub junction_target: Option<String>,
    pub requires_elevation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedProcessInfo {
    pub process_id: u32,
    pub process_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SafetyCheckResult {
    pub source_path: String,
    pub destination_path: String,
    pub estimated_bytes: u64,
    pub estimated_file_count: u64,
    pub destination_free_bytes: u64,
    pub requires_elevation: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub locking_processes: Vec<LockedProcessInfo>,
}

impl SafetyCheckResult {
    pub fn is_safe(&self) -> bool {
        self.errors.is_empty() && self.locking_processes.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MovePhase {
    Validating,
    Scanning,
    Copying,
    Verifying,
    Swapping,
    Linking,
    CleaningUp,
    Compressing,
    Encrypting,
    Decrypting,
    Extracting,
    RollingBack,
    Completed,
    Cancelled,
    Failed,
}

impl std::fmt::Display for MovePhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Validating => "Validating",
            Self::Scanning => "Scanning",
            Self::Copying => "Copying",
            Self::Verifying => "Verifying",
            Self::Swapping => "Swapping",
            Self::Linking => "Linking",
            Self::CleaningUp => "CleaningUp",
            Self::Compressing => "Compressing",
            Self::Encrypting => "Encrypting",
            Self::Decrypting => "Decrypting",
            Self::Extracting => "Extracting",
            Self::RollingBack => "RollingBack",
            Self::Completed => "Completed",
            Self::Cancelled => "Cancelled",
            Self::Failed => "Failed",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone)]
pub struct MoveProgress {
    pub phase: MovePhase,
    pub message: String,
    pub current_file: String,
    pub files_processed: u64,
    pub total_files: u64,
    pub bytes_processed: u64,
    pub total_bytes: u64,
    pub bytes_per_second: f64,
    pub estimated_remaining_secs: Option<f64>,
}

impl MoveProgress {
    pub fn simple(phase: MovePhase, message: impl Into<String>) -> Self {
        let percent = if phase == MovePhase::Completed { 1.0 } else { 0.0 };
        Self {
            phase,
            message: message.into(),
            current_file: String::new(),
            files_processed: percent as u64,
            total_files: percent as u64,
            bytes_processed: 0,
            total_bytes: 0,
            bytes_per_second: 0.0,
            estimated_remaining_secs: None,
        }
    }

    pub fn percent_complete(&self) -> f64 {
        if self.phase == MovePhase::Completed {
            return 100.0;
        }
        if self.total_bytes > 0 {
            ((self.bytes_processed as f64 / self.total_bytes as f64) * 100.0).clamp(0.0, 100.0)
        } else if self.total_files > 0 {
            ((self.files_processed as f64 / self.total_files as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        }
    }

    pub fn speed_and_eta_summary(&self) -> String {
        if self.bytes_per_second <= 1.0 {
            return String::new();
        }
        let speed = format!("{}/s", crate::format::format_bytes(self.bytes_per_second as u64));
        match self.estimated_remaining_secs {
            Some(secs) if secs >= 1.0 => {
                let s = secs.round() as u64;
                if s >= 3600 {
                    format!("{speed}, ETA {}h {}m", s / 3600, (s % 3600) / 60)
                } else if s >= 60 {
                    format!("{speed}, ETA {}m {}s", s / 60, s % 60)
                } else {
                    format!("{speed}, ETA {s}s")
                }
            }
            _ => speed,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MoveOperationResult {
    pub success: bool,
    pub dry_run: bool,
    pub message: String,
    pub record: Option<MoveRecord>,
    pub safety_check: Option<SafetyCheckResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BatchItemStatus {
    #[default]
    Pending,
    Checking,
    Moving,
    Completed,
    DryRunPassed,
    Failed,
    Skipped,
    Cancelled,
}

impl std::fmt::Display for BatchItemStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchMoveItem {
    #[serde(default = "new_short_id")]
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    pub source_path: String,
    pub destination_path: String,
    #[serde(default)]
    pub estimated_bytes: Option<u64>,
    #[serde(default)]
    pub status: BatchItemStatus,
    #[serde(default = "default_queued")]
    pub status_message: String,
    #[serde(default)]
    pub progress_percent: f64,
}

fn default_queued() -> String {
    "Queued".to_string()
}

impl BatchMoveItem {
    pub fn new(
        display_name: impl Into<String>,
        source_path: impl Into<String>,
        destination_path: impl Into<String>,
        estimated_bytes: Option<u64>,
    ) -> Self {
        Self {
            id: new_short_id(),
            display_name: display_name.into(),
            source_path: source_path.into(),
            destination_path: destination_path.into(),
            estimated_bytes,
            status: BatchItemStatus::Pending,
            status_message: default_queued(),
            progress_percent: 0.0,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchFileEntry {
    #[serde(alias = "Source", alias = "source_path")]
    pub source: String,
    #[serde(alias = "Destination", alias = "destination_path")]
    pub destination: String,
    #[serde(default, alias = "Name", alias = "display_name")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceScanEntry {
    pub full_path: String,
    pub name: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_junction: bool,
    pub junction_target: Option<String>,
    pub access_denied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanionDataFolder {
    pub name: String,
    pub full_path: String,
    pub category: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_junction: bool,
    pub junction_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredJunction {
    pub junction_path: String,
    pub target_path: String,
    pub is_target_valid: bool,
    pub tracked_record_id: Option<String>,
}

impl DiscoveredJunction {
    pub fn status(&self) -> &'static str {
        if self.is_target_valid {
            "Healthy"
        } else {
            "Broken Target"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveSpaceProjection {
    pub drive_name: String,
    pub total_bytes: u64,
    pub current_free_bytes: u64,
    /// Positive = freed space, negative = consumed space.
    pub delta_bytes: i128,
}

impl DriveSpaceProjection {
    pub fn projected_free_bytes(&self) -> i128 {
        self.current_free_bytes as i128 + self.delta_bytes
    }

    pub fn has_insufficient_space(&self) -> bool {
        self.projected_free_bytes() < 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UwpAppInfo {
    pub name: String,
    pub package_full_name: String,
    pub publisher: String,
    pub version: String,
    pub install_location: String,
    pub volume_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownUserFolderInfo {
    pub id: String,
    pub display_name: String,
    pub folder_guid: String,
    pub current_path: String,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineWindowsInstall {
    pub root_path: String,
    pub windows_path: String,
    pub os_name: String,
    pub os_version: String,
    pub user_profiles: Vec<String>,
    pub registry_hive_exists: bool,
}

impl OfflineWindowsInstall {
    pub fn display_summary(&self) -> String {
        if self.os_version.is_empty() {
            format!(
                "{} — {} ({} user(s))",
                self.root_path,
                self.os_name,
                self.user_profiles.len()
            )
        } else {
            format!(
                "{} — {} ({}, {} user(s))",
                self.root_path,
                self.os_name,
                self.os_version,
                self.user_profiles.len()
            )
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineAppInfo {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub full_path: String,
    pub relative_os_path: String,
    pub source: String,
    pub user_profile_name: String,
    pub size_bytes: Option<u64>,
    pub is_junction: bool,
    pub junction_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BackupNestedJunction {
    pub relative_path: String,
    pub target_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BackupArchiveManifest {
    #[serde(default = "default_format_version")]
    pub format_version: u32,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub original_path: String,
    #[serde(default = "Utc::now")]
    pub created_at_utc: DateTime<Utc>,
    #[serde(default)]
    pub file_count: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub is_encrypted: bool,
    #[serde(default = "default_compression_level")]
    pub compression_level: String,
    #[serde(default)]
    pub nested_junctions: Vec<BackupNestedJunction>,
}

fn default_format_version() -> u32 {
    1
}

fn default_compression_level() -> String {
    "Optimal".to_string()
}

#[derive(Debug, Clone)]
pub struct BackupOperationResult {
    pub success: bool,
    pub message: String,
    pub archive_path: String,
    pub output_path: String,
    pub original_bytes: u64,
    pub archive_bytes: u64,
    pub manifest: Option<BackupArchiveManifest>,
}

impl BackupOperationResult {
    pub fn compression_savings_percent(&self) -> f64 {
        if self.original_bytes == 0 {
            0.0
        } else {
            ((1.0 - (self.archive_bytes as f64 / self.original_bytes as f64)) * 1000.0).round() / 10.0
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AppMoverSettings {
    #[serde(default)]
    pub custom_scan_folders: Vec<String>,
    #[serde(default = "default_true")]
    pub scan_start_menu_shortcuts: bool,
    #[serde(default)]
    pub default_destination_folder: String,
    #[serde(default)]
    pub verify_hashes_by_default: bool,
}

fn default_true() -> bool {
    true
}

impl Default for AppMoverSettings {
    fn default() -> Self {
        Self {
            custom_scan_folders: Vec::new(),
            scan_start_menu_shortcuts: true,
            default_destination_folder: String::new(),
            verify_hashes_by_default: false,
        }
    }
}
