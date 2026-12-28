use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::Utc;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::RngCore;
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroize;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::engine::{ProgressCb, force_delete_dir};
use crate::format;
use crate::models::{
    BackupArchiveManifest, BackupNestedJunction, BackupOperationResult, MovePhase, MoveProgress,
};
use crate::native;
use crate::safety::SafetyValidator;

const MAGIC_HEADER: &[u8; 8] = b"AMENC01\0";
const PBKDF2_ITERATIONS: u32 = 310_000;
const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
const SALT_SIZE: usize = 16;
const BASE_NONCE_SIZE: usize = 8;
const TAG_SIZE: usize = 16;
const MANIFEST_ENTRY_NAME: &str = "appmover.manifest.json";
const PAYLOAD_PREFIX: &str = "payload/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupCompression {
    None,
    Fastest,
    Optimal,
    Smallest,
}

impl BackupCompression {
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "NoCompression",
            Self::Fastest => "Fastest",
            Self::Optimal => "Optimal",
            Self::Smallest => "SmallestSize",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "fastest" => Self::Fastest,
            "smallest" => Self::Smallest,
            _ => Self::Optimal,
        }
    }

    fn zip_options(&self) -> SimpleFileOptions {
        match self {
            Self::None => SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            Self::Fastest => SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(1)),
            Self::Optimal => SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(6)),
            Self::Smallest => SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(9)),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct BackupArchiveService;

impl BackupArchiveService {
    pub fn new() -> Self {
        Self
    }

    pub fn is_encrypted_archive(path: &Path) -> bool {
        let Ok(mut f) = File::open(path) else {
            return false;
        };
        let mut magic = [0u8; 8];
        f.read_exact(&mut magic).is_ok() && &magic == MAGIC_HEADER
    }

    pub fn backup_folder(
        &self,
        source_path: &str,
        archive_file_path: &str,
        display_name: Option<&str>,
        password: Option<&str>,
        compression: BackupCompression,
        cancel: Option<&AtomicBool>,
        progress: ProgressCb<'_>,
    ) -> BackupOperationResult {
        let norm_src = format::normalize_path(source_path);
        if norm_src.is_empty() || !Path::new(&norm_src).is_dir() {
            return err_result(archive_file_path, format!("Source folder does not exist: {source_path}"));
        }
        let mut full_archive = archive_file_path.trim().trim_matches('"').to_string();
        if full_archive.is_empty() {
            return err_result("", "Archive output file path is required.");
        }
        let encrypt = password.is_some_and(|p| !p.is_empty());
        if Path::new(&full_archive).extension().is_none() {
            full_archive.push_str(if encrypt { ".amenc" } else { ".zip" });
        }
        let archive_path = PathBuf::from(&full_archive);
        if let Some(parent) = archive_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = fs::create_dir_all(parent)
        {
            return err_result(&full_archive, format!("Cannot create output directory: {e}"));
        }

        let label = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format::file_name_of(&norm_src));

        let temp_id = Uuid::new_v4().simple().to_string();
        let temp_zip = if encrypt {
            std::env::temp_dir().join(format!("appmover_bk_{temp_id}.zip"))
        } else {
            PathBuf::from(format!("{full_archive}.{temp_id}.tmp"))
        };
        let temp_enc = PathBuf::from(format!("{full_archive}.{temp_id}.enc.tmp"));

        let res = (|| -> Result<(BackupArchiveManifest, u64), String> {
            report(progress, MovePhase::Scanning, &format!("Scanning '{label}' for backup..."));
            let (files, nested_junctions, total_bytes) =
                collect_backup_entries(Path::new(&norm_src), cancel)?;

            let manifest = BackupArchiveManifest {
                format_version: 1,
                display_name: label.clone(),
                original_path: norm_src.clone(),
                created_at_utc: Utc::now(),
                file_count: files.len() as u64,
                total_bytes,
                is_encrypted: encrypt,
                compression_level: compression.label().to_string(),
                nested_junctions,
            };

            // Write ZIP archive
            let zip_file = File::create(&temp_zip)
                .map_err(|e| format!("Cannot create temporary ZIP: {e}"))?;
            let mut zip = ZipWriter::new(zip_file);

            let manifest_json = serde_json::to_string_pretty(&manifest)
                .map_err(|e| format!("Cannot serialize manifest: {e}"))?;
            zip.start_file(
                MANIFEST_ENTRY_NAME,
                BackupCompression::Optimal.zip_options(),
            )
            .map_err(|e| format!("ZIP manifest error: {e}"))?;
            zip.write_all(manifest_json.as_bytes())
                .map_err(|e| format!("ZIP manifest write error: {e}"))?;

            let mut buf = vec![0u8; 81920];
            let mut processed_bytes = 0u64;
            let total_files = files.len() as u64;
            let start = Instant::now();
            let mut last_report = Instant::now() - Duration::from_secs(1);

            for (idx, (rel_path, full_path, _len)) in files.iter().enumerate() {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err("Backup cancelled by user.".to_string());
                }
                let entry_name = format!("{PAYLOAD_PREFIX}{}", rel_path.replace('\\', "/"));
                zip.start_file(entry_name, compression.zip_options())
                    .map_err(|e| format!("ZIP entry error for '{rel_path}': {e}"))?;
                let mut f = File::open(full_path)
                    .map_err(|e| format!("Cannot open '{rel_path}': {e}"))?;
                loop {
                    let n = f
                        .read(&mut buf)
                        .map_err(|e| format!("Read error on '{rel_path}': {e}"))?;
                    if n == 0 {
                        break;
                    }
                    zip.write_all(&buf[..n])
                        .map_err(|e| format!("ZIP write error on '{rel_path}': {e}"))?;
                    processed_bytes = processed_bytes.saturating_add(n as u64);

                    if last_report.elapsed() >= Duration::from_millis(120) {
                        last_report = Instant::now();
                        if let Some(cb) = progress {
                            let secs = start.elapsed().as_secs_f64();
                            let bps = if secs > 0.1 { processed_bytes as f64 / secs } else { 0.0 };
                            let eta = if bps > 1.0 && total_bytes > processed_bytes {
                                Some((total_bytes - processed_bytes) as f64 / bps)
                            } else {
                                None
                            };
                            cb(&MoveProgress {
                                phase: MovePhase::Compressing,
                                message: format!("Compressing {rel_path}"),
                                current_file: rel_path.clone(),
                                files_processed: idx as u64,
                                total_files,
                                bytes_processed: processed_bytes,
                                total_bytes,
                                bytes_per_second: bps,
                                estimated_remaining_secs: eta,
                            });
                        }
                    }
                }
            }

            zip.finish().map_err(|e| format!("ZIP finalize error: {e}"))?;

            if encrypt {
                report(
                    progress,
                    MovePhase::Encrypting,
                    "Encrypting backup archive with AES-256-GCM...",
                );
                encrypt_file(&temp_zip, &temp_enc, password.unwrap(), cancel, progress)?;
                fs::rename(&temp_enc, &archive_path)
                    .map_err(|e| format!("Cannot finalize encrypted archive: {e}"))?;
            } else {
                fs::rename(&temp_zip, &archive_path)
                    .map_err(|e| format!("Cannot finalize ZIP archive: {e}"))?;
            }

            let archive_size = fs::metadata(&archive_path).map(|m| m.len()).unwrap_or(0);
            Ok((manifest, archive_size))
        })();

        let _ = fs::remove_file(&temp_zip);
        let _ = fs::remove_file(&temp_enc);

        match res {
            Ok((manifest, archive_size)) => {
                let msg = if encrypt {
                    format!(
                        "Backed up & encrypted '{label}' ({} -> {}) to '{full_archive}'.",
                        format::format_bytes(manifest.total_bytes),
                        format::format_bytes(archive_size)
                    )
                } else {
                    format!(
                        "Backed up '{label}' ({} -> {}) to '{full_archive}'.",
                        format::format_bytes(manifest.total_bytes),
                        format::format_bytes(archive_size)
                    )
                };
                report(progress, MovePhase::Completed, &msg);
                BackupOperationResult {
                    success: true,
                    message: msg,
                    archive_path: full_archive,
                    output_path: String::new(),
                    original_bytes: manifest.total_bytes,
                    archive_bytes: archive_size,
                    manifest: Some(manifest),
                }
            }
            Err(e) => err_result(&full_archive, format!("Backup failed: {e}")),
        }
    }

    pub fn inspect_archive(
        &self,
        archive_file_path: &str,
        password: Option<&str>,
        cancel: Option<&AtomicBool>,
    ) -> BackupOperationResult {
        let path = Path::new(archive_file_path);
        if !path.is_file() {
            return err_result(
                archive_file_path,
                format!("Archive file not found: {archive_file_path}"),
            );
        }
        let encrypted = Self::is_encrypted_archive(path);
        if encrypted && password.is_none_or(str::is_empty) {
            return err_result(
                archive_file_path,
                "This archive is encrypted with AES-256-GCM. Please provide the password to inspect or restore it.",
            );
        }

        let temp_dec = if encrypted {
            Some(std::env::temp_dir().join(format!("appmover_inspect_{}.zip", Uuid::new_v4().simple())))
        } else {
            None
        };

        let res = (|| -> Result<(BackupArchiveManifest, u64), String> {
            let zip_path = if let Some(ref td) = temp_dec {
                decrypt_file(path, td, password.unwrap(), cancel, None)?;
                td.as_path()
            } else {
                path
            };
            let f = File::open(zip_path).map_err(|e| format!("Cannot open archive: {e}"))?;
            let mut zip = ZipArchive::new(f).map_err(|e| format!("Invalid ZIP archive: {e}"))?;
            let mut manifest = read_manifest_from_zip(&mut zip, archive_file_path);
            manifest.is_encrypted = encrypted;
            let archive_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            Ok((manifest, archive_size))
        })();

        if let Some(td) = temp_dec {
            let _ = fs::remove_file(td);
        }

        match res {
            Ok((manifest, archive_size)) => {
                let msg = format!(
                    "Archive verified: '{}' ({} files, {}, {}).",
                    manifest.display_name,
                    format::format_thousands(manifest.file_count),
                    format::format_bytes(manifest.total_bytes),
                    if encrypted {
                        "AES-256-GCM Encrypted"
                    } else {
                        "Standard ZIP"
                    }
                );
                BackupOperationResult {
                    success: true,
                    message: msg,
                    archive_path: archive_file_path.to_string(),
                    output_path: String::new(),
                    original_bytes: manifest.total_bytes,
                    archive_bytes: archive_size,
                    manifest: Some(manifest),
                }
            }
            Err(e) => err_result(archive_file_path, e),
        }
    }

    pub fn restore_from_archive(
        &self,
        archive_file_path: &str,
        destination_path: Option<&str>,
        password: Option<&str>,
        overwrite_existing: bool,
        cancel: Option<&AtomicBool>,
        progress: ProgressCb<'_>,
    ) -> BackupOperationResult {
        let path = Path::new(archive_file_path);
        if !path.is_file() {
            return err_result(
                archive_file_path,
                format!("Archive file not found: {archive_file_path}"),
            );
        }
        let encrypted = Self::is_encrypted_archive(path);
        if encrypted && password.is_none_or(str::is_empty) {
            return err_result(
                archive_file_path,
                "Password is required to restore an encrypted (.amenc) archive.",
            );
        }

        let temp_dec = if encrypted {
            Some(std::env::temp_dir().join(format!("appmover_restore_{}.zip", Uuid::new_v4().simple())))
        } else {
            None
        };
        let mut staging_dir: Option<PathBuf> = None;
        let mut backup_dir: Option<PathBuf> = None;
        let mut moved_existing = false;
        let mut target_norm_saved: Option<String> = None;

        let res = (|| -> Result<(BackupArchiveManifest, String, u64, u64), String> {
            let zip_path = if let Some(ref td) = temp_dec {
                report(
                    progress,
                    MovePhase::Decrypting,
                    "Decrypting AES-256-GCM archive...",
                );
                decrypt_file(path, td, password.unwrap(), cancel, progress)?;
                td.as_path()
            } else {
                path
            };

            let f = File::open(zip_path).map_err(|e| format!("Cannot open archive: {e}"))?;
            let mut zip = ZipArchive::new(f).map_err(|e| format!("Invalid ZIP archive: {e}"))?;
            let mut manifest = read_manifest_from_zip(&mut zip, archive_file_path);
            manifest.is_encrypted = encrypted;

            let target_dir = destination_path
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&manifest.original_path);
            if target_dir.is_empty() {
                return Err(
                    "No destination path specified and archive manifest has no original path."
                        .to_string(),
                );
            }
            let norm_target = format::normalize_path(target_dir);
            SafetyValidator::is_protected_system_path(&norm_target)?;
            target_norm_saved = Some(norm_target.clone());

            let target_p = Path::new(&norm_target);
            if target_p.is_dir() && !overwrite_existing {
                let non_empty = fs::read_dir(target_p)
                    .map(|mut it| it.next().is_some())
                    .unwrap_or(false);
                if non_empty {
                    return Err(format!(
                        "Destination folder already exists and is not empty: '{norm_target}'. Enable overwrite or pick a different destination."
                    ));
                }
            }

            if let Some(parent) = target_p.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Cannot create parent directory: {e}"))?;
            }

            let op_id = &Uuid::new_v4().simple().to_string()[..8];
            let staging = PathBuf::from(format!("{norm_target}.__appmover_extract_{op_id}"));
            let backup = PathBuf::from(format!("{norm_target}.__appmover_old_{op_id}"));
            fs::create_dir_all(&staging).map_err(|e| format!("Cannot create staging dir: {e}"))?;
            staging_dir = Some(staging.clone());
            backup_dir = Some(backup.clone());

            let norm_staging = format::normalize_path(&staging.to_string_lossy());
            let mut extracted_files = 0u64;
            let mut extracted_bytes = 0u64;
            let total_entries = zip.len();

            for i in 0..total_entries {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err("Restore cancelled by user.".to_string());
                }
                let mut entry = zip
                    .by_index(i)
                    .map_err(|e| format!("ZIP read error: {e}"))?;
                let raw_name = entry.name().to_string();
                if entry.is_dir() || raw_name.eq_ignore_ascii_case(MANIFEST_ENTRY_NAME) {
                    continue;
                }
                let rel = raw_name
                    .strip_prefix(PAYLOAD_PREFIX)
                    .unwrap_or(&raw_name)
                    .replace('\\', "/");

                // Zip-slip protection
                let out_path = staging.join(&rel);
                let out_norm = format::normalize_path(&out_path.to_string_lossy());
                if !format::is_sub_path_of(&out_norm, &norm_staging) {
                    return Err(format!(
                        "Archive contains unsafe path traversal entry: '{raw_name}'."
                    ));
                }

                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("Cannot create extracted subdir: {e}"))?;
                }
                let mut out_file = File::create(&out_path)
                    .map_err(|e| format!("Cannot create extracted file '{rel}': {e}"))?;
                let n = std::io::copy(&mut entry, &mut out_file)
                    .map_err(|e| format!("Extraction failed on '{rel}': {e}"))?;
                extracted_bytes = extracted_bytes.saturating_add(n);
                extracted_files += 1;

                if extracted_files.is_multiple_of(50) || i + 1 == total_entries {
                    report(
                        progress,
                        MovePhase::Extracting,
                        &format!("Extracted {} files...", format::format_thousands(extracted_files)),
                    );
                }
            }

            // Recreate nested junctions whose targets exist
            for nj in &manifest.nested_junctions {
                let j_path = staging.join(&nj.relative_path);
                let j_norm = format::normalize_path(&j_path.to_string_lossy());
                if format::is_sub_path_of(&j_norm, &norm_staging)
                    && Path::new(&nj.target_path).is_dir()
                {
                    let _ = native::junction::create(&j_path, Path::new(&nj.target_path));
                }
            }

            // Atomic swap
            report(
                progress,
                MovePhase::Swapping,
                &format!("Finalizing restore into '{norm_target}'..."),
            );
            if target_p.symlink_metadata().is_ok() {
                if native::junction::is_junction(target_p) {
                    native::junction::delete(target_p)?;
                } else {
                    fs::rename(target_p, &backup)
                        .map_err(|e| format!("Failed to stage existing destination: {e}"))?;
                    moved_existing = true;
                }
            }

            fs::rename(&staging, target_p)
                .map_err(|e| format!("Failed to swap restored folder into place: {e}"))?;
            staging_dir = None;

            if moved_existing && backup.exists() {
                let _ = force_delete_dir(&backup);
            }

            Ok((manifest, norm_target, extracted_files, extracted_bytes))
        })();

        if let Some(td) = temp_dec {
            let _ = fs::remove_file(td);
        }
        if let Some(sd) = staging_dir
            && sd.exists()
        {
            let _ = force_delete_dir(&sd);
        }

        match res {
            Ok((manifest, out_path, files, bytes)) => {
                let msg = format!(
                    "Restored '{}' ({} files, {}) to '{out_path}'.",
                    manifest.display_name,
                    format::format_thousands(files),
                    format::format_bytes(bytes)
                );
                report(progress, MovePhase::Completed, &msg);
                let archive_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                BackupOperationResult {
                    success: true,
                    message: msg,
                    archive_path: archive_file_path.to_string(),
                    output_path: out_path,
                    original_bytes: bytes,
                    archive_bytes: archive_size,
                    manifest: Some(manifest),
                }
            }
            Err(e) => {
                if moved_existing
                    && let (Some(bak), Some(orig)) = (backup_dir, target_norm_saved)
                    && bak.exists()
                    && !Path::new(&orig).exists()
                {
                    let _ = fs::rename(bak, orig);
                }
                err_result(archive_file_path, format!("Restore failed: {e}"))
            }
        }
    }
}

fn encrypt_file(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    cancel: Option<&AtomicBool>,
    progress: ProgressCb<'_>,
) -> Result<(), String> {
    let mut salt = [0u8; SALT_SIZE];
    let mut base_nonce = [0u8; BASE_NONCE_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut base_nonce);

    let mut key = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key)
        .map_err(|e| format!("Key derivation failed: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| format!("Cipher initialization failed: {e}"))?;
    key.zeroize();

    let mut in_f = File::open(input_path).map_err(|e| format!("Cannot open temp ZIP: {e}"))?;
    let total_len = in_f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut out_f =
        File::create(output_path).map_err(|e| format!("Cannot create encrypted file: {e}"))?;

    // Header: AMENC01\0 | iterations (u32 LE) | chunk_size (u32 LE) | salt (16) | base_nonce (8)
    let mut header = Vec::with_capacity(40);
    header.extend_from_slice(MAGIC_HEADER);
    header.extend_from_slice(&PBKDF2_ITERATIONS.to_le_bytes());
    header.extend_from_slice(&(DEFAULT_CHUNK_SIZE as u32).to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&base_nonce);
    out_f
        .write_all(&header)
        .map_err(|e| format!("Cannot write header: {e}"))?;

    let mut plain_buf = vec![0u8; DEFAULT_CHUNK_SIZE];
    let mut chunk_index = 0u32;
    let mut processed = 0u64;

    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Encryption cancelled by user.".to_string());
        }
        let read = read_full(&mut in_f, &mut plain_buf)?;
        let pos = in_f.stream_position().unwrap_or(processed + read as u64);
        let is_final = read < DEFAULT_CHUNK_SIZE || pos >= total_len;
        if read == 0 && chunk_index > 0 {
            break;
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..8].copy_from_slice(&base_nonce);
        nonce_bytes[8..12].copy_from_slice(&chunk_index.to_le_bytes());

        let mut aad = [0u8; 5];
        aad[0..4].copy_from_slice(&chunk_index.to_le_bytes());
        aad[4] = if is_final { 1 } else { 0 };

        // aes-gcm appends the 16-byte tag at the end of ciphertext
        let ct_with_tag = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plain_buf[..read],
                    aad: &aad,
                },
            )
            .map_err(|_| "AES-256-GCM encryption failed.".to_string())?;
        let (ct, tag) = ct_with_tag.split_at(read);

        // Wire format matches v1.0: lenPrefix (u32 LE) | tag (16) | ciphertext (read)
        out_f
            .write_all(&(read as u32).to_le_bytes())
            .map_err(|e| format!("Write error: {e}"))?;
        out_f
            .write_all(tag)
            .map_err(|e| format!("Write error: {e}"))?;
        if read > 0 {
            out_f
                .write_all(ct)
                .map_err(|e| format!("Write error: {e}"))?;
        }

        processed += read as u64;
        chunk_index = chunk_index.wrapping_add(1);
        report(
            progress,
            MovePhase::Encrypting,
            &format!(
                "Encrypting chunk {chunk_index} ({} / {})",
                format::format_bytes(processed),
                format::format_bytes(total_len)
            ),
        );

        if is_final {
            break;
        }
    }

    Ok(())
}

fn decrypt_file(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    cancel: Option<&AtomicBool>,
    progress: ProgressCb<'_>,
) -> Result<(), String> {
    let mut in_f =
        File::open(input_path).map_err(|e| format!("Cannot open encrypted archive: {e}"))?;
    let total_len = in_f.metadata().map(|m| m.len()).unwrap_or(0);

    let mut header = [0u8; 40];
    if read_full(&mut in_f, &mut header)? < 40 || &header[0..8] != MAGIC_HEADER {
        return Err("Invalid encrypted archive header.".to_string());
    }

    let iterations = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let chunk_size = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
    if !(10_000..=10_000_000).contains(&iterations)
        || chunk_size == 0
        || chunk_size > 32 * 1024 * 1024
    {
        return Err("Unsupported archive parameters.".to_string());
    }

    let salt = &header[16..32];
    let base_nonce = &header[32..40];

    let mut key = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, iterations, &mut key)
        .map_err(|e| format!("Key derivation failed: {e}"))?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| format!("Cipher initialization failed: {e}"))?;
    key.zeroize();

    let mut out_f =
        File::create(output_path).map_err(|e| format!("Cannot create decrypted temp ZIP: {e}"))?;

    let mut len_buf = [0u8; 4];
    let mut tag = [0u8; TAG_SIZE];
    let mut cipher_buf = vec![0u8; chunk_size + TAG_SIZE];
    let mut chunk_index = 0u32;

    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Decryption cancelled by user.".to_string());
        }
        let pos = in_f.seek(SeekFrom::Current(0)).unwrap_or(total_len);
        if pos >= total_len {
            break;
        }
        if read_full(&mut in_f, &mut len_buf)? != 4 {
            return Err("Unexpected end of encrypted archive.".to_string());
        }
        let cipher_len = u32::from_le_bytes(len_buf) as usize;
        if cipher_len > chunk_size {
            return Err("Corrupted chunk size.".to_string());
        }
        if read_full(&mut in_f, &mut tag)? != TAG_SIZE {
            return Err("Unexpected end of encrypted archive tag.".to_string());
        }
        if cipher_len > 0 && read_full(&mut in_f, &mut cipher_buf[..cipher_len])? != cipher_len {
            return Err("Unexpected end of encrypted chunk data.".to_string());
        }
        cipher_buf[cipher_len..cipher_len + TAG_SIZE].copy_from_slice(&tag);

        let after_pos = in_f.stream_position().unwrap_or(total_len);
        let is_final = after_pos >= total_len;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..8].copy_from_slice(base_nonce);
        nonce_bytes[8..12].copy_from_slice(&chunk_index.to_le_bytes());

        let mut aad = [0u8; 5];
        aad[0..4].copy_from_slice(&chunk_index.to_le_bytes());
        aad[4] = if is_final { 1 } else { 0 };

        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &cipher_buf[..cipher_len + TAG_SIZE],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "Decryption failed: incorrect password or archive has been tampered with / corrupted."
                    .to_string()
            })?;

        if !plain.is_empty() {
            out_f
                .write_all(&plain)
                .map_err(|e| format!("Write error: {e}"))?;
        }

        chunk_index = chunk_index.wrapping_add(1);
        report(
            progress,
            MovePhase::Decrypting,
            &format!(
                "Decrypting ({} / {})",
                format::format_bytes(after_pos),
                format::format_bytes(total_len)
            ),
        );
    }

    Ok(())
}

fn read_full(file: &mut File, buf: &mut [u8]) -> Result<usize, String> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = file
            .read(&mut buf[total..])
            .map_err(|e| format!("Read error: {e}"))?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn read_manifest_from_zip(zip: &mut ZipArchive<File>, archive_path: &str) -> BackupArchiveManifest {
    if let Ok(mut entry) = zip.by_name(MANIFEST_ENTRY_NAME) {
        let mut s = String::new();
        if entry.read_to_string(&mut s).is_ok()
            && let Ok(m) = serde_json::from_str::<BackupArchiveManifest>(&s)
        {
            return m;
        }
    }
    let mut count = 0u64;
    let mut total = 0u64;
    for i in 0..zip.len() {
        if let Ok(e) = zip.by_index(i)
            && !e.is_dir()
        {
            count += 1;
            total += e.size();
        }
    }
    BackupArchiveManifest {
        display_name: Path::new(archive_path)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        file_count: count,
        total_bytes: total,
        ..Default::default()
    }
}

impl Default for BackupArchiveManifest {
    fn default() -> Self {
        Self {
            format_version: 1,
            display_name: String::new(),
            original_path: String::new(),
            created_at_utc: Utc::now(),
            file_count: 0,
            total_bytes: 0,
            is_encrypted: false,
            compression_level: "Optimal".to_string(),
            nested_junctions: Vec::new(),
        }
    }
}

fn collect_backup_entries(
    root: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<(Vec<(String, PathBuf, u64)>, Vec<BackupNestedJunction>, u64), String> {
    let mut files = Vec::new();
    let mut junctions = Vec::new();
    let mut total_bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("Backup cancelled by user.".to_string());
        }
        let rd = fs::read_dir(&dir)
            .map_err(|e| format!("Cannot enumerate '{}': {e}", dir.display()))?;
        for entry in rd.flatten() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("Backup cancelled by user.".to_string());
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || native::junction::is_reparse_point(&p) {
                if native::junction::is_junction(&p)
                    && let Some(target) = native::junction::get_target(&p)
                {
                    junctions.push(BackupNestedJunction {
                        relative_path: format::relative_path_str(root, &p),
                        target_path: target,
                    });
                }
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                let len = meta.len();
                total_bytes = total_bytes.saturating_add(len);
                files.push((format::relative_path_str(root, &p), p, len));
            }
        }
    }

    Ok((files, junctions, total_bytes))
}

fn err_result(archive_path: &str, msg: impl Into<String>) -> BackupOperationResult {
    BackupOperationResult {
        success: false,
        message: msg.into(),
        archive_path: archive_path.to_string(),
        output_path: String::new(),
        original_bytes: 0,
        archive_bytes: 0,
        manifest: None,
    }
}

fn report(progress: ProgressCb<'_>, phase: MovePhase, message: &str) {
    if let Some(cb) = progress {
        cb(&MoveProgress::simple(phase, message));
    }
}
