use std::path::{Path, PathBuf};

use crate::models::DriveInfoModel;

pub fn app_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join("AppMover");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("AppMover");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".local/share/AppMover");
    }
    std::env::temp_dir().join("AppMover")
}

pub fn user_profile_dir() -> Option<String> {
    #[cfg(windows)]
    {
        std::env::var("USERPROFILE").ok().filter(|s| !s.is_empty())
    }
    #[cfg(not(windows))]
    {
        std::env::var("HOME").ok().filter(|s| !s.is_empty())
    }
}

pub fn local_app_data_dir() -> Option<String> {
    #[cfg(windows)]
    {
        std::env::var("LOCALAPPDATA").ok().filter(|s| !s.is_empty())
    }
    #[cfg(not(windows))]
    {
        std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| user_profile_dir().map(|h| format!("{h}/.local/share")))
    }
}

pub fn roaming_app_data_dir() -> Option<String> {
    #[cfg(windows)]
    {
        std::env::var("APPDATA").ok().filter(|s| !s.is_empty())
    }
    #[cfg(not(windows))]
    {
        std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| user_profile_dir().map(|h| format!("{h}/.config")))
    }
}

pub fn program_data_dir() -> Option<String> {
    std::env::var("ProgramData").ok().filter(|s| !s.is_empty())
}

pub fn windows_dir() -> Option<String> {
    #[cfg(windows)]
    {
        std::env::var("SystemRoot")
            .or_else(|_| std::env::var("WINDIR"))
            .ok()
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn program_files_dir() -> Option<String> {
    std::env::var("ProgramFiles").ok().filter(|s| !s.is_empty())
}

pub fn program_files_x86_dir() -> Option<String> {
    std::env::var("ProgramFiles(x86)")
        .ok()
        .filter(|s| !s.is_empty())
}

pub fn system_dir() -> Option<String> {
    windows_dir().map(|w| format!("{}\\System32", w.trim_end_matches(['\\', '/'])))
}

pub fn list_drives() -> Vec<DriveInfoModel> {
    #[cfg(windows)]
    {
        drives_win32::list_drives()
    }
    #[cfg(not(windows))]
    {
        drives_unix::list_drives()
    }
}

pub fn drive_info_for_path(path: &str) -> Option<DriveInfoModel> {
    let root = crate::format::path_root(path)?;
    #[cfg(windows)]
    {
        drives_win32::drive_info_for_root(&root)
    }
    #[cfg(not(windows))]
    {
        let _ = root;
        drives_unix::drive_info_for_path(Path::new(path))
    }
}

pub mod privilege {
    use std::fs;
    use std::path::Path;

    pub fn is_administrator() -> bool {
        #[cfg(windows)]
        {
            use windows::Win32::Security::{
                CheckTokenMembership, CreateWellKnownSid, PSID, WinBuiltinAdministratorsSid,
            };
            unsafe {
                let mut sid_buffer = [0u8; 68];
                let mut size = sid_buffer.len() as u32;
                let sid = PSID(sid_buffer.as_mut_ptr() as _);
                if CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid), &mut size)
                    .is_err()
                {
                    return false;
                }
                let mut member = windows::core::BOOL(0);
                CheckTokenMembership(None, sid, &mut member).is_ok() && member.as_bool()
            }
        }
        #[cfg(not(windows))]
        {
            unsafe { libc::geteuid() == 0 }
        }
    }

    pub fn can_write_to_directory(dir: &Path) -> bool {
        if !dir.is_dir() {
            return false;
        }
        let probe = dir.join(format!(".appmover_probe_{}", uuid::Uuid::new_v4().simple()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(_) => {
                let _ = fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }

    pub fn path_likely_requires_elevation(path: &str) -> bool {
        let lower = path.to_ascii_lowercase().replace('/', "\\");
        let checks = [
            super::program_files_dir(),
            super::program_files_x86_dir(),
            super::windows_dir(),
            super::program_data_dir(),
        ];
        for root in checks.into_iter().flatten() {
            let r = root.to_ascii_lowercase().replace('/', "\\");
            let r = r.trim_end_matches('\\');
            if !r.is_empty() && (lower == r || lower.starts_with(&format!("{r}\\"))) {
                return true;
            }
        }
        false
    }
}

pub mod junction {
    use std::path::Path;

    pub fn create(junction_path: &Path, target_dir: &Path) -> Result<(), String> {
        create_with_options(junction_path, target_dir, false)
    }

    pub fn create_with_options(
        junction_path: &Path,
        target_dir: &Path,
        overwrite_empty_dir: bool,
    ) -> Result<(), String> {
        #[cfg(windows)]
        {
            win::create_junction(junction_path, target_dir, overwrite_empty_dir)
        }
        #[cfg(not(windows))]
        {
            unix::create_junction(junction_path, target_dir, overwrite_empty_dir)
        }
    }

    pub fn is_junction(path: &Path) -> bool {
        #[cfg(windows)]
        {
            win::is_junction(path)
        }
        #[cfg(not(windows))]
        {
            unix::is_junction(path)
        }
    }

    pub fn is_reparse_point(path: &Path) -> bool {
        #[cfg(windows)]
        {
            win::is_reparse_point(path)
        }
        #[cfg(not(windows))]
        {
            path.symlink_metadata()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        }
    }

    pub fn get_target(path: &Path) -> Option<String> {
        #[cfg(windows)]
        {
            win::get_target(path)
        }
        #[cfg(not(windows))]
        {
            unix::get_target(path)
        }
    }

    pub fn delete(junction_path: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            win::delete_junction(junction_path)
        }
        #[cfg(not(windows))]
        {
            unix::delete_junction(junction_path)
        }
    }

    #[cfg(not(windows))]
    mod unix {
        use std::fs;
        use std::path::Path;

        pub fn create_junction(
            junction_path: &Path,
            target_dir: &Path,
            overwrite_empty_dir: bool,
        ) -> Result<(), String> {
            if junction_path.symlink_metadata().is_ok() {
                if !overwrite_empty_dir {
                    return Err(format!(
                        "Directory already exists at junction path: {}",
                        junction_path.display()
                    ));
                }
                let is_empty = junction_path.is_dir()
                    && fs::read_dir(junction_path)
                        .map(|mut it| it.next().is_none())
                        .unwrap_or(false);
                if !is_empty {
                    return Err(format!(
                        "Cannot create junction over non-empty directory: {}",
                        junction_path.display()
                    ));
                }
                fs::remove_dir(junction_path)
                    .map_err(|e| format!("Failed to remove empty directory: {e}"))?;
            }
            if let Some(parent) = junction_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create parent dir: {e}"))?;
            }
            std::os::unix::fs::symlink(target_dir, junction_path).map_err(|e| {
                format!(
                    "Failed to create link '{}' -> '{}': {e}",
                    junction_path.display(),
                    target_dir.display()
                )
            })
        }

        pub fn is_junction(path: &Path) -> bool {
            path.symlink_metadata()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        }

        pub fn get_target(path: &Path) -> Option<String> {
            if !is_junction(path) {
                return None;
            }
            fs::read_link(path)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        }

        pub fn delete_junction(path: &Path) -> Result<(), String> {
            if path.symlink_metadata().is_err() {
                return Ok(());
            }
            if !is_junction(path) {
                return Err(format!(
                    "Refusing to delete '{}' as a junction because it is not a link.",
                    path.display()
                ));
            }
            fs::remove_file(path)
                .map_err(|e| format!("Failed to delete junction '{}': {e}", path.display()))
        }
    }

    #[cfg(windows)]
    mod win {
        use std::ffi::OsStr;
        use std::fs;
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::MetadataExt;
        use std::path::Path;

        use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_EXISTING,
        };
        use windows::Win32::System::IO::DeviceIoControl;
        use windows::core::PCWSTR;

        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
        const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

        struct HandleGuard(HANDLE);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }

        fn to_wide(s: &str) -> Vec<u16> {
            OsStr::new(s).encode_wide().chain(Some(0)).collect()
        }

        fn open_reparse_point(path: &Path, access: u32) -> Result<HandleGuard, String> {
            let wide = to_wide(&path.to_string_lossy());
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
            }
            .map_err(|e| {
                format!(
                    "Unable to open directory handle for '{}': {e}",
                    path.display()
                )
            })?;
            Ok(HandleGuard(handle))
        }

        pub fn create_junction(
            junction_path: &Path,
            target_dir: &Path,
            overwrite_empty_dir: bool,
        ) -> Result<(), String> {
            let full_target = crate::format::normalize_path(&target_dir.to_string_lossy());
            let full_junction = junction_path.to_path_buf();

            if full_junction.symlink_metadata().is_ok() {
                if !overwrite_empty_dir {
                    return Err(format!(
                        "Directory already exists at junction path: {}",
                        full_junction.display()
                    ));
                }
                let is_empty = full_junction.is_dir()
                    && fs::read_dir(&full_junction)
                        .map(|mut it| it.next().is_none())
                        .unwrap_or(false);
                if !is_empty {
                    return Err(format!(
                        "Cannot create junction over non-empty directory: {}",
                        full_junction.display()
                    ));
                }
            } else {
                fs::create_dir_all(&full_junction)
                    .map_err(|e| format!("Failed to create junction stub directory: {e}"))?;
            }

            let res = (|| -> Result<(), String> {
                let handle = open_reparse_point(&full_junction, GENERIC_WRITE.0)?;
                let sub_name = format!(r"\??\{full_target}");
                let print_name = full_target.clone();

                let sub_u16: Vec<u16> = sub_name.encode_utf16().collect();
                let print_u16: Vec<u16> = print_name.encode_utf16().collect();

                let sub_bytes_len = sub_u16.len() * 2;
                let print_bytes_len = print_u16.len() * 2;
                let path_buf_len = sub_bytes_len + 2 + print_bytes_len + 2;
                let reparse_data_len = 8 + path_buf_len;

                let mut buf = vec![0u8; 8 + reparse_data_len];
                buf[0..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
                buf[4..6].copy_from_slice(&(reparse_data_len as u16).to_le_bytes());
                buf[6..8].copy_from_slice(&0u16.to_le_bytes()); // Reserved
                buf[8..10].copy_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
                buf[10..12].copy_from_slice(&(sub_bytes_len as u16).to_le_bytes());
                buf[12..14].copy_from_slice(&((sub_bytes_len + 2) as u16).to_le_bytes());
                buf[14..16].copy_from_slice(&(print_bytes_len as u16).to_le_bytes());

                let mut off = 16;
                for w in &sub_u16 {
                    buf[off..off + 2].copy_from_slice(&w.to_le_bytes());
                    off += 2;
                }
                off += 2; // NUL terminator
                for w in &print_u16 {
                    buf[off..off + 2].copy_from_slice(&w.to_le_bytes());
                    off += 2;
                }

                let mut bytes_returned = 0u32;
                unsafe {
                    DeviceIoControl(
                        handle.0,
                        FSCTL_SET_REPARSE_POINT,
                        Some(buf.as_ptr() as *const _),
                        buf.len() as u32,
                        None,
                        0,
                        Some(&mut bytes_returned),
                        None,
                    )
                }
                .map_err(|e| {
                    format!(
                        "Failed to create NTFS junction at '{}' -> '{full_target}': {e}",
                        full_junction.display()
                    )
                })
            })();

            if res.is_err()
                && !is_junction(&full_junction)
                && fs::read_dir(&full_junction)
                    .map(|mut it| it.next().is_none())
                    .unwrap_or(false)
            {
                let _ = fs::remove_dir(&full_junction);
            }
            res
        }

        pub fn is_reparse_point(path: &Path) -> bool {
            fs::symlink_metadata(path)
                .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
                .unwrap_or(false)
        }

        pub fn is_junction(path: &Path) -> bool {
            if !is_reparse_point(path) {
                return false;
            }
            get_reparse_info(path)
                .map(|(tag, _)| tag == IO_REPARSE_TAG_MOUNT_POINT)
                .unwrap_or(false)
        }

        pub fn get_target(path: &Path) -> Option<String> {
            if !is_reparse_point(path) {
                return None;
            }
            get_reparse_info(path).map(|(_, target)| target)
        }

        fn get_reparse_info(path: &Path) -> Option<(u32, String)> {
            let handle = open_reparse_point(path, GENERIC_READ.0).ok()?;
            let mut out = vec![0u8; 16 * 1024];
            let mut returned = 0u32;
            unsafe {
                DeviceIoControl(
                    handle.0,
                    FSCTL_GET_REPARSE_POINT,
                    None,
                    0,
                    Some(out.as_mut_ptr() as *mut _),
                    out.len() as u32,
                    Some(&mut returned),
                    None,
                )
            }
            .ok()?;

            let n = returned as usize;
            if n < 16 {
                return None;
            }
            let tag = u32::from_le_bytes(out[0..4].try_into().ok()?);
            let sub_off = u16::from_le_bytes(out[8..10].try_into().ok()?) as usize;
            let sub_len = u16::from_le_bytes(out[10..12].try_into().ok()?) as usize;
            let base = if tag == IO_REPARSE_TAG_MOUNT_POINT {
                16
            } else if tag == IO_REPARSE_TAG_SYMLINK {
                20
            } else {
                return None;
            };
            if base + sub_off + sub_len > n {
                return None;
            }
            let slice = &out[base + sub_off..base + sub_off + sub_len];
            let u16s: Vec<u16> = slice
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let raw = String::from_utf16_lossy(&u16s);
            let cleaned = raw.strip_prefix(r"\??\").unwrap_or(&raw).to_string();
            Some((tag, cleaned))
        }

        pub fn delete_junction(path: &Path) -> Result<(), String> {
            if path.symlink_metadata().is_err() {
                return Ok(());
            }
            if !is_junction(path) {
                return Err(format!(
                    "Refusing to delete '{}' as a junction because it is not an NTFS junction.",
                    path.display()
                ));
            }
            {
                let handle = open_reparse_point(path, GENERIC_WRITE.0)?;
                let mut buf = [0u8; 8];
                buf[0..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
                let mut returned = 0u32;
                unsafe {
                    DeviceIoControl(
                        handle.0,
                        FSCTL_DELETE_REPARSE_POINT,
                        Some(buf.as_ptr() as *const _),
                        buf.len() as u32,
                        None,
                        0,
                        Some(&mut returned),
                        None,
                    )
                }
                .map_err(|e| {
                    format!(
                        "Failed to remove reparse point from '{}': {e}",
                        path.display()
                    )
                })?;
            }
            fs::remove_dir(path)
                .map_err(|e| format!("Failed to remove junction directory stub: {e}"))
        }
    }
}

pub mod restart_manager {
    use crate::models::LockedProcessInfo;

    pub fn find_locking_processes(folder_path: &str) -> Vec<LockedProcessInfo> {
        #[cfg(windows)]
        {
            win::find_locking_processes(folder_path)
        }
        #[cfg(not(windows))]
        {
            let _ = folder_path;
            Vec::new()
        }
    }

    pub fn close_processes(pids: &[u32], force: bool) -> (usize, Vec<String>) {
        #[cfg(windows)]
        {
            win::close_processes(pids, force)
        }
        #[cfg(not(windows))]
        {
            let _ = (pids, force);
            (0, Vec::new())
        }
    }

    #[cfg(windows)]
    mod win {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::path::Path;
        use std::process::Command;

        use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
        use windows::Win32::System::RestartManager::{
            CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
            RmStartSession,
        };
        use windows::core::{PCWSTR, PWSTR};

        use crate::models::LockedProcessInfo;

        pub fn find_locking_processes(folder_path: &str) -> Vec<LockedProcessInfo> {
            let mut files = Vec::new();
            collect_sample_files(Path::new(folder_path), &mut files, 128);
            if files.is_empty() {
                return Vec::new();
            }

            let mut session = 0u32;
            let mut key = [0u16; (CCH_RM_SESSION_KEY + 1) as usize];
            if unsafe { RmStartSession(&mut session, Some(0), PWSTR(key.as_mut_ptr())) }
                != ERROR_SUCCESS
            {
                return Vec::new();
            }

            let res = (|| -> Vec<LockedProcessInfo> {
                let wide_files: Vec<Vec<u16>> = files
                    .iter()
                    .map(|p| OsStr::new(p).encode_wide().chain(Some(0)).collect())
                    .collect();
                let ptrs: Vec<PCWSTR> =
                    wide_files.iter().map(|w| PCWSTR(w.as_ptr())).collect();
                if unsafe { RmRegisterResources(session, Some(&ptrs), None, None) } != ERROR_SUCCESS
                {
                    return Vec::new();
                }

                let mut needed = 0u32;
                let mut count = 0u32;
                let mut reasons = 0u32;
                let status =
                    unsafe { RmGetList(session, &mut needed, &mut count, None, &mut reasons) };
                if status != ERROR_MORE_DATA || needed == 0 {
                    return Vec::new();
                }

                let mut infos = vec![RM_PROCESS_INFO::default(); needed as usize];
                count = needed;
                if unsafe {
                    RmGetList(
                        session,
                        &mut needed,
                        &mut count,
                        Some(infos.as_mut_ptr()),
                        &mut reasons,
                    )
                } != ERROR_SUCCESS
                {
                    return Vec::new();
                }

                let self_pid = std::process::id();
                let mut out = Vec::new();
                for info in infos.into_iter().take(count as usize) {
                    let pid = info.Process.dwProcessId;
                    if pid == 0 || pid == self_pid {
                        continue;
                    }
                    let end = info
                        .strAppName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(info.strAppName.len());
                    let name = String::from_utf16_lossy(&info.strAppName[..end]);
                    out.push(LockedProcessInfo {
                        process_id: pid,
                        process_name: if name.is_empty() {
                            format!("PID {pid}")
                        } else {
                            name
                        },
                        reason: "Holding open file handle".to_string(),
                    });
                }
                out
            })();

            unsafe {
                let _ = RmEndSession(session);
            }
            res
        }

        fn collect_sample_files(dir: &Path, out: &mut Vec<String>, limit: usize) {
            if out.len() >= limit {
                return;
            }
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in rd.flatten() {
                if out.len() >= limit {
                    return;
                }
                let p = entry.path();
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.is_file() {
                    out.push(p.to_string_lossy().into_owned());
                } else if meta.is_dir() && !crate::native::junction::is_reparse_point(&p) {
                    collect_sample_files(&p, out, limit);
                }
            }
        }

        pub fn close_processes(pids: &[u32], force: bool) -> (usize, Vec<String>) {
            let mut closed = 0usize;
            let mut failures = Vec::new();
            for pid in pids {
                let mut cmd = Command::new("taskkill");
                cmd.args(["/PID", &pid.to_string()]);
                if force {
                    cmd.arg("/F");
                }
                match cmd.output() {
                    Ok(o) if o.status.success() => closed += 1,
                    Ok(o) => {
                        let msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        failures.push(format!("PID {pid}: {msg}"));
                    }
                    Err(e) => failures.push(format!("PID {pid}: {e}")),
                }
            }
            (closed, failures)
        }
    }
}

pub mod shell_link {
    use std::fs;
    use std::path::Path;

    /// Pure-Rust binary parser for Windows `.lnk` Shell Link files (extracts LinkInfo LocalBasePath).
    pub fn try_resolve_target_path(lnk_path: &Path) -> Option<String> {
        let data = fs::read(lnk_path).ok()?;
        if data.len() < 76 {
            return None;
        }
        // HeaderSize == 0x4C
        let header_size = u32::from_le_bytes(data[0..4].try_into().ok()?);
        if header_size != 0x4C {
            return None;
        }
        let link_flags = u32::from_le_bytes(data[20..24].try_into().ok()?);
        let has_id_list = (link_flags & 0x01) != 0;
        let has_link_info = (link_flags & 0x02) != 0;
        if !has_link_info {
            return None;
        }

        let mut offset = 76usize;
        if has_id_list {
            if offset + 2 > data.len() {
                return None;
            }
            let id_list_size = u16::from_le_bytes(data[offset..offset + 2].try_into().ok()?) as usize;
            offset += 2 + id_list_size;
        }

        if offset + 28 > data.len() {
            return None;
        }
        let info_size = u32::from_le_bytes(data[offset..offset + 4].try_into().ok()?) as usize;
        let info_header_size =
            u32::from_le_bytes(data[offset + 4..offset + 8].try_into().ok()?) as usize;
        let info_flags = u32::from_le_bytes(data[offset + 8..offset + 12].try_into().ok()?);
        if (info_flags & 0x01) == 0 || offset + info_size > data.len() {
            return None;
        }

        // Prefer Unicode LocalBasePath when header >= 0x24
        if info_header_size >= 0x24 && offset + 32 <= data.len() {
            let unicode_off =
                u32::from_le_bytes(data[offset + 28..offset + 32].try_into().ok()?) as usize;
            if unicode_off > 0 && offset + unicode_off < data.len() {
                let slice = &data[offset + unicode_off..offset + info_size];
                let mut u16s = Vec::new();
                for c in slice.chunks_exact(2) {
                    let w = u16::from_le_bytes([c[0], c[1]]);
                    if w == 0 {
                        break;
                    }
                    u16s.push(w);
                }
                if !u16s.is_empty() {
                    return Some(String::from_utf16_lossy(&u16s));
                }
            }
        }

        let local_base_off =
            u32::from_le_bytes(data[offset + 16..offset + 20].try_into().ok()?) as usize;
        if local_base_off == 0 || offset + local_base_off >= data.len() {
            return None;
        }
        let slice = &data[offset + local_base_off..offset + info_size];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let s = String::from_utf8_lossy(&slice[..end]).into_owned();
        if s.is_empty() { None } else { Some(s) }
    }
}

pub mod known_folders {
    pub const MOVABLE_USER_FOLDERS: &[(&str, &str, &str)] = &[
        ("Downloads", "Downloads", "374DE290-123F-4565-9164-39C4925E467B"),
        ("Documents", "Documents", "FDD39AD0-238F-46AF-ADB4-6C85480369C7"),
        ("Pictures", "Pictures", "33E28130-4E1E-4676-835A-98395C3BC3BB"),
        ("Videos", "Videos", "18989B1D-99B5-455B-841C-AB7C74E4DDFC"),
        ("Music", "Music", "4BD8D571-6D19-48D3-BE97-422220080E43"),
        ("Desktop", "Desktop", "B4BFCC3A-DB2C-424C-B029-7FE99A87C641"),
    ];

    pub fn get_path(guid_str: &str) -> Option<String> {
        #[cfg(windows)]
        {
            use windows::Win32::System::Com::CoTaskMemFree;
            use windows::Win32::UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};
            let guid = parse_guid(guid_str)?;
            unsafe {
                let pwstr = SHGetKnownFolderPath(&guid, KF_FLAG_DEFAULT, None).ok()?;
                let s = pwstr.to_string().ok();
                CoTaskMemFree(Some(pwstr.0 as *const _));
                s
            }
        }
        #[cfg(not(windows))]
        {
            let home = super::user_profile_dir()?;
            let name = MOVABLE_USER_FOLDERS
                .iter()
                .find(|(_, _, g)| g.eq_ignore_ascii_case(guid_str))
                .map(|(id, _, _)| *id)?;
            let p = format!("{home}/{name}");
            if std::path::Path::new(&p).is_dir() {
                Some(p)
            } else {
                None
            }
        }
    }

    pub fn set_path(guid_str: &str, new_path: &str) -> Result<(), String> {
        #[cfg(windows)]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            use windows::Win32::UI::Shell::SHSetKnownFolderPath;
            use windows::core::PCWSTR;
            let guid = parse_guid(guid_str).ok_or_else(|| format!("Invalid GUID: {guid_str}"))?;
            let wide: Vec<u16> = OsStr::new(new_path).encode_wide().chain(Some(0)).collect();
            unsafe { SHSetKnownFolderPath(&guid, 0, None, PCWSTR(wide.as_ptr())) }
                .map_err(|e| format!("SHSetKnownFolderPath failed: {e}"))
        }
        #[cfg(not(windows))]
        {
            let _ = (guid_str, new_path);
            Err("Known Folder redirection is only supported on Windows.".to_string())
        }
    }

    #[cfg(windows)]
    fn parse_guid(s: &str) -> Option<windows::core::GUID> {
        let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() != 32 {
            return None;
        }
        let data1 = u32::from_str_radix(&hex[0..8], 16).ok()?;
        let data2 = u16::from_str_radix(&hex[8..12], 16).ok()?;
        let data3 = u16::from_str_radix(&hex[12..16], 16).ok()?;
        let mut data4 = [0u8; 8];
        for i in 0..8 {
            data4[i] = u8::from_str_radix(&hex[16 + i * 2..18 + i * 2], 16).ok()?;
        }
        Some(windows::core::GUID::from_values(data1, data2, data3, data4))
    }
}

#[cfg(windows)]
mod drives_win32 {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    use windows::core::PCWSTR;

    use crate::models::DriveInfoModel;

    const DRIVE_FIXED: u32 = 3;

    pub fn list_drives() -> Vec<DriveInfoModel> {
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for i in 0..26u8 {
            if (mask & (1 << i)) == 0 {
                continue;
            }
            let letter = (b'A' + i) as char;
            let root = format!("{letter}:\\");
            let wide: Vec<u16> = OsStr::new(&root).encode_wide().chain(Some(0)).collect();
            let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
            if dtype != DRIVE_FIXED {
                continue;
            }
            if let Some(info) = drive_info_for_root(&root) {
                out.push(info);
            }
        }
        out
    }

    pub fn drive_info_for_root(root: &str) -> Option<DriveInfoModel> {
        let wide: Vec<u16> = OsStr::new(root).encode_wide().chain(Some(0)).collect();
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide.as_ptr()),
                Some(&mut avail),
                Some(&mut total),
                Some(&mut free),
            )
        }
        .is_ok();
        if !ok {
            return None;
        }
        let mut label_buf = [0u16; 256];
        let mut fs_buf = [0u16; 64];
        let vol_ok = unsafe {
            GetVolumeInformationW(
                PCWSTR(wide.as_ptr()),
                Some(&mut label_buf),
                None,
                None,
                None,
                Some(&mut fs_buf),
            )
        }
        .is_ok();
        let volume_label = if vol_ok {
            let end = label_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(label_buf.len());
            String::from_utf16_lossy(&label_buf[..end])
        } else {
            String::new()
        };
        let drive_format = if vol_ok {
            let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
            String::from_utf16_lossy(&fs_buf[..end])
        } else {
            "UNKNOWN".to_string()
        };
        Some(DriveInfoModel {
            name: root.to_string(),
            volume_label,
            drive_format,
            total_bytes: total,
            free_bytes: avail,
            is_ready: true,
        })
    }
}

#[cfg(not(windows))]
mod drives_unix {
    use std::ffi::CString;
    use std::path::Path;

    use crate::models::DriveInfoModel;

    pub fn list_drives() -> Vec<DriveInfoModel> {
        let mut out = Vec::new();
        if let Some(root) = drive_info_for_path(Path::new("/")) {
            out.push(root);
        }
        out
    }

    pub fn drive_info_for_path(path: &Path) -> Option<DriveInfoModel> {
        let mut probe = path;
        while !probe.exists() {
            probe = probe.parent()?;
        }
        let c_path = CString::new(probe.to_string_lossy().as_bytes()).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
            return None;
        }
        let block = stat.f_frsize as u64;
        let total = (stat.f_blocks as u64).saturating_mul(block);
        let free = (stat.f_bavail as u64).saturating_mul(block);
        Some(DriveInfoModel {
            name: "/".to_string(),
            volume_label: "Root".to_string(),
            drive_format: "POSIX".to_string(),
            total_bytes: total,
            free_bytes: free,
            is_ready: true,
        })
    }
}
