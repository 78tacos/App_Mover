use std::path::{Component, Path, PathBuf};

const SIZE_SUFFIXES: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB"];

pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < SIZE_SUFFIXES.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{value:.0} {}", SIZE_SUFFIXES[idx])
    } else {
        let formatted = format!("{value:.2}");
        let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
        format!("{trimmed} {}", SIZE_SUFFIXES[idx])
    }
}

pub fn format_bytes_signed(bytes: i128) -> String {
    if bytes < 0 {
        format!("-{}", format_bytes(bytes.unsigned_abs() as u64))
    } else {
        format_bytes(bytes as u64)
    }
}

pub fn strip_extended_prefix(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return rest;
    }
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        return rest;
    }
    path
}

/// Normalizes a path lexically (making it absolute if relative, collapsing `.` and `..`,
/// trimming trailing separators except drive/fs roots).
pub fn normalize_path(path: &str) -> String {
    let trimmed = strip_extended_prefix(path.trim().trim_matches('"'));
    if trimmed.is_empty() {
        return String::new();
    }

    // Preserve Windows drive root style when running on Unix tests too
    if is_windows_drive_root(trimmed) {
        return format!("{}:\\", trimmed.chars().next().unwrap().to_ascii_uppercase());
    }

    let p = Path::new(trimmed);
    let is_win_abs = {
        let b = trimmed.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    };
    let s = if is_win_abs {
        let drive = format!("{}:\\", (trimmed.as_bytes()[0] as char).to_ascii_uppercase());
        let mut parts: Vec<&str> = Vec::new();
        for seg in trimmed[3..].split(['\\', '/']) {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            drive
        } else {
            format!("{drive}{}", parts.join("\\"))
        }
    } else {
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir().unwrap_or_default().join(p)
        };
        let cleaned = lexical_clean(&abs);
        strip_extended_prefix(&cleaned.to_string_lossy()).to_string()
    };

    if let Some(root) = path_root(&s)
        && s.eq_ignore_ascii_case(&root)
    {
        return root;
    }

    s.trim_end_matches(['\\', '/']).to_string()
}

pub fn is_windows_drive_root(s: &str) -> bool {
    let bytes = s.as_bytes();
    (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

pub fn path_root(path: &str) -> Option<String> {
    let p = strip_extended_prefix(path.trim().trim_matches('"'));
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()));
    }
    if p.starts_with('/') {
        return Some("/".to_string());
    }
    None
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn paths_equal(a: &str, b: &str) -> bool {
    if a.trim().is_empty() || b.trim().is_empty() {
        return false;
    }
    let na = normalize_path(a);
    let nb = normalize_path(b);
    #[cfg(windows)]
    {
        na.eq_ignore_ascii_case(&nb)
    }
    #[cfg(not(windows))]
    {
        na.eq_ignore_ascii_case(&nb)
    }
}

pub fn is_sub_path_of(candidate_child: &str, parent_path: &str) -> bool {
    let child = normalize_path(candidate_child);
    let parent = normalize_path(parent_path);
    if child.is_empty() || parent.is_empty() || child.eq_ignore_ascii_case(&parent) {
        return false;
    }
    let sep = if parent.contains('\\') || !parent.contains('/') {
        '\\'
    } else {
        '/'
    };
    let prefix = if parent.ends_with(['\\', '/']) {
        parent
    } else {
        format!("{parent}{sep}")
    };
    let child_cmp = child.to_ascii_lowercase().replace('/', "\\");
    let prefix_cmp = prefix.to_ascii_lowercase().replace('/', "\\");
    child_cmp.starts_with(&prefix_cmp)
}

pub fn file_name_of(path: &str) -> String {
    let norm = normalize_path(path);
    let trimmed = norm.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

pub fn parent_of(path: &str) -> Option<String> {
    let norm = normalize_path(path);
    if let Some(root) = path_root(&norm)
        && norm.eq_ignore_ascii_case(&root)
    {
        return None;
    }
    let trimmed = norm.trim_end_matches(['\\', '/']);
    let pos = trimmed.rfind(['\\', '/'])?;
    if pos == 0 {
        return Some("/".to_string());
    }
    let head = &trimmed[..pos];
    if is_windows_drive_root(head) {
        Some(format!("{}\\", head.trim_end_matches(['\\', '/'])))
    } else {
        Some(head.to_string())
    }
}

pub fn relative_path_str(root: &Path, full: &Path) -> String {
    full.strip_prefix(root)
        .unwrap_or(full)
        .to_string_lossy()
        .into_owned()
}

pub fn render_bar(percent: f64, width: usize) -> String {
    let filled = ((percent.clamp(0.0, 100.0) / 100.0) * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "#".repeat(filled), "-".repeat(empty))
}

pub fn truncate(text: &str, max_len: usize) -> String {
    if text.chars().count() <= max_len || max_len <= 3 {
        return text.to_string();
    }
    let prefix: String = text.chars().take(max_len - 3).collect();
    format!("{prefix}...")
}

pub fn format_thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}
