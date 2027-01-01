use std::fmt;

pub mod mft_parser;
pub mod mft_scanner;
pub mod usn_watcher;
pub mod volume;
pub mod walk_scanner;

#[derive(Debug)]
pub enum NtfsError {
    AccessDenied(String),
    NotNtfs(String),
    JournalReset { volume: String, reason: String },
    Win32 { op: &'static str, code: u32 },
    CorruptMft(String),
    Io(std::io::Error),
    Callback(String),
}

impl fmt::Display for NtfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied(msg) => write!(f, "access denied: {msg}"),
            Self::NotNtfs(msg) => write!(f, "volume is not NTFS: {msg}"),
            Self::JournalReset { volume, reason } => {
                if volume.is_empty() {
                    write!(f, "USN journal reset: {reason}")
                } else {
                    write!(f, "USN journal reset on {volume}: {reason}")
                }
            }
            Self::Win32 { op, code } => write!(f, "Win32 call {op} failed with error {code}"),
            Self::CorruptMft(msg) => write!(f, "corrupt NTFS MFT structure: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Callback(msg) => write!(f, "scan sink callback error: {msg}"),
        }
    }
}

impl std::error::Error for NtfsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for NtfsError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn wide_cstr_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

pub(crate) fn normalize_volume_root(raw: &str) -> Option<String> {
    let s = raw.trim();
    let s = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix(r"\\.\"))
        .unwrap_or(s);
    let s = s.trim_end_matches(['\\', '/']);
    let bytes = s.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return Some(format!("{drive}:"));
    }
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return Some(format!("{drive}:"));
    }
    None
}

pub(crate) fn volume_device_path(root_path: &str) -> Result<(String, String), NtfsError> {
    let normalized = normalize_volume_root(root_path).ok_or_else(|| {
        NtfsError::NotNtfs(format!("invalid Windows volume root path: '{root_path}'"))
    })?;
    let device_path = format!(r"\\.\{normalized}");
    Ok((normalized, device_path))
}
