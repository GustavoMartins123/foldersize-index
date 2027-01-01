use std::collections::HashSet;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
};

use crate::{normalize_volume_root, wide_cstr_to_string};

const DRIVE_FIXED: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredVolume {
    pub root_path: String,
    pub fs_name: String,
    pub volume_serial: u64,
    pub is_ntfs: bool,
}

pub fn discover_fixed_volumes(filter: Option<&[String]>) -> Vec<DiscoveredVolume> {
    let allowed: Option<HashSet<String>> = filter.map(|list| {
        let mut set = HashSet::with_capacity(list.len());
        for raw in list {
            if let Some(norm) = normalize_volume_root(raw) {
                set.insert(norm);
            } else {
                fsi_core::log_warn!(
                    "fsi-ntfs::volume",
                    "ignoring unrecognized volume filter entry '{raw}'"
                );
            }
        }
        set
    });

    let drive_buf = match query_logical_drive_strings() {
        Some(buf) => buf,
        None => return Vec::new(),
    };

    let mut volumes = Vec::new();
    let mut pos = 0usize;
    while pos < drive_buf.len() {
        let Some(rel_nul) = drive_buf[pos..].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_nul == 0 {
            break;
        }

        let entry_with_nul = &drive_buf[pos..=pos + rel_nul];
        pos += rel_nul + 1;

        let drive_type = unsafe { GetDriveTypeW(entry_with_nul.as_ptr()) };
        if drive_type != DRIVE_FIXED {
            continue;
        }

        let raw_root = wide_cstr_to_string(entry_with_nul);
        let Some(root_path) = normalize_volume_root(&raw_root) else {
            fsi_core::log_warn!(
                "fsi-ntfs::volume",
                "skipping fixed drive with unexpected root path '{raw_root}'"
            );
            continue;
        };

        if let Some(ref allowed_set) = allowed {
            if !allowed_set.contains(&root_path) {
                continue;
            }
        }

        let mut serial_u32 = 0u32;
        let mut fs_buf = [0u16; 261];
        let ok = unsafe {
            GetVolumeInformationW(
                entry_with_nul.as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut serial_u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };

        if ok == 0 {
            let code = unsafe { GetLastError() };
            fsi_core::log_warn!(
                "fsi-ntfs::volume",
                "GetVolumeInformationW failed for {root_path} (win32={code}); skipping volume"
            );
            continue;
        }

        let fs_name = wide_cstr_to_string(&fs_buf);
        let is_ntfs = fs_name.eq_ignore_ascii_case("NTFS");
        volumes.push(DiscoveredVolume {
            root_path,
            fs_name,
            volume_serial: serial_u32 as u64,
            is_ntfs,
        });
    }

    volumes
}

fn query_logical_drive_strings() -> Option<Vec<u16>> {
    let mut needed = unsafe { GetLogicalDriveStringsW(0, std::ptr::null_mut()) };
    if needed == 0 {
        let code = unsafe { GetLastError() };
        fsi_core::log_warn!(
            "fsi-ntfs::volume",
            "GetLogicalDriveStringsW size query failed (win32={code})"
        );
        return None;
    }

    loop {
        let mut buf = vec![0u16; needed as usize + 1];
        let written = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
        if written == 0 {
            let code = unsafe { GetLastError() };
            fsi_core::log_warn!(
                "fsi-ntfs::volume",
                "GetLogicalDriveStringsW failed (win32={code})"
            );
            return None;
        }
        if (written as usize) >= buf.len() {
            needed = written;
            continue;
        }
        buf.truncate(written as usize + 1);
        return Some(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_at_least_c_drive_on_windows() {
        let all = discover_fixed_volumes(None);
        assert!(
            all.iter().any(|v| v.root_path == "C:"),
            "expected fixed volume C: in discovered list: {all:?}"
        );
    }

    #[test]
    fn filters_drive_roots_case_insensitively() {
        for variant in ["c", "C", "c:", "C:", r"c:\", r"C:\", r"\\?\c:\"] {
            let filter = vec![variant.to_string()];
            let found = discover_fixed_volumes(Some(&filter));
            assert_eq!(
                found.len(),
                1,
                "expected exactly C: for filter '{variant}', got {found:?}"
            );
            assert_eq!(found[0].root_path, "C:");
            assert!(!found[0].fs_name.is_empty());
        }
    }

    #[test]
    fn empty_filter_returns_empty_list() {
        let found = discover_fixed_volumes(Some(&[]));
        assert!(found.is_empty());
    }
}
