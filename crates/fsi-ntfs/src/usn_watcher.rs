use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fsi_core::memory::{adaptive_stream_buffer_bytes, query_process_memory};
use fsi_core::path::extract_extension;
use fsi_core::types::{FsChange, NTFS_ROOT_FRN, UsnBatch, normalize_frn};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_JOURNAL_DELETE_IN_PROGRESS, ERROR_JOURNAL_ENTRY_DELETED, ERROR_JOURNAL_NOT_ACTIVE,
    ERROR_NOT_SUPPORTED, GetLastError, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    CREATE_USN_JOURNAL_DATA, FSCTL_CREATE_USN_JOURNAL, FSCTL_QUERY_USN_JOURNAL,
    FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, READ_USN_JOURNAL_DATA_V1,
    USN_JOURNAL_DATA_V0, USN_REASON_CLOSE, USN_REASON_DATA_EXTEND, USN_REASON_DATA_OVERWRITE,
    USN_REASON_DATA_TRUNCATION, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
    USN_REASON_HARD_LINK_CHANGE, USN_REASON_RENAME_NEW_NAME, USN_REASON_REPARSE_POINT_CHANGE,
};

use crate::NtfsError;
use crate::mft_scanner::query_file_size_by_frn;

pub const WATCHED_USN_REASON_MASK: u32 = USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_NEW_NAME
    | USN_REASON_REPARSE_POINT_CHANGE
    | USN_REASON_HARD_LINK_CHANGE
    | USN_REASON_CLOSE;

const RELEVANT_MUTATION_MASK: u32 = USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_NEW_NAME
    | USN_REASON_REPARSE_POINT_CHANGE
    | USN_REASON_HARD_LINK_CHANGE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsnJournalState {
    pub journal_id: u64,
    pub next_usn: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsnRecord {
    pub frn: u64,
    pub parent_frn: u64,
    pub usn: i64,
    pub reason: u32,
    pub file_attributes: u32,
    pub file_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CoalescedUsnEvent {
    last_is_dir: bool,
    deleted_as_dir: Option<bool>,
}

pub fn query_or_create_usn_journal(volume_handle: HANDLE) -> Result<UsnJournalState, NtfsError> {
    match query_usn_journal_raw(volume_handle) {
        Ok(data) => Ok(UsnJournalState {
            journal_id: data.UsnJournalID,
            next_usn: data.NextUsn,
        }),
        Err(QueryUsnFailure::NotActive) => {
            create_usn_journal(volume_handle)?;
            let data = query_usn_journal_raw(volume_handle).map_err(query_failure_to_error)?;
            Ok(UsnJournalState {
                journal_id: data.UsnJournalID,
                next_usn: data.NextUsn,
            })
        }
        Err(other) => Err(query_failure_to_error(other)),
    }
}

pub fn poll_usn_batch(
    volume_handle: HANDLE,
    state: &mut UsnJournalState,
    record_size: usize,
    bytes_per_sector: usize,
    batch_window: Duration,
    stop_flag: &AtomicBool,
) -> Result<UsnBatch, NtfsError> {
    let deadline = Instant::now() + batch_window;
    let mut coalesced: HashMap<u64, CoalescedUsnEvent> = HashMap::new();
    let mut read_buf: Vec<u8> = Vec::new();
    let mut use_v0_fallback = false;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        let journal_info = query_usn_journal_raw(volume_handle).map_err(|err| match err {
            QueryUsnFailure::NotActive => NtfsError::JournalReset {
                volume: String::new(),
                reason: "USN journal is not active".to_string(),
            },
            other => query_failure_to_error(other),
        })?;

        if journal_info.UsnJournalID != state.journal_id {
            return Err(NtfsError::JournalReset {
                volume: String::new(),
                reason: format!(
                    "USN journal_id changed from {} to {}",
                    state.journal_id, journal_info.UsnJournalID
                ),
            });
        }
        if state.next_usn < journal_info.FirstUsn {
            return Err(NtfsError::JournalReset {
                volume: String::new(),
                reason: format!(
                    "tracked next_usn {} predates journal FirstUsn {}",
                    state.next_usn, journal_info.FirstUsn
                ),
            });
        }

        if state.next_usn < journal_info.NextUsn {
            let backlog_u64 = u64::try_from(journal_info.NextUsn - state.next_usn).unwrap_or(0);
            let mem = query_process_memory();
            let max_chunk = adaptive_stream_buffer_bytes(&mem, 4096);
            let desired_buf = backlog_u64
                .saturating_add(4096)
                .min(max_chunk as u64)
                .max(4096) as usize;
            if read_buf.len() < desired_buf {
                read_buf.resize(desired_buf, 0);
            }

            while state.next_usn < journal_info.NextUsn && !stop_flag.load(Ordering::Relaxed) {
                let prev_usn = state.next_usn;
                let bytes_read = read_usn_chunk(
                    volume_handle,
                    state,
                    &mut read_buf,
                    &mut use_v0_fallback,
                )?;
                if bytes_read < 8 {
                    break;
                }
                let (next_usn, records) = parse_usn_buffer(&read_buf[..bytes_read]);
                state.next_usn = next_usn;
                coalesce_usn_records(&records, &mut coalesced);

                if next_usn <= prev_usn || bytes_read == 8 {
                    break;
                }
            }
        }

        let now = Instant::now();
        if now >= deadline || batch_window.is_zero() || stop_flag.load(Ordering::Relaxed) {
            break;
        }

        let remaining = deadline.saturating_duration_since(now);
        let sleep_slice = (batch_window / 8)
            .max(Duration::from_millis(1))
            .min(remaining);
        std::thread::sleep(sleep_slice);
    }

    if coalesced.is_empty() {
        return Ok(UsnBatch {
            journal_id: state.journal_id,
            next_usn: state.next_usn,
            changes: Vec::new(),
        });
    }

    let mut changes = Vec::with_capacity(coalesced.len());
    for (frn, ev) in coalesced {
        match query_file_size_by_frn(volume_handle, frn, record_size, bytes_per_sector) {
            Ok(Some((size, is_dir, is_reparse, links))) => {
                if links.is_empty() {
                    if let Some(was_dir) = ev.deleted_as_dir {
                        push_delete(&mut changes, frn, was_dir);
                    }
                    continue;
                }

                if let Some(was_dir) = ev.deleted_as_dir {
                    if was_dir != is_dir {
                        push_delete(&mut changes, frn, was_dir);
                    }
                }

                if is_dir {
                    let (parent_frn, name) = links.into_iter().next().unwrap();
                    changes.push(FsChange::UpsertDir {
                        frn,
                        parent_frn,
                        name,
                        is_reparse,
                    });
                } else {
                    let mut iter = links.into_iter();
                    let (parent_frn, name) = iter.next().unwrap();
                    let ext = extract_extension(&name);
                    let extra_parents = iter.map(|(p, _)| p).collect();
                    changes.push(FsChange::UpsertFile {
                        frn,
                        parent_frn,
                        size,
                        ext,
                        extra_parents,
                    });
                }
            }
            Ok(None) => {
                let del_is_dir = ev.deleted_as_dir.unwrap_or(ev.last_is_dir);
                push_delete(&mut changes, frn, del_is_dir);
            }
            Err(err) => {
                fsi_core::log_warn!(
                    "fsi-ntfs::usn",
                    "failed inspecting FRN {frn} during USN batch resolution: {err}"
                );
                if let Some(was_dir) = ev.deleted_as_dir {
                    push_delete(&mut changes, frn, was_dir);
                }
            }
        }
    }

    sort_fs_changes(&mut changes);

    Ok(UsnBatch {
        journal_id: state.journal_id,
        next_usn: state.next_usn,
        changes,
    })
}

fn push_delete(changes: &mut Vec<FsChange>, frn: u64, is_dir: bool) {
    if is_dir {
        changes.push(FsChange::DeleteDir { frn });
    } else {
        changes.push(FsChange::DeleteFile { frn });
    }
}

fn change_order_rank(change: &FsChange) -> u8 {
    match change {
        FsChange::DeleteFile { .. } => 0,
        FsChange::DeleteDir { .. } => 1,
        FsChange::UpsertDir { .. } => 2,
        FsChange::UpsertFile { .. } => 3,
    }
}

fn change_frn(change: &FsChange) -> u64 {
    match change {
        FsChange::DeleteFile { frn }
        | FsChange::DeleteDir { frn }
        | FsChange::UpsertDir { frn, .. }
        | FsChange::UpsertFile { frn, .. } => *frn,
    }
}

fn sort_fs_changes(changes: &mut Vec<FsChange>) {
    changes.sort_by_key(|c| (change_order_rank(c), change_frn(c)));

    let upsert_dir_start = changes.partition_point(|c| change_order_rank(c) < 2);
    let upsert_dir_end = changes.partition_point(|c| change_order_rank(c) <= 2);
    let dir_count = upsert_dir_end - upsert_dir_start;
    if dir_count <= 1 {
        return;
    }

    let mut dirs: Vec<FsChange> = changes.drain(upsert_dir_start..upsert_dir_end).collect();
    let mut index_by_frn: HashMap<u64, usize> = HashMap::with_capacity(dir_count);
    for (idx, item) in dirs.iter().enumerate() {
        if let FsChange::UpsertDir { frn, .. } = item {
            index_by_frn.insert(*frn, idx);
        }
    }

    let mut in_degree = vec![0usize; dir_count];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); dir_count];
    for (idx, item) in dirs.iter().enumerate() {
        if let FsChange::UpsertDir {
            frn, parent_frn, ..
        } = item
        {
            if parent_frn != frn {
                if let Some(&parent_idx) = index_by_frn.get(parent_frn) {
                    in_degree[idx] += 1;
                    children[parent_idx].push(idx);
                }
            }
        }
    }

    let mut ready = std::collections::BinaryHeap::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(std::cmp::Reverse(idx));
        }
    }

    let mut emitted = vec![false; dir_count];
    let mut ordered_indices = Vec::with_capacity(dir_count);
    while let Some(std::cmp::Reverse(idx)) = ready.pop() {
        if emitted[idx] {
            continue;
        }
        emitted[idx] = true;
        ordered_indices.push(idx);
        for &child_idx in &children[idx] {
            in_degree[child_idx] -= 1;
            if in_degree[child_idx] == 0 {
                ready.push(std::cmp::Reverse(child_idx));
            }
        }
    }

    for (idx, &was_emitted) in emitted.iter().enumerate() {
        if !was_emitted {
            ordered_indices.push(idx);
        }
    }

    let mut slots: Vec<Option<FsChange>> = dirs.drain(..).map(Some).collect();
    let ordered_dirs = ordered_indices
        .into_iter()
        .filter_map(|idx| slots[idx].take());
    changes.splice(upsert_dir_start..upsert_dir_start, ordered_dirs);
}

fn coalesce_usn_records(
    records: &[ParsedUsnRecord],
    coalesced: &mut HashMap<u64, CoalescedUsnEvent>,
) {
    for rec in records {
        if rec.frn < 16 && rec.frn != NTFS_ROOT_FRN {
            continue;
        }
        if (rec.reason & RELEVANT_MUTATION_MASK) == 0 {
            continue;
        }

        let is_dir = (rec.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_delete = (rec.reason & USN_REASON_FILE_DELETE) != 0;

        let entry = coalesced.entry(rec.frn).or_insert(CoalescedUsnEvent {
            last_is_dir: is_dir,
            deleted_as_dir: None,
        });

        if is_delete {
            entry.deleted_as_dir = Some(is_dir);
            entry.last_is_dir = is_dir;
        } else {
            entry.last_is_dir = is_dir;
        }
    }
}

pub fn parse_usn_buffer(buf: &[u8]) -> (i64, Vec<ParsedUsnRecord>) {
    if buf.len() < 8 {
        return (0, Vec::new());
    }

    let next_usn = i64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);

    let mut records = Vec::new();
    let mut offset = 8usize;

    while offset + 8 <= buf.len() {
        let record_len = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        if record_len < 8 {
            break;
        }
        let Some(end) = offset.checked_add(record_len) else {
            break;
        };
        if end > buf.len() {
            break;
        }

        let major_version = u16::from_le_bytes([buf[offset + 4], buf[offset + 5]]);
        let rec = &buf[offset..end];

        match major_version {
            2 if rec.len() >= 60 => {
                let raw_frn = u64::from_le_bytes([
                    rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
                ]);
                let raw_parent = u64::from_le_bytes([
                    rec[16], rec[17], rec[18], rec[19], rec[20], rec[21], rec[22], rec[23],
                ]);
                let usn = i64::from_le_bytes([
                    rec[24], rec[25], rec[26], rec[27], rec[28], rec[29], rec[30], rec[31],
                ]);
                let reason = u32::from_le_bytes([rec[40], rec[41], rec[42], rec[43]]);
                let file_attributes = u32::from_le_bytes([rec[52], rec[53], rec[54], rec[55]]);
                let name_len = u16::from_le_bytes([rec[56], rec[57]]) as usize;
                let name_off = u16::from_le_bytes([rec[58], rec[59]]) as usize;
                let file_name = decode_usn_name(rec, name_off, name_len);

                records.push(ParsedUsnRecord {
                    frn: normalize_frn(raw_frn),
                    parent_frn: normalize_frn(raw_parent),
                    usn,
                    reason,
                    file_attributes,
                    file_name,
                });
            }
            3 if rec.len() >= 76 => {
                let raw_frn = u64::from_le_bytes([
                    rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
                ]);
                let raw_parent = u64::from_le_bytes([
                    rec[24], rec[25], rec[26], rec[27], rec[28], rec[29], rec[30], rec[31],
                ]);
                let usn = i64::from_le_bytes([
                    rec[40], rec[41], rec[42], rec[43], rec[44], rec[45], rec[46], rec[47],
                ]);
                let reason = u32::from_le_bytes([rec[56], rec[57], rec[58], rec[59]]);
                let file_attributes = u32::from_le_bytes([rec[68], rec[69], rec[70], rec[71]]);
                let name_len = u16::from_le_bytes([rec[72], rec[73]]) as usize;
                let name_off = u16::from_le_bytes([rec[74], rec[75]]) as usize;
                let file_name = decode_usn_name(rec, name_off, name_len);

                records.push(ParsedUsnRecord {
                    frn: normalize_frn(raw_frn),
                    parent_frn: normalize_frn(raw_parent),
                    usn,
                    reason,
                    file_attributes,
                    file_name,
                });
            }
            _ => {
                fsi_core::log_warn!(
                    "fsi-ntfs::usn",
                    "skipping unsupported USN record major version {major_version} (len={record_len})"
                );
            }
        }

        offset = end;
    }

    (next_usn, records)
}

fn decode_usn_name(rec: &[u8], name_off: usize, name_len: usize) -> String {
    let Some(name_end) = name_off.checked_add(name_len) else {
        return String::new();
    };
    if name_end > rec.len() || name_len == 0 {
        return String::new();
    }
    let units: Vec<u16> = rec[name_off..name_end]
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn read_usn_chunk(
    volume_handle: HANDLE,
    state: &UsnJournalState,
    buf: &mut [u8],
    use_v0_fallback: &mut bool,
) -> Result<usize, NtfsError> {
    let mut bytes_returned = 0u32;

    if !*use_v0_fallback {
        let input_v1 = READ_USN_JOURNAL_DATA_V1 {
            StartUsn: state.next_usn,
            ReasonMask: WATCHED_USN_REASON_MASK,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: state.journal_id,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        let ok = unsafe {
            DeviceIoControl(
                volume_handle,
                FSCTL_READ_USN_JOURNAL,
                (&input_v1 as *const READ_USN_JOURNAL_DATA_V1).cast::<c_void>(),
                size_of::<READ_USN_JOURNAL_DATA_V1>() as u32,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Ok(bytes_returned as usize);
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_INVALID_PARAMETER {
            return Err(map_read_usn_error(code));
        }
        *use_v0_fallback = true;
    }

    let input_v0 = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: state.next_usn,
        ReasonMask: WATCHED_USN_REASON_MASK,
        ReturnOnlyOnClose: 0,
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: state.journal_id,
    };
    let ok = unsafe {
        DeviceIoControl(
            volume_handle,
            FSCTL_READ_USN_JOURNAL,
            (&input_v0 as *const READ_USN_JOURNAL_DATA_V0).cast::<c_void>(),
            size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len().min(u32::MAX as usize) as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(map_read_usn_error(code));
    }
    Ok(bytes_returned as usize)
}

fn map_read_usn_error(code: u32) -> NtfsError {
    match code {
        ERROR_JOURNAL_ENTRY_DELETED => NtfsError::JournalReset {
            volume: String::new(),
            reason: "USN journal entry was deleted (journal wrapped)".to_string(),
        },
        ERROR_JOURNAL_NOT_ACTIVE => NtfsError::JournalReset {
            volume: String::new(),
            reason: "USN journal is no longer active".to_string(),
        },
        ERROR_JOURNAL_DELETE_IN_PROGRESS => NtfsError::JournalReset {
            volume: String::new(),
            reason: "USN journal deletion in progress".to_string(),
        },
        ERROR_ACCESS_DENIED => {
            NtfsError::AccessDenied("FSCTL_READ_USN_JOURNAL access denied".to_string())
        }
        _ => NtfsError::Win32 {
            op: "FSCTL_READ_USN_JOURNAL",
            code,
        },
    }
}

enum QueryUsnFailure {
    NotActive,
    DeleteInProgress,
    NotNtfs(u32),
    AccessDenied,
    Win32(u32),
}

fn query_usn_journal_raw(volume_handle: HANDLE) -> Result<USN_JOURNAL_DATA_V0, QueryUsnFailure> {
    let mut data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            volume_handle,
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            (&mut data as *mut USN_JOURNAL_DATA_V0).cast::<c_void>(),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(data);
    }
    let code = unsafe { GetLastError() };
    Err(match code {
        ERROR_JOURNAL_NOT_ACTIVE => QueryUsnFailure::NotActive,
        ERROR_JOURNAL_DELETE_IN_PROGRESS => QueryUsnFailure::DeleteInProgress,
        ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => QueryUsnFailure::NotNtfs(code),
        ERROR_ACCESS_DENIED => QueryUsnFailure::AccessDenied,
        _ => QueryUsnFailure::Win32(code),
    })
}

fn query_failure_to_error(failure: QueryUsnFailure) -> NtfsError {
    match failure {
        QueryUsnFailure::NotActive => NtfsError::JournalReset {
            volume: String::new(),
            reason: "USN journal is not active".to_string(),
        },
        QueryUsnFailure::DeleteInProgress => NtfsError::JournalReset {
            volume: String::new(),
            reason: "USN journal deletion in progress".to_string(),
        },
        QueryUsnFailure::NotNtfs(code) => {
            NtfsError::NotNtfs(format!("FSCTL_QUERY_USN_JOURNAL unsupported (win32={code})"))
        }
        QueryUsnFailure::AccessDenied => {
            NtfsError::AccessDenied("FSCTL_QUERY_USN_JOURNAL access denied".to_string())
        }
        QueryUsnFailure::Win32(code) => NtfsError::Win32 {
            op: "FSCTL_QUERY_USN_JOURNAL",
            code,
        },
    }
}

fn create_usn_journal(volume_handle: HANDLE) -> Result<(), NtfsError> {
    let input = CREATE_USN_JOURNAL_DATA {
        MaximumSize: 0,
        AllocationDelta: 0,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            volume_handle,
            FSCTL_CREATE_USN_JOURNAL,
            (&input as *const CREATE_USN_JOURNAL_DATA).cast::<c_void>(),
            size_of::<CREATE_USN_JOURNAL_DATA>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            return Err(NtfsError::AccessDenied(
                "FSCTL_CREATE_USN_JOURNAL access denied".to_string(),
            ));
        }
        return Err(NtfsError::Win32 {
            op: "FSCTL_CREATE_USN_JOURNAL",
            code,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    fn push_usn_v2(
        buf: &mut Vec<u8>,
        frn_raw: u64,
        parent_raw: u64,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = units.len() * 2;
        let rec_len = (60 + name_bytes + 7) & !7;
        let start = buf.len();
        buf.resize(start + rec_len, 0);
        buf[start..start + 4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        buf[start + 4..start + 6].copy_from_slice(&2u16.to_le_bytes());
        buf[start + 8..start + 16].copy_from_slice(&frn_raw.to_le_bytes());
        buf[start + 16..start + 24].copy_from_slice(&parent_raw.to_le_bytes());
        buf[start + 24..start + 32].copy_from_slice(&usn.to_le_bytes());
        buf[start + 40..start + 44].copy_from_slice(&reason.to_le_bytes());
        buf[start + 52..start + 56].copy_from_slice(&attrs.to_le_bytes());
        buf[start + 56..start + 58].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        buf[start + 58..start + 60].copy_from_slice(&60u16.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            let p = start + 60 + i * 2;
            buf[p..p + 2].copy_from_slice(&u.to_le_bytes());
        }
    }

    fn push_usn_v3(
        buf: &mut Vec<u8>,
        frn_raw: u64,
        parent_raw: u64,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = units.len() * 2;
        let rec_len = (76 + name_bytes + 7) & !7;
        let start = buf.len();
        buf.resize(start + rec_len, 0);
        buf[start..start + 4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        buf[start + 4..start + 6].copy_from_slice(&3u16.to_le_bytes());
        buf[start + 8..start + 16].copy_from_slice(&frn_raw.to_le_bytes());
        buf[start + 24..start + 32].copy_from_slice(&parent_raw.to_le_bytes());
        buf[start + 40..start + 48].copy_from_slice(&usn.to_le_bytes());
        buf[start + 56..start + 60].copy_from_slice(&reason.to_le_bytes());
        buf[start + 68..start + 72].copy_from_slice(&attrs.to_le_bytes());
        buf[start + 72..start + 74].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        buf[start + 74..start + 76].copy_from_slice(&76u16.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            let p = start + 76 + i * 2;
            buf[p..p + 2].copy_from_slice(&u.to_le_bytes());
        }
    }

    #[test]
    fn parses_v2_and_v3_usn_records_and_coalesces_events() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&4096i64.to_le_bytes());

        push_usn_v2(
            &mut buf,
            (2u64 << 48) | 500,
            (1u64 << 48) | 5,
            1000,
            USN_REASON_FILE_CREATE,
            0x20,
            "data.bin",
        );
        push_usn_v2(
            &mut buf,
            (2u64 << 48) | 500,
            (1u64 << 48) | 5,
            1100,
            USN_REASON_DATA_EXTEND | USN_REASON_CLOSE,
            0x20,
            "data.bin",
        );
        push_usn_v3(
            &mut buf,
            (5u64 << 48) | 600,
            (1u64 << 48) | 5,
            1200,
            USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
            FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
            "old_link",
        );
        push_usn_v3(
            &mut buf,
            (1u64 << 48) | 700,
            (1u64 << 48) | 5,
            1300,
            USN_REASON_CLOSE,
            0x20,
            "metadata_only.txt",
        );

        let (next_usn, records) = parse_usn_buffer(&buf);
        assert_eq!(next_usn, 4096);
        assert_eq!(records.len(), 4);
        assert_eq!(records[0].frn, 500);
        assert_eq!(records[0].file_name, "data.bin");
        assert_eq!(records[2].frn, 600);
        assert_eq!(records[2].file_name, "old_link");

        let mut coalesced = HashMap::new();
        coalesce_usn_records(&records, &mut coalesced);
        assert_eq!(coalesced.len(), 2);
        assert_eq!(coalesced[&500].deleted_as_dir, None);
        assert!(!coalesced[&500].last_is_dir);
        assert_eq!(coalesced[&600].deleted_as_dir, Some(true));
        assert!(coalesced[&600].last_is_dir);
        assert!(!coalesced.contains_key(&700));

        // Verify delete-and-reuse from dir to file preserves deleted_as_dir = Some(true).
        let mut reuse_buf = Vec::new();
        reuse_buf.extend_from_slice(&8192i64.to_le_bytes());
        push_usn_v2(
            &mut reuse_buf,
            (1u64 << 48) | 900,
            5,
            2000,
            USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
            FILE_ATTRIBUTE_DIRECTORY,
            "removed_dir",
        );
        push_usn_v3(
            &mut reuse_buf,
            (2u64 << 48) | 900,
            5,
            2100,
            USN_REASON_FILE_CREATE | USN_REASON_CLOSE,
            0x20,
            "reused_as_file.txt",
        );
        let (_, reuse_records) = parse_usn_buffer(&reuse_buf);
        let mut reuse_map = HashMap::new();
        coalesce_usn_records(&reuse_records, &mut reuse_map);
        assert_eq!(reuse_map[&900].deleted_as_dir, Some(true));
        assert!(!reuse_map[&900].last_is_dir);
    }

    #[test]
    fn orders_batch_changes_deterministically_for_deletes_dirs_and_files() {
        let mut changes = vec![
            FsChange::UpsertFile {
                frn: 900,
                parent_frn: 200,
                size: 128,
                ext: "txt".to_string(),
                extra_parents: Vec::new(),
            },
            FsChange::UpsertDir {
                frn: 200,
                parent_frn: 500,
                name: "child".to_string(),
                is_reparse: false,
            },
            FsChange::DeleteDir { frn: 900 },
            FsChange::UpsertFile {
                frn: 150,
                parent_frn: 500,
                size: 64,
                ext: "bin".to_string(),
                extra_parents: Vec::new(),
            },
            FsChange::DeleteFile { frn: 400 },
            FsChange::UpsertDir {
                frn: 500,
                parent_frn: 5,
                name: "parent".to_string(),
                is_reparse: false,
            },
            FsChange::DeleteFile { frn: 100 },
            FsChange::DeleteDir { frn: 300 },
        ];

        sort_fs_changes(&mut changes);

        assert_eq!(
            changes,
            vec![
                FsChange::DeleteFile { frn: 100 },
                FsChange::DeleteFile { frn: 400 },
                FsChange::DeleteDir { frn: 300 },
                FsChange::DeleteDir { frn: 900 },
                FsChange::UpsertDir {
                    frn: 500,
                    parent_frn: 5,
                    name: "parent".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertDir {
                    frn: 200,
                    parent_frn: 500,
                    name: "child".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertFile {
                    frn: 150,
                    parent_frn: 500,
                    size: 64,
                    ext: "bin".to_string(),
                    extra_parents: Vec::new(),
                },
                FsChange::UpsertFile {
                    frn: 900,
                    parent_frn: 200,
                    size: 128,
                    ext: "txt".to_string(),
                    extra_parents: Vec::new(),
                },
            ]
        );
    }
}
