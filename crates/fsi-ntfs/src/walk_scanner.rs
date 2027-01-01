use std::collections::VecDeque;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use fsi_core::memory::{adaptive_stream_buffer_bytes, query_process_memory};
use fsi_core::path::extract_extension;
use fsi_core::types::{DirRecord, FileRecord, NTFS_ROOT_FRN};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
    ERROR_IO_PENDING, ERROR_NO_MORE_FILES, ERROR_OPERATION_ABORTED, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED,
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FIND_FIRST_EX_LARGE_FETCH, FindClose,
    FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, GetFileAttributesW,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, ReadDirectoryChangesW, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

use crate::NtfsError;
use crate::mft_scanner::ScanSink;

const INITIAL_SYNTHETIC_FRN: u64 = 16;

struct FindHandle(HANDLE);

impl Drop for FindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                FindClose(self.0);
            }
        }
    }
}

struct DirWorkItem {
    parent_frn: u64,
    wide_path: Vec<u16>,
}

struct WorkQueue {
    dirs: VecDeque<DirWorkItem>,
    active_workers: usize,
    aborted: bool,
}

enum WalkEvent {
    Dir(DirRecord),
    File(FileRecord),
}

pub fn scan_directory_walk(root_dir: &Path, sink: &mut dyn ScanSink) -> Result<u64, NtfsError> {
    let root_wide = to_extended_wide_prefix(root_dir)?;
    let probe_wide = ensure_dir_open_wide_null(&root_wide);
    let attrs = unsafe { GetFileAttributesW(probe_wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            return Err(NtfsError::AccessDenied(format!(
                "cannot access root directory '{}'",
                root_dir.display()
            )));
        }
        return Err(NtfsError::Win32 {
            op: "GetFileAttributesW(root)",
            code,
        });
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(NtfsError::Io(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!("walk root '{}' is not a directory", root_dir.display()),
        )));
    }

    sink.on_dir(DirRecord {
        frn: NTFS_ROOT_FRN,
        parent_frn: NTFS_ROOT_FRN,
        name: String::new(),
        is_reparse: (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
    })
    .map_err(NtfsError::Callback)?;

    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Ok(1);
    }

    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let queue_lock = Mutex::new(WorkQueue {
        dirs: VecDeque::from([DirWorkItem {
            parent_frn: NTFS_ROOT_FRN,
            wide_path: root_wide,
        }]),
        active_workers: 0,
        aborted: false,
    });
    let queue_cv = Condvar::new();
    let next_frn = AtomicU64::new(INITIAL_SYNTHETIC_FRN);

    let (tx, rx) = mpsc::sync_channel::<Vec<WalkEvent>>(worker_count.saturating_mul(2).max(2));

    let mut total_entries = 1u64;
    let mut sink_error: Option<NtfsError> = None;

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let worker_tx = tx.clone();
            let q_lock = &queue_lock;
            let q_cv = &queue_cv;
            let frn_counter = &next_frn;

            scope.spawn(move || {
                walk_worker_loop(q_lock, q_cv, frn_counter, worker_tx);
            });
        }
        drop(tx);

        let mut batches = rx.into_iter();
        while let Some(batch) = batches.next() {
            for event in batch {
                let res = match event {
                    WalkEvent::Dir(rec) => sink.on_dir(rec),
                    WalkEvent::File(rec) => sink.on_file(rec),
                };
                if let Err(msg) = res {
                    sink_error = Some(NtfsError::Callback(msg));
                    let mut q = queue_lock.lock().unwrap_or_else(|e| e.into_inner());
                    q.aborted = true;
                    queue_cv.notify_all();
                    break;
                }
                total_entries += 1;
            }
            if sink_error.is_some() {
                break;
            }
        }
        drop(batches);
    });

    if let Some(err) = sink_error {
        return Err(err);
    }

    Ok(total_entries)
}

fn walk_worker_loop(
    queue_lock: &Mutex<WorkQueue>,
    queue_cv: &Condvar,
    next_frn: &AtomicU64,
    tx: mpsc::SyncSender<Vec<WalkEvent>>,
) {
    let mut pattern: Vec<u16> = Vec::new();

    loop {
        let work = {
            let mut q = queue_lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if q.aborted {
                    return;
                }
                if let Some(item) = q.dirs.pop_front() {
                    q.active_workers += 1;
                    break item;
                }
                if q.active_workers == 0 {
                    queue_cv.notify_all();
                    return;
                }
                q = queue_cv.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };

        let mut local_events = Vec::new();
        let mut child_dirs = Vec::new();
        enumerate_single_directory(
            &work,
            &mut pattern,
            next_frn,
            &mut local_events,
            &mut child_dirs,
        );

        let send_failed = if local_events.is_empty() {
            false
        } else {
            tx.send(local_events).is_err()
        };

        {
            let mut q = queue_lock.lock().unwrap_or_else(|e| e.into_inner());
            if send_failed {
                q.aborted = true;
            } else if !q.aborted {
                for child in child_dirs {
                    q.dirs.push_back(child);
                }
            }
            q.active_workers -= 1;
            if !q.dirs.is_empty() || q.active_workers == 0 || q.aborted {
                queue_cv.notify_all();
            }
        }

        if send_failed {
            return;
        }
    }
}

fn enumerate_single_directory(
    item: &DirWorkItem,
    pattern: &mut Vec<u16>,
    next_frn: &AtomicU64,
    local_events: &mut Vec<WalkEvent>,
    child_dirs: &mut Vec<DirWorkItem>,
) {
    pattern.clear();
    pattern.extend_from_slice(&item.wide_path);
    pattern.push(b'\\' as u16);
    pattern.push(b'*' as u16);
    pattern.push(0);

    let mut find_data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FindExInfoBasic,
            (&mut find_data as *mut WIN32_FIND_DATAW).cast::<c_void>(),
            FindExSearchNameMatch,
            ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let code = unsafe { GetLastError() };
        if code != ERROR_FILE_NOT_FOUND && code != ERROR_NO_MORE_FILES {
            let dir_display = String::from_utf16_lossy(&item.wide_path);
            fsi_core::log_warn!(
                "fsi-ntfs::walk",
                "FindFirstFileExW failed for '{dir_display}' (win32={code}); skipping folder"
            );
        }
        return;
    }
    let _guard = FindHandle(handle);

    loop {
        let name_len = find_data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(find_data.cFileName.len());
        let name_u16 = &find_data.cFileName[..name_len];

        let is_dot = name_len == 1 && name_u16[0] == b'.' as u16;
        let is_dotdot = name_len == 2 && name_u16[0] == b'.' as u16 && name_u16[1] == b'.' as u16;

        if !is_dot && !is_dotdot && name_len > 0 {
            let attrs = find_data.dwFileAttributes;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            let frn = next_frn.fetch_add(1, Ordering::Relaxed);
            let name = String::from_utf16_lossy(name_u16);

            if is_dir {
                local_events.push(WalkEvent::Dir(DirRecord {
                    frn,
                    parent_frn: item.parent_frn,
                    name,
                    is_reparse,
                }));

                if !is_reparse {
                    let mut child_wide = Vec::with_capacity(item.wide_path.len() + 1 + name_len);
                    child_wide.extend_from_slice(&item.wide_path);
                    child_wide.push(b'\\' as u16);
                    child_wide.extend_from_slice(name_u16);
                    child_dirs.push(DirWorkItem {
                        parent_frn: frn,
                        wide_path: child_wide,
                    });
                }
            } else {
                let size = ((find_data.nFileSizeHigh as u64) << 32) | (find_data.nFileSizeLow as u64);
                let ext = extract_extension(&name);
                local_events.push(WalkEvent::File(FileRecord {
                    frn,
                    parent_frn: item.parent_frn,
                    size,
                    ext,
                }));
            }
        }

        let next_ok = unsafe { FindNextFileW(handle, &mut find_data) };
        if next_ok == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_NO_MORE_FILES {
                let dir_display = String::from_utf16_lossy(&item.wide_path);
                fsi_core::log_warn!(
                    "fsi-ntfs::walk",
                    "FindNextFileW stopped early for '{dir_display}' (win32={code})"
                );
            }
            break;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryChangeAction {
    Added,
    Removed,
    Modified,
    RenamedOld,
    RenamedNew,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryChangeEvent {
    pub action: DirectoryChangeAction,
    pub relative_path: String,
}

pub struct DirectoryChangeWatcher {
    dir_handle: HANDLE,
    event_handle: HANDLE,
    buffer: Vec<u8>,
}

unsafe impl Send for DirectoryChangeWatcher {}

impl DirectoryChangeWatcher {
    pub fn open(root_dir: &Path) -> Result<Self, NtfsError> {
        let root_wide = to_extended_wide_prefix(root_dir)?;
        let open_wide = ensure_dir_open_wide_null(&root_wide);

        let dir_handle = unsafe {
            CreateFileW(
                open_wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if dir_handle == INVALID_HANDLE_VALUE || dir_handle.is_null() {
            let code = unsafe { GetLastError() };
            if code == ERROR_ACCESS_DENIED {
                return Err(NtfsError::AccessDenied(format!(
                    "cannot watch directory '{}'",
                    root_dir.display()
                )));
            }
            return Err(NtfsError::Win32 {
                op: "CreateFileW(watch_dir)",
                code,
            });
        }

        let event_handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event_handle.is_null() {
            let code = unsafe { GetLastError() };
            unsafe {
                CloseHandle(dir_handle);
            }
            return Err(NtfsError::Win32 {
                op: "CreateEventW",
                code,
            });
        }

        let mem = query_process_memory();
        let buf_len = adaptive_stream_buffer_bytes(&mem, 4096);
        Ok(Self {
            dir_handle,
            event_handle,
            buffer: vec![0u8; buf_len],
        })
    }

    pub fn poll_changes(
        &mut self,
        wait_window: Duration,
        stop_flag: &AtomicBool,
    ) -> Result<Vec<DirectoryChangeEvent>, NtfsError> {
        if stop_flag.load(Ordering::Relaxed) {
            return Ok(Vec::new());
        }

        unsafe {
            ResetEvent(self.event_handle);
        }

        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = self.event_handle;

        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_SIZE
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_ATTRIBUTES;

        let mut active_len = self.buffer.len().min(u32::MAX as usize);
        loop {
            let ok = unsafe {
                ReadDirectoryChangesW(
                    self.dir_handle,
                    self.buffer.as_mut_ptr().cast::<c_void>(),
                    active_len as u32,
                    1,
                    filter,
                    ptr::null_mut(),
                    &mut overlapped,
                    None,
                )
            };
            if ok != 0 {
                break;
            }
            let code = unsafe { GetLastError() };
            if code == ERROR_IO_PENDING {
                break;
            }
            if code == ERROR_INVALID_PARAMETER && active_len >= 8192 {
                active_len = ((active_len / 2) & !4095).max(4096);
                self.buffer.truncate(active_len);
                continue;
            }
            return Err(NtfsError::Win32 {
                op: "ReadDirectoryChangesW",
                code,
            });
        }

        let deadline = Instant::now() + wait_window;
        let completed = loop {
            if stop_flag.load(Ordering::Relaxed) {
                break false;
            }
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            let slice_ms = if wait_window.is_zero() {
                0u32
            } else {
                let slice = (wait_window / 8)
                    .max(Duration::from_millis(1))
                    .min(remaining);
                slice.as_millis().min(u32::MAX as u128) as u32
            };

            let wait = unsafe { WaitForSingleObject(self.event_handle, slice_ms) };
            if wait == WAIT_OBJECT_0 {
                break true;
            }
            if wait != WAIT_TIMEOUT {
                let wait_err = unsafe { GetLastError() };
                let _ = unsafe { CancelIoEx(self.dir_handle, &overlapped) };
                let mut ignored = 0u32;
                let _ = unsafe {
                    GetOverlappedResult(self.dir_handle, &overlapped, &mut ignored, 1)
                };
                return Err(NtfsError::Win32 {
                    op: "WaitForSingleObject",
                    code: wait_err,
                });
            }
            if Instant::now() >= deadline {
                break false;
            }
        };

        if !completed {
            unsafe {
                CancelIoEx(self.dir_handle, &overlapped);
            }
        }

        let mut bytes_transferred = 0u32;
        let res = unsafe {
            GetOverlappedResult(self.dir_handle, &overlapped, &mut bytes_transferred, 1)
        };
        if res == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_OPERATION_ABORTED {
                return Ok(Vec::new());
            }
            return Err(NtfsError::Win32 {
                op: "GetOverlappedResult(ReadDirectoryChangesW)",
                code,
            });
        }

        if bytes_transferred == 0 {
            return Ok(Vec::new());
        }

        Ok(parse_file_notify_buffer(
            &self.buffer[..bytes_transferred as usize],
        ))
    }
}

impl Drop for DirectoryChangeWatcher {
    fn drop(&mut self) {
        if !self.event_handle.is_null() {
            unsafe {
                CloseHandle(self.event_handle);
            }
        }
        if !self.dir_handle.is_null() && self.dir_handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.dir_handle);
            }
        }
    }
}

pub(crate) fn parse_file_notify_buffer(buf: &[u8]) -> Vec<DirectoryChangeEvent> {
    let mut events = Vec::new();
    let mut offset = 0usize;

    while offset + 12 <= buf.len() {
        let next_offset = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let action_raw = u32::from_le_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]);
        let name_bytes = u32::from_le_bytes([
            buf[offset + 8],
            buf[offset + 9],
            buf[offset + 10],
            buf[offset + 11],
        ]) as usize;

        let name_start = offset + 12;
        if let Some(name_end) = name_start.checked_add(name_bytes) {
            if name_end <= buf.len() {
                let units: Vec<u16> = buf[name_start..name_end]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let relative_path = String::from_utf16_lossy(&units);
                let action = match action_raw {
                    FILE_ACTION_ADDED => Some(DirectoryChangeAction::Added),
                    FILE_ACTION_REMOVED => Some(DirectoryChangeAction::Removed),
                    FILE_ACTION_MODIFIED => Some(DirectoryChangeAction::Modified),
                    FILE_ACTION_RENAMED_OLD_NAME => Some(DirectoryChangeAction::RenamedOld),
                    FILE_ACTION_RENAMED_NEW_NAME => Some(DirectoryChangeAction::RenamedNew),
                    _ => None,
                };
                if let Some(act) = action {
                    events.push(DirectoryChangeEvent {
                        action: act,
                        relative_path,
                    });
                }
            }
        }

        if next_offset == 0 {
            break;
        }
        let Some(next_pos) = offset.checked_add(next_offset) else {
            break;
        };
        if next_pos <= offset || next_pos > buf.len() {
            break;
        }
        offset = next_pos;
    }

    events
}

pub(crate) fn to_extended_wide_prefix(path: &Path) -> Result<Vec<u16>, NtfsError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let mut raw: Vec<u16> = normalized
        .as_os_str()
        .encode_wide()
        .map(|ch| if ch == b'/' as u16 { b'\\' as u16 } else { ch })
        .collect();

    while raw.last() == Some(&(b'\\' as u16)) {
        raw.pop();
    }

    let backslash = b'\\' as u16;
    let question = b'?' as u16;

    let mut out = if raw.len() >= 4
        && raw[0] == backslash
        && raw[1] == backslash
        && raw[2] == question
        && raw[3] == backslash
    {
        raw
    } else if raw.len() >= 2 && raw[0] == backslash && raw[1] == backslash {
        let mut unc = Vec::with_capacity(raw.len() + 6);
        unc.extend_from_slice(&[
            backslash,
            backslash,
            question,
            backslash,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            backslash,
        ]);
        unc.extend_from_slice(&raw[2..]);
        unc
    } else {
        let mut pref = Vec::with_capacity(raw.len() + 4);
        pref.extend_from_slice(&[backslash, backslash, question, backslash]);
        pref.extend_from_slice(&raw);
        pref
    };

    while out.last() == Some(&backslash) {
        out.pop();
    }
    Ok(out)
}

fn ensure_dir_open_wide_null(prefix: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(prefix.len() + 2);
    out.extend_from_slice(prefix);
    if out.last() == Some(&(b':' as u16)) {
        out.push(b'\\' as u16);
    }
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::fs;

    use crate::mft_scanner::ScanSink;
    use fsi_core::types::ExtraLinkRecord;

    #[derive(Default)]
    struct TestSink {
        dirs: Vec<DirRecord>,
        files: Vec<FileRecord>,
        extra_links: Vec<ExtraLinkRecord>,
    }

    impl ScanSink for TestSink {
        fn on_dir(&mut self, rec: DirRecord) -> Result<(), String> {
            self.dirs.push(rec);
            Ok(())
        }

        fn on_file(&mut self, rec: FileRecord) -> Result<(), String> {
            self.files.push(rec);
            Ok(())
        }

        fn on_extra_link(&mut self, rec: ExtraLinkRecord) -> Result<(), String> {
            self.extra_links.push(rec);
            Ok(())
        }
    }

    #[test]
    fn scans_nested_directory_tree_with_exact_records_and_byte_totals() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        fs::create_dir_all(root.join("alpha").join("nested").join("deep")).unwrap();
        fs::create_dir_all(root.join("beta")).unwrap();
        fs::create_dir_all(root.join("empty_dir")).unwrap();

        fs::write(root.join("root.txt"), vec![b'r'; 100]).unwrap();
        fs::write(root.join("alpha").join("a.bin"), vec![b'a'; 1234]).unwrap();
        fs::write(root.join("alpha").join("nested").join("empty.dat"), &[]).unwrap();
        fs::write(
            root.join("alpha").join("nested").join("deep").join("payload.TAR.GZ"),
            vec![b'z'; 65_537],
        )
        .unwrap();
        fs::write(root.join("beta").join("README"), vec![b'b'; 512]).unwrap();

        let mut sink = TestSink::default();
        let scanned = scan_directory_walk(root, &mut sink).unwrap();

        assert_eq!(sink.dirs.len(), 6);
        assert_eq!(sink.files.len(), 5);
        assert_eq!(sink.extra_links.len(), 0);
        assert_eq!(scanned, 11);

        assert_eq!(sink.dirs[0].frn, NTFS_ROOT_FRN);
        assert_eq!(sink.dirs[0].parent_frn, NTFS_ROOT_FRN);

        let mut seen_frns = HashSet::new();
        let mut dir_by_frn: HashMap<u64, &DirRecord> = HashMap::new();
        for d in &sink.dirs {
            assert!(seen_frns.insert(d.frn), "duplicate dir FRN {}", d.frn);
            if d.frn != NTFS_ROOT_FRN {
                assert!(d.frn > NTFS_ROOT_FRN);
                assert!(
                    dir_by_frn.contains_key(&d.parent_frn),
                    "parent dir {} must be emitted before child {}",
                    d.parent_frn,
                    d.name
                );
            }
            dir_by_frn.insert(d.frn, d);
        }

        let mut total_bytes = 0u64;
        let mut exts = HashSet::new();
        for f in &sink.files {
            assert!(seen_frns.insert(f.frn), "duplicate file FRN {}", f.frn);
            assert!(f.frn > NTFS_ROOT_FRN);
            assert!(dir_by_frn.contains_key(&f.parent_frn));
            total_bytes += f.size;
            exts.insert(f.ext.clone());
        }

        assert_eq!(total_bytes, 100 + 1234 + 0 + 65_537 + 512);
        assert!(exts.contains("txt"));
        assert!(exts.contains("bin"));
        assert!(exts.contains("dat"));
        assert!(exts.contains("gz"));
        assert!(exts.contains(""));
    }

    #[test]
    fn formats_extended_length_paths_without_max_path_cap() {
        let drive_root = to_extended_wide_prefix(Path::new(r"C:\")).unwrap();
        assert_eq!(String::from_utf16_lossy(&drive_root), r"\\?\C:");
        let open_root = ensure_dir_open_wide_null(&drive_root);
        assert_eq!(
            String::from_utf16_lossy(&open_root[..open_root.len() - 1]),
            r"\\?\C:\"
        );

        let deep_seg = "a".repeat(200);
        let deep_str = format!(r"C:\{deep_seg}\{deep_seg}\leaf");
        let deep = to_extended_wide_prefix(Path::new(&deep_str)).unwrap();
        let decoded = String::from_utf16_lossy(&deep);
        assert!(decoded.starts_with(r"\\?\C:\"));
        assert!(decoded.len() > 400);

        let unc = to_extended_wide_prefix(Path::new(r"\\server\share\dir\")).unwrap();
        assert_eq!(String::from_utf16_lossy(&unc), r"\\?\UNC\server\share\dir");
    }

    #[test]
    fn parses_file_notify_information_buffer() {
        fn push_entry(buf: &mut Vec<u8>, action: u32, name: &str, is_last: bool) {
            let units: Vec<u16> = name.encode_utf16().collect();
            let name_bytes = units.len() * 2;
            let total = (12 + name_bytes + 3) & !3;
            let next_off = if is_last { 0u32 } else { total as u32 };
            let start = buf.len();
            buf.resize(start + total, 0);
            buf[start..start + 4].copy_from_slice(&next_off.to_le_bytes());
            buf[start + 4..start + 8].copy_from_slice(&action.to_le_bytes());
            buf[start + 8..start + 12].copy_from_slice(&(name_bytes as u32).to_le_bytes());
            for (i, u) in units.iter().enumerate() {
                let p = start + 12 + i * 2;
                buf[p..p + 2].copy_from_slice(&u.to_le_bytes());
            }
        }

        let mut buf = Vec::new();
        push_entry(&mut buf, FILE_ACTION_ADDED, r"sub\new.txt", false);
        push_entry(&mut buf, FILE_ACTION_MODIFIED, r"sub\new.txt", true);

        let events = parse_file_notify_buffer(&buf);
        assert_eq!(
            events,
            vec![
                DirectoryChangeEvent {
                    action: DirectoryChangeAction::Added,
                    relative_path: r"sub\new.txt".to_string(),
                },
                DirectoryChangeEvent {
                    action: DirectoryChangeAction::Modified,
                    relative_path: r"sub\new.txt".to_string(),
                },
            ]
        );
    }
}
