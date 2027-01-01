use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::ptr;

use fsi_core::memory::{adaptive_stream_buffer_bytes, query_process_memory};
use fsi_core::path::extract_extension;
use fsi_core::types::{DirRecord, ExtraLinkRecord, FileRecord, NTFS_ROOT_FRN, normalize_frn};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF,
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND,
    ERROR_UNRECOGNIZED_VOLUME, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_SEQUENTIAL_SCAN, FILE_ID_DESCRIPTOR, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileIdType, FileStandardInfo,
    GetFileInformationByHandleEx, OPEN_EXISTING, OpenFileById, ReadFile, SetFilePointerEx,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA, NTFS_FILE_RECORD_INPUT_BUFFER,
    NTFS_FILE_RECORD_OUTPUT_BUFFER, NTFS_VOLUME_DATA_BUFFER,
};

use crate::mft_parser::{
    AttributeListSource, DetailedMftRecord, ParsedMftRecord, apply_usa_fixup,
    extract_attribute_list_entries, extract_unnamed_data_runs, merge_filename,
    parse_attribute_list_bytes, parse_mft_record, parse_mft_record_detailed,
};
use crate::usn_watcher::query_or_create_usn_journal;
use crate::{NtfsError, to_wide_null, volume_device_path};

const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0xC0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftScanResult {
    pub volume_serial: u64,
    pub journal_id: u64,
    pub start_usn: i64,
    pub records_scanned: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsVolumeGeometry {
    pub volume_serial: u64,
    pub bytes_per_sector: usize,
    pub bytes_per_cluster: usize,
    pub bytes_per_file_record: usize,
    pub mft_start_lcn: i64,
    pub mft_valid_data_length: u64,
}

pub trait ScanSink {
    fn on_dir(&mut self, rec: DirRecord) -> Result<(), String>;
    fn on_file(&mut self, rec: FileRecord) -> Result<(), String>;
    fn on_extra_link(&mut self, rec: ExtraLinkRecord) -> Result<(), String>;
}

pub struct VolumeHandle {
    handle: HANDLE,
    root_path: String,
}

unsafe impl Send for VolumeHandle {}
unsafe impl Sync for VolumeHandle {}

impl VolumeHandle {
    pub fn raw(&self) -> HANDLE {
        self.handle
    }

    pub fn root_path(&self) -> &str {
        &self.root_path
    }
}

impl Drop for VolumeHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Default)]
struct ExtensionDelta {
    names: Vec<(u64, String, u8)>,
    data_size: Option<u64>,
    has_unnamed_data: bool,
    is_reparse: bool,
}

impl ExtensionDelta {
    fn absorb(&mut self, rec: ParsedMftRecord) {
        for (parent_frn, name, ns) in rec.names {
            merge_filename(&mut self.names, parent_frn, name, ns);
        }
        if let Some(sz) = rec.data_size {
            self.data_size = Some(sz);
        }
        self.has_unnamed_data |= rec.has_unnamed_data;
        self.is_reparse |= rec.is_reparse;
    }
}

pub fn open_volume_handle(root_path: &str) -> Result<VolumeHandle, NtfsError> {
    open_volume_handle_with_access(root_path, GENERIC_READ)
}

fn open_volume_handle_with_access(root_path: &str, access: u32) -> Result<VolumeHandle, NtfsError> {
    let (normalized, device_path) = volume_device_path(root_path)?;
    let wide = to_wide_null(&device_path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            return Err(NtfsError::AccessDenied(format!(
                "cannot open raw volume {device_path}; administrator or LocalSystem privileges required"
            )));
        }
        return Err(NtfsError::Win32 {
            op: "CreateFileW(volume)",
            code,
        });
    }
    Ok(VolumeHandle {
        handle,
        root_path: normalized,
    })
}

pub fn query_ntfs_volume_geometry(
    volume_handle: HANDLE,
    root_path: &str,
) -> Result<NtfsVolumeGeometry, NtfsError> {
    let mut data: NTFS_VOLUME_DATA_BUFFER = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            volume_handle,
            FSCTL_GET_NTFS_VOLUME_DATA,
            ptr::null(),
            0,
            (&mut data as *mut NTFS_VOLUME_DATA_BUFFER).cast::<c_void>(),
            size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return match code {
            ERROR_INVALID_FUNCTION
            | ERROR_NOT_SUPPORTED
            | ERROR_INVALID_PARAMETER
            | ERROR_UNRECOGNIZED_VOLUME => Err(NtfsError::NotNtfs(format!(
                "FSCTL_GET_NTFS_VOLUME_DATA unsupported on {root_path} (win32={code})"
            ))),
            ERROR_ACCESS_DENIED => Err(NtfsError::AccessDenied(format!(
                "FSCTL_GET_NTFS_VOLUME_DATA denied on {root_path}"
            ))),
            _ => Err(NtfsError::Win32 {
                op: "FSCTL_GET_NTFS_VOLUME_DATA",
                code,
            }),
        };
    }

    let bytes_per_sector = data.BytesPerSector as usize;
    let bytes_per_cluster = data.BytesPerCluster as usize;
    let bytes_per_file_record = data.BytesPerFileRecordSegment as usize;
    if bytes_per_sector < 512
        || bytes_per_cluster < bytes_per_sector
        || bytes_per_file_record < 512
        || data.MftStartLcn < 0
        || data.MftValidDataLength <= 0
    {
        return Err(NtfsError::CorruptMft(format!(
            "invalid NTFS geometry on {root_path}: sector={bytes_per_sector}, cluster={bytes_per_cluster}, record={bytes_per_file_record}, mft_lcn={}, mft_len={}",
            data.MftStartLcn, data.MftValidDataLength
        )));
    }

    Ok(NtfsVolumeGeometry {
        volume_serial: data.VolumeSerialNumber as u64,
        bytes_per_sector,
        bytes_per_cluster,
        bytes_per_file_record,
        mft_start_lcn: data.MftStartLcn,
        mft_valid_data_length: data.MftValidDataLength as u64,
    })
}

pub fn scan_ntfs_volume_mft(
    root_path: &str,
    sink: &mut dyn ScanSink,
) -> Result<MftScanResult, NtfsError> {
    let vol = open_volume_handle(root_path)?;

    let journal = match query_or_create_usn_journal(vol.raw()) {
        Ok(state) => state,
        Err(NtfsError::AccessDenied(_)) => {
            let rw = open_volume_handle_with_access(root_path, GENERIC_READ | GENERIC_WRITE)?;
            query_or_create_usn_journal(rw.raw())?
        }
        Err(NtfsError::JournalReset { reason, .. }) => {
            return Err(NtfsError::JournalReset {
                volume: vol.root_path().to_string(),
                reason,
            });
        }
        Err(err) => return Err(err),
    };

    let geom = query_ntfs_volume_geometry(vol.raw(), vol.root_path())?;
    let runs = read_mft_data_runs(vol.raw(), &geom)?;
    if runs.is_empty() {
        return Err(NtfsError::CorruptMft(format!(
            "MFT record 0 on {} has no unnamed $DATA runs",
            vol.root_path()
        )));
    }

    let record_size = geom.bytes_per_file_record;
    let cluster_size = geom.bytes_per_cluster;
    let sector_size = geom.bytes_per_sector;

    let align = lcm(lcm(cluster_size, record_size), sector_size);
    let mem = query_process_memory();
    let max_u32_aligned = (u32::MAX as usize / align) * align;
    let chunk_bytes = adaptive_stream_buffer_bytes(&mem, align)
        .max(align)
        .min(max_u32_aligned);
    let mut chunk_buf = vec![0u8; chunk_bytes];
    let mut carry: Vec<u8> = Vec::with_capacity(record_size);

    let mut deferred_base_frns: HashSet<u64> = HashSet::new();
    let mut extension_deltas: HashMap<u64, ExtensionDelta> = HashMap::new();
    let mut records_scanned = 0u64;
    let mut total_bytes_processed = 0u64;
    let mut current_record_index = 0u64;

    for (lcn, cluster_count) in runs {
        if total_bytes_processed >= geom.mft_valid_data_length {
            break;
        }
        let run_total_bytes = cluster_count.saturating_mul(cluster_size as u64);
        let remaining_valid = geom.mft_valid_data_length - total_bytes_processed;
        let run_bytes_to_process = run_total_bytes.min(remaining_valid);

        if lcn < 0 {
            carry.clear();
            total_bytes_processed += run_bytes_to_process;
            current_record_index = total_bytes_processed / (record_size as u64);
            continue;
        }

        let Some(mut disk_offset) = (lcn as u64).checked_mul(cluster_size as u64) else {
            fsi_core::log_warn!(
                "fsi-ntfs::mft",
                "overflow computing LCN offset {lcn} on {}; skipping run",
                vol.root_path()
            );
            carry.clear();
            total_bytes_processed += run_bytes_to_process;
            current_record_index = total_bytes_processed / (record_size as u64);
            continue;
        };

        if let Err(err) = seek_volume(vol.raw(), disk_offset) {
            fsi_core::log_warn!(
                "fsi-ntfs::mft",
                "seek failed at offset {disk_offset} on {}: {err}; skipping run",
                vol.root_path()
            );
            carry.clear();
            total_bytes_processed += run_bytes_to_process;
            current_record_index = total_bytes_processed / (record_size as u64);
            continue;
        }

        let mut run_remaining = run_bytes_to_process;
        while run_remaining > 0 {
            let logical_want = run_remaining.min(chunk_buf.len() as u64) as usize;
            let physical_read_len = align_up(logical_want, sector_size).min(chunk_buf.len());

            let bytes_read = match read_volume_exact_or_partial(
                vol.raw(),
                &mut chunk_buf[..physical_read_len],
            ) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    fsi_core::log_warn!(
                        "fsi-ntfs::mft",
                        "ReadFile failed at offset {disk_offset} on {}: {err}; advancing past unreadable chunk",
                        vol.root_path()
                    );
                    carry.clear();
                    let skipped = logical_want as u64;
                    disk_offset = disk_offset.saturating_add(physical_read_len as u64);
                    total_bytes_processed = total_bytes_processed.saturating_add(skipped);
                    run_remaining = run_remaining.saturating_sub(skipped);
                    current_record_index = total_bytes_processed / (record_size as u64);
                    let _ = seek_volume(vol.raw(), disk_offset);
                    continue;
                }
            };

            let usable = bytes_read.min(logical_want);
            disk_offset = disk_offset.saturating_add(bytes_read as u64);
            total_bytes_processed = total_bytes_processed.saturating_add(usable as u64);
            run_remaining = run_remaining.saturating_sub(usable as u64);

            let mut slice = &mut chunk_buf[..usable];

            if !carry.is_empty() {
                let need = record_size - carry.len();
                if slice.len() < need {
                    carry.extend_from_slice(slice);
                    continue;
                }
                carry.extend_from_slice(&slice[..need]);
                let frn = current_record_index;
                current_record_index += 1;
                records_scanned += 1;
                process_streamed_record(
                    frn,
                    &mut carry,
                    sector_size,
                    vol.root_path(),
                    sink,
                    &mut deferred_base_frns,
                    &mut extension_deltas,
                )?;
                carry.clear();
                slice = &mut slice[need..];
            }

            let full_len = (slice.len() / record_size) * record_size;
            let (full_records, remainder) = slice.split_at_mut(full_len);

            for rec_slice in full_records.chunks_exact_mut(record_size) {
                let frn = current_record_index;
                current_record_index += 1;
                records_scanned += 1;
                process_streamed_record(
                    frn,
                    rec_slice,
                    sector_size,
                    vol.root_path(),
                    sink,
                    &mut deferred_base_frns,
                    &mut extension_deltas,
                )?;
            }

            if !remainder.is_empty() {
                carry.extend_from_slice(remainder);
            }
        }
    }

    for base_frn in deferred_base_frns {
        let delta = extension_deltas.remove(&base_frn);
        let base_opt = match read_single_mft_record_raw(
            vol.raw(),
            base_frn,
            record_size,
            sector_size,
        ) {
            Ok(v) => v,
            Err(err) => {
                fsi_core::log_warn!(
                    "fsi-ntfs::mft",
                    "failed to resolve deferred base FRN {base_frn} on {}: {err}",
                    vol.root_path()
                );
                continue;
            }
        };

        let Some((detailed, _raw_buf)) = base_opt else {
            continue;
        };
        let mut merged = detailed.record;
        if let Some(d) = delta {
            for (parent_frn, name, ns) in d.names {
                merge_filename(&mut merged.names, parent_frn, name, ns);
            }
            if merged.data_size.is_none() {
                merged.data_size = d.data_size;
            }
            merged.has_unnamed_data |= d.has_unnamed_data;
            merged.is_reparse |= d.is_reparse;
        }

        if !merged.is_dir && merged.data_size.is_none() {
            let full_frn = ((detailed.sequence_number as u64) << 48) | base_frn;
            if let Some(sz) = query_size_via_open_by_id(vol.raw(), full_frn, base_frn) {
                merged.data_size = Some(sz);
            }
        }

        emit_parsed_record(&merged, sink)?;
    }

    Ok(MftScanResult {
        volume_serial: geom.volume_serial,
        journal_id: journal.journal_id,
        start_usn: journal.next_usn,
        records_scanned,
    })
}

fn process_streamed_record(
    frn: u64,
    rec_slice: &mut [u8],
    sector_size: usize,
    volume_label: &str,
    sink: &mut dyn ScanSink,
    deferred_base_frns: &mut HashSet<u64>,
    extension_deltas: &mut HashMap<u64, ExtensionDelta>,
) -> Result<(), NtfsError> {
    if frn < 16 && frn != NTFS_ROOT_FRN {
        return Ok(());
    }

    let detailed = match parse_mft_record_detailed(frn, rec_slice, sector_size) {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(()),
        Err(err) => {
            fsi_core::log_warn!(
                "fsi-ntfs::mft",
                "skipping corrupt MFT record {frn} on {volume_label}: {err}"
            );
            return Ok(());
        }
    };

    if let Some(base_frn) = detailed.record.base_frn {
        if base_frn >= 16 || base_frn == NTFS_ROOT_FRN {
            extension_deltas
                .entry(base_frn)
                .or_default()
                .absorb(detailed.record);
        }
        return Ok(());
    }

    if detailed.has_attribute_list {
        deferred_base_frns.insert(frn);
        return Ok(());
    }

    emit_parsed_record(&detailed.record, sink)
}

fn emit_parsed_record(rec: &ParsedMftRecord, sink: &mut dyn ScanSink) -> Result<(), NtfsError> {
    if rec.frn == NTFS_ROOT_FRN {
        let name = rec
            .names
            .first()
            .map(|(_, n, _)| n.clone())
            .unwrap_or_default();
        sink.on_dir(DirRecord {
            frn: NTFS_ROOT_FRN,
            parent_frn: NTFS_ROOT_FRN,
            name,
            is_reparse: rec.is_reparse,
        })
        .map_err(NtfsError::Callback)?;
        return Ok(());
    }

    if rec.is_dir {
        if let Some((parent_frn, name, _)) = rec.names.first() {
            sink.on_dir(DirRecord {
                frn: rec.frn,
                parent_frn: *parent_frn,
                name: name.clone(),
                is_reparse: rec.is_reparse,
            })
            .map_err(NtfsError::Callback)?;
        }
        return Ok(());
    }

    if let Some((primary_parent, primary_name, _)) = rec.names.first() {
        let ext = extract_extension(primary_name);
        sink.on_file(FileRecord {
            frn: rec.frn,
            parent_frn: *primary_parent,
            size: rec.data_size.unwrap_or(0),
            ext,
        })
        .map_err(NtfsError::Callback)?;

        for (extra_parent, _, _) in &rec.names[1..] {
            sink.on_extra_link(ExtraLinkRecord {
                frn: rec.frn,
                parent_frn: *extra_parent,
            })
            .map_err(NtfsError::Callback)?;
        }
    }

    Ok(())
}

pub fn read_single_mft_record(
    volume_handle: HANDLE,
    frn: u64,
    record_size: usize,
    bytes_per_sector: usize,
) -> Result<Option<ParsedMftRecord>, NtfsError> {
    let target_frn = normalize_frn(frn);
    let Some(mut raw) = fetch_raw_mft_record_bytes(volume_handle, target_frn, record_size)? else {
        return Ok(None);
    };
    parse_mft_record(target_frn, &mut raw, bytes_per_sector)
}

fn read_single_mft_record_raw(
    volume_handle: HANDLE,
    frn: u64,
    record_size: usize,
    bytes_per_sector: usize,
) -> Result<Option<(DetailedMftRecord, Vec<u8>)>, NtfsError> {
    let target_frn = normalize_frn(frn);
    let Some(mut raw) = fetch_raw_mft_record_bytes(volume_handle, target_frn, record_size)? else {
        return Ok(None);
    };
    let Some(detailed) = parse_mft_record_detailed(target_frn, &mut raw, bytes_per_sector)? else {
        return Ok(None);
    };
    Ok(Some((detailed, raw)))
}

fn fetch_raw_mft_record_bytes(
    volume_handle: HANDLE,
    target_frn: u64,
    record_size: usize,
) -> Result<Option<Vec<u8>>, NtfsError> {
    if record_size < 48 {
        return Err(NtfsError::CorruptMft(format!(
            "invalid MFT record size: {record_size}"
        )));
    }

    let input = NTFS_FILE_RECORD_INPUT_BUFFER {
        FileReferenceNumber: target_frn as i64,
    };

    let header_offset = offset_of!(NTFS_FILE_RECORD_OUTPUT_BUFFER, FileRecordBuffer);
    let out_len = size_of::<NTFS_FILE_RECORD_OUTPUT_BUFFER>() + record_size;
    let mut out_buf = vec![0u8; out_len];
    let mut bytes_returned = 0u32;

    let ok = unsafe {
        DeviceIoControl(
            volume_handle,
            FSCTL_GET_NTFS_FILE_RECORD,
            (&input as *const NTFS_FILE_RECORD_INPUT_BUFFER).cast::<c_void>(),
            size_of::<NTFS_FILE_RECORD_INPUT_BUFFER>() as u32,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return match code {
            ERROR_FILE_NOT_FOUND
            | ERROR_PATH_NOT_FOUND
            | ERROR_HANDLE_EOF
            | ERROR_INVALID_PARAMETER => Ok(None),
            ERROR_ACCESS_DENIED => Err(NtfsError::AccessDenied(
                "FSCTL_GET_NTFS_FILE_RECORD access denied".to_string(),
            )),
            _ => Err(NtfsError::Win32 {
                op: "FSCTL_GET_NTFS_FILE_RECORD",
                code,
            }),
        };
    }

    let returned_usize = bytes_returned as usize;
    if returned_usize < header_offset {
        return Ok(None);
    }

    let returned_frn_i64 = i64::from_le_bytes([
        out_buf[0], out_buf[1], out_buf[2], out_buf[3], out_buf[4], out_buf[5], out_buf[6],
        out_buf[7],
    ]);
    let returned_frn = normalize_frn(returned_frn_i64 as u64);
    if returned_frn != target_frn {
        return Ok(None);
    }

    let rec_len = u32::from_le_bytes([out_buf[8], out_buf[9], out_buf[10], out_buf[11]]) as usize;
    if rec_len == 0 || header_offset + rec_len > returned_usize {
        return Err(NtfsError::CorruptMft(format!(
            "FSCTL_GET_NTFS_FILE_RECORD returned invalid record length {rec_len} (bytes_returned={returned_usize})"
        )));
    }

    Ok(Some(out_buf[header_offset..header_offset + rec_len].to_vec()))
}

pub fn query_file_size_by_frn(
    volume_handle: HANDLE,
    frn: u64,
    record_size: usize,
    bytes_per_sector: usize,
) -> Result<Option<(u64, bool, bool, Vec<(u64, String)>)>, NtfsError> {
    let target_frn = normalize_frn(frn);
    let Some((detailed, raw_fixed)) =
        read_single_mft_record_raw(volume_handle, target_frn, record_size, bytes_per_sector)?
    else {
        return Ok(None);
    };

    if detailed.record.base_frn.is_some() {
        return Ok(None);
    }

    let is_dir = detailed.record.is_dir;
    let mut is_reparse = detailed.record.is_reparse;
    let mut names = detailed.record.names;
    let mut data_size = detailed.record.data_size;

    if detailed.has_attribute_list {
        let entries_opt = match extract_attribute_list_entries(&raw_fixed) {
            Ok(AttributeListSource::Resident(entries)) => Some(entries),
            Ok(AttributeListSource::NonResident { real_size, runs }) => {
                match query_ntfs_volume_geometry(volume_handle, "<volume>") {
                    Ok(geom) => match read_runs_into_vec(
                        volume_handle,
                        geom.bytes_per_sector,
                        geom.bytes_per_cluster,
                        &runs,
                        real_size,
                    ) {
                        Ok(list_bytes) => Some(parse_attribute_list_bytes(&list_bytes)),
                        Err(err) => {
                            fsi_core::log_warn!(
                                "fsi-ntfs::mft",
                                "failed reading non-resident $ATTRIBUTE_LIST for FRN {target_frn}: {err}"
                            );
                            None
                        }
                    },
                    Err(err) => {
                        fsi_core::log_warn!(
                            "fsi-ntfs::mft",
                            "failed querying NTFS geometry for non-resident $ATTRIBUTE_LIST on FRN {target_frn}: {err}"
                        );
                        None
                    }
                }
            }
            Ok(AttributeListSource::None) => None,
            Err(err) => {
                fsi_core::log_warn!(
                    "fsi-ntfs::mft",
                    "failed parsing $ATTRIBUTE_LIST for FRN {target_frn}: {err}"
                );
                None
            }
        };

        if let Some(entries) = entries_opt {
            let mut ext_frns = HashSet::new();
            for entry in entries {
                if entry.target_frn != target_frn
                    && matches!(entry.attr_type, ATTR_FILE_NAME | ATTR_DATA | ATTR_REPARSE_POINT)
                {
                    ext_frns.insert(entry.target_frn);
                }
            }
            for ext_frn in ext_frns {
                match read_single_mft_record(volume_handle, ext_frn, record_size, bytes_per_sector)
                {
                    Ok(Some(ext_rec)) => {
                        for (parent_frn, name, ns) in ext_rec.names {
                            merge_filename(&mut names, parent_frn, name, ns);
                        }
                        if data_size.is_none() {
                            data_size = ext_rec.data_size;
                        }
                        is_reparse |= ext_rec.is_reparse;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        fsi_core::log_warn!(
                            "fsi-ntfs::mft",
                            "failed reading extension FRN {ext_frn} for base FRN {target_frn}: {err}"
                        );
                    }
                }
            }
        }
    }

    if !is_dir && data_size.is_none() {
        let full_frn = ((detailed.sequence_number as u64) << 48) | target_frn;
        data_size = query_size_via_open_by_id(volume_handle, full_frn, frn);
    }

    let final_size = if is_dir { 0 } else { data_size.unwrap_or(0) };
    let links: Vec<(u64, String)> = names.into_iter().map(|(p, n, _)| (p, n)).collect();
    Ok(Some((final_size, is_dir, is_reparse, links)))
}

fn query_size_via_open_by_id(volume_handle: HANDLE, primary_id: u64, fallback_id: u64) -> Option<u64> {
    if let Some(sz) = open_by_id_standard_size(volume_handle, primary_id) {
        return Some(sz);
    }
    if fallback_id != primary_id {
        return open_by_id_standard_size(volume_handle, fallback_id);
    }
    None
}

fn open_by_id_standard_size(volume_handle: HANDLE, file_id: u64) -> Option<u64> {
    let mut desc: FILE_ID_DESCRIPTOR = unsafe { std::mem::zeroed() };
    desc.dwSize = size_of::<FILE_ID_DESCRIPTOR>() as u32;
    desc.Type = FileIdType;
    desc.Anonymous.FileId = file_id as i64;

    let handle = unsafe {
        OpenFileById(
            volume_handle,
            &desc,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    let _guard = OwnedHandle(handle);

    let mut std_info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            (&mut std_info as *mut FILE_STANDARD_INFO).cast::<c_void>(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(std_info.EndOfFile.max(0) as u64)
}

fn read_mft_data_runs(
    volume_handle: HANDLE,
    geom: &NtfsVolumeGeometry,
) -> Result<Vec<(i64, u64)>, NtfsError> {
    let mft0_offset = (geom.mft_start_lcn as u64)
        .checked_mul(geom.bytes_per_cluster as u64)
        .ok_or_else(|| NtfsError::CorruptMft("MftStartLcn byte offset overflow".to_string()))?;
    let read_len = align_up(geom.bytes_per_file_record, geom.bytes_per_sector);
    let mut raw_buf = vec![0u8; read_len];

    seek_volume(volume_handle, mft0_offset)?;
    let n = read_volume_exact_or_partial(volume_handle, &mut raw_buf)?;
    if n < geom.bytes_per_file_record {
        return Err(NtfsError::CorruptMft(format!(
            "short read on MFT record 0: got {n}, expected at least {}",
            geom.bytes_per_file_record
        )));
    }

    let rec0 = &mut raw_buf[..geom.bytes_per_file_record];
    apply_usa_fixup(rec0, geom.bytes_per_sector)?;

    let mut vcn_extents = extract_unnamed_data_runs(rec0)?;

    match extract_attribute_list_entries(rec0)? {
        AttributeListSource::None => {}
        AttributeListSource::Resident(entries) => {
            append_mft_extension_runs(
                volume_handle,
                geom,
                &entries,
                &mut vcn_extents,
            )?;
        }
        AttributeListSource::NonResident { real_size, runs } => {
            let list_bytes = read_runs_into_vec(
                volume_handle,
                geom.bytes_per_sector,
                geom.bytes_per_cluster,
                &runs,
                real_size,
            )?;
            let entries = parse_attribute_list_bytes(&list_bytes);
            append_mft_extension_runs(
                volume_handle,
                geom,
                &entries,
                &mut vcn_extents,
            )?;
        }
    }

    vcn_extents.sort_by_key(|(lowest_vcn, _)| *lowest_vcn);
    let mut all_runs = Vec::new();
    for (_, mut runs) in vcn_extents {
        all_runs.append(&mut runs);
    }
    Ok(all_runs)
}

fn append_mft_extension_runs(
    volume_handle: HANDLE,
    geom: &NtfsVolumeGeometry,
    entries: &[crate::mft_parser::AttributeListEntry],
    vcn_extents: &mut Vec<(u64, Vec<(i64, u64)>)>,
) -> Result<(), NtfsError> {
    let mut seen_frns = HashSet::new();
    for entry in entries {
        if entry.attr_type == ATTR_DATA && entry.name_len == 0 && entry.target_frn != 0 {
            if seen_frns.insert(entry.target_frn) {
                if let Some(mut ext_raw) = fetch_raw_mft_record_bytes(
                    volume_handle,
                    entry.target_frn,
                    geom.bytes_per_file_record,
                )? {
                    apply_usa_fixup(&mut ext_raw, geom.bytes_per_sector)?;
                    let mut ext_runs = extract_unnamed_data_runs(&ext_raw)?;
                    vcn_extents.append(&mut ext_runs);
                }
            }
        }
    }
    Ok(())
}

fn try_reserve_bytes(buf: &mut Vec<u8>, additional: usize, context: &str) -> Result<(), NtfsError> {
    buf.try_reserve(additional).map_err(|err| {
        NtfsError::CorruptMft(format!(
            "allocation failed for {context} ({additional} bytes): {err}"
        ))
    })
}

fn read_runs_into_vec(
    volume_handle: HANDLE,
    bytes_per_sector: usize,
    bytes_per_cluster: usize,
    runs: &[(i64, u64)],
    real_size: u64,
) -> Result<Vec<u8>, NtfsError> {
    let target_len = usize::try_from(real_size)
        .map_err(|_| NtfsError::CorruptMft("non-resident attribute list too large".to_string()))?;
    if target_len == 0 {
        return Ok(Vec::new());
    }

    let align = lcm(bytes_per_cluster, bytes_per_sector);
    let mem = query_process_memory();
    let max_u32_aligned = (u32::MAX as usize / align) * align;
    let adaptive = adaptive_stream_buffer_bytes(&mem, align)
        .max(align)
        .min(max_u32_aligned);
    let chunk_len = align_up(target_len.min(adaptive), bytes_per_sector)
        .min(adaptive)
        .max(bytes_per_sector);

    let mut chunk_buf = Vec::new();
    try_reserve_bytes(&mut chunk_buf, chunk_len, "attribute list stream buffer")?;
    chunk_buf.resize(chunk_len, 0);

    let mut out = Vec::new();

    for &(lcn, cluster_count) in runs {
        if out.len() >= target_len {
            break;
        }
        let run_bytes = usize::try_from(cluster_count)
            .unwrap_or(usize::MAX)
            .saturating_mul(bytes_per_cluster);
        let mut run_remaining = (target_len - out.len()).min(run_bytes);
        if run_remaining == 0 {
            continue;
        }

        if lcn < 0 {
            while run_remaining > 0 {
                let step = run_remaining.min(chunk_buf.len());
                try_reserve_bytes(&mut out, step, "sparse attribute list run")?;
                out.resize(out.len() + step, 0);
                run_remaining -= step;
            }
            continue;
        }

        let disk_offset = (lcn as u64)
            .checked_mul(bytes_per_cluster as u64)
            .ok_or_else(|| NtfsError::CorruptMft("attribute list LCN overflow".to_string()))?;
        seek_volume(volume_handle, disk_offset)?;

        while run_remaining > 0 {
            let logical_want = run_remaining.min(chunk_buf.len());
            let physical = align_up(logical_want, bytes_per_sector).min(chunk_buf.len());
            let n = read_volume_exact_or_partial(volume_handle, &mut chunk_buf[..physical])?;
            if n == 0 {
                break;
            }
            let take = n.min(logical_want);
            try_reserve_bytes(&mut out, take, "non-resident attribute list")?;
            out.extend_from_slice(&chunk_buf[..take]);
            run_remaining -= take;
            if n < physical {
                break;
            }
        }
    }

    Ok(out)
}

fn seek_volume(handle: HANDLE, byte_offset: u64) -> Result<(), NtfsError> {
    let offset_i64 = i64::try_from(byte_offset).map_err(|_| {
        NtfsError::CorruptMft(format!("volume seek offset overflow: {byte_offset}"))
    })?;
    let mut new_pos = 0i64;
    let ok = unsafe { SetFilePointerEx(handle, offset_i64, &mut new_pos, FILE_BEGIN) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(NtfsError::Win32 {
            op: "SetFilePointerEx",
            code,
        });
    }
    Ok(())
}

fn read_volume_exact_or_partial(handle: HANDLE, buf: &mut [u8]) -> Result<usize, NtfsError> {
    let mut total = 0usize;
    while total < buf.len() {
        let remaining = &mut buf[total..];
        let to_read = remaining.len().min(u32::MAX as usize) as u32;
        let mut read_now = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                remaining.as_mut_ptr(),
                to_read,
                &mut read_now,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(NtfsError::Win32 {
                op: "ReadFile(volume)",
                code,
            });
        }
        if read_now == 0 {
            break;
        }
        total += read_now as usize;
    }
    Ok(total)
}

#[inline]
fn align_up(value: usize, align: usize) -> usize {
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

fn lcm(a: usize, b: usize) -> usize {
    (a / gcd(a, b)).saturating_mul(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct CollectSink {
        dirs: Vec<DirRecord>,
        files: Vec<FileRecord>,
        extra_links: Vec<ExtraLinkRecord>,
    }

    impl ScanSink for CollectSink {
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
    fn alignment_and_lcm_helpers_handle_512_and_4k_geometries() {
        assert_eq!(lcm(lcm(4096, 1024), 512), 4096);
        assert_eq!(lcm(lcm(512, 1024), 512), 1024);
        assert_eq!(lcm(lcm(4096, 1024), 4096), 4096);
        assert_eq!(lcm(lcm(65536, 4096), 4096), 65536);
        assert_eq!(align_up(1024, 4096), 4096);
        assert_eq!(align_up(4096, 4096), 4096);
    }

    #[test]
    fn emits_primary_file_and_hardlinks_and_merges_extension_deltas() {
        let mut delta = ExtensionDelta::default();
        delta.absorb(ParsedMftRecord {
            frn: 900,
            base_frn: Some(120),
            is_dir: false,
            is_reparse: false,
            names: vec![(10, "SHORT~1.RS".to_string(), 2), (20, "copy.rs".to_string(), 3)],
            data_size: Some(4096),
            has_unnamed_data: true,
        });
        delta.absorb(ParsedMftRecord {
            frn: 901,
            base_frn: Some(120),
            is_dir: false,
            is_reparse: true,
            names: vec![(10, "LongSourceFile.RS".to_string(), 1)],
            data_size: None,
            has_unnamed_data: false,
        });

        let merged = ParsedMftRecord {
            frn: 120,
            base_frn: None,
            is_dir: false,
            is_reparse: delta.is_reparse,
            names: delta.names,
            data_size: delta.data_size,
            has_unnamed_data: delta.has_unnamed_data,
        };

        let mut sink = CollectSink::default();
        emit_parsed_record(&merged, &mut sink).unwrap();

        assert_eq!(sink.dirs.len(), 0);
        assert_eq!(sink.files.len(), 1);
        assert_eq!(sink.files[0].frn, 120);
        assert_eq!(sink.files[0].parent_frn, 10);
        assert_eq!(sink.files[0].size, 4096);
        assert_eq!(sink.files[0].ext, "rs");
        assert_eq!(
            sink.extra_links,
            vec![ExtraLinkRecord {
                frn: 120,
                parent_frn: 20,
            }]
        );
    }

    #[test]
    fn try_reserve_bytes_returns_corrupt_mft_error_instead_of_aborting() {
        let mut buf = Vec::new();
        let err = try_reserve_bytes(&mut buf, usize::MAX, "oversized list").unwrap_err();
        assert!(matches!(err, NtfsError::CorruptMft(_)));
    }
}
