use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use fsi_core::protocol::{
    CMD_GET_FOLDER_SIZE, CMD_GET_FOLDER_STATS, CMD_GET_TYPE_BREAKDOWN, CMD_RESCAN_VOLUME,
    CMD_STATUS, FRAME_HEADER_LEN, FrameHeader, STATUS_INDEXING, STATUS_NOT_FOUND, STATUS_OK,
    decode_folder_stats, decode_status, decode_type_breakdown,
};
use fsi_core::types::{DaemonStatusSnapshot, TypeBreakdown};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT,
    GetLastError,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING, ReadFile,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::Pipes::{NMPWAIT_USE_DEFAULT_WAIT, WaitNamedPipeW};

use crate::error::IpcError;
use crate::server::{FolderQueryResult, FolderStatsResult};
use crate::win_pipe::{OwnedHandle, is_disconnect_error, os_page_size, to_wide_null};

pub struct PipeClient {
    handle: OwnedHandle,
}

impl PipeClient {
    pub fn connect(pipe_name: &str) -> Result<Self, IpcError> {
        Self::connect_with_cancel(pipe_name, None)
    }

    pub fn connect_with_cancel(
        pipe_name: &str,
        stop_flag: Option<&AtomicBool>,
    ) -> Result<Self, IpcError> {
        let wide_name = to_wide_null(pipe_name)?;

        loop {
            if stop_flag.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return Err(IpcError::Disconnected);
            }

            let raw = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    FILE_READ_DATA | FILE_WRITE_DATA,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    ptr::null_mut(),
                )
            };

            if let Some(handle) = OwnedHandle::from_pipe_or_file(raw) {
                return Ok(Self { handle });
            }

            let code = unsafe { GetLastError() };
            if code == ERROR_FILE_NOT_FOUND {
                return Err(IpcError::PipeNotFound);
            }
            if code == ERROR_PIPE_BUSY {
                let waited =
                    unsafe { WaitNamedPipeW(wide_name.as_ptr(), NMPWAIT_USE_DEFAULT_WAIT) };
                if waited != 0 {
                    continue;
                }
                let wait_code = unsafe { GetLastError() };
                if wait_code == ERROR_FILE_NOT_FOUND {
                    return Err(IpcError::PipeNotFound);
                }
                if matches!(wait_code, ERROR_SEM_TIMEOUT | ERROR_PIPE_BUSY) {
                    if stop_flag.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                        return Err(IpcError::Disconnected);
                    }
                    std::thread::yield_now();
                    continue;
                }
                return Err(IpcError::Win32 {
                    op: "WaitNamedPipeW",
                    code: wait_code,
                });
            }
            return Err(IpcError::Win32 {
                op: "CreateFileW",
                code,
            });
        }
    }

    pub fn send_raw(&mut self, code: u32, payload: &[u8]) -> Result<(FrameHeader, Vec<u8>), IpcError> {
        let size = u32::try_from(payload.len()).map_err(|_| {
            IpcError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request payload exceeds u32 frame limit",
            ))
        })?;
        let header = FrameHeader { code, size };

        let total = FRAME_HEADER_LEN.checked_add(payload.len()).ok_or_else(|| {
            IpcError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request frame size overflow",
            ))
        })?;

        let mut frame = Vec::new();
        frame.try_reserve_exact(total).map_err(|err| {
            IpcError::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("failed to allocate request frame: {err}"),
            ))
        })?;
        frame.extend_from_slice(&header.to_le_bytes());
        frame.extend_from_slice(payload);

        self.write_all(&frame)?;

        let mut resp_header_bytes = [0u8; FRAME_HEADER_LEN];
        self.read_exact(&mut resp_header_bytes)?;
        let resp_header = FrameHeader::from_le_bytes(resp_header_bytes);
        let resp_payload = self.read_payload(resp_header.size as usize)?;
        Ok((resp_header, resp_payload))
    }

    pub fn get_folder_size(&mut self, path: &str) -> Result<FolderQueryResult, IpcError> {
        let (header, payload) = self.send_raw(CMD_GET_FOLDER_SIZE, path.as_bytes())?;
        match header.code {
            STATUS_OK => {
                if payload.len() != 8 {
                    return Err(IpcError::InvalidResponse(format!(
                        "expected 8-byte folder size payload, got {} bytes",
                        payload.len()
                    )));
                }
                let bytes = u64::from_le_bytes(payload[0..8].try_into().unwrap());
                Ok(FolderQueryResult::Found(bytes))
            }
            STATUS_NOT_FOUND => Ok(FolderQueryResult::NotFound),
            STATUS_INDEXING => Ok(FolderQueryResult::Indexing),
            other => Err(IpcError::ServerStatus(other)),
        }
    }

    pub fn get_folder_stats(&mut self, path: &str) -> Result<FolderStatsResult, IpcError> {
        let (header, payload) = self.send_raw(CMD_GET_FOLDER_STATS, path.as_bytes())?;
        match header.code {
            STATUS_OK => {
                let stats = decode_folder_stats(&payload)
                    .map_err(|err| IpcError::InvalidResponse(err.to_string()))?;
                Ok(FolderStatsResult::Found(stats))
            }
            STATUS_NOT_FOUND => Ok(FolderStatsResult::NotFound),
            STATUS_INDEXING => Ok(FolderStatsResult::Indexing),
            other => Err(IpcError::ServerStatus(other)),
        }
    }

    pub fn get_status(&mut self) -> Result<DaemonStatusSnapshot, IpcError> {
        let (header, payload) = self.send_raw(CMD_STATUS, &[])?;
        match header.code {
            STATUS_OK => {
                decode_status(&payload).map_err(|err| IpcError::InvalidResponse(err.to_string()))
            }
            other => Err(IpcError::ServerStatus(other)),
        }
    }

    pub fn rescan_volume(&mut self, volume_root: &str) -> Result<(), IpcError> {
        let (header, _payload) = self.send_raw(CMD_RESCAN_VOLUME, volume_root.as_bytes())?;
        match header.code {
            STATUS_OK => Ok(()),
            other => Err(IpcError::ServerStatus(other)),
        }
    }

    pub fn get_type_breakdown(
        &mut self,
        volume_root: &str,
        limit: Option<usize>,
    ) -> Result<Vec<TypeBreakdown>, IpcError> {
        let payload = match limit {
            Some(n) => format!("{volume_root}\0{n}").into_bytes(),
            None => volume_root.as_bytes().to_vec(),
        };
        let (header, resp_payload) = self.send_raw(CMD_GET_TYPE_BREAKDOWN, &payload)?;
        match header.code {
            STATUS_OK => decode_type_breakdown(&resp_payload)
                .map_err(|err| IpcError::InvalidResponse(err.to_string())),
            other => Err(IpcError::ServerStatus(other)),
        }
    }

    fn write_all(&self, mut data: &[u8]) -> Result<(), IpcError> {
        while !data.is_empty() {
            let chunk_len = data.len().min(u32::MAX as usize) as u32;
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.handle.raw(),
                    data.as_ptr(),
                    chunk_len,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if is_disconnect_error(code) || code == ERROR_OPERATION_ABORTED {
                    return Err(IpcError::Disconnected);
                }
                return Err(IpcError::Win32 {
                    op: "WriteFile",
                    code,
                });
            }
            if written == 0 {
                return Err(IpcError::Disconnected);
            }
            data = &data[written as usize..];
        }
        Ok(())
    }

    fn read_exact(&self, mut buf: &mut [u8]) -> Result<(), IpcError> {
        while !buf.is_empty() {
            let chunk_len = buf.len().min(u32::MAX as usize) as u32;
            let mut read_now: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle.raw(),
                    buf.as_mut_ptr(),
                    chunk_len,
                    &mut read_now,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if is_disconnect_error(code) || code == ERROR_OPERATION_ABORTED {
                    return Err(IpcError::Disconnected);
                }
                return Err(IpcError::Win32 {
                    op: "ReadFile",
                    code,
                });
            }
            if read_now == 0 {
                return Err(IpcError::Disconnected);
            }
            buf = &mut buf[read_now as usize..];
        }
        Ok(())
    }

    fn read_payload(&self, payload_len: usize) -> Result<Vec<u8>, IpcError> {
        if payload_len == 0 {
            return Ok(Vec::new());
        }

        let mut out = Vec::new();
        let mut step = os_page_size();
        while out.len() < payload_len {
            let remaining = payload_len - out.len();
            let chunk_len = remaining.min(step).min(u32::MAX as usize);
            let start = out.len();

            out.try_reserve(chunk_len).map_err(|err| {
                IpcError::InvalidResponse(format!(
                    "failed to allocate {payload_len} bytes for response payload: {err}"
                ))
            })?;
            out.resize(start + chunk_len, 0);
            self.read_exact(&mut out[start..start + chunk_len])?;
            step = step.saturating_mul(2).min(u32::MAX as usize);
        }
        Ok(out)
    }
}
