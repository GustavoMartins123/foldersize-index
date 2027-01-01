use std::collections::TryReserveError;
use std::io;
use std::mem::size_of;
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use fsi_core::protocol::EVERYTHING_COMPAT_PIPE_NAME;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BAD_PIPE, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, FALSE, GetLastError,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, TRUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
};

use crate::error::{IpcError, last_win32_error};

const HARDENED_PIPE_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x0012019B;;;AU)S:(ML;;NW;;;ME)";
const COMPAT_PIPE_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGW;;;AU)S:(ML;;NW;;;ME)";

pub(crate) struct OwnedHandle(HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub(crate) fn from_pipe_or_file(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub(crate) fn from_event(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    #[inline]
    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

pub(crate) struct PipeSecurity {
    sd: PSECURITY_DESCRIPTOR,
}

unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    pub(crate) fn for_pipe(pipe_name: &str) -> Result<Self, IpcError> {
        let sddl = if pipe_name.eq_ignore_ascii_case(EVERYTHING_COMPAT_PIPE_NAME) {
            COMPAT_PIPE_SDDL
        } else {
            HARDENED_PIPE_SDDL
        };
        let wide_sddl = to_wide_null(sddl)?;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(last_win32_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        Ok(Self { sd })
    }

    pub(crate) fn as_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd,
            bInheritHandle: FALSE,
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe {
                LocalFree(self.sd as HLOCAL);
            }
            self.sd = ptr::null_mut();
        }
    }
}

pub(crate) struct ShutdownEvent {
    handle: OwnedHandle,
    signaled: AtomicBool,
}

impl ShutdownEvent {
    pub(crate) fn create() -> Result<Self, IpcError> {
        let handle = create_manual_reset_event()?;
        Ok(Self {
            handle,
            signaled: AtomicBool::new(false),
        })
    }

    pub(crate) fn signal(&self) {
        self.signaled.store(true, Ordering::Release);
        unsafe {
            SetEvent(self.handle.raw());
        }
    }

    #[inline]
    pub(crate) fn is_signaled(&self) -> bool {
        self.signaled.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn raw(&self) -> HANDLE {
        self.handle.raw()
    }
}

pub(crate) fn create_manual_reset_event() -> Result<OwnedHandle, IpcError> {
    let raw = unsafe { CreateEventW(ptr::null(), TRUE, FALSE, ptr::null()) };
    OwnedHandle::from_event(raw).ok_or_else(|| last_win32_error("CreateEventW"))
}

pub(crate) fn to_wide_null(s: &str) -> Result<Vec<u16>, IpcError> {
    if s.contains('\0') {
        return Err(IpcError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains interior NUL byte",
        )));
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

pub(crate) fn os_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe {
            GetSystemInfo(&mut info);
        }
        (info.dwPageSize as usize).max(1)
    })
}

pub(crate) fn create_pipe_instance(
    wide_name: &[u16],
    security: &PipeSecurity,
    first_instance: bool,
) -> Result<OwnedHandle, IpcError> {
    let attrs = security.as_attributes();
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let raw = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            0,
            0,
            0,
            &attrs,
        )
    };
    OwnedHandle::from_pipe_or_file(raw).ok_or_else(|| last_win32_error("CreateNamedPipeW"))
}

#[inline]
pub(crate) fn is_disconnect_error(code: u32) -> bool {
    matches!(
        code,
        ERROR_BAD_PIPE | ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
    )
}

pub(crate) fn disconnect_pipe(pipe: HANDLE) {
    unsafe {
        DisconnectNamedPipe(pipe);
    }
}

fn cancel_and_drain(pipe: HANDLE, ov: &OVERLAPPED) {
    unsafe {
        CancelIoEx(pipe, ov);
        let mut transferred: u32 = 0;
        let _ = GetOverlappedResult(pipe, ov, &mut transferred, TRUE);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectOutcome {
    Connected,
    ClientAborted,
    Shutdown,
}

pub(crate) fn connect_overlapped(
    pipe: HANDLE,
    connect_event: HANDLE,
    shutdown: &ShutdownEvent,
) -> Result<ConnectOutcome, IpcError> {
    if shutdown.is_signaled() {
        return Ok(ConnectOutcome::Shutdown);
    }

    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    unsafe {
        ResetEvent(connect_event);
    }
    ov.hEvent = connect_event;

    let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
    if ok != 0 {
        return Ok(ConnectOutcome::Connected);
    }

    let code = unsafe { GetLastError() };
    match code {
        ERROR_PIPE_CONNECTED => Ok(ConnectOutcome::Connected),
        ERROR_NO_DATA => Ok(ConnectOutcome::ClientAborted),
        ERROR_IO_PENDING => {
            let handles = [shutdown.raw(), connect_event];
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), FALSE, INFINITE) };
            if wait == WAIT_OBJECT_0 {
                cancel_and_drain(pipe, &ov);
                return Ok(ConnectOutcome::Shutdown);
            }
            if wait == WAIT_OBJECT_0 + 1 {
                let mut transferred: u32 = 0;
                let res = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, TRUE) };
                if res != 0 {
                    return Ok(ConnectOutcome::Connected);
                }
                let err_code = unsafe { GetLastError() };
                if err_code == ERROR_OPERATION_ABORTED {
                    return Ok(if shutdown.is_signaled() {
                        ConnectOutcome::Shutdown
                    } else {
                        ConnectOutcome::ClientAborted
                    });
                }
                if is_disconnect_error(err_code) {
                    return Ok(ConnectOutcome::ClientAborted);
                }
                return Err(IpcError::Win32 {
                    op: "GetOverlappedResult(ConnectNamedPipe)",
                    code: err_code,
                });
            }
            let wait_err = last_win32_error("WaitForMultipleObjects");
            cancel_and_drain(pipe, &ov);
            Err(wait_err)
        }
        ERROR_OPERATION_ABORTED => Ok(if shutdown.is_signaled() {
            ConnectOutcome::Shutdown
        } else {
            ConnectOutcome::ClientAborted
        }),
        _ => Err(IpcError::Win32 {
            op: "ConnectNamedPipe",
            code,
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOutcome {
    Done,
    Eof,
    Truncated,
    Shutdown,
}

pub(crate) fn read_exact_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    shutdown: &ShutdownEvent,
    buf: &mut [u8],
) -> Result<ReadOutcome, IpcError> {
    if buf.is_empty() {
        return Ok(ReadOutcome::Done);
    }

    let mut offset = 0usize;
    while offset < buf.len() {
        if shutdown.is_signaled() {
            return Ok(ReadOutcome::Shutdown);
        }

        let chunk_len = (buf.len() - offset).min(u32::MAX as usize) as u32;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        unsafe {
            ResetEvent(io_event);
        }
        ov.hEvent = io_event;

        let ok = unsafe {
            ReadFile(
                pipe,
                buf[offset..].as_mut_ptr(),
                chunk_len,
                ptr::null_mut(),
                &mut ov,
            )
        };

        let bytes_read = if ok != 0 {
            let mut transferred: u32 = 0;
            let res = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, TRUE) };
            if res == 0 {
                let code = unsafe { GetLastError() };
                if is_disconnect_error(code) {
                    return Ok(if offset == 0 {
                        ReadOutcome::Eof
                    } else {
                        ReadOutcome::Truncated
                    });
                }
                if code == ERROR_OPERATION_ABORTED {
                    return Ok(if shutdown.is_signaled() {
                        ReadOutcome::Shutdown
                    } else if offset == 0 {
                        ReadOutcome::Eof
                    } else {
                        ReadOutcome::Truncated
                    });
                }
                return Err(IpcError::Win32 {
                    op: "GetOverlappedResult(ReadFile)",
                    code,
                });
            }
            transferred
        } else {
            let code = unsafe { GetLastError() };
            if code == ERROR_IO_PENDING {
                let handles = [shutdown.raw(), io_event];
                let wait =
                    unsafe { WaitForMultipleObjects(2, handles.as_ptr(), FALSE, INFINITE) };
                if wait == WAIT_OBJECT_0 {
                    cancel_and_drain(pipe, &ov);
                    return Ok(ReadOutcome::Shutdown);
                }
                if wait == WAIT_OBJECT_0 + 1 {
                    let mut transferred: u32 = 0;
                    let res = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, TRUE) };
                    if res == 0 {
                        let err_code = unsafe { GetLastError() };
                        if is_disconnect_error(err_code) {
                            return Ok(if offset == 0 {
                                ReadOutcome::Eof
                            } else {
                                ReadOutcome::Truncated
                            });
                        }
                        if err_code == ERROR_OPERATION_ABORTED {
                            return Ok(if shutdown.is_signaled() {
                                ReadOutcome::Shutdown
                            } else if offset == 0 {
                                ReadOutcome::Eof
                            } else {
                                ReadOutcome::Truncated
                            });
                        }
                        return Err(IpcError::Win32 {
                            op: "GetOverlappedResult(ReadFile)",
                            code: err_code,
                        });
                    }
                    transferred
                } else {
                    let wait_err = last_win32_error("WaitForMultipleObjects");
                    cancel_and_drain(pipe, &ov);
                    return Err(wait_err);
                }
            } else if is_disconnect_error(code) {
                return Ok(if offset == 0 {
                    ReadOutcome::Eof
                } else {
                    ReadOutcome::Truncated
                });
            } else if code == ERROR_OPERATION_ABORTED {
                return Ok(if shutdown.is_signaled() {
                    ReadOutcome::Shutdown
                } else if offset == 0 {
                    ReadOutcome::Eof
                } else {
                    ReadOutcome::Truncated
                });
            } else {
                return Err(IpcError::Win32 { op: "ReadFile", code });
            }
        };

        if bytes_read == 0 {
            return Ok(if offset == 0 {
                ReadOutcome::Eof
            } else {
                ReadOutcome::Truncated
            });
        }
        offset += bytes_read as usize;
    }

    Ok(ReadOutcome::Done)
}

pub(crate) enum PayloadReadOutcome {
    Done,
    Eof,
    Truncated,
    Shutdown,
    AllocFailed(TryReserveError),
}

pub(crate) fn read_payload_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    shutdown: &ShutdownEvent,
    payload_len: usize,
    out: &mut Vec<u8>,
) -> Result<PayloadReadOutcome, IpcError> {
    out.clear();
    if payload_len == 0 {
        return Ok(PayloadReadOutcome::Done);
    }

    let mut step = os_page_size();
    while out.len() < payload_len {
        let remaining = payload_len - out.len();
        let chunk_len = remaining.min(step).min(u32::MAX as usize);
        let start = out.len();

        if let Err(err) = out.try_reserve(chunk_len) {
            return Ok(PayloadReadOutcome::AllocFailed(err));
        }
        out.resize(start + chunk_len, 0);

        match read_exact_overlapped(pipe, io_event, shutdown, &mut out[start..start + chunk_len])? {
            ReadOutcome::Done => {
                step = step.saturating_mul(2).min(u32::MAX as usize);
            }
            ReadOutcome::Eof => {
                return Ok(if start == 0 {
                    PayloadReadOutcome::Eof
                } else {
                    PayloadReadOutcome::Truncated
                });
            }
            ReadOutcome::Truncated => return Ok(PayloadReadOutcome::Truncated),
            ReadOutcome::Shutdown => return Ok(PayloadReadOutcome::Shutdown),
        }
    }

    Ok(PayloadReadOutcome::Done)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
    Done,
    Disconnected,
    Shutdown,
}

pub(crate) fn write_all_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    shutdown: &ShutdownEvent,
    buf: &[u8],
) -> Result<WriteOutcome, IpcError> {
    if buf.is_empty() {
        return Ok(WriteOutcome::Done);
    }

    let mut offset = 0usize;
    while offset < buf.len() {
        if shutdown.is_signaled() {
            return Ok(WriteOutcome::Shutdown);
        }

        let chunk_len = (buf.len() - offset).min(u32::MAX as usize) as u32;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        unsafe {
            ResetEvent(io_event);
        }
        ov.hEvent = io_event;

        let ok = unsafe {
            WriteFile(
                pipe,
                buf[offset..].as_ptr(),
                chunk_len,
                ptr::null_mut(),
                &mut ov,
            )
        };

        let bytes_written = if ok != 0 {
            let mut transferred: u32 = 0;
            let res = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, TRUE) };
            if res == 0 {
                let code = unsafe { GetLastError() };
                if is_disconnect_error(code) {
                    return Ok(WriteOutcome::Disconnected);
                }
                if code == ERROR_OPERATION_ABORTED {
                    return Ok(if shutdown.is_signaled() {
                        WriteOutcome::Shutdown
                    } else {
                        WriteOutcome::Disconnected
                    });
                }
                return Err(IpcError::Win32 {
                    op: "GetOverlappedResult(WriteFile)",
                    code,
                });
            }
            transferred
        } else {
            let code = unsafe { GetLastError() };
            if code == ERROR_IO_PENDING {
                let handles = [shutdown.raw(), io_event];
                let wait =
                    unsafe { WaitForMultipleObjects(2, handles.as_ptr(), FALSE, INFINITE) };
                if wait == WAIT_OBJECT_0 {
                    cancel_and_drain(pipe, &ov);
                    return Ok(WriteOutcome::Shutdown);
                }
                if wait == WAIT_OBJECT_0 + 1 {
                    let mut transferred: u32 = 0;
                    let res = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, TRUE) };
                    if res == 0 {
                        let err_code = unsafe { GetLastError() };
                        if is_disconnect_error(err_code) {
                            return Ok(WriteOutcome::Disconnected);
                        }
                        if err_code == ERROR_OPERATION_ABORTED {
                            return Ok(if shutdown.is_signaled() {
                                WriteOutcome::Shutdown
                            } else {
                                WriteOutcome::Disconnected
                            });
                        }
                        return Err(IpcError::Win32 {
                            op: "GetOverlappedResult(WriteFile)",
                            code: err_code,
                        });
                    }
                    transferred
                } else {
                    let wait_err = last_win32_error("WaitForMultipleObjects");
                    cancel_and_drain(pipe, &ov);
                    return Err(wait_err);
                }
            } else if is_disconnect_error(code) {
                return Ok(WriteOutcome::Disconnected);
            } else if code == ERROR_OPERATION_ABORTED {
                return Ok(if shutdown.is_signaled() {
                    WriteOutcome::Shutdown
                } else {
                    WriteOutcome::Disconnected
                });
            } else {
                return Err(IpcError::Win32 {
                    op: "WriteFile",
                    code,
                });
            }
        };

        if bytes_written == 0 {
            return Ok(WriteOutcome::Disconnected);
        }
        offset += bytes_written as usize;
    }

    Ok(WriteOutcome::Done)
}
