use std::fmt;
use std::io;

use windows_sys::Win32::Foundation::GetLastError;

#[derive(Debug)]
pub enum IpcError {
    PipeNotFound,
    Disconnected,
    ServerStatus(u32),
    InvalidResponse(String),
    Win32 { op: &'static str, code: u32 },
    Io(io::Error),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PipeNotFound => write!(f, "named pipe not found"),
            Self::Disconnected => write!(f, "named pipe peer disconnected"),
            Self::ServerStatus(code) => write!(f, "IPC server returned status {code}"),
            Self::InvalidResponse(msg) => write!(f, "invalid IPC response: {msg}"),
            Self::Win32 { op, code } => write!(f, "Win32 {op} failed with error code {code}"),
            Self::Io(err) => write!(f, "IPC I/O error: {err}"),
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for IpcError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

pub(crate) fn last_win32_error(op: &'static str) -> IpcError {
    let code = unsafe { GetLastError() };
    IpcError::Win32 { op, code }
}
