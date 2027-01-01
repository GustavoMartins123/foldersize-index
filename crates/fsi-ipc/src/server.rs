use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use fsi_core::protocol::{
    CMD_GET_FOLDER_SIZE, CMD_GET_FOLDER_STATS, CMD_GET_TYPE_BREAKDOWN, CMD_RESCAN_VOLUME,
    CMD_STATUS, FRAME_HEADER_LEN, FrameHeader, STATUS_BAD_REQUEST, STATUS_INDEXING,
    STATUS_INTERNAL_ERROR, STATUS_INVALID_COMMAND, STATUS_NOT_FOUND, STATUS_OK,
    encode_folder_stats, encode_status, encode_type_breakdown,
};
use fsi_core::types::{DaemonStatusSnapshot, FolderStats, TypeBreakdown};
use windows_sys::Win32::Foundation::HANDLE;

use crate::error::IpcError;
use crate::win_pipe::{
    ConnectOutcome, OwnedHandle, PayloadReadOutcome, PipeSecurity, ReadOutcome, ShutdownEvent,
    WriteOutcome, connect_overlapped, create_manual_reset_event, create_pipe_instance,
    disconnect_pipe, os_page_size, read_exact_overlapped, read_payload_overlapped, to_wide_null,
    write_all_overlapped,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderQueryResult {
    Found(u64),
    NotFound,
    Indexing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderStatsResult {
    Found(FolderStats),
    NotFound,
    Indexing,
}

pub trait IpcHandler: Send + Sync + 'static {
    fn get_folder_size(&self, path: &str) -> FolderQueryResult;
    fn get_folder_stats(&self, path: &str) -> FolderStatsResult;
    fn get_status(&self) -> DaemonStatusSnapshot;
    fn rescan_volume(&self, volume_root: &str) -> Result<(), String>;
    fn get_type_breakdown(
        &self,
        volume_root: &str,
        limit: Option<usize>,
    ) -> Result<Vec<TypeBreakdown>, String>;
}

struct WorkerTracker {
    active: Mutex<usize>,
    all_done: Condvar,
}

impl WorkerTracker {
    fn new() -> Self {
        Self {
            active: Mutex::new(0),
            all_done: Condvar::new(),
        }
    }

    fn enter(self: &Arc<Self>) -> WorkerGuard {
        let mut count = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *count += 1;
        WorkerGuard {
            tracker: Arc::clone(self),
        }
    }

    fn wait_all_done(&self) {
        let mut count = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            count = self.all_done.wait(count).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct WorkerGuard {
    tracker: Arc<WorkerTracker>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let mut count = self.tracker.active.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.tracker.all_done.notify_all();
        }
    }
}

pub struct PipeServer {
    shutdown: Arc<ShutdownEvent>,
    workers: Arc<WorkerTracker>,
    listeners: Vec<JoinHandle<()>>,
    stopped: bool,
}

impl PipeServer {
    pub fn start(pipe_names: Vec<String>, handler: Arc<dyn IpcHandler>) -> Result<Self, IpcError> {
        let shutdown = Arc::new(ShutdownEvent::create()?);
        let workers = Arc::new(WorkerTracker::new());

        let mut prepared = Vec::with_capacity(pipe_names.len());
        for pipe_name in pipe_names {
            let security = Arc::new(PipeSecurity::for_pipe(&pipe_name)?);
            let wide_name = to_wide_null(&pipe_name)?;
            let first_pipe = create_pipe_instance(&wide_name, &security, true)?;
            let spare_pipe = create_pipe_instance(&wide_name, &security, false)?;
            prepared.push((pipe_name, wide_name, security, first_pipe, spare_pipe));
        }

        let mut listeners = Vec::with_capacity(prepared.len());
        for (idx, (pipe_name, wide_name, security, first_pipe, spare_pipe)) in
            prepared.into_iter().enumerate()
        {
            let listener_shutdown = Arc::clone(&shutdown);
            let listener_handler = Arc::clone(&handler);
            let listener_workers = Arc::clone(&workers);

            let spawn_res = thread::Builder::new()
                .name(format!("fsi-ipc-listener-{idx}"))
                .spawn(move || {
                    run_listener(
                        pipe_name,
                        wide_name,
                        first_pipe,
                        spare_pipe,
                        security,
                        listener_shutdown,
                        listener_handler,
                        listener_workers,
                    );
                });

            match spawn_res {
                Ok(handle) => listeners.push(handle),
                Err(err) => {
                    shutdown.signal();
                    for handle in listeners {
                        let _ = handle.join();
                    }
                    workers.wait_all_done();
                    return Err(IpcError::Io(err));
                }
            }
        }

        Ok(Self {
            shutdown,
            workers,
            listeners,
            stopped: false,
        })
    }

    pub fn stop(mut self) {
        self.shutdown_and_join();
    }

    fn shutdown_and_join(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.shutdown.signal();
        for handle in self.listeners.drain(..) {
            let _ = handle.join();
        }
        self.workers.wait_all_done();
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_listener(
    pipe_name: String,
    wide_name: Vec<u16>,
    first_pipe: OwnedHandle,
    second_pipe: OwnedHandle,
    security: Arc<PipeSecurity>,
    shutdown: Arc<ShutdownEvent>,
    handler: Arc<dyn IpcHandler>,
    workers: Arc<WorkerTracker>,
) {
    let connect_event = match create_manual_reset_event() {
        Ok(event) => event,
        Err(err) => {
            fsi_core::log_error!(
                "fsi-ipc",
                "failed to create connect event for {pipe_name}: {err}"
            );
            return;
        }
    };

    let mut active_pipe = Some(first_pipe);
    let mut spare_pipe = Some(second_pipe);

    while !shutdown.is_signaled() {
        let pipe = match active_pipe.take().or_else(|| spare_pipe.take()) {
            Some(pipe) => pipe,
            None => match create_pipe_instance(&wide_name, &security, false) {
                Ok(pipe) => pipe,
                Err(err) => {
                    fsi_core::log_error!(
                        "fsi-ipc",
                        "failed to create pipe instance for {pipe_name}: {err}"
                    );
                    break;
                }
            },
        };

        if spare_pipe.is_none() {
            match create_pipe_instance(&wide_name, &security, false) {
                Ok(next_spare) => spare_pipe = Some(next_spare),
                Err(err) => {
                    fsi_core::log_warn!(
                        "fsi-ipc",
                        "failed to replenish spare pipe instance on {pipe_name}: {err}"
                    );
                }
            }
        }

        match connect_overlapped(pipe.raw(), connect_event.raw(), &shutdown) {
            Ok(ConnectOutcome::Shutdown) => {
                disconnect_pipe(pipe.raw());
                break;
            }
            Ok(ConnectOutcome::ClientAborted) => {
                fsi_core::log_debug!(
                    "fsi-ipc",
                    "client disconnected before handshake on {pipe_name}"
                );
                disconnect_pipe(pipe.raw());
                active_pipe = spare_pipe.take();
            }
            Ok(ConnectOutcome::Connected) => {
                if shutdown.is_signaled() {
                    disconnect_pipe(pipe.raw());
                    break;
                }

                active_pipe = spare_pipe.take();
                match create_pipe_instance(&wide_name, &security, false) {
                    Ok(next_spare) => spare_pipe = Some(next_spare),
                    Err(err) => {
                        fsi_core::log_warn!(
                            "fsi-ipc",
                            "failed to pre-create spare pipe instance on {pipe_name}: {err}"
                        );
                    }
                }

                let client_handler = Arc::clone(&handler);
                let client_shutdown = Arc::clone(&shutdown);
                let client_pipe_name = pipe_name.clone();
                let guard = workers.enter();

                let spawn_res = thread::Builder::new()
                    .name("fsi-ipc-client".to_string())
                    .spawn(move || {
                        serve_client(
                            pipe,
                            client_pipe_name,
                            client_handler,
                            client_shutdown,
                            guard,
                        );
                    });

                if let Err(err) = spawn_res {
                    fsi_core::log_error!(
                        "fsi-ipc",
                        "failed to spawn client handler thread for {pipe_name}: {err}"
                    );
                }
            }
            Err(err) => {
                if shutdown.is_signaled() {
                    break;
                }
                fsi_core::log_warn!(
                    "fsi-ipc",
                    "ConnectNamedPipe error on {pipe_name}: {err}"
                );
                disconnect_pipe(pipe.raw());
                active_pipe = spare_pipe.take();
            }
        }
    }

    if let Some(pipe) = active_pipe.take() {
        disconnect_pipe(pipe.raw());
    }
    if let Some(pipe) = spare_pipe.take() {
        disconnect_pipe(pipe.raw());
    }
}

fn serve_client(
    pipe: OwnedHandle,
    pipe_name: String,
    handler: Arc<dyn IpcHandler>,
    shutdown: Arc<ShutdownEvent>,
    _guard: WorkerGuard,
) {
    let io_event = match create_manual_reset_event() {
        Ok(event) => event,
        Err(err) => {
            fsi_core::log_error!(
                "fsi-ipc",
                "failed to create client I/O event for {pipe_name}: {err}"
            );
            disconnect_pipe(pipe.raw());
            return;
        }
    };

    let page_size = os_page_size();
    let mut header_bytes = [0u8; FRAME_HEADER_LEN];
    let mut req_buf = Vec::new();

    while !shutdown.is_signaled() {
        match read_exact_overlapped(pipe.raw(), io_event.raw(), &shutdown, &mut header_bytes) {
            Ok(ReadOutcome::Done) => {}
            Ok(ReadOutcome::Eof) => {
                fsi_core::log_debug!("fsi-ipc", "client closed connection on {pipe_name}");
                break;
            }
            Ok(ReadOutcome::Truncated) => {
                fsi_core::log_warn!("fsi-ipc", "client sent truncated frame header on {pipe_name}");
                break;
            }
            Ok(ReadOutcome::Shutdown) => break,
            Err(err) => {
                fsi_core::log_warn!(
                    "fsi-ipc",
                    "failed to read frame header on {pipe_name}: {err}"
                );
                break;
            }
        }

        let header = FrameHeader::from_le_bytes(header_bytes);

        match read_payload_overlapped(
            pipe.raw(),
            io_event.raw(),
            &shutdown,
            header.size as usize,
            &mut req_buf,
        ) {
            Ok(PayloadReadOutcome::Done) => {}
            Ok(PayloadReadOutcome::Eof | PayloadReadOutcome::Truncated) => {
                fsi_core::log_warn!(
                    "fsi-ipc",
                    "client disconnected mid-payload (expected {} bytes) on {pipe_name}",
                    header.size
                );
                break;
            }
            Ok(PayloadReadOutcome::Shutdown) => break,
            Ok(PayloadReadOutcome::AllocFailed(err)) => {
                fsi_core::log_warn!(
                    "fsi-ipc",
                    "cannot allocate {} bytes for request payload on {pipe_name}: {err}",
                    header.size
                );
                break;
            }
            Err(err) => {
                fsi_core::log_warn!(
                    "fsi-ipc",
                    "failed to read frame payload on {pipe_name}: {err}"
                );
                break;
            }
        }

        let response = match catch_unwind(AssertUnwindSafe(|| {
            dispatch_request(handler.as_ref(), header.code, &req_buf)
        })) {
            Ok(frame) => frame,
            Err(_) => {
                fsi_core::log_error!(
                    "fsi-ipc",
                    "IPC handler panicked while handling command {} on {pipe_name}",
                    header.code
                );
                ResponseFrame::empty(STATUS_INTERNAL_ERROR)
            }
        };

        match write_response(pipe.raw(), io_event.raw(), &shutdown, &response) {
            Ok(WriteOutcome::Done) => {}
            Ok(WriteOutcome::Disconnected) => {
                fsi_core::log_debug!(
                    "fsi-ipc",
                    "client disconnected while writing response on {pipe_name}"
                );
                break;
            }
            Ok(WriteOutcome::Shutdown) => break,
            Err(err) => {
                fsi_core::log_warn!(
                    "fsi-ipc",
                    "failed to write response on {pipe_name}: {err}"
                );
                break;
            }
        }

        if req_buf.capacity() > page_size {
            req_buf.clear();
            req_buf.shrink_to(page_size);
        }
    }

    disconnect_pipe(pipe.raw());
}

enum ResponseFrame {
    Inline {
        buf: [u8; 40],
        len: usize,
    },
    Parts {
        header: [u8; FRAME_HEADER_LEN],
        payload: Vec<u8>,
    },
}

impl ResponseFrame {
    fn empty(code: u32) -> Self {
        let mut buf = [0u8; 40];
        let hdr = FrameHeader { code, size: 0 }.to_le_bytes();
        buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        Self::Inline {
            buf,
            len: FRAME_HEADER_LEN,
        }
    }

    fn u64_ok(value: u64) -> Self {
        let mut buf = [0u8; 40];
        let hdr = FrameHeader {
            code: STATUS_OK,
            size: 8,
        }
        .to_le_bytes();
        buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 8].copy_from_slice(&value.to_le_bytes());
        Self::Inline {
            buf,
            len: FRAME_HEADER_LEN + 8,
        }
    }

    fn stats_ok(stats: FolderStats) -> Self {
        let mut buf = [0u8; 40];
        let hdr = FrameHeader {
            code: STATUS_OK,
            size: 32,
        }
        .to_le_bytes();
        buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 32].copy_from_slice(&encode_folder_stats(stats));
        Self::Inline {
            buf,
            len: FRAME_HEADER_LEN + 32,
        }
    }

    fn from_static_str(code: u32, msg: &'static str) -> Self {
        let bytes = msg.as_bytes();
        if bytes.len() <= 40 - FRAME_HEADER_LEN {
            let mut buf = [0u8; 40];
            let hdr = FrameHeader {
                code,
                size: bytes.len() as u32,
            }
            .to_le_bytes();
            buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
            buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + bytes.len()].copy_from_slice(bytes);
            return Self::Inline {
                buf,
                len: FRAME_HEADER_LEN + bytes.len(),
            };
        }
        Self::from_vec(code, bytes.to_vec())
    }

    fn from_vec(code: u32, payload: Vec<u8>) -> Self {
        if payload.is_empty() {
            return Self::empty(code);
        }
        let Ok(size) = u32::try_from(payload.len()) else {
            fsi_core::log_error!(
                "fsi-ipc",
                "response payload length {} exceeds u32 frame limit",
                payload.len()
            );
            return Self::empty(STATUS_INTERNAL_ERROR);
        };
        Self::Parts {
            header: FrameHeader { code, size }.to_le_bytes(),
            payload,
        }
    }
}

fn write_response(
    pipe: HANDLE,
    io_event: HANDLE,
    shutdown: &ShutdownEvent,
    response: &ResponseFrame,
) -> Result<WriteOutcome, IpcError> {
    match response {
        ResponseFrame::Inline { buf, len } => {
            write_all_overlapped(pipe, io_event, shutdown, &buf[..*len])
        }
        ResponseFrame::Parts { header, payload } => {
            match write_all_overlapped(pipe, io_event, shutdown, header)? {
                WriteOutcome::Done => write_all_overlapped(pipe, io_event, shutdown, payload),
                other => Ok(other),
            }
        }
    }
}

fn strip_trailing_nuls(payload: &[u8]) -> &[u8] {
    match payload.iter().rposition(|&b| b != 0) {
        Some(idx) => &payload[..=idx],
        None => &[],
    }
}

fn parse_utf8_payload(payload: &[u8]) -> Result<&str, &'static str> {
    std::str::from_utf8(strip_trailing_nuls(payload)).map_err(|_| "invalid UTF-8 payload")
}

fn parse_type_breakdown_payload(payload: &[u8]) -> Result<(&str, Option<usize>), &'static str> {
    let text = parse_utf8_payload(payload)?;
    match text.split_once('\0') {
        Some((volume_root, limit_raw)) => {
            if limit_raw.is_empty() {
                Ok((volume_root, None))
            } else {
                let limit = limit_raw
                    .parse::<usize>()
                    .map_err(|_| "invalid type breakdown limit")?;
                Ok((volume_root, Some(limit)))
            }
        }
        None => Ok((text, None)),
    }
}

fn dispatch_request(handler: &dyn IpcHandler, code: u32, payload: &[u8]) -> ResponseFrame {
    match code {
        CMD_GET_FOLDER_SIZE => match parse_utf8_payload(payload) {
            Ok(path) => match handler.get_folder_size(path) {
                FolderQueryResult::Found(bytes) => ResponseFrame::u64_ok(bytes),
                FolderQueryResult::NotFound => ResponseFrame::empty(STATUS_NOT_FOUND),
                FolderQueryResult::Indexing => ResponseFrame::empty(STATUS_INDEXING),
            },
            Err(msg) => ResponseFrame::from_static_str(STATUS_BAD_REQUEST, msg),
        },
        CMD_GET_FOLDER_STATS => match parse_utf8_payload(payload) {
            Ok(path) => match handler.get_folder_stats(path) {
                FolderStatsResult::Found(stats) => ResponseFrame::stats_ok(stats),
                FolderStatsResult::NotFound => ResponseFrame::empty(STATUS_NOT_FOUND),
                FolderStatsResult::Indexing => ResponseFrame::empty(STATUS_INDEXING),
            },
            Err(msg) => ResponseFrame::from_static_str(STATUS_BAD_REQUEST, msg),
        },
        CMD_STATUS => {
            let snapshot = handler.get_status();
            let encoded = encode_status(&snapshot);
            ResponseFrame::from_vec(STATUS_OK, encoded)
        }
        CMD_RESCAN_VOLUME => match parse_utf8_payload(payload) {
            Ok(root) => match handler.rescan_volume(root) {
                Ok(()) => ResponseFrame::empty(STATUS_OK),
                Err(msg) => ResponseFrame::from_vec(STATUS_BAD_REQUEST, msg.into_bytes()),
            },
            Err(msg) => ResponseFrame::from_static_str(STATUS_BAD_REQUEST, msg),
        },
        CMD_GET_TYPE_BREAKDOWN => match parse_type_breakdown_payload(payload) {
            Ok((root, limit)) => match handler.get_type_breakdown(root, limit) {
                Ok(items) => {
                    let encoded = encode_type_breakdown(&items);
                    ResponseFrame::from_vec(STATUS_OK, encoded)
                }
                Err(msg) => ResponseFrame::from_vec(STATUS_BAD_REQUEST, msg.into_bytes()),
            },
            Err(msg) => ResponseFrame::from_static_str(STATUS_BAD_REQUEST, msg),
        },
        _ => ResponseFrame::empty(STATUS_INVALID_COMMAND),
    }
}
