mod client;
mod error;
mod server;
mod win_pipe;

pub use client::PipeClient;
pub use error::IpcError;
pub use server::{FolderQueryResult, FolderStatsResult, IpcHandler, PipeServer};

#[cfg(test)]
mod tests {
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use fsi_core::protocol::{
        CMD_GET_FOLDER_SIZE, CMD_GET_TYPE_BREAKDOWN, EVERYTHING_COMPAT_PIPE_NAME, FrameHeader,
        STATUS_BAD_REQUEST, STATUS_INVALID_COMMAND, STATUS_OK,
    };
    use fsi_core::types::{
        DaemonStatusSnapshot, FolderStats, ScanMode, TypeBreakdown, VolumeState,
        VolumeStatusSnapshot,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, GetLastError,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows_sys::Win32::System::Pipes::{NMPWAIT_USE_DEFAULT_WAIT, WaitNamedPipeW};

    use super::*;
    use crate::win_pipe::{PipeSecurity, to_wide_null};

    static PIPE_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn unique_pipe_name() -> String {
        let pid = std::process::id();
        let seq = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(r"\\.\pipe\FolderSizeIndexTest_{pid}_{seq}")
    }

    struct MockHandler {
        rescans: Mutex<Vec<String>>,
    }

    impl MockHandler {
        fn new() -> Self {
            Self {
                rescans: Mutex::new(Vec::new()),
            }
        }
    }

    impl IpcHandler for MockHandler {
        fn get_folder_size(&self, path: &str) -> FolderQueryResult {
            if path == r"C:\Found" {
                FolderQueryResult::Found(123_456_789)
            } else if path == r"C:\Indexing" {
                FolderQueryResult::Indexing
            } else if path.starts_with(r"C:\Long\") {
                FolderQueryResult::Found(path.len() as u64)
            } else if let Some(rest) = path.strip_prefix(r"C:\Client\") {
                let id: u64 = rest.parse().unwrap_or(0);
                FolderQueryResult::Found(id * 1024 + 7)
            } else {
                FolderQueryResult::NotFound
            }
        }

        fn get_folder_stats(&self, path: &str) -> FolderStatsResult {
            if path == r"C:\Found" {
                FolderStatsResult::Found(FolderStats {
                    subtree_size: 123_456_789,
                    direct_size: 4_096,
                    file_count: 512,
                    dir_count: 24,
                })
            } else if path == r"C:\Indexing" {
                FolderStatsResult::Indexing
            } else {
                FolderStatsResult::NotFound
            }
        }

        fn get_status(&self) -> DaemonStatusSnapshot {
            DaemonStatusSnapshot {
                pid: std::process::id(),
                working_set_bytes: 16_000_000,
                private_bytes: 10_000_000,
                available_ram_bytes: 8_000_000_000,
                volumes: vec![VolumeStatusSnapshot {
                    root_path: "C:".to_string(),
                    state: VolumeState::Ready,
                    scan_mode: ScanMode::NtfsMft,
                    dir_count: 250,
                    file_count: 4_200,
                    total_bytes: 99_000_000,
                    db_bytes: 512_000,
                    next_usn: 65_536,
                }],
            }
        }

        fn rescan_volume(&self, volume_root: &str) -> Result<(), String> {
            if volume_root == "C:" {
                self.rescans.lock().unwrap().push(volume_root.to_string());
                Ok(())
            } else {
                Err(format!("unknown volume {volume_root}"))
            }
        }

        fn get_type_breakdown(
            &self,
            volume_root: &str,
            limit: Option<usize>,
        ) -> Result<Vec<TypeBreakdown>, String> {
            if volume_root != "C:" {
                return Err(format!("unknown volume {volume_root}"));
            }
            let mut items = vec![
                TypeBreakdown {
                    ext: "bin".to_string(),
                    total_size: 90_000,
                    file_count: 10,
                },
                TypeBreakdown {
                    ext: "txt".to_string(),
                    total_size: 30_000,
                    file_count: 40,
                },
                TypeBreakdown {
                    ext: "rs".to_string(),
                    total_size: 12_000,
                    file_count: 20,
                },
            ];
            if let Some(max_items) = limit {
                items.truncate(max_items);
            }
            Ok(items)
        }
    }

    #[test]
    fn persistent_client_handles_all_commands_and_unknown_command() {
        let pipe = unique_pipe_name();
        let handler = Arc::new(MockHandler::new());
        let server = PipeServer::start(vec![pipe.clone()], handler.clone()).unwrap();

        let mut client = PipeClient::connect(&pipe).unwrap();

        assert_eq!(
            client.get_folder_size(r"C:\Found").unwrap(),
            FolderQueryResult::Found(123_456_789)
        );
        assert_eq!(
            client.get_folder_size(r"C:\Missing").unwrap(),
            FolderQueryResult::NotFound
        );
        assert_eq!(
            client.get_folder_size(r"C:\Indexing").unwrap(),
            FolderQueryResult::Indexing
        );

        let (nul_hdr, nul_payload) = client
            .send_raw(CMD_GET_FOLDER_SIZE, b"C:\\Found\0")
            .unwrap();
        assert_eq!(nul_hdr.code, STATUS_OK);
        assert_eq!(nul_payload, 123_456_789u64.to_le_bytes());

        let long_path = format!(r"C:\Long\{}", "segment_".repeat(2_500));
        assert_eq!(
            client.get_folder_size(&long_path).unwrap(),
            FolderQueryResult::Found(long_path.len() as u64)
        );

        assert_eq!(
            client.get_folder_stats(r"C:\Found").unwrap(),
            FolderStatsResult::Found(FolderStats {
                subtree_size: 123_456_789,
                direct_size: 4_096,
                file_count: 512,
                dir_count: 24,
            })
        );
        assert_eq!(
            client.get_folder_stats(r"C:\Missing").unwrap(),
            FolderStatsResult::NotFound
        );
        assert_eq!(
            client.get_folder_stats(r"C:\Indexing").unwrap(),
            FolderStatsResult::Indexing
        );

        let status = client.get_status().unwrap();
        assert_eq!(status.pid, std::process::id());
        assert_eq!(status.volumes.len(), 1);
        assert_eq!(status.volumes[0].root_path, "C:");
        assert_eq!(status.volumes[0].state, VolumeState::Ready);
        assert_eq!(status.volumes[0].scan_mode, ScanMode::NtfsMft);

        client.rescan_volume("C:").unwrap();
        assert_eq!(*handler.rescans.lock().unwrap(), vec!["C:".to_string()]);

        let bad_rescan = client.rescan_volume("Z:").unwrap_err();
        assert!(matches!(
            bad_rescan,
            IpcError::ServerStatus(STATUS_BAD_REQUEST)
        ));

        let full_breakdown = client.get_type_breakdown("C:", None).unwrap();
        assert_eq!(full_breakdown.len(), 3);
        assert_eq!(full_breakdown[0].ext, "bin");

        let limited_breakdown = client.get_type_breakdown("C:", Some(2)).unwrap();
        assert_eq!(limited_breakdown.len(), 2);
        assert_eq!(limited_breakdown[1].ext, "txt");

        let (bad_limit_hdr, bad_limit_body) = client
            .send_raw(CMD_GET_TYPE_BREAKDOWN, b"C:\0not_a_number")
            .unwrap();
        assert_eq!(bad_limit_hdr.code, STATUS_BAD_REQUEST);
        assert!(!bad_limit_body.is_empty());

        let (unknown_hdr, unknown_body) = client.send_raw(9_999, b"ignored").unwrap();
        assert_eq!(unknown_hdr.code, STATUS_INVALID_COMMAND);
        assert!(unknown_body.is_empty());

        assert_eq!(
            client.get_folder_size(r"C:\Found").unwrap(),
            FolderQueryResult::Found(123_456_789)
        );

        drop(client);
        server.stop();
    }

    #[test]
    fn concurrent_multi_client_requests() {
        let pipe = unique_pipe_name();
        let handler = Arc::new(MockHandler::new());
        let server = PipeServer::start(vec![pipe.clone()], handler).unwrap();

        let client_count = 8usize;
        let barrier = Arc::new(Barrier::new(client_count));
        let mut threads = Vec::with_capacity(client_count);

        for id in 0..client_count {
            let pipe_name = pipe.clone();
            let start_barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                start_barrier.wait();
                let mut client = PipeClient::connect(&pipe_name).unwrap();
                for iter in 0..16u64 {
                    let key = (id as u64) * 100 + iter;
                    let path = format!(r"C:\Client\{key}");
                    assert_eq!(
                        client.get_folder_size(&path).unwrap(),
                        FolderQueryResult::Found(key * 1024 + 7)
                    );
                }
                let status = client.get_status().unwrap();
                assert_eq!(status.volumes.len(), 1);
                let breakdown = client.get_type_breakdown("C:", Some(1)).unwrap();
                assert_eq!(breakdown.len(), 1);
                assert_eq!(breakdown[0].ext, "bin");
            }));
        }

        for handle in threads {
            handle.join().unwrap();
        }

        server.stop();
    }

    #[test]
    fn simultaneous_multiple_pipe_names() {
        let primary = unique_pipe_name();
        let compat = unique_pipe_name();
        let handler = Arc::new(MockHandler::new());
        let server = PipeServer::start(vec![primary.clone(), compat.clone()], handler).unwrap();

        let mut c1 = PipeClient::connect(&primary).unwrap();
        let mut c2 = PipeClient::connect(&compat).unwrap();

        assert_eq!(
            c1.get_folder_size(r"C:\Found").unwrap(),
            FolderQueryResult::Found(123_456_789)
        );
        assert_eq!(
            c2.get_folder_size(r"C:\Found").unwrap(),
            FolderQueryResult::Found(123_456_789)
        );

        drop(c1);
        drop(c2);
        server.stop();
    }

    #[test]
    fn malformed_clients_do_not_disrupt_server() {
        let pipe = unique_pipe_name();
        let handler = Arc::new(MockHandler::new());
        let server = PipeServer::start(vec![pipe.clone()], handler).unwrap();
        let wide = to_wide_null(&pipe).unwrap();

        let open_raw = || loop {
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_READ_DATA | FILE_WRITE_DATA,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    ptr::null_mut(),
                )
            };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                return h;
            }
            let err = unsafe { GetLastError() };
            assert_eq!(err, ERROR_PIPE_BUSY, "unexpected CreateFileW error: {err}");
            let waited = unsafe { WaitNamedPipeW(wide.as_ptr(), NMPWAIT_USE_DEFAULT_WAIT) };
            if waited == 0 {
                let wait_err = unsafe { GetLastError() };
                assert!(
                    matches!(wait_err, ERROR_SEM_TIMEOUT | ERROR_PIPE_BUSY),
                    "WaitNamedPipeW failed with error {wait_err}"
                );
                thread::yield_now();
            }
        };

        let h_empty = open_raw();
        unsafe {
            CloseHandle(h_empty);
        }

        let h_trunc = open_raw();
        let partial = [1u8, 2, 3];
        let mut written = 0u32;
        unsafe {
            let _ = WriteFile(
                h_trunc,
                partial.as_ptr(),
                partial.len() as u32,
                &mut written,
                ptr::null_mut(),
            );
            CloseHandle(h_trunc);
        }

        let h_huge = open_raw();
        let huge_hdr = FrameHeader {
            code: CMD_GET_FOLDER_SIZE,
            size: 500_000_000,
        }
        .to_le_bytes();
        unsafe {
            let _ = WriteFile(
                h_huge,
                huge_hdr.as_ptr(),
                huge_hdr.len() as u32,
                &mut written,
                ptr::null_mut(),
            );
            CloseHandle(h_huge);
        }

        let mut client = PipeClient::connect(&pipe).unwrap();
        let (bad_utf8_hdr, _) = client
            .send_raw(CMD_GET_FOLDER_SIZE, &[0xFF, 0xFE, 0xFD])
            .unwrap();
        assert_eq!(bad_utf8_hdr.code, STATUS_BAD_REQUEST);

        assert_eq!(
            client.get_folder_size(r"C:\Found").unwrap(),
            FolderQueryResult::Found(123_456_789)
        );

        drop(client);
        server.stop();
    }

    #[test]
    fn clean_shutdown_while_idle_and_with_connected_client() {
        let missing = unique_pipe_name();
        assert!(matches!(
            PipeClient::connect(&missing),
            Err(IpcError::PipeNotFound)
        ));

        let idle_pipe = unique_pipe_name();
        let idle_server =
            PipeServer::start(vec![idle_pipe], Arc::new(MockHandler::new())).unwrap();
        let t0 = Instant::now();
        idle_server.stop();
        assert!(t0.elapsed() < Duration::from_secs(2));

        let active_pipe = unique_pipe_name();
        let active_server =
            PipeServer::start(vec![active_pipe.clone()], Arc::new(MockHandler::new())).unwrap();
        let mut client = PipeClient::connect(&active_pipe).unwrap();
        assert_eq!(
            client.get_folder_size(r"C:\Found").unwrap(),
            FolderQueryResult::Found(123_456_789)
        );

        let t1 = Instant::now();
        active_server.stop();
        assert!(t1.elapsed() < Duration::from_secs(2));

        let err = client.get_folder_size(r"C:\Found").unwrap_err();
        assert!(matches!(err, IpcError::Disconnected));
    }

    #[test]
    fn rejects_duplicate_first_pipe_instance_and_builds_compat_sddl() {
        assert!(PipeSecurity::for_pipe(EVERYTHING_COMPAT_PIPE_NAME).is_ok());

        let pipe = unique_pipe_name();
        let handler = Arc::new(MockHandler::new());
        let server = PipeServer::start(vec![pipe.clone()], handler.clone()).unwrap();

        let duplicate = PipeServer::start(vec![pipe], handler);
        assert!(matches!(
            duplicate,
            Err(IpcError::Win32 {
                op: "CreateNamedPipeW",
                code: ERROR_ACCESS_DENIED
            })
        ));

        server.stop();
    }
}
