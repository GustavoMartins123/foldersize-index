use std::collections::HashMap;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fsi_core::memory::{OsMemoryPressureWatcher, query_process_memory};
use fsi_core::path::{db_filename_for_volume, split_windows_path};
use fsi_core::protocol::EVERYTHING_COMPAT_PIPE_NAME;
use fsi_core::types::{
    DaemonStatusSnapshot, DirRecord, ExtraLinkRecord, FileRecord, FolderStats, ScanMode,
    TypeBreakdown, VolumeMetadata, VolumeState, VolumeStatusSnapshot,
};
use fsi_core::{log_debug, log_error, log_info, log_warn};
use fsi_ipc::{FolderQueryResult, FolderStatsResult, IpcHandler, PipeServer};
use fsi_ntfs::NtfsError;
use fsi_ntfs::mft_scanner::{
    NtfsVolumeGeometry, ScanSink, VolumeHandle, open_volume_handle, query_ntfs_volume_geometry,
    scan_ntfs_volume_mft,
};
use fsi_ntfs::usn_watcher::{UsnJournalState, poll_usn_batch};
use fsi_ntfs::volume::discover_fixed_volumes;
use fsi_ntfs::walk_scanner::{DirectoryChangeWatcher, scan_directory_walk};
use fsi_store::{BulkIngestor, StoreError, VolumeStore};

use crate::cli::{RunOptions, normalize_volume_spec};

#[derive(Debug, Clone, Copy)]
struct VolumeRuntimeInfo {
    state: VolumeState,
    scan_mode: ScanMode,
    db_ready: bool,
}

#[derive(Clone)]
enum VolumeSource {
    WindowsVolume { is_ntfs: bool, serial: u64 },
    #[cfg_attr(not(test), allow(dead_code))]
    Directory { root_dir: PathBuf },
}

struct VolumeEntry {
    root_path: String,
    db_path: PathBuf,
    source: VolumeSource,
    runtime: RwLock<VolumeRuntimeInfo>,
    readers: Mutex<Vec<VolumeStore>>,
    rescan_requested: AtomicBool,
    wake_lock: Mutex<u64>,
    wake_cv: Condvar,
    pressure_watcher: Option<OsMemoryPressureWatcher>,
}

impl VolumeEntry {
    fn new(root_path: String, db_path: PathBuf, source: VolumeSource) -> Self {
        let initial_mode = match &source {
            VolumeSource::WindowsVolume { is_ntfs: true, .. } => ScanMode::NtfsMft,
            _ => ScanMode::DirectoryWalk,
        };
        Self {
            root_path,
            db_path,
            source,
            runtime: RwLock::new(VolumeRuntimeInfo {
                state: VolumeState::Pending,
                scan_mode: initial_mode,
                db_ready: false,
            }),
            readers: Mutex::new(Vec::new()),
            rescan_requested: AtomicBool::new(false),
            wake_lock: Mutex::new(0),
            wake_cv: Condvar::new(),
            pressure_watcher: OsMemoryPressureWatcher::new(),
        }
    }

    fn runtime_info(&self) -> VolumeRuntimeInfo {
        *self
            .runtime
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_runtime(&self, state: VolumeState, scan_mode: ScanMode, db_ready: bool) {
        let mut info = self
            .runtime
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        info.state = state;
        info.scan_mode = scan_mode;
        info.db_ready = db_ready;
    }

    fn set_db_ready(&self, ready: bool) {
        let mut info = self
            .runtime
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        info.db_ready = ready;
    }

    fn is_low_memory(&self) -> bool {
        self.pressure_watcher
            .as_ref()
            .is_some_and(OsMemoryPressureWatcher::is_low_memory)
    }

    fn clear_idle_readers(&self) {
        let drained: Vec<VolumeStore> = {
            let mut pool = self
                .readers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *pool)
        };
        for store in drained {
            let _ = store.shrink_memory(true);
            drop(store);
        }
    }

    fn with_reader<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&VolumeStore) -> Result<T, StoreError>,
    {
        let pooled = self
            .readers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();
        let store = match pooled {
            Some(existing) => existing,
            None => VolumeStore::open_read_only(&self.db_path, &self.root_path)?,
        };
        let result = f(&store);
        if self.is_low_memory() {
            let _ = store.shrink_memory(true);
            drop(store);
        } else {
            self.readers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(store);
        }
        result
    }

    fn request_rescan(&self) {
        self.rescan_requested.store(true, Ordering::SeqCst);
        self.notify_wake();
    }

    fn notify_wake(&self) {
        let mut seq = self
            .wake_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *seq = seq.wrapping_add(1);
        self.wake_cv.notify_all();
    }

    fn wait_for_wake(&self, stop_flag: &AtomicBool) {
        let mut seq = self
            .wake_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let observed = *seq;
        while *seq == observed
            && !stop_flag.load(Ordering::Relaxed)
            && !self.rescan_requested.load(Ordering::Relaxed)
        {
            seq = self
                .wake_cv
                .wait(seq)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

pub struct Coordinator {
    volumes: Vec<Arc<VolumeEntry>>,
    volume_map: HashMap<String, Arc<VolumeEntry>>,
}

impl Coordinator {
    fn from_entries(entries: Vec<Arc<VolumeEntry>>) -> Self {
        let mut volume_map = HashMap::with_capacity(entries.len());
        for entry in &entries {
            volume_map.insert(entry.root_path.to_ascii_uppercase(), Arc::clone(entry));
        }
        Self {
            volumes: entries,
            volume_map,
        }
    }

    fn wake_all(&self) {
        for entry in &self.volumes {
            entry.notify_wake();
        }
    }

    fn clear_all_idle_readers(&self) {
        for entry in &self.volumes {
            entry.clear_idle_readers();
        }
    }
}

impl IpcHandler for Coordinator {
    fn get_folder_size(&self, path: &str) -> FolderQueryResult {
        let Some(split) = split_windows_path(path) else {
            return FolderQueryResult::NotFound;
        };
        let Some(entry) = self.volume_map.get(&split.volume_root) else {
            return FolderQueryResult::NotFound;
        };
        let info = entry.runtime_info();
        if matches!(info.state, VolumeState::Pending | VolumeState::Scanning) {
            return FolderQueryResult::Indexing;
        }
        if !info.db_ready {
            return FolderQueryResult::NotFound;
        }

        let res = entry.with_reader(|store| {
            let meta_state = store.read_metadata().map(|m| m.state).ok();
            if matches!(
                meta_state,
                Some(VolumeState::Pending | VolumeState::Scanning)
            ) {
                return Ok(Err(()));
            }
            store.query_folder_size(&split.segments).map(Ok)
        });

        match res {
            Ok(Err(())) => FolderQueryResult::Indexing,
            Ok(Ok(Some(bytes))) => FolderQueryResult::Found(bytes),
            Ok(Ok(None)) => FolderQueryResult::NotFound,
            Err(err) => {
                if matches!(
                    entry.runtime_info().state,
                    VolumeState::Pending | VolumeState::Scanning
                ) {
                    FolderQueryResult::Indexing
                } else {
                    log_warn!(
                        "daemon",
                        "read query failed for '{path}' on {}: {err}",
                        entry.root_path
                    );
                    FolderQueryResult::NotFound
                }
            }
        }
    }

    fn get_folder_stats(&self, path: &str) -> FolderStatsResult {
        let Some(split) = split_windows_path(path) else {
            return FolderStatsResult::NotFound;
        };
        let Some(entry) = self.volume_map.get(&split.volume_root) else {
            return FolderStatsResult::NotFound;
        };
        let info = entry.runtime_info();
        if matches!(info.state, VolumeState::Pending | VolumeState::Scanning) {
            return FolderStatsResult::Indexing;
        }
        if !info.db_ready {
            return FolderStatsResult::NotFound;
        }

        let res = entry.with_reader(|store| {
            let meta_state = store.read_metadata().map(|m| m.state).ok();
            if matches!(
                meta_state,
                Some(VolumeState::Pending | VolumeState::Scanning)
            ) {
                return Ok(Err(()));
            }
            store.query_folder_stats(&split.segments).map(Ok)
        });

        match res {
            Ok(Err(())) => FolderStatsResult::Indexing,
            Ok(Ok(Some(stats))) => FolderStatsResult::Found(stats),
            Ok(Ok(None)) => FolderStatsResult::NotFound,
            Err(err) => {
                if matches!(
                    entry.runtime_info().state,
                    VolumeState::Pending | VolumeState::Scanning
                ) {
                    FolderStatsResult::Indexing
                } else {
                    log_warn!(
                        "daemon",
                        "stats query failed for '{path}' on {}: {err}",
                        entry.root_path
                    );
                    FolderStatsResult::NotFound
                }
            }
        }
    }

    fn get_status(&self) -> DaemonStatusSnapshot {
        let mem = query_process_memory();
        let mut volumes = Vec::with_capacity(self.volumes.len());

        for entry in &self.volumes {
            let info = entry.runtime_info();
            let snapshot = if info.db_ready {
                match entry.with_reader(|store| store.status_snapshot()) {
                    Ok(mut snap) => {
                        if matches!(
                            info.state,
                            VolumeState::Pending | VolumeState::Scanning | VolumeState::Degraded
                        ) {
                            snap.state = info.state;
                            snap.scan_mode = info.scan_mode;
                        }
                        snap
                    }
                    Err(_) => fallback_volume_snapshot(entry, info),
                }
            } else {
                fallback_volume_snapshot(entry, info)
            };
            volumes.push(snapshot);
        }

        DaemonStatusSnapshot {
            pid: std::process::id(),
            working_set_bytes: mem.working_set_bytes,
            private_bytes: mem.private_bytes,
            available_ram_bytes: mem.available_phys_bytes,
            volumes,
        }
    }

    fn rescan_volume(&self, volume_root: &str) -> Result<(), String> {
        let normalized = normalize_volume_spec(volume_root)?;
        let Some(entry) = self.volume_map.get(&normalized) else {
            return Err(format!("unknown volume: {normalized}"));
        };
        entry.request_rescan();
        log_info!("daemon", "rescan requested for volume {normalized}");
        Ok(())
    }

    fn get_type_breakdown(
        &self,
        volume_root: &str,
        limit: Option<usize>,
    ) -> Result<Vec<TypeBreakdown>, String> {
        let normalized = normalize_volume_spec(volume_root)?;
        let Some(entry) = self.volume_map.get(&normalized) else {
            return Err(format!("unknown volume: {normalized}"));
        };
        let info = entry.runtime_info();
        if matches!(info.state, VolumeState::Pending | VolumeState::Scanning) {
            return Err(format!("volume {normalized} is currently indexing"));
        }
        if !info.db_ready {
            return Err(format!("volume {normalized} has no index database yet"));
        }
        entry
            .with_reader(|store| store.query_type_breakdown(limit))
            .map_err(|err| err.to_string())
    }
}

fn fallback_volume_snapshot(entry: &VolumeEntry, info: VolumeRuntimeInfo) -> VolumeStatusSnapshot {
    let db_bytes = db_disk_bytes(&entry.db_path);
    VolumeStatusSnapshot {
        root_path: entry.root_path.clone(),
        state: info.state,
        scan_mode: info.scan_mode,
        dir_count: 0,
        file_count: 0,
        total_bytes: 0,
        db_bytes,
        next_usn: 0,
    }
}

fn db_disk_bytes(db_path: &Path) -> u64 {
    let main_bytes = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_bytes = std::fs::metadata(PathBuf::from(wal_os))
        .map(|m| m.len())
        .unwrap_or(0);
    let mut shm_os = db_path.as_os_str().to_os_string();
    shm_os.push("-shm");
    let shm_bytes = std::fs::metadata(PathBuf::from(shm_os))
        .map(|m| m.len())
        .unwrap_or(0);
    main_bytes
        .saturating_add(wal_bytes)
        .saturating_add(shm_bytes)
}

struct IngestorSink<'a, 'b> {
    ingestor: &'b mut BulkIngestor<'a>,
    stop_flag: &'b AtomicBool,
    stopped: bool,
}

impl<'a, 'b> IngestorSink<'a, 'b> {
    fn new(ingestor: &'b mut BulkIngestor<'a>, stop_flag: &'b AtomicBool) -> Self {
        Self {
            ingestor,
            stop_flag,
            stopped: false,
        }
    }

    fn check_stop(&mut self) -> Result<(), String> {
        if self.stop_flag.load(Ordering::Relaxed) {
            self.stopped = true;
            return Err("scan interrupted by shutdown".to_string());
        }
        Ok(())
    }
}

impl ScanSink for IngestorSink<'_, '_> {
    fn on_dir(&mut self, rec: DirRecord) -> Result<(), String> {
        self.check_stop()?;
        self.ingestor.push_dir(&rec).map_err(|err| err.to_string())
    }

    fn on_file(&mut self, rec: FileRecord) -> Result<(), String> {
        self.check_stop()?;
        self.ingestor.push_file(&rec).map_err(|err| err.to_string())
    }

    fn on_extra_link(&mut self, rec: ExtraLinkRecord) -> Result<(), String> {
        self.check_stop()?;
        self.ingestor
            .push_extra_link(&rec)
            .map_err(|err| err.to_string())
    }
}

enum ActiveWatcher {
    Ntfs {
        handle: VolumeHandle,
        geom: NtfsVolumeGeometry,
        usn_state: UsnJournalState,
    },
    Walk {
        watcher: Option<DirectoryChangeWatcher>,
    },
    Idle,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn run_daemon(opts: RunOptions, stop_flag: Arc<AtomicBool>) -> io::Result<()> {
    std::fs::create_dir_all(&opts.db_dir)?;

    let filter = if opts.volumes.is_empty() {
        None
    } else {
        Some(opts.volumes.as_slice())
    };
    let discovered = discover_fixed_volumes(filter);
    for requested in &opts.volumes {
        if !discovered
            .iter()
            .any(|vol| vol.root_path.eq_ignore_ascii_case(requested))
        {
            log_warn!(
                "daemon",
                "requested volume {requested} was not discovered as a fixed local volume"
            );
        }
    }
    if discovered.is_empty() {
        log_warn!(
            "daemon",
            "no matching fixed volumes discovered; serving status only"
        );
    }

    let entries: Vec<Arc<VolumeEntry>> = discovered
        .into_iter()
        .map(|vol| {
            let db_path = opts.db_dir.join(db_filename_for_volume(&vol.root_path));
            Arc::new(VolumeEntry::new(
                vol.root_path,
                db_path,
                VolumeSource::WindowsVolume {
                    is_ntfs: vol.is_ntfs,
                    serial: vol.volume_serial,
                },
            ))
        })
        .collect();

    let coordinator = Arc::new(Coordinator::from_entries(entries));

    let mut pipe_names = vec![opts.pipe_name.clone()];
    if opts.compat_everything_ipc
        && !opts
            .pipe_name
            .eq_ignore_ascii_case(EVERYTHING_COMPAT_PIPE_NAME)
    {
        pipe_names.push(EVERYTHING_COMPAT_PIPE_NAME.to_string());
    }

    let server = PipeServer::start(
        pipe_names.clone(),
        Arc::clone(&coordinator) as Arc<dyn IpcHandler>,
    )
    .map_err(|err| io::Error::other(format!("failed to start named pipe server: {err}")))?;

    log_info!(
        "daemon",
        "listening on {} for {} volume(s)",
        pipe_names.join(", "),
        coordinator.volumes.len()
    );

    let batch_interval = Duration::from_millis(opts.batch_interval_ms);
    let mut workers: Vec<JoinHandle<()>> = Vec::with_capacity(coordinator.volumes.len());

    for entry in &coordinator.volumes {
        let vol_entry = Arc::clone(entry);
        let vol_stop = Arc::clone(&stop_flag);
        let walk_fallback = opts.walk_fallback;
        let thread_name = format!("fsi-vol-{}", vol_entry.root_path.trim_end_matches(':'));
        let spawned = thread::Builder::new().name(thread_name).spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(|| {
                run_volume_worker(&vol_entry, batch_interval, walk_fallback, &vol_stop);
            }));
            if res.is_err() {
                let info = vol_entry.runtime_info();
                vol_entry.set_runtime(VolumeState::Degraded, info.scan_mode, info.db_ready);
                log_error!(
                    "daemon",
                    "volume worker panicked for {}; isolated as degraded",
                    vol_entry.root_path
                );
            }
        });

        match spawned {
            Ok(handle) => workers.push(handle),
            Err(err) => {
                let info = entry.runtime_info();
                entry.set_runtime(VolumeState::Degraded, info.scan_mode, info.db_ready);
                log_error!(
                    "daemon",
                    "failed to spawn worker thread for {}: {err}",
                    entry.root_path
                );
            }
        }
    }

    let pressure_watcher = OsMemoryPressureWatcher::new();
    while !stop_flag.load(Ordering::Relaxed) {
        if pressure_watcher
            .as_ref()
            .is_some_and(OsMemoryPressureWatcher::is_low_memory)
        {
            coordinator.clear_all_idle_readers();
        }
        thread::sleep(Duration::from_millis(100));
    }

    coordinator.wake_all();
    server.stop();
    for handle in workers {
        let _ = handle.join();
    }
    coordinator.clear_all_idle_readers();

    log_info!("daemon", "shutdown complete");
    Ok(())
}

fn run_volume_worker(
    entry: &VolumeEntry,
    batch_interval: Duration,
    walk_fallback: bool,
    stop_flag: &AtomicBool,
) {
    let mut store = match VolumeStore::open(&entry.db_path, &entry.root_path) {
        Ok(store) => store,
        Err(err) => {
            let info = entry.runtime_info();
            entry.set_runtime(VolumeState::Degraded, info.scan_mode, false);
            log_error!(
                "daemon",
                "failed to open store for {} at '{}': {err}",
                entry.root_path,
                entry.db_path.display()
            );
            return;
        }
    };
    if let Err(err) = store.checkpoint_truncate() {
        log_warn!(
            "daemon",
            "startup WAL checkpoint skipped on {}: {err}",
            entry.root_path
        );
    }
    entry.set_db_ready(true);

    let mut active = initialize_volume(entry, &mut store, walk_fallback, stop_flag);

    while !stop_flag.load(Ordering::Relaxed) {
        if entry.is_low_memory() {
            let _ = store.shrink_memory(true);
            entry.clear_idle_readers();
        }

        if entry.rescan_requested.swap(false, Ordering::SeqCst) {
            active = perform_volume_scan(entry, &mut store, walk_fallback, stop_flag);
            continue;
        }

        match &mut active {
            ActiveWatcher::Ntfs {
                handle,
                geom,
                usn_state,
            } => {
                let prev_usn_state = *usn_state;
                match poll_usn_batch(
                    handle.raw(),
                    usn_state,
                    geom.bytes_per_file_record,
                    geom.bytes_per_sector,
                    batch_interval,
                    stop_flag,
                ) {
                    Ok(batch) => {
                        if !batch.changes.is_empty() {
                            if let Err(err) = store.apply_usn_batch(&batch) {
                                *usn_state = prev_usn_state;
                                log_error!(
                                    "daemon",
                                    "failed to apply USN batch ({} changes) on {}: {err}; restored cursor to {} and marking degraded",
                                    batch.changes.len(),
                                    entry.root_path,
                                    prev_usn_state.next_usn
                                );
                                let _ = store.set_state(VolumeState::Degraded);
                                entry.set_runtime(VolumeState::Degraded, ScanMode::NtfsMft, true);
                                active = ActiveWatcher::Idle;
                            } else {
                                log_debug!(
                                    "daemon",
                                    "applied {} USN changes on {} (next_usn={})",
                                    batch.changes.len(),
                                    entry.root_path,
                                    batch.next_usn
                                );
                            }
                        }
                    }
                    Err(NtfsError::JournalReset { reason, .. }) => {
                        log_warn!(
                            "daemon",
                            "USN journal reset on {} ({reason}); starting single-volume rescan",
                            entry.root_path
                        );
                        active = perform_volume_scan(entry, &mut store, walk_fallback, stop_flag);
                    }
                    Err(err) => {
                        log_error!(
                            "daemon",
                            "USN watcher failed on {}: {err}; marking degraded",
                            entry.root_path
                        );
                        let _ = store.set_state(VolumeState::Degraded);
                        entry.set_runtime(VolumeState::Degraded, ScanMode::NtfsMft, true);
                        active = ActiveWatcher::Idle;
                    }
                }
            }
            ActiveWatcher::Walk { watcher } => {
                let Some(dir_watcher) = watcher.as_mut() else {
                    entry.wait_for_wake(stop_flag);
                    continue;
                };
                match dir_watcher.poll_changes(batch_interval, stop_flag) {
                    Ok(events) => {
                        if !events.is_empty() {
                            log_debug!(
                                "daemon",
                                "detected {} directory change event(s) on {}; rescanning walk index",
                                events.len(),
                                entry.root_path
                            );
                            active =
                                perform_volume_scan(entry, &mut store, walk_fallback, stop_flag);
                        }
                    }
                    Err(err) => {
                        log_error!(
                            "daemon",
                            "directory change watcher stopped on {}: {err}; marking degraded",
                            entry.root_path
                        );
                        let _ = store.set_state(VolumeState::Degraded);
                        entry.set_runtime(VolumeState::Degraded, ScanMode::DirectoryWalk, true);
                        active = ActiveWatcher::Idle;
                    }
                }
            }
            ActiveWatcher::Idle => {
                entry.wait_for_wake(stop_flag);
            }
        }
    }

    entry.clear_idle_readers();
    let _ = store.checkpoint_truncate();
}

fn initialize_volume(
    entry: &VolumeEntry,
    store: &mut VolumeStore,
    walk_fallback: bool,
    stop_flag: &AtomicBool,
) -> ActiveWatcher {
    let existing = store.read_metadata().ok();
    if let Some(meta) = existing {
        match &entry.source {
            VolumeSource::WindowsVolume { is_ntfs, serial } => {
                let same_serial = *serial == 0 || meta.volume_serial == *serial;
                if *is_ntfs
                    && same_serial
                    && meta.state == VolumeState::Ready
                    && meta.scan_mode == ScanMode::NtfsMft
                    && meta.journal_id != 0
                {
                    match open_ntfs_watcher_state(&entry.root_path, meta.journal_id, meta.next_usn)
                    {
                        Ok(watcher) => {
                            entry.set_runtime(VolumeState::Ready, ScanMode::NtfsMft, true);
                            log_info!(
                                "daemon",
                                "resumed {} from existing MFT index at next_usn={}",
                                entry.root_path,
                                meta.next_usn
                            );
                            return watcher;
                        }
                        Err(err) => {
                            log_warn!(
                                "daemon",
                                "cannot resume USN watcher on {}: {err}; performing scan",
                                entry.root_path
                            );
                        }
                    }
                } else if walk_fallback
                    && same_serial
                    && meta.state == VolumeState::Ready
                    && meta.scan_mode == ScanMode::DirectoryWalk
                {
                    let root_dir = PathBuf::from(format!(r"{}\", entry.root_path));
                    let watcher = open_walk_watcher(entry, store, &root_dir);
                    if matches!(watcher, ActiveWatcher::Walk { watcher: Some(_) }) {
                        log_info!(
                            "daemon",
                            "resumed {} from existing walk index",
                            entry.root_path
                        );
                    }
                    return watcher;
                }
            }
            VolumeSource::Directory { root_dir } => {
                if meta.state == VolumeState::Ready && meta.scan_mode == ScanMode::DirectoryWalk {
                    return open_walk_watcher(entry, store, root_dir);
                }
            }
        }
    }

    perform_volume_scan(entry, store, walk_fallback, stop_flag)
}

fn open_ntfs_watcher_state(
    root_path: &str,
    journal_id: u64,
    next_usn: i64,
) -> Result<ActiveWatcher, NtfsError> {
    let handle = open_volume_handle(root_path)?;
    let geom = query_ntfs_volume_geometry(handle.raw(), root_path)?;
    Ok(ActiveWatcher::Ntfs {
        handle,
        geom,
        usn_state: UsnJournalState {
            journal_id,
            next_usn,
        },
    })
}

fn open_walk_watcher(entry: &VolumeEntry, store: &VolumeStore, root_dir: &Path) -> ActiveWatcher {
    match DirectoryChangeWatcher::open(root_dir) {
        Ok(watcher) => {
            entry.set_runtime(VolumeState::Ready, ScanMode::DirectoryWalk, true);
            ActiveWatcher::Walk {
                watcher: Some(watcher),
            }
        }
        Err(err) => {
            log_error!(
                "daemon",
                "directory watcher unavailable for {} ('{}'): {err}; marking degraded",
                entry.root_path,
                root_dir.display()
            );
            let _ = store.set_state(VolumeState::Degraded);
            entry.set_runtime(VolumeState::Degraded, ScanMode::DirectoryWalk, true);
            ActiveWatcher::Idle
        }
    }
}

fn perform_volume_scan(
    entry: &VolumeEntry,
    store: &mut VolumeStore,
    walk_fallback: bool,
    stop_flag: &AtomicBool,
) -> ActiveWatcher {
    if stop_flag.load(Ordering::Relaxed) {
        return ActiveWatcher::Idle;
    }
    match &entry.source {
        VolumeSource::WindowsVolume { is_ntfs, serial } => {
            if *is_ntfs {
                match preflight_ntfs_access(&entry.root_path) {
                    Ok(()) => {
                        return run_mft_scan(entry, store, *serial, walk_fallback, stop_flag);
                    }
                    Err(NtfsError::AccessDenied(msg)) if walk_fallback => {
                        log_warn!(
                            "daemon",
                            "raw MFT access denied on {} ({msg}); falling back to directory walk",
                            entry.root_path
                        );
                    }
                    Err(NtfsError::NotNtfs(msg)) if walk_fallback => {
                        log_warn!(
                            "daemon",
                            "volume {} reported non-NTFS ({msg}); falling back to directory walk",
                            entry.root_path
                        );
                    }
                    Err(err) => {
                        log_warn!(
                            "daemon",
                            "cannot scan {} via raw MFT: {err}; marking degraded",
                            entry.root_path
                        );
                        let _ = store.set_state(VolumeState::Degraded);
                        entry.set_runtime(VolumeState::Degraded, ScanMode::NtfsMft, true);
                        return ActiveWatcher::Idle;
                    }
                }
            } else if !walk_fallback {
                log_warn!(
                    "daemon",
                    "volume {} is not NTFS and --walk-fallback is disabled; marking degraded",
                    entry.root_path
                );
                let _ = store.set_state(VolumeState::Degraded);
                entry.set_runtime(VolumeState::Degraded, ScanMode::DirectoryWalk, true);
                return ActiveWatcher::Idle;
            }

            let root_dir = PathBuf::from(format!(r"{}\", entry.root_path));
            run_walk_scan(entry, store, &root_dir, *serial, stop_flag)
        }
        VolumeSource::Directory { root_dir } => {
            run_walk_scan(entry, store, root_dir, 0, stop_flag)
        }
    }
}

fn preflight_ntfs_access(root_path: &str) -> Result<(), NtfsError> {
    let handle = open_volume_handle(root_path)?;
    let _ = query_ntfs_volume_geometry(handle.raw(), root_path)?;
    Ok(())
}

enum MftScanOutcome {
    Ready(VolumeStatusSnapshot, u64),
    FallbackWalk(String),
    Interrupted,
    Failed(String),
}

fn execute_mft_scan(
    entry: &VolumeEntry,
    store: &mut VolumeStore,
    serial: u64,
    stop_flag: &AtomicBool,
) -> MftScanOutcome {
    let scan_meta = VolumeMetadata {
        root_path: entry.root_path.clone(),
        volume_serial: serial,
        journal_id: 0,
        next_usn: 0,
        scan_mode: ScanMode::NtfsMft,
        state: VolumeState::Scanning,
        indexed_at_unix: unix_now(),
    };

    let mut ingestor = match store.begin_full_rescan(&scan_meta) {
        Ok(ingestor) => ingestor,
        Err(err) => return MftScanOutcome::Failed(format!("begin full rescan failed: {err}")),
    };

    let (scan_result, stopped) = {
        let mut sink = IngestorSink::new(&mut ingestor, stop_flag);
        let res = scan_ntfs_volume_mft(&entry.root_path, &mut sink);
        (res, sink.stopped)
    };

    if stopped || stop_flag.load(Ordering::Relaxed) {
        return MftScanOutcome::Interrupted;
    }

    match scan_result {
        Ok(result) => {
            let final_meta = VolumeMetadata {
                root_path: entry.root_path.clone(),
                volume_serial: result.volume_serial,
                journal_id: result.journal_id,
                next_usn: result.start_usn,
                scan_mode: ScanMode::NtfsMft,
                state: VolumeState::Ready,
                indexed_at_unix: unix_now(),
            };
            match ingestor.finish(&final_meta) {
                Ok(snapshot) => MftScanOutcome::Ready(snapshot, result.records_scanned),
                Err(err) => MftScanOutcome::Failed(format!("finalize scan failed: {err}")),
            }
        }
        Err(NtfsError::AccessDenied(msg)) => MftScanOutcome::FallbackWalk(msg),
        Err(NtfsError::NotNtfs(msg)) => MftScanOutcome::FallbackWalk(msg),
        Err(err) => MftScanOutcome::Failed(err.to_string()),
    }
}

fn run_mft_scan(
    entry: &VolumeEntry,
    store: &mut VolumeStore,
    serial: u64,
    walk_fallback: bool,
    stop_flag: &AtomicBool,
) -> ActiveWatcher {
    entry.set_runtime(VolumeState::Scanning, ScanMode::NtfsMft, true);
    entry.clear_idle_readers();
    match execute_mft_scan(entry, store, serial, stop_flag) {
        MftScanOutcome::Ready(snapshot, records_scanned) => {
            entry.clear_idle_readers();
            let _ = store.checkpoint_truncate();
            let meta = store.read_metadata().ok();
            let (journal_id, next_usn) = meta
                .map(|m| (m.journal_id, m.next_usn))
                .unwrap_or((0, snapshot.next_usn));
            log_info!(
                "daemon",
                "MFT scan complete for {}: dirs={} files={} total_bytes={} records={}",
                snapshot.root_path,
                snapshot.dir_count,
                snapshot.file_count,
                snapshot.total_bytes,
                records_scanned
            );
            match open_ntfs_watcher_state(&entry.root_path, journal_id, next_usn) {
                Ok(watcher) => {
                    entry.set_runtime(VolumeState::Ready, ScanMode::NtfsMft, true);
                    watcher
                }
                Err(err) => {
                    log_error!(
                        "daemon",
                        "MFT index built on {} but USN watcher failed to open: {err}; marking degraded",
                        entry.root_path
                    );
                    let _ = store.set_state(VolumeState::Degraded);
                    entry.set_runtime(VolumeState::Degraded, ScanMode::NtfsMft, true);
                    ActiveWatcher::Idle
                }
            }
        }
        MftScanOutcome::FallbackWalk(msg) if walk_fallback => {
            log_warn!(
                "daemon",
                "MFT scan unavailable on {} ({msg}); falling back to directory walk",
                entry.root_path
            );
            let root_dir = PathBuf::from(format!(r"{}\", entry.root_path));
            run_walk_scan(entry, store, &root_dir, serial, stop_flag)
        }
        MftScanOutcome::FallbackWalk(msg) => {
            log_error!(
                "daemon",
                "MFT scan unavailable on {}: {msg}; marking degraded",
                entry.root_path
            );
            let _ = store.set_state(VolumeState::Degraded);
            entry.set_runtime(VolumeState::Degraded, ScanMode::NtfsMft, true);
            ActiveWatcher::Idle
        }
        MftScanOutcome::Interrupted => {
            log_info!(
                "daemon",
                "MFT scan interrupted by shutdown on {}",
                entry.root_path
            );
            ActiveWatcher::Idle
        }
        MftScanOutcome::Failed(msg) => {
            log_error!(
                "daemon",
                "MFT scan failed on {}: {msg}; marking degraded",
                entry.root_path
            );
            let _ = store.set_state(VolumeState::Degraded);
            entry.set_runtime(VolumeState::Degraded, ScanMode::NtfsMft, true);
            ActiveWatcher::Idle
        }
    }
}

enum WalkScanOutcome {
    Ready(VolumeStatusSnapshot, u64),
    Interrupted,
    Failed(String),
}

fn execute_walk_scan(
    entry: &VolumeEntry,
    store: &mut VolumeStore,
    root_dir: &Path,
    serial: u64,
    stop_flag: &AtomicBool,
) -> WalkScanOutcome {
    let scan_meta = VolumeMetadata {
        root_path: entry.root_path.clone(),
        volume_serial: serial,
        journal_id: 0,
        next_usn: 0,
        scan_mode: ScanMode::DirectoryWalk,
        state: VolumeState::Scanning,
        indexed_at_unix: unix_now(),
    };

    let mut ingestor = match store.begin_full_rescan(&scan_meta) {
        Ok(ingestor) => ingestor,
        Err(err) => return WalkScanOutcome::Failed(format!("begin walk rescan failed: {err}")),
    };

    let (scan_result, stopped) = {
        let mut sink = IngestorSink::new(&mut ingestor, stop_flag);
        let res = scan_directory_walk(root_dir, &mut sink);
        (res, sink.stopped)
    };

    if stopped || stop_flag.load(Ordering::Relaxed) {
        return WalkScanOutcome::Interrupted;
    }

    let entries_scanned = match scan_result {
        Ok(count) => count,
        Err(err) => return WalkScanOutcome::Failed(err.to_string()),
    };

    let final_meta = VolumeMetadata {
        root_path: entry.root_path.clone(),
        volume_serial: serial,
        journal_id: 0,
        next_usn: 0,
        scan_mode: ScanMode::DirectoryWalk,
        state: VolumeState::Ready,
        indexed_at_unix: unix_now(),
    };
    match ingestor.finish(&final_meta) {
        Ok(snapshot) => WalkScanOutcome::Ready(snapshot, entries_scanned),
        Err(err) => WalkScanOutcome::Failed(format!("finalize walk scan failed: {err}")),
    }
}

fn run_walk_scan(
    entry: &VolumeEntry,
    store: &mut VolumeStore,
    root_dir: &Path,
    serial: u64,
    stop_flag: &AtomicBool,
) -> ActiveWatcher {
    entry.set_runtime(VolumeState::Scanning, ScanMode::DirectoryWalk, true);
    entry.clear_idle_readers();
    let watcher_res = DirectoryChangeWatcher::open(root_dir);
    match execute_walk_scan(entry, store, root_dir, serial, stop_flag) {
        WalkScanOutcome::Ready(snapshot, entries_scanned) => {
            entry.clear_idle_readers();
            let _ = store.checkpoint_truncate();
            log_info!(
                "daemon",
                "walk scan complete for {}: dirs={} files={} total_bytes={} entries={}",
                snapshot.root_path,
                snapshot.dir_count,
                snapshot.file_count,
                snapshot.total_bytes,
                entries_scanned
            );
            match watcher_res {
                Ok(watcher) => {
                    entry.set_runtime(VolumeState::Ready, ScanMode::DirectoryWalk, true);
                    ActiveWatcher::Walk {
                        watcher: Some(watcher),
                    }
                }
                Err(err) => {
                    log_error!(
                        "daemon",
                        "walk index built for {} ('{}') but directory watcher failed to open: {err}; marking degraded",
                        entry.root_path,
                        root_dir.display()
                    );
                    let _ = store.set_state(VolumeState::Degraded);
                    entry.set_runtime(VolumeState::Degraded, ScanMode::DirectoryWalk, true);
                    ActiveWatcher::Idle
                }
            }
        }
        WalkScanOutcome::Interrupted => {
            log_info!(
                "daemon",
                "walk scan interrupted by shutdown for {}",
                entry.root_path
            );
            ActiveWatcher::Idle
        }
        WalkScanOutcome::Failed(msg) => {
            log_error!(
                "daemon",
                "walk scan failed for {} ('{}'): {msg}; marking degraded",
                entry.root_path,
                root_dir.display()
            );
            let _ = store.set_state(VolumeState::Degraded);
            entry.set_runtime(VolumeState::Degraded, ScanMode::DirectoryWalk, true);
            ActiveWatcher::Idle
        }
    }
}

pub struct ScanDirReport {
    pub snapshot: VolumeStatusSnapshot,
    pub query_stats: Option<Option<FolderStats>>,
}

pub fn run_scan_dir(
    root_path: &Path,
    db_path: &Path,
    query: Option<&str>,
) -> io::Result<ScanDirReport> {
    let query_segments = match query {
        Some(raw) => Some(split_relative_segments(raw)?),
        None => None,
    };

    let root_label = root_path.to_string_lossy().into_owned();
    let mut store = VolumeStore::open(db_path, &root_label)
        .map_err(|err| io::Error::other(format!("failed to open index DB: {err}")))?;

    let meta = VolumeMetadata {
        root_path: root_label,
        volume_serial: 0,
        journal_id: 0,
        next_usn: 0,
        scan_mode: ScanMode::DirectoryWalk,
        state: VolumeState::Scanning,
        indexed_at_unix: unix_now(),
    };

    let mut ingestor = store
        .begin_full_rescan(&meta)
        .map_err(|err| io::Error::other(format!("failed to begin scan: {err}")))?;

    {
        let never_stop = AtomicBool::new(false);
        let mut sink = IngestorSink::new(&mut ingestor, &never_stop);
        scan_directory_walk(root_path, &mut sink)
            .map_err(|err| io::Error::other(format!("directory scan failed: {err}")))?;
    }

    let final_meta = VolumeMetadata {
        state: VolumeState::Ready,
        indexed_at_unix: unix_now(),
        ..meta
    };
    let snapshot = ingestor
        .finish(&final_meta)
        .map_err(|err| io::Error::other(format!("failed to finalize index DB: {err}")))?;

    let query_stats = match query_segments {
        Some(segments) => Some(
            store
                .query_folder_stats(&segments)
                .map_err(|err| io::Error::other(format!("query failed: {err}")))?,
        ),
        None => None,
    };

    Ok(ScanDirReport {
        snapshot,
        query_stats,
    })
}

fn split_relative_segments(raw: &str) -> io::Result<Vec<String>> {
    let mut segments = Vec::new();
    for part in raw.trim().split(['\\', '/']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "query subpath must not contain parent traversal '..'",
            ));
        }
        segments.push(part.to_string());
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicU64;

    use fsi_ipc::PipeClient;

    static TEST_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_pipe_name() -> String {
        let pid = std::process::id();
        let seq = TEST_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(r"\\.\pipe\FsiDaemonCoordinatorTest_{pid}_{seq}")
    }

    #[test]
    fn scan_dir_indexes_tempdir_and_queries_subpaths() {
        let tmp = tempfile::tempdir().unwrap();
        let data_root = tmp.path().join("tree");
        let db_path = tmp.path().join("index.db");

        fs::create_dir_all(data_root.join("alpha").join("deep")).unwrap();
        fs::create_dir_all(data_root.join("beta")).unwrap();
        fs::write(data_root.join("root.txt"), vec![b'r'; 10]).unwrap();
        fs::write(data_root.join("alpha").join("a.bin"), vec![b'a'; 100]).unwrap();
        fs::write(
            data_root.join("alpha").join("deep").join("d.dat"),
            vec![b'd'; 250],
        )
        .unwrap();
        fs::write(data_root.join("beta").join("b.bin"), vec![b'b'; 50]).unwrap();

        let report = run_scan_dir(&data_root, &db_path, Some(r"alpha\deep")).unwrap();
        assert_eq!(report.snapshot.state, VolumeState::Ready);
        assert_eq!(report.snapshot.scan_mode, ScanMode::DirectoryWalk);
        assert_eq!(report.snapshot.dir_count, 4);
        assert_eq!(report.snapshot.file_count, 4);
        assert_eq!(report.snapshot.total_bytes, 410);
        assert_eq!(
            report.query_stats,
            Some(Some(FolderStats {
                subtree_size: 250,
                direct_size: 250,
                file_count: 1,
                dir_count: 0,
            }))
        );

        let missing = run_scan_dir(&data_root, &db_path, Some("does_not_exist")).unwrap();
        assert_eq!(missing.query_stats, Some(None));
    }

    #[test]
    fn coordinator_and_pipe_server_round_trip_on_tempdir() {
        let tmp = tempfile::tempdir().unwrap();
        let data_root = tmp.path().join("vol_data");
        let db_dir = tmp.path().join("db");
        fs::create_dir_all(&db_dir).unwrap();
        fs::create_dir_all(data_root.join("alpha").join("deep")).unwrap();
        fs::write(data_root.join("root.txt"), vec![b'r'; 12]).unwrap();
        fs::write(data_root.join("alpha").join("a.bin"), vec![b'a'; 100]).unwrap();
        fs::write(
            data_root.join("alpha").join("deep").join("d.bin"),
            vec![b'd'; 300],
        )
        .unwrap();

        let healthy = Arc::new(VolumeEntry::new(
            "T:".to_string(),
            db_dir.join(db_filename_for_volume("T:")),
            VolumeSource::Directory {
                root_dir: data_root.clone(),
            },
        ));
        let isolated = Arc::new(VolumeEntry::new(
            "Z:".to_string(),
            db_dir.join(db_filename_for_volume("Z:")),
            VolumeSource::WindowsVolume {
                is_ntfs: false,
                serial: 0,
            },
        ));

        let coordinator = Arc::new(Coordinator::from_entries(vec![
            Arc::clone(&healthy),
            Arc::clone(&isolated),
        ]));
        let pipe_name = unique_pipe_name();
        let server = PipeServer::start(
            vec![pipe_name.clone()],
            Arc::clone(&coordinator) as Arc<dyn IpcHandler>,
        )
        .unwrap();

        let stop_flag = Arc::new(AtomicBool::new(false));
        let t_healthy = {
            let entry = Arc::clone(&healthy);
            let stop = Arc::clone(&stop_flag);
            thread::spawn(move || {
                run_volume_worker(&entry, Duration::from_millis(50), true, &stop);
            })
        };
        let t_isolated = {
            let entry = Arc::clone(&isolated);
            let stop = Arc::clone(&stop_flag);
            thread::spawn(move || {
                run_volume_worker(&entry, Duration::from_millis(50), false, &stop);
            })
        };

        let mut client = PipeClient::connect(&pipe_name).unwrap();
        loop {
            let status = client.get_status().unwrap();
            let t_state = status
                .volumes
                .iter()
                .find(|v| v.root_path == "T:")
                .map(|v| v.state);
            let z_state = status
                .volumes
                .iter()
                .find(|v| v.root_path == "Z:")
                .map(|v| v.state);
            if t_state == Some(VolumeState::Ready) && z_state == Some(VolumeState::Degraded) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        assert_eq!(
            client.get_folder_size(r"T:\").unwrap(),
            FolderQueryResult::Found(412)
        );
        assert_eq!(
            client.get_folder_stats(r"T:\alpha").unwrap(),
            FolderStatsResult::Found(FolderStats {
                subtree_size: 400,
                direct_size: 100,
                file_count: 2,
                dir_count: 1,
            })
        );
        assert_eq!(
            client.get_folder_size(r"T:\alpha\deep").unwrap(),
            FolderQueryResult::Found(300)
        );
        assert_eq!(
            client.get_folder_size(r"T:\missing").unwrap(),
            FolderQueryResult::NotFound
        );
        assert_eq!(
            client.get_folder_size(r"Z:\").unwrap(),
            FolderQueryResult::NotFound
        );

        let all_types = client.get_type_breakdown("T:", None).unwrap();
        assert_eq!(all_types.len(), 2);
        assert_eq!(all_types[0].ext, "bin");
        assert_eq!(all_types[0].total_size, 400);
        assert_eq!(all_types[0].file_count, 2);
        assert_eq!(all_types[1].ext, "txt");
        assert_eq!(all_types[1].total_size, 12);
        assert_eq!(all_types[1].file_count, 1);

        let top_type = client.get_type_breakdown("T:", Some(1)).unwrap();
        assert_eq!(top_type.len(), 1);
        assert_eq!(top_type[0].ext, "bin");

        fs::write(data_root.join("added.txt"), vec![b'x'; 88]).unwrap();
        client.rescan_volume("T:").unwrap();
        loop {
            if client.get_folder_size(r"T:\").unwrap() == FolderQueryResult::Found(500) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        drop(client);
        stop_flag.store(true, Ordering::SeqCst);
        coordinator.wake_all();
        server.stop();
        t_healthy.join().unwrap();
        t_isolated.join().unwrap();
    }
}
