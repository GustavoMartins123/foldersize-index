# FolderSizeIndex Architecture & Protocol Reference

This document describes the internal architecture, on-disk storage layout, NTFS indexing pipeline, memory management strategy, and Named Pipe IPC protocol of **FolderSizeIndex**.

---

## System Overview

```mermaid
flowchart LR
    MFT["NTFS $MFT / USN Journal\n(or Walk Fallback)"] --> NTFS["fsi-ntfs\nStreaming Scanner & Watcher"]
    NTFS --> COORD["fsi-daemon\nPer-Volume Workers & Coordinator"]
    COORD --> STORE["fsi-store\nPer-Volume SQLite WAL DBs\n(vol_C.db, vol_D.db, ...)"]
    COORD <--> IPC["fsi-ipc\nHardened Named Pipe Server\n(\\\\.\\pipe\\FolderSizeIndex)"]
    IPC <--> MOD["Windhawk Explorer Mod\n(explorer.exe)"]
    IPC <--> CLI["fsi-daemon CLI\n(status / query / types / rescan)"]
```

Each fixed volume is managed independently by a dedicated worker thread with its own SQLite database file (`vol_<DRIVE>.db`). Readers and writers are decoupled through SQLite WAL mode: the volume worker owns the sole read-write connection, while concurrent IPC queries borrow pooled read-only connections.

---

## Workspace Crates

### `fsi-core`
- **Types (`types.rs`):** `VolumeMetadata`, `DirRecord`, `FileRecord`, `ExtraLinkRecord`, `FsChange`, `UsnBatch`, `FolderStats`, `TypeBreakdown`, `DaemonStatusSnapshot`, `VolumeStatusSnapshot`, `VolumeState`, and `ScanMode`.
- **Path Normalization (`path.rs`):** Parses Windows paths (including `\\?\` extended paths and trailing slashes) into `(volume_root, segments)` and maps drive letters to database filenames (`vol_C.db`).
- **Wire Protocol (`protocol.rs`):** Little-endian framing (`FrameHeader`), command/status constants, and binary codecs with strict length/count validation to prevent over-allocation on malformed frames.
- **OS Memory Monitoring (`memory.rs`):** Queries `GlobalMemoryStatusEx` and `K32GetProcessMemoryInfo`, watches `CreateMemoryResourceNotification(LowMemoryResourceNotification)`, and computes adaptive SQLite cache sizes and streaming buffer sizes strictly from live available physical RAM.

### `fsi-store`
Disk-backed per-volume storage built on bundled `rusqlite` (SQLite 3).

#### Database Schema

```sql
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE dirs (
    frn INTEGER PRIMARY KEY,
    parent_frn INTEGER NOT NULL,
    name TEXT NOT NULL COLLATE NTFS_NOCASE,
    is_reparse INTEGER NOT NULL DEFAULT 0,
    direct_size INTEGER NOT NULL DEFAULT 0,
    subtree_size INTEGER NOT NULL DEFAULT 0,
    direct_files INTEGER NOT NULL DEFAULT 0,
    total_files INTEGER NOT NULL DEFAULT 0,
    total_dirs INTEGER NOT NULL DEFAULT 0,
    depth INTEGER
);

CREATE TABLE files (
    frn INTEGER PRIMARY KEY,
    parent_frn INTEGER NOT NULL,
    size INTEGER NOT NULL,
    ext TEXT NOT NULL
);

CREATE TABLE extra_links (
    frn INTEGER NOT NULL,
    parent_frn INTEGER NOT NULL,
    PRIMARY KEY (frn, parent_frn)
);
```

Secondary indexes (dropped before bulk ingest and recreated before final aggregation):
- `idx_dirs_parent_name ON dirs(parent_frn, name COLLATE NTFS_NOCASE)`
- `idx_dirs_depth ON dirs(depth)`
- `idx_files_parent ON files(parent_frn)`
- `idx_files_ext ON files(ext)`
- `idx_extra_links_parent ON extra_links(parent_frn)`

#### Collation & Semantics
- **`NTFS_NOCASE`:** Custom UTF-8 SQLite collation implementing fast ASCII uppercase folding with full Unicode `char::to_uppercase` fallback, matching NTFS case-insensitive directory segment lookups.
- **Reparse Points:** Junctions, mount points, and directory symlinks are tracked via `is_reparse = 1` and do not double-count target subtrees into ancestors; clearing a reparse flag restores child contributions cleanly.
- **Hard Links:** Additional parent links are recorded in `extra_links` so folder sizes reflect links consistently during both bulk scans and incremental USN mutations.
- **Cycle Protection:** Ancestor delta propagation guards against cyclic directory moves and out-of-order parent adoption.

#### SQLite Pragmas & Memory Control
Read-write connections configure:
- `PRAGMA journal_mode = WAL;`
- `PRAGMA synchronous = NORMAL;`
- `PRAGMA temp_store = FILE;`
- `PRAGMA mmap_size = 0;`
- `PRAGMA foreign_keys = OFF;`
- `PRAGMA busy_timeout = 0;`
- `PRAGMA cache_size = -<adaptive_kib>;` (derived from `available_phys_bytes / 4096`, quartered under OS low-memory pressure)

Read-only connections add `PRAGMA query_only = ON;` and are shed from the reader pool (with `PRAGMA shrink_memory`) whenever OS low-memory pressure is signaled or before WAL truncation.

#### WAL Checkpoint Lifecycle
To prevent unbounded `-wal` growth on disk:
1. **Bulk scan completion (`BulkIngestor::finish`):** Runs `PRAGMA optimize;`, `PRAGMA wal_checkpoint(TRUNCATE);`, and `PRAGMA shrink_memory;`.
2. **Incremental USN batches (`VolumeStore::apply_usn_batch`):** Runs `PRAGMA wal_checkpoint(PASSIVE);` and `PRAGMA shrink_memory;`.
3. **Daemon startup, scan completion, and graceful shutdown (`fsi-daemon`):** Clears idle read-only connections and runs `store.checkpoint_truncate()` so `-wal` files truncate back to `0` bytes.

---

### `fsi-ntfs`
- **Volume Discovery (`volume.rs`):** Enumerates fixed Windows volumes, identifies filesystem type (`NTFS` vs non-NTFS) and serial numbers.
- **Raw `$MFT` Scanner (`mft_scanner.rs`, `mft_parser.rs`):**
  - Opens `\\.\<DRIVE>:` with `FSCTL_GET_NTFS_VOLUME_DATA` and `FSCTL_GET_RETRIEVAL_POINTERS` to stream `$MFT` extents directly in adaptive page-aligned buffers without loading the entire MFT into RAM.
  - Validates Update Sequence Array (USA) fixups and parses `$STANDARD_INFORMATION`, `$FILE_NAME`, `$DATA`, `$REPARSE_POINT`, and both resident and non-resident `$ATTRIBUTE_LIST` records.
  - Emits records incrementally through the `ScanSink` trait directly into `BulkIngestor`, checking `stop_flag` for prompt cancellation on shutdown.
- **USN Journal Watcher (`usn_watcher.rs`):**
  - Polls `FSCTL_READ_USN_JOURNAL` on each configured `--batch-interval-ms` tick.
  - Translates file/directory creates, resizes, renames, moves, hard-link updates, reparse toggles, and deletes into ordered `UsnBatch` deltas.
  - Detects journal ID changes or wrapped USN cursors (`NtfsError::JournalReset`) and automatically triggers a clean full rescan; rolls back `UsnJournalState` if applying a batch fails.
- **Walk Fallback (`walk_scanner.rs`):** Optional recursive directory scan paired with `ReadDirectoryChangesW` when `--walk-fallback` is enabled or a volume is non-NTFS.

---

### `fsi-ipc`
Multi-client Windows Named Pipe server and client built directly on Win32 `OVERLAPPED` I/O.

#### Security Hardening (`win_pipe.rs`)
- Every pipe instance is created with `PIPE_REJECT_REMOTE_CLIENTS` (local machine only) and `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial bind to prevent pipe squatting.
- Security descriptors (SDDL):
  - Default pipe (`\\.\pipe\FolderSizeIndex`):
    `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x0012019B;;;AU)S:(ML;;NW;;;ME)`
    Grants full access to `SYSTEM`, `Administrators`, and `Owner`; grants authenticated users read/write/read-attributes (`0x0012019B`); sets a Medium Integrity mandatory label (`ME`) so standard-privilege `explorer.exe` and CLI tools can connect without elevation.
  - Optional Everything-compat pipe (`\\.\pipe\Everything IPC` when `--compat-everything-ipc` is passed):
    `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGW;;;AU)S:(ML;;NW;;;ME)`
- **Zero-gap listening:** Each listener maintains an active instance plus a pre-created spare pipe instance replenished immediately on connect so concurrent clients never hit transient `ERROR_FILE_NOT_FOUND` gaps.
- **Bounded per-connection buffers:** Client request buffers shrink back to OS page size after oversized requests, and handler panics are isolated with `catch_unwind`.

---

### `fsi-daemon`
- **Windows Service (`service.rs`):** Native Win32 SCM integration (`SERVICE_WIN32_OWN_PROCESS`, `SERVICE_AUTO_START`, `LocalSystem`). Service name: `FolderSizeIndex` (`FolderSizeIndex Volume Indexer`). Supports `install-service`, `uninstall-service`, and `service` (invoked by SCM), plus `run` in foreground with `SetConsoleCtrlHandler` for graceful `Ctrl+C`/shutdown.
- **Coordinator (`coordinator.rs`):** Starts one worker thread per volume, validates persisted volume serial and metadata on startup, resumes incrementally from the stored `(journal_id, next_usn)` when valid, or runs a full scan if missing/reset/requested via `rescan`.

---

## Named Pipe Wire Protocol

All multi-byte integers are **little-endian**. Every request and response starts with an 8-byte `FrameHeader`:

| Offset | Size | Type | Description |
| --- | --- | --- | --- |
| `0` | 4 | `u32` | Request command code (`CMD_*`) or response status code (`STATUS_*`) |
| `4` | 4 | `u32` | Payload byte length (`N`) |
| `8` | `N` | `[u8]` | Command-specific payload |

### Commands

| Command | Code | Request Payload | Success (`200`) Response Payload |
| --- | --- | --- | --- |
| `CMD_STATUS` | `1` | Empty (`0` bytes) | `pid: u32`, `working_set_bytes: u64`, `private_bytes: u64`, `available_ram_bytes: u64`, `vol_count: u32`, followed by `vol_count` volume entries (`root_path`, `state`, `scan_mode` length-prefixed UTF-8 strings + `dir_count`, `file_count`, `total_bytes`, `db_bytes` as `u64` + `next_usn` as `i64`) |
| `CMD_GET_FOLDER_STATS` | `2` | UTF-8 folder path (optional trailing NULs stripped) | 32 bytes: `subtree_size: u64`, `direct_size: u64`, `file_count: u64`, `dir_count: u64` |
| `CMD_RESCAN_VOLUME` | `3` | UTF-8 volume root (e.g. `C:`) | Empty (`0` bytes) |
| `CMD_GET_TYPE_BREAKDOWN` | `4` | UTF-8 `<volume>` or `<volume>\0<limit>` | `count: u32`, followed by `count` entries (`ext` length-prefixed UTF-8 + `total_size: u64` + `file_count: u64`) |
| `CMD_GET_FOLDER_SIZE` | `18` | UTF-8 folder path (optional trailing NULs stripped) | 8 bytes: `subtree_size: u64` |

### Status Codes

| Constant | Code | Meaning |
| --- | --- | --- |
| `STATUS_OK` | `200` | Request succeeded |
| `STATUS_BAD_REQUEST` | `400` | Invalid UTF-8, volume specifier, or arguments (optional UTF-8 error message payload) |
| `STATUS_NOT_FOUND` | `404` | Volume or folder path not present in index |
| `STATUS_INTERNAL_ERROR` | `500` | Unexpected server-side failure |
| `STATUS_INVALID_COMMAND` | `501` | Unrecognized command code |
| `STATUS_INDEXING` | `503` | Target volume is currently scanning/indexing |

---

## Windhawk Mod Integration

`windhawk-mod/explorer-details-better-file-sizes-fsi.wh.cpp` hooks Explorer's property/details folder size retrieval and maintains a persistent client connection to `\\.\pipe\FolderSizeIndex` (opened with `FILE_READ_DATA | FILE_WRITE_DATA`, automatically reconnecting on transient pipe errors and closing cleanly on mod unload).

For each displayed directory, the mod converts the UTF-16 path to UTF-8 and sends `CMD_GET_FOLDER_SIZE (18)`:
- `STATUS_OK (200)` → displays the returned `u64` byte size immediately (formatted according to the mod's unit/IEC settings).
- `STATUS_INDEXING (503)` / `STATUS_NOT_FOUND (404)` / pipe unavailable → gracefully omits the size without blocking Explorer's UI thread.
