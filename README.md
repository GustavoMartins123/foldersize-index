# FolderSizeIndex

A lightweight, disk-backed Windows daemon written in Rust that indexes NTFS volumes via the Master File Table (`$MFT`) and USN Change Journal into per-volume SQLite databases, paired with a modified Windhawk Explorer mod to display instant folder sizes in File Explorer — without installing or running voidtools Everything.

## Why FolderSizeIndex?

Keeping full filesystem indexes resident in virtual memory can consume gigabytes of commit/pagefile space on multi-drive systems. FolderSizeIndex keeps its index strictly on disk in SQLite WAL databases and adapts its SQLite page cache to live OS memory pressure (`GlobalMemoryStatusEx` and `LowMemoryResourceNotification`), using `mmap_size = 0` and `temp_store = FILE` to keep process RAM and virtual memory commit minimal and bounded.

### Measured Footprint (5 NTFS volumes, ~8M items, 3.21 TB)

- **Idle CPU:** `0.00%`
- **Private RAM / Commit:** `~7.6 MB` (`WorkingSetPrivate ~6.5 MB`, `WorkingSet ~17.4 MB`)
- **On-disk index (`C:\ProgramData\FolderSizeIndex`):** `~393 MB` total across 5 volumes (WAL automatically truncated after scans, on startup, and on shutdown)
- **CLI round-trip query latency:** `~19–27 ms` (including process startup; persistent Named Pipe queries from Explorer are sub-millisecond)

## Repository Layout

| Path | Description |
| --- | --- |
| `crates/fsi-core` | Shared domain types, Windows path normalization, binary IPC framing, structured logging, and OS memory pressure helpers |
| `crates/fsi-store` | Per-volume SQLite WAL store, `NTFS_NOCASE` Unicode collation, bulk ingestor, ancestor size delta propagation, and WAL checkpointing |
| `crates/fsi-ntfs` | Raw streaming `$MFT` parser/scanner, USN Journal batch watcher, volume discovery, and `ReadDirectoryChangesW` directory-walk fallback |
| `crates/fsi-ipc` | Hardened multi-client Windows Named Pipe server and client (`OVERLAPPED` I/O, `PIPE_REJECT_REMOTE_CLIENTS`, SDDL hardening) |
| `crates/fsi-daemon` | Multi-volume coordinator, Windows Service Control Manager (SCM) integration (`FolderSizeIndex`), and CLI |
| `windhawk-mod/explorer-details-better-file-sizes-fsi.wh.cpp` | Modified Windhawk Explorer details mod querying `\\.\pipe\FolderSizeIndex` instead of Everything |
| `upstream/windhawk-mods` | Unmodified upstream reference copy of `explorer-details-better-file-sizes.wh.cpp` by `m417z` |
| `docs/architecture.md` | Technical architecture, SQLite schema, NTFS/USN pipeline, and Named Pipe wire protocol reference |

## Requirements

- **OS:** Windows 10 / Windows 11 (x64)
- **Build:** Rust toolchain (Edition 2024) with MSVC target (`x86_64-pc-windows-msvc`) — zero proc-macro dependencies (`windows-sys` + bundled `rusqlite`)
- **Runtime:** Administrator privileges (or running as the `LocalSystem` Windows Service) to read raw `$MFT` and USN Change Journals on NTFS volumes
- **Explorer integration:** [Windhawk](https://windhawk.net/)

## Building & Testing

```powershell
# Run workspace test suite
cargo test --workspace

# Build optimized release binary (target\release\fsi-daemon.exe)
cargo build --release -p fsi-daemon
```

## Quick Start

### 1. Install and Start the Windows Service

Run from an **elevated** PowerShell terminal. The service registers with `StartMode = Auto` under `LocalSystem`, so it starts automatically with Windows.

```powershell
.\target\release\fsi-daemon.exe install-service --db-dir C:\ProgramData\FolderSizeIndex --batch-interval-ms 2000
Start-Service FolderSizeIndex
```

To check service status and indexed volumes (works from a regular, non-elevated terminal):

```powershell
.\target\release\fsi-daemon.exe status
.\target\release\fsi-daemon.exe query "C:\Windows"
.\target\release\fsi-daemon.exe query --stats "C:\Users"
.\target\release\fsi-daemon.exe types C: --limit 15
```

To uninstall the service:

```powershell
# Elevated PowerShell
Stop-Service FolderSizeIndex -Force
.\target\release\fsi-daemon.exe uninstall-service
```

### 2. Install the Windhawk Explorer Mod

1. Open **Windhawk** and click **Create a new mod** (or edit a local mod).
2. Replace the entire source with the contents of `windhawk-mod/explorer-details-better-file-sizes-fsi.wh.cpp`.
3. Click **Compile Mod** and enable it.
4. In the mod's **Settings** tab, verify:
   - **Show folder sizes:** `Enabled via FolderSizeIndex daemon` (default)
   - **FolderSizeIndex Named Pipe:** `\\.\pipe\FolderSizeIndex` (default)

No installation of voidtools Everything is needed.

## CLI Reference

```text
fsi-daemon run [--db-dir <dir>] [--volumes C,D,...] [--batch-interval-ms <ms>] [--compat-everything-ipc] [--walk-fallback] [--pipe <name>]
fsi-daemon service [--db-dir <dir>] [--volumes C,D,...] [--batch-interval-ms <ms>] [--compat-everything-ipc] [--walk-fallback] [--pipe <name>]
fsi-daemon install-service [--db-dir <dir>] [--volumes C,D,...] [--batch-interval-ms <ms>] [--compat-everything-ipc] [--walk-fallback] [--pipe <name>]
fsi-daemon uninstall-service
fsi-daemon query <path> [--pipe <name>] [--stats]
fsi-daemon status [--pipe <name>]
fsi-daemon types <volume> [--limit <n>] [--pipe <name>]
fsi-daemon rescan <volume> [--pipe <name>]
fsi-daemon scan-dir <path> --db <file> [--query <subpath>]
```

### Key Options

| Flag | Default | Description |
| --- | --- | --- |
| `--db-dir <dir>` | `%ProgramData%\FolderSizeIndex` | Directory where per-volume SQLite databases (`vol_<LETTER>.db`) are stored |
| `--volumes C,D,...` | All fixed NTFS drives | Restrict indexing to specific volume letters |
| `--batch-interval-ms <ms>` | `500` | Interval in milliseconds between USN journal batch flushes |
| `--pipe <name>` | `\\.\pipe\FolderSizeIndex` | Named Pipe path used by server/client commands |
| `--compat-everything-ipc` | Off | Also bind `\\.\pipe\Everything IPC` using the compatible wire command (`CMD_GET_FOLDER_SIZE = 18`) |
| `--walk-fallback` | Off | Fall back to standard directory walking + `ReadDirectoryChangesW` if raw `$MFT`/USN access is unavailable |

## Documentation

See [`docs/architecture.md`](docs/architecture.md) for full details on:

- System architecture and concurrency model
- SQLite schema, indexes, collation, and WAL checkpoint lifecycle
- Streaming `$MFT` scanning and USN journal incremental updates
- Named Pipe security descriptor (SDDL) and binary wire protocol

## License & Attribution

Published under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**.

The Windhawk mod in `windhawk-mod/explorer-details-better-file-sizes-fsi.wh.cpp` is a derivative work based on [`explorer-details-better-file-sizes`](https://github.com/m417z/my-windhawk-mods) by **m417z** (GPL-3.0), modified to query the local `FolderSizeIndex` Named Pipe instead of voidtools Everything.
