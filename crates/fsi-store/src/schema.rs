use std::cmp::Ordering;
use std::collections::HashMap;
use std::ffi::{c_int, c_void};

use fsi_core::memory::{adaptive_sqlite_cache_kib, query_process_memory};
use fsi_core::types::{NTFS_ROOT_FRN, ScanMode, VolumeMetadata, VolumeState};
use rusqlite::{Connection, ffi, params};

use crate::error::StoreError;

pub(crate) const META_ROOT_PATH: &str = "root_path";
pub(crate) const META_VOLUME_SERIAL: &str = "volume_serial";
pub(crate) const META_JOURNAL_ID: &str = "journal_id";
pub(crate) const META_NEXT_USN: &str = "next_usn";
pub(crate) const META_SCAN_MODE: &str = "scan_mode";
pub(crate) const META_STATE: &str = "state";
pub(crate) const META_INDEXED_AT: &str = "indexed_at";

const CREATE_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dirs (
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

CREATE TABLE IF NOT EXISTS files (
    frn INTEGER PRIMARY KEY,
    parent_frn INTEGER NOT NULL,
    size INTEGER NOT NULL,
    ext TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS extra_links (
    frn INTEGER NOT NULL,
    parent_frn INTEGER NOT NULL,
    PRIMARY KEY (frn, parent_frn)
);
";

const CREATE_INDEXES_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_dirs_parent_name ON dirs(parent_frn, name COLLATE NTFS_NOCASE);
CREATE INDEX IF NOT EXISTS idx_dirs_depth ON dirs(depth);
CREATE INDEX IF NOT EXISTS idx_files_parent ON files(parent_frn);
CREATE INDEX IF NOT EXISTS idx_files_ext ON files(ext);
CREATE INDEX IF NOT EXISTS idx_extra_links_parent ON extra_links(parent_frn);
";

const DROP_INDEXES_SQL: &str = "
DROP INDEX IF EXISTS idx_dirs_parent_name;
DROP INDEX IF EXISTS idx_dirs_depth;
DROP INDEX IF EXISTS idx_files_parent;
DROP INDEX IF EXISTS idx_files_ext;
DROP INDEX IF EXISTS idx_extra_links_parent;
";

pub(crate) struct TxGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> TxGuard<'a> {
    pub(crate) fn begin_immediate(conn: &'a Connection) -> Result<Self, StoreError> {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        Ok(Self { conn, active: true })
    }

    pub(crate) fn commit(mut self) -> Result<(), StoreError> {
        self.conn.execute_batch("COMMIT;")?;
        self.active = false;
        Ok(())
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.conn.execute_batch("ROLLBACK;");
            self.active = false;
        }
    }
}

#[inline]
pub(crate) fn frn_to_sql(frn: u64) -> i64 {
    frn as i64
}

#[inline]
pub(crate) fn sql_to_frn(raw: i64) -> u64 {
    raw as u64
}

#[inline]
pub(crate) fn u64_to_sql(val: u64) -> i64 {
    val.min(i64::MAX as u64) as i64
}

#[inline]
pub(crate) fn sql_to_u64(val: i64) -> u64 {
    val.max(0) as u64
}

pub(crate) fn register_collations(conn: &Connection) -> Result<(), StoreError> {
    let rc = unsafe {
        ffi::sqlite3_create_collation_v2(
            conn.handle(),
            c"NTFS_NOCASE".as_ptr(),
            ffi::SQLITE_UTF8,
            std::ptr::null_mut(),
            Some(ntfs_nocase_cmp),
            None,
        )
    };
    if rc != ffi::SQLITE_OK {
        return Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            ffi::Error::new(rc),
            None,
        )));
    }
    Ok(())
}

unsafe extern "C" fn ntfs_nocase_cmp(
    _arg: *mut c_void,
    lhs_len: c_int,
    lhs_ptr: *const c_void,
    rhs_len: c_int,
    rhs_ptr: *const c_void,
) -> c_int {
    let ord = std::panic::catch_unwind(|| {
        let lhs_bytes = if lhs_len <= 0 || lhs_ptr.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(lhs_ptr.cast::<u8>(), lhs_len as usize) }
        };
        let rhs_bytes = if rhs_len <= 0 || rhs_ptr.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(rhs_ptr.cast::<u8>(), rhs_len as usize) }
        };
        match (std::str::from_utf8(lhs_bytes), std::str::from_utf8(rhs_bytes)) {
            (Ok(a), Ok(b)) => compare_ntfs_nocase(a, b),
            _ => {
                let a = String::from_utf8_lossy(lhs_bytes);
                let b = String::from_utf8_lossy(rhs_bytes);
                compare_ntfs_nocase(a.as_ref(), b.as_ref())
            }
        }
    })
    .unwrap_or(Ordering::Equal);

    match ord {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

fn compare_ntfs_nocase(lhs: &str, rhs: &str) -> Ordering {
    if lhs.is_ascii() && rhs.is_ascii() {
        for (&a, &b) in lhs.as_bytes().iter().zip(rhs.as_bytes()) {
            let ord = a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase());
            if ord != Ordering::Equal {
                return ord;
            }
        }
        return lhs.len().cmp(&rhs.len());
    }
    let mut left = lhs.chars().flat_map(char::to_uppercase);
    let mut right = rhs.chars().flat_map(char::to_uppercase);
    loop {
        match (left.next(), right.next()) {
            (Some(a), Some(b)) => {
                let ord = a.cmp(&b);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        }
    }
}

pub(crate) fn apply_read_write_pragmas(
    conn: &Connection,
    low_memory: bool,
) -> Result<(), StoreError> {
    let mem = query_process_memory();
    let cache_kib = adaptive_sqlite_cache_kib(&mem, low_memory);
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;\
         PRAGMA synchronous = NORMAL;\
         PRAGMA temp_store = FILE;\
         PRAGMA mmap_size = 0;\
         PRAGMA foreign_keys = OFF;\
         PRAGMA busy_timeout = 0;\
         PRAGMA cache_size = {cache_kib};"
    ))?;
    Ok(())
}

pub(crate) fn apply_read_only_pragmas(
    conn: &Connection,
    low_memory: bool,
) -> Result<(), StoreError> {
    let mem = query_process_memory();
    let cache_kib = adaptive_sqlite_cache_kib(&mem, low_memory);
    conn.execute_batch(&format!(
        "PRAGMA temp_store = FILE;\
         PRAGMA mmap_size = 0;\
         PRAGMA busy_timeout = 0;\
         PRAGMA cache_size = {cache_kib};\
         PRAGMA query_only = ON;"
    ))?;
    Ok(())
}

pub(crate) fn apply_shrink_memory(conn: &Connection, low_memory: bool) -> Result<(), StoreError> {
    let mem = query_process_memory();
    let cache_kib = adaptive_sqlite_cache_kib(&mem, low_memory);
    conn.execute_batch(&format!(
        "PRAGMA cache_size = {cache_kib};\
         PRAGMA shrink_memory;"
    ))?;
    Ok(())
}

pub(crate) fn run_wal_checkpoint(
    conn: &Connection,
    mode: &str,
) -> Result<(i64, i64, i64), StoreError> {
    let sql = format!("PRAGMA wal_checkpoint({mode});");
    let result = conn.query_row(&sql, [], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    Ok(result)
}

pub(crate) fn run_optimize(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch("PRAGMA optimize;")?;
    Ok(())
}

pub(crate) fn initialize_schema(conn: &Connection, root_path: &str) -> Result<(), StoreError> {
    let tx = TxGuard::begin_immediate(conn)?;
    conn.execute_batch(CREATE_TABLES_SQL)?;
    conn.execute_batch(CREATE_INDEXES_SQL)?;
    ensure_default_metadata(conn, root_path)?;
    tx.commit()
}

pub(crate) fn create_secondary_indexes(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(CREATE_INDEXES_SQL)?;
    Ok(())
}

pub(crate) fn drop_secondary_indexes(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(DROP_INDEXES_SQL)?;
    Ok(())
}

pub(crate) fn ensure_root_dir(conn: &Connection) -> Result<(), StoreError> {
    let root = frn_to_sql(NTFS_ROOT_FRN);
    let mut stmt = conn.prepare_cached(
        "INSERT INTO dirs (
             frn, parent_frn, name, is_reparse,
             direct_size, subtree_size, direct_files, total_files, total_dirs, depth
         )
         VALUES (?1, ?1, '', 0, 0, 0, 0, 0, 0, NULL)
         ON CONFLICT(frn) DO UPDATE SET
             parent_frn = excluded.parent_frn,
             name = '',
             is_reparse = 0",
    )?;
    stmt.execute(params![root])?;
    Ok(())
}

fn ensure_default_metadata(conn: &Connection, root_path: &str) -> Result<(), StoreError> {
    let defaults = [
        (META_ROOT_PATH, root_path),
        (META_VOLUME_SERIAL, "0"),
        (META_JOURNAL_ID, "0"),
        (META_NEXT_USN, "0"),
        (META_SCAN_MODE, ScanMode::DirectoryWalk.as_str()),
        (META_STATE, VolumeState::Pending.as_str()),
        (META_INDEXED_AT, "0"),
    ];
    let mut stmt = conn.prepare_cached("INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)")?;
    for (key, value) in defaults {
        stmt.execute(params![key, value])?;
    }
    Ok(())
}

pub(crate) fn upsert_meta_key(
    conn: &Connection,
    key: &str,
    value: &str,
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )?;
    stmt.execute(params![key, value])?;
    Ok(())
}

pub(crate) fn write_metadata_in_tx(
    conn: &Connection,
    meta: &VolumeMetadata,
) -> Result<(), StoreError> {
    let volume_serial = meta.volume_serial.to_string();
    let journal_id = meta.journal_id.to_string();
    let next_usn = meta.next_usn.to_string();
    let indexed_at = meta.indexed_at_unix.to_string();

    let entries = [
        (META_ROOT_PATH, meta.root_path.as_str()),
        (META_VOLUME_SERIAL, volume_serial.as_str()),
        (META_JOURNAL_ID, journal_id.as_str()),
        (META_NEXT_USN, next_usn.as_str()),
        (META_SCAN_MODE, meta.scan_mode.as_str()),
        (META_STATE, meta.state.as_str()),
        (META_INDEXED_AT, indexed_at.as_str()),
    ];

    let mut stmt = conn.prepare_cached(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )?;
    for (key, value) in entries {
        stmt.execute(params![key, value])?;
    }
    Ok(())
}

pub(crate) fn read_metadata(
    conn: &Connection,
    fallback_root_path: &str,
) -> Result<VolumeMetadata, StoreError> {
    let mut map = HashMap::new();
    {
        let mut stmt = conn.prepare_cached("SELECT key, value FROM meta")?;
        let rows = stmt.query_map(params![], |row| {
            let key: String = row.get(0)?;
            let value: String = row.get(1)?;
            Ok((key, value))
        })?;
        for row in rows {
            let (key, value) = row?;
            map.insert(key, value);
        }
    }

    let root_path = map
        .remove(META_ROOT_PATH)
        .unwrap_or_else(|| fallback_root_path.to_string());
    let volume_serial = parse_u64_meta(&map, META_VOLUME_SERIAL)?;
    let journal_id = parse_u64_meta(&map, META_JOURNAL_ID)?;
    let next_usn = parse_i64_meta(&map, META_NEXT_USN)?;
    let scan_mode = map
        .get(META_SCAN_MODE)
        .map(|v| ScanMode::parse(v))
        .unwrap_or(ScanMode::DirectoryWalk);
    let state = map
        .get(META_STATE)
        .map(|v| VolumeState::parse(v))
        .unwrap_or(VolumeState::Pending);
    let indexed_at_unix = parse_i64_meta(&map, META_INDEXED_AT)?;

    Ok(VolumeMetadata {
        root_path,
        volume_serial,
        journal_id,
        next_usn,
        scan_mode,
        state,
        indexed_at_unix,
    })
}

fn parse_u64_meta(map: &HashMap<String, String>, key: &str) -> Result<u64, StoreError> {
    match map.get(key) {
        Some(raw) => raw.parse::<u64>().map_err(|_| StoreError::InvalidMetadata {
            key: key.to_string(),
            value: raw.clone(),
        }),
        None => Ok(0),
    }
}

fn parse_i64_meta(map: &HashMap<String, String>, key: &str) -> Result<i64, StoreError> {
    match map.get(key) {
        Some(raw) => raw.parse::<i64>().map_err(|_| StoreError::InvalidMetadata {
            key: key.to_string(),
            value: raw.clone(),
        }),
        None => Ok(0),
    }
}
