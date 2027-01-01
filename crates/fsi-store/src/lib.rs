mod error;
mod ingest;
mod schema;
mod usn;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use fsi_core::memory::OsMemoryPressureWatcher;
use fsi_core::types::{
    FolderStats, NTFS_ROOT_FRN, TypeBreakdown, UsnBatch, VolumeMetadata, VolumeState,
    VolumeStatusSnapshot,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

pub use error::StoreError;
pub use ingest::BulkIngestor;

use schema::{
    META_STATE, TxGuard, apply_read_only_pragmas, apply_read_write_pragmas, apply_shrink_memory,
    frn_to_sql, initialize_schema, read_metadata as read_metadata_from_conn, register_collations,
    run_wal_checkpoint, sql_to_frn, sql_to_u64, u64_to_sql, upsert_meta_key, write_metadata_in_tx,
};

pub struct VolumeStore {
    pub(crate) conn: Connection,
    db_path: PathBuf,
    root_path: String,
    read_only: bool,
    pressure_watcher: Option<OsMemoryPressureWatcher>,
}

impl VolumeStore {
    pub fn open(db_path: impl AsRef<Path>, root_path: &str) -> Result<Self, StoreError> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)?;
        register_collations(&conn)?;
        let pressure_watcher = OsMemoryPressureWatcher::new();
        let low_memory = pressure_watcher
            .as_ref()
            .is_some_and(OsMemoryPressureWatcher::is_low_memory);

        apply_read_write_pragmas(&conn, low_memory)?;
        initialize_schema(&conn, root_path)?;

        Ok(Self {
            conn,
            db_path,
            root_path: root_path.to_string(),
            read_only: false,
            pressure_watcher,
        })
    }

    pub fn open_read_only(db_path: impl AsRef<Path>, root_path: &str) -> Result<Self, StoreError> {
        let db_path = db_path.as_ref().to_path_buf();
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&db_path, flags)?;
        register_collations(&conn)?;
        let pressure_watcher = OsMemoryPressureWatcher::new();
        let low_memory = pressure_watcher
            .as_ref()
            .is_some_and(OsMemoryPressureWatcher::is_low_memory);

        apply_read_only_pragmas(&conn, low_memory)?;

        Ok(Self {
            conn,
            db_path,
            root_path: root_path.to_string(),
            read_only: true,
            pressure_watcher,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn read_metadata(&self) -> Result<VolumeMetadata, StoreError> {
        read_metadata_from_conn(&self.conn, &self.root_path)
    }

    pub fn write_metadata(&self, meta: &VolumeMetadata) -> Result<(), StoreError> {
        if self.read_only {
            return Err(StoreError::ReadOnly);
        }
        let tx = TxGuard::begin_immediate(&self.conn)?;
        write_metadata_in_tx(&self.conn, meta)?;
        tx.commit()
    }

    pub fn set_state(&self, state: VolumeState) -> Result<(), StoreError> {
        if self.read_only {
            return Err(StoreError::ReadOnly);
        }
        upsert_meta_key(&self.conn, META_STATE, state.as_str())
    }

    pub fn shrink_memory(&self, low_memory: bool) -> Result<(), StoreError> {
        let effective_low = low_memory || self.is_os_low_memory();
        apply_shrink_memory(&self.conn, effective_low)
    }

    pub fn checkpoint_truncate(&self) -> Result<(i64, i64, i64), StoreError> {
        if self.read_only {
            return Err(StoreError::ReadOnly);
        }
        let result = run_wal_checkpoint(&self.conn, "TRUNCATE")?;
        self.shrink_memory(false)?;
        Ok(result)
    }

    pub fn checkpoint_passive(&self) -> Result<(i64, i64, i64), StoreError> {
        if self.read_only {
            return Err(StoreError::ReadOnly);
        }
        run_wal_checkpoint(&self.conn, "PASSIVE")
    }

    pub fn begin_full_rescan(
        &mut self,
        meta: &VolumeMetadata,
    ) -> Result<BulkIngestor<'_>, StoreError> {
        if self.read_only {
            return Err(StoreError::ReadOnly);
        }
        BulkIngestor::begin(self, meta)
    }

    pub fn apply_usn_batch(&mut self, batch: &UsnBatch) -> Result<usize, StoreError> {
        if self.read_only {
            return Err(StoreError::ReadOnly);
        }
        let applied = usn::apply_batch(&self.conn, batch)?;
        let _ = self.checkpoint_passive();
        self.shrink_memory(false)?;
        Ok(applied)
    }

    pub fn query_folder_stats(
        &self,
        segments: &[String],
    ) -> Result<Option<FolderStats>, StoreError> {
        if segments.is_empty() {
            let mut stmt = self.conn.prepare_cached(
                "SELECT direct_size, subtree_size, total_files, total_dirs
                 FROM dirs
                 WHERE frn = ?1",
            )?;
            let stats = stmt
                .query_row(params![frn_to_sql(NTFS_ROOT_FRN)], |row| {
                    Ok(FolderStats {
                        direct_size: sql_to_u64(row.get::<_, i64>(0)?),
                        subtree_size: sql_to_u64(row.get::<_, i64>(1)?),
                        file_count: sql_to_u64(row.get::<_, i64>(2)?),
                        dir_count: sql_to_u64(row.get::<_, i64>(3)?),
                    })
                })
                .optional()?;
            return Ok(stats);
        }

        let mut stmt = self.conn.prepare_cached(
            "SELECT frn, is_reparse, direct_size, subtree_size, total_files, total_dirs
             FROM dirs
             WHERE parent_frn = ?1 AND name = ?2 AND frn != ?1
             LIMIT 1",
        )?;

        let mut current_frn = NTFS_ROOT_FRN;
        let mut stats = FolderStats::default();

        for segment in segments {
            let found = stmt
                .query_row(params![frn_to_sql(current_frn), segment.as_str()], |row| {
                    let frn = sql_to_frn(row.get::<_, i64>(0)?);
                    let _is_reparse = row.get::<_, i64>(1)? != 0;
                    let folder_stats = FolderStats {
                        direct_size: sql_to_u64(row.get::<_, i64>(2)?),
                        subtree_size: sql_to_u64(row.get::<_, i64>(3)?),
                        file_count: sql_to_u64(row.get::<_, i64>(4)?),
                        dir_count: sql_to_u64(row.get::<_, i64>(5)?),
                    };
                    Ok((frn, folder_stats))
                })
                .optional()?;

            let Some((next_frn, next_stats)) = found else {
                return Ok(None);
            };
            current_frn = next_frn;
            stats = next_stats;
        }

        Ok(Some(stats))
    }

    pub fn query_folder_size(&self, segments: &[String]) -> Result<Option<u64>, StoreError> {
        Ok(self.query_folder_stats(segments)?.map(|s| s.subtree_size))
    }

    pub fn query_type_breakdown(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<TypeBreakdown>, StoreError> {
        let mut out = Vec::new();
        match limit {
            Some(cap) => {
                let mut stmt = self.conn.prepare_cached(
                    "SELECT ext, COALESCE(SUM(size), 0) AS total_size, COUNT(*) AS file_count
                     FROM files
                     GROUP BY ext
                     ORDER BY total_size DESC, ext ASC
                     LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![u64_to_sql(cap as u64)], |row| {
                    Ok(TypeBreakdown {
                        ext: row.get(0)?,
                        total_size: sql_to_u64(row.get::<_, i64>(1)?),
                        file_count: sql_to_u64(row.get::<_, i64>(2)?),
                    })
                })?;
                for row in rows {
                    out.push(row?);
                }
            }
            None => {
                let mut stmt = self.conn.prepare_cached(
                    "SELECT ext, COALESCE(SUM(size), 0) AS total_size, COUNT(*) AS file_count
                     FROM files
                     GROUP BY ext
                     ORDER BY total_size DESC, ext ASC",
                )?;
                let rows = stmt.query_map(params![], |row| {
                    Ok(TypeBreakdown {
                        ext: row.get(0)?,
                        total_size: sql_to_u64(row.get::<_, i64>(1)?),
                        file_count: sql_to_u64(row.get::<_, i64>(2)?),
                    })
                })?;
                for row in rows {
                    out.push(row?);
                }
            }
        }
        Ok(out)
    }

    pub fn status_snapshot(&self) -> Result<VolumeStatusSnapshot, StoreError> {
        let meta = self.read_metadata()?;

        let total_bytes: u64 = {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT subtree_size FROM dirs WHERE frn = ?1")?;
            stmt.query_row(params![frn_to_sql(NTFS_ROOT_FRN)], |row| {
                Ok(sql_to_u64(row.get::<_, i64>(0)?))
            })
            .optional()?
            .unwrap_or(0)
        };

        let dir_count: u64 = {
            let mut stmt = self.conn.prepare_cached("SELECT COUNT(*) FROM dirs")?;
            stmt.query_row(params![], |row| Ok(sql_to_u64(row.get::<_, i64>(0)?)))?
        };

        let file_count: u64 = {
            let mut stmt = self.conn.prepare_cached("SELECT COUNT(*) FROM files")?;
            stmt.query_row(params![], |row| Ok(sql_to_u64(row.get::<_, i64>(0)?)))?
        };

        let db_bytes = compute_db_disk_bytes(&self.db_path);

        Ok(VolumeStatusSnapshot {
            root_path: meta.root_path,
            state: meta.state,
            scan_mode: meta.scan_mode,
            dir_count,
            file_count,
            total_bytes,
            db_bytes,
            next_usn: meta.next_usn,
        })
    }

    pub(crate) fn is_os_low_memory(&self) -> bool {
        self.pressure_watcher
            .as_ref()
            .is_some_and(OsMemoryPressureWatcher::is_low_memory)
    }
}

fn compute_db_disk_bytes(db_path: &Path) -> u64 {
    let main_bytes = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    let wal_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    main_bytes.saturating_add(wal_bytes)
}
