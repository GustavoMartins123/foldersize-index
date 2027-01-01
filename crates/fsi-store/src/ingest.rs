use std::mem::size_of;

use fsi_core::log_debug;
use fsi_core::memory::{adaptive_sqlite_cache_kib, query_process_memory};
use fsi_core::types::{
    DirRecord, ExtraLinkRecord, FileRecord, NTFS_ROOT_FRN, VolumeMetadata, VolumeState,
    VolumeStatusSnapshot,
};
use rusqlite::{Connection, params};

use crate::VolumeStore;
use crate::error::StoreError;
use crate::schema::{
    TxGuard, create_secondary_indexes, drop_secondary_indexes, ensure_root_dir, frn_to_sql,
    run_optimize, run_wal_checkpoint, u64_to_sql, write_metadata_in_tx,
};

pub struct BulkIngestor<'a> {
    store: &'a mut VolumeStore,
    in_tx: bool,
    pending_bytes: usize,
    tx_budget_bytes: usize,
}

impl<'a> BulkIngestor<'a> {
    pub(crate) fn begin(
        store: &'a mut VolumeStore,
        meta: &VolumeMetadata,
    ) -> Result<Self, StoreError> {
        let mut scanning_meta = meta.clone();
        scanning_meta.state = VolumeState::Scanning;

        {
            let tx = TxGuard::begin_immediate(&store.conn)?;
            drop_secondary_indexes(&store.conn)?;
            store
                .conn
                .execute_batch("DELETE FROM dirs; DELETE FROM files; DELETE FROM extra_links;")?;
            write_metadata_in_tx(&store.conn, &scanning_meta)?;
            tx.commit()?;
        }

        let (cache_kib, tx_budget_bytes) = compute_adaptive_budget(store);
        store
            .conn
            .execute_batch(&format!("PRAGMA cache_size = {cache_kib}; PRAGMA shrink_memory;"))?;
        store.conn.execute_batch("BEGIN IMMEDIATE;")?;

        Ok(Self {
            store,
            in_tx: true,
            pending_bytes: 0,
            tx_budget_bytes,
        })
    }

    pub fn push_dir(&mut self, rec: &DirRecord) -> Result<(), StoreError> {
        {
            let mut stmt = self.store.conn.prepare_cached(
                "INSERT OR REPLACE INTO dirs (
                     frn, parent_frn, name, is_reparse,
                     direct_size, subtree_size, direct_files, total_files, total_dirs, depth
                 )
                 VALUES (?1, ?2, ?3, ?4, 0, 0, 0, 0, 0, NULL)",
            )?;
            stmt.execute(params![
                frn_to_sql(rec.frn),
                frn_to_sql(rec.parent_frn),
                rec.name.as_str(),
                if rec.is_reparse { 1i64 } else { 0i64 },
            ])?;
        }

        let added = size_of::<DirRecord>().saturating_add(rec.name.len());
        self.maybe_flush_batch(added)
    }

    pub fn push_file(&mut self, rec: &FileRecord) -> Result<(), StoreError> {
        {
            let mut stmt = self.store.conn.prepare_cached(
                "INSERT OR REPLACE INTO files (frn, parent_frn, size, ext)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            stmt.execute(params![
                frn_to_sql(rec.frn),
                frn_to_sql(rec.parent_frn),
                u64_to_sql(rec.size),
                rec.ext.as_str(),
            ])?;
        }

        let added = size_of::<FileRecord>().saturating_add(rec.ext.len());
        self.maybe_flush_batch(added)
    }

    pub fn push_extra_link(&mut self, rec: &ExtraLinkRecord) -> Result<(), StoreError> {
        {
            let mut stmt = self.store.conn.prepare_cached(
                "INSERT OR IGNORE INTO extra_links (frn, parent_frn)
                 VALUES (?1, ?2)",
            )?;
            stmt.execute(params![frn_to_sql(rec.frn), frn_to_sql(rec.parent_frn)])?;
        }

        self.maybe_flush_batch(size_of::<ExtraLinkRecord>())
    }

    pub fn finish(mut self, final_meta: &VolumeMetadata) -> Result<VolumeStatusSnapshot, StoreError> {
        if self.in_tx {
            self.store.conn.execute_batch("COMMIT;")?;
            self.in_tx = false;
        }

        let mut ready_meta = final_meta.clone();
        ready_meta.state = VolumeState::Ready;

        {
            let tx = TxGuard::begin_immediate(&self.store.conn)?;
            ensure_root_dir(&self.store.conn)?;
            create_secondary_indexes(&self.store.conn)?;
            run_disk_backed_rollup(&self.store.conn)?;
            write_metadata_in_tx(&self.store.conn, &ready_meta)?;
            tx.commit()?;
        }

        let _ = run_optimize(&self.store.conn);
        let _ = run_wal_checkpoint(&self.store.conn, "TRUNCATE");
        self.store.shrink_memory(false)?;
        let snapshot = self.store.status_snapshot()?;
        log_debug!(
            "fsi-store",
            "full rescan finished for {}: dirs={} files={} total_bytes={} db_bytes={}",
            snapshot.root_path,
            snapshot.dir_count,
            snapshot.file_count,
            snapshot.total_bytes,
            snapshot.db_bytes
        );
        Ok(snapshot)
    }

    fn maybe_flush_batch(&mut self, added_bytes: usize) -> Result<(), StoreError> {
        self.pending_bytes = self.pending_bytes.saturating_add(added_bytes);
        if self.pending_bytes < self.tx_budget_bytes {
            return Ok(());
        }

        if self.in_tx {
            self.store.conn.execute_batch("COMMIT;")?;
            self.in_tx = false;
        }

        let (cache_kib, tx_budget_bytes) = compute_adaptive_budget(self.store);
        self.store
            .conn
            .execute_batch(&format!("PRAGMA cache_size = {cache_kib}; PRAGMA shrink_memory;"))?;
        self.tx_budget_bytes = tx_budget_bytes;
        self.pending_bytes = 0;

        self.store.conn.execute_batch("BEGIN IMMEDIATE;")?;
        self.in_tx = true;
        Ok(())
    }
}

impl Drop for BulkIngestor<'_> {
    fn drop(&mut self) {
        if self.in_tx {
            let _ = self.store.conn.execute_batch("ROLLBACK;");
            self.in_tx = false;
        }
    }
}

fn compute_adaptive_budget(store: &VolumeStore) -> (i64, usize) {
    let mem = query_process_memory();
    let low_memory = store.is_os_low_memory();
    let cache_kib = adaptive_sqlite_cache_kib(&mem, low_memory);
    let budget_bytes = (cache_kib.unsigned_abs() as usize).saturating_mul(1024);
    (cache_kib, budget_bytes)
}

fn run_disk_backed_rollup(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "UPDATE dirs SET direct_size = 0, direct_files = 0, depth = NULL;
         UPDATE dirs
         SET direct_size = agg.dir_size,
             direct_files = agg.dir_files
         FROM (
             SELECT parent_frn,
                    COALESCE(SUM(size), 0) AS dir_size,
                    COUNT(*) AS dir_files
             FROM files
             GROUP BY parent_frn
         ) AS agg
         WHERE dirs.frn = agg.parent_frn;",
    )?;

    conn.execute(
        "UPDATE dirs SET depth = 0 WHERE frn = ?1",
        params![frn_to_sql(NTFS_ROOT_FRN)],
    )?;

    let mut current_depth: i64 = 0;
    {
        let mut depth_stmt = conn.prepare_cached(
            "UPDATE dirs
             SET depth = ?1
             WHERE parent_frn IN (SELECT frn FROM dirs WHERE depth = ?2)
               AND +depth IS NULL",
        )?;
        loop {
            let next_depth = current_depth.saturating_add(1);
            let updated = depth_stmt.execute(params![next_depth, current_depth])?;
            if updated == 0 {
                break;
            }
            current_depth = next_depth;
        }
    }

    conn.execute_batch(
        "UPDATE dirs
         SET subtree_size = CASE WHEN is_reparse = 0 THEN direct_size ELSE 0 END,
             total_files  = CASE WHEN is_reparse = 0 THEN direct_files ELSE 0 END,
             total_dirs   = 0;",
    )?;

    if current_depth >= 1 {
        let mut rollup_stmt = conn.prepare_cached(
            "UPDATE dirs
             SET subtree_size = dirs.subtree_size + agg.child_size,
                 total_files  = dirs.total_files + agg.child_files,
                 total_dirs   = dirs.total_dirs + agg.child_dirs
             FROM (
                 SELECT parent_frn,
                        COALESCE(SUM(subtree_size), 0) AS child_size,
                        COALESCE(SUM(total_files), 0) AS child_files,
                        COALESCE(SUM(1 + total_dirs), 0) AS child_dirs
                 FROM dirs
                 WHERE depth = ?1 AND is_reparse = 0
                 GROUP BY parent_frn
             ) AS agg
             WHERE dirs.frn = agg.parent_frn
               AND dirs.is_reparse = 0",
        )?;

        for depth in (1..=current_depth).rev() {
            rollup_stmt.execute(params![depth])?;
        }
    }

    Ok(())
}
