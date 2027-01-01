use std::collections::{HashMap, HashSet};

use fsi_core::log_warn;
use fsi_core::types::{FsChange, NTFS_ROOT_FRN, UsnBatch};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::StoreError;
use crate::schema::{
    META_JOURNAL_ID, META_NEXT_USN, TxGuard, ensure_root_dir, frn_to_sql, sql_to_frn, u64_to_sql,
    upsert_meta_key,
};

#[derive(Debug, Clone, Copy, Default)]
struct DirectDelta {
    size: i64,
    files: i64,
}

#[derive(Debug, Clone, Copy, Default)]
struct SubtreeDelta {
    size: i64,
    files: i64,
    dirs: i64,
}

struct ExistingDir {
    parent_frn: u64,
    is_reparse: bool,
    direct_size: i64,
    direct_files: i64,
    subtree_size: i64,
    total_files: i64,
    total_dirs: i64,
}

pub(crate) fn apply_batch(conn: &Connection, batch: &UsnBatch) -> Result<usize, StoreError> {
    let tx = TxGuard::begin_immediate(conn)?;

    let mut direct_deltas: HashMap<u64, DirectDelta> = HashMap::new();
    let mut dirty_deltas: HashMap<u64, SubtreeDelta> = HashMap::new();
    let mut applied: usize = 0;

    for change in &batch.changes {
        match change {
            FsChange::UpsertFile {
                frn,
                parent_frn,
                size,
                ext,
                extra_parents,
            } => {
                apply_upsert_file(
                    conn,
                    *frn,
                    *parent_frn,
                    *size,
                    ext,
                    extra_parents,
                    &mut direct_deltas,
                    &mut dirty_deltas,
                )?;
                applied += 1;
            }
            FsChange::DeleteFile { frn } => {
                if apply_delete_file(conn, *frn, &mut direct_deltas, &mut dirty_deltas)? {
                    applied += 1;
                }
            }
            FsChange::UpsertDir {
                frn,
                parent_frn,
                name,
                is_reparse,
            } => {
                if apply_upsert_dir(
                    conn,
                    *frn,
                    *parent_frn,
                    name,
                    *is_reparse,
                    &mut direct_deltas,
                    &mut dirty_deltas,
                )? {
                    applied += 1;
                }
            }
            FsChange::DeleteDir { frn } => {
                if apply_delete_dir(conn, *frn, &mut direct_deltas, &mut dirty_deltas)? {
                    applied += 1;
                }
            }
        }
    }

    flush_deltas(conn, &mut direct_deltas, &mut dirty_deltas)?;

    let journal_str = batch.journal_id.to_string();
    let usn_str = batch.next_usn.to_string();
    upsert_meta_key(conn, META_JOURNAL_ID, &journal_str)?;
    upsert_meta_key(conn, META_NEXT_USN, &usn_str)?;

    tx.commit()?;
    Ok(applied)
}

fn add_direct_delta(map: &mut HashMap<u64, DirectDelta>, frn: u64, size: i64, files: i64) {
    if size == 0 && files == 0 {
        return;
    }
    let entry = map.entry(frn).or_default();
    entry.size = entry.size.saturating_add(size);
    entry.files = entry.files.saturating_add(files);
}

fn add_subtree_delta(
    map: &mut HashMap<u64, SubtreeDelta>,
    frn: u64,
    size: i64,
    files: i64,
    dirs: i64,
) {
    if size == 0 && files == 0 && dirs == 0 {
        return;
    }
    let entry = map.entry(frn).or_default();
    entry.size = entry.size.saturating_add(size);
    entry.files = entry.files.saturating_add(files);
    entry.dirs = entry.dirs.saturating_add(dirs);
}

#[allow(clippy::too_many_arguments)]
fn apply_upsert_file(
    conn: &Connection,
    frn: u64,
    parent_frn: u64,
    size: u64,
    ext: &str,
    extra_parents: &[u64],
    direct_deltas: &mut HashMap<u64, DirectDelta>,
    dirty_deltas: &mut HashMap<u64, SubtreeDelta>,
) -> Result<(), StoreError> {
    let frn_sql = frn_to_sql(frn);
    let parent_sql = frn_to_sql(parent_frn);
    let new_size = u64_to_sql(size);

    let previous: Option<(u64, i64)> = {
        let mut stmt =
            conn.prepare_cached("SELECT parent_frn, size FROM files WHERE frn = ?1")?;
        stmt.query_row(params![frn_sql], |row| {
            let old_parent = sql_to_frn(row.get::<_, i64>(0)?);
            let old_size = row.get::<_, i64>(1)?;
            Ok((old_parent, old_size))
        })
        .optional()?
    };

    {
        let mut stmt = conn.prepare_cached(
            "INSERT OR REPLACE INTO files (frn, parent_frn, size, ext)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        stmt.execute(params![frn_sql, parent_sql, new_size, ext])?;
    }

    {
        let mut del_links = conn.prepare_cached("DELETE FROM extra_links WHERE frn = ?1")?;
        del_links.execute(params![frn_sql])?;
    }

    if !extra_parents.is_empty() {
        let mut ins_link = conn.prepare_cached(
            "INSERT OR IGNORE INTO extra_links (frn, parent_frn) VALUES (?1, ?2)",
        )?;
        for &extra_parent in extra_parents {
            if extra_parent != parent_frn {
                ins_link.execute(params![frn_sql, frn_to_sql(extra_parent)])?;
            }
        }
    }

    match previous {
        Some((old_parent, old_size)) if old_parent == parent_frn => {
            let size_delta = new_size.saturating_sub(old_size);
            add_direct_delta(direct_deltas, parent_frn, size_delta, 0);
            add_subtree_delta(dirty_deltas, parent_frn, size_delta, 0, 0);
        }
        Some((old_parent, old_size)) => {
            let neg_old = old_size.saturating_neg();
            add_direct_delta(direct_deltas, old_parent, neg_old, -1);
            add_subtree_delta(dirty_deltas, old_parent, neg_old, -1, 0);
            add_direct_delta(direct_deltas, parent_frn, new_size, 1);
            add_subtree_delta(dirty_deltas, parent_frn, new_size, 1, 0);
        }
        None => {
            add_direct_delta(direct_deltas, parent_frn, new_size, 1);
            add_subtree_delta(dirty_deltas, parent_frn, new_size, 1, 0);
        }
    }

    Ok(())
}

fn apply_delete_file(
    conn: &Connection,
    frn: u64,
    direct_deltas: &mut HashMap<u64, DirectDelta>,
    dirty_deltas: &mut HashMap<u64, SubtreeDelta>,
) -> Result<bool, StoreError> {
    let frn_sql = frn_to_sql(frn);
    let previous: Option<(u64, i64)> = {
        let mut stmt =
            conn.prepare_cached("SELECT parent_frn, size FROM files WHERE frn = ?1")?;
        stmt.query_row(params![frn_sql], |row| {
            let old_parent = sql_to_frn(row.get::<_, i64>(0)?);
            let old_size = row.get::<_, i64>(1)?;
            Ok((old_parent, old_size))
        })
        .optional()?
    };

    {
        let mut del_links = conn.prepare_cached("DELETE FROM extra_links WHERE frn = ?1")?;
        del_links.execute(params![frn_sql])?;
    }

    if let Some((old_parent, old_size)) = previous {
        {
            let mut del_file = conn.prepare_cached("DELETE FROM files WHERE frn = ?1")?;
            del_file.execute(params![frn_sql])?;
        }
        let neg_old = old_size.saturating_neg();
        add_direct_delta(direct_deltas, old_parent, neg_old, -1);
        add_subtree_delta(dirty_deltas, old_parent, neg_old, -1, 0);
        Ok(true)
    } else {
        Ok(false)
    }
}

fn query_existing_dir(conn: &Connection, frn: u64) -> Result<Option<ExistingDir>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT parent_frn, is_reparse, direct_size, direct_files, subtree_size, total_files, total_dirs
         FROM dirs
         WHERE frn = ?1",
    )?;
    let row = stmt
        .query_row(params![frn_to_sql(frn)], |r| {
            Ok(ExistingDir {
                parent_frn: sql_to_frn(r.get::<_, i64>(0)?),
                is_reparse: r.get::<_, i64>(1)? != 0,
                direct_size: r.get::<_, i64>(2)?,
                direct_files: r.get::<_, i64>(3)?,
                subtree_size: r.get::<_, i64>(4)?,
                total_files: r.get::<_, i64>(5)?,
                total_dirs: r.get::<_, i64>(6)?,
            })
        })
        .optional()?;
    Ok(row)
}

fn query_parent_depth(conn: &Connection, parent_frn: u64) -> Result<Option<i64>, StoreError> {
    let mut stmt = conn.prepare_cached("SELECT depth FROM dirs WHERE frn = ?1")?;
    let depth = stmt
        .query_row(params![frn_to_sql(parent_frn)], |r| {
            r.get::<_, Option<i64>>(0)
        })
        .optional()?
        .flatten();
    Ok(depth)
}

fn query_direct_file_totals(conn: &Connection, parent_frn: u64) -> Result<(i64, i64), StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT COALESCE(SUM(size), 0), COUNT(*)
         FROM files
         WHERE parent_frn = ?1",
    )?;
    let totals = stmt.query_row(params![frn_to_sql(parent_frn)], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
    })?;
    Ok(totals)
}

fn query_direct_child_dir_totals(
    conn: &Connection,
    parent_frn: u64,
) -> Result<(i64, i64, i64), StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT COALESCE(SUM(subtree_size), 0),
                COALESCE(SUM(total_files), 0),
                COALESCE(SUM(1 + total_dirs), 0)
         FROM dirs
         WHERE parent_frn = ?1 AND frn != ?1 AND is_reparse = 0",
    )?;
    let totals = stmt.query_row(params![frn_to_sql(parent_frn)], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    Ok(totals)
}

fn would_create_cycle(conn: &Connection, frn: u64, new_parent: u64) -> Result<bool, StoreError> {
    if new_parent == frn {
        return Ok(true);
    }
    let mut stmt = conn.prepare_cached("SELECT parent_frn FROM dirs WHERE frn = ?1")?;
    let mut visited: HashSet<u64> = HashSet::new();
    let mut curr = new_parent;
    while visited.insert(curr) {
        if curr == frn {
            return Ok(true);
        }
        let parent: Option<u64> = stmt
            .query_row(params![frn_to_sql(curr)], |r| {
                Ok(sql_to_frn(r.get::<_, i64>(0)?))
            })
            .optional()?;
        let Some(next_parent) = parent else {
            break;
        };
        if next_parent == frn {
            return Ok(true);
        }
        if curr == NTFS_ROOT_FRN || next_parent == curr {
            break;
        }
        curr = next_parent;
    }
    Ok(false)
}

fn apply_upsert_dir(
    conn: &Connection,
    frn: u64,
    parent_frn: u64,
    name: &str,
    is_reparse: bool,
    direct_deltas: &mut HashMap<u64, DirectDelta>,
    dirty_deltas: &mut HashMap<u64, SubtreeDelta>,
) -> Result<bool, StoreError> {
    if frn == NTFS_ROOT_FRN {
        ensure_root_dir(conn)?;
        return Ok(false);
    }

    let existing = query_existing_dir(conn, frn)?;
    match existing {
        None => {
            if would_create_cycle(conn, frn, parent_frn)? {
                log_warn!(
                    "fsi-store",
                    "rejecting cyclic directory insert: frn={} -> parent_frn={}",
                    frn,
                    parent_frn
                );
                return Ok(false);
            }

            flush_deltas(conn, direct_deltas, dirty_deltas)?;
            let (orphan_file_size, orphan_file_count) = query_direct_file_totals(conn, frn)?;
            let (child_size, child_files, child_dirs) =
                query_direct_child_dir_totals(conn, frn)?;

            let (subtree_size, total_files, total_dirs) = if is_reparse {
                (0, 0, 0)
            } else {
                (
                    orphan_file_size.saturating_add(child_size),
                    orphan_file_count.saturating_add(child_files),
                    child_dirs,
                )
            };

            let depth = query_parent_depth(conn, parent_frn)?.map(|d| d.saturating_add(1));
            {
                let mut stmt = conn.prepare_cached(
                    "INSERT INTO dirs (
                         frn, parent_frn, name, is_reparse,
                         direct_size, subtree_size, direct_files, total_files, total_dirs, depth
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?;
                stmt.execute(params![
                    frn_to_sql(frn),
                    frn_to_sql(parent_frn),
                    name,
                    if is_reparse { 1i64 } else { 0i64 },
                    orphan_file_size,
                    subtree_size,
                    orphan_file_count,
                    total_files,
                    total_dirs,
                    depth,
                ])?;
            }
            if !is_reparse {
                add_subtree_delta(
                    dirty_deltas,
                    parent_frn,
                    subtree_size,
                    total_files,
                    total_dirs.saturating_add(1),
                );
            }
            Ok(true)
        }
        Some(prev) if prev.parent_frn == parent_frn && prev.is_reparse == is_reparse => {
            let mut stmt = conn.prepare_cached("UPDATE dirs SET name = ?1 WHERE frn = ?2")?;
            stmt.execute(params![name, frn_to_sql(frn)])?;
            Ok(true)
        }
        Some(prev) => {
            if prev.parent_frn != parent_frn && would_create_cycle(conn, frn, parent_frn)? {
                log_warn!(
                    "fsi-store",
                    "rejecting cyclic directory move: frn={} -> parent_frn={}",
                    frn,
                    parent_frn
                );
                return Ok(false);
            }

            flush_deltas(conn, direct_deltas, dirty_deltas)?;
            let Some(prev) = query_existing_dir(conn, frn)? else {
                return Ok(false);
            };

            if !prev.is_reparse {
                add_subtree_delta(
                    dirty_deltas,
                    prev.parent_frn,
                    prev.subtree_size.saturating_neg(),
                    prev.total_files.saturating_neg(),
                    prev.total_dirs.saturating_add(1).saturating_neg(),
                );
            }

            let new_depth = query_parent_depth(conn, parent_frn)?.map(|d| d.saturating_add(1));
            let frn_sql = frn_to_sql(frn);
            let parent_sql = frn_to_sql(parent_frn);

            match (prev.is_reparse, is_reparse) {
                (false, false) => {
                    let mut stmt = conn.prepare_cached(
                        "UPDATE dirs
                         SET parent_frn = ?1, name = ?2, depth = ?3
                         WHERE frn = ?4",
                    )?;
                    stmt.execute(params![parent_sql, name, new_depth, frn_sql])?;
                    add_subtree_delta(
                        dirty_deltas,
                        parent_frn,
                        prev.subtree_size,
                        prev.total_files,
                        prev.total_dirs.saturating_add(1),
                    );
                }
                (false, true) => {
                    let mut stmt = conn.prepare_cached(
                        "UPDATE dirs
                         SET parent_frn = ?1,
                             name = ?2,
                             is_reparse = 1,
                             subtree_size = 0,
                             total_files = 0,
                             total_dirs = 0,
                             depth = ?3
                         WHERE frn = ?4",
                    )?;
                    stmt.execute(params![parent_sql, name, new_depth, frn_sql])?;
                }
                (true, false) => {
                    let (child_size, child_files, child_dirs) =
                        query_direct_child_dir_totals(conn, frn)?;
                    let restored_size = prev.direct_size.saturating_add(child_size);
                    let restored_files = prev.direct_files.saturating_add(child_files);
                    let restored_dirs = child_dirs;

                    let mut stmt = conn.prepare_cached(
                        "UPDATE dirs
                         SET parent_frn = ?1,
                             name = ?2,
                             is_reparse = 0,
                             subtree_size = ?3,
                             total_files = ?4,
                             total_dirs = ?5,
                             depth = ?6
                         WHERE frn = ?7",
                    )?;
                    stmt.execute(params![
                        parent_sql,
                        name,
                        restored_size,
                        restored_files,
                        restored_dirs,
                        new_depth,
                        frn_sql,
                    ])?;
                    add_subtree_delta(
                        dirty_deltas,
                        parent_frn,
                        restored_size,
                        restored_files,
                        restored_dirs.saturating_add(1),
                    );
                }
                (true, true) => {
                    let mut stmt = conn.prepare_cached(
                        "UPDATE dirs
                         SET parent_frn = ?1, name = ?2, depth = ?3
                         WHERE frn = ?4",
                    )?;
                    stmt.execute(params![parent_sql, name, new_depth, frn_sql])?;
                }
            }

            Ok(true)
        }
    }
}

fn apply_delete_dir(
    conn: &Connection,
    frn: u64,
    direct_deltas: &mut HashMap<u64, DirectDelta>,
    dirty_deltas: &mut HashMap<u64, SubtreeDelta>,
) -> Result<bool, StoreError> {
    if frn == NTFS_ROOT_FRN {
        return Ok(false);
    }

    flush_deltas(conn, direct_deltas, dirty_deltas)?;
    let frn_sql = frn_to_sql(frn);
    let root_sql = frn_to_sql(NTFS_ROOT_FRN);
    let existing = query_existing_dir(conn, frn)?;

    {
        let mut del_links = conn.prepare_cached(
            "WITH RECURSIVE sub(frn) AS (
                 SELECT ?1
                 UNION
                 SELECT d.frn FROM dirs d JOIN sub s ON d.parent_frn = s.frn
                 WHERE d.frn != ?2
             )
             DELETE FROM extra_links
             WHERE parent_frn IN (SELECT frn FROM sub)
                OR frn IN (SELECT frn FROM files WHERE parent_frn IN (SELECT frn FROM sub))",
        )?;
        del_links.execute(params![frn_sql, root_sql])?;
    }
    {
        let mut del_files = conn.prepare_cached(
            "WITH RECURSIVE sub(frn) AS (
                 SELECT ?1
                 UNION
                 SELECT d.frn FROM dirs d JOIN sub s ON d.parent_frn = s.frn
                 WHERE d.frn != ?2
             )
             DELETE FROM files
             WHERE parent_frn IN (SELECT frn FROM sub)",
        )?;
        del_files.execute(params![frn_sql, root_sql])?;
    }

    if let Some(prev) = existing {
        if !prev.is_reparse {
            add_subtree_delta(
                dirty_deltas,
                prev.parent_frn,
                prev.subtree_size.saturating_neg(),
                prev.total_files.saturating_neg(),
                prev.total_dirs.saturating_add(1).saturating_neg(),
            );
        }
        let mut del_dirs = conn.prepare_cached(
            "WITH RECURSIVE sub(frn) AS (
                 SELECT ?1
                 UNION
                 SELECT d.frn FROM dirs d JOIN sub s ON d.parent_frn = s.frn
                 WHERE d.frn != ?2
             )
             DELETE FROM dirs
             WHERE frn IN (SELECT frn FROM sub)",
        )?;
        del_dirs.execute(params![frn_sql, root_sql])?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn flush_deltas(
    conn: &Connection,
    direct_deltas: &mut HashMap<u64, DirectDelta>,
    dirty_deltas: &mut HashMap<u64, SubtreeDelta>,
) -> Result<(), StoreError> {
    if !direct_deltas.is_empty() {
        let mut update_direct = conn.prepare_cached(
            "UPDATE dirs
             SET direct_size  = MAX(0, direct_size + ?1),
                 direct_files = MAX(0, direct_files + ?2)
             WHERE frn = ?3",
        )?;
        for (frn, delta) in direct_deltas.drain() {
            if delta.size == 0 && delta.files == 0 {
                continue;
            }
            update_direct.execute(params![delta.size, delta.files, frn_to_sql(frn)])?;
        }
    }

    if dirty_deltas.is_empty() {
        return Ok(());
    }

    let mut ancestor_deltas: HashMap<u64, SubtreeDelta> = HashMap::new();
    {
        let mut parent_lookup =
            conn.prepare_cached("SELECT parent_frn, is_reparse FROM dirs WHERE frn = ?1")?;
        let mut visited: HashSet<u64> = HashSet::new();

        for (start_frn, delta) in dirty_deltas.drain() {
            if delta.size == 0 && delta.files == 0 && delta.dirs == 0 {
                continue;
            }
            visited.clear();
            let mut curr = start_frn;
            while visited.insert(curr) {
                let row: Option<(u64, bool)> = parent_lookup
                    .query_row(params![frn_to_sql(curr)], |r| {
                        Ok((sql_to_frn(r.get::<_, i64>(0)?), r.get::<_, i64>(1)? != 0))
                    })
                    .optional()?;
                let Some((parent_frn, is_reparse)) = row else {
                    break;
                };
                if is_reparse {
                    break;
                }
                add_subtree_delta(
                    &mut ancestor_deltas,
                    curr,
                    delta.size,
                    delta.files,
                    delta.dirs,
                );
                if curr == NTFS_ROOT_FRN || parent_frn == curr {
                    break;
                }
                curr = parent_frn;
            }
        }
    }

    if !ancestor_deltas.is_empty() {
        let mut update_subtree = conn.prepare_cached(
            "UPDATE dirs
             SET subtree_size = MAX(0, subtree_size + ?1),
                 total_files  = MAX(0, total_files + ?2),
                 total_dirs   = MAX(0, total_dirs + ?3)
             WHERE frn = ?4",
        )?;
        for (frn, delta) in ancestor_deltas {
            if delta.size == 0 && delta.files == 0 && delta.dirs == 0 {
                continue;
            }
            update_subtree.execute(params![
                delta.size,
                delta.files,
                delta.dirs,
                frn_to_sql(frn),
            ])?;
        }
    }

    Ok(())
}
