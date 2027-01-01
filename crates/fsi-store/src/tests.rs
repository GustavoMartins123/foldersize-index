use fsi_core::types::{
    DirRecord, ExtraLinkRecord, FileRecord, FolderStats, FsChange, NTFS_ROOT_FRN, ScanMode,
    TypeBreakdown, UsnBatch, VolumeMetadata, VolumeState,
};
use tempfile::tempdir;

use crate::{StoreError, VolumeStore};

fn segs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn sample_meta(root: &str, journal_id: u64, next_usn: i64) -> VolumeMetadata {
    VolumeMetadata {
        root_path: root.to_string(),
        volume_serial: 0xABCD_1234,
        journal_id,
        next_usn,
        scan_mode: ScanMode::NtfsMft,
        state: VolumeState::Pending,
        indexed_at_unix: 1_700_000_000,
    }
}

#[test]
fn full_rescan_rollup_handles_hierarchy_reparse_hardlinks_and_cycles() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_C.db");
    let mut store = VolumeStore::open(&db_path, "C:").unwrap();
    assert_eq!(store.db_path(), db_path.as_path());

    let initial_meta = store.read_metadata().unwrap();
    assert_eq!(initial_meta.root_path, "C:");
    assert_eq!(initial_meta.state, VolumeState::Pending);

    let meta = sample_meta("C:", 42, 1000);
    let mut ingest = store.begin_full_rescan(&meta).unwrap();

    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Windows".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 11,
            parent_frn: 10,
            name: "System32".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 12,
            parent_frn: 10,
            name: "WinSxS".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 20,
            parent_frn: NTFS_ROOT_FRN,
            name: "Projects".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 21,
            parent_frn: 20,
            name: "Rust".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 22,
            parent_frn: 20,
            name: "JunctionDocs".to_string(),
            is_reparse: true,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 23,
            parent_frn: 22,
            name: "InsideJunction".to_string(),
            is_reparse: false,
        })
        .unwrap();

    ingest
        .push_dir(&DirRecord {
            frn: 30,
            parent_frn: 31,
            name: "CycleA".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 31,
            parent_frn: 30,
            name: "CycleB".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 32,
            parent_frn: 32,
            name: "SelfCycle".to_string(),
            is_reparse: false,
        })
        .unwrap();

    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: NTFS_ROOT_FRN,
            size: 100,
            ext: "txt".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 101,
            parent_frn: 11,
            size: 400,
            ext: "dll".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 102,
            parent_frn: 11,
            size: 600,
            ext: "exe".to_string(),
        })
        .unwrap();
    ingest
        .push_extra_link(&ExtraLinkRecord {
            frn: 101,
            parent_frn: 12,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 103,
            parent_frn: 21,
            size: 1500,
            ext: "rs".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 104,
            parent_frn: 23,
            size: 9999,
            ext: "bin".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 105,
            parent_frn: 30,
            size: 7777,
            ext: "dat".to_string(),
        })
        .unwrap();

    let snapshot = ingest.finish(&meta).unwrap();
    assert_eq!(snapshot.root_path, "C:");
    assert_eq!(snapshot.state, VolumeState::Ready);
    assert_eq!(snapshot.scan_mode, ScanMode::NtfsMft);
    assert_eq!(snapshot.total_bytes, 2600);
    assert_eq!(snapshot.dir_count, 11);
    assert_eq!(snapshot.file_count, 6);
    assert_eq!(snapshot.next_usn, 1000);
    assert!(snapshot.db_bytes > 0);

    assert_eq!(
        store.query_folder_stats(&[]).unwrap(),
        Some(FolderStats {
            subtree_size: 2600,
            direct_size: 100,
            file_count: 4,
            dir_count: 5,
        })
    );
    assert_eq!(store.query_folder_size(&[]).unwrap(), Some(2600));

    assert_eq!(
        store.query_folder_stats(&segs(&["windows"])).unwrap(),
        Some(FolderStats {
            subtree_size: 1000,
            direct_size: 0,
            file_count: 2,
            dir_count: 2,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["WINDOWS", "system32"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 1000,
            direct_size: 1000,
            file_count: 2,
            dir_count: 0,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Windows", "WinSxS"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 0,
            direct_size: 0,
            file_count: 0,
            dir_count: 0,
        })
    );
    assert_eq!(
        store.query_folder_stats(&segs(&["Projects"])).unwrap(),
        Some(FolderStats {
            subtree_size: 1500,
            direct_size: 0,
            file_count: 1,
            dir_count: 1,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Projects", "JunctionDocs"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 0,
            direct_size: 0,
            file_count: 0,
            dir_count: 0,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Projects", "Missing"]))
            .unwrap(),
        None
    );

    let persisted = store.read_metadata().unwrap();
    assert_eq!(persisted.volume_serial, 0xABCD_1234);
    assert_eq!(persisted.journal_id, 42);
    assert_eq!(persisted.next_usn, 1000);
    assert_eq!(persisted.indexed_at_unix, 1_700_000_000);
    assert_eq!(persisted.state, VolumeState::Ready);

    store.shrink_memory(false).unwrap();
    store.shrink_memory(true).unwrap();
}

#[test]
fn incremental_usn_batch_updates_files_dirs_subtrees_and_cursor_atomically() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_E.db");
    let mut store = VolumeStore::open(&db_path, "E:").unwrap();

    let meta = sample_meta("E:", 77, 10);
    let mut ingest = store.begin_full_rescan(&meta).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Alpha".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 11,
            parent_frn: 10,
            name: "Sub".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 12,
            parent_frn: 11,
            name: "Deep".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 20,
            parent_frn: NTFS_ROOT_FRN,
            name: "Beta".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: 12,
            size: 500,
            ext: "bin".to_string(),
        })
        .unwrap();
    ingest.finish(&meta).unwrap();

    let applied = store
        .apply_usn_batch(&UsnBatch {
            journal_id: 77,
            next_usn: 20,
            changes: vec![
                FsChange::UpsertFile {
                    frn: 101,
                    parent_frn: 10,
                    size: 300,
                    ext: "log".to_string(),
                    extra_parents: vec![],
                },
                FsChange::UpsertFile {
                    frn: 100,
                    parent_frn: 12,
                    size: 800,
                    ext: "bin".to_string(),
                    extra_parents: vec![],
                },
            ],
        })
        .unwrap();
    assert_eq!(applied, 2);
    assert_eq!(store.read_metadata().unwrap().next_usn, 20);
    assert_eq!(
        store.query_folder_stats(&segs(&["Alpha"])).unwrap(),
        Some(FolderStats {
            subtree_size: 1100,
            direct_size: 300,
            file_count: 2,
            dir_count: 2,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Alpha", "Sub", "Deep"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 800,
            direct_size: 800,
            file_count: 1,
            dir_count: 0,
        })
    );

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 77,
            next_usn: 30,
            changes: vec![
                FsChange::UpsertFile {
                    frn: 100,
                    parent_frn: 12,
                    size: 200,
                    ext: "bin".to_string(),
                    extra_parents: vec![],
                },
                FsChange::UpsertFile {
                    frn: 101,
                    parent_frn: 20,
                    size: 350,
                    ext: "log".to_string(),
                    extra_parents: vec![],
                },
            ],
        })
        .unwrap();
    assert_eq!(
        store.query_folder_stats(&segs(&["Alpha"])).unwrap(),
        Some(FolderStats {
            subtree_size: 200,
            direct_size: 0,
            file_count: 1,
            dir_count: 2,
        })
    );
    assert_eq!(
        store.query_folder_stats(&segs(&["Beta"])).unwrap(),
        Some(FolderStats {
            subtree_size: 350,
            direct_size: 350,
            file_count: 1,
            dir_count: 0,
        })
    );
    assert_eq!(store.query_folder_size(&[]).unwrap(), Some(550));

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 77,
            next_usn: 40,
            changes: vec![FsChange::UpsertDir {
                frn: 11,
                parent_frn: 10,
                name: "SubRenamed".to_string(),
                is_reparse: false,
            }],
        })
        .unwrap();
    assert_eq!(
        store.query_folder_stats(&segs(&["Alpha", "Sub"])).unwrap(),
        None
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["alpha", "subrenamed"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 200,
            direct_size: 0,
            file_count: 1,
            dir_count: 1,
        })
    );

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 77,
            next_usn: 50,
            changes: vec![FsChange::UpsertDir {
                frn: 11,
                parent_frn: 20,
                name: "MovedSub".to_string(),
                is_reparse: false,
            }],
        })
        .unwrap();
    assert_eq!(
        store.query_folder_stats(&segs(&["Alpha"])).unwrap(),
        Some(FolderStats {
            subtree_size: 0,
            direct_size: 0,
            file_count: 0,
            dir_count: 0,
        })
    );
    assert_eq!(
        store.query_folder_stats(&segs(&["Beta"])).unwrap(),
        Some(FolderStats {
            subtree_size: 550,
            direct_size: 350,
            file_count: 2,
            dir_count: 2,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Beta", "MovedSub", "Deep"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 200,
            direct_size: 200,
            file_count: 1,
            dir_count: 0,
        })
    );
    assert_eq!(
        store.query_folder_stats(&[]).unwrap(),
        Some(FolderStats {
            subtree_size: 550,
            direct_size: 0,
            file_count: 2,
            dir_count: 4,
        })
    );

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 77,
            next_usn: 60,
            changes: vec![
                FsChange::DeleteFile { frn: 101 },
                FsChange::UpsertDir {
                    frn: 30,
                    parent_frn: 10,
                    name: "Ephemeral".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertFile {
                    frn: 102,
                    parent_frn: 30,
                    size: 900,
                    ext: "tmp".to_string(),
                    extra_parents: vec![],
                },
                FsChange::DeleteFile { frn: 102 },
                FsChange::DeleteDir { frn: 30 },
                FsChange::DeleteDir { frn: 11 },
            ],
        })
        .unwrap();

    assert_eq!(store.read_metadata().unwrap().next_usn, 60);
    assert_eq!(
        store.query_folder_stats(&segs(&["Alpha"])).unwrap(),
        Some(FolderStats {
            subtree_size: 0,
            direct_size: 0,
            file_count: 0,
            dir_count: 0,
        })
    );
    assert_eq!(
        store.query_folder_stats(&segs(&["Beta"])).unwrap(),
        Some(FolderStats {
            subtree_size: 0,
            direct_size: 0,
            file_count: 0,
            dir_count: 0,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Beta", "MovedSub"]))
            .unwrap(),
        None
    );
    assert_eq!(
        store.query_folder_stats(&[]).unwrap(),
        Some(FolderStats {
            subtree_size: 0,
            direct_size: 0,
            file_count: 0,
            dir_count: 2,
        })
    );
    let post_delete_snap = store.status_snapshot().unwrap();
    assert_eq!(post_delete_snap.file_count, 0);
    assert_eq!(post_delete_snap.dir_count, 3);
    assert!(store.query_type_breakdown(None).unwrap().is_empty());

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 77,
            next_usn: 70,
            changes: vec![
                FsChange::UpsertFile {
                    frn: 105,
                    parent_frn: 10,
                    size: 400,
                    ext: "dat".to_string(),
                    extra_parents: vec![],
                },
                FsChange::UpsertDir {
                    frn: 10,
                    parent_frn: NTFS_ROOT_FRN,
                    name: "Alpha".to_string(),
                    is_reparse: true,
                },
            ],
        })
        .unwrap();
    assert_eq!(store.query_folder_size(&segs(&["Alpha"])).unwrap(), Some(0));
    assert_eq!(store.query_folder_size(&[]).unwrap(), Some(0));

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 77,
            next_usn: 80,
            changes: vec![FsChange::UpsertDir {
                frn: 10,
                parent_frn: NTFS_ROOT_FRN,
                name: "Alpha".to_string(),
                is_reparse: false,
            }],
        })
        .unwrap();
    assert_eq!(
        store.query_folder_size(&segs(&["Alpha"])).unwrap(),
        Some(400)
    );
    assert_eq!(store.query_folder_size(&[]).unwrap(), Some(400));
}

#[test]
fn read_only_handle_observes_live_wal_commits_concurrently() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_D.db");
    let mut writer = VolumeStore::open(&db_path, "D:").unwrap();

    let meta = sample_meta("D:", 9, 500);
    let mut ingest = writer.begin_full_rescan(&meta).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Media".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: 10,
            size: 1024,
            ext: "mkv".to_string(),
        })
        .unwrap();
    ingest.finish(&meta).unwrap();

    let reader = VolumeStore::open_read_only(&db_path, "D:").unwrap();
    assert!(matches!(
        reader.set_state(VolumeState::Degraded),
        Err(StoreError::ReadOnly)
    ));
    assert_eq!(
        reader.query_folder_size(&segs(&["media"])).unwrap(),
        Some(1024)
    );
    assert_eq!(reader.read_metadata().unwrap().next_usn, 500);

    writer
        .apply_usn_batch(&UsnBatch {
            journal_id: 9,
            next_usn: 750,
            changes: vec![
                FsChange::UpsertDir {
                    frn: 11,
                    parent_frn: 10,
                    name: "Clips".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertFile {
                    frn: 101,
                    parent_frn: 11,
                    size: 2048,
                    ext: "mp4".to_string(),
                    extra_parents: vec![],
                },
            ],
        })
        .unwrap();

    assert_eq!(
        reader.query_folder_stats(&segs(&["Media"])).unwrap(),
        Some(FolderStats {
            subtree_size: 3072,
            direct_size: 1024,
            file_count: 2,
            dir_count: 1,
        })
    );
    assert_eq!(
        reader
            .query_folder_size(&segs(&["Media", "Clips"]))
            .unwrap(),
        Some(2048)
    );
    let snap = reader.status_snapshot().unwrap();
    assert_eq!(snap.next_usn, 750);
    assert_eq!(snap.total_bytes, 3072);
    assert_eq!(snap.state, VolumeState::Ready);
}

#[test]
fn type_breakdown_aggregates_and_respects_optional_limit() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_F.db");
    let mut store = VolumeStore::open(&db_path, "F:").unwrap();

    let meta = sample_meta("F:", 1, 100);
    let mut ingest = store.begin_full_rescan(&meta).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Assets".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 11,
            parent_frn: NTFS_ROOT_FRN,
            name: "Links".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: 10,
            size: 5000,
            ext: "mp4".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 101,
            parent_frn: 10,
            size: 3000,
            ext: "mp4".to_string(),
        })
        .unwrap();
    ingest
        .push_extra_link(&ExtraLinkRecord {
            frn: 100,
            parent_frn: 11,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 102,
            parent_frn: 10,
            size: 2000,
            ext: "png".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 103,
            parent_frn: 10,
            size: 400,
            ext: String::new(),
        })
        .unwrap();
    ingest.finish(&meta).unwrap();

    let all = store.query_type_breakdown(None).unwrap();
    assert_eq!(
        all,
        vec![
            TypeBreakdown {
                ext: "mp4".to_string(),
                total_size: 8000,
                file_count: 2,
            },
            TypeBreakdown {
                ext: "png".to_string(),
                total_size: 2000,
                file_count: 1,
            },
            TypeBreakdown {
                ext: String::new(),
                total_size: 400,
                file_count: 1,
            },
        ]
    );

    let top_two = store.query_type_breakdown(Some(2)).unwrap();
    assert_eq!(top_two.len(), 2);
    assert_eq!(top_two[0].ext, "mp4");
    assert_eq!(top_two[1].ext, "png");

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 1,
            next_usn: 200,
            changes: vec![
                FsChange::DeleteFile { frn: 103 },
                FsChange::UpsertFile {
                    frn: 102,
                    parent_frn: 10,
                    size: 9000,
                    ext: "png".to_string(),
                    extra_parents: vec![],
                },
            ],
        })
        .unwrap();

    let updated = store.query_type_breakdown(None).unwrap();
    assert_eq!(
        updated,
        vec![
            TypeBreakdown {
                ext: "png".to_string(),
                total_size: 9000,
                file_count: 1,
            },
            TypeBreakdown {
                ext: "mp4".to_string(),
                total_size: 8000,
                file_count: 2,
            },
        ]
    );
}

#[test]
fn rescan_replaces_existing_data_and_supports_empty_volume() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_G.db");
    let mut store = VolumeStore::open(&db_path, "G:").unwrap();

    let meta1 = sample_meta("G:", 5, 100);
    let mut ingest = store.begin_full_rescan(&meta1).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "OldDir".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: 10,
            size: 1234,
            ext: "old".to_string(),
        })
        .unwrap();
    ingest.finish(&meta1).unwrap();

    assert_eq!(
        store.query_folder_size(&segs(&["OldDir"])).unwrap(),
        Some(1234)
    );

    let meta2 = sample_meta("G:", 6, 0);
    let ingest_empty = store.begin_full_rescan(&meta2).unwrap();
    let snap = ingest_empty.finish(&meta2).unwrap();
    assert_eq!(snap.state, VolumeState::Ready);
    assert_eq!(snap.total_bytes, 0);
    assert_eq!(snap.dir_count, 1);
    assert_eq!(snap.file_count, 0);
    assert_eq!(store.query_folder_size(&segs(&["OldDir"])).unwrap(), None);
    assert_eq!(store.query_folder_size(&[]).unwrap(), Some(0));
}

#[test]
fn reparse_clear_restores_child_directory_subtrees() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_H.db");
    let mut store = VolumeStore::open(&db_path, "H:").unwrap();

    let meta = sample_meta("H:", 11, 100);
    let mut ingest = store.begin_full_rescan(&meta).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Container".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 11,
            parent_frn: 10,
            name: "LinkDir".to_string(),
            is_reparse: true,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 12,
            parent_frn: 11,
            name: "ChildDir".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 13,
            parent_frn: 12,
            name: "GrandChild".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 14,
            parent_frn: 11,
            name: "NestedLink".to_string(),
            is_reparse: true,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: 12,
            size: 600,
            ext: "bin".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 101,
            parent_frn: 13,
            size: 400,
            ext: "bin".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 102,
            parent_frn: 11,
            size: 250,
            ext: "txt".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 103,
            parent_frn: 14,
            size: 999,
            ext: "dat".to_string(),
        })
        .unwrap();
    ingest.finish(&meta).unwrap();

    assert_eq!(
        store.query_folder_size(&segs(&["Container"])).unwrap(),
        Some(0)
    );
    assert_eq!(
        store
            .query_folder_size(&segs(&["Container", "LinkDir"]))
            .unwrap(),
        Some(0)
    );

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 11,
            next_usn: 200,
            changes: vec![
                FsChange::UpsertFile {
                    frn: 104,
                    parent_frn: 12,
                    size: 150,
                    ext: "bin".to_string(),
                    extra_parents: vec![],
                },
                FsChange::UpsertDir {
                    frn: 11,
                    parent_frn: 10,
                    name: "LinkDir".to_string(),
                    is_reparse: false,
                },
            ],
        })
        .unwrap();

    assert_eq!(
        store
            .query_folder_stats(&segs(&["Container", "LinkDir", "ChildDir"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 1150,
            direct_size: 750,
            file_count: 3,
            dir_count: 1,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Container", "LinkDir"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 1400,
            direct_size: 250,
            file_count: 4,
            dir_count: 2,
        })
    );
    assert_eq!(
        store.query_folder_stats(&segs(&["Container"])).unwrap(),
        Some(FolderStats {
            subtree_size: 1400,
            direct_size: 0,
            file_count: 4,
            dir_count: 3,
        })
    );
    assert_eq!(
        store.query_folder_stats(&[]).unwrap(),
        Some(FolderStats {
            subtree_size: 1400,
            direct_size: 0,
            file_count: 4,
            dir_count: 4,
        })
    );
}

#[test]
fn out_of_order_upsert_file_before_upsert_dir_same_and_cross_batch() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_I.db");
    let mut store = VolumeStore::open(&db_path, "I:").unwrap();

    let meta = sample_meta("I:", 12, 10);
    store.begin_full_rescan(&meta).unwrap().finish(&meta).unwrap();

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 12,
            next_usn: 20,
            changes: vec![
                FsChange::UpsertFile {
                    frn: 100,
                    parent_frn: 50,
                    size: 700,
                    ext: "txt".to_string(),
                    extra_parents: vec![],
                },
                FsChange::UpsertDir {
                    frn: 51,
                    parent_frn: 50,
                    name: "Inner".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertFile {
                    frn: 101,
                    parent_frn: 51,
                    size: 300,
                    ext: "txt".to_string(),
                    extra_parents: vec![],
                },
            ],
        })
        .unwrap();
    assert_eq!(store.query_folder_size(&[]).unwrap(), Some(0));

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 12,
            next_usn: 30,
            changes: vec![FsChange::UpsertDir {
                frn: 50,
                parent_frn: NTFS_ROOT_FRN,
                name: "CrossBatchDir".to_string(),
                is_reparse: false,
            }],
        })
        .unwrap();

    assert_eq!(
        store.query_folder_stats(&segs(&["CrossBatchDir"])).unwrap(),
        Some(FolderStats {
            subtree_size: 1000,
            direct_size: 700,
            file_count: 2,
            dir_count: 1,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["CrossBatchDir", "Inner"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 300,
            direct_size: 300,
            file_count: 1,
            dir_count: 0,
        })
    );
    assert_eq!(
        store.query_folder_stats(&[]).unwrap(),
        Some(FolderStats {
            subtree_size: 1000,
            direct_size: 0,
            file_count: 2,
            dir_count: 2,
        })
    );

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 12,
            next_usn: 40,
            changes: vec![
                FsChange::UpsertFile {
                    frn: 200,
                    parent_frn: 60,
                    size: 450,
                    ext: "log".to_string(),
                    extra_parents: vec![],
                },
                FsChange::UpsertDir {
                    frn: 61,
                    parent_frn: 60,
                    name: "Nested".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertFile {
                    frn: 201,
                    parent_frn: 61,
                    size: 550,
                    ext: "log".to_string(),
                    extra_parents: vec![],
                },
                FsChange::UpsertDir {
                    frn: 60,
                    parent_frn: NTFS_ROOT_FRN,
                    name: "SameBatchDir".to_string(),
                    is_reparse: false,
                },
            ],
        })
        .unwrap();

    assert_eq!(
        store.query_folder_stats(&segs(&["SameBatchDir"])).unwrap(),
        Some(FolderStats {
            subtree_size: 1000,
            direct_size: 450,
            file_count: 2,
            dir_count: 1,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["SameBatchDir", "Nested"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 550,
            direct_size: 550,
            file_count: 1,
            dir_count: 0,
        })
    );
    assert_eq!(
        store.query_folder_stats(&[]).unwrap(),
        Some(FolderStats {
            subtree_size: 2000,
            direct_size: 0,
            file_count: 4,
            dir_count: 4,
        })
    );
}

#[test]
fn cyclic_dir_move_is_rejected_without_corrupting_totals() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_J.db");
    let mut store = VolumeStore::open(&db_path, "J:").unwrap();

    let meta = sample_meta("J:", 13, 100);
    let mut ingest = store.begin_full_rescan(&meta).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Parent".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 11,
            parent_frn: 10,
            name: "Child".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 12,
            parent_frn: 11,
            name: "GrandChild".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: 12,
            size: 1200,
            ext: "pak".to_string(),
        })
        .unwrap();
    ingest.finish(&meta).unwrap();

    let applied = store
        .apply_usn_batch(&UsnBatch {
            journal_id: 13,
            next_usn: 200,
            changes: vec![
                FsChange::UpsertDir {
                    frn: 10,
                    parent_frn: 10,
                    name: "Parent".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertDir {
                    frn: 10,
                    parent_frn: 11,
                    name: "Parent".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertDir {
                    frn: 10,
                    parent_frn: 12,
                    name: "Parent".to_string(),
                    is_reparse: false,
                },
                FsChange::UpsertDir {
                    frn: 99,
                    parent_frn: 99,
                    name: "SelfNew".to_string(),
                    is_reparse: false,
                },
            ],
        })
        .unwrap();

    assert_eq!(applied, 0);
    assert_eq!(store.read_metadata().unwrap().next_usn, 200);
    assert_eq!(
        store.query_folder_stats(&segs(&["Parent"])).unwrap(),
        Some(FolderStats {
            subtree_size: 1200,
            direct_size: 0,
            file_count: 1,
            dir_count: 2,
        })
    );
    assert_eq!(
        store
            .query_folder_stats(&segs(&["Parent", "Child", "GrandChild"]))
            .unwrap(),
        Some(FolderStats {
            subtree_size: 1200,
            direct_size: 1200,
            file_count: 1,
            dir_count: 0,
        })
    );
    assert_eq!(
        store.query_folder_stats(&[]).unwrap(),
        Some(FolderStats {
            subtree_size: 1200,
            direct_size: 0,
            file_count: 1,
            dir_count: 3,
        })
    );
}

#[test]
fn unicode_accented_case_insensitive_folder_lookup() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_K.db");
    let mut store = VolumeStore::open(&db_path, "K:").unwrap();

    let meta = sample_meta("K:", 14, 10);
    let mut ingest = store.begin_full_rescan(&meta).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Área".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 11,
            parent_frn: 10,
            name: "Música".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 12,
            parent_frn: NTFS_ROOT_FRN,
            name: "Café".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 13,
            parent_frn: NTFS_ROOT_FRN,
            name: "Документы".to_string(),
            is_reparse: false,
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 100,
            parent_frn: 11,
            size: 888,
            ext: "flac".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 101,
            parent_frn: 12,
            size: 333,
            ext: "txt".to_string(),
        })
        .unwrap();
    ingest
        .push_file(&FileRecord {
            frn: 102,
            parent_frn: 13,
            size: 444,
            ext: "pdf".to_string(),
        })
        .unwrap();
    ingest.finish(&meta).unwrap();

    let reader = VolumeStore::open_read_only(&db_path, "K:").unwrap();

    for handle in [&store, &reader] {
        assert_eq!(handle.query_folder_size(&segs(&["área"])).unwrap(), Some(888));
        assert_eq!(handle.query_folder_size(&segs(&["ÁREA"])).unwrap(), Some(888));
        assert_eq!(
            handle.query_folder_size(&segs(&["área", "MÚSICA"])).unwrap(),
            Some(888)
        );
        assert_eq!(
            handle.query_folder_size(&segs(&["ÁrEa", "música"])).unwrap(),
            Some(888)
        );
        assert_eq!(handle.query_folder_size(&segs(&["CAFÉ"])).unwrap(), Some(333));
        assert_eq!(handle.query_folder_size(&segs(&["café"])).unwrap(), Some(333));
        assert_eq!(
            handle.query_folder_size(&segs(&["документы"])).unwrap(),
            Some(444)
        );
        assert_eq!(
            handle.query_folder_size(&segs(&["ДОКУМЕНТЫ"])).unwrap(),
            Some(444)
        );
    }

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 14,
            next_usn: 20,
            changes: vec![FsChange::UpsertDir {
                frn: 12,
                parent_frn: NTFS_ROOT_FRN,
                name: "Übung".to_string(),
                is_reparse: false,
            }],
        })
        .unwrap();

    assert_eq!(reader.query_folder_size(&segs(&["übung"])).unwrap(), Some(333));
    assert_eq!(reader.query_folder_size(&segs(&["ÜBUNG"])).unwrap(), Some(333));
    assert_eq!(reader.query_folder_size(&segs(&["café"])).unwrap(), None);
}

#[test]
fn bulk_finish_and_checkpoint_truncate_zero_out_wal_file() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vol_W.db");
    let mut store = VolumeStore::open(&db_path, "W:").unwrap();

    let meta = sample_meta("W:", 21, 500);
    let mut ingest = store.begin_full_rescan(&meta).unwrap();
    ingest
        .push_dir(&DirRecord {
            frn: 10,
            parent_frn: NTFS_ROOT_FRN,
            name: "Data".to_string(),
            is_reparse: false,
        })
        .unwrap();
    for i in 0..200u64 {
        ingest
            .push_file(&FileRecord {
                frn: 100 + i,
                parent_frn: 10,
                size: 1024,
                ext: "bin".to_string(),
            })
            .unwrap();
    }
    let snap = ingest.finish(&meta).unwrap();
    assert_eq!(snap.total_bytes, 200 * 1024);

    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_os);
    let wal_len_after_finish = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len_after_finish, 0);

    store
        .apply_usn_batch(&UsnBatch {
            journal_id: 21,
            next_usn: 600,
            changes: vec![FsChange::UpsertFile {
                frn: 999,
                parent_frn: 10,
                size: 4096,
                ext: "dat".to_string(),
                extra_parents: vec![],
            }],
        })
        .unwrap();

    let (busy, _, _) = store.checkpoint_truncate().unwrap();
    assert_eq!(busy, 0);
    let wal_len_after_truncate = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len_after_truncate, 0);
    assert_eq!(
        store.query_folder_size(&segs(&["Data"])).unwrap(),
        Some(200 * 1024 + 4096)
    );
}
