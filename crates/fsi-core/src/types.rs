pub const NTFS_ROOT_FRN: u64 = 5;
pub const FRN_RECORD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

#[inline]
pub const fn normalize_frn(raw: u64) -> u64 {
    raw & FRN_RECORD_MASK
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    NtfsMft,
    DirectoryWalk,
}

impl ScanMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NtfsMft => "mft",
            Self::DirectoryWalk => "walk",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "mft" => Self::NtfsMft,
            _ => Self::DirectoryWalk,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeState {
    Pending,
    Scanning,
    Ready,
    Degraded,
}

impl VolumeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Scanning => "scanning",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "scanning" => Self::Scanning,
            "ready" => Self::Ready,
            "degraded" => Self::Degraded,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMetadata {
    pub root_path: String,
    pub volume_serial: u64,
    pub journal_id: u64,
    pub next_usn: i64,
    pub scan_mode: ScanMode,
    pub state: VolumeState,
    pub indexed_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirRecord {
    pub frn: u64,
    pub parent_frn: u64,
    pub name: String,
    pub is_reparse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub frn: u64,
    pub parent_frn: u64,
    pub size: u64,
    pub ext: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraLinkRecord {
    pub frn: u64,
    pub parent_frn: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FolderStats {
    pub subtree_size: u64,
    pub direct_size: u64,
    pub file_count: u64,
    pub dir_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsChange {
    UpsertDir {
        frn: u64,
        parent_frn: u64,
        name: String,
        is_reparse: bool,
    },
    DeleteDir {
        frn: u64,
    },
    UpsertFile {
        frn: u64,
        parent_frn: u64,
        size: u64,
        ext: String,
        extra_parents: Vec<u64>,
    },
    DeleteFile {
        frn: u64,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsnBatch {
    pub journal_id: u64,
    pub next_usn: i64,
    pub changes: Vec<FsChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeStatusSnapshot {
    pub root_path: String,
    pub state: VolumeState,
    pub scan_mode: ScanMode,
    pub dir_count: u64,
    pub file_count: u64,
    pub total_bytes: u64,
    pub db_bytes: u64,
    pub next_usn: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonStatusSnapshot {
    pub pid: u32,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub available_ram_bytes: u64,
    pub volumes: Vec<VolumeStatusSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeBreakdown {
    pub ext: String,
    pub total_size: u64,
    pub file_count: u64,
}
