use std::io;
use std::mem::size_of;

use crate::types::{
    DaemonStatusSnapshot, FolderStats, ScanMode, TypeBreakdown, VolumeState, VolumeStatusSnapshot,
};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\FolderSizeIndex";
pub const EVERYTHING_COMPAT_PIPE_NAME: &str = r"\\.\pipe\Everything IPC";

pub const CMD_STATUS: u32 = 1;
pub const CMD_GET_FOLDER_STATS: u32 = 2;
pub const CMD_RESCAN_VOLUME: u32 = 3;
pub const CMD_GET_TYPE_BREAKDOWN: u32 = 4;
pub const CMD_GET_FOLDER_SIZE: u32 = 18;

pub const STATUS_OK: u32 = 200;
pub const STATUS_BAD_REQUEST: u32 = 400;
pub const STATUS_NOT_FOUND: u32 = 404;
pub const STATUS_INTERNAL_ERROR: u32 = 500;
pub const STATUS_INVALID_COMMAND: u32 = 501;
pub const STATUS_INDEXING: u32 = 503;

pub const FRAME_HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub code: u32,
    pub size: u32,
}

impl FrameHeader {
    pub fn to_le_bytes(self) -> [u8; FRAME_HEADER_LEN] {
        let mut out = [0u8; FRAME_HEADER_LEN];
        out[0..4].copy_from_slice(&self.code.to_le_bytes());
        out[4..8].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn from_le_bytes(bytes: [u8; FRAME_HEADER_LEN]) -> Self {
        let code = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Self { code, size }
    }
}

pub fn encode_folder_stats(stats: FolderStats) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&stats.subtree_size.to_le_bytes());
    out[8..16].copy_from_slice(&stats.direct_size.to_le_bytes());
    out[16..24].copy_from_slice(&stats.file_count.to_le_bytes());
    out[24..32].copy_from_slice(&stats.dir_count.to_le_bytes());
    out
}

pub fn decode_folder_stats(bytes: &[u8]) -> io::Result<FolderStats> {
    if bytes.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid folder stats payload length",
        ));
    }
    Ok(FolderStats {
        subtree_size: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        direct_size: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        file_count: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        dir_count: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
    })
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).expect("protocol string length exceeds u32::MAX");
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

const MIN_VOLUME_STATUS_LEN: usize = 3 * size_of::<u32>() + 5 * size_of::<u64>();
const MIN_TYPE_BREAKDOWN_LEN: usize = size_of::<u32>() + 2 * size_of::<u64>();

fn read_u32(slice: &mut &[u8]) -> io::Result<u32> {
    if slice.len() < size_of::<u32>() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u32"));
    }
    let val = u32::from_le_bytes(slice[0..4].try_into().unwrap());
    *slice = &slice[4..];
    Ok(val)
}

fn read_u64(slice: &mut &[u8]) -> io::Result<u64> {
    if slice.len() < size_of::<u64>() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u64"));
    }
    let val = u64::from_le_bytes(slice[0..8].try_into().unwrap());
    *slice = &slice[8..];
    Ok(val)
}

fn read_i64(slice: &mut &[u8]) -> io::Result<i64> {
    if slice.len() < size_of::<i64>() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated i64"));
    }
    let val = i64::from_le_bytes(slice[0..8].try_into().unwrap());
    *slice = &slice[8..];
    Ok(val)
}

fn read_str(slice: &mut &[u8]) -> io::Result<String> {
    let len = read_u32(slice)? as usize;
    if slice.len() < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated string",
        ));
    }
    let s = std::str::from_utf8(&slice[..len])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .to_string();
    *slice = &slice[len..];
    Ok(s)
}

pub fn encode_status(snapshot: &DaemonStatusSnapshot) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&snapshot.pid.to_le_bytes());
    out.extend_from_slice(&snapshot.working_set_bytes.to_le_bytes());
    out.extend_from_slice(&snapshot.private_bytes.to_le_bytes());
    out.extend_from_slice(&snapshot.available_ram_bytes.to_le_bytes());
    let vol_count =
        u32::try_from(snapshot.volumes.len()).expect("volume count exceeds u32::MAX");
    out.extend_from_slice(&vol_count.to_le_bytes());
    for vol in &snapshot.volumes {
        push_str(&mut out, &vol.root_path);
        push_str(&mut out, vol.state.as_str());
        push_str(&mut out, vol.scan_mode.as_str());
        out.extend_from_slice(&vol.dir_count.to_le_bytes());
        out.extend_from_slice(&vol.file_count.to_le_bytes());
        out.extend_from_slice(&vol.total_bytes.to_le_bytes());
        out.extend_from_slice(&vol.db_bytes.to_le_bytes());
        out.extend_from_slice(&vol.next_usn.to_le_bytes());
    }
    out
}

pub fn decode_status(mut bytes: &[u8]) -> io::Result<DaemonStatusSnapshot> {
    let pid = read_u32(&mut bytes)?;
    let working_set_bytes = read_u64(&mut bytes)?;
    let private_bytes = read_u64(&mut bytes)?;
    let available_ram_bytes = read_u64(&mut bytes)?;
    let count = read_u32(&mut bytes)? as usize;
    if count > bytes.len() / MIN_VOLUME_STATUS_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "volume status count exceeds remaining payload length",
        ));
    }
    let mut volumes = Vec::with_capacity(count);
    for _ in 0..count {
        let root_path = read_str(&mut bytes)?;
        let state = VolumeState::parse(&read_str(&mut bytes)?);
        let scan_mode = ScanMode::parse(&read_str(&mut bytes)?);
        let dir_count = read_u64(&mut bytes)?;
        let file_count = read_u64(&mut bytes)?;
        let total_bytes = read_u64(&mut bytes)?;
        let db_bytes = read_u64(&mut bytes)?;
        let next_usn = read_i64(&mut bytes)?;
        volumes.push(VolumeStatusSnapshot {
            root_path,
            state,
            scan_mode,
            dir_count,
            file_count,
            total_bytes,
            db_bytes,
            next_usn,
        });
    }
    if !bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in status payload",
        ));
    }
    Ok(DaemonStatusSnapshot {
        pid,
        working_set_bytes,
        private_bytes,
        available_ram_bytes,
        volumes,
    })
}

pub fn encode_type_breakdown(items: &[TypeBreakdown]) -> Vec<u8> {
    let mut out = Vec::new();
    let item_count = u32::try_from(items.len()).expect("type breakdown count exceeds u32::MAX");
    out.extend_from_slice(&item_count.to_le_bytes());
    for item in items {
        push_str(&mut out, &item.ext);
        out.extend_from_slice(&item.total_size.to_le_bytes());
        out.extend_from_slice(&item.file_count.to_le_bytes());
    }
    out
}

pub fn decode_type_breakdown(mut bytes: &[u8]) -> io::Result<Vec<TypeBreakdown>> {
    let count = read_u32(&mut bytes)? as usize;
    if count > bytes.len() / MIN_TYPE_BREAKDOWN_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "type breakdown count exceeds remaining payload length",
        ));
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let ext = read_str(&mut bytes)?;
        let total_size = read_u64(&mut bytes)?;
        let file_count = read_u64(&mut bytes)?;
        items.push(TypeBreakdown {
            ext,
            total_size,
            file_count,
        });
    }
    if !bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in type breakdown payload",
        ));
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_headers_stats_and_status() {
        let hdr = FrameHeader {
            code: CMD_GET_FOLDER_SIZE,
            size: 42,
        };
        assert_eq!(FrameHeader::from_le_bytes(hdr.to_le_bytes()), hdr);

        let stats = FolderStats {
            subtree_size: 987654321,
            direct_size: 123456,
            file_count: 300,
            dir_count: 40,
        };
        assert_eq!(decode_folder_stats(&encode_folder_stats(stats)).unwrap(), stats);

        let status = DaemonStatusSnapshot {
            pid: 4242,
            working_set_bytes: 12_000_000,
            private_bytes: 8_000_000,
            available_ram_bytes: 16_000_000_000,
            volumes: vec![VolumeStatusSnapshot {
                root_path: "C:".to_string(),
                state: VolumeState::Ready,
                scan_mode: ScanMode::NtfsMft,
                dir_count: 100,
                file_count: 1000,
                total_bytes: 5_000_000,
                db_bytes: 200_000,
                next_usn: 8192,
            }],
        };
        assert_eq!(decode_status(&encode_status(&status)).unwrap(), status);

        let items = vec![TypeBreakdown {
            ext: "bin".to_string(),
            total_size: 4096,
            file_count: 2,
        }];
        assert_eq!(
            decode_type_breakdown(&encode_type_breakdown(&items)).unwrap(),
            items
        );
    }

    #[test]
    fn rejects_inflated_counts_and_trailing_bytes() {
        let mut bad_status = vec![0u8; 4 + 8 + 8 + 8];
        bad_status.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_status(&bad_status).is_err());

        let mut trailing_status = encode_status(&DaemonStatusSnapshot {
            pid: 1,
            working_set_bytes: 2,
            private_bytes: 3,
            available_ram_bytes: 4,
            volumes: Vec::new(),
        });
        trailing_status.push(0xAA);
        assert!(decode_status(&trailing_status).is_err());

        let mut bad_types = Vec::new();
        bad_types.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_type_breakdown(&bad_types).is_err());

        let mut trailing_types = encode_type_breakdown(&[]);
        trailing_types.push(0xBB);
        assert!(decode_type_breakdown(&trailing_types).is_err());
    }
}
