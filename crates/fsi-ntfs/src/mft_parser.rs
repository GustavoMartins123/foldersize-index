use fsi_core::types::normalize_frn;

use crate::NtfsError;

const MFT_SIGNATURE: &[u8; 4] = b"FILE";
const MFT_HEADER_MIN_LEN: usize = 48;
const MFT_RECORD_IN_USE: u16 = 0x0001;
const MFT_RECORD_IS_DIRECTORY: u16 = 0x0002;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;

const FILE_ATTR_REPARSE_POINT: u32 = 0x0400;
const NTFS_DEFAULT_FIXUP_STRIDE: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMftRecord {
    pub frn: u64,
    pub base_frn: Option<u64>,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub names: Vec<(u64, String, u8)>,
    pub data_size: Option<u64>,
    pub has_unnamed_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DetailedMftRecord {
    pub record: ParsedMftRecord,
    pub has_attribute_list: bool,
    pub sequence_number: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttributeListEntry {
    pub attr_type: u32,
    pub name_len: u8,
    pub target_frn: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttributeListSource {
    None,
    Resident(Vec<AttributeListEntry>),
    NonResident {
        real_size: u64,
        runs: Vec<(i64, u64)>,
    },
}

#[inline]
fn namespace_priority(namespace: u8) -> u8 {
    match namespace {
        1 => 4,
        3 => 3,
        0 => 2,
        2 => 1,
        _ => 0,
    }
}

pub(crate) fn merge_filename(
    names: &mut Vec<(u64, String, u8)>,
    parent_frn: u64,
    name: String,
    namespace: u8,
) {
    if let Some(existing) = names.iter_mut().find(|(p, _, _)| *p == parent_frn) {
        if namespace_priority(namespace) > namespace_priority(existing.2) {
            existing.1 = name;
            existing.2 = namespace;
        }
    } else {
        names.push((parent_frn, name, namespace));
    }
}

pub fn apply_usa_fixup(record: &mut [u8], bytes_per_sector: usize) -> Result<(), NtfsError> {
    if record.len() < MFT_HEADER_MIN_LEN {
        return Err(NtfsError::CorruptMft(format!(
            "MFT record too short: {} bytes",
            record.len()
        )));
    }
    if bytes_per_sector < 2 {
        return Err(NtfsError::CorruptMft(format!(
            "invalid bytes_per_sector: {bytes_per_sector}"
        )));
    }
    if &record[0..4] != MFT_SIGNATURE {
        return Err(NtfsError::CorruptMft(format!(
            "invalid MFT signature: {:02X?}",
            &record[0..4]
        )));
    }

    let usa_offset = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_count = u16::from_le_bytes([record[6], record[7]]) as usize;

    if usa_count < 2 {
        return Err(NtfsError::CorruptMft(format!(
            "invalid USA count: {usa_count}"
        )));
    }

    let usa_bytes = usa_count
        .checked_mul(2)
        .ok_or_else(|| NtfsError::CorruptMft("USA size overflow".to_string()))?;
    let usa_end = usa_offset
        .checked_add(usa_bytes)
        .ok_or_else(|| NtfsError::CorruptMft("USA offset overflow".to_string()))?;
    if usa_offset < 42 || usa_end > record.len() {
        return Err(NtfsError::CorruptMft(format!(
            "USA bounds out of range: offset={usa_offset}, count={usa_count}, record_len={}",
            record.len()
        )));
    }

    let sector_count = usa_count - 1;
    let stride = match sector_count.checked_mul(bytes_per_sector) {
        Some(covered) if covered <= record.len() => bytes_per_sector,
        _ if bytes_per_sector > NTFS_DEFAULT_FIXUP_STRIDE
            && sector_count
                .checked_mul(NTFS_DEFAULT_FIXUP_STRIDE)
                .is_some_and(|covered| covered <= record.len()) =>
        {
            NTFS_DEFAULT_FIXUP_STRIDE
        }
        _ => {
            return Err(NtfsError::CorruptMft(format!(
                "USA sector coverage exceeds record length: sectors={sector_count}, sector_bytes={bytes_per_sector}, record_len={}",
                record.len()
            )));
        }
    };

    let usn = [record[usa_offset], record[usa_offset + 1]];

    for sector_idx in 0..sector_count {
        let tail_pos = (sector_idx + 1) * stride - 2;
        if record[tail_pos] != usn[0] || record[tail_pos + 1] != usn[1] {
            return Err(NtfsError::CorruptMft(format!(
                "USA mismatch at sector {sector_idx}: expected {:02X}{:02X}, found {:02X}{:02X}",
                usn[0], usn[1], record[tail_pos], record[tail_pos + 1]
            )));
        }
    }

    for sector_idx in 0..sector_count {
        let entry_pos = usa_offset + (sector_idx + 1) * 2;
        let tail_pos = (sector_idx + 1) * stride - 2;
        record[tail_pos] = record[entry_pos];
        record[tail_pos + 1] = record[entry_pos + 1];
    }

    Ok(())
}

pub fn parse_mft_record(
    record_index: u64,
    record: &mut [u8],
    bytes_per_sector: usize,
) -> Result<Option<ParsedMftRecord>, NtfsError> {
    parse_mft_record_detailed(record_index, record, bytes_per_sector)
        .map(|opt| opt.map(|detailed| detailed.record))
}

pub(crate) fn parse_mft_record_detailed(
    record_index: u64,
    record: &mut [u8],
    bytes_per_sector: usize,
) -> Result<Option<DetailedMftRecord>, NtfsError> {
    if record.len() < MFT_HEADER_MIN_LEN {
        return Err(NtfsError::CorruptMft(format!(
            "MFT record {record_index} too short: {} bytes",
            record.len()
        )));
    }
    if record[0..4] == [0, 0, 0, 0] {
        return Ok(None);
    }

    apply_usa_fixup(record, bytes_per_sector)?;
    parse_fixed_mft_record_detailed(record_index, record)
}

fn parse_fixed_mft_record_detailed(
    record_index: u64,
    record: &[u8],
) -> Result<Option<DetailedMftRecord>, NtfsError> {
    if record.len() < MFT_HEADER_MIN_LEN {
        return Err(NtfsError::CorruptMft(format!(
            "MFT record {record_index} too short: {} bytes",
            record.len()
        )));
    }

    let flags = u16::from_le_bytes([record[22], record[23]]);
    if (flags & MFT_RECORD_IN_USE) == 0 {
        return Ok(None);
    }

    let is_dir = (flags & MFT_RECORD_IS_DIRECTORY) != 0;
    let sequence_number = u16::from_le_bytes([record[16], record[17]]);
    let first_attr_offset = u16::from_le_bytes([record[20], record[21]]) as usize;
    let bytes_used = u32::from_le_bytes([record[24], record[25], record[26], record[27]]) as usize;
    let base_raw = u64::from_le_bytes([
        record[32], record[33], record[34], record[35], record[36], record[37], record[38],
        record[39],
    ]);
    let base_norm = normalize_frn(base_raw);
    let base_frn = (base_norm != 0).then_some(base_norm);

    if first_attr_offset < 42 || first_attr_offset > record.len() {
        return Err(NtfsError::CorruptMft(format!(
            "MFT record {record_index} invalid first_attr_offset: {first_attr_offset}"
        )));
    }

    let limit = if bytes_used >= first_attr_offset && bytes_used <= record.len() {
        bytes_used
    } else {
        record.len()
    };

    let mut is_reparse = false;
    let mut names: Vec<(u64, String, u8)> = Vec::new();
    let mut data_size: Option<u64> = None;
    let mut has_unnamed_data = false;
    let mut has_attribute_list = false;

    let mut offset = first_attr_offset;
    while offset + 4 <= limit {
        let attr_type = u32::from_le_bytes([
            record[offset],
            record[offset + 1],
            record[offset + 2],
            record[offset + 3],
        ]);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        if offset + 16 > limit {
            break;
        }

        let attr_len = u32::from_le_bytes([
            record[offset + 4],
            record[offset + 5],
            record[offset + 6],
            record[offset + 7],
        ]) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > limit {
            break;
        }

        let attr = &record[offset..attr_end];
        let non_resident = attr[8];
        let attr_name_len = attr[9];

        match attr_type {
            ATTR_STANDARD_INFORMATION if non_resident == 0 => {
                if let Some(val) = resident_value(attr) {
                    if val.len() >= 36 {
                        let dos_attrs = u32::from_le_bytes([val[32], val[33], val[34], val[35]]);
                        if (dos_attrs & FILE_ATTR_REPARSE_POINT) != 0 {
                            is_reparse = true;
                        }
                    }
                }
            }
            ATTR_ATTRIBUTE_LIST => {
                has_attribute_list = true;
            }
            ATTR_FILE_NAME if non_resident == 0 => {
                if let Some(val) = resident_value(attr) {
                    if val.len() >= 66 {
                        let parent_raw = u64::from_le_bytes([
                            val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                        ]);
                        let parent_frn = normalize_frn(parent_raw);
                        let fn_flags = u32::from_le_bytes([val[56], val[57], val[58], val[59]]);
                        if (fn_flags & FILE_ATTR_REPARSE_POINT) != 0 {
                            is_reparse = true;
                        }
                        let name_chars = val[64] as usize;
                        let namespace = val[65];
                        let name_byte_len = name_chars * 2;
                        if 66 + name_byte_len <= val.len() {
                            let name = decode_utf16_le(&val[66..66 + name_byte_len]);
                            merge_filename(&mut names, parent_frn, name, namespace);
                        }
                    }
                }
            }
            ATTR_DATA if attr_name_len == 0 => {
                has_unnamed_data = true;
                if non_resident == 0 {
                    if attr.len() >= 24 {
                        let val_len =
                            u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as u64;
                        data_size = Some(val_len);
                    }
                } else if attr.len() >= 56 {
                    let lowest_vcn = u64::from_le_bytes([
                        attr[16], attr[17], attr[18], attr[19], attr[20], attr[21], attr[22],
                        attr[23],
                    ]);
                    if lowest_vcn == 0 {
                        let real_size = u64::from_le_bytes([
                            attr[48], attr[49], attr[50], attr[51], attr[52], attr[53], attr[54],
                            attr[55],
                        ]);
                        data_size = Some(real_size);
                    }
                }
            }
            ATTR_REPARSE_POINT => {
                is_reparse = true;
            }
            _ => {}
        }

        offset = attr_end;
    }

    Ok(Some(DetailedMftRecord {
        record: ParsedMftRecord {
            frn: normalize_frn(record_index),
            base_frn,
            is_dir,
            is_reparse,
            names,
            data_size,
            has_unnamed_data,
        },
        has_attribute_list,
        sequence_number,
    }))
}

pub fn parse_data_runs(run_bytes: &[u8]) -> Result<Vec<(i64, u64)>, NtfsError> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn = 0i64;

    while pos < run_bytes.len() {
        let header = run_bytes[pos];
        if header == 0 {
            break;
        }
        pos += 1;

        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(NtfsError::CorruptMft(format!(
                "invalid data run header byte 0x{header:02X}"
            )));
        }

        let needed = len_size + off_size;
        if pos + needed > run_bytes.len() {
            return Err(NtfsError::CorruptMft(
                "truncated NTFS data run mapping pairs".to_string(),
            ));
        }

        let mut len_buf = [0u8; 8];
        len_buf[..len_size].copy_from_slice(&run_bytes[pos..pos + len_size]);
        let cluster_count = u64::from_le_bytes(len_buf);
        if cluster_count == 0 {
            return Err(NtfsError::CorruptMft(
                "zero-length cluster run in NTFS data runs".to_string(),
            ));
        }
        pos += len_size;

        if off_size == 0 {
            runs.push((-1, cluster_count));
        } else {
            let off_slice = &run_bytes[pos..pos + off_size];
            let sign_fill = if (off_slice[off_size - 1] & 0x80) != 0 {
                0xFFu8
            } else {
                0x00u8
            };
            let mut off_buf = [sign_fill; 8];
            off_buf[..off_size].copy_from_slice(off_slice);
            let lcn_delta = i64::from_le_bytes(off_buf);
            pos += off_size;

            current_lcn = current_lcn.checked_add(lcn_delta).ok_or_else(|| {
                NtfsError::CorruptMft("LCN overflow decoding NTFS data runs".to_string())
            })?;
            if current_lcn < 0 {
                return Err(NtfsError::CorruptMft(format!(
                    "negative LCN {current_lcn} decoding NTFS data runs"
                )));
            }
            runs.push((current_lcn, cluster_count));
        }
    }

    Ok(runs)
}

pub(crate) fn extract_unnamed_data_runs(
    record_after_fixup: &[u8],
) -> Result<Vec<(u64, Vec<(i64, u64)>)>, NtfsError> {
    let mut extents = Vec::new();
    let (first_attr_offset, limit) = attr_walk_bounds(record_after_fixup)?;
    let mut offset = first_attr_offset;

    while offset + 4 <= limit {
        let attr_type = u32::from_le_bytes([
            record_after_fixup[offset],
            record_after_fixup[offset + 1],
            record_after_fixup[offset + 2],
            record_after_fixup[offset + 3],
        ]);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        if offset + 16 > limit {
            break;
        }
        let attr_len = u32::from_le_bytes([
            record_after_fixup[offset + 4],
            record_after_fixup[offset + 5],
            record_after_fixup[offset + 6],
            record_after_fixup[offset + 7],
        ]) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > limit {
            break;
        }

        let attr = &record_after_fixup[offset..attr_end];
        let non_resident = attr[8];
        let name_len = attr[9];

        if attr_type == ATTR_DATA && name_len == 0 && non_resident != 0 && attr.len() >= 64 {
            let lowest_vcn = u64::from_le_bytes([
                attr[16], attr[17], attr[18], attr[19], attr[20], attr[21], attr[22], attr[23],
            ]);
            let run_offset = u16::from_le_bytes([attr[32], attr[33]]) as usize;
            if run_offset >= 64 && run_offset < attr.len() {
                let runs = parse_data_runs(&attr[run_offset..])?;
                extents.push((lowest_vcn, runs));
            }
        }

        offset = attr_end;
    }

    Ok(extents)
}

pub(crate) fn extract_attribute_list_entries(
    record_after_fixup: &[u8],
) -> Result<AttributeListSource, NtfsError> {
    let (first_attr_offset, limit) = attr_walk_bounds(record_after_fixup)?;
    let mut offset = first_attr_offset;

    while offset + 4 <= limit {
        let attr_type = u32::from_le_bytes([
            record_after_fixup[offset],
            record_after_fixup[offset + 1],
            record_after_fixup[offset + 2],
            record_after_fixup[offset + 3],
        ]);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        if offset + 16 > limit {
            break;
        }
        let attr_len = u32::from_le_bytes([
            record_after_fixup[offset + 4],
            record_after_fixup[offset + 5],
            record_after_fixup[offset + 6],
            record_after_fixup[offset + 7],
        ]) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > limit {
            break;
        }

        let attr = &record_after_fixup[offset..attr_end];
        if attr_type == ATTR_ATTRIBUTE_LIST {
            let non_resident = attr[8];
            if non_resident == 0 {
                if let Some(val) = resident_value(attr) {
                    return Ok(AttributeListSource::Resident(parse_attribute_list_bytes(
                        val,
                    )));
                }
            } else if attr.len() >= 64 {
                let run_offset = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                let real_size = u64::from_le_bytes([
                    attr[48], attr[49], attr[50], attr[51], attr[52], attr[53], attr[54], attr[55],
                ]);
                if run_offset >= 64 && run_offset < attr.len() {
                    let runs = parse_data_runs(&attr[run_offset..])?;
                    return Ok(AttributeListSource::NonResident { real_size, runs });
                }
            }
        }

        offset = attr_end;
    }

    Ok(AttributeListSource::None)
}

pub(crate) fn parse_attribute_list_bytes(bytes: &[u8]) -> Vec<AttributeListEntry> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= bytes.len() {
        let attr_type = u32::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]);
        let entry_len = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]) as usize;
        if entry_len < 26 {
            break;
        }
        let Some(next_pos) = pos.checked_add(entry_len) else {
            break;
        };
        if next_pos > bytes.len() {
            break;
        }

        let name_len = bytes[pos + 6];
        let file_ref = u64::from_le_bytes([
            bytes[pos + 16],
            bytes[pos + 17],
            bytes[pos + 18],
            bytes[pos + 19],
            bytes[pos + 20],
            bytes[pos + 21],
            bytes[pos + 22],
            bytes[pos + 23],
        ]);

        entries.push(AttributeListEntry {
            attr_type,
            name_len,
            target_frn: normalize_frn(file_ref),
        });
        pos = next_pos;
    }
    entries
}

fn attr_walk_bounds(record: &[u8]) -> Result<(usize, usize), NtfsError> {
    if record.len() < MFT_HEADER_MIN_LEN {
        return Err(NtfsError::CorruptMft(format!(
            "MFT record too short: {} bytes",
            record.len()
        )));
    }
    let first_attr_offset = u16::from_le_bytes([record[20], record[21]]) as usize;
    let bytes_used = u32::from_le_bytes([record[24], record[25], record[26], record[27]]) as usize;
    if first_attr_offset < 42 || first_attr_offset > record.len() {
        return Err(NtfsError::CorruptMft(format!(
            "invalid first_attr_offset: {first_attr_offset}"
        )));
    }
    let limit = if bytes_used >= first_attr_offset && bytes_used <= record.len() {
        bytes_used
    } else {
        record.len()
    };
    Ok((first_attr_offset, limit))
}

fn resident_value(attr: &[u8]) -> Option<&[u8]> {
    if attr.len() < 24 {
        return None;
    }
    let val_len = u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
    let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
    let val_end = val_off.checked_add(val_len)?;
    if val_off < 24 || val_end > attr.len() {
        return None;
    }
    Some(&attr[val_off..val_end])
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SyntheticMftBuilder {
        buf: Vec<u8>,
        cursor: usize,
        bytes_per_sector: usize,
        usn: u16,
    }

    impl SyntheticMftBuilder {
        fn new(record_size: usize, bytes_per_sector: usize, flags: u16, base_frn_raw: u64) -> Self {
            let mut buf = vec![0u8; record_size];
            buf[0..4].copy_from_slice(b"FILE");
            let usa_offset = 48u16;
            let sector_count = (record_size / bytes_per_sector.min(512)) as u16;
            let usa_count = 1 + sector_count;
            buf[4..6].copy_from_slice(&usa_offset.to_le_bytes());
            buf[6..8].copy_from_slice(&usa_count.to_le_bytes());
            buf[16..18].copy_from_slice(&1u16.to_le_bytes());
            let first_attr = ((usa_offset as usize + usa_count as usize * 2 + 7) & !7) as u16;
            buf[20..22].copy_from_slice(&first_attr.to_le_bytes());
            buf[22..24].copy_from_slice(&flags.to_le_bytes());
            buf[28..32].copy_from_slice(&(record_size as u32).to_le_bytes());
            buf[32..40].copy_from_slice(&base_frn_raw.to_le_bytes());
            Self {
                buf,
                cursor: first_attr as usize,
                bytes_per_sector,
                usn: 0x1A2B,
            }
        }

        fn push_resident_attr(&mut self, attr_type: u32, name: Option<&str>, payload: &[u8]) {
            let name_u16: Vec<u16> = name.map(|n| n.encode_utf16().collect()).unwrap_or_default();
            let name_bytes = name_u16.len() * 2;
            let val_off = 24 + name_bytes;
            let attr_len = (val_off + payload.len() + 7) & !7;
            let start = self.cursor;
            self.buf[start..start + 4].copy_from_slice(&attr_type.to_le_bytes());
            self.buf[start + 4..start + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            self.buf[start + 8] = 0;
            self.buf[start + 9] = name_u16.len() as u8;
            self.buf[start + 10..start + 12].copy_from_slice(&24u16.to_le_bytes());
            self.buf[start + 16..start + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            self.buf[start + 20..start + 22].copy_from_slice(&(val_off as u16).to_le_bytes());
            for (i, unit) in name_u16.iter().enumerate() {
                let p = start + 24 + i * 2;
                self.buf[p..p + 2].copy_from_slice(&unit.to_le_bytes());
            }
            self.buf[start + val_off..start + val_off + payload.len()].copy_from_slice(payload);
            self.cursor += attr_len;
        }

        fn push_standard_info(&mut self, dos_attrs: u32) {
            let mut payload = vec![0u8; 48];
            payload[32..36].copy_from_slice(&dos_attrs.to_le_bytes());
            self.push_resident_attr(ATTR_STANDARD_INFORMATION, None, &payload);
        }

        fn push_file_name(&mut self, parent_raw: u64, flags: u32, namespace: u8, name: &str) {
            let units: Vec<u16> = name.encode_utf16().collect();
            let mut payload = vec![0u8; 66 + units.len() * 2];
            payload[0..8].copy_from_slice(&parent_raw.to_le_bytes());
            payload[56..60].copy_from_slice(&flags.to_le_bytes());
            payload[64] = units.len() as u8;
            payload[65] = namespace;
            for (i, u) in units.iter().enumerate() {
                let p = 66 + i * 2;
                payload[p..p + 2].copy_from_slice(&u.to_le_bytes());
            }
            self.push_resident_attr(ATTR_FILE_NAME, None, &payload);
        }

        fn push_non_resident_data(
            &mut self,
            name: Option<&str>,
            lowest_vcn: u64,
            real_size: u64,
            runs: &[u8],
        ) {
            let name_u16: Vec<u16> = name.map(|n| n.encode_utf16().collect()).unwrap_or_default();
            let name_bytes = name_u16.len() * 2;
            let run_off = 64 + name_bytes;
            let attr_len = (run_off + runs.len() + 7) & !7;
            let start = self.cursor;
            self.buf[start..start + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
            self.buf[start + 4..start + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            self.buf[start + 8] = 1;
            self.buf[start + 9] = name_u16.len() as u8;
            self.buf[start + 10..start + 12].copy_from_slice(&64u16.to_le_bytes());
            self.buf[start + 16..start + 24].copy_from_slice(&lowest_vcn.to_le_bytes());
            self.buf[start + 32..start + 34].copy_from_slice(&(run_off as u16).to_le_bytes());
            self.buf[start + 48..start + 56].copy_from_slice(&real_size.to_le_bytes());
            for (i, unit) in name_u16.iter().enumerate() {
                let p = start + 64 + i * 2;
                self.buf[p..p + 2].copy_from_slice(&unit.to_le_bytes());
            }
            self.buf[start + run_off..start + run_off + runs.len()].copy_from_slice(runs);
            self.cursor += attr_len;
        }

        fn build(mut self) -> Vec<u8> {
            self.buf[self.cursor..self.cursor + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
            let bytes_used = (self.cursor + 4) as u32;
            self.buf[24..28].copy_from_slice(&bytes_used.to_le_bytes());

            let usa_offset = u16::from_le_bytes([self.buf[4], self.buf[5]]) as usize;
            let usa_count = u16::from_le_bytes([self.buf[6], self.buf[7]]) as usize;
            let stride = self.bytes_per_sector.min(512);
            let usn_bytes = self.usn.to_le_bytes();
            self.buf[usa_offset..usa_offset + 2].copy_from_slice(&usn_bytes);
            for sector_idx in 0..(usa_count - 1) {
                let tail = (sector_idx + 1) * stride - 2;
                let orig = [self.buf[tail], self.buf[tail + 1]];
                let entry = usa_offset + (sector_idx + 1) * 2;
                self.buf[entry..entry + 2].copy_from_slice(&orig);
                self.buf[tail..tail + 2].copy_from_slice(&usn_bytes);
            }
            self.buf
        }
    }

    #[test]
    fn usa_fixup_restores_sector_tails_and_detects_corruption() {
        let mut builder = SyntheticMftBuilder::new(1024, 512, MFT_RECORD_IN_USE, 0);
        builder.buf[510] = 0xDE;
        builder.buf[511] = 0xAD;
        builder.buf[1022] = 0xBE;
        builder.buf[1023] = 0xEF;
        let mut raw = builder.build();

        assert_eq!(&raw[510..512], &[0x2B, 0x1A]);
        assert_eq!(&raw[1022..1024], &[0x2B, 0x1A]);

        let mut corrupt = raw.clone();
        corrupt[1022] ^= 0xFF;
        assert!(matches!(
            apply_usa_fixup(&mut corrupt, 512),
            Err(NtfsError::CorruptMft(_))
        ));

        apply_usa_fixup(&mut raw, 512).unwrap();
        assert_eq!(&raw[510..512], &[0xDE, 0xAD]);
        assert_eq!(&raw[1022..1024], &[0xBE, 0xEF]);
    }

    #[test]
    fn parses_resident_and_non_resident_files_ignoring_ads_and_secondary_extents() {
        let mut b1 = SyntheticMftBuilder::new(1024, 512, MFT_RECORD_IN_USE, 0);
        b1.push_standard_info(0x20);
        b1.push_file_name((3u64 << 48) | 5, 0, 3, "tiny.txt");
        b1.push_resident_attr(ATTR_DATA, Some("Zone.Identifier"), &[1u8; 50]);
        b1.push_resident_attr(ATTR_DATA, None, b"hello world");
        let mut raw1 = b1.build();

        let rec1 = parse_mft_record(42, &mut raw1, 512).unwrap().unwrap();
        assert_eq!(rec1.frn, 42);
        assert_eq!(rec1.base_frn, None);
        assert!(!rec1.is_dir);
        assert!(!rec1.is_reparse);
        assert!(rec1.has_unnamed_data);
        assert_eq!(rec1.data_size, Some(11));
        assert_eq!(rec1.names, vec![(5, "tiny.txt".to_string(), 3)]);

        let mut b2 = SyntheticMftBuilder::new(1024, 512, MFT_RECORD_IN_USE, 0);
        b2.push_standard_info(0x20);
        b2.push_file_name(5, 0, 1, "video.mkv");
        b2.push_non_resident_data(None, 0, 9_876_543_210, &[0x11, 0x10, 0x20, 0x00]);
        b2.push_non_resident_data(None, 16, 0, &[0x11, 0x08, 0x10, 0x00]);
        b2.push_non_resident_data(Some("extra_stream"), 0, 123, &[0x11, 0x01, 0x05, 0x00]);
        let mut raw2 = b2.build();

        let rec2 = parse_mft_record(99, &mut raw2, 512).unwrap().unwrap();
        assert_eq!(rec2.data_size, Some(9_876_543_210));
        assert!(rec2.has_unnamed_data);
    }

    #[test]
    fn parses_directories_unused_records_and_reparse_points() {
        let mut unused_raw = SyntheticMftBuilder::new(1024, 512, 0, 0).build();
        assert_eq!(parse_mft_record(100, &mut unused_raw, 512).unwrap(), None);

        let mut zeros = vec![0u8; 1024];
        assert_eq!(parse_mft_record(101, &mut zeros, 512).unwrap(), None);

        let mut dir_builder =
            SyntheticMftBuilder::new(1024, 512, MFT_RECORD_IN_USE | MFT_RECORD_IS_DIRECTORY, 0);
        dir_builder.push_standard_info(FILE_ATTR_REPARSE_POINT);
        dir_builder.push_file_name(5, 0, 1, "JunctionDir");
        dir_builder.push_resident_attr(ATTR_REPARSE_POINT, None, &[0u8; 16]);
        let mut dir_raw = dir_builder.build();

        let dir_rec = parse_mft_record(200, &mut dir_raw, 512).unwrap().unwrap();
        assert!(dir_rec.is_dir);
        assert!(dir_rec.is_reparse);
        assert_eq!(dir_rec.data_size, None);
        assert!(!dir_rec.has_unnamed_data);
        assert_eq!(dir_rec.names, vec![(5, "JunctionDir".to_string(), 1)]);
    }

    #[test]
    fn selects_best_namespace_per_parent_and_keeps_hardlinks() {
        let mut b = SyntheticMftBuilder::new(1024, 512, MFT_RECORD_IN_USE, 0);
        b.push_file_name(10, 0, 2, "LONGFI~1.TXT");
        b.push_file_name(10, 0, 1, "LongFileName.txt");
        b.push_file_name(20, 0, 0, "posix_link.txt");
        b.push_file_name(20, 0, 2, "POSIX_~1.TXT");
        b.push_file_name(30, 0, 2, "DOSONL~1.BIN");
        b.push_file_name(30, 0, 3, "BothWin32Dos.bin");
        let mut raw = b.build();

        let rec = parse_mft_record(300, &mut raw, 512).unwrap().unwrap();
        assert_eq!(
            rec.names,
            vec![
                (10, "LongFileName.txt".to_string(), 1),
                (20, "posix_link.txt".to_string(), 0),
                (30, "BothWin32Dos.bin".to_string(), 3),
            ]
        );
    }

    #[test]
    fn parses_extension_record_base_frn_masked_to_48_bits() {
        let raw_base = (0x0042u64 << 48) | 0x0000_0000_0001_2345;
        let mut b = SyntheticMftBuilder::new(1024, 512, MFT_RECORD_IN_USE, raw_base);
        b.push_file_name(77, 0, 1, "hardlink_in_ext.dat");
        let mut raw = b.build();

        let rec = parse_mft_record(500, &mut raw, 512).unwrap().unwrap();
        assert_eq!(rec.frn, 500);
        assert_eq!(rec.base_frn, Some(0x1_2345));
        assert_eq!(rec.names, vec![(77, "hardlink_in_ext.dat".to_string(), 1)]);
    }

    #[test]
    fn parses_signed_and_multi_extent_data_runs() {
        let runs_bytes = [
            0x21, 0x10, 0x00, 0x04,
            0x21, 0x08, 0x00, 0xFE,
            0x11, 0x05, 0x80,
            0x01, 0x04,
            0x32, 0x00, 0x01, 0x10, 0x00, 0x00,
            0x00,
        ];
        let runs = parse_data_runs(&runs_bytes).unwrap();
        assert_eq!(
            runs,
            vec![(1024, 16), (512, 8), (384, 5), (-1, 4), (400, 256)]
        );

        assert!(matches!(
            parse_data_runs(&[0x21, 0x10, 0x01]),
            Err(NtfsError::CorruptMft(_))
        ));
        assert!(matches!(
            parse_data_runs(&[0x11, 0x04, 0xFE, 0x00]),
            Err(NtfsError::CorruptMft(_))
        ));
    }
}
