#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitPath {
    pub volume_root: String,
    pub segments: Vec<String>,
}

pub fn split_windows_path(raw: &str) -> Option<SplitPath> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let stripped = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
        let _ = rest;
        return None;
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest
    } else if trimmed.starts_with(r"\\") {
        return None;
    } else {
        trimmed
    };

    let bytes = stripped.as_bytes();
    if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
        return None;
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let volume_root = format!("{drive}:");
    let remainder = &stripped[2..];

    let mut segments = Vec::new();
    for part in remainder.split(['\\', '/']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        segments.push(part.to_string());
    }

    Some(SplitPath {
        volume_root,
        segments,
    })
}

pub fn extract_extension(name: &str) -> String {
    let Some(dot) = name.rfind('.') else {
        return String::new();
    };
    if dot == 0 || dot + 1 >= name.len() {
        return String::new();
    }
    name[dot + 1..].to_ascii_lowercase()
}

pub fn db_filename_for_volume(root_path: &str) -> String {
    let sanitized: String = root_path
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if sanitized.is_empty() {
        "vol_unknown.db".to_string()
    } else {
        format!("vol_{sanitized}.db")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_drive_root_and_nested_paths() {
        let root = split_windows_path(r"c:\").unwrap();
        assert_eq!(root.volume_root, "C:");
        assert!(root.segments.is_empty());

        let nested = split_windows_path(r"\\?\f:\AssetStudio\Models\").unwrap();
        assert_eq!(nested.volume_root, "F:");
        assert_eq!(nested.segments, vec!["AssetStudio", "Models"]);

        assert!(split_windows_path(r"\\server\share\dir").is_none());
        assert!(split_windows_path(r"C:\a\..\b").is_none());
    }

    #[test]
    fn extracts_normalized_extensions() {
        assert_eq!(extract_extension("Archive.TAR.GZ"), "gz");
        assert_eq!(extract_extension(".gitignore"), "");
        assert_eq!(extract_extension("README"), "");
        assert_eq!(extract_extension("trailing."), "");
    }
}
