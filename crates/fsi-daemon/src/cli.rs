use std::env;
use std::path::PathBuf;

use fsi_core::protocol::DEFAULT_PIPE_NAME;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    pub db_dir: PathBuf,
    pub volumes: Vec<String>,
    pub batch_interval_ms: u64,
    pub compat_everything_ipc: bool,
    pub walk_fallback: bool,
    pub pipe_name: String,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            db_dir: default_db_dir(),
            volumes: Vec::new(),
            batch_interval_ms: 500,
            compat_everything_ipc: false,
            walk_fallback: false,
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
        }
    }
}

impl RunOptions {
    pub fn to_service_args(&self) -> Vec<String> {
        let mut args = vec![
            "--db-dir".to_string(),
            self.db_dir.to_string_lossy().into_owned(),
            "--batch-interval-ms".to_string(),
            self.batch_interval_ms.to_string(),
            "--pipe".to_string(),
            self.pipe_name.clone(),
        ];
        if !self.volumes.is_empty() {
            args.push("--volumes".to_string());
            args.push(self.volumes.join(","));
        }
        if self.compat_everything_ipc {
            args.push("--compat-everything-ipc".to_string());
        }
        if self.walk_fallback {
            args.push("--walk-fallback".to_string());
        }
        args
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(RunOptions),
    Service(RunOptions),
    InstallService(RunOptions),
    UninstallService,
    Query {
        path: String,
        pipe_name: String,
        stats: bool,
    },
    Status {
        pipe_name: String,
    },
    Types {
        volume: String,
        limit: Option<usize>,
        pipe_name: String,
    },
    Rescan {
        volume: String,
        pipe_name: String,
    },
    ScanDir {
        path: PathBuf,
        db_path: PathBuf,
        query: Option<String>,
    },
    Help,
}

pub fn default_db_dir() -> PathBuf {
    if let Some(program_data) = env::var_os("ProgramData") {
        let mut path = PathBuf::from(program_data);
        path.push("FolderSizeIndex");
        return path;
    }
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
        let mut path = PathBuf::from(local_app_data);
        path.push("FolderSizeIndex");
        return path;
    }
    PathBuf::from("FolderSizeIndex")
}

pub fn usage() -> &'static str {
    "Usage:
  fsi-daemon run [--db-dir <dir>] [--volumes C,D,...] [--batch-interval-ms <ms>] [--compat-everything-ipc] [--walk-fallback] [--pipe <name>]
  fsi-daemon service [--db-dir <dir>] [--volumes C,D,...] [--batch-interval-ms <ms>] [--compat-everything-ipc] [--walk-fallback] [--pipe <name>]
  fsi-daemon install-service [--db-dir <dir>] [--volumes C,D,...] [--batch-interval-ms <ms>] [--compat-everything-ipc] [--walk-fallback] [--pipe <name>]
  fsi-daemon uninstall-service
  fsi-daemon query <path> [--pipe <name>] [--stats]
  fsi-daemon status [--pipe <name>]
  fsi-daemon types <volume> [--limit <n>] [--pipe <name>]
  fsi-daemon rescan <volume> [--pipe <name>]
  fsi-daemon scan-dir <path> --db <file> [--query <subpath>]
  fsi-daemon --help"
}

pub fn parse_env() -> Result<Command, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    parse_args(&args)
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err(format!("missing subcommand\n\n{}", usage()));
    };

    match first.as_str() {
        "run" => Ok(Command::Run(parse_run_options(rest)?)),
        "service" => Ok(Command::Service(parse_run_options(rest)?)),
        "install-service" => Ok(Command::InstallService(parse_run_options(rest)?)),
        "uninstall-service" => {
            if let Some(extra) = rest.first() {
                if is_help_flag(extra) {
                    return Ok(Command::Help);
                }
                return Err(format!("unexpected argument for uninstall-service: {extra}"));
            }
            Ok(Command::UninstallService)
        }
        "query" => parse_query(rest),
        "status" => parse_status(rest),
        "types" => parse_types(rest),
        "rescan" => parse_rescan(rest),
        "scan-dir" => parse_scan_dir(rest),
        "help" | "--help" | "-h" => Ok(Command::Help),
        other => Err(format!("unknown subcommand: {other}\n\n{}", usage())),
    }
}

fn is_help_flag(arg: &str) -> bool {
    matches!(arg, "--help" | "-h")
}

fn split_flag<'a>(arg: &'a str, name: &str) -> Option<Option<&'a str>> {
    if arg == name {
        return Some(None);
    }
    let rest = arg.strip_prefix(name)?;
    rest.strip_prefix('=').map(Some)
}

fn next_flag_value<'a>(
    args: &'a [String],
    index: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
) -> Result<&'a str, String> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(format!("empty value for {flag}"));
        }
        return Ok(val);
    }
    *index += 1;
    let Some(val) = args.get(*index) else {
        return Err(format!("missing value for {flag}"));
    };
    if val.is_empty() {
        return Err(format!("empty value for {flag}"));
    }
    Ok(val.as_str())
}

fn parse_run_options(args: &[String]) -> Result<RunOptions, String> {
    let mut opts = RunOptions::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(inline) = split_flag(arg, "--db-dir") {
            let val = next_flag_value(args, &mut i, inline, "--db-dir")?;
            opts.db_dir = PathBuf::from(val);
        } else if let Some(inline) = split_flag(arg, "--volumes") {
            let val = next_flag_value(args, &mut i, inline, "--volumes")?;
            for part in val.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let normalized = normalize_volume_spec(trimmed)?;
                if !opts.volumes.iter().any(|existing| existing == &normalized) {
                    opts.volumes.push(normalized);
                }
            }
        } else if let Some(inline) = split_flag(arg, "--batch-interval-ms") {
            let val = next_flag_value(args, &mut i, inline, "--batch-interval-ms")?;
            opts.batch_interval_ms = val
                .parse::<u64>()
                .map_err(|_| format!("invalid --batch-interval-ms value: {val}"))?;
        } else if let Some(inline) = split_flag(arg, "--pipe") {
            let val = next_flag_value(args, &mut i, inline, "--pipe")?;
            opts.pipe_name = val.to_string();
        } else if arg == "--compat-everything-ipc" {
            opts.compat_everything_ipc = true;
        } else if arg == "--walk-fallback" {
            opts.walk_fallback = true;
        } else {
            return Err(format!("unexpected argument: {arg}"));
        }
        i += 1;
    }
    Ok(opts)
}

fn parse_query(args: &[String]) -> Result<Command, String> {
    let mut path: Option<String> = None;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();
    let mut stats = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(inline) = split_flag(arg, "--pipe") {
            pipe_name = next_flag_value(args, &mut i, inline, "--pipe")?.to_string();
        } else if arg == "--stats" {
            stats = true;
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag for query: {arg}"));
        } else if path.is_none() {
            path = Some(arg.to_string());
        } else {
            return Err(format!("unexpected positional argument for query: {arg}"));
        }
        i += 1;
    }
    let Some(path) = path else {
        return Err("missing <path> for query".to_string());
    };
    Ok(Command::Query {
        path,
        pipe_name,
        stats,
    })
}

fn parse_status(args: &[String]) -> Result<Command, String> {
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(inline) = split_flag(arg, "--pipe") {
            pipe_name = next_flag_value(args, &mut i, inline, "--pipe")?.to_string();
        } else {
            return Err(format!("unexpected argument for status: {arg}"));
        }
        i += 1;
    }
    Ok(Command::Status { pipe_name })
}

fn parse_types(args: &[String]) -> Result<Command, String> {
    let mut volume: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(inline) = split_flag(arg, "--limit") {
            let val = next_flag_value(args, &mut i, inline, "--limit")?;
            let parsed = val
                .parse::<usize>()
                .map_err(|_| format!("invalid --limit value: {val}"))?;
            limit = Some(parsed);
        } else if let Some(inline) = split_flag(arg, "--pipe") {
            pipe_name = next_flag_value(args, &mut i, inline, "--pipe")?.to_string();
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag for types: {arg}"));
        } else if volume.is_none() {
            volume = Some(normalize_volume_spec(arg)?);
        } else {
            return Err(format!("unexpected positional argument for types: {arg}"));
        }
        i += 1;
    }
    let Some(volume) = volume else {
        return Err("missing <volume> for types".to_string());
    };
    Ok(Command::Types {
        volume,
        limit,
        pipe_name,
    })
}

fn parse_rescan(args: &[String]) -> Result<Command, String> {
    let mut volume: Option<String> = None;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(inline) = split_flag(arg, "--pipe") {
            pipe_name = next_flag_value(args, &mut i, inline, "--pipe")?.to_string();
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag for rescan: {arg}"));
        } else if volume.is_none() {
            volume = Some(normalize_volume_spec(arg)?);
        } else {
            return Err(format!("unexpected positional argument for rescan: {arg}"));
        }
        i += 1;
    }
    let Some(volume) = volume else {
        return Err("missing <volume> for rescan".to_string());
    };
    Ok(Command::Rescan { volume, pipe_name })
}

fn parse_scan_dir(args: &[String]) -> Result<Command, String> {
    let mut path: Option<PathBuf> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut query: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(inline) = split_flag(arg, "--db") {
            let val = next_flag_value(args, &mut i, inline, "--db")?;
            db_path = Some(PathBuf::from(val));
        } else if let Some(inline) = split_flag(arg, "--query") {
            let val = next_flag_value(args, &mut i, inline, "--query")?;
            query = Some(val.to_string());
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag for scan-dir: {arg}"));
        } else if path.is_none() {
            path = Some(PathBuf::from(arg));
        } else {
            return Err(format!("unexpected positional argument for scan-dir: {arg}"));
        }
        i += 1;
    }
    let Some(path) = path else {
        return Err("missing <path> for scan-dir".to_string());
    };
    let Some(db_path) = db_path else {
        return Err("missing required --db <file> for scan-dir".to_string());
    };
    Ok(Command::ScanDir {
        path,
        db_path,
        query,
    })
}

pub fn normalize_volume_spec(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .trim_end_matches(['\\', '/']);
    let bytes = stripped.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        return Ok(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
    }
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Ok(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
    }
    Err(format!("invalid volume specifier: {raw}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_run_and_service_options() {
        let cmd = parse_args(&vec_s(&[
            "run",
            "--db-dir",
            r"D:\fsi data",
            "--volumes",
            "c, d:\\, C:, f/",
            "--batch-interval-ms=250",
            "--compat-everything-ipc",
            "--walk-fallback",
            "--pipe",
            r"\\.\pipe\CustomFsi",
        ]))
        .unwrap();

        match cmd {
            Command::Run(opts) => {
                assert_eq!(opts.db_dir, PathBuf::from(r"D:\fsi data"));
                assert_eq!(opts.volumes, vec_s(&["C:", "D:", "F:"]));
                assert_eq!(opts.batch_interval_ms, 250);
                assert!(opts.compat_everything_ipc);
                assert!(opts.walk_fallback);
                assert_eq!(opts.pipe_name, r"\\.\pipe\CustomFsi");
                assert_eq!(
                    opts.to_service_args(),
                    vec_s(&[
                        "--db-dir",
                        r"D:\fsi data",
                        "--batch-interval-ms",
                        "250",
                        "--pipe",
                        r"\\.\pipe\CustomFsi",
                        "--volumes",
                        "C:,D:,F:",
                        "--compat-everything-ipc",
                        "--walk-fallback",
                    ])
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let install = parse_args(&vec_s(&["install-service", "--volumes=e"])).unwrap();
        assert!(matches!(install, Command::InstallService(opts) if opts.volumes == vec_s(&["E:"])));
        assert!(matches!(parse_args(&vec_s(&["service"])).unwrap(), Command::Service(_)));
        assert_eq!(
            parse_args(&vec_s(&["uninstall-service"])).unwrap(),
            Command::UninstallService
        );
    }

    #[test]
    fn parses_query_status_types_rescan_and_scan_dir() {
        assert_eq!(
            parse_args(&vec_s(&["query", "--stats", r"C:\Users", "--pipe", r"\\.\pipe\T"])).unwrap(),
            Command::Query {
                path: r"C:\Users".to_string(),
                pipe_name: r"\\.\pipe\T".to_string(),
                stats: true,
            }
        );

        assert_eq!(
            parse_args(&vec_s(&["status"])).unwrap(),
            Command::Status {
                pipe_name: DEFAULT_PIPE_NAME.to_string(),
            }
        );

        assert_eq!(
            parse_args(&vec_s(&["types", "f"])).unwrap(),
            Command::Types {
                volume: "F:".to_string(),
                limit: None,
                pipe_name: DEFAULT_PIPE_NAME.to_string(),
            }
        );

        assert_eq!(
            parse_args(&vec_s(&["types", r"\\?\d:\", "--limit=25"])).unwrap(),
            Command::Types {
                volume: "D:".to_string(),
                limit: Some(25),
                pipe_name: DEFAULT_PIPE_NAME.to_string(),
            }
        );

        assert_eq!(
            parse_args(&vec_s(&["rescan", "c:\\"])).unwrap(),
            Command::Rescan {
                volume: "C:".to_string(),
                pipe_name: DEFAULT_PIPE_NAME.to_string(),
            }
        );

        assert_eq!(
            parse_args(&vec_s(&[
                "scan-dir",
                r"F:\TestDir",
                "--db",
                r"F:\out\index.db",
                "--query",
                "sub\\child",
            ]))
            .unwrap(),
            Command::ScanDir {
                path: PathBuf::from(r"F:\TestDir"),
                db_path: PathBuf::from(r"F:\out\index.db"),
                query: Some("sub\\child".to_string()),
            }
        );
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&vec_s(&["scan-dir", r"F:\TestDir"])).is_err());
        assert!(parse_args(&vec_s(&["query"])).is_err());
        assert!(parse_args(&vec_s(&["types", "invalid:"])).is_err());
        assert!(parse_args(&vec_s(&["types", "C:", "--limit", "abc"])).is_err());
        assert!(parse_args(&vec_s(&["run", "--batch-interval-ms", "nope"])).is_err());
        assert!(parse_args(&vec_s(&["run", "--volumes", "12:"])).is_err());
        assert!(parse_args(&vec_s(&["uninstall-service", "extra"])).is_err());
    }
}
