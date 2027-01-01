mod cli;
mod coordinator;
mod service;

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use fsi_ipc::{FolderQueryResult, FolderStatsResult, PipeClient};

use crate::cli::Command;

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;
const CTRL_LOGOFF_EVENT: u32 = 5;
const CTRL_SHUTDOWN_EVENT: u32 = 6;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(
        handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

struct ConsoleShutdownState {
    stop_flag: Arc<AtomicBool>,
    done: Arc<(Mutex<bool>, Condvar)>,
}

static CONSOLE_SHUTDOWN: Mutex<Option<ConsoleShutdownState>> = Mutex::new(None);

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    let wait_done = match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => false,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => true,
        _ => return 0,
    };

    let done_pair = {
        let guard = CONSOLE_SHUTDOWN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.as_ref() {
            Some(state) => {
                state.stop_flag.store(true, Ordering::SeqCst);
                Some(Arc::clone(&state.done))
            }
            None => None,
        }
    };

    if wait_done {
        if let Some(done) = done_pair {
            let (lock, cv) = &*done;
            let mut finished = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            while !*finished {
                finished = cv.wait(finished).unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
    }

    1
}

struct ConsoleCtrlGuard {
    done: Arc<(Mutex<bool>, Condvar)>,
    installed: bool,
}

impl ConsoleCtrlGuard {
    fn install(stop_flag: Arc<AtomicBool>) -> Self {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        {
            let mut guard = CONSOLE_SHUTDOWN
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(ConsoleShutdownState {
                stop_flag,
                done: Arc::clone(&done),
            });
        }
        let installed = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) } != 0;
        Self { done, installed }
    }
}

impl Drop for ConsoleCtrlGuard {
    fn drop(&mut self) {
        {
            let mut guard = CONSOLE_SHUTDOWN
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = None;
        }
        let (lock, cv) = &*self.done;
        {
            let mut finished = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            *finished = true;
            cv.notify_all();
        }
        if self.installed {
            unsafe {
                SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
            }
        }
    }
}

fn main() -> ExitCode {
    let command = match cli::parse_env() {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    match run_command(command) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_command(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Help => {
            println!("{}", cli::usage());
            Ok(ExitCode::SUCCESS)
        }
        Command::Run(opts) => {
            let stop_flag = Arc::new(AtomicBool::new(false));
            let _ctrl_guard = ConsoleCtrlGuard::install(Arc::clone(&stop_flag));
            coordinator::run_daemon(opts, stop_flag).map_err(|err| err.to_string())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Service(opts) => {
            service::run_service(move |stop_flag| coordinator::run_daemon(opts, stop_flag))
                .map_err(|err| err.to_string())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::InstallService(opts) => {
            let service_args = opts.to_service_args();
            service::install_service(&service_args).map_err(|err| err.to_string())?;
            println!(
                "installed service '{}' (LocalSystem, auto-start)",
                service::SERVICE_NAME
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::UninstallService => {
            service::uninstall_service().map_err(|err| err.to_string())?;
            println!("uninstalled service '{}'", service::SERVICE_NAME);
            Ok(ExitCode::SUCCESS)
        }
        Command::Query {
            path,
            pipe_name,
            stats,
        } => {
            let mut client = PipeClient::connect(&pipe_name).map_err(|err| err.to_string())?;
            if stats {
                match client.get_folder_stats(&path).map_err(|err| err.to_string())? {
                    FolderStatsResult::Found(s) => {
                        println!(
                            "subtree_size={}\ndirect_size={}\nfile_count={}\ndir_count={}",
                            s.subtree_size, s.direct_size, s.file_count, s.dir_count
                        );
                        Ok(ExitCode::SUCCESS)
                    }
                    FolderStatsResult::NotFound => {
                        println!("not found");
                        Ok(ExitCode::from(1))
                    }
                    FolderStatsResult::Indexing => {
                        println!("indexing");
                        Ok(ExitCode::from(2))
                    }
                }
            } else {
                match client.get_folder_size(&path).map_err(|err| err.to_string())? {
                    FolderQueryResult::Found(bytes) => {
                        println!("{bytes}");
                        Ok(ExitCode::SUCCESS)
                    }
                    FolderQueryResult::NotFound => {
                        println!("not found");
                        Ok(ExitCode::from(1))
                    }
                    FolderQueryResult::Indexing => {
                        println!("indexing");
                        Ok(ExitCode::from(2))
                    }
                }
            }
        }
        Command::Status { pipe_name } => {
            let mut client = PipeClient::connect(&pipe_name).map_err(|err| err.to_string())?;
            let status = client.get_status().map_err(|err| err.to_string())?;
            println!(
                "pid={} working_set_bytes={} private_bytes={} available_ram_bytes={}",
                status.pid,
                status.working_set_bytes,
                status.private_bytes,
                status.available_ram_bytes
            );
            for vol in &status.volumes {
                println!(
                    "volume={} state={} mode={} dirs={} files={} total_bytes={} db_bytes={} next_usn={}",
                    vol.root_path,
                    vol.state.as_str(),
                    vol.scan_mode.as_str(),
                    vol.dir_count,
                    vol.file_count,
                    vol.total_bytes,
                    vol.db_bytes,
                    vol.next_usn
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Types {
            volume,
            limit,
            pipe_name,
        } => {
            let mut client = PipeClient::connect(&pipe_name).map_err(|err| err.to_string())?;
            let items = client
                .get_type_breakdown(&volume, limit)
                .map_err(|err| err.to_string())?;
            for item in items {
                let ext = if item.ext.is_empty() {
                    "(none)"
                } else {
                    &item.ext
                };
                println!("{ext}\t{}\t{}", item.total_size, item.file_count);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Rescan { volume, pipe_name } => {
            let mut client = PipeClient::connect(&pipe_name).map_err(|err| err.to_string())?;
            client
                .rescan_volume(&volume)
                .map_err(|err| err.to_string())?;
            println!("rescan requested for {volume}");
            Ok(ExitCode::SUCCESS)
        }
        Command::ScanDir {
            path,
            db_path,
            query,
        } => {
            let report = coordinator::run_scan_dir(&path, &db_path, query.as_deref())
                .map_err(|err| err.to_string())?;
            match report.query_stats {
                Some(Some(s)) => {
                    println!(
                        "subtree_size={}\ndirect_size={}\nfile_count={}\ndir_count={}",
                        s.subtree_size, s.direct_size, s.file_count, s.dir_count
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Some(None) => {
                    println!("not found");
                    Ok(ExitCode::from(1))
                }
                None => {
                    let snap = report.snapshot;
                    println!(
                        "state={} mode={} dirs={} files={} total_bytes={} db_bytes={}",
                        snap.state.as_str(),
                        snap.scan_mode.as_str(),
                        snap.dir_count,
                        snap.file_count,
                        snap.total_bytes,
                        snap.db_bytes
                    );
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
    }
}
