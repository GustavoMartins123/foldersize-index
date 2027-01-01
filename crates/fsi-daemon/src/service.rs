use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fsi_core::log_warn;
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
    GetLastError, NO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

pub const SERVICE_NAME: &str = "FolderSizeIndex";
pub const SERVICE_DISPLAY_NAME: &str = "FolderSizeIndex Volume Indexer";
pub const SERVICE_DESCRIPTION: &str =
    "Indexes NTFS volumes via MFT and USN journal on disk and serves folder size queries over a Named Pipe.";

type ServiceWorker = Box<dyn FnOnce(Arc<AtomicBool>) -> io::Result<()> + Send + 'static>;

struct ScmState {
    handle: SERVICE_STATUS_HANDLE,
    current_state: SERVICE_STATUS_CURRENT_STATE,
    check_point: u32,
    stop_flag: Option<Arc<AtomicBool>>,
}

unsafe impl Send for ScmState {}

static PENDING_WORKER: Mutex<Option<ServiceWorker>> = Mutex::new(None);
static SERVICE_RESULT: Mutex<Option<io::Result<()>>> = Mutex::new(None);
static SCM_STATE: Mutex<ScmState> = Mutex::new(ScmState {
    handle: null_mut(),
    current_state: SERVICE_STOPPED,
    check_point: 0,
    stop_flag: None,
});

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn to_wide_null(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn build_service_command_line(exe_path: &Path, extra_args: &[String]) -> String {
    let exe_str = exe_path.to_string_lossy();
    let mut cmd = quote_windows_arg(&exe_str);
    cmd.push_str(" service");
    for arg in extra_args {
        cmd.push(' ');
        cmd.push_str(&quote_windows_arg(arg));
    }
    cmd
}

fn last_os_error(context: &str) -> io::Error {
    let code = unsafe { GetLastError() };
    io::Error::new(
        io::Error::from_raw_os_error(code as i32).kind(),
        format!("{context} (win32 error {code})"),
    )
}

pub fn install_service(extra_args: &[String]) -> io::Result<()> {
    let exe_path = std::env::current_exe()?;
    let command_line = build_service_command_line(&exe_path, extra_args);

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) };
    if scm.is_null() {
        return Err(last_os_error("OpenSCManagerW failed"));
    }
    let scm = ScHandleGuard(scm);

    let service_name_w = to_wide_null(SERVICE_NAME);
    let display_name_w = to_wide_null(SERVICE_DISPLAY_NAME);
    let binary_path_w = to_wide_null(&command_line);

    let svc = unsafe {
        CreateServiceW(
            scm.0,
            service_name_w.as_ptr(),
            display_name_w.as_ptr(),
            SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            binary_path_w.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    };
    if svc.is_null() {
        return Err(last_os_error("CreateServiceW failed"));
    }
    let svc = ScHandleGuard(svc);

    let mut desc_w = to_wide_null(SERVICE_DESCRIPTION);
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: desc_w.as_mut_ptr(),
    };
    let desc_ok = unsafe {
        ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&desc as *const SERVICE_DESCRIPTIONW).cast(),
        )
    };
    if desc_ok == 0 {
        let code = unsafe { GetLastError() };
        log_warn!("service", "ChangeServiceConfig2W description failed (win32 error {code})");
    }

    Ok(())
}

pub fn uninstall_service() -> io::Result<()> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(last_os_error("OpenSCManagerW failed"));
    }
    let scm = ScHandleGuard(scm);

    let service_name_w = to_wide_null(SERVICE_NAME);
    let svc = unsafe {
        OpenServiceW(
            scm.0,
            service_name_w.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE,
        )
    };
    if svc.is_null() {
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("service {SERVICE_NAME} does not exist"),
            ));
        }
        return Err(io::Error::new(
            io::Error::from_raw_os_error(code as i32).kind(),
            format!("OpenServiceW failed (win32 error {code})"),
        ));
    }
    let svc = ScHandleGuard(svc);

    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    let queried = unsafe { QueryServiceStatus(svc.0, &mut status) } != 0;
    if !queried || status.dwCurrentState != SERVICE_STOPPED {
        let stopped = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) };
        if stopped == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_SERVICE_NOT_ACTIVE {
                log_warn!(
                    "service",
                    "ControlService(STOP) returned win32 error {code}; proceeding to DeleteService"
                );
            }
        } else {
            while status.dwCurrentState != SERVICE_STOPPED {
                let hint_ms = if status.dwWaitHint > 0 {
                    (status.dwWaitHint as u64 / 10).max(20)
                } else {
                    50
                };
                std::thread::sleep(Duration::from_millis(hint_ms));
                if unsafe { QueryServiceStatus(svc.0, &mut status) } == 0 {
                    break;
                }
            }
        }
    }

    if unsafe { DeleteService(svc.0) } == 0 {
        return Err(last_os_error("DeleteService failed"));
    }

    Ok(())
}

pub fn run_service<F>(worker: F) -> io::Result<()>
where
    F: FnOnce(Arc<AtomicBool>) -> io::Result<()> + Send + 'static,
{
    {
        let mut slot = PENDING_WORKER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = Some(Box::new(worker));
    }
    {
        let mut result_slot = SERVICE_RESULT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *result_slot = None;
    }

    let mut service_name_w = to_wide_null(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: service_name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let mut slot = PENDING_WORKER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        slot.take();
        return Err(last_os_error("StartServiceCtrlDispatcherW failed"));
    }

    let mut result_slot = SERVICE_RESULT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    result_slot.take().unwrap_or(Ok(()))
}

fn report_status(state: SERVICE_STATUS_CURRENT_STATE, win32_exit_code: u32) {
    let mut scm = SCM_STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if scm.handle.is_null() {
        return;
    }
    scm.current_state = state;
    let controls_accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let check_point = if matches!(state, SERVICE_RUNNING | SERVICE_STOPPED) {
        scm.check_point = 0;
        0
    } else {
        scm.check_point = scm.check_point.wrapping_add(1);
        scm.check_point
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: check_point,
        dwWaitHint: 0,
    };
    unsafe {
        SetServiceStatus(scm.handle, &status);
    }
}

unsafe extern "system" fn control_handler(
    dw_control: u32,
    _dw_event_type: u32,
    _lp_event_data: *mut c_void,
    _lp_context: *mut c_void,
) -> u32 {
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            let mut scm = SCM_STATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(flag) = scm.stop_flag.as_ref() {
                flag.store(true, Ordering::SeqCst);
            }
            if !scm.handle.is_null() && scm.current_state != SERVICE_STOPPED {
                scm.current_state = SERVICE_STOP_PENDING;
                scm.check_point = scm.check_point.wrapping_add(1);
                let status = SERVICE_STATUS {
                    dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                    dwCurrentState: SERVICE_STOP_PENDING,
                    dwControlsAccepted: 0,
                    dwWin32ExitCode: NO_ERROR,
                    dwServiceSpecificExitCode: 0,
                    dwCheckPoint: scm.check_point,
                    dwWaitHint: 0,
                };
                unsafe {
                    SetServiceStatus(scm.handle, &status);
                }
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => {
            let scm = SCM_STATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !scm.handle.is_null() {
                let controls_accepted = if scm.current_state == SERVICE_RUNNING {
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
                } else {
                    0
                };
                let status = SERVICE_STATUS {
                    dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                    dwCurrentState: scm.current_state,
                    dwControlsAccepted: controls_accepted,
                    dwWin32ExitCode: NO_ERROR,
                    dwServiceSpecificExitCode: 0,
                    dwCheckPoint: scm.check_point,
                    dwWaitHint: 0,
                };
                unsafe {
                    SetServiceStatus(scm.handle, &status);
                }
            }
            NO_ERROR
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(
    _dw_num_services_args: u32,
    _lp_service_arg_vectors: *mut *mut u16,
) {
    let service_name_w = to_wide_null(SERVICE_NAME);
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(service_name_w.as_ptr(), Some(control_handler), null())
    };
    if handle.is_null() {
        let err = last_os_error("RegisterServiceCtrlHandlerExW failed");
        let mut result_slot = SERVICE_RESULT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *result_slot = Some(Err(err));
        return;
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    {
        let mut scm = SCM_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        scm.handle = handle;
        scm.current_state = SERVICE_START_PENDING;
        scm.check_point = 0;
        scm.stop_flag = Some(Arc::clone(&stop_flag));
    }

    report_status(SERVICE_START_PENDING, NO_ERROR);

    let worker = {
        let mut slot = PENDING_WORKER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        slot.take()
    };

    report_status(SERVICE_RUNNING, NO_ERROR);

    let result = match worker {
        Some(work) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(stop_flag))) {
            Ok(res) => res,
            Err(_) => Err(io::Error::other("service worker panicked")),
        },
        None => Err(io::Error::other("missing service worker")),
    };

    let exit_code = match &result {
        Ok(()) => NO_ERROR,
        Err(err) => err.raw_os_error().map(|c| c as u32).unwrap_or(1),
    };

    {
        let mut scm = SCM_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        scm.stop_flag = None;
        scm.current_state = SERVICE_STOPPED;
        scm.check_point = 0;
        if !scm.handle.is_null() {
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_STOPPED,
                dwControlsAccepted: 0,
                dwWin32ExitCode: exit_code,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 0,
            };
            unsafe {
                SetServiceStatus(scm.handle, &status);
            }
            scm.handle = null_mut();
        }
    }

    let mut result_slot = SERVICE_RESULT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *result_slot = Some(result);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_command_line_arguments() {
        assert_eq!(quote_windows_arg("--pipe"), "--pipe");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\FSI\fsi-daemon.exe"),
            r#""C:\Program Files\FSI\fsi-daemon.exe""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\ProgramData\Folder Size\"),
            r#""C:\ProgramData\Folder Size\\""#
        );
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg(""), r#""""#);

        let cmd = build_service_command_line(
            Path::new(r"C:\Program Files\FSI\fsi-daemon.exe"),
            &[
                "--db-dir".to_string(),
                r"C:\ProgramData\FSI Data\".to_string(),
                "--compat-everything-ipc".to_string(),
            ],
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\FSI\fsi-daemon.exe" service --db-dir "C:\ProgramData\FSI Data\\" --compat-everything-ipc"#
        );
    }
}
