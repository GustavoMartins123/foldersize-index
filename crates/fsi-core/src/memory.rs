use std::mem::size_of;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Memory::{
    CreateMemoryResourceNotification, LowMemoryResourceNotification,
    QueryMemoryResourceNotification,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessMemoryInfo {
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub available_phys_bytes: u64,
    pub total_phys_bytes: u64,
    pub memory_load_percent: u32,
}

pub fn query_process_memory() -> ProcessMemoryInfo {
    let mut info = ProcessMemoryInfo::default();

    unsafe {
        let mut mem_status: MEMORYSTATUSEX = std::mem::zeroed();
        mem_status.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut mem_status) != 0 {
            info.available_phys_bytes = mem_status.ullAvailPhys;
            info.total_phys_bytes = mem_status.ullTotalPhys;
            info.memory_load_percent = mem_status.dwMemoryLoad;
        }

        let mut counters: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        if K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
            counters.cb,
        ) != 0
        {
            info.working_set_bytes = counters.WorkingSetSize as u64;
            info.private_bytes = counters.PrivateUsage as u64;
        }
    }

    info
}

pub struct OsMemoryPressureWatcher {
    handle: HANDLE,
}

unsafe impl Send for OsMemoryPressureWatcher {}
unsafe impl Sync for OsMemoryPressureWatcher {}

impl OsMemoryPressureWatcher {
    pub fn new() -> Option<Self> {
        let handle = unsafe { CreateMemoryResourceNotification(LowMemoryResourceNotification) };
        if handle.is_null() {
            None
        } else {
            Some(Self { handle })
        }
    }

    pub fn is_low_memory(&self) -> bool {
        let mut low = 0i32;
        let ok = unsafe { QueryMemoryResourceNotification(self.handle, &mut low) };
        ok != 0 && low != 0
    }
}

impl Drop for OsMemoryPressureWatcher {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

pub fn adaptive_sqlite_cache_kib(mem: &ProcessMemoryInfo, low_memory: bool) -> i64 {
    let avail_kib = (mem.available_phys_bytes / 1024).min(i64::MAX as u64) as i64;
    let normal_kib = (avail_kib / 4096).max(1);
    let target_kib = if low_memory {
        (normal_kib / 4).max(1)
    } else {
        normal_kib
    };
    -target_kib
}

pub fn adaptive_stream_buffer_bytes(mem: &ProcessMemoryInfo, alignment: usize) -> usize {
    let align = alignment.max(4096);
    let target = usize::try_from(mem.available_phys_bytes / 4096).unwrap_or(usize::MAX);
    (target / align).max(1).saturating_mul(align)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_real_os_memory() {
        let mem = query_process_memory();
        assert!(mem.total_phys_bytes > 0);
        assert!(mem.working_set_bytes > 0);
        let cache = adaptive_sqlite_cache_kib(&mem, false);
        assert!(cache < 0);
        let low_cache = adaptive_sqlite_cache_kib(&mem, true);
        assert!(low_cache < 0);
        assert!(adaptive_stream_buffer_bytes(&mem, 4096) >= 4096);
    }

    #[test]
    fn low_memory_cache_scales_down_without_inversion() {
        for avail_bytes in [
            0u64,
            512 * 1024 * 1024,
            1024 * 1024 * 1024,
            2 * 1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
        ] {
            let mem = ProcessMemoryInfo {
                available_phys_bytes: avail_bytes,
                ..ProcessMemoryInfo::default()
            };
            let normal = adaptive_sqlite_cache_kib(&mem, false);
            let low = adaptive_sqlite_cache_kib(&mem, true);
            assert!(normal < 0);
            assert!(low < 0);
            assert!(low.unsigned_abs() <= normal.unsigned_abs());
        }
    }
}
