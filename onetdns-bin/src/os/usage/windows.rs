pub(crate) fn own_cpu_time() -> Option<std::time::Duration> {
    let mut times: [win32::FILETIME; 4] = Default::default();
    let [creation, exit, kernel, user] = &mut times;
    // SAFETY: The pseudo handle needs no closing, and each pointer is valid for one FILETIME.
    let ok =
        unsafe { win32::GetProcessTimes(win32::GetCurrentProcess(), creation, exit, kernel, user) };
    if ok == 0 {
        return None;
    }
    let ticks = |time: &win32::FILETIME| {
        u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)
    };
    let total = ticks(kernel).saturating_add(ticks(user));
    Some(std::time::Duration::from_nanos(total.saturating_mul(100)))
}

pub(crate) fn own_memory() -> Option<(u64, u64)> {
    // SAFETY: Takes no arguments; the pseudo handle needs no closing.
    memory_of(unsafe { win32::GetCurrentProcess() })
}

pub(crate) fn memory_of(process: win32::HANDLE) -> Option<(u64, u64)> {
    let mut status = win32::MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<win32::MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status` is sized as dwLength says.
    if unsafe { win32::GlobalMemoryStatusEx(&raw mut status) } == 0 {
        return None;
    }
    let mut counters = win32::PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<win32::PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: `counters` is sized as cb says, and the process handle is open.
    if unsafe { win32::K32GetProcessMemoryInfo(process, &raw mut counters, counters.cb) } == 0 {
        return None;
    }
    Some((status.ullAvailPhys, counters.WorkingSetSize as u64))
}

#[allow(non_snake_case, clippy::upper_case_acronyms)]
mod win32 {
    pub type HANDLE = isize;

    #[repr(C)]
    #[derive(Default)]
    pub struct MEMORYSTATUSEX {
        pub dwLength: u32,
        pub dwMemoryLoad: u32,
        pub ullTotalPhys: u64,
        pub ullAvailPhys: u64,
        pub ullTotalPageFile: u64,
        pub ullAvailPageFile: u64,
        pub ullTotalVirtual: u64,
        pub ullAvailVirtual: u64,
        pub ullAvailExtendedVirtual: u64,
    }

    /// 100-nanosecond intervals.
    #[repr(C)]
    #[derive(Default)]
    pub struct FILETIME {
        pub dwLowDateTime: u32,
        pub dwHighDateTime: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct PROCESS_MEMORY_COUNTERS {
        pub cb: u32,
        pub PageFaultCount: u32,
        pub PeakWorkingSetSize: usize,
        pub WorkingSetSize: usize,
        pub QuotaPeakPagedPoolUsage: usize,
        pub QuotaPagedPoolUsage: usize,
        pub QuotaPeakNonPagedPoolUsage: usize,
        pub QuotaNonPagedPoolUsage: usize,
        pub PagefileUsage: usize,
        pub PeakPagefileUsage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetCurrentProcess() -> HANDLE;
        pub fn GlobalMemoryStatusEx(status: *mut MEMORYSTATUSEX) -> i32;
        pub fn K32GetProcessMemoryInfo(
            process: HANDLE,
            counters: *mut PROCESS_MEMORY_COUNTERS,
            size: u32,
        ) -> i32;
        pub fn GetProcessTimes(
            process: HANDLE,
            creation: *mut FILETIME,
            exit: *mut FILETIME,
            kernel: *mut FILETIME,
            user: *mut FILETIME,
        ) -> i32;
    }
}
