pub(crate) fn own_cpu_time() -> Option<std::time::Duration> {
    // SAFETY: All-zero bits are a valid rusage.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is valid for writing.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) } != 0 {
        return None;
    }
    let time = |value: libc::timeval| {
        let seconds = u64::try_from(value.tv_sec).ok()?;
        let micros = u64::try_from(value.tv_usec).ok()?;
        Some(std::time::Duration::from_secs(seconds) + std::time::Duration::from_micros(micros))
    };
    Some(time(usage.ru_utime)? + time(usage.ru_stime)?)
}

#[cfg(target_os = "linux")]
pub(crate) fn own_memory() -> Option<(u64, u64)> {
    memory_of("self")
}

#[cfg(target_os = "macos")]
pub(crate) fn own_memory() -> Option<(u64, u64)> {
    memory_of(libc::pid_t::try_from(std::process::id()).ok()?)
}

#[cfg(target_os = "linux")]
pub(crate) fn memory_of(pid: &str) -> Option<(u64, u64)> {
    let read = |path: &str, field: &str| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| kib(&text, field))
            .map(|kib| kib * 1024)
    };
    Some((
        read("/proc/meminfo", "MemAvailable:")?,
        read(&format!("/proc/{pid}/status"), "VmRSS:")?,
    ))
}

/// Available is the share the kernel reports for its memory pressure level.
#[cfg(target_os = "macos")]
pub(crate) fn memory_of(pid: libc::pid_t) -> Option<(u64, u64)> {
    let total: u64 = sysctl(c"hw.memsize")?;
    let level: libc::c_int = sysctl(c"kern.memorystatus_level")?;
    let level = u64::try_from(level).ok().filter(|level| *level <= 100)?;
    // SAFETY: All-zero bits are a valid proc_taskinfo.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: `info` is valid for `size` bytes.
    let filled =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, (&raw mut info).cast(), size) };
    (filled == size).then_some((total / 100 * level, info.pti_resident_size))
}

#[cfg(target_os = "linux")]
fn kib(text: &str, field: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(field))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()
}

#[cfg(target_os = "macos")]
fn sysctl<T: Default>(name: &std::ffi::CStr) -> Option<T> {
    let mut value = T::default();
    let mut len = std::mem::size_of::<T>();
    // SAFETY: `value` is valid for `len` bytes, and nothing is written to the kernel.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<T>()).then_some(value)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../../tests/unit/os/usage/unix.rs"]
mod tests;
