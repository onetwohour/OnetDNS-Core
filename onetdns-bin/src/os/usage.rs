#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use unix::{memory_of, own_cpu_time, own_memory};
#[cfg(windows)]
pub(crate) use windows::{memory_of, own_cpu_time, own_memory};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn own_cpu_time() -> Option<std::time::Duration> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn own_memory() -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
#[path = "../../tests/unit/os/usage.rs"]
mod tests;
