#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use unix::{install, uninstall};
#[cfg(windows)]
pub(crate) use windows::{
    install, install_elevating, run_dispatcher, status, uninstall, uninstall_elevating,
};
