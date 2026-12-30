//! The shutdown signal: Ctrl+C, SIGINT and SIGTERM raise it, and it ends the serving loop.

use std::sync::{Arc, OnceLock};

use onetdns_core::signal::Signal;

#[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
use libc::__errno as errno_slot;
#[cfg(any(target_os = "linux", target_os = "dragonfly"))]
use libc::__errno_location as errno_slot;
#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
use libc::__error as errno_slot;

static INSTALLED: OnceLock<Arc<Signal>> = OnceLock::new();

/// Stops the server the way a shutdown signal does.
pub(crate) fn request_shutdown() {
    if let Some(installed) = INSTALLED.get() {
        installed.raise();
    }
}

/// `errno` is put back, since the code the signal interrupted may be about to read it.
#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    // SAFETY: errno_slot returns this thread's errno, which lives as long as the thread.
    let (errno, saved) = unsafe {
        let errno = errno_slot();
        (errno, errno.read())
    };
    request_shutdown();
    // SAFETY: as above.
    unsafe { errno.write(saved) };
}

/// Ctrl+C and Ctrl+Break stop the server; other events, such as closing the console, keep their
/// default handling.
#[cfg(windows)]
unsafe extern "system" fn handle_console_ctrl(event: u32) -> i32 {
    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        request_shutdown();
        1
    } else {
        0
    }
}

pub(crate) fn install_shutdown_handler() -> Arc<Signal> {
    let installed = INSTALLED.get_or_init(Arc::default).clone();
    #[cfg(unix)]
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetConsoleCtrlHandler(
                handler: Option<unsafe extern "system" fn(u32) -> i32>,
                add: i32,
            ) -> i32;
        }
        // SAFETY: Registers a handler, which Windows runs on a thread of its own.
        unsafe {
            SetConsoleCtrlHandler(Some(handle_console_ctrl), 1);
        }
    }
    installed
}

#[cfg(all(test, unix))]
#[path = "../../tests/unit/os/shutdown.rs"]
mod tests;
