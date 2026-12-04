//! The shutdown flag: Ctrl+C, SIGINT and SIGTERM set it, and the serving loop watches it.

use std::sync::Arc;

/// Set by the signal handler.
static SHUTDOWN_FLAG: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>> =
    std::sync::OnceLock::new();

/// Stops the server the way a shutdown signal does. Safe inside a signal handler.
pub(crate) fn request_shutdown() {
    if let Some(flag) = SHUTDOWN_FLAG.get() {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    request_shutdown();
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

pub(crate) fn install_shutdown_handler() -> Arc<std::sync::atomic::AtomicBool> {
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _ = SHUTDOWN_FLAG.set(flag.clone());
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
        // SAFETY: Registers a handler that only stores to an atomic.
        unsafe {
            SetConsoleCtrlHandler(Some(handle_console_ctrl), 1);
        }
    }
    flag
}
