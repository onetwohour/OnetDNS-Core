//! The shutdown flag: Ctrl+C, SIGINT and SIGTERM set it, and the serving loop watches it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

#[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
use libc::__errno as errno_slot;
#[cfg(any(target_os = "linux", target_os = "dragonfly"))]
use libc::__errno_location as errno_slot;
#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
use libc::__error as errno_slot;

/// Set by the signal handler.
static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// Stops the server the way a shutdown signal does.
pub(crate) fn request_shutdown() {
    if let Some(flag) = SHUTDOWN_FLAG.get() {
        flag.store(true, Ordering::SeqCst);
        crate::threads::wake(flag);
    }
}

/// Port of the loopback bell the serving loop waits on, or 0. A signal handler cannot take the
/// lock `threads::wake` takes, so it rings this bell itself.
#[cfg(unix)]
static SIGNAL_BELL: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

/// Only an atomic store and a `sendto`, both safe in a signal handler. `errno` is put back, since
/// the code the signal interrupted may be about to read it.
#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    // SAFETY: errno_slot returns this thread's errno, which lives as long as the thread.
    let (errno, saved) = unsafe {
        let errno = errno_slot();
        (errno, errno.read())
    };
    if let Some(flag) = SHUTDOWN_FLAG.get() {
        flag.store(true, Ordering::SeqCst);
    }
    let port = SIGNAL_BELL.load(Ordering::Acquire);
    if port != 0 {
        onetdns_core::poll::ring((std::net::Ipv4Addr::LOCALHOST, port).into());
    }
    // SAFETY: as above.
    unsafe { errno.write(saved) };
}

/// While held, a shutdown signal also rings `bell`. Only the loop waiting on the installed flag,
/// the one a signal sets, gets the ring.
#[cfg(unix)]
pub(crate) fn ring_on_signal(stop: &AtomicBool, bell: std::net::SocketAddr) -> Option<SignalBell> {
    let installed = SHUTDOWN_FLAG.get()?;
    if !std::ptr::eq(&**installed, stop) || bell.ip() != std::net::Ipv4Addr::LOCALHOST {
        return None;
    }
    SIGNAL_BELL.store(bell.port(), Ordering::Release);
    Some(SignalBell(bell.port()))
}

#[cfg(unix)]
pub(crate) struct SignalBell(u16);

#[cfg(unix)]
impl Drop for SignalBell {
    fn drop(&mut self) {
        let _ = SIGNAL_BELL.compare_exchange(self.0, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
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

pub(crate) fn install_shutdown_handler() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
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
        // SAFETY: Registers a handler, which Windows runs on a thread of its own.
        unsafe {
            SetConsoleCtrlHandler(Some(handle_console_ctrl), 1);
        }
    }
    flag
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use onetdns_core::poll::{readable, Bell};
    use std::time::Duration;

    /// Stands in for `install_shutdown_handler` without taking over this process's signals.
    fn installed() -> &'static Arc<AtomicBool> {
        SHUTDOWN_FLAG.get_or_init(|| Arc::new(AtomicBool::new(false)))
    }

    fn rung(bell: &Bell) -> bool {
        let rung = readable(bell.socket(), Duration::from_millis(200)).unwrap();
        bell.drain();
        rung
    }

    #[test]
    fn a_shutdown_signal_rings_the_loop_waiting_on_the_installed_flag() {
        let installed = installed();
        let bell = Bell::new().unwrap();
        let other = AtomicBool::new(false);
        assert!(
            ring_on_signal(&other, bell.addr()).is_none(),
            "a loop that does not wait on the flag a signal sets must not be rung by one"
        );

        let registered = ring_on_signal(installed, bell.addr());
        assert!(registered.is_some());
        handle_shutdown_signal(libc::SIGTERM);
        assert!(installed.load(Ordering::SeqCst));
        assert!(
            rung(&bell),
            "the signal handler must ring the loop waiting on the flag it sets"
        );

        drop(registered);
        handle_shutdown_signal(libc::SIGTERM);
        assert!(!rung(&bell), "a loop done waiting must not be rung again");
    }
}
