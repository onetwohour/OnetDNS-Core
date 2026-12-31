use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::MutexExt;

#[derive(Default)]
pub struct Receivers(Mutex<Vec<sys::Thread>>);

pub struct Receiving<'r> {
    receivers: &'r Receivers,
    thread: sys::Thread,
}

impl Receivers {
    /// Check whether to stop after this: a stop that finds no thread here is one it then sees.
    pub fn enter(&self) -> Receiving<'_> {
        let thread = sys::current();
        self.0.lock_recover().push(thread);
        Receiving {
            receivers: self,
            thread,
        }
    }

    pub fn count(&self) -> usize {
        self.0.lock_recover().len()
    }

    pub fn wake(&self, addr: SocketAddr) -> io::Result<()> {
        let threads = self.0.lock_recover();
        if threads.is_empty() {
            return Ok(());
        }
        sys::wake(&threads, addr)
    }

    pub fn wake_all(&self, addr: SocketAddr, until: Instant) -> io::Result<()> {
        while self.count() > 0 && Instant::now() < until {
            self.wake(addr)?;
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
}

impl Drop for Receiving<'_> {
    fn drop(&mut self) {
        let mut threads = self.receivers.0.lock_recover();
        if let Some(at) = threads.iter().position(|thread| *thread == self.thread) {
            threads.swap_remove(at);
        }
    }
}

/// A datagram could go to another process that reads the same socket.
#[cfg(unix)]
mod sys {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Once;

    /// A `pthread_t`, which musl defines as a pointer.
    pub(super) type Thread = usize;

    const WAKE: libc::c_int = libc::SIGURG;

    extern "C" fn interrupt(_signal: libc::c_int) {}

    pub(super) fn current() -> Thread {
        // SAFETY: `set` is initialized by sigemptyset, and the rest takes plain values.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            libc::sigaddset(&raw mut set, WAKE);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
            libc::pthread_self() as Thread
        }
    }

    pub(super) fn wake(threads: &[Thread], _addr: SocketAddr) -> io::Result<()> {
        static HANDLED: Once = Once::new();
        HANDLED.call_once(|| {
            // SAFETY: the handler does nothing. Without SA_RESTART the receive it interrupts ends.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = interrupt as *const () as libc::sighandler_t;
                libc::sigemptyset(&raw mut action.sa_mask);
                libc::sigaction(WAKE, &raw const action, std::ptr::null_mut());
            }
        });
        for &thread in threads {
            // SAFETY: a thread leaves the list before it ends, and the caller holds the list.
            unsafe { libc::pthread_kill(thread as libc::pthread_t, WAKE) };
        }
        Ok(())
    }
}

#[cfg(windows)]
mod sys {
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    pub(super) type Thread = std::thread::ThreadId;

    pub(super) fn current() -> Thread {
        std::thread::current().id()
    }

    pub(super) fn wake(threads: &[Thread], addr: SocketAddr) -> io::Result<()> {
        let mut target = addr;
        let any: SocketAddr = match addr {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        if addr.ip().is_unspecified() {
            target.set_ip(match addr {
                SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
                SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
            });
        }
        let sender = super::super::bind(any)?;
        for _ in threads {
            let _ = sender.send_to(&[0], target);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/udp/receivers.rs"]
mod tests;
