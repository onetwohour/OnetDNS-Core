//! What happens once, such as a stop, and what threads wait for along with their sockets.

use std::io;
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use crate::listen::ACCEPT_RETRY;
use crate::poll::{any_ready, AsSocket, Interest, Waker};
use crate::Uptime;

/// A wait does not count time suspended, so one that ends at an [`Uptime`] looks at that clock this
/// often: after a resume it ends at most this late. The jobs that run most often sleep this long.
pub const RESUME_LAG: Duration = Duration::from_secs(30);

/// Once raised, it stays so.
#[derive(Default)]
pub struct Signal {
    raised: AtomicBool,
    /// Opened by the first thread that waits.
    waker: OnceLock<Waker>,
}

impl Signal {
    pub fn is_raised(&self) -> bool {
        self.raised.load(Ordering::Acquire)
    }

    /// Ends every wait for it, those that begin later too. A signal handler may call this.
    pub fn raise(&self) {
        self.raised.store(true, Ordering::Release);
        // Paired with `open`: one of the two sees what the other wrote.
        fence(Ordering::SeqCst);
        if let Some(waker) = self.waker.get() {
            waker.wake();
        }
    }

    /// Readable once raised. An error comes after a pause, so a loop may go on at once.
    pub fn socket(&self) -> io::Result<&dyn AsSocket> {
        let waker = self.waker.get().map_or_else(|| self.open(), Ok)?;
        Ok(waker.socket())
    }

    fn open(&self) -> io::Result<&Waker> {
        let opened = Waker::new().inspect_err(|_| std::thread::sleep(ACCEPT_RETRY))?;
        let waker = self.waker.get_or_init(|| opened);
        fence(Ordering::SeqCst);
        if self.is_raised() {
            waker.wake();
        }
        Ok(waker)
    }

    /// Sleeps for `time`, counting time suspended. Returns true as soon as this is raised.
    pub fn sleep(&self, time: Duration) -> bool {
        sleep(time, &[self])
    }

    /// Waits until `socket` has something to read, `time` passes or this is raised. May end early.
    pub fn wait_readable(&self, socket: &dyn AsSocket, time: Duration) {
        if !self.is_raised() {
            wait_once(&[self], Some(socket), time);
        }
    }
}

/// Sleeps for `time`, counting time suspended. Returns true as soon as one of `signals` is raised.
pub fn sleep(time: Duration, signals: &[&Signal]) -> bool {
    let started = Uptime::now();
    loop {
        if any_raised(signals) {
            return true;
        }
        let left = time.saturating_sub(started.elapsed());
        if left.is_zero() {
            return false;
        }
        wait_once(signals, None, left.min(RESUME_LAG));
    }
}

/// Waits until one of `signals` is raised.
pub fn wait_any(signals: &[&Signal]) {
    while !any_raised(signals) {
        wait_once(signals, None, Duration::MAX);
    }
}

fn any_raised(signals: &[&Signal]) -> bool {
    signals.iter().any(|signal| signal.is_raised())
}

/// Ends early, after a pause, when the system refuses the wait.
fn wait_once(signals: &[&Signal], socket: Option<&dyn AsSocket>, time: Duration) {
    if signals.iter().any(|signal| signal.socket().is_err()) {
        return;
    }
    let wakers = signals.iter().filter_map(|signal| signal.waker.get());
    let watched = wakers
        .map(|waker| waker.socket() as &dyn AsSocket)
        .chain(socket)
        .map(|socket| (socket, Interest::Read));
    if any_ready(watched, time).is_err() {
        std::thread::sleep(time.min(ACCEPT_RETRY));
    }
}

#[cfg(test)]
#[path = "../tests/unit/signal.rs"]
mod tests;
