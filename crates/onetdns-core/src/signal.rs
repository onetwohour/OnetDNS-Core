use std::io;
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use crate::listen::ACCEPT_RETRY;
use crate::poll::{any_ready, AsSocket, Interest, Waker};
use crate::Uptime;

/// Waits do not count time suspended, so the clock is read this often.
pub const RESUME_LAG: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct Signal {
    raised: AtomicBool,
    waker: OnceLock<Waker>,
}

impl Signal {
    pub fn is_raised(&self) -> bool {
        self.raised.load(Ordering::Acquire)
    }

    /// A signal handler may call this.
    pub fn raise(&self) {
        self.raised.store(true, Ordering::Release);
        // Paired with `open`: one of the two sees what the other wrote.
        fence(Ordering::SeqCst);
        if let Some(waker) = self.waker.get() {
            waker.wake();
        }
    }

    /// An error comes after a pause, so a loop may go on at once.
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

    pub fn sleep(&self, time: Duration) -> bool {
        sleep(time, &[self])
    }

    pub fn wait_readable(&self, socket: &dyn AsSocket, time: Duration) {
        wait_readable(&[self], &[socket], time);
    }
}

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
        wait_once(signals, &[], left.min(RESUME_LAG));
    }
}

pub fn wait_any(signals: &[&Signal]) {
    while !any_raised(signals) {
        wait_once(signals, &[], Duration::MAX);
    }
}

/// May end early.
pub fn wait_readable(signals: &[&Signal], sockets: &[&dyn AsSocket], time: Duration) {
    if !any_raised(signals) {
        wait_once(signals, sockets, time);
    }
}

pub fn any_raised(signals: &[&Signal]) -> bool {
    signals.iter().any(|signal| signal.is_raised())
}

/// Ends early, after a pause, when the system refuses the wait.
fn wait_once(signals: &[&Signal], sockets: &[&dyn AsSocket], time: Duration) {
    if signals.iter().any(|signal| signal.socket().is_err()) {
        return;
    }
    let wakers = signals.iter().filter_map(|signal| signal.waker.get());
    let watched = wakers
        .map(|waker| waker.socket() as &dyn AsSocket)
        .chain(sockets.iter().copied())
        .map(|socket| (socket, Interest::Read));
    if any_ready(watched, time).is_err() {
        std::thread::sleep(time.min(ACCEPT_RETRY));
    }
}

#[cfg(test)]
#[path = "../tests/unit/signal.rs"]
mod tests;
