//! Needs panic = "unwind" in the release profile.

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;

thread_local! {
    static REQUEST_DEPTH: Cell<u32> = const { Cell::new(0) };
}

static INSTALL_HOOK: Once = Once::new();

static REQUEST_PANICS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestPanicked;

struct Boundary;

impl Boundary {
    fn enter() -> Self {
        REQUEST_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for Boundary {
    fn drop(&mut self) {
        REQUEST_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// A backtrace per contained panic would let an attacker flood the log.
pub fn install_request_panic_hook() {
    INSTALL_HOOK.call_once(|| {
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if panic_is_contained() {
                return;
            }
            if crate::log::to_system_log() {
                let thread = std::thread::current();
                crate::error!(
                    event = "process.panicked",
                    thread = thread.name().unwrap_or("unnamed"),
                    "{info}"
                );
            } else {
                original(info);
            }
        }));
    });
}

pub fn panic_is_contained() -> bool {
    REQUEST_DEPTH.with(|depth| depth.get() != 0)
}

/// Logs at powers of two.
pub fn catch_request<T>(f: impl FnOnce() -> T) -> Result<T, RequestPanicked> {
    let _boundary = Boundary::enter();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Ok(value),
        Err(_) => {
            let count = REQUEST_PANICS.fetch_add(1, Ordering::Relaxed) + 1;
            if count.is_power_of_two() {
                crate::error!(
                    event = "request.panic_isolated",
                    count,
                    "Contained an unexpected error while handling a request; the worker thread keeps running"
                );
            }
            Err(RequestPanicked)
        }
    }
}

pub fn request_panic_count() -> u64 {
    REQUEST_PANICS.load(Ordering::Relaxed)
}

#[cfg(test)]
#[path = "../tests/unit/isolation.rs"]
mod tests;
