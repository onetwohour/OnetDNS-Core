use std::sync::{Condvar, Mutex};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use onetdns_core::MutexExt;

#[derive(Default)]
pub(super) struct Threads(Mutex<Vec<JoinHandle<()>>>);

impl Threads {
    pub(super) fn spawn(
        &self,
        name: &str,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<(), String> {
        let thread = Builder::new()
            .name(name.into())
            .spawn(body)
            .map_err(|error| format!("Could not start the {name} thread: {error}"))?;
        let mut threads = self.0.lock_recover();
        threads.retain(|thread| !thread.is_finished());
        threads.push(thread);
        Ok(())
    }

    pub(super) fn join(&self) {
        loop {
            let threads = std::mem::take(&mut *self.0.lock_recover());
            if threads.is_empty() {
                return;
            }
            for thread in threads {
                let _ = thread.join();
            }
        }
    }
}

/// Read before the node, so a signal between the look and the wait is not lost.
#[derive(Default)]
pub(super) struct Progress {
    signals: Mutex<u64>,
    signalled: Condvar,
}

impl Progress {
    pub(super) fn signal(&self) {
        let mut signals = self.signals.lock_recover();
        *signals = signals.wrapping_add(1);
        self.signalled.notify_all();
    }

    pub(super) fn count(&self) -> u64 {
        *self.signals.lock_recover()
    }

    pub(super) fn wait_past(&self, seen: u64) {
        let signals = self.signals.lock_recover();
        drop(
            self.signalled
                .wait_while(signals, |signals| *signals == seen),
        );
    }

    pub(super) fn wait_past_within(&self, seen: u64, timeout: Duration) {
        let signals = self.signals.lock_recover();
        drop(
            self.signalled
                .wait_timeout_while(signals, timeout, |signals| *signals == seen),
        );
    }
}
