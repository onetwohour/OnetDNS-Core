use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::MutexExt;
use onetdns_runtime::stream::{StreamListener, Streams};

/// Everything fixed when a listener opens, so a change to any of it opens another.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Key {
    pub(super) addr: SocketAddr,
    pub(super) settings: String,
}

impl Key {
    pub(super) fn each(addrs: &[SocketAddr], settings: &str) -> Vec<Self> {
        let keys = addrs.iter().map(|addr| Self {
            addr: *addr,
            settings: settings.into(),
        });
        keys.collect()
    }
}

pub(super) trait Listener: Send + 'static {
    /// Does not wait, so the waits of listeners stopped together overlap.
    fn signal_stop(&mut self);
    fn stop_reading(&mut self);
    fn drained(&self) -> bool;
}

impl<S: Send + Sync + 'static> Listener for StreamListener<S> {
    fn signal_stop(&mut self) {
        self.signal_stop();
    }

    fn stop_reading(&mut self) {
        self.stop_reading();
    }

    fn drained(&self) -> bool {
        self.drained()
    }
}

/// The open listeners of one protocol. Never locked while one opens or closes.
pub(super) struct Listeners<L>(Mutex<Vec<(Key, L)>>);

impl<L> Default for Listeners<L> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<L> Listeners<L> {
    pub(super) fn hold(&self, wanted: &[Key]) -> bool {
        let open = self.0.lock_recover();
        wanted
            .iter()
            .all(|key| open.iter().any(|(held, _)| held == key))
    }

    /// Opens every new address or none, before an address left out closes.
    pub(super) fn sync(
        &self,
        wanted: &[Key],
        open: impl FnMut(SocketAddr) -> Result<L, String>,
    ) -> Result<(), String> {
        self.open(wanted, open)?;
        self.keep(wanted);
        Ok(())
    }

    pub(super) fn open(
        &self,
        wanted: &[Key],
        mut open: impl FnMut(SocketAddr) -> Result<L, String>,
    ) -> Result<(), String> {
        let mut opened = Vec::new();
        for key in wanted {
            if self.hold(std::slice::from_ref(key)) {
                continue;
            }
            drop(self.take(|held, _| held.addr == key.addr));
            opened.push((key.clone(), open(key.addr)?));
        }
        self.0.lock_recover().extend(opened);
        Ok(())
    }

    pub(super) fn keep(&self, wanted: &[Key]) {
        drop(self.take(|held, _| !wanted.contains(held)));
    }

    pub(super) fn close(&self, gone: impl Fn(&L) -> bool) {
        drop(self.take(|_, listener| gone(listener)));
    }

    fn take(&self, taken: impl Fn(&Key, &L) -> bool) -> Vec<(Key, L)> {
        let mut open = self.0.lock_recover();
        open.extract_if(.., |(key, listener)| taken(key, listener))
            .collect()
    }

    pub(super) fn last<T>(&self, of: impl FnOnce(&L) -> T) -> Option<T> {
        let open = self.0.lock_recover();
        open.last().map(|(_, listener)| of(listener))
    }

    pub(super) fn try_each(&self, mut each: impl FnMut(&L) -> io::Result<()>) -> io::Result<()> {
        let open = self.0.lock_recover();
        open.iter().try_for_each(|(_, listener)| each(listener))
    }

    /// The configured address and the bound one, which differ for port 0.
    pub(super) fn addresses(
        &self,
        bound: impl Fn(&L) -> Option<SocketAddr>,
    ) -> Vec<(SocketAddr, SocketAddr)> {
        let open = self.0.lock_recover();
        let each = open.iter();
        each.filter_map(|(key, listener)| Some((key.addr, bound(listener)?)))
            .collect()
    }
}

pub(super) trait Group {
    fn is_empty(&self) -> bool;
    fn signal_stop(&self);
    fn stop_reading(&self);
    fn drained(&self) -> bool;
    fn take_all(&self) -> Vec<Box<dyn Listener>>;
}

impl<L: Listener> Group for Listeners<L> {
    fn is_empty(&self) -> bool {
        self.0.lock_recover().is_empty()
    }

    fn signal_stop(&self) {
        for (_, listener) in self.0.lock_recover().iter_mut() {
            listener.signal_stop();
        }
    }

    fn stop_reading(&self) {
        for (_, listener) in self.0.lock_recover().iter_mut() {
            listener.stop_reading();
        }
    }

    fn drained(&self) -> bool {
        let open = self.0.lock_recover();
        open.iter().all(|(_, listener)| listener.drained())
    }

    fn take_all(&self) -> Vec<Box<dyn Listener>> {
        let taken = std::mem::take(&mut *self.0.lock_recover()).into_iter();
        taken
            .map(|(_, listener)| Box::new(listener) as Box<dyn Listener>)
            .collect()
    }
}

/// All are told before any is waited for, so their waits overlap.
pub(super) fn stop_together(groups: &[&dyn Group]) -> Instant {
    groups.iter().for_each(|group| group.signal_stop());
    let drained_by = Instant::now() + DRAIN_LIMIT;
    groups.iter().for_each(|group| group.stop_reading());
    drained_by
}

pub(crate) struct Closed {
    pub(super) _listeners: Vec<Box<dyn Listener>>,
    pub(super) loops: [Option<Streams>; 2],
    pub(super) drained_by: Instant,
}

impl Drop for Closed {
    fn drop(&mut self) {
        for streams in self.loops.iter().flatten() {
            streams.end(self.drained_by);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/group.rs"]
mod tests;
