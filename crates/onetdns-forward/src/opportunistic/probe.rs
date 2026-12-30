//! Finds out in the background which encryptions a server answers over. One thread runs every probe
//! and ends once none is left.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use onetdns_core::isolation::catch_request;
use onetdns_core::places::{Place, Places};
use onetdns_core::poll::{Interest, Poller, Waker, Watch, WAITER};
use onetdns_core::timers::Timers;
use onetdns_core::{upstream, MutexExt};
use onetdns_proto::Message;

use super::{memory, EncryptedRoute, Endpoints, Key, PROBE_TIMEOUT};
use crate::exchange::ConnectionExchange;

static PROBES: Places = Places::new();

static QUEUE: Mutex<Queue> = Mutex::new(Queue {
    waiting: Vec::new(),
    waker: None,
});

/// Probes the thread has yet to take.
struct Queue {
    waiting: Vec<Probe>,
    /// Wakes the thread, while there is one.
    waker: Option<Arc<Waker>>,
}

/// Asks a server over each encryption not known to fail, in order, until one answers. Trying the
/// next in the same probe keeps a server that offers only DoT from being asked in plaintext until
/// another probe. Dropping a probe gives back its place and the server's mark.
pub(super) struct Probe {
    server: Endpoints,
    /// The endpoint being asked.
    key: Key,
    request: Message,
    _place: Place<'static>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        memory().lock_hashed(self.server.hash).release(self.key);
    }
}

impl Probe {
    /// None when nothing is to be asked, or when probes hold as many places as are left for
    /// queries.
    pub(super) fn claim(server: Endpoints, request: &Message) -> Option<Self> {
        Self::claim_in(&PROBES, upstream::left(), server, request)
    }

    /// Asks the server's shard first: after every plaintext answer each server of the zone comes
    /// here, and nearly all have a route or failed.
    fn claim_in(
        places: &'static Places,
        limit: usize,
        server: Endpoints,
        request: &Message,
    ) -> Option<Self> {
        let shard = || memory().lock_hashed(server.hash);
        let key = shard().claim_probe(&server, Instant::now())?;
        let Some(place) = places.take(limit) else {
            shard().release(key);
            return None;
        };
        Some(Self {
            server,
            key,
            request: request.clone(),
            _place: place,
        })
    }

    /// Hands the probe to the thread, which it starts if none runs.
    pub(super) fn run(self) {
        let mut queue = QUEUE.lock_recover();
        let waker = match &queue.waker {
            Some(waker) => waker.clone(),
            None => match start_thread() {
                Ok(waker) => queue.waker.insert(waker).clone(),
                Err(error) => {
                    drop(queue);
                    return not_run(&error);
                }
            },
        };
        queue.waiting.push(self);
        let first = queue.waiting.len() == 1;
        drop(queue);
        if first {
            waker.wake();
        }
    }

    /// Asks over the encryption claimed, or over the next while that cannot start. None once there
    /// is none.
    fn ask(mut self) -> Option<Asking> {
        loop {
            let (endpoint, encryption) = self.key;
            let route = EncryptedRoute {
                endpoint,
                encryption,
            };
            let started = ConnectionExchange::encrypted(route, &self.request, PROBE_TIMEOUT);
            if let Ok(exchange) = started {
                return Some(Asking {
                    probe: self,
                    exchange,
                });
            }
            self = self.next()?;
        }
    }

    /// Moves on from an endpoint whose outcome is on record. None when no other is to be asked.
    fn next(mut self) -> Option<Self> {
        let mut memory = memory().lock_hashed(self.server.hash);
        let next = memory.claim_probe(&self.server, Instant::now());
        drop(memory);
        self.key = next?;
        Some(self)
    }
}

/// A probe whose question is out.
struct Asking {
    probe: Probe,
    exchange: ConnectionExchange,
}

impl Asking {
    /// Does what the socket allows. None once the probe is over.
    fn advance(mut self, poller: &Poller, tag: u32) -> Option<Self> {
        while let Some(result) = self.exchange.advance(&self.probe.request, poller, tag) {
            self.exchange.close(poller, &result);
            self = self.probe.next()?.ask()?;
        }
        Some(self)
    }
}

fn start_thread() -> io::Result<Arc<Waker>> {
    let waker = Arc::new(Waker::new()?);
    let woken = waker.clone();
    std::thread::Builder::new()
        .name("adot-probe".into())
        .spawn(move || {
            if let Err(error) = Prober::run(&woken) {
                let mut queue = QUEUE.lock_recover();
                queue.waker = None;
                let waiting = std::mem::take(&mut queue.waiting);
                drop(queue);
                drop(waiting);
                not_run(&error);
            }
        })?;
    Ok(waker)
}

fn not_run(error: &io::Error) {
    onetdns_core::debug!(event = "forward.probe_failed", %error,
        "Could not find out which authoritative servers answer over encryption; they are asked in plaintext until the next try");
}

/// The probes handed over since the last call. None when there is none and the thread is `idle`,
/// which then ends.
fn handed_over(idle: bool) -> Option<Vec<Probe>> {
    let mut queue = QUEUE.lock_recover();
    if idle && queue.waiting.is_empty() {
        queue.waker = None;
        return None;
    }
    Some(std::mem::take(&mut queue.waiting))
}

struct Prober {
    poller: Poller,
    asking: Vec<Option<Asking>>,
    free: Vec<usize>,
    timers: Timers,
}

impl Prober {
    fn new() -> io::Result<Self> {
        Ok(Self {
            poller: Poller::new()?,
            asking: Vec::new(),
            free: Vec::new(),
            timers: Timers::default(),
        })
    }

    fn run(waker: &Waker) -> io::Result<()> {
        let mut prober = Self::new()?;
        let mut watch = Watch::default();
        watch.follow(&prober.poller, waker.socket(), Interest::Read, WAITER)?;
        let mut ready = Vec::new();
        while let Some(probes) = handed_over(prober.is_idle()) {
            for probe in probes {
                let slot = prober.slot();
                prober.go_on(slot, || probe.ask());
            }
            if prober.is_idle() {
                continue;
            }
            let wake_by = prober.timers.next_due();
            let left = wake_by.map(|at| at.saturating_duration_since(Instant::now()));
            prober.poller.wait(&mut ready, left)?;
            for event in &ready {
                match event.tag {
                    WAITER => waker.clear(),
                    slot => prober.advance(slot as usize),
                }
            }
            while let Some(slot) = prober.timers.due(Instant::now()) {
                prober.advance(slot);
            }
        }
        Ok(())
    }

    fn is_idle(&self) -> bool {
        self.free.len() == self.asking.len()
    }

    fn slot(&mut self) -> usize {
        self.free.pop().unwrap_or_else(|| {
            self.asking.push(None);
            self.asking.len() - 1
        })
    }

    /// The call may be stale, its slot free or in other hands by now; then it costs one empty read.
    fn advance(&mut self, slot: usize) {
        if let Some(asking) = self.asking[slot].take() {
            self.go_on(slot, || Some(asking));
        }
    }

    /// Advances what `asks` gives and leaves it in `slot`, or frees the slot once it is over.
    fn go_on(&mut self, slot: usize, asks: impl FnOnce() -> Option<Asking>) {
        let poller = &self.poller;
        let left = catch_request(|| asks()?.advance(poller, slot as u32));
        match left.ok().flatten() {
            Some(asking) => {
                self.timers.arm(slot, asking.exchange.wake_by());
                self.asking[slot] = Some(asking);
            }
            None => self.free.push(slot),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/opportunistic/probe.rs"]
mod tests;
