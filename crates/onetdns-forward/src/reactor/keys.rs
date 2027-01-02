use std::sync::{Arc, Weak};
use std::time::Instant;

use onetdns_core::poll::{Interest, Mailbox, Poller, Watch};
use onetdns_core::{instant_after, Uptime};

use super::link::LINK;
use super::Ask;
use crate::forwarder::Forwarder;
use crate::sealed::{KeyWait, Sealer};
use crate::ForwardError;

/// The last link index: a poller cannot watch that many.
pub(super) const KEYS: u32 = LINK | (LINK - 1);

pub(super) struct Keys<'a> {
    poller: &'a Poller,
    landed: Option<(Arc<Mailbox<u64>>, Watch)>,
    renewals: Vec<Renewal>,
}

struct Renewal {
    forwarder: Weak<Forwarder>,
    upstream: usize,
    at: Uptime,
    wake: Instant,
}

impl<'a> Keys<'a> {
    pub(super) fn new(poller: &'a Poller) -> Self {
        Self {
            poller,
            landed: None,
            renewals: Vec::new(),
        }
    }

    /// False if the key is already there, and no mail will come.
    pub(super) fn fetch(
        &mut self,
        sealer: &Arc<dyn Sealer>,
        ask: &Ask,
    ) -> Result<(KeyWait, bool), ForwardError> {
        let mailbox = self.mailbox()?;
        let forwarder = &ask.forwarder;
        let wait = sealer
            .clone()
            .fetch(forwarder.trust_store(), forwarder.timeout());
        let comes = wait.notify(&mailbox, ask.slot as u64);
        Ok((wait, comes))
    }

    fn mailbox(&mut self) -> std::io::Result<Arc<Mailbox<u64>>> {
        if let Some((mailbox, _)) = &self.landed {
            return Ok(mailbox.clone());
        }
        let mailbox = Arc::new(Mailbox::new()?);
        let mut watch = Watch::default();
        watch.follow(self.poller, mailbox.waker(), Interest::Read, KEYS)?;
        self.landed = Some((mailbox.clone(), watch));
        Ok(mailbox)
    }

    pub(super) fn landed(&self) -> Vec<u64> {
        let mut slots = Vec::new();
        if let Some((mailbox, _)) = &self.landed {
            mailbox.collect(&mut slots);
        }
        slots
    }

    pub(super) fn renew_at(&mut self, ask: &Ask, upstream: usize, at: Uptime, now: Instant) {
        let wake = instant_after(now, at.saturating_duration_since(Uptime::now()));
        let same = |renewal: &&mut Renewal| {
            renewal.upstream == upstream
                && std::ptr::eq(renewal.forwarder.as_ptr(), Arc::as_ptr(&ask.forwarder))
        };
        if let Some(renewal) = self.renewals.iter_mut().find(same) {
            (renewal.at, renewal.wake) = (at, wake);
            return;
        }
        self.renewals
            .retain(|renewal| renewal.forwarder.strong_count() != 0);
        self.renewals.push(Renewal {
            forwarder: Arc::downgrade(&ask.forwarder),
            upstream,
            at,
            wake,
        });
    }

    pub(super) fn on_tick(&mut self, now: Instant) {
        self.renewals.retain_mut(|renewal| {
            if now < renewal.wake {
                return true;
            }
            // The two clocks may differ, and a fetch before its time does nothing.
            let left = renewal.at.saturating_duration_since(Uptime::now());
            if !left.is_zero() {
                renewal.wake = instant_after(now, left);
                return true;
            }
            if let Some(forwarder) = renewal.forwarder.upgrade() {
                if let Some(sealer) = forwarder.sealer(renewal.upstream) {
                    let (trust, timeout) = (forwarder.trust_store(), forwarder.timeout());
                    sealer.clone().fetch(trust, timeout);
                }
            }
            false
        });
    }

    pub(super) fn next_wake(&self) -> Option<Instant> {
        self.renewals.iter().map(|renewal| renewal.wake).min()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/reactor/keys.rs"]
mod tests;
