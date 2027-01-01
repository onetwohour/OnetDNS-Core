use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::{FilterVerdict, Snapshot, SnapshotCell};
use onetdns_filter::BlockEngine;
use onetdns_forward::Forwarder;
use onetdns_proto::Message;
use onetdns_recurse::{Recursor, Resolved};

use crate::answer::{answer_ips, cap_message_ttls, recursed_answer};
use crate::outcome::ResolveOutcome;

#[derive(Clone)]
pub enum Base {
    Forward(Arc<Forwarder>),
    Recurse(Arc<Recursion>),
}

impl From<Arc<Forwarder>> for Base {
    fn from(forwarder: Arc<Forwarder>) -> Self {
        Base::Forward(forwarder)
    }
}

impl From<Forwarder> for Base {
    fn from(forwarder: Forwarder) -> Self {
        Arc::new(forwarder).into()
    }
}

impl Base {
    pub(crate) fn exchanges(&self) -> usize {
        match self {
            Base::Forward(forwarder) => forwarder.batch(),
            Base::Recurse(_) => 1,
        }
    }

    pub(super) fn timeout(&self) -> Duration {
        match self {
            Base::Forward(forwarder) => forwarder.timeout(),
            Base::Recurse(recursion) => recursion.recursor.timeout(),
        }
    }
}

#[derive(Clone)]
pub struct ForwardSlot {
    inner: Arc<SnapshotCell<Option<Base>>>,
}

impl Default for ForwardSlot {
    fn default() -> Self {
        Self {
            inner: Arc::new(SnapshotCell::from_pointee(None)),
        }
    }
}

impl ForwardSlot {
    pub fn new(base: impl Into<Base>) -> Self {
        Self {
            inner: Arc::new(SnapshotCell::from_pointee(Some(base.into()))),
        }
    }

    pub(crate) fn load(&self) -> Snapshot<Option<Base>> {
        self.inner.load()
    }

    pub fn forwarder(&self) -> Option<Arc<Forwarder>> {
        match Option::as_ref(&self.load()) {
            Some(Base::Forward(forwarder)) => Some(forwarder.clone()),
            Some(Base::Recurse(_)) | None => None,
        }
    }

    pub fn replace(&self, forwarder: Arc<Forwarder>) {
        self.inner.store(Arc::new(Some(forwarder.into())));
    }
}

pub struct Recursion {
    pub recursor: Recursor,
    pub ns_rpz: Option<Arc<SnapshotCell<BlockEngine>>>,
    pub block_ttl: Arc<AtomicU32>,
    pub local_ttl: Arc<AtomicU32>,
}

impl Recursion {
    /// With the DNSSEC records, whether the client asked for them or not.
    pub(crate) fn outcome(&self, request: &Message, mut found: Resolved) -> ResolveOutcome {
        let answer = std::mem::take(&mut found.message);
        let mut answer = recursed_answer(request, answer);
        let rule = self.ns_rpz.as_ref().and_then(|filter| {
            filter.load().rpz_ns_verdict(
                &request.questions[0].name,
                found.servers.names(),
                found.servers.addresses(),
                answer_ips(&answer.answers),
            )
        });
        let Some(rule) = rule.filter(|rule| !matches!(rule, FilterVerdict::Allow)) else {
            return ResolveOutcome::Response(answer);
        };
        // The rule holds for the filter of this moment, so the answer lives no longer.
        let ttl = match rule {
            FilterVerdict::Rewrite(_) => &self.local_ttl,
            _ => &self.block_ttl,
        };
        cap_message_ttls(&mut answer, ttl.load(Ordering::Acquire));
        ResolveOutcome::NsRule(answer, rule)
    }
}

#[cfg(test)]
#[path = "../tests/unit/backend.rs"]
mod tests;
