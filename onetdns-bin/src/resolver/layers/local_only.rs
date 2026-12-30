//! Keeps domain_needed, bogus_priv, and empty_zones names from reaching upstreams.

use std::sync::Arc;

use onetdns_proto::{Message, Name, RecordType};

use super::outcome_to_option;
use crate::native::{ResolveOutcome, Resolver};

pub const LOCAL_ONLY_DOMAIN_NEEDED: u8 = 1;
pub const LOCAL_ONLY_BOGUS_PRIV: u8 = 2;
pub const LOCAL_ONLY_EMPTY_ZONES: u8 = 4;

/// The enabled categories. They change on reload, so layers read them here instead of copying; bits
/// let one load read all three.
pub struct LocalOnlyNames {
    bits: std::sync::atomic::AtomicU8,
}

impl LocalOnlyNames {
    pub fn new(domain_needed: bool, bogus_priv: bool, empty_zones: bool) -> Self {
        let value = Self {
            bits: std::sync::atomic::AtomicU8::new(0),
        };
        value.set(domain_needed, bogus_priv, empty_zones);
        value
    }

    pub fn set(&self, domain_needed: bool, bogus_priv: bool, empty_zones: bool) {
        let mut bits = 0u8;
        if domain_needed {
            bits |= LOCAL_ONLY_DOMAIN_NEEDED;
        }
        if bogus_priv {
            bits |= LOCAL_ONLY_BOGUS_PRIV;
        }
        if empty_zones {
            bits |= LOCAL_ONLY_EMPTY_ZONES;
        }
        self.bits.store(bits, std::sync::atomic::Ordering::Relaxed);
    }

    fn bits(&self) -> u8 {
        self.bits.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Answers NXDOMAIN for these names right before the upstream query. It sits inside local zones,
/// DHCP leases, stub delegations, and local addresses so they answer first; placed outside them, it
/// would hide a configured home.arpa or private reverse zone behind NXDOMAIN.
pub struct LocalOnlyLayer {
    inner: Arc<dyn Resolver>,
    names: Arc<LocalOnlyNames>,
    block_ttl: Arc<std::sync::atomic::AtomicU32>,
}

impl LocalOnlyLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        names: Arc<LocalOnlyNames>,
        block_ttl: Arc<std::sync::atomic::AtomicU32>,
    ) -> Self {
        LocalOnlyLayer {
            inner,
            names,
            block_ttl,
        }
    }

    fn blocked(&self, name: &Name, qtype: RecordType) -> bool {
        let bits = self.names.bits();
        if bits == 0 {
            return false;
        }
        (bits & LOCAL_ONLY_DOMAIN_NEEDED != 0 && crate::native::is_single_label(name))
            || (bits & LOCAL_ONLY_BOGUS_PRIV != 0
                && qtype == RecordType::PTR
                && crate::native::is_private_reverse(name))
            || (bits & LOCAL_ONLY_EMPTY_ZONES != 0 && crate::native::is_empty_zone(name))
    }
}

impl Resolver for LocalOnlyLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if let Some(q) = req.questions.first() {
            if self.blocked(&q.name, q.qtype) {
                let ttl = self.block_ttl.load(std::sync::atomic::Ordering::Acquire);
                return ResolveOutcome::Response(crate::native::local_only_negative_response(
                    req, &q.name, ttl,
                ));
            }
        }
        self.inner.resolve_outcome(req)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/local_only.rs"]
mod tests;
