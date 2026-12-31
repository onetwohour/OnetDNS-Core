use std::sync::Arc;

use onetdns_proto::{Message, Name, RecordType};

pub const LOCAL_ONLY_DOMAIN_NEEDED: u8 = 1;
pub const LOCAL_ONLY_BOGUS_PRIV: u8 = 2;
pub const LOCAL_ONLY_EMPTY_ZONES: u8 = 4;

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

/// Innermost, or it would hide a configured home.arpa or private reverse zone.
pub struct LocalOnlyLayer {
    names: Arc<LocalOnlyNames>,
    block_ttl: Arc<std::sync::atomic::AtomicU32>,
}

impl LocalOnlyLayer {
    pub fn new(names: Arc<LocalOnlyNames>, block_ttl: Arc<std::sync::atomic::AtomicU32>) -> Self {
        LocalOnlyLayer { names, block_ttl }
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

    pub(crate) fn answer(&self, req: &Message) -> Option<Message> {
        let q = req.questions.first()?;
        if !self.blocked(&q.name, q.qtype) {
            return None;
        }
        let ttl = self.block_ttl.load(std::sync::atomic::Ordering::Acquire);
        let response = crate::native::local_only_negative_response(req, &q.name, ttl);
        Some(response)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/local_only.rs"]
mod tests;
