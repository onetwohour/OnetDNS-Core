use std::sync::{Arc, LazyLock};

use onetdns_proto::suffix_map::SuffixMap;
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
        if bits & LOCAL_ONLY_DOMAIN_NEEDED != 0 && name.num_labels() == 1 {
            return true;
        }
        ZONES
            .longest(name.as_uncompressed_wire())
            .is_some_and(|zone| {
                bits & LOCAL_ONLY_EMPTY_ZONES != 0
                    || bits & LOCAL_ONLY_BOGUS_PRIV != 0
                        && qtype == RecordType::PTR
                        && *zone == Zone::Private
                        && !is_below_an_address(name)
            })
    }

    pub(crate) fn answer(&self, req: &Message) -> Option<Message> {
        let q = req.questions.first()?;
        if !self.blocked(&q.name, q.qtype) {
            return None;
        }
        let ttl = self.block_ttl.load(std::sync::atomic::Ordering::Acquire);
        let response = crate::answer::local_only_negative_response(req, &q.name, ttl);
        Some(response)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Zone {
    Private,
    Empty,
}

/// The zones of RFC 6303, RFC 7534, RFC 7793 and RFC 8375.
static ZONES: LazyLock<SuffixMap<Zone>> = LazyLock::new(|| {
    let private = ["10", "127", "254.169", "168.192"].map(str::to_string);
    let private = private.into_iter();
    let private = private.chain((16..=31).map(|octet| format!("{octet}.172")));
    let private = private.map(|octets| format!("{octets}.in-addr.arpa"));
    let local = ["c.f", "d.f", "8.e.f", "9.e.f", "a.e.f", "b.e.f"];
    let private = private.chain(local.map(|digits| format!("{digits}.ip6.arpa")));
    let shared = (64..=127).map(|octet| format!("{octet}.100.in-addr.arpa"));
    let empty = [
        "home.arpa",
        "empty.as112.arpa",
        "0.in-addr.arpa",
        "255.in-addr.arpa",
        "2.0.192.in-addr.arpa",
        "100.51.198.in-addr.arpa",
        "113.0.203.in-addr.arpa",
        "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "8.b.d.0.1.0.0.2.ip6.arpa",
    ];
    let empty = empty.map(str::to_string).into_iter().chain(shared);
    let zones = private.map(|name| (name, Zone::Private));
    let zones = zones.chain(empty.map(|name| (name, Zone::Empty)));
    let key = |name: String| Name::from_str(&name).expect("a valid name").canonical_key();
    let zones = zones.map(|(name, zone)| (key(name), zone)).collect();
    SuffixMap::new(zones).expect("few names, each listed once")
});

/// DNS-SD asks names below an IPv4 address, which the router upstream may know.
fn is_below_an_address(name: &Name) -> bool {
    let is_octet = |label: &[u8]| {
        let digits = std::str::from_utf8(label).ok();
        digits.is_some_and(|digits| digits.parse::<u8>().is_ok())
    };
    let mut labels = name.labels().rev().skip(1);
    let family = labels.next();
    family.is_some_and(|family| family.eq_ignore_ascii_case(b"in-addr")) && !labels.all(is_octet)
}

#[cfg(test)]
#[path = "../../tests/unit/layers/local_only.rs"]
mod tests;
