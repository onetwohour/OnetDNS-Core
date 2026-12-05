//! The set of zones, and which one answers a name.

use std::collections::{HashMap, HashSet};

use onetdns_proto::{Name, RecordType};

use super::layout::parent_canonical_key;
use super::query::Response;
use super::Zone;

/// Finds the zone with the longest matching suffix.
#[derive(Default)]
pub struct ZoneStore {
    zones: Vec<Zone>,
    index: HashMap<Vec<u8>, usize>,
}

impl ZoneStore {
    pub fn new() -> Self {
        ZoneStore {
            zones: Vec::new(),
            index: HashMap::new(),
        }
    }

    /// Replaces a zone with the same origin.
    pub fn add(&mut self, zone: Zone) {
        let key = zone.origin.canonical_key();
        if let Some(index) = self.index.get(&key).copied() {
            self.zones[index] = zone;
        } else {
            self.index.insert(key, self.zones.len());
            self.zones.push(zone);
        }
    }

    /// A copy without the zones at `remove`, with `add` in place of any zone of the same origin.
    /// Clones share their records, so this costs one key per zone.
    pub fn with_changes(&self, remove: &[Name], add: Vec<Zone>) -> ZoneStore {
        let replaced: HashSet<Vec<u8>> = remove
            .iter()
            .map(Name::canonical_key)
            .chain(add.iter().map(|zone| zone.origin.canonical_key()))
            .collect();
        let capacity = self.zones.len() + add.len();
        let mut next = ZoneStore {
            zones: Vec::with_capacity(capacity),
            index: HashMap::with_capacity(capacity),
        };
        for zone in &self.zones {
            let key = zone.origin.canonical_key();
            if !replaced.contains(&key) {
                next.index.insert(key, next.zones.len());
                next.zones.push(zone.clone());
            }
        }
        for zone in add {
            next.add(zone);
        }
        next
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    pub fn zones(&self) -> &[Zone] {
        &self.zones
    }

    /// For paths that name the apex, such as transfer requests.
    pub fn zone_exact(&self, origin: &Name) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        self.zone_exact_key(origin.canonical_key_into(&mut storage)?)
    }

    /// `zone_exact` by `Name::canonical_key`.
    pub fn zone_exact_key(&self, key: &[u8]) -> Option<&Zone> {
        self.index.get(key).and_then(|index| self.zones.get(*index))
    }

    /// Deepest zone containing the name.
    pub fn zone_for(&self, qname: &Name) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        self.zone_for_key(qname.canonical_key_into(&mut storage)?)
    }

    /// Longest suffix wins; picking a shorter one would let the parent answer names of a child
    /// zone.
    pub(super) fn zone_for_key(&self, mut key: &[u8]) -> Option<&Zone> {
        loop {
            if let Some(index) = self.index.get(key) {
                return self.zones.get(*index);
            }
            key = parent_canonical_key(key)?;
        }
    }

    pub fn query(&self, qname: &Name, qtype: RecordType) -> Option<Response> {
        self.zone_for(qname).map(|z| z.query(qname, qtype))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use onetdns_proto::RData;

    use crate::parse::parse_zone;
    use crate::testing::{n, zone};

    #[test]
    fn store_matches_most_specific_zone() {
        let mut store = ZoneStore::new();
        store.add(zone());
        store.add(
            parse_zone(
                "$ORIGIN sub.example.com.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n",
                "sub.example.com",
            )
            .unwrap(),
        );
        assert!(store.zone_for(&n("www.example.com")).is_some());
        assert!(store
            .zone_for(&n("host.deep.sub.example.com"))
            .unwrap()
            .origin()
            .eq_ignore_case(&n("sub.example.com")));
        assert!(store.zone_for(&n("other.test")).is_none());
        assert!(store.query(&n("www.example.com"), RecordType::A).is_some());
        assert!(store
            .zone_exact(&n("SUB.Example.COM"))
            .unwrap()
            .origin()
            .eq_ignore_case(&n("sub.example.com")));
        assert!(store.zone_exact(&n("host.sub.example.com")).is_none());
        assert_eq!(store.index.len(), store.zones.len());
    }

    #[test]
    fn store_replaces_duplicate_zone_origin() {
        let make = |address: &str| {
            parse_zone(
                &format!(
                    "$ORIGIN duplicate.test.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\nwww 60 IN A {address}\n"
                ),
                "duplicate.test",
            )
            .unwrap()
        };
        let mut store = ZoneStore::new();
        store.add(make("192.0.2.2"));
        store.add(make("192.0.2.3"));
        assert_eq!(store.zones().len(), 1);
        let response = store
            .query(&n("www.duplicate.test"), RecordType::A)
            .unwrap();
        assert!(matches!(
            response.answers[0].rdata,
            RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 3)
        ));
    }

    #[test]
    fn store_changes_keep_order_and_replace_by_origin() {
        let make = |origin: &str, serial: u32| {
            parse_zone(
                &format!(
                    "$ORIGIN {origin}.\n@ 60 IN SOA ns hostmaster {serial} 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n"
                ),
                origin,
            )
            .unwrap()
        };
        let mut store = ZoneStore::new();
        for origin in ["a.test", "b.test", "c.test", "d.test"] {
            store.add(make(origin, 1));
        }
        let next = store.with_changes(
            &[n("B.test"), n("absent.test")],
            vec![make("C.TEST", 2), make("e.test", 1)],
        );
        let listed: Vec<(String, u32)> = next
            .zones()
            .iter()
            .map(|zone| (zone.origin().to_ascii_lower(), zone.soa().serial))
            .collect();
        assert_eq!(
            listed,
            [("a.test", 1), ("d.test", 1), ("c.test", 2), ("e.test", 1)]
                .map(|(origin, serial)| (origin.to_string(), serial))
        );
        assert_eq!(next.index.len(), next.zones.len());
        assert!(next.zone_exact(&n("b.test")).is_none());
        assert_eq!(next.zone_exact(&n("c.test")).unwrap().soa().serial, 2);
        assert!(
            next.zone_exact(&n("a.test"))
                .unwrap()
                .same_build(store.zone_exact(&n("a.test")).unwrap()),
            "바뀌지 않은 영역이 다시 만들어졌다"
        );
        assert_eq!(store.zones().len(), 4, "원래 저장소가 바뀌었다");
    }
}
