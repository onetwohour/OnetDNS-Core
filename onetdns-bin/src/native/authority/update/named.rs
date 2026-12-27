//! The zone's records at the names one update names, so each prerequisite and change looks only at
//! the records of its own name instead of scanning the zone.

use std::collections::{BTreeMap, HashMap};

use onetdns_proto::name::MAX_NAME_LEN;
use onetdns_proto::{Name, RData, Record, RecordType};

pub(super) struct NamedRecords {
    /// Records at names the update does not name. Nothing changes them.
    rest: Vec<Record>,
    owners: HashMap<Vec<u8>, Owner>,
}

/// One name's records by type, then by canonical RDATA (`RData::canonical`), so two records share
/// an entry exactly when RFC 2136 compares them equal. A type with no records has no entry.
#[derive(Clone, Default)]
pub(super) struct Owner(BTreeMap<u16, BTreeMap<Vec<u8>, Record>>);

impl NamedRecords {
    /// Sorts `records` by whether `names` hold their owner. Later lookups must use one of `names`.
    pub(super) fn split<'a>(
        records: Vec<Record>,
        names: impl IntoIterator<Item = &'a Name>,
    ) -> Self {
        let mut owners: HashMap<Vec<u8>, Owner> = names
            .into_iter()
            .map(|name| (name.canonical_key(), Owner::default()))
            .collect();
        let mut rest = Vec::with_capacity(records.len());
        let mut key = [0; MAX_NAME_LEN];
        for record in records {
            match record
                .name
                .canonical_key_into(&mut key)
                .and_then(|key| owners.get_mut(key))
            {
                Some(owner) => owner.add(&record),
                None => rest.push(record),
            }
        }
        Self { rest, owners }
    }

    /// `name` given as its canonical key.
    pub(super) fn get(&self, name: &[u8]) -> Option<&Owner> {
        self.owners.get(name)
    }

    pub(super) fn owner(&mut self, name: &Name) -> &mut Owner {
        self.owners.entry(name.canonical_key()).or_default()
    }

    /// Drops the records of the types `drop` picks from the named owners.
    pub(super) fn drop_types(&mut self, drop: impl Fn(RecordType) -> bool) {
        for owner in self.owners.values_mut() {
            owner.0.retain(|&rtype, _| !drop(RecordType(rtype)));
        }
    }

    /// Runs `change`, and tells whether it changed what the named owners serve. Only named owners
    /// can change.
    pub(super) fn changed_by(&mut self, change: impl FnOnce(&mut Self)) -> bool {
        let before = self.owners.clone();
        change(self);
        // Owners are only ever added, so every name `before` holds is still here.
        self.owners.iter().any(|(name, owner)| {
            before
                .get(name)
                .map_or(!owner.is_empty(), |old| old.served() != owner.served())
        })
    }

    pub(super) fn into_records(self) -> Vec<Record> {
        let mut records = self.rest;
        for owner in self.owners.into_values() {
            records.extend(owner.0.into_values().flat_map(BTreeMap::into_values));
        }
        records
    }
}

impl Owner {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The records as the zone serves them: in canonical form, each with the TTL the zone build
    /// gives its set (RFC 2181).
    fn served(&self) -> Vec<(Vec<u8>, u32)> {
        let mut records: Vec<Record> = self
            .0
            .values()
            .flat_map(BTreeMap::values)
            .cloned()
            .collect();
        onetdns_proto::normalize_ttls(&mut records);
        records
            .iter()
            .map(|record| (record.canonical_key(), record.ttl))
            .collect()
    }

    pub(super) fn has(&self, rtype: RecordType) -> bool {
        self.0.contains_key(&rtype.0)
    }

    pub(super) fn has_other_than(&self, rtype: RecordType) -> bool {
        self.0.len() > usize::from(self.has(rtype))
    }

    /// Whether the name holds a record of `record`'s type other than `record`.
    pub(super) fn has_other_record(&self, record: &Record) -> bool {
        self.0
            .get(&record.rtype.0)
            .is_some_and(|set| set.len() > usize::from(set.contains_key(&record.rdata.canonical())))
    }

    /// The canonical RDATA of the `rtype` records, in order and each once.
    pub(super) fn rdata(&self, rtype: RecordType) -> impl Iterator<Item = &[u8]> {
        self.0
            .get(&rtype.0)
            .into_iter()
            .flat_map(|set| set.keys().map(Vec::as_slice))
    }

    pub(super) fn soa_serial(&self) -> Option<u32> {
        self.0
            .get(&RecordType::SOA.0)?
            .values()
            .find_map(|record| match &record.rdata {
                RData::Soa(soa) => Some(soa.serial),
                _ => None,
            })
    }

    /// Adds `record`, replacing the record it equals.
    pub(super) fn add(&mut self, record: &Record) {
        self.0
            .entry(record.rtype.0)
            .or_default()
            .insert(record.rdata.canonical(), record.clone());
    }

    pub(super) fn remove(&mut self, record: &Record) {
        if let Some(set) = self.0.get_mut(&record.rtype.0) {
            set.remove(&record.rdata.canonical());
            if set.is_empty() {
                self.0.remove(&record.rtype.0);
            }
        }
    }

    /// Removes the `rtype` records `matches` picks.
    pub(super) fn remove_matching(&mut self, rtype: RecordType, matches: impl Fn(&Record) -> bool) {
        if let Some(set) = self.0.get_mut(&rtype.0) {
            set.retain(|_, record| !matches(record));
            if set.is_empty() {
                self.0.remove(&rtype.0);
            }
        }
    }

    pub(super) fn remove_type(&mut self, rtype: RecordType) {
        self.0.remove(&rtype.0);
    }

    pub(super) fn retain_types(&mut self, keep: impl Fn(RecordType) -> bool) {
        self.0.retain(|&rtype, _| keep(RecordType(rtype)));
    }
}
