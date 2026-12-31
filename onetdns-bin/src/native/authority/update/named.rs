use std::collections::{BTreeMap, HashMap};

use onetdns_authority::budget::Records;
use onetdns_authority::Zone;
use onetdns_proto::{Name, RData, Record, RecordType};

pub(super) struct NamedRecords<'z> {
    zone: &'z Zone,
    left_out: fn(RecordType) -> bool,
    owners: HashMap<Vec<u8>, Owner>,
}

/// By type, then canonical RDATA, as RFC 2136 compares records.
#[derive(Clone, Default)]
pub(super) struct Owner(BTreeMap<u16, BTreeMap<Vec<u8>, Record>>);

pub(super) struct Draft<'n, 'z> {
    named: &'n mut NamedRecords<'z>,
    owners: HashMap<Vec<u8>, Owner>,
}

impl<'z> NamedRecords<'z> {
    pub(super) fn of(zone: &'z Zone, left_out: fn(RecordType) -> bool) -> Self {
        Self {
            zone,
            left_out,
            owners: HashMap::new(),
        }
    }

    pub(super) fn at(&mut self, name: &Name) -> &Owner {
        self.owners.entry(name.canonical_key()).or_insert_with(|| {
            let mut owner = Owner::default();
            let records = self.zone.records_at(name);
            let kept = records.filter(|record| !(self.left_out)(record.rtype));
            kept.for_each(|record| owner.add(record));
            owner
        })
    }

    pub(super) fn draft(&mut self) -> Draft<'_, 'z> {
        Draft {
            named: self,
            owners: HashMap::new(),
        }
    }

    pub(super) fn into_records(self) -> Result<Records, String> {
        let Self {
            zone,
            left_out,
            owners,
        } = self;
        let mut records = Records::default();
        let named: usize = owners.values().map(|owner| owner.records().count()).sum();
        records.reserve(zone.count_except(left_out) + named)?;
        records.extend(zone.records_except(|owner| owners.contains_key(owner), left_out))?;
        for owner in owners.into_values() {
            records.extend(owner.into_records())?;
        }
        Ok(records)
    }
}

impl Draft<'_, '_> {
    pub(super) fn owner(&mut self, name: &Name) -> &mut Owner {
        let named = &mut *self.named;
        self.owners
            .entry(name.canonical_key())
            .or_insert_with(|| named.at(name).clone())
    }

    pub(super) fn changes_something(&mut self) -> bool {
        self.owners.values_mut().for_each(Owner::give_one_ttl);
        let before = &self.named.owners;
        let mut owners = self.owners.iter();
        owners.any(|(name, owner)| !owner.entries().eq(before[name].entries()))
    }

    pub(super) fn accept(self) {
        self.named.owners.extend(self.owners);
    }
}

impl Owner {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn records(&self) -> impl Iterator<Item = &Record> {
        self.0.values().flat_map(BTreeMap::values)
    }

    fn into_records(self) -> impl Iterator<Item = Record> {
        self.0.into_values().flat_map(BTreeMap::into_values)
    }

    /// As the zone build does for each set (RFC 2181).
    fn give_one_ttl(&mut self) {
        let mut records: Vec<Record> = std::mem::take(self).into_records().collect();
        onetdns_proto::normalize_ttls(&mut records);
        records.into_iter().for_each(|record| self.add(record));
    }

    fn entries(&self) -> impl Iterator<Item = (u16, &[u8], u32)> {
        self.0.iter().flat_map(|(&rtype, set)| {
            set.iter()
                .map(move |(rdata, record)| (rtype, &rdata[..], record.ttl))
        })
    }

    pub(super) fn has(&self, rtype: RecordType) -> bool {
        self.0.contains_key(&rtype.0)
    }

    pub(super) fn has_other_than(&self, rtype: RecordType) -> bool {
        self.0.len() > usize::from(self.has(rtype))
    }

    pub(super) fn has_other_record(&self, record: &Record) -> bool {
        self.0
            .get(&record.rtype.0)
            .is_some_and(|set| set.len() > usize::from(set.contains_key(&record.rdata.canonical())))
    }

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

    pub(super) fn add(&mut self, record: Record) {
        let set = self.0.entry(record.rtype.0).or_default();
        set.insert(record.rdata.canonical(), record);
    }

    pub(super) fn remove(&mut self, record: &Record) {
        if let Some(set) = self.0.get_mut(&record.rtype.0) {
            set.remove(&record.rdata.canonical());
            if set.is_empty() {
                self.0.remove(&record.rtype.0);
            }
        }
    }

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
