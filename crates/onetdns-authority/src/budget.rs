//! What reading zones may take. Every source derives its limits from the two budgets here instead
//! of choosing its own.

use std::borrow::Borrow;
use std::collections::BTreeMap;

use onetdns_proto::Record;

use crate::{Zone, ZoneStore};

/// One zone: the text or transfer it is read from, and its records as they are built.
pub const ZONE_BYTES: usize = 64 << 20;

/// One source: what one read of it holds, and the zones it gives, whether built from that read or,
/// for a catalog, transferred one by one.
pub const SOURCE_BYTES: usize = 512 << 20;

/// Each record of a zone being built is a `Record`.
pub const ZONE_RECORDS: usize = ZONE_BYTES / size_of::<Record>();

/// The smallest zone holds its SOA and an NS record at its apex, so its `Zone::footprint` is at
/// least a `Zone` and two `Record`s.
pub(crate) const SOURCE_ZONES: usize = SOURCE_BYTES / (size_of::<Zone>() + 2 * size_of::<Record>());

/// One zone's `Zone::footprint` as its records are read, failing once it passes `SOURCE_BYTES`: no
/// zone is larger than the source it comes from. Counted as records arrive, so input that expands
/// in memory, such as TXT records of empty strings, stops at the budget instead of after it.
pub struct ZoneFootprint(usize);

impl Default for ZoneFootprint {
    fn default() -> Self {
        Self(size_of::<Zone>())
    }
}

impl ZoneFootprint {
    pub fn add(&mut self, record: &Record) -> Result<(), String> {
        self.0 += record.footprint();
        if self.0 > SOURCE_BYTES {
            return Err(format!(
                "The zone exceeds the size limit ({} MiB)",
                SOURCE_BYTES >> 20
            ));
        }
        Ok(())
    }

    pub(crate) fn of(records: &[Record]) -> Result<usize, String> {
        let mut footprint = Self::default();
        for record in records {
            footprint.add(record)?;
        }
        Ok(footprint.0)
    }
}

/// A source's zones, each under the key the source keeps it by. Takes them as they are built, so a
/// source whose zones' `Zone::footprint` outgrow `SOURCE_BYTES` fails at the first one past it.
pub(crate) struct SourceZones<K> {
    zones: BTreeMap<K, Zone>,
    /// What the zones taken so far leave of the budget.
    left: usize,
}

impl<K: Ord> Default for SourceZones<K> {
    fn default() -> Self {
        Self {
            zones: BTreeMap::new(),
            left: SOURCE_BYTES,
        }
    }
}

impl<K: Ord> SourceZones<K> {
    pub(crate) fn push(&mut self, key: K, zone: Zone) -> Result<(), String> {
        self.left = self.left.checked_sub(zone.footprint()).ok_or_else(|| {
            format!(
                "The zones of this source exceed the size limit ({} MiB)",
                SOURCE_BYTES >> 20
            )
        })?;
        self.zones.insert(key, zone);
        Ok(())
    }

    pub(crate) fn len(&self) -> usize {
        self.zones.len()
    }

    pub(crate) fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&Zone>
    where
        K: Borrow<Q>,
    {
        self.zones.get(key)
    }

    /// Whether both hold the same builds under the same keys.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.zones.len() == other.zones.len()
            && self
                .zones
                .iter()
                .zip(&other.zones)
                .all(|((key, zone), (other_key, other))| key == other_key && zone.same_build(other))
    }

    /// Of two zones with one origin, the one under the later key.
    pub(crate) fn store(&self) -> ZoneStore {
        self.zones.values().cloned().collect()
    }
}

#[cfg(test)]
#[path = "../tests/unit/budget.rs"]
mod tests;
