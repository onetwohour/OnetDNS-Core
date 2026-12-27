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
mod tests {
    use super::*;

    const APEX: &str = "@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\n";

    fn zone(origin: &str, hosts: usize) -> Zone {
        let mut text = format!("$ORIGIN {origin}.\n{APEX}");
        for host in 0..hosts {
            text.push_str(&format!("h{host} 60 A 192.0.2.1\n"));
        }
        crate::parse_zone(&text, origin).unwrap()
    }

    #[test]
    fn a_zone_is_charged_for_the_data_its_records_hold() {
        let text = |strings: usize| {
            let rdata = vec![format!("\"{}\"", "x".repeat(255)); strings].join(" ");
            crate::parse_zone(
                &format!("$ORIGIN t.test.\n{APEX}@ 60 TXT {rdata}\n"),
                "t.test",
            )
            .unwrap()
        };
        let (small, large) = (text(1), text(200));
        assert_eq!(small.record_arena.len(), large.record_arena.len());
        assert!(
            large.footprint() - small.footprint() >= 199 * 256,
            "레코드 수가 같아도 RDATA 가 큰 영역은 그만큼 더 셈해야 합니다: {} / {}",
            small.footprint(),
            large.footprint()
        );
    }

    #[test]
    fn a_source_takes_zones_until_they_and_their_records_fill_the_budget() {
        let (small, large) = (zone("small.test", 0), zone("large.test", 2));
        let mut zones = SourceZones {
            left: small.footprint() + large.footprint(),
            ..SourceZones::default()
        };
        zones.push("small", small).unwrap();
        zones.push("large", large).unwrap();
        assert!(
            zones.push("more", zone("more.test", 0)).is_err(),
            "예산을 다 쓴 원본이 영역을 더 받았습니다"
        );
        assert_eq!(zones.store().len(), 2);
    }

    #[test]
    fn a_zone_stops_at_the_size_of_a_whole_source() {
        let strings = Record::new(
            onetdns_proto::Name::root(),
            60,
            onetdns_proto::RData::Txt(vec![Vec::new(); 100]),
        );
        let mut footprint = ZoneFootprint(SOURCE_BYTES - strings.footprint());
        assert!(
            footprint.add(&strings).is_ok(),
            "원본 하나의 예산까지는 받아야 합니다"
        );
        let over = footprint.add(&strings);
        assert!(
            over.as_ref()
                .is_err_and(|error| error.contains("size limit")),
            "원본 하나보다 큰 영역을 받았습니다: {over:?}"
        );
    }

    #[test]
    fn no_source_takes_a_zone_text_over_the_zone_budget() {
        // The first line is invalid, so a text within the budget fails there instead of being
        // parsed whole.
        let mut text = "$ORIGIN\n;".to_string();
        text.push_str(&"x".repeat(ZONE_BYTES + 1 - text.len()));
        let refusal = |text: &str| match crate::source::read_source_zone(text, "big.test", None) {
            Ok(_) => panic!("값이 없는 $ORIGIN 을 받았습니다"),
            Err(error) => error,
        };
        let over = refusal(&text);
        assert!(over.contains("size limit"), "{over}");
        text.pop();
        let within = refusal(&text);
        assert!(
            !within.contains("size limit"),
            "예산 안의 텍스트를 크기로 거절했습니다: {within}"
        );
    }
}
