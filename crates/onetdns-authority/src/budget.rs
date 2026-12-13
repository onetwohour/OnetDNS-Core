//! What reading zones may take. Every source derives its limits from the two budgets here instead
//! of choosing its own.

use onetdns_proto::Record;

use crate::{Zone, ZoneStore};

/// One zone: the text or transfer it is read from, and its records as they are built.
pub const ZONE_BYTES: usize = 64 << 20;

/// One read of a source. What it reads stays within this, and so do the zones it builds.
pub(crate) const SOURCE_BYTES: usize = 512 << 20;

/// Each record of a zone being built is a `Record`.
pub const ZONE_RECORDS: usize = ZONE_BYTES / size_of::<Record>();

/// The smallest zone holds its SOA and an NS record at its apex.
pub(crate) const SOURCE_ZONES: usize = SOURCE_BYTES / cost(2);

/// Charges a zone its `Zone` and a `Record` per record, the form its records take while it is
/// built.
const fn cost(records: usize) -> usize {
    size_of::<Zone>().saturating_add(records.saturating_mul(size_of::<Record>()))
}

/// A source's zones as they are built, failing once they outgrow `SOURCE_BYTES`.
pub(crate) struct SourceZones {
    zones: Vec<Zone>,
    /// What the zones built so far leave of the budget.
    left: usize,
}

impl Default for SourceZones {
    fn default() -> Self {
        Self {
            zones: Vec::new(),
            left: SOURCE_BYTES,
        }
    }
}

impl SourceZones {
    /// Takes zones as they are built, so a source over budget stops at the first zone past it.
    pub(crate) fn collect(
        zones: impl IntoIterator<Item = Result<Zone, String>>,
    ) -> Result<ZoneStore, String> {
        let mut kept = Self::default();
        for zone in zones {
            kept.push(zone?)?;
        }
        Ok(kept.into_store())
    }

    pub(crate) fn push(&mut self, zone: Zone) -> Result<(), String> {
        self.left = self
            .left
            .checked_sub(cost(zone.record_arena.len()))
            .ok_or_else(|| {
                format!(
                    "The zones of this source exceed the size limit ({} MiB)",
                    SOURCE_BYTES >> 20
                )
            })?;
        self.zones.push(zone);
        Ok(())
    }

    pub(crate) fn into_store(self) -> ZoneStore {
        ZoneStore::from_iter(self.zones)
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
    fn a_source_takes_zones_until_they_and_their_records_fill_the_budget() {
        let (small, large) = (zone("small.test", 0), zone("large.test", 2));
        let mut zones = SourceZones {
            left: cost(small.record_arena.len()) + cost(large.record_arena.len()),
            ..SourceZones::default()
        };
        zones.push(small).unwrap();
        zones.push(large).unwrap();
        assert!(
            zones.push(zone("more.test", 0)).is_err(),
            "예산을 다 쓴 원본이 영역을 더 받았습니다"
        );
        assert_eq!(zones.into_store().len(), 2);
    }

    #[test]
    fn no_source_takes_a_zone_text_over_the_zone_budget() {
        // The first line is invalid, so a text within the budget fails there instead of being
        // parsed whole.
        let mut text = "$ORIGIN\n;".to_string();
        text.push_str(&"x".repeat(ZONE_BYTES + 1 - text.len()));
        let refusal = |text: &str| match crate::source::parse_source_zone(text, "big.test") {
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
