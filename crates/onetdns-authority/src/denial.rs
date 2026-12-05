//! NSEC and NSEC3 records in canonical order, for the denial proofs the DNSSEC layer
//! attaches.

use std::cmp::Ordering;

use onetdns_proto::{Name, Record, RecordType};

use super::Zone;

impl Zone {
    /// Tells NSEC zones from NSEC3 zones.
    pub fn has_denial_records(&self, rtype: RecordType) -> bool {
        self.denial_index
            .get(&rtype)
            .is_some_and(|records| !records.is_empty())
    }

    /// For wrapping around the chain.
    pub fn first_denial_record(&self, rtype: RecordType) -> Option<&Record> {
        self.denial_index
            .get(&rtype)?
            .first()
            .and_then(|location| self.record_at(location))
    }

    /// Binary search; the index is in canonical order.
    pub fn exact_denial_record(&self, rtype: RecordType, name: &Name) -> Option<&Record> {
        let locations = self.denial_index.get(&rtype)?;
        let index = locations
            .binary_search_by(|location| {
                self.record_at(location)
                    .map_or(Ordering::Less, |record| dnssec_name_cmp(&record.name, name))
            })
            .ok()?;
        self.record_at(&locations[index])
    }

    /// Wraps to the last record when the name sorts before the first: the chain is circular, so the
    /// zone's last record covers that gap.
    pub fn preceding_denial_record(&self, rtype: RecordType, name: &Name) -> Option<&Record> {
        let locations = self.denial_index.get(&rtype)?;
        if locations.is_empty() {
            return None;
        }
        let index = match locations.binary_search_by(|location| {
            self.record_at(location)
                .map_or(Ordering::Less, |record| dnssec_name_cmp(&record.name, name))
        }) {
            Ok(index) | Err(index) => index.checked_sub(1).unwrap_or(locations.len() - 1),
        };
        self.record_at(&locations[index])
    }
}

/// Canonical name order, comparing labels from the right. This order puts siblings under one parent
/// next to each other, which both the denial chain and owner grouping rely on.
pub(super) fn dnssec_name_cmp(left: &Name, right: &Name) -> Ordering {
    for (left_label, right_label) in left.labels().iter().rev().zip(right.labels().iter().rev()) {
        let order = left_label
            .iter()
            .map(u8::to_ascii_lowercase)
            .cmp(right_label.iter().map(u8::to_ascii_lowercase));
        if order != Ordering::Equal {
            return order;
        }
    }
    left.num_labels().cmp(&right.num_labels())
}
