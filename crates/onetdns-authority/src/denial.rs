//! NSEC and NSEC3 records in canonical order, for the denial proofs the DNSSEC layer
//! attaches.

use onetdns_proto::{Name, Record, RecordType};

use super::Zone;

impl Zone {
    fn denials(&self, rtype: RecordType) -> &[u32] {
        match rtype {
            RecordType::NSEC => &self.nsec,
            RecordType::NSEC3 => &self.nsec3,
            _ => &[],
        }
    }

    fn denial(&self, at: u32) -> &Record {
        &self.others[at as usize]
    }

    fn search(&self, denials: &[u32], name: &Name) -> Result<usize, usize> {
        denials.binary_search_by(|&at| self.denial(at).name.canonical_cmp(name))
    }

    /// Tells NSEC zones from NSEC3 zones.
    pub fn has_denial_records(&self, rtype: RecordType) -> bool {
        !self.denials(rtype).is_empty()
    }

    /// For wrapping around the chain.
    pub fn first_denial_record(&self, rtype: RecordType) -> Option<&Record> {
        self.denials(rtype).first().map(|&at| self.denial(at))
    }

    pub fn exact_denial_record(&self, rtype: RecordType, name: &Name) -> Option<&Record> {
        let denials = self.denials(rtype);
        let index = self.search(denials, name).ok()?;
        Some(self.denial(denials[index]))
    }

    /// Wraps to the last record when the name sorts before the first: the chain is circular, so the
    /// zone's last record covers that gap.
    pub fn preceding_denial_record(&self, rtype: RecordType, name: &Name) -> Option<&Record> {
        let denials = self.denials(rtype);
        let (Ok(index) | Err(index)) = self.search(denials, name);
        let at = index
            .checked_sub(1)
            .map_or(denials.last(), |before| denials.get(before))?;
        Some(self.denial(*at))
    }
}

#[cfg(test)]
#[path = "../tests/unit/denial.rs"]
mod tests;
