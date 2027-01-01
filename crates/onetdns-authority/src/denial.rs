use std::sync::Arc;

use onetdns_core::base32hex_digits;
use onetdns_dnssec::nsec3_hash_wire;
use onetdns_proto::alias::MAX_ALIASES;
use onetdns_proto::canonical::same_owner;
use onetdns_proto::labels::canonical_order;
use onetdns_proto::{RData, Record, RecordType};

use super::layout::{full_rrset, shared, NameIndex, Node, Place, WILDCARD_LABEL};
use super::Zone;

const NSEC3_LABEL: usize = 32;

#[derive(Clone)]
pub(super) struct Denial {
    owners: Arc<[Place]>,
    nsec3_salt: Option<Arc<[u8]>>,
}

impl Denial {
    pub(super) fn of(records: &[Record], names: &NameIndex) -> Self {
        let nsec3_salt = nsec3_salt_of(records);
        let owners = || {
            let links = |record: &Record| match (&record.rdata, &nsec3_salt) {
                (_, None) => record.rtype == RecordType::NSEC,
                (RData::Unknown(50, raw), Some(salt)) => nsec3_parts(raw).1 == &salt[..],
                _ => false,
            };
            names
                .owners(records)
                .filter(move |(_, _, owned)| owned.iter().any(links))
                .map(|(place, _, _)| place)
        };
        Self {
            owners: shared(Place::default(), owners().count(), owners()),
            nsec3_salt,
        }
    }

    pub(super) fn bytes(&self) -> usize {
        size_of_val(&*self.owners) + self.nsec3_salt.as_ref().map_or(0, |salt| salt.len())
    }

    pub(super) fn rtype(&self) -> RecordType {
        match self.nsec3_salt {
            Some(_) => RecordType::NSEC3,
            None => RecordType::NSEC,
        }
    }
}

/// RFC 5155: an NSEC3 chain is complete once NSEC3PARAM names it.
fn nsec3_salt_of(records: &[Record]) -> Option<Arc<[u8]>> {
    let apex = records.chunk_by(same_owner).next()?;
    let mut chains = full_rrset(apex, RecordType::NSEC3PARAM).iter();
    chains.find_map(|record| {
        let RData::Unknown(_, raw) = &record.rdata else {
            return None;
        };
        let (parameters, salt) = nsec3_parts(raw);
        (parameters == [1, 0, 0, 0]).then(|| salt.into())
    })
}

fn nsec3_parts(raw: &[u8]) -> ([u8; 4], &[u8]) {
    let parts = raw.split_first_chunk().and_then(|(head, rest)| {
        let (&len, rest) = rest.split_first()?;
        Some((*head, rest.get(..usize::from(len))?))
    });
    parts.unwrap_or_default()
}

/// One for each alias followed and three for the name they end at.
const MAX_PROOF: usize = MAX_ALIASES + 3;

#[derive(Default)]
pub(super) struct Proof {
    owners: [Place; MAX_PROOF],
    len: usize,
}

impl Proof {
    fn add(&mut self, owner: Option<Place>) {
        let Some(owner) = owner else {
            return;
        };
        if !self.owners().contains(&owner) {
            self.owners[self.len] = owner;
            self.len += 1;
        }
    }

    pub(super) fn owners(&self) -> &[Place] {
        &self.owners[..self.len]
    }
}

impl Zone {
    pub(super) fn prove_expanded(&self, key: &[u8], at: usize, proof: &mut Proof) {
        let from = match self.denial.nsec3_salt {
            Some(_) => next_closer(key, at),
            None => 0,
        };
        proof.add(self.covering(&[], &key[from..]));
    }

    pub(super) fn prove_no_name(&self, key: &[u8], at: usize, proof: &mut Proof) {
        let at = self.prove_encloser(key, at, proof);
        proof.add(self.covering(&WILDCARD_LABEL, &key[at..]));
    }

    pub(super) fn prove_no_type(&self, key: &[u8], at: usize, node: &Node, proof: &mut Proof) {
        let label: &[u8] = if at == 0 { &[] } else { &WILDCARD_LABEL };
        let own = match &self.denial.nsec3_salt {
            Some(salt) => self.matching(label, &key[at..], salt),
            None if node.has(RecordType::NSEC) => Some(node.place),
            // RFC 4035: the record that covers a name without records ends below it.
            None => self.covering(label, &key[at..]),
        };
        proof.add(own);
        if at != 0 || own.is_none() {
            self.prove_encloser(key, at, proof);
        }
    }

    /// With opt-out, the nearest name that has an NSEC3 can be higher than `at`.
    fn prove_encloser(&self, key: &[u8], mut at: usize, proof: &mut Proof) -> usize {
        let mut from = 0;
        if let Some(salt) = &self.denial.nsec3_salt {
            let apex = key.len() - self.names.apex().len();
            from = next_closer(key, at);
            loop {
                let encloser = self.matching(&[], &key[at..], salt);
                proof.add(encloser);
                if encloser.is_some() || at >= apex {
                    break;
                }
                from = at;
                at += usize::from(key[at]) + 1;
            }
        }
        proof.add(self.covering(&[], &key[from..]));
        at
    }

    fn matching(&self, label: &[u8], name: &[u8], salt: &[u8]) -> Option<Place> {
        let apex = self.names.apex();
        let mut storage = [0; 255];
        let key = storage.get_mut(..1 + NSEC3_LABEL + apex.len())?;
        key[0] = NSEC3_LABEL as u8;
        key[1..=NSEC3_LABEL].copy_from_slice(&hashed(label, name, salt));
        key[1 + NSEC3_LABEL..].copy_from_slice(apex);
        let node = self.node(key)?;
        node.has(RecordType::NSEC3).then_some(node.place)
    }

    /// The chain is circular: the last owner covers names before the first.
    fn covering(&self, label: &[u8], name: &[u8]) -> Option<Place> {
        let owners = &self.denial.owners;
        let after = if let Some(salt) = &self.denial.nsec3_salt {
            let hash = hashed(label, name, salt);
            owners.partition_point(|&owner| self.names.key(owner)[1..=NSEC3_LABEL] <= hash[..])
        } else {
            let mut storage = [0; 255];
            let key = storage.get_mut(..label.len() + name.len())?;
            key[..label.len()].copy_from_slice(label);
            key[label.len()..].copy_from_slice(name);
            owners.partition_point(|&owner| canonical_order(self.names.key(owner), key).is_le())
        };
        after
            .checked_sub(1)
            .map_or(owners.last(), |at| owners.get(at))
            .copied()
    }
}

fn next_closer(key: &[u8], at: usize) -> usize {
    let (mut closer, mut next) = (0, 0);
    while next < at {
        closer = next;
        next += usize::from(key[next]) + 1;
    }
    closer
}

fn hashed(label: &[u8], name: &[u8], salt: &[u8]) -> [u8; NSEC3_LABEL] {
    let mut digits = [0; NSEC3_LABEL];
    let hash = nsec3_hash_wire(label, name, salt, 0);
    for (digit, value) in digits.iter_mut().zip(base32hex_digits(&hash)) {
        *digit = value;
    }
    digits
}

#[cfg(test)]
#[path = "../tests/unit/denial.rs"]
mod tests;
