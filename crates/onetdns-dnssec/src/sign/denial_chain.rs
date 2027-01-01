use onetdns_proto::labels::{parent_canonical_key, shared_suffix_len, MAX_NAME_LEN};
use onetdns_proto::{Name, RData, Record};

use crate::nsec3::{nsec3_hash_wire, Nsec3Hash};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Nsec3Params {
    pub iterations: u16,
    pub salt: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DenialMode {
    #[default]
    Nsec,
    Nsec3(Nsec3Params),
}

impl Nsec3Params {
    fn rdata(&self) -> Vec<u8> {
        let mut rdata = vec![1, 0];
        rdata.extend_from_slice(&self.iterations.to_be_bytes());
        rdata.push(self.salt.len() as u8);
        rdata.extend_from_slice(&self.salt);
        rdata
    }

    pub(super) fn record(&self, apex: &Name, ttl: u32) -> Record {
        Record::new(apex.clone(), ttl, RData::Unknown(51, self.rdata()))
    }
}

pub(super) fn nsec_record(owner: &Name, next: &Name, types: &[u16], ttl: u32) -> Record {
    let mut rdata = Vec::with_capacity(MAX_NAME_LEN);
    next.push_canonical_key(&mut rdata);
    push_type_bitmap(types, &mut rdata);
    rdata.shrink_to_fit();
    Record::new(owner.clone(), ttl, RData::Unknown(47, rdata))
}

pub(super) struct Nsec3Chain<'a> {
    params: &'a Nsec3Params,
    apex: &'a Name,
    last: Vec<u8>,
    nodes: Vec<(Nsec3Hash, Vec<u8>)>,
}

impl<'a> Nsec3Chain<'a> {
    pub(super) fn new(params: &'a Nsec3Params, apex: &'a Name) -> Self {
        Self {
            params,
            apex,
            last: apex.canonical_key(),
            nodes: Vec::new(),
        }
    }

    /// Owners come in canonical order, so an ancestor the last owner lacks is new.
    pub(super) fn add(&mut self, owner: &Name, types: &[u16]) {
        let key = owner.canonical_key();
        let known = shared_suffix_len(&self.last, &key);
        let mut above = parent_canonical_key(&key);
        while let Some(empty) = above.filter(|name| name.len() > known) {
            self.push(empty, &[]);
            above = parent_canonical_key(empty);
        }
        self.push(&key, types);
        self.last = key;
    }

    fn push(&mut self, name: &[u8], types: &[u16]) {
        let hash = nsec3_hash_wire(&[], name, &self.params.salt, self.params.iterations);
        let mut rdata = self.params.rdata();
        rdata.push(size_of::<Nsec3Hash>() as u8);
        rdata.extend_from_slice(&Nsec3Hash::default());
        push_type_bitmap(types, &mut rdata);
        self.nodes.push((hash, rdata));
    }

    /// Two NSEC3 at one owner are ambiguous, so colliding hashes merge.
    pub(super) fn into_records(mut self, ttl: u32) -> impl Iterator<Item = Record> + 'a {
        self.nodes.sort_unstable_by_key(|(hash, _)| *hash);
        self.nodes.dedup_by_key(|(hash, _)| *hash);
        let next_at = 6 + self.params.salt.len();
        let mut next = self
            .nodes
            .first()
            .map_or_else(Default::default, |(hash, _)| *hash);
        for (hash, rdata) in self.nodes.iter_mut().rev() {
            rdata[next_at..][..size_of::<Nsec3Hash>()].copy_from_slice(&next);
            next = *hash;
        }
        let apex = self.apex;
        self.nodes.into_iter().filter_map(move |(hash, rdata)| {
            let owner = hashed_owner(&hash, apex)?;
            Some(Record::new(owner, ttl, RData::Unknown(50, rdata)))
        })
    }
}

fn hashed_owner(hash: &Nsec3Hash, apex: &Name) -> Option<Name> {
    let mut wire = Vec::with_capacity(MAX_NAME_LEN);
    wire.push(NSEC3_LABEL as u8);
    wire.extend(onetdns_core::base32hex_digits(hash));
    wire.extend_from_slice(apex.as_uncompressed_wire());
    Name::from_uncompressed_wire(&wire)
}

const NSEC3_LABEL: usize = size_of::<Nsec3Hash>() * 8 / 5;

pub fn nsec3_fits(apex: &Name) -> bool {
    1 + NSEC3_LABEL + apex.as_uncompressed_wire().len() <= MAX_NAME_LEN
}

pub fn push_type_bitmap(types: &[u16], out: &mut Vec<u8>) {
    for window in types.chunk_by(|left, right| left >> 8 == right >> 8) {
        let [.., last] = window else { continue };
        let len = usize::from(last % 256) / 8 + 1;
        out.extend_from_slice(&[(last >> 8) as u8, len as u8]);
        let bits = out.len();
        out.resize(bits + len, 0);
        for rtype in window {
            out[bits + usize::from(rtype % 256) / 8] |= 0x80 >> (rtype % 8);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/sign/denial_chain.rs"]
mod tests;
