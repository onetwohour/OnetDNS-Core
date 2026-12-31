use std::cmp::Ordering;
use std::iter::Peekable;

use onetdns_proto::canonical::same_owner;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::signer::{Key, ZoneSigner, VALIDITY};
use crate::Dnskey;

pub(super) const REUSE_MIN_REMAINING: u64 = VALIDITY / 4;

pub(super) struct Owners<I: Iterator<Item = Record>> {
    rest: Peekable<I>,
    held: Vec<Record>,
    read: usize,
}

impl<I: Iterator<Item = Record>> Owners<I> {
    pub(super) fn new(records: I) -> Self {
        Self {
            rest: records.peekable(),
            held: Vec::new(),
            read: 0,
        }
    }

    pub(super) fn at(&mut self, owner: &Name) -> &mut [Record] {
        let order = |held: &[Record]| {
            let first = held.first();
            first.map_or(Ordering::Less, |record| record.name.canonical_cmp(owner))
        };
        while order(&self.held).is_lt() && self.read_next() {}
        if order(&self.held).is_eq() {
            &mut self.held
        } else {
            &mut []
        }
    }

    fn read_next(&mut self) -> bool {
        self.held.clear();
        while let Some(record) = self.rest.next_if(|record| {
            let first = self.held.first();
            first.is_none_or(|first| same_owner(first, record))
        }) {
            self.held.push(record);
        }
        self.read += self.held.len();
        !self.held.is_empty()
    }

    pub(super) fn count(self) -> usize {
        self.read + self.rest.count()
    }
}

pub(super) struct Reusable {
    zsk_tag: Option<u16>,
    ksk_tag: Option<u16>,
    algorithm: u8,
    signer: Vec<u8>,
    now: u64,
}

impl Reusable {
    pub(super) fn new(apex: &[Record], signer: &ZoneSigner, now: u64) -> Self {
        // A tag two keys share would keep a retired key's signature under the new one.
        let published = of_type(apex, RecordType::DNSKEY);
        let published: Vec<Dnskey> = published.iter().filter_map(Dnskey::from_record).collect();
        let sole_tag = |key: &Key| {
            let mut same = published.iter().filter(|other| other.key_tag() == key.tag);
            (same.next() == Some(&key.dnskey) && same.next().is_none()).then_some(key.tag)
        };
        Self {
            zsk_tag: sole_tag(signer.key_for(RecordType::SOA)),
            ksk_tag: sole_tag(signer.key_for(RecordType::DNSKEY)),
            algorithm: signer.algorithm().number(),
            signer: signer.owner.canonical_key(),
            now,
        }
    }

    pub(super) fn take(&self, held: &mut [Record], rtype: RecordType, labels: u8) -> Option<RData> {
        let tag = match rtype {
            RecordType::DNSKEY => self.ksk_tag,
            _ => self.zsk_tag,
        }?;
        let from = held.partition_point(|record| record.rtype.0 < RecordType::RRSIG.0);
        held[from..]
            .iter_mut()
            .take_while(|record| record.rtype == RecordType::RRSIG)
            .map(|record| &mut record.rdata)
            .find(|rdata| self.usable(rdata, rtype, labels, tag))
            .map(|rdata| std::mem::replace(rdata, RData::Unknown(RecordType::RRSIG.0, Vec::new())))
    }

    fn usable(&self, signature: &RData, rtype: RecordType, labels: u8, tag: u16) -> bool {
        let RData::Unknown(_, raw) = signature else {
            return false;
        };
        let Some((head, rest)) = raw.split_first_chunk::<18>() else {
            return false;
        };
        let &[c0, c1, algorithm, signed_labels, _, _, _, _, e0, e1, e2, e3, i0, i1, i2, i3, t0, t1] =
            head;
        let expiration = u64::from(u32::from_be_bytes([e0, e1, e2, e3]));
        let inception = u64::from(u32::from_be_bytes([i0, i1, i2, i3]));
        u16::from_be_bytes([c0, c1]) == rtype.0
            && (algorithm, signed_labels) == (self.algorithm, labels)
            && u16::from_be_bytes([t0, t1]) == tag
            && expiration > self.now.saturating_add(REUSE_MIN_REMAINING)
            && inception <= self.now
            && rest
                .get(..self.signer.len())
                .is_some_and(|signer| signer.eq_ignore_ascii_case(&self.signer))
    }
}

pub(super) fn of_type(records: &[Record], rtype: RecordType) -> &[Record] {
    let from = records.partition_point(|record| record.rtype.0 < rtype.0);
    let len = records[from..].partition_point(|record| record.rtype == rtype);
    &records[from..from + len]
}
