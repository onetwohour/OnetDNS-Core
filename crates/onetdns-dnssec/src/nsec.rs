use std::cmp::Ordering;

use onetdns_proto::{Name, RData, Reader, Record, RecordType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec {
    pub next: Name,
    pub types: Vec<u16>,
}

impl Nsec {
    pub fn parse(raw: &[u8]) -> Option<Nsec> {
        let mut r = Reader::new(raw);
        let next = Name::parse(&mut r).ok()?;
        let types = parse_type_bitmaps(raw.get(r.pos..)?)?;
        Some(Nsec { next, types })
    }

    pub fn from_record(rec: &Record) -> Option<Nsec> {
        match &rec.rdata {
            RData::Unknown(_, raw) => Nsec::parse(raw),
            _ => None,
        }
    }

    pub fn has_type(&self, t: u16) -> bool {
        self.types.contains(&t)
    }
}

/// The last NSEC wraps to the apex, and then either bound alone covers.
pub fn nsec_covers(owner: &Name, next: &Name, qname: &Name) -> bool {
    let owner_lt_q = owner.canonical_cmp(qname) == Ordering::Less;
    let q_lt_next = qname.canonical_cmp(next) == Ordering::Less;
    if owner.canonical_cmp(next) == Ordering::Less {
        owner_lt_q && q_lt_next
    } else {
        owner_lt_q || q_lt_next
    }
}

pub fn prove_nodata(nsec_records: &[Record], qname: &Name, qtype: u16) -> bool {
    nsec_nodata_proof(nsec_records, qname, qtype).is_some()
}

pub fn nsec_nodata_proof(nsec_records: &[Record], qname: &Name, qtype: u16) -> Option<Vec<Record>> {
    if let Some(record) = lacking(nsec_records, qname, qtype) {
        return Some(vec![record.clone()]);
    }
    if nsec_at(nsec_records, qname).is_some() {
        return None;
    }
    let (cover, nsec) = covering(nsec_records, qname)?;
    let encloser = encloser_labels(qname, &cover.name, &nsec.next);
    let wildcard = wildcard_name(&qname.suffix(encloser))?;
    let at_wildcard = lacking(nsec_records, &wildcard, qtype)?;
    Some(unique_records([cover, at_wildcard]))
}

fn lacking<'a>(nsec_records: &'a [Record], name: &Name, qtype: u16) -> Option<&'a Record> {
    if let Some((record, nsec)) = nsec_at(nsec_records, name) {
        return lacks_type(|rtype| nsec.has_type(rtype), name, qtype).then_some(record);
    }
    // The chain goes on below a name that has no records.
    let (cover, nsec) = covering(nsec_records, name)?;
    (encloser_labels(name, &cover.name, &nsec.next) == name.num_labels()).then_some(cover)
}

pub fn prove_name_nonexistent(nsec_records: &[Record], qname: &Name) -> bool {
    nsec_name_nonexistent_proof(nsec_records, qname).is_some()
}

pub fn nsec_name_nonexistent_proof(nsec_records: &[Record], qname: &Name) -> Option<Vec<Record>> {
    let (cover, nsec) = covering(nsec_records, qname)?;
    let encloser = encloser_labels(qname, &cover.name, &nsec.next);
    if encloser == qname.num_labels() {
        return None;
    }
    let (wildcard_cover, _) = covering(nsec_records, &wildcard_name(&qname.suffix(encloser))?)?;
    Some(unique_records([cover, wildcard_cover]))
}

pub fn prove_wildcard_expansion(
    nsec_records: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
) -> bool {
    nsec_wildcard_expansion_proof(nsec_records, qname, closest_encloser_labels).is_some()
}

pub fn nsec_wildcard_expansion_proof(
    nsec_records: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
) -> Option<Vec<Record>> {
    if closest_encloser_labels >= qname.num_labels() {
        return None;
    }
    let (cover, nsec) = covering(nsec_records, qname)?;
    (encloser_labels(qname, &cover.name, &nsec.next) == closest_encloser_labels)
        .then(|| vec![cover.clone()])
}

fn nsec_at<'a>(nsec_records: &'a [Record], name: &Name) -> Option<(&'a Record, Nsec)> {
    nsec_records.iter().find_map(|record| {
        if record.rtype != RecordType::NSEC || !record.name.eq_ignore_case(name) {
            return None;
        }
        Some((record, Nsec::from_record(record)?))
    })
}

pub(crate) fn nsec_covering_record<'a>(
    nsec_records: &'a [Record],
    name: &Name,
) -> Option<&'a Record> {
    covering(nsec_records, name).map(|(record, _)| record)
}

fn covering<'a>(nsec_records: &'a [Record], name: &Name) -> Option<(&'a Record, Nsec)> {
    nsec_records.iter().find_map(|record| {
        if record.rtype != RecordType::NSEC {
            return None;
        }
        let nsec = Nsec::from_record(record)?;
        let above = name.num_labels() > record.name.num_labels()
            && name.ends_with_ignore_case(&record.name);
        (nsec_covers(&record.name, &nsec.next, name)
            && !(above && cuts_off_below(|rtype| nsec.has_type(rtype))))
        .then_some((record, nsec))
    })
}

fn encloser_labels(qname: &Name, owner: &Name, next: &Name) -> usize {
    let shared = |other: &Name| {
        qname
            .labels()
            .rev()
            .zip(other.labels().rev())
            .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
            .count()
    };
    shared(owner).max(shared(next))
}

/// RFC 6840: at a cut the parent's record speaks only for DS, and an apex record never does.
pub(crate) fn lacks_type(has: impl Fn(u16) -> bool, owner: &Name, qtype: u16) -> bool {
    if has(qtype) || has(RecordType::CNAME.0) {
        return false;
    }
    let apex = has(RecordType::SOA.0);
    if qtype == RecordType::DS.0 {
        !apex || owner.is_root()
    } else {
        apex || !has(RecordType::NS.0)
    }
}

/// RFC 6840: a cut or a DNAME proves nothing about the names below it.
pub(crate) fn cuts_off_below(has: impl Fn(u16) -> bool) -> bool {
    has(RecordType::DNAME.0) || has(RecordType::NS.0) && !has(RecordType::SOA.0)
}

pub(crate) fn unique_records<const N: usize>(records: [&Record; N]) -> Vec<Record> {
    let mut unique = Vec::with_capacity(N);
    for record in records {
        if !unique.iter().any(|candidate: &Record| {
            candidate.class == record.class
                && candidate.rtype == record.rtype
                && candidate.name.eq_ignore_case(&record.name)
                && candidate.rdata == record.rdata
        }) {
            unique.push(record.clone());
        }
    }
    unique
}

pub(crate) fn wildcard_name(encloser: &Name) -> Option<Name> {
    let mut labels = Vec::with_capacity(encloser.labels().len() + 1);
    labels.push(b"*".to_vec());
    labels.extend(encloser.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).ok()
}

/// Another form of one type set would differ from the bytes the signature covers.
pub(crate) fn parse_type_bitmaps(bitmap: &[u8]) -> Option<Vec<u16>> {
    let mut types = Vec::new();
    let mut i = 0usize;
    let mut previous_window: Option<u8> = None;
    while i < bitmap.len() {
        let window = *bitmap.get(i)?;
        let len = *bitmap.get(i + 1)? as usize;
        if !(1..=32).contains(&len) || previous_window.is_some_and(|previous| window <= previous) {
            return None;
        }
        i += 2;
        let block = bitmap.get(i..i + len)?;
        if block.last() == Some(&0) {
            return None;
        }
        for (j, &byte) in block.iter().enumerate() {
            for bit in 0..8u16 {
                if byte & (0x80 >> bit) != 0 {
                    types.push(u16::from(window) * 256 + (j as u16) * 8 + bit);
                }
            }
        }
        previous_window = Some(window);
        i += len;
    }
    Some(types)
}

pub(crate) fn type_bitmaps_valid(bitmap: &[u8]) -> bool {
    let mut i = 0usize;
    let mut previous_window = None;
    while i < bitmap.len() {
        let Some((&window, rest)) = bitmap.get(i..).and_then(|bytes| bytes.split_first()) else {
            return false;
        };
        let Some((&len, _)) = rest.split_first() else {
            return false;
        };
        let len = usize::from(len);
        if !(1..=32).contains(&len) || previous_window.is_some_and(|previous| window <= previous) {
            return false;
        }
        i += 2;
        let Some(block) = bitmap.get(i..i + len) else {
            return false;
        };
        if block.last() == Some(&0) {
            return false;
        }
        previous_window = Some(window);
        i += len;
    }
    true
}

pub(crate) fn type_bitmap_has(bitmap: &[u8], rtype: u16) -> bool {
    let wanted_window = (rtype >> 8) as u8;
    let wanted_bit = usize::from(rtype & 0xff);
    let mut i = 0usize;
    while i < bitmap.len() {
        let window = bitmap[i];
        let len = usize::from(bitmap[i + 1]);
        i += 2;
        if window == wanted_window {
            return wanted_bit / 8 < len
                && bitmap
                    .get(i + wanted_bit / 8)
                    .is_some_and(|byte| byte & (0x80 >> (wanted_bit % 8)) != 0);
        }
        if window > wanted_window {
            return false;
        }
        i += len;
    }
    false
}

#[cfg(test)]
#[path = "../tests/unit/nsec.rs"]
mod tests;
