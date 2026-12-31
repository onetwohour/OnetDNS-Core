use onetdns_proto::name::MAX_NAME_LEN;
use onetdns_proto::{Name, RData, Reader, Record, RecordType, ResponseCode};

use crate::nsec::{
    cuts_off_below, lacks_type, parse_type_bitmaps, type_bitmap_has, type_bitmaps_valid,
    unique_records, wildcard_name,
};

/// What BIND, Unbound, PowerDNS and Knot allow.
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

/// Denying the deepest names in use, IPv6 reverse names, hashes 34 ancestors and a wildcard.
const MAX_NSEC3_BLOCKS: usize = 35 * (2 + MAX_NSEC3_ITERATIONS as usize);

pub type Nsec3Hash = [u8; 20];

/// RFC 5155: SHA1(name || salt), then SHA1(previous || salt) `iterations` more times.
pub fn nsec3_hash(name: &Name, salt: &[u8], iterations: u16) -> Nsec3Hash {
    let mut wire = Vec::with_capacity(MAX_NAME_LEN);
    name.push_canonical_key(&mut wire);
    nsec3_hash_wire(&[], &wire, salt, iterations)
}

pub fn nsec3_hash_wire(label: &[u8], name: &[u8], salt: &[u8], iterations: u16) -> Nsec3Hash {
    #[cfg(test)]
    tests::HASH_CALLS.with(|calls| calls.set(calls.get() + 1));
    use sha1::{Digest, Sha1};
    let first = Sha1::new().chain_update(label).chain_update(name);
    let mut hash: Nsec3Hash = first.chain_update(salt).finalize().into();
    for _ in 0..iterations {
        let next = Sha1::new().chain_update(hash).chain_update(salt);
        hash = next.finalize().into();
    }
    hash
}

pub struct Nsec3Hashes<'a> {
    name: &'a Name,
    wire: Vec<u8>,
    salt: &'a [u8],
    iterations: u16,
    blocks_left: usize,
    kept: Vec<(&'static [u8], usize, Nsec3Hash)>,
}

impl<'a> Nsec3Hashes<'a> {
    pub fn new(name: &'a Name, salt: &'a [u8], iterations: u16) -> Self {
        let mut wire = Vec::with_capacity(MAX_NAME_LEN);
        name.push_canonical_key(&mut wire);
        Self {
            name,
            wire,
            salt,
            iterations,
            blocks_left: MAX_NSEC3_BLOCKS,
            kept: Vec::new(),
        }
    }

    pub fn ancestor(&mut self, labels: usize) -> Option<Nsec3Hash> {
        self.hash(b"", labels)
    }

    pub fn wildcard(&mut self, labels: usize) -> Option<Nsec3Hash> {
        self.hash(b"\x01*", labels)
    }

    fn hash(&mut self, label: &'static [u8], ancestor: usize) -> Option<Nsec3Hash> {
        let mut kept = self.kept.iter();
        if let Some(&(_, _, hash)) = kept.find(|kept| (kept.0, kept.1) == (label, ancestor)) {
            return Some(hash);
        }
        let above = self.name.num_labels().saturating_sub(ancestor);
        let labels = self.name.labels().take(above);
        let name = &self.wire[labels.map(|label| label.len() + 1).sum()..];
        let blocks = |len: usize| (len + self.salt.len() + SHA1_PADDING).div_ceil(64);
        let spent = blocks(label.len() + name.len())
            + usize::from(self.iterations) * blocks(size_of::<Nsec3Hash>());
        self.blocks_left = self.blocks_left.checked_sub(spent)?;
        let hash = nsec3_hash_wire(label, name, self.salt, self.iterations);
        self.kept.push((label, ancestor, hash));
        Some(hash)
    }
}

const SHA1_PADDING: usize = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3 {
    pub hash_alg: u8,
    /// The low bit is opt-out; the rest are reserved.
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed: Vec<u8>,
    pub types: Vec<u16>,
}

impl Nsec3 {
    pub fn parse(raw: &[u8]) -> Option<Nsec3> {
        #[cfg(test)]
        tests::PARSE_CALLS.with(|calls| calls.set(calls.get() + 1));
        let mut r = Reader::new(raw);
        let hash_alg = r.u8().ok()?;
        let flags = r.u8().ok()?;
        let iterations = r.u16().ok()?;
        let salt_len = r.u8().ok()? as usize;
        let salt = r.bytes(salt_len).ok()?.to_vec();
        let hash_len = r.u8().ok()? as usize;
        let next_hashed = r.bytes(hash_len).ok()?.to_vec();
        let types = parse_type_bitmaps(raw.get(r.pos..)?)?;
        Some(Nsec3 {
            hash_alg,
            flags,
            iterations,
            salt,
            next_hashed,
            types,
        })
    }

    pub fn from_record(rec: &Record) -> Option<Nsec3> {
        match &rec.rdata {
            RData::Unknown(_, raw) => Nsec3::parse(raw),
            _ => None,
        }
    }

    pub fn has_type(&self, t: u16) -> bool {
        self.types.contains(&t)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Nsec3Ref<'a> {
    hash_alg: u8,
    flags: u8,
    iterations: u16,
    salt: &'a [u8],
    next_hashed: &'a [u8],
    type_bitmap: &'a [u8],
}

impl<'a> Nsec3Ref<'a> {
    pub(crate) fn from_record(record: &'a Record) -> Option<Self> {
        let RData::Unknown(_, raw) = &record.rdata else {
            return None;
        };
        #[cfg(test)]
        tests::PARSE_CALLS.with(|calls| calls.set(calls.get() + 1));
        let mut reader = Reader::new(raw);
        let hash_alg = reader.u8().ok()?;
        let flags = reader.u8().ok()?;
        let iterations = reader.u16().ok()?;
        let salt_len = usize::from(reader.u8().ok()?);
        let salt = reader.bytes(salt_len).ok()?;
        let hash_len = usize::from(reader.u8().ok()?);
        let next_hashed = reader.bytes(hash_len).ok()?;
        let type_bitmap = raw.get(reader.pos..)?;
        if !type_bitmaps_valid(type_bitmap) {
            return None;
        }
        Some(Self {
            hash_alg,
            flags,
            iterations,
            salt,
            next_hashed,
            type_bitmap,
        })
    }

    pub(crate) fn has_type(self, rtype: u16) -> bool {
        type_bitmap_has(self.type_bitmap, rtype)
    }

    fn opt_out(self) -> bool {
        self.flags & 1 != 0
    }
}

pub(crate) fn nsec3_owner_hash(rec: &Record) -> Option<Nsec3Hash> {
    onetdns_core::from_base32hex_array(rec.name.labels().first()?)
}

/// The last NSEC3 wraps, and then either bound alone covers.
pub fn hash_covers(owner: &[u8], next: &[u8], q: &[u8]) -> bool {
    if owner < next {
        owner < q && q < next
    } else {
        owner < q || q < next
    }
}

pub fn nsec3_max_iterations(nsec3_records: &[Record]) -> u16 {
    nsec3_records
        .iter()
        .filter(|r| r.rtype == RecordType::NSEC3)
        .filter_map(|record| match &record.rdata {
            RData::Unknown(_, raw) => {
                let bytes = raw.get(2..4)?;
                Some(u16::from_be_bytes([bytes[0], bytes[1]]))
            }
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

struct ValidatedNsec3Record<'a> {
    source: &'a Record,
    parsed: Nsec3Ref<'a>,
    owner: Nsec3Hash,
}

pub(crate) struct ValidatedNsec3Set<'a> {
    zone_labels: usize,
    salt: &'a [u8],
    iterations: u16,
    records: Vec<ValidatedNsec3Record<'a>>,
}

impl<'a> ValidatedNsec3Set<'a> {
    pub(crate) fn new(records: &'a [Record], qname: &Name) -> Option<Self> {
        let mut prepared = Vec::with_capacity(records.len());
        let mut expected: Option<(u16, &'a [u8], Name)> = None;
        for record in records
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC3)
        {
            let parsed = Nsec3Ref::from_record(record)?;
            let owner = nsec3_owner_hash(record)?;
            if parsed.hash_alg != 1
                || parsed.flags & !1 != 0
                || parsed.iterations > MAX_NSEC3_ITERATIONS
                || parsed.next_hashed.len() != 20
                || record.name.num_labels() == 0
            {
                return None;
            }
            match &expected {
                Some((iterations, salt, expected_zone)) => {
                    if *iterations != parsed.iterations
                        || *salt != parsed.salt
                        || record.name.num_labels() != expected_zone.num_labels() + 1
                        || !record.name.ends_with_ignore_case(expected_zone)
                    {
                        return None;
                    }
                }
                None => {
                    let zone = record.name.suffix(record.name.num_labels() - 1);
                    if !qname.ends_with_ignore_case(&zone) {
                        return None;
                    }
                    expected = Some((parsed.iterations, parsed.salt, zone));
                }
            }
            prepared.push(ValidatedNsec3Record {
                source: record,
                parsed,
                owner,
            });
        }
        let (iterations, salt, zone) = expected?;
        Some(Self {
            zone_labels: zone.num_labels(),
            salt,
            iterations,
            records: prepared,
        })
    }

    pub(crate) fn hashes<'n>(&self, qname: &'n Name) -> Nsec3Hashes<'n>
    where
        'a: 'n,
    {
        Nsec3Hashes::new(qname, self.salt, self.iterations)
    }

    fn at(&self, hash: &Nsec3Hash) -> Option<&ValidatedNsec3Record<'a>> {
        self.records.iter().find(|record| record.owner == *hash)
    }

    pub(crate) fn matching(&self, hash: &Nsec3Hash) -> Option<&'a Record> {
        self.at(hash).map(|record| record.source)
    }

    fn lacking(&self, hash: &Nsec3Hash, name: &Name, qtype: u16) -> Option<&'a Record> {
        self.at(hash)
            .filter(|record| lacks_type(|rtype| record.parsed.has_type(rtype), name, qtype))
            .map(|record| record.source)
    }

    fn encloser(&self, hash: &Nsec3Hash) -> Option<&'a Record> {
        self.at(hash)
            .filter(|record| !cuts_off_below(|rtype| record.parsed.has_type(rtype)))
            .map(|record| record.source)
    }

    pub(crate) fn covering(&self, hash: &Nsec3Hash) -> Option<(&'a Record, bool)> {
        let covers = |record: &&ValidatedNsec3Record| {
            hash_covers(&record.owner, record.parsed.next_hashed, hash)
        };
        let mut covering = self.records.iter().filter(covers).peekable();
        let first = covering.peek()?.source;
        Some((first, covering.all(|record| record.parsed.opt_out())))
    }

    fn covering_with_opt_out(&self, hash: &Nsec3Hash) -> Option<&'a Record> {
        self.records
            .iter()
            .filter(|record| record.parsed.opt_out())
            .find(|record| hash_covers(&record.owner, record.parsed.next_hashed, hash))
            .map(|record| record.source)
    }

    pub(crate) fn closest_encloser(&self, hashes: &mut Nsec3Hashes) -> Option<(usize, &'a Record)> {
        for labels in (self.zone_labels..hashes.name.num_labels()).rev() {
            let hash = hashes.ancestor(labels)?;
            if self.at(&hash).is_some() {
                return Some((labels, self.encloser(&hash)?));
            }
        }
        None
    }

    fn nodata(&self, qtype: u16, hashes: &mut Nsec3Hashes) -> Option<Vec<Record>> {
        let qname = hashes.name;
        let hash = hashes.ancestor(qname.num_labels())?;
        if self.at(&hash).is_some() {
            return Some(vec![self.lacking(&hash, qname, qtype)?.clone()]);
        }
        let (labels, encloser) = self.closest_encloser(hashes)?;
        let (next_closer, _) = self.covering(&hashes.ancestor(labels + 1)?)?;
        let wildcard = wildcard_name(&qname.suffix(labels))?;
        let wildcard = self.lacking(&hashes.wildcard(labels)?, &wildcard, qtype)?;
        Some(unique_records([encloser, next_closer, wildcard]))
    }

    fn nonexistence(&self, hashes: &mut Nsec3Hashes) -> Option<(Vec<Record>, bool)> {
        let (labels, encloser) = self.closest_encloser(hashes)?;
        let (next_closer, opt_out) = self.covering(&hashes.ancestor(labels + 1)?)?;
        let wildcard = hashes.wildcard(labels)?;
        if self.at(&wildcard).is_some() {
            return None;
        }
        let (wildcard, _) = self.covering(&wildcard)?;
        let proof = unique_records([encloser, next_closer, wildcard]);
        Some((proof, opt_out))
    }
}

pub fn nsec3_denial(
    nsec3_records: &[Record],
    qtype: u16,
    hashes: &mut Nsec3Hashes,
) -> Option<(ResponseCode, Vec<Record>)> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, hashes.name)?;
    if (prepared.salt, prepared.iterations) != (hashes.salt, hashes.iterations) {
        return None;
    }
    if let Some(proof) = prepared.nodata(qtype, hashes) {
        return Some((ResponseCode::NoError, proof));
    }
    let (proof, opt_out) = prepared.nonexistence(hashes)?;
    (!opt_out).then_some((ResponseCode::NXDomain, proof))
}

pub fn prove_nodata_nsec3(nsec3_records: &[Record], qname: &Name, qtype: u16) -> bool {
    nsec3_nodata_proof(nsec3_records, qname, qtype).is_some()
}

pub fn nsec3_nodata_proof(
    nsec3_records: &[Record],
    qname: &Name,
    qtype: u16,
) -> Option<Vec<Record>> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, qname)?;
    prepared.nodata(qtype, &mut prepared.hashes(qname))
}

/// An opt-out interval may hold unsigned delegations, so it proves a DS absent.
pub fn prove_ds_absence_nsec3(nsec3_records: &[Record], child_zone: &Name) -> bool {
    nsec3_ds_absence_proof(nsec3_records, child_zone).is_some()
}

pub fn nsec3_ds_absence_proof(nsec3_records: &[Record], child_zone: &Name) -> Option<Vec<Record>> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, child_zone)?;
    let mut hashes = prepared.hashes(child_zone);
    prepared.nodata(RecordType::DS.0, &mut hashes).or_else(|| {
        let (labels, encloser) = prepared.closest_encloser(&mut hashes)?;
        let next_closer = prepared.covering_with_opt_out(&hashes.ancestor(labels + 1)?)?;
        Some(unique_records([encloser, next_closer]))
    })
}

pub fn prove_name_nonexistent_nsec3(nsec3_records: &[Record], qname: &Name) -> bool {
    nsec3_name_nonexistent_proof(nsec3_records, qname).is_some()
}

pub fn nsec3_name_nonexistent_proof(nsec3_records: &[Record], qname: &Name) -> Option<Vec<Record>> {
    Some(nsec3_name_nonexistent_proof_status(nsec3_records, qname)?.0)
}

pub fn nsec3_name_nonexistent_proof_status(
    nsec3_records: &[Record],
    qname: &Name,
) -> Option<(Vec<Record>, bool)> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, qname)?;
    prepared.nonexistence(&mut prepared.hashes(qname))
}

pub fn prove_wildcard_expansion_nsec3(
    nsec3_records: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
) -> bool {
    nsec3_wildcard_expansion_proof(nsec3_records, qname, closest_encloser_labels).is_some()
}

/// RFC 5155: the wildcard itself proves the name above it, so an answer need not.
pub fn nsec3_wildcard_expansion_proof(
    nsec3_records: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
) -> Option<Vec<Record>> {
    if closest_encloser_labels >= qname.num_labels() {
        return None;
    }
    let prepared = ValidatedNsec3Set::new(nsec3_records, qname)?;
    let next_closer = prepared
        .hashes(qname)
        .ancestor(closest_encloser_labels + 1)?;
    let (cover, _) = prepared.covering(&next_closer)?;
    Some(vec![cover.clone()])
}

#[cfg(test)]
#[path = "../tests/unit/nsec3.rs"]
mod tests;
