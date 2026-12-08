//! Denial of existence with NSEC3: hashed owner names, capped hash iterations, and
//! closest-encloser proofs.

use onetdns_proto::{Name, RData, Reader, Record, RecordType};

use crate::canonical::canonical_name_into;
use crate::nsec::{
    cuts_off_below, lacks_type, parse_type_bitmaps, type_bitmap_has, type_bitmaps_valid,
    unique_records, wildcard_name,
};

const BASE32HEX: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Hard cap on an external zone's NSEC3 iterations.
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

/// SHA-1 calls one denial proof may spend. A name hash costs iterations + 1 calls, and the
/// closest-encloser search over a deep QNAME multiplies that, so the product is capped too.
const MAX_NSEC3_HASH_ROUNDS: usize = 8_192;

#[derive(Default)]
/// SHA-1 rounds shared by one NSEC3 proof or cache candidate search.
pub struct Nsec3HashBudget {
    used: usize,
}

impl Nsec3HashBudget {
    pub fn hash(&mut self, name: &Name, salt: &[u8], iterations: u16) -> Option<Vec<u8>> {
        let rounds = usize::from(iterations) + 1;
        let next = self.used.checked_add(rounds)?;
        if next > MAX_NSEC3_HASH_ROUNDS {
            return None;
        }
        self.used = next;
        Some(nsec3_hash(name, salt, iterations))
    }
}

#[cfg(test)]
thread_local! {
    static NSEC3_HASH_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static NSEC3_PARSE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RFC 5155: SHA1(canonical name || salt), then SHA1(previous || salt) `iterations` more times.
/// The zone, not the querier, picks the count, so code calling this directly owns the cap; the
/// public denial API enforces 150 iterations and 8192 rounds per proof. SHA-1 is the only
/// algorithm RFC 5155 defines, and the goal is hiding names, not collision resistance.
pub fn nsec3_hash(name: &Name, salt: &[u8], iterations: u16) -> Vec<u8> {
    #[cfg(test)]
    NSEC3_HASH_CALLS.with(|calls| calls.set(calls.get() + 1));
    use sha1::{Digest, Sha1};
    let mut wire = Vec::new();
    canonical_name_into(name, &mut wire);
    let mut hash: [u8; 20] = Sha1::new()
        .chain_update(&wire)
        .chain_update(salt)
        .finalize()
        .into();
    for _ in 0..iterations {
        hash = Sha1::new()
            .chain_update(hash)
            .chain_update(salt)
            .finalize()
            .into();
    }
    hash.to_vec()
}

/// Unpadded: owner labels are a fixed 20 bytes, and `=` is not allowed in a DNS name.
pub fn base32hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let mut acc = 0u64;
    let mut nbits = 0u32;
    for &b in data {
        acc = (acc << 8) | b as u64;
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            out.push(BASE32HEX[((acc >> nbits) & 0x1f) as usize] as char);
        }
    }
    if nbits > 0 {
        out.push(BASE32HEX[((acc << (5 - nbits)) & 0x1f) as usize] as char);
    }
    out
}

/// Case-insensitive. Rejects five or more leftover bits (a wrong length) and nonzero leftover
/// bits; otherwise one hash would have several spellings and owner comparison could be fooled.
pub fn base32hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut acc = 0u64;
    let mut nbits = 0u32;
    for &c in s {
        let v = u64::from(base32hex_value(c)?);
        acc = (acc << 5) | v;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((acc >> nbits) & 0xff) as u8);
        }
    }
    if nbits >= 5 || nbits > 0 && acc & ((1u64 << nbits) - 1) != 0 {
        return None;
    }
    Some(out)
}

fn base32hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'v' => Some(c - b'a' + 10),
        b'A'..=b'V' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Hides names behind hashes against zone walking; the parameters must match across the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3 {
    /// RFC 5155 defines only SHA-1 (1).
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
        NSEC3_PARSE_CALLS.with(|calls| calls.set(calls.get() + 1));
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

/// Borrows the variable fields from the RDATA, for the allocation-free proof path.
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
        NSEC3_PARSE_CALLS.with(|calls| calls.set(calls.get() + 1));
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
}

/// The first label decoded from base32hex; the rest is the zone name.
fn nsec3_owner_hash_fixed(rec: &Record) -> Option<[u8; 20]> {
    let label = rec.name.labels().first()?;
    if label.len() != 32 {
        return None;
    }
    let mut owner = [0u8; 20];
    let mut acc = 0u32;
    let mut nbits = 0u32;
    let mut out = 0usize;
    for &c in label {
        acc = (acc << 5) | u32::from(base32hex_value(c)?);
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            owner[out] = ((acc >> nbits) & 0xff) as u8;
            out += 1;
        }
    }
    (out == owner.len() && nbits == 0).then_some(owner)
}

#[cfg(test)]
pub(crate) fn nsec3_owner_hash(rec: &Record) -> Option<Vec<u8>> {
    Some(nsec3_owner_hash_fixed(rec)?.to_vec())
}

/// Exclusive at both ends; the last NSEC3 wraps (next <= owner), and then either bound alone
/// covers.
pub fn hash_covers(owner: &[u8], next: &[u8], q: &[u8]) -> bool {
    if owner < next {
        owner < q && q < next
    } else {
        owner < q || q < next
    }
}

/// Callers compare this against the cap before validating: the zone picks the count, and it sets
/// this server's CPU cost per query.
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
    owner: [u8; 20],
}

/// NSEC3 records of one proof with validated, shared parameters.
pub(crate) struct ValidatedNsec3Set<'a> {
    records: Vec<ValidatedNsec3Record<'a>>,
}

enum Nsec3NodataSelection<'a> {
    Exact(&'a Record),
    Expanded([&'a Record; 3]),
}

struct Nsec3NameSelection<'a> {
    records: [&'a Record; 3],
    relies_on_opt_out: bool,
}

impl Nsec3NodataSelection<'_> {
    fn into_records(self) -> Vec<Record> {
        match self {
            Self::Exact(record) => vec![record.clone()],
            Self::Expanded(records) => unique_records(records),
        }
    }
}

impl<'a> ValidatedNsec3Set<'a> {
    /// Parses each RDATA exactly once and checks that the records form one hash space.
    pub(crate) fn new(records: &'a [Record], qname: &Name) -> Option<Self> {
        let mut prepared = Vec::with_capacity(records.len());
        let mut expected: Option<(u16, &'a [u8], Name)> = None;
        for record in records
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC3)
        {
            let parsed = Nsec3Ref::from_record(record)?;
            let owner = nsec3_owner_hash_fixed(record)?;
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
        (!prepared.is_empty()).then_some(Self { records: prepared })
    }

    fn query_hash(&self, name: &Name, budget: &mut Nsec3HashBudget) -> Option<Vec<u8>> {
        let params = &self.records[0].parsed;
        budget.hash(name, params.salt, params.iterations)
    }

    fn record_lacking_type(
        &self,
        name: &Name,
        qtype: u16,
        budget: &mut Nsec3HashBudget,
    ) -> Option<&'a Record> {
        let query_hash = self.query_hash(name, budget)?;
        self.records
            .iter()
            .find(|record| {
                record.owner == query_hash.as_slice()
                    && lacks_type(|rtype| record.parsed.has_type(rtype), name, qtype)
            })
            .map(|record| record.source)
    }

    pub(crate) fn matching_record(
        &self,
        name: &Name,
        budget: &mut Nsec3HashBudget,
    ) -> Option<&'a Record> {
        self.matching(name, budget).map(|record| record.source)
    }

    fn matching(
        &self,
        name: &Name,
        budget: &mut Nsec3HashBudget,
    ) -> Option<&ValidatedNsec3Record<'a>> {
        let query_hash = self.query_hash(name, budget)?;
        self.records
            .iter()
            .find(|record| record.owner == query_hash.as_slice())
    }

    /// The NSEC3 at `name` as a closest encloser, unless it cuts off the names below.
    fn encloser(&self, name: &Name, budget: &mut Nsec3HashBudget) -> Option<&'a Record> {
        self.matching(name, budget)
            .filter(|record| !cuts_off_below(|rtype| record.parsed.has_type(rtype)))
            .map(|record| record.source)
    }

    fn covering_record(&self, name: &Name, budget: &mut Nsec3HashBudget) -> Option<&'a Record> {
        let query_hash = self.query_hash(name, budget)?;
        self.records
            .iter()
            .find(|record| hash_covers(&record.owner, record.parsed.next_hashed, &query_hash))
            .map(|record| record.source)
    }

    pub(crate) fn covering_record_with_opt_out_status(
        &self,
        name: &Name,
        budget: &mut Nsec3HashBudget,
    ) -> Option<(&'a Record, bool)> {
        let query_hash = self.query_hash(name, budget)?;
        let mut first = None;
        let mut only_opt_out = true;
        for record in &self.records {
            if !hash_covers(&record.owner, record.parsed.next_hashed, &query_hash) {
                continue;
            }
            first.get_or_insert(record.source);
            only_opt_out &= record.parsed.flags & 1 != 0;
        }
        Some((first?, only_opt_out))
    }

    pub(crate) fn closest_encloser_record(
        &self,
        qname: &Name,
        budget: &mut Nsec3HashBudget,
    ) -> Option<(Name, &'a Record)> {
        for labels in (0..qname.num_labels()).rev() {
            let candidate = qname.suffix(labels);
            if let Some(record) = self.matching(&candidate, budget) {
                return (!cuts_off_below(|rtype| record.parsed.has_type(rtype)))
                    .then_some((candidate, record.source));
            }
        }
        None
    }

    fn covering_record_unless_matched(
        &self,
        name: &Name,
        budget: &mut Nsec3HashBudget,
    ) -> Option<&'a Record> {
        let query_hash = self.query_hash(name, budget)?;
        let mut covering = None;
        for record in &self.records {
            if record.owner == query_hash.as_slice() {
                return None;
            }
            if covering.is_none()
                && hash_covers(&record.owner, record.parsed.next_hashed, &query_hash)
            {
                covering = Some(record.source);
            }
        }
        covering
    }

    fn covering_record_with_opt_out(
        &self,
        name: &Name,
        budget: &mut Nsec3HashBudget,
    ) -> Option<&'a Record> {
        let query_hash = self.query_hash(name, budget)?;
        self.records
            .iter()
            .find(|record| {
                record.parsed.flags & 1 != 0
                    && hash_covers(&record.owner, record.parsed.next_hashed, &query_hash)
            })
            .map(|record| record.source)
    }

    fn denial_relies_on_opt_out(&self, name: &Name, budget: &mut Nsec3HashBudget) -> Option<bool> {
        let query_hash = self.query_hash(name, budget)?;
        let mut covered = false;
        for record in &self.records {
            if !hash_covers(&record.owner, record.parsed.next_hashed, &query_hash) {
                continue;
            }
            covered = true;
            if record.parsed.flags & 1 == 0 {
                return Some(false);
            }
        }
        Some(covered)
    }
}

/// Checks parameter consistency and the hard iteration cap first: records with mixed parameters
/// come from different hash spaces and prove nothing.
pub fn prove_nodata_nsec3(nsec3_records: &[Record], qname: &Name, qtype: u16) -> bool {
    let Some(prepared) = ValidatedNsec3Set::new(nsec3_records, qname) else {
        return false;
    };
    let mut budget = Nsec3HashBudget::default();
    nsec3_nodata_selection(&prepared, qname, qtype, &mut budget).is_some()
}

/// Returns the deduplicated records the proof used.
pub fn nsec3_nodata_proof(
    nsec3_records: &[Record],
    qname: &Name,
    qtype: u16,
) -> Option<Vec<Record>> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, qname)?;
    let mut budget = Nsec3HashBudget::default();
    Some(nsec3_nodata_selection(&prepared, qname, qtype, &mut budget)?.into_records())
}

fn nsec3_nodata_selection<'a>(
    prepared: &ValidatedNsec3Set<'a>,
    qname: &Name,
    qtype: u16,
    budget: &mut Nsec3HashBudget,
) -> Option<Nsec3NodataSelection<'a>> {
    if let Some(exact) = prepared.record_lacking_type(qname, qtype, budget) {
        return Some(Nsec3NodataSelection::Exact(exact));
    }

    let (ce, ce_record) = prepared.closest_encloser_record(qname, budget)?;
    let next_closer = qname.suffix(ce.num_labels() + 1);
    let next_record = prepared.covering_record(&next_closer, budget)?;
    let wildcard = wildcard_name(&ce)?;
    let wildcard_record = prepared.record_lacking_type(&wildcard, qtype, budget)?;
    Some(Nsec3NodataSelection::Expanded([
        ce_record,
        next_record,
        wildcard_record,
    ]))
}

/// Tries a plain NODATA proof, then opt-out: an opt-out interval may hold unsigned delegations, so
/// it proves the DS absent without a matching NSEC3. This relaxation is for DS only.
pub fn prove_ds_absence_nsec3(nsec3_records: &[Record], child_zone: &Name) -> bool {
    nsec3_ds_absence_proof(nsec3_records, child_zone).is_some()
}

/// The records are only a syntactic proof; validate each RRset's signatures before trusting them.
pub fn nsec3_ds_absence_proof(nsec3_records: &[Record], child_zone: &Name) -> Option<Vec<Record>> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, child_zone)?;
    let mut budget = Nsec3HashBudget::default();
    if let Some(proof) =
        nsec3_nodata_selection(&prepared, child_zone, RecordType::DS.0, &mut budget)
    {
        return Some(proof.into_records());
    }
    let (ce, ce_record) = prepared.closest_encloser_record(child_zone, &mut budget)?;
    let next_closer = child_zone.suffix(ce.num_labels() + 1);
    let next_record = prepared.covering_record_with_opt_out(&next_closer, &mut budget)?;
    Some(unique_records([ce_record, next_record]))
}

/// For the wildcard, requires no matching NSEC3 besides coverage: a match means the wildcard
/// exists.
pub fn prove_name_nonexistent_nsec3(nsec3_records: &[Record], qname: &Name) -> bool {
    let Some(prepared) = ValidatedNsec3Set::new(nsec3_records, qname) else {
        return false;
    };
    let mut budget = Nsec3HashBudget::default();
    nsec3_name_nonexistent_selection(&prepared, qname, &mut budget).is_some()
}

/// Returns the deduplicated records the proof used.
pub fn nsec3_name_nonexistent_proof(nsec3_records: &[Record], qname: &Name) -> Option<Vec<Record>> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, qname)?;
    let mut budget = Nsec3HashBudget::default();
    let selection = nsec3_name_nonexistent_selection(&prepared, qname, &mut budget)?;
    Some(unique_records(selection.records))
}

pub fn nsec3_name_nonexistent_proof_status(
    nsec3_records: &[Record],
    qname: &Name,
) -> Option<(Vec<Record>, bool)> {
    let prepared = ValidatedNsec3Set::new(nsec3_records, qname)?;
    let mut budget = Nsec3HashBudget::default();
    let selection = nsec3_name_nonexistent_selection(&prepared, qname, &mut budget)?;
    Some((
        unique_records(selection.records),
        selection.relies_on_opt_out,
    ))
}

fn nsec3_name_nonexistent_selection<'a>(
    prepared: &ValidatedNsec3Set<'a>,
    qname: &Name,
    budget: &mut Nsec3HashBudget,
) -> Option<Nsec3NameSelection<'a>> {
    let (ce, ce_record) = prepared.closest_encloser_record(qname, budget)?;
    let next_closer = qname.suffix(ce.num_labels() + 1);
    let (next_record, relies_on_opt_out) =
        prepared.covering_record_with_opt_out_status(&next_closer, budget)?;
    let wildcard = wildcard_name(&ce)?;
    let wildcard_record = prepared.covering_record_unless_matched(&wildcard, budget)?;
    Some(Nsec3NameSelection {
        records: [ce_record, next_record, wildcard_record],
        relies_on_opt_out,
    })
}

/// Requires an NSEC3 matching the closest encloser, unlike NSEC, since coverage alone cannot show
/// an ancestor exists in hash space.
pub fn prove_wildcard_expansion_nsec3(
    nsec3_records: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
) -> bool {
    if closest_encloser_labels >= qname.num_labels() {
        return false;
    }
    let Some(prepared) = ValidatedNsec3Set::new(nsec3_records, qname) else {
        return false;
    };
    let mut budget = Nsec3HashBudget::default();
    nsec3_wildcard_expansion_selection(&prepared, qname, closest_encloser_labels, &mut budget)
        .is_some()
}

/// The iteration and per-proof round caps apply before hashing.
pub fn nsec3_wildcard_expansion_proof(
    nsec3_records: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
) -> Option<Vec<Record>> {
    if closest_encloser_labels >= qname.num_labels() {
        return None;
    }
    let prepared = ValidatedNsec3Set::new(nsec3_records, qname)?;
    let mut budget = Nsec3HashBudget::default();
    Some(unique_records(nsec3_wildcard_expansion_selection(
        &prepared,
        qname,
        closest_encloser_labels,
        &mut budget,
    )?))
}

fn nsec3_wildcard_expansion_selection<'a>(
    prepared: &ValidatedNsec3Set<'a>,
    qname: &Name,
    closest_encloser_labels: usize,
    budget: &mut Nsec3HashBudget,
) -> Option<[&'a Record; 2]> {
    let closest_encloser = qname.suffix(closest_encloser_labels);
    let next_closer = qname.suffix(closest_encloser_labels + 1);
    let closest_record = prepared.encloser(&closest_encloser, budget)?;
    let next_record = prepared.covering_record(&next_closer, budget)?;
    Some([closest_record, next_record])
}

/// An opt-out proof says only that the name, if present, is unsigned; callers must downgrade the
/// result to Insecure.
pub fn nsec3_denial_relies_on_opt_out(nsec3_records: &[Record], qname: &Name) -> bool {
    let Some(prepared) = ValidatedNsec3Set::new(nsec3_records, qname) else {
        return false;
    };
    let mut budget = Nsec3HashBudget::default();
    let Some((ce, _)) = prepared.closest_encloser_record(qname, &mut budget) else {
        return false;
    };
    let next_closer = qname.suffix(ce.num_labels() + 1);
    prepared
        .denial_relies_on_opt_out(&next_closer, &mut budget)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests;
