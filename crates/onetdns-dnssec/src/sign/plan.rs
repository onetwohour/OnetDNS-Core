use std::ops::Range;

use onetdns_core::parallel;
use onetdns_proto::canonical::{canonicalize, order, same_data, same_owner, same_rrset};
use onetdns_proto::{Name, RData, Record, RecordType};

use super::denial_chain::{nsec_record, DenialMode, Nsec3Chain};
use super::made_by_signing;
use super::reuse::{of_type, Owners, Reusable};
use super::signer::{signed_labels, ZoneSigner};
use crate::zonemd;

pub struct Plan<'a> {
    signer: &'a ZoneSigner,
    now: u64,
    records: Vec<Record>,
    pub(super) due: Vec<Unsigned>,
    /// It covers every other signature, so it is made last.
    digest: Option<Unsigned>,
    unchanged: bool,
}

pub(super) struct Unsigned {
    signature: usize,
    rrset: Range<usize>,
}

impl<'a> Plan<'a> {
    /// Signatures in `previous` are reused unverified, so it must be a zone this server signed.
    pub fn new(
        mut records: Vec<Record>,
        signer: &'a ZoneSigner,
        now: u64,
        mode: &DenialMode,
        previous: impl IntoIterator<Item = Record>,
    ) -> Self {
        let apex = &signer.owner;
        let (soa_ttl, denial_ttl) = soa_ttls(&records);
        records.retain(|record| !made_by_signing(record.rtype));
        zonemd::keep_computed(&mut records, apex);
        records.extend(signer.dnskey_records(soa_ttl));
        records.extend(signer.cds_cdnskey_records(soa_ttl));
        if let DenialMode::Nsec3(params) = mode {
            records.push(params.record(apex, denial_ttl));
        }
        canonicalize(&mut records);
        let mut plan = Self {
            signer,
            now,
            records: chained(records, apex, mode, denial_ttl),
            due: Vec::new(),
            digest: None,
            unchanged: false,
        };
        plan.reuse(previous.into_iter());
        plan
    }

    fn reuse(&mut self, previous: impl Iterator<Item = Record>) {
        let mut previous = Owners::new(previous);
        let apex = previous.at(&self.signer.owner);
        let reusable = Reusable::new(apex, self.signer, self.now);
        let mut delegations = Delegations::new(&self.signer.owner);
        let (mut at, mut same) = (0, 0);
        while let Some(owned) = self.records[at..].chunk_by(same_owner).next() {
            let place = delegations.place(owned);
            let owned = at..at + owned.len();
            at = owned.end;
            let held = previous.at(&self.records[owned.start].name);
            same += self.reuse_at(owned, place, held, &reusable);
        }
        self.unchanged = same == self.records.len() && same == previous.count();
    }

    fn reuse_at(
        &mut self,
        owned: Range<usize>,
        place: Place,
        held: &mut [Record],
        reusable: &Reusable,
    ) -> usize {
        let labels = signed_labels(&self.records[owned.start].name);
        let before_signatures = |record: &Record| record.rtype.0 < RecordType::RRSIG.0;
        let mut signature =
            owned.start + self.records[owned.clone()].partition_point(before_signatures);
        let (mut at, mut same) = (owned.start, 0);
        while at < owned.end {
            let rtype = self.records[at].rtype;
            let rrset = at..at + of_type(&self.records[at..owned.end], rtype).len();
            at = rrset.end;
            if rtype == RecordType::RRSIG {
                continue;
            }
            let kept = same_data(&self.records[rrset.clone()], of_type(held, rtype));
            same += if kept { rrset.len() } else { 0 };
            if !place.signs(rtype) {
                continue;
            }
            let ttl = self.records[rrset.start].ttl;
            let slot = &mut self.records[signature];
            slot.ttl = ttl;
            let reused = if kept {
                reusable.take(held, rtype, labels)
            } else {
                None
            };
            let is_reused = reused.is_some();
            same += usize::from(is_reused);
            slot.rdata = reused.unwrap_or_else(|| covering(rtype));
            let digests = zonemd::at_apex(&self.records[rrset.start], &self.signer.owner);
            let unsigned = Unsigned { signature, rrset };
            signature += 1;
            if digests {
                self.digest = Some(unsigned);
            } else if !is_reused {
                self.due.push(unsigned);
            }
        }
        same
    }

    pub fn is_unchanged(&self) -> bool {
        self.unchanged
    }

    pub fn sign(mut self) -> Vec<Record> {
        sign_all(std::slice::from_mut(&mut self));
        self.records
    }

    fn sign_digest(&mut self) {
        let digest = self.digest.take().filter(|_| !self.unchanged);
        if let Some(Unsigned { signature, rrset }) = digest {
            zonemd::write_digests(&mut self.records, rrset.clone());
            if let Some(made) = self.signer.signature(&self.records[rrset], self.now) {
                self.records[signature].rdata = made;
            }
        }
    }
}

/// A thread takes about as long to start as this many of the fastest signatures.
pub const SIGNATURES_PER_THREAD: usize = 32;

fn sign_all(plans: &mut [Plan]) {
    let starts: Vec<usize> = plans
        .iter()
        .scan(0, |next, plan| {
            let start = *next;
            *next += plan.due.len();
            Some(start)
        })
        .collect();
    let count = plans.iter().map(|plan| plan.due.len()).sum();
    let made = parallel::map(count, SIGNATURES_PER_THREAD, |at| {
        let of = starts.partition_point(|&start| start <= at) - 1;
        let plan = &plans[of];
        let rrset = plan.due[at - starts[of]].rrset.clone();
        plan.signer.signature(&plan.records[rrset], plan.now)
    });
    let mut made = made.into_iter();
    for plan in plans {
        for (due, made) in plan.due.drain(..).zip(&mut made) {
            if let Some(made) = made {
                plan.records[due.signature].rdata = made;
            }
        }
        plan.sign_digest();
    }
}

pub struct Batch<'a> {
    plans: Vec<Plan<'a>>,
    records: usize,
    enough: usize,
}

impl Default for Batch<'_> {
    fn default() -> Self {
        Self {
            plans: Vec::new(),
            records: 0,
            enough: 2 * SIGNATURES_PER_THREAD * parallel::cores(),
        }
    }
}

impl<'a> Batch<'a> {
    pub fn add(&mut self, plan: Plan<'a>) {
        self.records += plan.records.len();
        self.plans.push(plan);
    }

    /// More would only hold more memory.
    pub fn is_full(&self) -> bool {
        self.records >= self.enough
    }

    pub fn sign(&mut self) -> impl Iterator<Item = Vec<Record>> + use<'a> {
        self.records = 0;
        let mut plans = std::mem::take(&mut self.plans);
        sign_all(&mut plans);
        plans.into_iter().map(|plan| plan.records)
    }
}

/// RFC 9077: a denial's TTL is the lower of the SOA's TTL and its MINIMUM.
fn soa_ttls(records: &[Record]) -> (u32, u32) {
    records
        .iter()
        .find_map(|record| Some((record.ttl, record.negative_ttl()?)))
        .unwrap_or_default()
}

fn chained(records: Vec<Record>, apex: &Name, mode: &DenialMode, denial_ttl: u32) -> Vec<Record> {
    let owners = records.chunk_by(same_owner).count();
    let rrsets = records.chunk_by(same_rrset).count();
    let mut out = Vec::with_capacity(records.len() + rrsets + 2 * owners);
    let mut hashed = match mode {
        DenialMode::Nsec => None,
        DenialMode::Nsec3(params) => Some(Nsec3Chain::new(params, apex)),
    };
    let mut delegations = Delegations::new(apex);
    let mut types: Vec<u16> = Vec::new();
    let mut rest = records.into_iter();
    while let Some(owned) = rest.as_slice().chunk_by(same_owner).next() {
        let owner = owned[0].name.clone();
        let (count, place) = (owned.len(), delegations.place(owned));
        let low = owned.partition_point(|record| record.rtype.0 < RecordType::RRSIG.0);
        types.clear();
        types.extend(owned.iter().map(|record| record.rtype.0));
        types.dedup();
        types.retain(|rtype| place.lists(RecordType(*rtype)));
        let nsec = hashed.is_none() && place != Place::Child;
        let signed = |rtype: &&u16| place.signs(RecordType(**rtype));
        let signatures = types.iter().filter(signed).count() + usize::from(nsec);
        if signatures > 0 {
            types.push(RecordType::RRSIG.0);
        }
        if nsec {
            types.push(RecordType::NSEC.0);
        }
        types.sort_unstable();
        out.extend(rest.by_ref().take(low));
        out.extend(std::iter::repeat_n(unsigned(&owner), signatures));
        let after = &rest.as_slice()[count - low..];
        if nsec {
            let next = after
                .iter()
                .map(|record| &record.name)
                .find(|name| place != Place::Cut || !name.ends_with_ignore_case(&owner));
            out.push(nsec_record(
                &owner,
                next.unwrap_or(apex),
                &types,
                denial_ttl,
            ));
        } else if let Some(hashed) = hashed.as_mut().filter(|_| place != Place::Child) {
            hashed.add(&owner, &types);
        }
        out.extend(rest.by_ref().take(count - low));
    }
    if let Some(hashed) = hashed {
        for nsec3 in hashed.into_records(denial_ttl) {
            out.push(unsigned(&nsec3.name));
            out.push(nsec3);
        }
        out.sort_by(order);
    }
    out
}

fn unsigned(owner: &Name) -> Record {
    Record::new(owner.clone(), 0, RData::Unknown(46, Vec::new()))
}

fn covering(rtype: RecordType) -> RData {
    RData::Unknown(46, rtype.0.to_be_bytes().to_vec())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Zone,
    Cut,
    Child,
}

impl Place {
    fn lists(self, rtype: RecordType) -> bool {
        match self {
            Place::Zone => true,
            Place::Cut => matches!(rtype, RecordType::NS | RecordType::DS),
            Place::Child => false,
        }
    }

    fn signs(self, rtype: RecordType) -> bool {
        match self {
            Place::Zone => true,
            Place::Cut => matches!(rtype, RecordType::DS | RecordType::NSEC),
            Place::Child => false,
        }
    }
}

/// Owners come in canonical order, so all below a delegation follow it.
struct Delegations<'a> {
    apex: &'a Name,
    cut: Option<Name>,
}

impl<'a> Delegations<'a> {
    fn new(apex: &'a Name) -> Self {
        Self { apex, cut: None }
    }

    fn place(&mut self, owned: &[Record]) -> Place {
        let owner = &owned[0].name;
        if (self.cut.as_ref()).is_some_and(|cut| owner.ends_with_ignore_case(cut)) {
            return Place::Child;
        }
        if of_type(owned, RecordType::NS).is_empty() || owner.eq_ignore_case(self.apex) {
            return Place::Zone;
        }
        self.cut = Some(owner.clone());
        Place::Cut
    }
}
