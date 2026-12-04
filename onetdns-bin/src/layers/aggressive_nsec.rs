//! RFC 8198: synthesizes negative answers from cached NSEC and NSEC3 proofs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::{BoundedMap, MutexExt};
use onetdns_proto::{Edns, Message, Name, RData, Record, RecordType, ResponseCode};

use super::{
    answer_message, is_zone_ancestor, name_class_key, nsec3_has_optout, outcome_to_option,
    retarget_message, suffix_starts, with_dnssec_records,
};
use crate::cache::ReadMostly;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// One RRset with the signatures over it, each record with its expiry. Versions of a zone share it.
struct Proof {
    owner: Name,
    rtype: RecordType,
    /// The owner hash of an NSEC3; empty for other types.
    hash: Box<[u8]>,
    records: Vec<(Record, Instant)>,
    signatures: Vec<(Record, Instant)>,
    /// When the last record expires.
    expiry: Instant,
}

impl Proof {
    /// None without records, or for an NSEC3 whose owner is not a hash.
    fn new(records: Vec<(Record, Instant)>, signatures: Vec<(Record, Instant)>) -> Option<Self> {
        let first = &records.first()?.0;
        let hash = if first.rtype == RecordType::NSEC3 {
            onetdns_dnssec::base32hex_decode_pub(first.name.labels().next()?)?.into()
        } else {
            Box::default()
        };
        let expiry = records.iter().map(|(_, expiry)| *expiry).max()?;
        Some(Self {
            owner: first.name.clone(),
            rtype: first.rtype,
            hash,
            records,
            signatures,
            expiry,
        })
    }

    /// Records and signatures, as the store counts them.
    fn len(&self) -> usize {
        self.records.len() + self.signatures.len()
    }

    fn expired(&self, now: Instant) -> bool {
        self.expiry <= now
    }
}

/// TTLs set to the time left until expiry; expired records are left out.
fn aged(records: &[(Record, Instant)], now: Instant) -> impl Iterator<Item = Record> + '_ {
    records
        .iter()
        .filter(move |(_, expiry)| *expiry > now)
        .map(move |(record, expiry)| {
            let mut record = record.clone();
            record.ttl = expiry.saturating_duration_since(now).as_secs() as u32;
            record
        })
}

/// A chunk splits past twice this.
const CHUNK: usize = 32;

/// Proofs in sorted order, in chunks that versions of a zone share: a write copies the chunk it
/// changes and the list of chunks, not every proof.
#[derive(Clone, Default)]
struct Chunks {
    chunks: Vec<Arc<[Arc<Proof>]>>,
    /// Records and signatures held, expired ones included until they are dropped.
    records: usize,
    /// No proof held expires before this.
    next_expiry: Option<Instant>,
}

impl Chunks {
    /// The chunk and place of the first proof not before the target; `order` compares a proof
    /// with the target.
    fn locate(&self, order: &impl Fn(&Proof) -> std::cmp::Ordering) -> (usize, usize) {
        let before = |proof: &Arc<Proof>| order(proof) == std::cmp::Ordering::Less;
        let chunk = self
            .chunks
            .partition_point(|chunk| chunk.last().is_some_and(before));
        let place = self
            .chunks
            .get(chunk)
            .map_or(0, |chunk| chunk.partition_point(before));
        (chunk, place)
    }

    fn exact(&self, order: impl Fn(&Proof) -> std::cmp::Ordering) -> Option<&Proof> {
        let (chunk, place) = self.locate(&order);
        let proof = self.chunks.get(chunk)?.get(place)?;
        (order(proof) == std::cmp::Ordering::Equal).then_some(&**proof)
    }

    /// The last proof before the target, or the last of all when none is: denial chains wrap.
    fn before(&self, order: impl Fn(&Proof) -> std::cmp::Ordering) -> Option<&Proof> {
        let proof = match self.locate(&order) {
            (0, 0) => self.chunks.last()?.last(),
            (chunk, 0) => self.chunks[chunk - 1].last(),
            (chunk, place) => self.chunks[chunk].get(place - 1),
        }?;
        Some(&**proof)
    }

    fn first(&self) -> Option<&Proof> {
        Some(&**self.chunks.first()?.first()?)
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = &Proof> {
        self.chunks
            .iter()
            .flat_map(|chunk| chunk.iter().map(|proof| &**proof))
    }

    /// Puts `proof` in order, in place of an equal one. Expired proofs in the chunk it lands in go
    /// as well.
    fn put(
        &mut self,
        proof: Arc<Proof>,
        order: impl Fn(&Proof) -> std::cmp::Ordering,
        now: Instant,
    ) {
        let index = self
            .chunks
            .partition_point(|chunk| {
                chunk
                    .last()
                    .is_some_and(|last| order(last) == std::cmp::Ordering::Less)
            })
            .min(self.chunks.len().saturating_sub(1));
        let mut proofs = Vec::with_capacity(CHUNK * 2 + 1);
        for kept in self
            .chunks
            .get(index)
            .into_iter()
            .flat_map(|chunk| chunk.iter())
        {
            if kept.expired(now) {
                self.records = self.records.saturating_sub(kept.len());
            } else {
                proofs.push(kept.clone());
            }
        }
        self.records += proof.len();
        self.next_expiry = Some(
            self.next_expiry
                .map_or(proof.expiry, |next| next.min(proof.expiry)),
        );
        match proofs.binary_search_by(|kept| order(kept)) {
            Ok(place) => {
                self.records = self.records.saturating_sub(proofs[place].len());
                proofs[place] = proof;
            }
            Err(place) => proofs.insert(place, proof),
        }
        let tail = (proofs.len() > CHUNK * 2).then(|| proofs.split_off(proofs.len() / 2));
        if index < self.chunks.len() {
            self.chunks[index] = proofs.into();
        } else {
            self.chunks.push(proofs.into());
        }
        if let Some(tail) = tail {
            self.chunks.insert(index + 1, tail.into());
        }
    }

    /// Drops every expired proof.
    fn purge(&mut self, now: Instant) {
        let mut kept = Chunks::default();
        let mut proofs = Vec::with_capacity(CHUNK);
        for proof in self.chunks.iter().flat_map(|chunk| chunk.iter()) {
            if proof.expired(now) {
                continue;
            }
            kept.records += proof.len();
            kept.next_expiry = Some(
                kept.next_expiry
                    .map_or(proof.expiry, |next| next.min(proof.expiry)),
            );
            proofs.push(proof.clone());
            if proofs.len() == CHUNK {
                kept.chunks.push(std::mem::take(&mut proofs).into());
            }
        }
        if !proofs.is_empty() {
            kept.chunks.push(proofs.into());
        }
        *self = kept;
    }
}

/// Denial proofs collected from one zone. Cloning it copies only chunk pointers, so a write costs
/// the same whatever the zone holds.
#[derive(Clone, Default)]
struct NsecZoneEntry {
    /// Source of the negative TTL.
    soa: Option<Arc<Proof>>,
    /// By owner name in canonical order.
    nsec: Chunks,
    /// By owner hash.
    nsec3: Chunks,
    /// Hash algorithm, iterations, and salt that every stored NSEC3 shares. Mixing parameters would
    /// deny names that exist, or the reverse.
    nsec3_parameters: Option<(u8, u16, Vec<u8>)>,
}

impl NsecZoneEntry {
    fn records(&self) -> usize {
        self.soa.as_ref().map_or(0, |soa| soa.len()) + self.nsec.records + self.nsec3.records
    }

    /// Replaces the stored RRset of the same owner and type. An NSEC3 with other parameters
    /// replaces every stored NSEC3.
    fn put(&mut self, proof: Arc<Proof>, now: Instant) {
        let target = proof.clone();
        match proof.rtype {
            RecordType::SOA => self.soa = Some(proof),
            RecordType::NSEC => self.nsec.put(
                proof,
                |kept| onetdns_dnssec::canonical_name_cmp(&kept.owner, &target.owner),
                now,
            ),
            RecordType::NSEC3 => {
                let Some(nsec3) = proof
                    .records
                    .first()
                    .and_then(|(record, _)| onetdns_dnssec::Nsec3::from_record(record))
                else {
                    return;
                };
                let parameters = (nsec3.hash_alg, nsec3.iterations, nsec3.salt);
                if self.nsec3_parameters.as_ref() != Some(&parameters) {
                    self.nsec3 = Chunks::default();
                    self.nsec3_parameters = Some(parameters);
                }
                self.nsec3
                    .put(proof, |kept| kept.hash.as_ref().cmp(&target.hash), now);
            }
            _ => {}
        }
    }

    /// Drops expired proofs, when any are held.
    fn purge(&mut self, now: Instant) {
        for chunks in [&mut self.nsec, &mut self.nsec3] {
            if chunks.next_expiry.is_some_and(|next| next <= now) {
                chunks.purge(now);
            }
        }
    }

    #[cfg(test)]
    fn stored(&self) -> impl Iterator<Item = &Record> {
        self.soa
            .as_deref()
            .into_iter()
            .chain(self.nsec.iter())
            .chain(self.nsec3.iter())
            .flat_map(|proof| proof.records.iter().chain(&proof.signatures))
            .map(|(record, _)| record)
    }

    fn nsec_exact(&self, name: &Name) -> Option<&Proof> {
        self.nsec
            .exact(|kept| onetdns_dnssec::canonical_name_cmp(&kept.owner, name))
    }

    fn nsec_covering(&self, name: &Name) -> Option<&Proof> {
        let proof = self
            .nsec
            .before(|kept| onetdns_dnssec::canonical_name_cmp(&kept.owner, name))?;
        let (record, _) = proof.records.first()?;
        let nsec = onetdns_dnssec::Nsec::from_record(record)?;
        onetdns_dnssec::nsec_covers(&record.name, &nsec.next, name).then_some(proof)
    }

    fn nsec3_exact(&self, hash: &[u8]) -> Option<&Proof> {
        self.nsec3.exact(|kept| kept.hash.as_ref().cmp(hash))
    }

    fn nsec3_covering(&self, hash: &[u8]) -> Option<&Proof> {
        let proof = self.nsec3.before(|kept| kept.hash.as_ref().cmp(hash))?;
        let (record, _) = proof.records.first()?;
        let nsec3 = onetdns_dnssec::Nsec3::from_record(record)?;
        onetdns_dnssec::hash_covers_pub(&proof.hash, &nsec3.next_hashed, hash).then_some(proof)
    }

    /// The NSEC and NSEC3 RRsets that may prove `qname` absent.
    fn denial_candidates(&self, qname: &Name) -> (Vec<&Proof>, Vec<&Proof>) {
        let mut nsecs = Vec::with_capacity(5);
        Self::push(&mut nsecs, self.nsec_exact(qname));
        if let Some((closest, proof)) = (0..qname.num_labels()).rev().find_map(|labels| {
            let candidate = qname.suffix(labels);
            self.nsec_exact(&candidate).map(|proof| (candidate, proof))
        }) {
            Self::push(&mut nsecs, Some(proof));
            let next_closer = qname.suffix(closest.num_labels() + 1);
            Self::push(&mut nsecs, self.nsec_covering(&next_closer));
            if let Some(wildcard) = wildcard_name(&closest) {
                Self::push(&mut nsecs, self.nsec_exact(&wildcard));
                Self::push(&mut nsecs, self.nsec_covering(&wildcard));
            }
        }

        let mut nsec3s = Vec::with_capacity(5);
        let Some((_, iterations, salt)) = self
            .nsec3_parameters
            .as_ref()
            .filter(|(_, iterations, _)| *iterations <= onetdns_dnssec::MAX_NSEC3_ITERATIONS)
            .filter(|_| self.nsec3.first().is_some())
        else {
            return (nsecs, nsec3s);
        };
        let (salt, iterations) = (salt.as_slice(), *iterations);
        let mut hash_budget = onetdns_dnssec::Nsec3HashBudget::default();
        let Some(qhash) = hash_budget.hash(qname, salt, iterations) else {
            return (nsecs, Vec::new());
        };
        Self::push(&mut nsec3s, self.nsec3_exact(&qhash));
        let mut closest_match = None;
        for labels in (0..qname.num_labels()).rev() {
            let candidate = qname.suffix(labels);
            let Some(hash) = hash_budget.hash(&candidate, salt, iterations) else {
                return (nsecs, Vec::new());
            };
            if let Some(proof) = self.nsec3_exact(&hash) {
                closest_match = Some((candidate, proof));
                break;
            }
        }
        if let Some((closest, proof)) = closest_match {
            Self::push(&mut nsec3s, Some(proof));
            let next_closer = qname.suffix(closest.num_labels() + 1);
            let Some(next_hash) = hash_budget.hash(&next_closer, salt, iterations) else {
                return (nsecs, Vec::new());
            };
            Self::push(&mut nsec3s, self.nsec3_covering(&next_hash));
            if let Some(wildcard) = wildcard_name(&closest) {
                let Some(wildcard_hash) = hash_budget.hash(&wildcard, salt, iterations) else {
                    return (nsecs, Vec::new());
                };
                Self::push(&mut nsec3s, self.nsec3_exact(&wildcard_hash));
                Self::push(&mut nsec3s, self.nsec3_covering(&wildcard_hash));
            }
        }
        (nsecs, nsec3s)
    }

    /// Skips duplicates.
    fn push<'a>(proofs: &mut Vec<&'a Proof>, proof: Option<&'a Proof>) {
        if let Some(proof) = proof {
            if !proofs.iter().any(|kept| std::ptr::eq(*kept, proof)) {
                proofs.push(proof);
            }
        }
    }
}

/// Groups records into RRsets with the signatures over them; None when an RRset has no signature
/// valid now. A signature over an RRset the response does not carry is dropped: kept, it could
/// pair with an older copy it never signed.
fn signed_proofs(eligible: Vec<Record>, now: Instant) -> Option<Vec<Arc<Proof>>> {
    let now_secs = onetdns_core::unix_now() as u32;
    let mut keyed: Vec<(Vec<u8>, u16, bool, Record)> = eligible
        .into_iter()
        .map(|record| {
            let (covered, valid) = if record.rtype == RecordType::RRSIG {
                onetdns_dnssec::Rrsig::from_record(&record).map_or(
                    (record.rtype.0, false),
                    |signature| {
                        let valid = onetdns_dnssec::rrsig_time_valid(&signature, now_secs);
                        (signature.type_covered, valid)
                    },
                )
            } else {
                (record.rtype.0, false)
            };
            (record.name.canonical_key(), covered, valid, record)
        })
        .collect();
    keyed.sort_by(|left, right| (&left.0, left.1).cmp(&(&right.0, right.1)));
    let mut proofs = Vec::new();
    let mut records = Vec::new();
    let mut signatures = Vec::new();
    let mut signed = false;
    let mut keyed = keyed.into_iter().peekable();
    while let Some((owner, covered, valid, record)) = keyed.next() {
        signed |= valid;
        let expiry = now + Duration::from_secs(u64::from(record.ttl));
        if record.rtype == RecordType::RRSIG {
            signatures.push((record, expiry));
        } else {
            records.push((record, expiry));
        }
        if keyed
            .peek()
            .is_none_or(|next| next.0 != owner || next.1 != covered)
        {
            if !records.is_empty() && !signed {
                return None;
            }
            proofs.extend(
                Proof::new(
                    std::mem::take(&mut records),
                    std::mem::take(&mut signatures),
                )
                .map(Arc::new),
            );
            signed = false;
        }
    }
    Some(proofs)
}

/// `*.encloser`.
fn wildcard_name(encloser: &Name) -> Option<Name> {
    let mut labels = Vec::with_capacity(encloser.labels().len() + 1);
    labels.push(b"*".to_vec());
    labels.extend(encloser.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).ok()
}

/// A stored zone. Never changed in place: a write builds a new one, so queries read it without a
/// lock.
struct NsecZone {
    entry: NsecZoneEntry,
    /// Set by queries that use the zone, so eviction gives it a second chance.
    used: AtomicBool,
}

impl NsecZone {
    /// The rcode, the SOA with the denial proofs, and their signatures.
    fn synthesize(
        &self,
        qname: &Name,
        qtype: RecordType,
        now: Instant,
    ) -> Option<(u16, Vec<Record>, Vec<Record>)> {
        if !self.used.load(Ordering::Relaxed) {
            self.used.store(true, Ordering::Relaxed);
        }
        let zone = &self.entry;
        let (nsec_proofs, nsec3_proofs) = zone.denial_candidates(qname);
        let nsecs: Vec<Record> = nsec_proofs
            .iter()
            .flat_map(|proof| aged(&proof.records, now))
            .collect();
        let nsec3s: Vec<Record> = nsec3_proofs
            .iter()
            .flat_map(|proof| aged(&proof.records, now))
            .collect();
        let soa_proof = zone.soa.as_deref()?;
        let soa = aged(&soa_proof.records, now).next()?;
        let (rcode, denial) = onetdns_dnssec::nsec_name_nonexistent_proof(&nsecs, qname)
            .map(|proof| (ResponseCode::NXDomain.0, proof))
            .or_else(|| {
                onetdns_dnssec::nsec_nodata_proof(&nsecs, qname, qtype.0)
                    .map(|proof| (ResponseCode::NoError.0, proof))
            })
            .or_else(|| {
                onetdns_dnssec::nsec3_nodata_proof(&nsec3s, qname, qtype.0)
                    .map(|proof| (ResponseCode::NoError.0, proof))
            })
            .or_else(|| {
                let (proof, relies_on_opt_out) =
                    onetdns_dnssec::nsec3_name_nonexistent_proof_status(&nsec3s, qname)?;
                (!relies_on_opt_out).then_some((ResponseCode::NXDomain.0, proof))
            })?;
        let mut proof = Vec::with_capacity(1 + denial.len());
        proof.push(soa);
        proof.extend(denial);
        let mut signatures = Vec::with_capacity(proof.len());
        for covered in &proof {
            let rrset = std::iter::once(soa_proof)
                .chain(nsec_proofs.iter().copied())
                .chain(nsec3_proofs.iter().copied())
                .find(|rrset| {
                    rrset.rtype == covered.rtype && rrset.owner.eq_ignore_case(&covered.name)
                })?;
            let before = signatures.len();
            signatures.extend(aged(&rrset.signatures, now));
            if signatures.len() == before {
                return None;
            }
        }
        Some((rcode, proof, signatures))
    }
}

/// Written only with the store lock held.
struct NsecStore {
    /// Record count of each zone; a whole zone is evicted at a time.
    order: BoundedMap<Box<[u8]>, usize>,
    records: usize,
}

/// One proof covers a whole span of names, so other names in it are answered without asking.
///
/// Only validated proofs are stored: synthesizing from unvalidated ones would spread a "does not
/// exist" someone planted.
pub struct AggressiveNsecLayer {
    inner: Arc<dyn Resolver>,
    /// Keyed by `name_class_key` of the zone apex.
    zones: ReadMostly<NsecZone>,
    store: Mutex<NsecStore>,

    /// Total records.
    cap: usize,
    /// Records one zone may hold.
    per_zone: usize,
    neg_min_ttl: u32,
    neg_max_ttl: u32,
}

impl AggressiveNsecLayer {
    pub fn new(inner: Arc<dyn Resolver>, cap: usize, neg_min_ttl: u32, neg_max_ttl: u32) -> Self {
        let cap = cap.max(1);
        Self {
            inner,
            zones: ReadMostly::new(cap),
            store: Mutex::new(NsecStore {
                order: BoundedMap::new(cap),
                records: 0,
            }),
            cap,
            per_zone: cap.min(4096),
            neg_min_ttl,
            neg_max_ttl,
        }
    }

    /// Stores validated denial proofs, skipping records with TTL 0, which would synthesize from an
    /// already expired proof.
    fn maybe_cache(&self, response: &Message) {
        if !response.header.authentic_data {
            return;
        }
        let rcode = response.header.rcode;
        let negative = rcode == ResponseCode::NXDomain.0
            || (rcode == ResponseCode::NoError.0
                && !crate::cache::has_requested_answer(response, &response.answers));
        if !negative {
            return;
        }
        let Some(signature_ttl) = crate::cache::dnssec_ttl_cap(
            &response.answers,
            &response.authorities,
            &response.additionals,
        ) else {
            return;
        };
        if signature_ttl == 0 {
            return;
        }
        let Some(qclass) = response.questions.first().map(|question| question.qclass) else {
            return;
        };
        let mut soa_records = response
            .authorities
            .iter()
            .filter(|record| record.class == qclass && record.rtype == RecordType::SOA);
        let Some(soa_record) = soa_records.next() else {
            return;
        };
        if soa_records.next().is_some() {
            return;
        }
        let RData::Soa(soa) = &soa_record.rdata else {
            return;
        };
        let negative_ttl = soa_record
            .ttl
            .min(soa.minimum)
            .clamp(self.neg_min_ttl, self.neg_max_ttl)
            .min(signature_ttl);
        if negative_ttl == 0 {
            return;
        }
        let eligible: Vec<Record> = response
            .authorities
            .iter()
            .filter(|record| {
                record.class == qclass
                    && is_zone_ancestor(&soa_record.name, &record.name)
                    && match record.rtype {
                        RecordType::SOA => record.name.eq_ignore_case(&soa_record.name),
                        RecordType::NSEC | RecordType::NSEC3 => true,
                        RecordType::RRSIG => onetdns_dnssec::Rrsig::from_record(record)
                            .is_some_and(|signature| {
                                matches!(
                                    RecordType(signature.type_covered),
                                    RecordType::SOA | RecordType::NSEC | RecordType::NSEC3
                                )
                            }),
                        _ => false,
                    }
            })
            .cloned()
            .map(|mut record| {
                record.ttl = record
                    .ttl
                    .clamp(self.neg_min_ttl, self.neg_max_ttl)
                    .min(negative_ttl);
                record
            })
            .collect();
        if eligible.is_empty()
            || eligible.len() > self.per_zone
            || eligible.iter().any(|record| record.ttl == 0)
        {
            return;
        }
        let Some(denied_name) = crate::cache::terminal_answer_name(response, &response.answers)
        else {
            return;
        };
        let nsec: Vec<Record> = eligible
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC)
            .cloned()
            .collect();
        let nsec3: Vec<Record> = eligible
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC3)
            .cloned()
            .collect();
        let denial_is_replayable = if rcode == ResponseCode::NXDomain.0 {
            onetdns_dnssec::prove_name_nonexistent(&nsec, &denied_name)
                || !nsec3_has_optout(&nsec3)
                    && onetdns_dnssec::prove_name_nonexistent_nsec3(&nsec3, &denied_name)
        } else {
            onetdns_dnssec::prove_nodata(&nsec, &denied_name, response.questions[0].qtype.0)
                || onetdns_dnssec::prove_nodata_nsec3(
                    &nsec3,
                    &denied_name,
                    response.questions[0].qtype.0,
                )
        };
        if !denial_is_replayable {
            return;
        }
        let mut zone_name = [0u8; 257];
        let Some(zone_name) = name_class_key(&soa_record.name, qclass, &mut zone_name) else {
            return;
        };
        let now = Instant::now();
        let Some(proofs) = signed_proofs(eligible, now) else {
            return;
        };
        let build = |stored: Option<&NsecZone>| {
            let mut zone =
                stored.map_or_else(NsecZoneEntry::default, |stored| stored.entry.clone());
            for proof in &proofs {
                zone.put(proof.clone(), now);
            }
            if zone.records() > self.per_zone {
                zone.purge(now);
            }
            zone
        };
        // Built outside the lock; rebuilt under it only when another write replaced the zone.
        let stored = self.zones.get(zone_name);
        let mut zone = build(stored.as_deref());
        let mut store = self.store.lock_recover();
        let latest = self.zones.get(zone_name);
        if latest.as_ref().map(Arc::as_ptr) != stored.as_ref().map(Arc::as_ptr) {
            zone = build(latest.as_deref());
        }
        let held = store.order.peek(zone_name).copied().unwrap_or(0);
        store.records = store.records.saturating_sub(held);
        if store.records.saturating_add(zone.records()) > self.cap {
            zone.purge(now);
        }
        if zone.records() > self.per_zone {
            store.order.pop(zone_name);
            self.zones.remove(zone_name);
            return;
        }
        while store.records.saturating_add(zone.records()) > self.cap {
            let zones = &self.zones;
            let Some((evicted, size)) = store.order.evict_with(|key, _| {
                zones
                    .with(key, |zone| zone.used.swap(false, Ordering::Relaxed))
                    .unwrap_or(false)
            }) else {
                self.zones.remove(zone_name);
                return;
            };
            if *evicted != *zone_name {
                store.records = store.records.saturating_sub(size);
            }
            self.zones.remove(&evicted);
        }
        store.records += zone.records();
        store.order.put(zone_name.into(), zone.records());
        self.zones.insert(
            zone_name,
            Arc::new(NsecZone {
                entry: zone,
                used: AtomicBool::new(false),
            }),
        );
    }

    /// None without a covering proof.
    fn try_synthesize(&self, request: &Message) -> Option<Message> {
        let question = request.questions.first()?;
        let qname = &question.name;
        let qtype = question.qtype;
        let now = Instant::now();
        let mut key = [0u8; 257];
        let key = name_class_key(qname, question.qclass, &mut key)?;
        // The longest stored zone answers or nothing does; a shorter one is not tried.
        let (rcode, mut proof, signatures) = suffix_starts(key).find_map(|start| {
            self.zones
                .with(&key[start..], |zone| zone.synthesize(qname, qtype, now))
        })??;
        let dnssec_ok = request
            .opt()
            .and_then(Edns::from_record)
            .is_some_and(|edns| edns.dnssec_ok);
        if dnssec_ok {
            proof.extend(signatures);
        } else {
            proof.truncate(1);
        }
        let mut message = answer_message(request.header.id, qname.clone(), qtype, vec![]);
        message.header.rcode = rcode;
        message.header.authentic_data = true;
        message.authorities = proof;
        Some(retarget_message(message, request))
    }
}

impl Resolver for AggressiveNsecLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    /// Synthesizes when it can; otherwise asks and stores the proofs.
    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if req.questions.is_empty() {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        }
        if let Some(synth) = self.try_synthesize(req) {
            return ResolveOutcome::Response(synth);
        }
        let mut resp = match self.inner.resolve_outcome(&with_dnssec_records(req)) {
            ResolveOutcome::Response(resp) => resp,

            failure => return failure,
        };
        self.maybe_cache(&resp);
        crate::native::strip_dnssec_unless_requested(req, &mut resp);
        ResolveOutcome::Response(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::test_support::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use onetdns_core::MutexExt;
    use onetdns_proto::{DnsClass, Edns, Message, Name, RData, Record, RecordType, ResponseCode};

    use crate::layers::answer_message;
    use crate::native::Resolver;

    fn zone_key(zone: &str) -> Vec<u8> {
        let mut key = [0u8; 257];
        name_class_key(&Name::from_str(zone).unwrap(), DnsClass::IN, &mut key)
            .unwrap()
            .to_vec()
    }

    fn nsec3_nodata_record(name: &str, zone: &str, salt: &[u8]) -> Record {
        let qname = Name::from_str(name).unwrap();
        let hash = onetdns_dnssec::nsec3_hash(&qname, salt, 0);
        let owner = Name::from_str(&format!(
            "{}.{}",
            onetdns_dnssec::base32hex_encode(&hash),
            zone
        ))
        .unwrap();
        let mut rdata = vec![1, 0, 0, 0, salt.len() as u8];
        rdata.extend_from_slice(salt);
        rdata.push(20);
        rdata.extend_from_slice(&[0; 20]);
        rdata.extend_from_slice(&[0, 6, 0x40, 0, 0, 0, 0, 0x02]);
        Record::new(owner, 3600, RData::Unknown(RecordType::NSEC3.0, rdata))
    }

    /// Answers with a negative response carrying a proof.
    struct NsecNx {
        ad: bool,
        calls: AtomicU32,
    }
    impl Resolver for NsecNx {
        fn resolve(&self, req: &Message) -> Option<Message> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first()?;
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            m.header.rcode = ResponseCode::NXDomain.0;
            m.header.authentic_data = self.ad;
            m.authorities = with_rrsigs(vec![
                soa_record("example.com"),
                nsec_record("example.com", "a.example.com", &[6, 47]),
                nsec_record("a.example.com", "c.example.com", &[1, 47]),
            ]);
            Some(m)
        }
    }

    #[test]
    fn aggressive_nsec_synthesizes_nxdomain() {
        let inner = Arc::new(NsecNx {
            ad: true,
            calls: AtomicU32::new(0),
        });
        let layer = AggressiveNsecLayer::new(inner.clone(), 16, 0, 86_400);

        let r1 = layer
            .resolve(&query("b.example.com", RecordType::A))
            .unwrap();
        assert_eq!(r1.header.rcode, ResponseCode::NXDomain.0);
        assert_eq!(inner.calls.load(Ordering::SeqCst), 1);

        let r2 = layer
            .resolve(&query("b2.example.com", RecordType::A))
            .unwrap();
        assert_eq!(r2.header.rcode, ResponseCode::NXDomain.0, "합성 NXDOMAIN");
        assert!(r2.header.authentic_data, "합성도 AD=1");
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            1,
            "두 번째는 inner 미호출(합성)"
        );
        assert_eq!(r2.authorities.len(), 1, "DO=0이면 SOA만 반환");
        assert_eq!(r2.authorities[0].rtype, RecordType::SOA);

        let mut dnssec_query = query("b3.example.com", RecordType::AAAA);
        dnssec_query.additionals.push(
            Edns {
                dnssec_ok: true,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
        let r3 = layer.resolve(&dnssec_query).unwrap();
        assert!(r3
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::NSEC));
        assert!(r3
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG));
        assert_eq!(r3.questions.len(), 1);
        assert!(r3.questions[0]
            .name
            .eq_ignore_case(&dnssec_query.questions[0].name));
        assert_eq!(r3.questions[0].qtype, dnssec_query.questions[0].qtype);
        assert_eq!(r3.questions[0].qclass, dnssec_query.questions[0].qclass);
        assert_eq!(inner.calls.load(Ordering::SeqCst), 1);

        let mut other_class = query("b4.example.com", RecordType::A);
        other_class.questions[0].qclass = DnsClass(3);
        layer.resolve(&other_class).unwrap();
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            2,
            "IN denial proof를 다른 QCLASS에 재사용하면 안 됨"
        );
    }

    #[test]
    /// Doing so would spread what someone planted.
    fn aggressive_nsec_skips_unvalidated() {
        let inner = Arc::new(NsecNx {
            ad: false,
            calls: AtomicU32::new(0),
        });
        let layer = AggressiveNsecLayer::new(inner.clone(), 16, 0, 86_400);
        layer.resolve(&query("b.example.com", RecordType::A));
        layer.resolve(&query("b2.example.com", RecordType::A));
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            2,
            "AD=0은 캐시 안 함 → 매번 inner"
        );
    }

    #[test]
    fn aggressive_nsec_respects_soa_negative_ttl() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 0, 86_400);
        let mut soa = soa_record("example.com");
        let RData::Soa(soa_data) = &mut soa.rdata else {
            panic!("SOA fixture");
        };
        soa_data.minimum = 2;
        let mut response = answer_message(
            1,
            Name::from_str("b.example.com").unwrap(),
            RecordType::A,
            vec![],
        );
        response.header.rcode = ResponseCode::NXDomain.0;
        response.header.authentic_data = true;
        response.authorities = with_rrsigs(vec![
            soa,
            nsec_record("example.com", "a.example.com", &[6, 47]),
            nsec_record("a.example.com", "c.example.com", &[1, 47]),
        ]);
        layer.maybe_cache(&response);

        let synthesized = layer
            .try_synthesize(&query("b2.example.com", RecordType::A))
            .expect("검증된 NSEC 합성");
        assert!(
            synthesized.authorities.iter().all(|record| record.ttl <= 2),
            "부정 증명은 SOA MINIMUM을 넘기면 안 됨: {:?}",
            synthesized.authorities
        );
    }

    #[test]
    fn aggressive_nsec_honors_configured_negative_ttl_bounds() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 5, 5);
        let mut soa = soa_record("example.com");
        let RData::Soa(soa_data) = &mut soa.rdata else {
            panic!("SOA fixture");
        };
        soa_data.minimum = 2;
        let mut response = answer_message(
            1,
            Name::from_str("b.example.com").unwrap(),
            RecordType::A,
            vec![],
        );
        response.header.rcode = ResponseCode::NXDomain.0;
        response.header.authentic_data = true;
        response.authorities = with_rrsigs(vec![
            soa,
            nsec_record("example.com", "a.example.com", &[6, 47]),
            nsec_record("a.example.com", "c.example.com", &[1, 47]),
        ]);
        layer.maybe_cache(&response);

        let synthesized = layer
            .try_synthesize(&query("b2.example.com", RecordType::A))
            .expect("설정 범위로 저장한 NSEC 합성");
        assert!(
            synthesized
                .authorities
                .iter()
                .all(|record| (3..=5).contains(&record.ttl)),
            "neg_min_ttl/neg_max_ttl 범위를 적용해야 함: {:?}",
            synthesized.authorities
        );
    }

    #[test]
    /// A validated terminal proof after a CNAME is reused under the negative TTL policy too.
    fn aggressive_nsec_learns_proof_from_cname_to_nodata() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 0, 7);
        let alias = Name::from_str("alias.example.com").unwrap();
        let target = Name::from_str("target.example.com").unwrap();
        let mut response = answer_message(
            1,
            alias.clone(),
            RecordType::A,
            vec![Record::new(alias, 3_600, RData::Cname(target.clone()))],
        );
        response.header.authentic_data = true;
        response.authorities = with_rrsigs(vec![
            soa_record("example.com"),
            nsec_record("target.example.com", "z.example.com", &[28, 47]),
        ]);

        layer.maybe_cache(&response);

        let synthesized = layer
            .try_synthesize(&query("target.example.com", RecordType::A))
            .expect("CNAME terminal의 검증된 NODATA proof 재사용");
        assert_eq!(synthesized.header.rcode, ResponseCode::NoError.0);
        assert!(synthesized.answers.is_empty());
        assert!(synthesized.authorities.iter().all(|record| record.ttl <= 7));
    }

    #[test]
    /// A signature expiring before the configured floor wins.
    fn aggressive_nsec_dnssec_cap_overrides_configured_minimum() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 120, 120);
        let mut response = answer_message(
            1,
            Name::from_str("b.example.com").unwrap(),
            RecordType::A,
            vec![],
        );
        response.header.rcode = ResponseCode::NXDomain.0;
        response.header.authentic_data = true;
        let records = vec![
            soa_record("example.com"),
            nsec_record("example.com", "a.example.com", &[6, 47]),
            nsec_record("a.example.com", "c.example.com", &[1, 47]),
        ];
        response.authorities = records.clone();
        response.authorities.extend(
            records
                .iter()
                .map(|record| rrsig_record_with_lifetime(record, 60)),
        );
        layer.maybe_cache(&response);

        let synthesized = layer
            .try_synthesize(&query("b2.example.com", RecordType::A))
            .expect("configured minimum must not suppress a valid DNSSEC proof");
        assert!(
            synthesized
                .authorities
                .iter()
                .all(|record| record.ttl <= 60),
            "cryptographic lifetime must override neg_min_ttl: {:?}",
            synthesized.authorities
        );
    }

    #[test]
    fn a_denial_is_stored_only_when_every_rrset_has_a_current_signature() {
        let not_yet_valid = |record: &Record| {
            let now = onetdns_core::unix_now() as u32;
            let signature = onetdns_dnssec::Rrsig {
                type_covered: record.rtype.0,
                algorithm: 13,
                labels: record.name.num_labels() as u8,
                original_ttl: record.ttl,
                expiration: now.wrapping_add(7200),
                inception: now.wrapping_add(3600),
                key_tag: 1,
                signer: record.name.clone(),
                signature: vec![0; 64],
            };
            Record::new(
                record.name.clone(),
                record.ttl,
                RData::Unknown(RecordType::RRSIG.0, signature.rdata_bytes()),
            )
        };
        let apex = nsec_record("example.com", "a.example.com", &[6, 47]);
        let cases = [
            ("서명이 없는 RRset", None),
            ("유효 기간이 시작되지 않은 서명", Some(not_yet_valid(&apex))),
        ];
        for (case, apex_signature) in cases {
            let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 0, 86_400);
            let mut response = answer_message(
                1,
                Name::from_str("b.example.com").unwrap(),
                RecordType::A,
                vec![],
            );
            response.header.rcode = ResponseCode::NXDomain.0;
            response.header.authentic_data = true;
            let soa = soa_record("example.com");
            let covering = nsec_record("a.example.com", "c.example.com", &[1, 47]);
            response.authorities = vec![
                rrsig_record(&soa),
                rrsig_record(&covering),
                soa,
                apex.clone(),
                covering,
            ];
            response.authorities.extend(apex_signature);
            layer.maybe_cache(&response);
            assert_eq!(
                layer.zones.len(),
                0,
                "{case}이 있는 부정 응답을 저장했습니다"
            );
        }
    }

    #[test]
    /// Storing it would synthesize from an expired proof.
    fn aggressive_nsec_never_caches_zero_ttl_proof_records() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 0, 86_400);
        let mut nsec = nsec_record("example.com", "a.example.com", &[6, 47]);
        nsec.ttl = 0;
        let mut response = answer_message(
            1,
            Name::from_str("missing.example.com").unwrap(),
            RecordType::A,
            vec![],
        );
        response.header.rcode = ResponseCode::NXDomain.0;
        response.header.authentic_data = true;
        response.authorities = with_rrsigs(vec![soa_record("example.com"), nsec]);

        layer.maybe_cache(&response);

        let store = layer.store.lock_recover();
        assert_eq!(store.records, 0);
        assert_eq!(layer.zones.len(), 0);
    }

    #[test]
    fn aggressive_nsec_store_keeps_exact_record_cap_and_evicts_whole_lru_zone() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 6, 0, 86_400);
        let response = |zone: &str| {
            let mut message = answer_message(
                1,
                Name::from_str(&format!("missing.{zone}")).unwrap(),
                RecordType::A,
                vec![],
            );
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            message.authorities = with_rrsigs(vec![
                soa_record(zone),
                nsec_record(zone, &format!("a.{zone}"), &[6, 47]),
                nsec_record(&format!("a.{zone}"), &format!("z.{zone}"), &[1, 47]),
            ]);
            message
        };

        layer.maybe_cache(&response("first.test"));
        layer.maybe_cache(&response("second.test"));

        let store = layer.store.lock_recover();
        assert_eq!(store.records, 6);
        assert_eq!(layer.zones.len(), 1);
        assert!(layer.zones.get(zone_key("first.test").as_slice()).is_none());
        assert!(layer
            .zones
            .get(zone_key("second.test").as_slice())
            .is_some());
    }

    #[test]
    fn a_zone_drops_its_expired_proofs_before_other_zones_are_evicted() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 15, 0, 86_400);
        let response = |qname: &str, zone: &str, owner: &str, next: &str| {
            let mut message =
                answer_message(1, Name::from_str(qname).unwrap(), RecordType::A, vec![]);
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            message.authorities = with_rrsigs(vec![
                soa_record(zone),
                nsec_record(zone, &format!("a.{zone}"), &[6, 47]),
                nsec_record(owner, next, &[1, 47]),
            ]);
            message
        };
        layer.maybe_cache(&response("m.a.test", "a.test", "a.a.test", "z.a.test"));
        layer.maybe_cache(&response("m.b.test", "b.test", "a.b.test", "z.b.test"));

        let key = zone_key("b.test");
        let mut entry = layer.zones.get(key.as_slice()).unwrap().entry.clone();
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let nsec3 = nsec3_nodata_record("x.b.test", "b.test", &[]);
        let signature = rrsig_record(&nsec3);
        entry.put(
            Arc::new(Proof::new(vec![(nsec3, past)], vec![(signature, past)]).unwrap()),
            Instant::now(),
        );
        {
            let mut store = layer.store.lock_recover();
            store.records += 2;
            store.order.put(key.as_slice().into(), entry.records());
        }
        layer.zones.insert(
            key.as_slice(),
            Arc::new(NsecZone {
                entry,
                used: AtomicBool::new(false),
            }),
        );

        layer.maybe_cache(&response("zz.b.test", "b.test", "z.b.test", "b.test"));
        assert!(
            layer.zones.get(zone_key("a.test").as_slice()).is_some(),
            "만료된 증명이 상한을 차지해서 살아 있는 다른 영역을 밀어내면 안 됩니다"
        );
        assert_eq!(layer.store.lock_recover().records, 14);
    }

    #[test]
    fn concurrent_writes_to_one_zone_lose_no_proof() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 1 << 16, 0, 86_400);
        let response = |span: usize| {
            let mut message = answer_message(
                1,
                Name::from_str(&format!("x{span:04}a.example")).unwrap(),
                RecordType::A,
                vec![],
            );
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            message.authorities = with_rrsigs(vec![
                soa_record("example"),
                nsec_record("example", "a.example", &[6, 47]),
                nsec_record(
                    &format!("x{span:04}.example"),
                    &format!("x{span:04}z.example"),
                    &[1, 47],
                ),
            ]);
            message
        };
        let (threads, spans) = (8, 100);
        let writes: Vec<Vec<Message>> = (0..threads)
            .map(|thread| {
                (0..spans)
                    .map(|span| response(thread * spans + span))
                    .collect()
            })
            .collect();
        std::thread::scope(|scope| {
            for writes in &writes {
                let layer = &layer;
                scope.spawn(move || writes.iter().for_each(|write| layer.maybe_cache(write)));
            }
        });

        let expected = 4 + 2 * threads * spans;
        let zone = layer.zones.get(zone_key("example").as_slice()).unwrap();
        assert_eq!(
            zone.entry.records(),
            expected,
            "동시에 쓴 증명 가운데 사라진 것이 있습니다"
        );
        assert_eq!(layer.store.lock_recover().records, expected);
    }

    #[test]
    fn a_used_zone_keeps_its_place_when_it_is_updated() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 18, 0, 86_400);
        let response = |zone: &str| {
            let mut message = answer_message(
                1,
                Name::from_str(&format!("missing.{zone}")).unwrap(),
                RecordType::A,
                vec![],
            );
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            message.authorities = with_rrsigs(vec![
                soa_record(zone),
                nsec_record(zone, &format!("a.{zone}"), &[6, 47]),
                nsec_record(&format!("a.{zone}"), &format!("z.{zone}"), &[1, 47]),
            ]);
            message
        };
        let mark_used = |zone: &str| {
            layer
                .zones
                .with(zone_key(zone).as_slice(), |zone| {
                    zone.used.store(true, Ordering::Relaxed)
                })
                .unwrap();
        };

        for zone in ["a.test", "b.test", "c.test"] {
            layer.maybe_cache(&response(zone));
        }
        mark_used("a.test");
        layer.maybe_cache(&response("d.test"));
        assert!(layer.zones.get(zone_key("b.test").as_slice()).is_none());

        layer.maybe_cache(&response("a.test"));
        for zone in ["e.test", "f.test", "g.test"] {
            layer.maybe_cache(&response(zone));
        }
        assert!(
            layer.zones.get(zone_key("a.test").as_slice()).is_some(),
            "쓰이다가 갱신된 영역이 한 번도 쓰이지 않은 영역보다 먼저 밀려나면 안 됩니다"
        );
        assert_eq!(layer.store.lock_recover().records, 18);
    }

    #[test]
    fn chunked_proofs_match_a_sorted_map_under_random_writes() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let now = Instant::now();
        let live = now + Duration::from_secs(60);
        let gone = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        let proof = |key: u16, records: usize, expiry: Instant| {
            let owner = Name::from_labels(Vec::new()).unwrap();
            let record = Record::new(owner.clone(), 60, RData::Unknown(1, Vec::new()));
            Arc::new(Proof {
                owner,
                rtype: RecordType::NSEC3,
                hash: key.to_be_bytes().into(),
                records: vec![(record, expiry); records],
                signatures: Vec::new(),
                expiry,
            })
        };
        let by_key = |key: u16| move |kept: &Proof| kept.hash.as_ref().cmp(&key.to_be_bytes()[..]);

        let mut chunks = Chunks::default();
        let mut model = std::collections::BTreeMap::new();
        for _ in 0..3000 {
            let key = random(2000) as u16;
            let records = 1 + random(3) as usize;
            let expired = random(10) == 0;
            chunks.put(
                proof(key, records, if expired { gone } else { live }),
                by_key(key),
                now,
            );
            model.insert(key, (records, expired));
        }
        let stored: Vec<(u16, usize, bool)> = chunks
            .iter()
            .map(|kept| {
                let key = u16::from_be_bytes([kept.hash[0], kept.hash[1]]);
                (key, kept.len(), kept.expired(now))
            })
            .collect();
        assert!(
            stored.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "chunk 를 이은 순서가 정렬되지 않았습니다"
        );
        assert!(chunks
            .chunks
            .iter()
            .all(|chunk| !chunk.is_empty() && chunk.len() <= CHUNK * 2));
        assert_eq!(
            chunks.records,
            stored.iter().map(|kept| kept.1).sum::<usize>(),
            "센 레코드 수가 담긴 것과 다릅니다"
        );
        let live_model: Vec<(u16, usize)> = model
            .iter()
            .filter(|(_, (_, expired))| !expired)
            .map(|(key, (records, _))| (*key, *records))
            .collect();
        let live_stored: Vec<(u16, usize)> = stored
            .iter()
            .filter(|kept| !kept.2)
            .map(|kept| (kept.0, kept.1))
            .collect();
        assert_eq!(
            live_stored, live_model,
            "살아 있는 증명이 정렬 맵과 다릅니다"
        );
        assert!(
            stored.iter().all(|kept| !kept.2) || chunks.next_expiry.is_some_and(|next| next <= now),
            "만료된 증명이 남았는데 비울 때가 되지 않았다고 봅니다"
        );

        chunks.purge(now);
        let purged: Vec<(u16, usize)> = chunks
            .iter()
            .map(|kept| (u16::from_be_bytes([kept.hash[0], kept.hash[1]]), kept.len()))
            .collect();
        assert_eq!(purged, live_model, "만료된 증명을 비운 결과가 다릅니다");
        assert_eq!(
            chunks.records,
            live_model.iter().map(|kept| kept.1).sum::<usize>()
        );
        assert_eq!(chunks.next_expiry, Some(live));

        let keys: Vec<u16> = live_model.iter().map(|kept| kept.0).collect();
        let edges = [0, keys[0], keys[keys.len() - 1], u16::MAX];
        let targets: Vec<u16> = (0..2000).map(|_| random(2100) as u16).collect();
        for target in edges.into_iter().chain(targets) {
            let key_of = |kept: &Proof| u16::from_be_bytes([kept.hash[0], kept.hash[1]]);
            let expected_before = keys
                .iter()
                .rev()
                .find(|key| **key < target)
                .or(keys.last())
                .copied();
            assert_eq!(
                chunks.before(by_key(target)).map(key_of),
                expected_before,
                "{target} 앞의 증명이 다릅니다"
            );
            assert_eq!(
                chunks.exact(by_key(target)).map(key_of),
                keys.binary_search(&target).ok().map(|_| target),
                "{target} 와 같은 증명을 찾지 못했습니다"
            );
        }
    }

    #[test]
    /// When the immediate predecessor does not cover the name, it does not fall back to an older,
    /// wider proof.
    fn aggressive_denial_covering_never_skips_a_closer_owner() {
        let expiry = Instant::now() + Duration::from_secs(60);

        let now = Instant::now();
        let mut nsec_zone = NsecZoneEntry::default();
        for record in [
            nsec_record("a.example", "z.example", &[47]),
            nsec_record("l.example", "l1.example", &[47]),
        ] {
            nsec_zone.put(
                Arc::new(Proof::new(vec![(record, expiry)], vec![]).unwrap()),
                now,
            );
        }
        assert!(
            nsec_zone
                .nsec_covering(&Name::from_str("m.example").unwrap())
                .is_none(),
            "정렬상 더 가까운 l.example을 건너뛰고 a.example의 겹친 구간을 쓰면 안 된다"
        );

        let nsec3_record = |owner: [u8; 20], next: [u8; 20]| {
            let mut rdata = vec![1, 0, 0, 0, 0, 20];
            rdata.extend_from_slice(&next);
            Record::new(
                Name::from_str(&format!(
                    "{}.example",
                    onetdns_dnssec::base32hex_encode(&owner)
                ))
                .unwrap(),
                60,
                RData::Unknown(RecordType::NSEC3.0, rdata),
            )
        };
        let mut nsec3_zone = NsecZoneEntry::default();
        for record in [
            nsec3_record([0x10; 20], [0xf0; 20]),
            nsec3_record([0x70; 20], [0x75; 20]),
        ] {
            nsec3_zone.put(
                Arc::new(Proof::new(vec![(record, expiry)], vec![]).unwrap()),
                now,
            );
        }
        assert!(
            nsec3_zone.nsec3_covering(&[0x80; 20]).is_none(),
            "정렬상 더 가까운 0x70 owner를 건너뛰고 0x10의 겹친 구간을 쓰면 안 된다"
        );
    }

    #[test]
    /// NSEC3 candidate lookup shares the total SHA budget across depth and iterations.
    fn aggressive_nsec3_candidate_lookup_has_a_total_hash_budget() {
        let qname = Name::from_labels((0..127).map(|_| vec![b'a']).collect()).unwrap();
        let root = Name::from_labels(Vec::new()).unwrap();
        let expiry = Instant::now() + Duration::from_secs(60);
        let build_zone = |iterations: u16| {
            let nsec3_record = |owner: [u8; 20], next: [u8; 20]| {
                let mut rdata = vec![1, 0];
                rdata.extend_from_slice(&iterations.to_be_bytes());
                rdata.extend_from_slice(&[0, 20]);
                rdata.extend_from_slice(&next);
                Record::new(
                    Name::from_str(&format!("{}.", onetdns_dnssec::base32hex_encode(&owner)))
                        .unwrap(),
                    60,
                    RData::Unknown(RecordType::NSEC3.0, rdata),
                )
            };
            let root_hash: [u8; 20] = onetdns_dnssec::nsec3_hash(&root, &[], iterations)
                .try_into()
                .unwrap();
            let mut zone = NsecZoneEntry::default();
            for record in [
                nsec3_record(root_hash, [0xff; 20]),
                nsec3_record([0; 20], [0xff; 20]),
            ] {
                zone.put(
                    Arc::new(Proof::new(vec![(record, expiry)], vec![]).unwrap()),
                    Instant::now(),
                );
            }
            zone
        };

        let within_budget = build_zone(62);
        assert!(
            !within_budget.denial_candidates(&qname).1.is_empty(),
            "130×63=8,190 SHA 라운드는 후보를 반환해야 한다"
        );

        let over_budget = build_zone(63);
        assert!(
            over_budget.denial_candidates(&qname).1.is_empty(),
            "후보 탐색도 8,192 SHA 라운드 뒤 다음 이름 해시 전에 닫혀야 한다"
        );
    }

    #[test]
    fn aggressive_nsec_selects_proof_from_large_zone_cache() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 64, 0, 86_400);
        let mut response = answer_message(
            1,
            Name::from_str("b.example.com").unwrap(),
            RecordType::A,
            vec![],
        );
        response.header.rcode = ResponseCode::NXDomain.0;
        response.header.authentic_data = true;
        let mut denial = vec![
            soa_record("example.com"),
            nsec_record("example.com", "a.example.com", &[6, 47]),
            nsec_record("a.example.com", "c.example.com", &[1, 47]),
        ];
        for index in 0..6 {
            denial.push(nsec_record(
                &format!("x{index}.example.com"),
                &format!("x{index}z.example.com"),
                &[1, 47],
            ));
        }
        response.authorities = with_rrsigs(denial);
        layer.maybe_cache(&response);

        {
            let store = layer.store.lock_recover();
            assert!(
                store.records > 16,
                "fixture must cross the former synthesis cliff"
            );
        }

        let mut request = query("b2.example.com", RecordType::A);
        request.additionals.push(
            Edns {
                dnssec_ok: true,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
        let synthesized = layer
            .try_synthesize(&request)
            .expect("large zone cache must still synthesize from a minimal proof");
        assert_eq!(synthesized.header.rcode, ResponseCode::NXDomain.0);
        assert!(synthesized.authorities.len() <= 6);
        assert!(synthesized
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::SOA));
        assert!(synthesized
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::NSEC));
        assert!(synthesized
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG));
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_aggressive_nsec_large_zone_synthesis() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 4096, 0, 86_400);
        let mut response = answer_message(
            1,
            Name::from_str("b.example.com").unwrap(),
            RecordType::A,
            vec![],
        );
        response.header.rcode = ResponseCode::NXDomain.0;
        response.header.authentic_data = true;
        let mut denial = vec![
            soa_record("example.com"),
            nsec_record("example.com", "a.example.com", &[6, 47]),
            nsec_record("a.example.com", "c.example.com", &[1, 47]),
        ];
        for index in 0..1000 {
            denial.push(nsec_record(
                &format!("x{index:04}.example.com"),
                &format!("x{index:04}z.example.com"),
                &[1, 47],
            ));
        }
        response.authorities = with_rrsigs(denial);
        layer.maybe_cache(&response);
        let request = query("b2.example.com", RecordType::A);
        assert!(layer.try_synthesize(&request).is_some());

        const CALLS: u32 = 1000;
        let started = Instant::now();
        for _ in 0..CALLS {
            std::hint::black_box(layer.try_synthesize(std::hint::black_box(&request)));
        }
        let elapsed = started.elapsed();
        println!(
            "aggressive-nsec-2006-cached-records: {:.1} us/call ({CALLS} calls in {elapsed:?})",
            elapsed.as_secs_f64() * 1_000_000.0 / f64::from(CALLS)
        );
    }

    #[test]
    /// A changed proof replaces the old one at once; mixed, the old and new proofs would both be
    /// stored.
    fn aggressive_nsec_replaces_changed_rrset_atomically() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 0, 86_400);
        let response = |next: &str| {
            let mut message = answer_message(
                1,
                Name::from_str("b.example.com").unwrap(),
                RecordType::A,
                vec![],
            );
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            message.authorities = with_rrsigs(vec![
                soa_record("example.com"),
                nsec_record("example.com", "a.example.com", &[6, 47]),
                nsec_record("a.example.com", next, &[1, 47]),
            ]);
            message
        };

        layer.maybe_cache(&response("c.example.com"));
        layer.maybe_cache(&response("d.example.com"));

        let store = layer.store.lock_recover();
        let zone = layer.zones.get(zone_key("example.com").as_slice()).unwrap();
        let owner = Name::from_str("a.example.com").unwrap();
        let cached: Vec<&Record> = zone
            .entry
            .stored()
            .filter(|record| record.rtype == RecordType::NSEC && record.name.eq_ignore_case(&owner))
            .collect();
        assert_eq!(cached.len(), 1, "old and new NSEC RRsets must not be mixed");
        assert_eq!(
            onetdns_dnssec::Nsec::from_record(cached[0]).unwrap().next,
            Name::from_str("d.example.com").unwrap()
        );
        assert_eq!(store.records, 6);
    }

    #[test]
    fn aggressive_nsec3_synthesizes_nodata_from_cache() {
        /// Base32hex, as NSEC3 owner names use.
        fn b32hex(data: &[u8]) -> String {
            const A: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
            let (mut acc, mut bits, mut out) = (0u64, 0u32, String::new());
            for &b in data {
                acc = (acc << 8) | b as u64;
                bits += 8;
                while bits >= 5 {
                    bits -= 5;
                    out.push(A[((acc >> bits) & 0x1f) as usize] as char);
                }
            }
            if bits > 0 {
                out.push(A[((acc << (5 - bits)) & 0x1f) as usize] as char);
            }
            out
        }

        struct Fixed {
            resp: Message,
            calls: AtomicU32,
        }
        impl Resolver for Fixed {
            fn resolve(&self, req: &Message) -> Option<Message> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mut m = self.resp.clone();
                m.header.id = req.header.id;
                Some(m)
            }
        }

        let qname = Name::from_str("x.example").unwrap();
        let h = onetdns_dnssec::nsec3_hash(&qname, b"", 0);
        let owner = Name::from_str(&format!("{}.example", b32hex(&h))).unwrap();
        let mut rd = vec![1u8, 0u8];
        rd.extend_from_slice(&0u16.to_be_bytes());
        rd.push(0);
        rd.push(20);
        rd.extend_from_slice(&[0u8; 20]);
        rd.extend_from_slice(&[0u8, 6, 0x40, 0, 0, 0, 0, 0x02]);
        let nsec3 = Record::new(owner, 3600, RData::Unknown(50, rd));
        assert_eq!(nsec3.rtype, RecordType::NSEC3);

        let mut resp = answer_message(1, qname.clone(), RecordType::AAAA, vec![]);
        resp.header.rcode = ResponseCode::NoError.0;
        resp.header.authentic_data = true;
        resp.authorities = with_rrsigs(vec![soa_record("example"), nsec3]);

        let inner = Arc::new(Fixed {
            resp,
            calls: AtomicU32::new(0),
        });
        let layer = AggressiveNsecLayer::new(inner.clone() as Arc<dyn Resolver>, 16, 0, 86_400);

        let q = query("x.example", RecordType::AAAA);
        let r1 = layer.resolve(&q).unwrap();
        assert_eq!(r1.header.rcode, ResponseCode::NoError.0);
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            1,
            "첫 질의는 업스트림 해석"
        );

        let mut dnssec_query = q.clone();
        dnssec_query.additionals.push(
            Edns {
                dnssec_ok: true,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
        let r2 = layer.resolve(&dnssec_query).unwrap();
        assert_eq!(r2.header.rcode, ResponseCode::NoError.0);
        assert!(r2.header.authentic_data, "합성 응답 AD=1");
        assert!(
            r2.authorities.iter().any(|r| r.rtype == RecordType::NSEC3),
            "합성 응답에 NSEC3 부재증명"
        );
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            1,
            "NSEC3 aggressive 합성 → 업스트림 미호출"
        );
    }

    #[test]
    /// Mixing them would deny names that exist, or the reverse.
    fn aggressive_nsec3_rollover_discards_previous_parameters() {
        let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 16, 0, 86_400);
        let response = |salt: &[u8]| {
            let mut message = answer_message(
                1,
                Name::from_str("x.example").unwrap(),
                RecordType::AAAA,
                vec![],
            );
            message.header.rcode = ResponseCode::NoError.0;
            message.header.authentic_data = true;
            message.authorities = with_rrsigs(vec![
                soa_record("example"),
                nsec3_nodata_record("x.example", "example", salt),
            ]);
            message
        };

        layer.maybe_cache(&response(&[]));
        layer.maybe_cache(&response(&[1]));

        {
            let store = layer.store.lock_recover();
            let zone = layer.zones.get(zone_key("example").as_slice()).unwrap();
            let nsec3: Vec<onetdns_dnssec::Nsec3> = zone
                .entry
                .stored()
                .filter_map(onetdns_dnssec::Nsec3::from_record)
                .collect();
            assert_eq!(nsec3.len(), 1);
            assert_eq!(nsec3[0].salt, vec![1]);
            assert_eq!(store.records, 4);
        }

        let synthesized = layer
            .try_synthesize(&query("x.example", RecordType::AAAA))
            .expect("current NSEC3 generation remains synthesizable");
        assert_eq!(synthesized.header.rcode, ResponseCode::NoError.0);
    }

    #[test]
    fn aggressive_nsec3_synthesizes_nxdomain_from_cache() {
        /// Base32hex, as NSEC3 owner names use.
        fn b32hex(data: &[u8]) -> String {
            const A: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
            let (mut acc, mut bits, mut out) = (0u64, 0u32, String::new());
            for &b in data {
                acc = (acc << 8) | b as u64;
                bits += 8;
                while bits >= 5 {
                    bits -= 5;
                    out.push(A[((acc >> bits) & 0x1f) as usize] as char);
                }
            }
            if bits > 0 {
                out.push(A[((acc << (5 - bits)) & 0x1f) as usize] as char);
            }
            out
        }

        fn nsec3(owner_hash: &[u8], next: [u8; 20]) -> Record {
            let owner = Name::from_str(&format!("{}.example", b32hex(owner_hash))).unwrap();
            let mut rd = vec![1u8, 0u8];
            rd.extend_from_slice(&0u16.to_be_bytes());
            rd.push(0);
            rd.push(20);
            rd.extend_from_slice(&next);

            Record::new(owner, 3600, RData::Unknown(50, rd))
        }

        struct Fixed {
            resp: Message,
            calls: AtomicU32,
        }
        impl Resolver for Fixed {
            fn resolve(&self, req: &Message) -> Option<Message> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mut m = self.resp.clone();
                m.header.id = req.header.id;
                Some(m)
            }
        }

        let h_ce = onetdns_dnssec::nsec3_hash(&Name::from_str("example").unwrap(), b"", 0);
        let ce = nsec3(&h_ce, [0xff; 20]);
        let wide = nsec3(&[0u8; 20], [0xff; 20]);
        let mut denial = vec![soa_record("example"), ce, wide];
        for index in 1..=6 {
            denial.push(nsec3(&[index; 20], [index + 1; 20]));
        }

        let qname = Name::from_str("nx.example").unwrap();
        let mut resp = answer_message(1, qname.clone(), RecordType::A, vec![]);
        resp.header.rcode = ResponseCode::NXDomain.0;
        resp.header.authentic_data = true;
        resp.authorities = with_rrsigs(denial);

        let inner = Arc::new(Fixed {
            resp,
            calls: AtomicU32::new(0),
        });
        let layer = AggressiveNsecLayer::new(inner.clone() as Arc<dyn Resolver>, 64, 0, 86_400);

        let q = query("nx.example", RecordType::A);
        let r1 = layer.resolve(&q).unwrap();
        assert_eq!(r1.header.rcode, ResponseCode::NXDomain.0);
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            1,
            "첫 질의는 업스트림 해석"
        );
        assert!(
            layer.store.lock_recover().records > 16,
            "fixture must cross the former synthesis cliff"
        );

        let mut dnssec_query = q.clone();
        dnssec_query.additionals.push(
            Edns {
                dnssec_ok: true,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
        let r2 = layer.resolve(&dnssec_query).unwrap();
        assert_eq!(
            r2.header.rcode,
            ResponseCode::NXDomain.0,
            "캐시 NSEC3로 NXDOMAIN 합성"
        );
        assert!(r2.header.authentic_data, "합성 응답 AD=1");
        assert!(r2
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::NSEC3));
        assert!(r2
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG));
        assert!(
            r2.authorities.len() <= 6,
            "관련 없는 NSEC3를 합성 응답에 복사하면 안 됨: {}",
            r2.authorities.len()
        );
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            1,
            "NSEC3 NXDOMAIN 합성 → 업스트림 미호출"
        );
    }
}
