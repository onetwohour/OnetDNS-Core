//! Redis is untrusted: whoever writes to it can delete or replay a value, not forge one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use onetdns_core::{SecretString, Snapshot, SnapshotCell};
use onetdns_dnssec::Ds;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::{Message, RecordType, ResponseCode};
use sha2::Sha256;

use super::{cap_message_ttls, outcome_to_option};
use crate::cache::redis::RedisClient;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

type HmacSha256 = Hmac<Sha256>;

/// Bump the version when the key derivation or the value format changes.
pub const SHARED_KEY_PREFIX: &str = "onetdns:v5:";
/// 128 bits.
const NAMESPACE_HEX: usize = 32;
const MAC_LEN: usize = 32;
pub const LONGEST_SHARED_VALUE: usize = MAC_LEN + 8 + MAX_DNS_WIRE_LEN;
const NAMESPACE_LABEL: &[u8] = b"onetdns cachedb namespace\0";
const VALUE_LABEL: &[u8] = b"onetdns cachedb value\0";

fn response_not_cacheable(req: &Message, resp: &Message) -> bool {
    resp.header.rcode != ResponseCode::NoError.0
        || !resp.header.response
        || resp.header.truncated
        || resp.header.opcode != req.header.opcode
        || req.questions.len() != resp.questions.len()
        || !req
            .questions
            .iter()
            .zip(&resp.questions)
            .all(|(request, response)| {
                request.qtype == response.qtype
                    && request.qclass == response.qclass
                    && request.name.eq_ignore_case(&response.name)
            })
        || !onetdns_proto::alias::answers_question(req, &resp.answers)
}

pub struct CacheDbScope {
    /// Never sent to Redis.
    pub secret: SecretString,
    pub context: String,
    /// Handles, as RFC 5011 updates change the anchors at run time.
    pub anchors: Vec<Arc<SnapshotCell<Vec<Ds>>>>,
}

struct Namespace {
    anchors: Vec<Arc<Vec<Ds>>>,
    prefix: Vec<u8>,
}

impl Namespace {
    fn is_current(&self, handles: &[Arc<SnapshotCell<Vec<Ds>>>]) -> bool {
        self.anchors.len() == handles.len()
            && handles
                .iter()
                .zip(&self.anchors)
                .all(|(handle, anchors)| Arc::ptr_eq(handle.load().as_arc(), anchors))
    }

    fn key(&self, request: &Message) -> Option<Vec<u8>> {
        let request = crate::cache::NormalizedRequestKey::from_request(request)?;
        let mut key = Vec::with_capacity(self.prefix.len() + request.as_slice().len());
        key.extend_from_slice(&self.prefix);
        key.extend_from_slice(request.as_slice());
        Some(key)
    }
}

/// Length-prefixed, so field boundaries stay unambiguous.
fn update_field(mac: &mut HmacSha256, field: &[u8]) {
    mac.update(&(field.len() as u64).to_be_bytes());
    mac.update(field);
}

/// Sorted, so servers listing the same anchors in another order share answers.
fn derive_namespace(
    keyed: &HmacSha256,
    context: &str,
    handles: &[Arc<SnapshotCell<Vec<Ds>>>],
) -> Namespace {
    let anchors: Vec<Arc<Vec<Ds>>> = handles.iter().map(|handle| handle.load_full()).collect();
    let mut mac = keyed.clone();
    mac.update(NAMESPACE_LABEL);
    update_field(&mut mac, context.as_bytes());
    mac.update(&(anchors.len() as u64).to_be_bytes());
    for set in &anchors {
        let mut sorted: Vec<&Ds> = set.iter().collect();
        sorted.sort_by(|a, b| {
            (a.key_tag, a.algorithm, a.digest_type, &a.digest).cmp(&(
                b.key_tag,
                b.algorithm,
                b.digest_type,
                &b.digest,
            ))
        });
        sorted.dedup();
        mac.update(&(sorted.len() as u64).to_be_bytes());
        for ds in sorted {
            mac.update(&ds.key_tag.to_be_bytes());
            mac.update(&[ds.algorithm, ds.digest_type]);
            update_field(&mut mac, &ds.digest);
        }
    }
    let digest = format!("{:x}", mac.finalize().into_bytes());
    let mut prefix = SHARED_KEY_PREFIX.as_bytes().to_vec();
    prefix.extend_from_slice(&digest.as_bytes()[..NAMESPACE_HEX]);
    prefix.push(b':');
    Namespace { anchors, prefix }
}

pub struct CacheDbLayer {
    inner: Arc<dyn Resolver>,
    redis: Arc<RedisClient>,
    /// 0 leaves it to the records' TTL.
    expire_secs: u64,
    min_ttl: u32,
    max_ttl: u32,
    keyed: HmacSha256,
    context: String,
    anchors: Vec<Arc<SnapshotCell<Vec<Ds>>>>,
    namespace: SnapshotCell<Namespace>,
    rejected: AtomicU64,
}

impl CacheDbLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        redis: Arc<RedisClient>,
        scope: CacheDbScope,
        expire_secs: u64,
        min_ttl: u32,
        max_ttl: u32,
    ) -> Self {
        let CacheDbScope {
            secret,
            context,
            anchors,
        } = scope;
        let keyed =
            HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
        let namespace = SnapshotCell::new(Arc::new(derive_namespace(&keyed, &context, &anchors)));
        CacheDbLayer {
            inner,
            redis,
            expire_secs,
            min_ttl,
            max_ttl,
            keyed,
            context,
            anchors,
            namespace,
            rejected: AtomicU64::new(0),
        }
    }

    fn namespace(&self) -> Snapshot<Namespace> {
        let memo = self.namespace.load();
        if memo.is_current(&self.anchors) {
            return memo;
        }
        let fresh = Arc::new(derive_namespace(&self.keyed, &self.context, &self.anchors));
        self.namespace.store(fresh.clone());
        fresh.into()
    }

    /// Covers the key, so a value moved to another key fails.
    fn value_mac(&self, key: &[u8], stored_at: u64, wire: &[u8]) -> HmacSha256 {
        let mut mac = self.keyed.clone();
        mac.update(VALUE_LABEL);
        update_field(&mut mac, key);
        mac.update(&stored_at.to_be_bytes());
        mac.update(wire);
        mac
    }

    fn seal(&self, key: &[u8], stored_at: u64, wire: &[u8]) -> Vec<u8> {
        let tag = self.value_mac(key, stored_at, wire).finalize().into_bytes();
        let mut value = Vec::with_capacity(MAC_LEN + 8 + wire.len());
        value.extend_from_slice(&tag);
        value.extend_from_slice(&stored_at.to_be_bytes());
        value.extend_from_slice(wire);
        value
    }

    fn open<'a>(&self, key: &[u8], value: &'a [u8]) -> Option<(u64, &'a [u8])> {
        let (tag, rest) = value.split_at_checked(MAC_LEN)?;
        let (stored_at, wire) = rest.split_at_checked(8)?;
        let stored_at = u64::from_be_bytes(stored_at.try_into().ok()?);
        self.value_mac(key, stored_at, wire)
            .verify_slice(tag)
            .ok()?;
        Some((stored_at, wire))
    }

    fn note_rejected(&self) {
        let count = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.value_rejected", addr = %self.redis.server(), count = count, "Discarded a shared cache value whose authentication tag did not match; something other than these servers is writing to the shared cache, or the cache corrupted the value");
        }
    }

    /// A value from a clock running ahead would live longer, so a future time is rejected.
    fn decode_value(stored_at: u64, wire: &[u8], keep: u64) -> Option<(Message, u64)> {
        let elapsed = onetdns_core::unix_now().checked_sub(stored_at)?;
        let remaining_cap = keep.checked_sub(elapsed)?;
        if remaining_cap == 0 {
            return None;
        }
        let remaining_cap = u32::try_from(remaining_cap).unwrap_or(u32::MAX);
        let mut message = Message::parse(wire).ok()?;
        let elapsed = elapsed.min(u64::from(u32::MAX)) as u32;
        let age_section = |records: &mut Vec<onetdns_proto::Record>| {
            records.retain_mut(|record| {
                if record.rtype == RecordType::OPT {
                    return true;
                }
                record.ttl = record.ttl.saturating_sub(elapsed);
                record.ttl > 0
            });
        };
        age_section(&mut message.answers);
        age_section(&mut message.authorities);
        age_section(&mut message.additionals);
        cap_message_ttls(&mut message, remaining_cap);
        let any_live = message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .chain(message.additionals.iter())
            .any(|record| record.rtype != RecordType::OPT);
        any_live.then_some((message, u64::from(elapsed)))
    }

    fn keep_secs(&self) -> u64 {
        match self.expire_secs {
            0 => u64::from(self.max_ttl),
            expire => expire.min(u64::from(self.max_ttl)),
        }
    }

    fn cached_response(&self, req: &Message, stored_at: u64, wire: &[u8]) -> Option<Message> {
        let (mut m, _elapsed) = Self::decode_value(stored_at, wire, self.keep_secs())?;
        let ttl_fresh = m
            .answers
            .iter()
            .chain(m.authorities.iter())
            .chain(m.additionals.iter())
            .any(|record| record.rtype != RecordType::OPT && record.ttl > 0);
        let dnssec_fresh = crate::cache::cache_dnssec_ttl_cap(
            m.header.authentic_data,
            &m.answers,
            &m.authorities,
            &m.additionals,
        )
        .is_some();
        if !ttl_fresh || !dnssec_fresh || response_not_cacheable(req, &m) {
            return None;
        }
        m.header.id = req.header.id;
        m.header.opcode = req.header.opcode;
        m.header.recursion_desired = req.header.recursion_desired;
        m.header.checking_disabled = req.header.checking_disabled;
        m.questions = req.questions.clone();
        Some(m)
    }

    /// Whoever reads an answer with a name server rule would not apply the rule.
    /// Not stored when the anchors change meanwhile: which ones validated it is unknown.
    fn resolve_and_store(
        &self,
        req: &Message,
        namespace: &Namespace,
        key: &[u8],
        resolve: impl FnOnce() -> ResolveOutcome,
    ) -> ResolveOutcome {
        let started = Instant::now();
        let outcome = resolve();
        if let ResolveOutcome::Response(resp) = &outcome {
            if namespace.is_current(&self.anchors) {
                self.store(req, key, resp, started.elapsed());
            }
        }
        outcome
    }

    fn store(&self, req: &Message, key: &[u8], resp: &Message, took: Duration) {
        if resp.header.rcode != ResponseCode::NoError.0
            || resp.answers.is_empty()
            || response_not_cacheable(req, resp)
        {
            return;
        }
        let mut stored = resp.clone();
        for record in &mut stored.answers {
            if record.rtype != RecordType::OPT {
                record.ttl = record.ttl.clamp(self.min_ttl, self.max_ttl);
            }
        }
        for record in stored
            .authorities
            .iter_mut()
            .chain(stored.additionals.iter_mut())
        {
            if record.rtype != RecordType::OPT {
                record.ttl = record.ttl.min(self.max_ttl);
            }
        }
        let Some(dnssec_cap) = crate::cache::cache_dnssec_ttl_cap(
            resp.header.authentic_data,
            &resp.answers,
            &resp.authorities,
            &resp.additionals,
        ) else {
            return;
        };
        cap_message_ttls(&mut stored, dnssec_cap);
        let rr_ttl = stored
            .answers
            .iter()
            .filter(|record| record.rtype != RecordType::OPT)
            .map(|record| u64::from(record.ttl))
            .min()
            .unwrap_or(0)
            .min(u64::from(dnssec_cap));
        let ttl = if self.expire_secs > 0 {
            self.expire_secs.min(rr_ttl)
        } else {
            rr_ttl
        };
        if ttl == 0 {
            return;
        }
        let stored_at = onetdns_core::unix_now();
        let Ok(wire) = stored.try_encode() else {
            return;
        };
        self.redis.note_resolved(took);
        self.redis
            .setex(key.to_vec(), ttl, self.seal(key, stored_at, &wire));
    }
}

impl Resolver for CacheDbLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if req.questions.is_empty() {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        }
        let namespace = self.namespace();
        let Some(key) = namespace.key(req) else {
            return self.inner.resolve_outcome(req);
        };
        if let Some(value) = self.redis.get(&key) {
            match self.open(&key, &value) {
                Some((stored_at, wire)) => {
                    if let Some(response) = self.cached_response(req, stored_at, wire) {
                        onetdns_forward::note_response_source("external cache");
                        crate::cache::note_shared_hit();
                        return ResolveOutcome::Response(response);
                    }
                }
                None => self.note_rejected(),
            }
        }
        self.resolve_and_store(req, &namespace, &key, || self.inner.resolve_outcome(req))
    }

    fn refresh(&self, req: &Message) -> ResolveOutcome {
        let namespace = self.namespace();
        let Some(key) = namespace.key(req) else {
            return self.inner.refresh(req);
        };
        self.resolve_and_store(req, &namespace, &key, || self.inner.refresh(req))
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/cache_db.rs"]
mod tests;
