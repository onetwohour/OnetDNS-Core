use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use onetdns_core::Uptime;
use onetdns_proto::{Message, Name, RData, Record, RecordType, ResponseCode, Soa};

use super::answer::reply;
use super::handle::CacheHandle;
use super::key::{FlightKey, NormalizedRequestKey};
use super::layer::CacheLayer;
use super::store::{CacheEpoch, NativeCache, Stored};
use crate::native::backend::Resolver;
use crate::native::{ResolveFailure, ResolveOutcome};
use crate::resolver::testing::{over, Over};

thread_local! {
    pub(crate) static SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn rec(name: &str, ttl: u32) -> Record {
    Record::new(
        Name::from_str(name).unwrap(),
        ttl,
        RData::A(Ipv4Addr::new(1, 2, 3, 4)),
    )
}

pub(super) fn rrsig(name: &str, covered: RecordType, ttl: u32, lifetime: u32) -> Record {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let signature = onetdns_dnssec::Rrsig {
        type_covered: covered.0,
        algorithm: 13,
        labels: Name::from_str(name).unwrap().num_labels() as u8,
        original_ttl: ttl,
        expiration: now.wrapping_add(lifetime),
        inception: now.wrapping_sub(60),
        key_tag: 1,
        signer: Name::from_str("example.test").unwrap(),
        signature: vec![0; 64],
    };
    Record::new(
        Name::from_str(name).unwrap(),
        ttl,
        RData::Unknown(RecordType::RRSIG.0, signature.rdata_bytes()),
    )
}

pub(super) fn soa(name: &str, ttl: u32, minimum: u32) -> Record {
    Record::new(
        Name::from_str(name).unwrap(),
        ttl,
        RData::soa(Soa {
            mname: Name::from_str("ns1.example.test").unwrap(),
            rname: Name::from_str("hostmaster.example.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum,
        }),
    )
}

pub(crate) const OLD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub(crate) const NEW: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

pub(crate) type Say = fn(&Message) -> ResolveOutcome;

pub(crate) struct Upstream {
    say: Say,
    after: Duration,
    calls: AtomicU32,
}

impl Upstream {
    pub(crate) fn new(say: Say) -> Arc<Self> {
        Self::slow(say, Duration::ZERO)
    }

    pub(crate) fn slow(say: Say, after: Duration) -> Arc<Self> {
        Arc::new(Self {
            say,
            after,
            calls: AtomicU32::new(0),
        })
    }

    pub(crate) fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Resolver for Upstream {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.resolve_outcome(request).into_response()
    }

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.after);
        (self.say)(request)
    }
}

pub(crate) fn no_answer(_: &Message) -> ResolveOutcome {
    ResolveOutcome::Failure(ResolveFailure::TransportExhausted)
}

pub(crate) fn address(request: &Message, ttl: u32, address: Ipv4Addr) -> Message {
    let name = request.questions[0].name.clone();
    let answer = Record::new(name, ttl, RData::A(address));
    let sections = [vec![answer], Vec::new(), Vec::new()];
    reply(request, ResponseCode::NoError.0, false, sections)
}

pub(crate) fn new_address(request: &Message) -> ResolveOutcome {
    ResolveOutcome::Response(address(request, 300, NEW))
}

pub(crate) fn query(name: &str) -> Message {
    Message::query(7, Name::from_str(name).unwrap(), RecordType::A)
}

pub(crate) fn keep(layer: &CacheLayer, request: &Message, answer: Message, age: Duration) {
    let handle = layer.handle();
    let mut answer = ResolveOutcome::Response(answer);
    handle.keep(handle.epoch(), request, &mut answer);
    layer.backdate(request, age);
}

pub(crate) fn about_to_expire(upstream: Arc<Upstream>, request: &Message) -> Over<CacheLayer> {
    let cache = CacheLayer::new(1024, 1, 0, 86_400, 0, 86_400);
    let layer = over(upstream, cache.with_renewal(Some(90), None));
    let old = address(request, 100, OLD);
    keep(&layer, request, old, Duration::from_secs(95));
    layer
}

pub(crate) fn addresses(answer: &Message) -> Vec<Ipv4Addr> {
    let address = |record: &Record| match record.rdata {
        RData::A(address) => Some(address),
        _ => None,
    };
    answer.answers.iter().filter_map(address).collect()
}

impl CacheHandle {
    pub(crate) fn keep(&self, epoch: CacheEpoch, request: &Message, outcome: &mut ResolveOutcome) {
        let key = FlightKey::from_request(request).unwrap();
        self.settle(epoch, self.hashed(key.as_slice()), request, outcome, false);
    }

    pub(crate) fn stored_outcome(&self, request: &Message) -> Option<ResolveOutcome> {
        self.cache.outcome(request)
    }

    pub(crate) fn remaining_secs(&self, request: &Message) -> Option<u32> {
        let key = NormalizedRequestKey::from_request(request)?;
        let slot = self.cache.find(self.hashed(key.as_slice()))?;
        let age = slot.entry.elapsed_secs(Uptime::now());
        slot.entry.lifetime_secs().checked_sub(age)
    }

    pub(crate) fn backdate(&self, request: &Message, age: Duration) {
        self.cache.backdate(request, age);
    }

    pub(crate) fn due(&self, request: &Message) -> u32 {
        self.cache.due(request)
    }
}

impl NativeCache {
    pub(super) fn due(&self, request: &Message) -> u32 {
        let key = NormalizedRequestKey::from_request(request).unwrap();
        self.find(self.hashed(key.as_slice())).unwrap().marks.due()
    }

    pub(super) fn get(&self, request: &Message) -> Option<Message> {
        self.outcome(request)?.into_response()
    }

    fn outcome(&self, request: &Message) -> Option<ResolveOutcome> {
        let key = NormalizedRequestKey::from_request(request)?;
        match self.look(self.hashed(key.as_slice()), request)? {
            Stored::Hit(outcome) | Stored::Due(outcome) => Some(outcome),
            Stored::Overdue => None,
        }
    }

    pub(super) fn put(
        &self,
        request: &Message,
        rcode: u16,
        answers: &[Record],
        authorities: &[Record],
        additionals: &[Record],
        authentic: bool,
    ) {
        let Some(key) = FlightKey::from_request(request) else {
            return;
        };
        let sections = [answers.to_vec(), authorities.to_vec(), additionals.to_vec()];
        let response = reply(request, rcode, authentic, sections);
        let key = self.hashed(key.as_slice());
        self.store(self.epoch(), key, request, &response, None, false);
    }
}
