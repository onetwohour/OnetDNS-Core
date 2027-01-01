use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use onetdns_core::signal::Signal;
use onetdns_core::test_time::WAIT;
use onetdns_core::Uptime;
use onetdns_proto::{Message, Name, RData, Record, RecordType, ResponseCode, Soa};

use super::handle::CacheHandle;
use super::key::{KeyRef, RequestKey};
use super::layer::CacheLayer;
use super::store::{Asked, CacheEpoch};
use crate::backend::Base;
use crate::cache::StaleRules;
use crate::outcome::ResolveOutcome;
use crate::testing::{over, Over, Resolver};

thread_local! {
    pub static SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn rec(name: &str, ttl: u32) -> Record {
    Record::new(
        Name::from_str(name).unwrap(),
        ttl,
        RData::A(Ipv4Addr::new(1, 2, 3, 4)),
    )
}

pub fn rrsig(name: &str, covered: RecordType, ttl: u32, lifetime: u32) -> Record {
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

pub fn soa(name: &str, ttl: u32, minimum: u32) -> Record {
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

pub fn reply(
    request: &Message,
    rcode: u16,
    authentic: bool,
    [answers, authorities, additionals]: [Vec<Record>; 3],
) -> Message {
    let mut response = crate::answer::error_resp(request, ResponseCode(rcode));
    response.header.checking_disabled = request.header.checking_disabled;
    response.header.authentic_data = authentic;
    response.answers = answers;
    response.authorities = authorities;
    response.additionals = additionals;
    response
}

pub const OLD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub const NEW: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

pub type Say = fn(&Message) -> Option<Message>;

pub struct Upstream {
    say: Say,
    released: Signal,
    calls: AtomicU32,
}

impl Upstream {
    pub fn new(say: Say) -> Arc<Self> {
        let upstream = Self::held(say);
        upstream.release();
        upstream
    }

    pub fn held(say: Say) -> Arc<Self> {
        Arc::new(Self {
            say,
            released: Signal::default(),
            calls: AtomicU32::new(0),
        })
    }

    pub fn release(&self) {
        self.released.raise();
    }

    pub fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Resolver for Upstream {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.released.sleep(2 * WAIT);
        (self.say)(request)
    }
}

pub fn no_answer(_: &Message) -> Option<Message> {
    None
}

pub fn address(request: &Message, ttl: u32, address: Ipv4Addr) -> Message {
    let name = request.asked().name.clone();
    let answer = Record::new(name, ttl, RData::A(address));
    let sections = [vec![answer], Vec::new(), Vec::new()];
    reply(request, ResponseCode::NoError.0, false, sections)
}

pub fn new_address(request: &Message) -> Option<Message> {
    Some(address(request, 300, NEW))
}

pub fn query(name: &str) -> Message {
    Message::query(7, Name::from_str(name).unwrap(), RecordType::A)
}

pub fn keep(layer: &CacheLayer, request: &Message, answer: Message, age: Duration) {
    let handle = layer.handle();
    handle.keep(handle.epoch(), request, ResolveOutcome::Response(answer));
    layer.backdate(request, age);
}

pub fn about_to_expire(upstream: impl Into<Base>, request: &Message) -> Over<CacheLayer> {
    let cache = CacheLayer::new(1024, 1, 0, 86_400, 0, 86_400);
    let layer = over(upstream.into(), cache.with_renewal(Some(90), None));
    let old = address(request, 100, OLD);
    keep(&layer, request, old, Duration::from_secs(95));
    layer
}

pub fn addresses(answer: &Message) -> Vec<Ipv4Addr> {
    let address = |record: &Record| match record.rdata {
        RData::A(address) => Some(address),
        _ => None,
    };
    answer.answers.iter().filter_map(address).collect()
}

impl<'a> Asked<'a> {
    pub fn now(key: KeyRef<'a>, request: &'a Message) -> Self {
        let now = Uptime::now();
        Self { key, request, now }
    }
}

impl CacheHandle {
    pub fn empty() -> Self {
        let layer = CacheLayer::new(16, 1, 0, 86_400, 0, 60);
        layer.handle().clone()
    }

    pub fn keep(
        &self,
        epoch: CacheEpoch,
        request: &Message,
        outcome: ResolveOutcome,
    ) -> ResolveOutcome {
        let key = RequestKey::from_request(request).unwrap();
        let asked = Asked::now(self.hashed(key.as_slice()), request);
        self.settle(epoch, asked, outcome, false)
    }

    pub fn stored_outcome(&self, request: &Message) -> Option<ResolveOutcome> {
        self.cache.outcome(request)
    }

    pub fn remaining_secs(&self, request: &Message) -> Option<u32> {
        let key = RequestKey::from_request(request)?;
        let entry = self.cache.find(self.hashed(key.as_slice()))?;
        entry.lifetime_secs().checked_sub(entry.age(Uptime::now()))
    }

    pub fn backdate(&self, request: &Message, age: Duration) {
        self.cache.backdate(request, age);
    }

    pub fn due(&self, request: &Message) -> u32 {
        self.cache.due(request)
    }
}

pub const TTL: u32 = 10;
pub const RULES: StaleRules = StaleRules {
    window_secs: 60,
    reply_ttl: 30,
    failures_restart_window: false,
    patience: None,
};

pub fn caching(upstream: impl Into<Base>, rules: StaleRules) -> Over<CacheLayer> {
    let cache = CacheLayer::new(1024, 1, 0, 86_400, 0, 86_400);
    over(upstream.into(), cache.with_renewal(None, Some(rules)))
}

pub fn keep_old(layer: &CacheLayer, request: &Message, over: u64) {
    let age = Duration::from_secs(u64::from(TTL) + over);
    keep(layer, request, address(request, TTL, OLD), age);
}
