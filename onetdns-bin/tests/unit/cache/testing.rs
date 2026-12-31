use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use onetdns_proto::{Message, Name, RData, Record, RecordType, Soa};

use super::answer::reply;
use super::handle::CacheHandle;
use super::key::{FlightKey, NormalizedRequestKey};
use super::store::{CacheEpoch, NativeCache};
use crate::native::ResolveOutcome;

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

impl CacheHandle {
    pub(crate) fn keep(&self, epoch: CacheEpoch, request: &Message, outcome: &mut ResolveOutcome) {
        let key = FlightKey::from_request(request).unwrap();
        let key = self.hashed(key.as_slice());
        self.store(epoch, key, request, outcome, false);
        self.remember(epoch, key, outcome);
    }

    pub(crate) fn stored_outcome(&self, request: &Message) -> Option<ResolveOutcome> {
        let key = NormalizedRequestKey::from_request(request)?;
        self.answer(self.hashed(key.as_slice()), request)
    }
}

impl NativeCache {
    pub(super) fn get(&self, request: &Message) -> Option<Message> {
        let key = NormalizedRequestKey::from_request(request)?;
        self.answer(self.hashed(key.as_slice()), request)?
            .into_response()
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
