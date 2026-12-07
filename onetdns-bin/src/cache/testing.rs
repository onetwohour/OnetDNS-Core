//! Records, and direct reads and writes of the store, that the tests of several modules share.

use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use onetdns_proto::{Message, Name, RData, Record, RecordType, Soa};

use super::key::NormalizedRequestKey;
use super::store::NativeCache;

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

/// Reads and writes as a test names them: by request, under the current generation.
impl NativeCache {
    pub(super) fn get(
        &self,
        request: &Message,
    ) -> Option<(u16, Vec<Record>, Vec<Record>, Vec<Record>, bool)> {
        let key = NormalizedRequestKey::from_request(request)?;
        self.get_by_key(key.as_slice())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn put(
        &self,
        request: &Message,
        rcode: u16,
        answers: &[Record],
        authorities: &[Record],
        additionals: &[Record],
        authentic: bool,
        neg_soa_min: Option<u32>,
    ) {
        let Some(key) = Self::key(request) else {
            return;
        };
        self.put_by_key(
            self.epoch(),
            &key,
            request,
            rcode,
            answers,
            authorities,
            additionals,
            authentic,
            neg_soa_min,
        );
    }
}
