//! Keys, signatures and records that the tests of several modules share.

use std::net::Ipv4Addr;

use ed25519_dalek::SigningKey;
use onetdns_proto::{Name, RData, Record};

use crate::{signed_data, Dnskey, Rrsig};

thread_local! {
    pub(crate) static DS_DIGEST_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn a_record(name: &str, ttl: u32, ip: [u8; 4]) -> Record {
    Record::new(
        Name::from_str(name).unwrap(),
        ttl,
        RData::A(Ipv4Addr::from(ip)),
    )
}

pub(crate) fn test_key() -> (SigningKey, Dnskey) {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let dnskey = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 15,
        public_key: sk.verifying_key().to_bytes().to_vec(),
    };
    (sk, dnskey)
}

pub(crate) fn p256_key(seed: u8) -> (p256::ecdsa::SigningKey, Dnskey) {
    let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let point = sk.verifying_key().to_sec1_point(false);
    let dnskey = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 13,
        public_key: point.as_bytes()[1..].to_vec(),
    };
    (sk, dnskey)
}

pub(crate) fn dnskey_rec(zone: &str, key: &Dnskey) -> Record {
    Record::new(
        Name::from_str(zone).unwrap(),
        3600,
        RData::Unknown(48, key.rdata_bytes()),
    )
}

/// Builds the signed data with `signed_data`, so the test exercises signing rather than a
/// canonical-form mismatch.
pub(crate) fn sign(
    sk: &p256::ecdsa::SigningKey,
    key: &Dnskey,
    signer: &str,
    type_covered: u16,
    rrset: &[Record],
) -> Rrsig {
    use p256::ecdsa::{signature::Signer, Signature};
    let mut rrsig = Rrsig {
        type_covered,
        algorithm: 13,
        labels: rrset[0].name.num_labels() as u8,
        original_ttl: 3600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key.key_tag(),
        signer: Name::from_str(signer).unwrap(),
        signature: vec![],
    };
    let sig: Signature = sk.sign(&signed_data(&rrsig, rrset));
    rrsig.signature = sig.to_bytes().to_vec();
    rrsig
}

pub(crate) fn rrsig_rec(owner: &str, rrsig: &Rrsig) -> Record {
    Record::new(
        Name::from_str(owner).unwrap(),
        3600,
        RData::Unknown(46, rrsig.rdata_bytes()),
    )
}

pub(crate) fn nsec_record(owner: &str, next: &str, types: &[u16]) -> Record {
    let mut rdata = Vec::new();
    for label in next.trim_end_matches('.').split('.') {
        rdata.push(label.len() as u8);
        rdata.extend_from_slice(label.as_bytes());
    }
    rdata.push(0);
    let max = types.iter().copied().max().unwrap_or(0);
    let nbytes = (max / 8 + 1) as usize;
    let mut bm = vec![0u8; nbytes];
    for &t in types {
        bm[(t / 8) as usize] |= 0x80 >> (t % 8);
    }
    rdata.push(0);
    rdata.push(nbytes as u8);
    rdata.extend_from_slice(&bm);
    Record::new(
        Name::from_str(owner).unwrap(),
        3600,
        RData::Unknown(47, rdata),
    )
}

pub(crate) fn nsec3_record(
    owner_hash: &[u8],
    zone: &str,
    salt: &[u8],
    iter: u16,
    next_hashed: &[u8],
    types: &[u16],
) -> Record {
    let mut rdata = Vec::new();
    rdata.push(1);
    rdata.push(0);
    rdata.extend_from_slice(&iter.to_be_bytes());
    rdata.push(salt.len() as u8);
    rdata.extend_from_slice(salt);
    rdata.push(next_hashed.len() as u8);
    rdata.extend_from_slice(next_hashed);
    let max = types.iter().copied().max().unwrap_or(0);
    let nbytes = (max / 8 + 1) as usize;
    let mut bm = vec![0u8; nbytes];
    for &t in types {
        bm[(t / 8) as usize] |= 0x80 >> (t % 8);
    }
    rdata.push(0);
    rdata.push(nbytes as u8);
    rdata.extend_from_slice(&bm);
    let owner = format!("{}.{}", onetdns_core::to_base32hex(owner_hash), zone);
    Record::new(
        Name::from_str(&owner).unwrap(),
        3600,
        RData::Unknown(50, rdata),
    )
}
