use super::*;

use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::RData;

use crate::testing::{dnskey_rec, ecdsa_key, name_key, nsec_rec, rrsig_rec, trusted};

#[test]
fn validated_key_cache_expires_and_follows_anchor_rotation() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("example").unwrap();
    let key = zone.canonical_key();
    let anchors = Arc::new(Vec::new());
    let secure = || ZoneTrust::Secure(Vec::new().into());

    let expired = trusted(secure(), &anchors, 0);
    let mut cache = rec.validated_keys.lock(&key);
    cache.put_weighted(key.clone(), expired, key.len());
    drop(cache);
    assert!(rec.zone_trust(&key, &anchors).is_none());

    rec.learn(&zone, trusted(secure(), &anchors, 300));
    assert!(rec.zone_trust(&key, &anchors).is_some());

    let rotated = Arc::new(Vec::new());
    assert!(rec.zone_trust(&key, &rotated).is_none());

    assert!(rec.zone_trust(&key, &anchors).is_none());
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_validated_key_cache_hit() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("bench.example").unwrap();
    let zone_key = zone.canonical_key();
    let anchors = rec.trust_anchors.load_full();
    let keys: Vec<onetdns_dnssec::Dnskey> = (0..2)
        .map(|seed| onetdns_dnssec::Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 13,
            public_key: vec![seed; 64],
        })
        .collect();
    rec.learn(
        &zone,
        trusted(ZoneTrust::Secure(keys.into()), &anchors, 300),
    );

    const HITS: u32 = 1_000_000;
    let started = Instant::now();
    for _ in 0..HITS {
        std::hint::black_box(rec.zone_trust(&zone_key, &anchors).expect("cache hit"));
    }
    let elapsed = started.elapsed();
    println!(
        "validated-key-cache-hit: {:.1} ns/hit ({HITS} hits in {elapsed:?})",
        elapsed.as_nanos() as f64 / f64::from(HITS)
    );
}

#[test]
fn dnskey_cache_honors_zero_ttl_and_expiry() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let key = name_key("example");
    let records = vec![Record::new(
        Name::from_str("example").unwrap(),
        300,
        RData::Unknown(RecordType::DNSKEY.0, vec![1, 2, 3]),
    )];
    let signatures = vec![onetdns_dnssec::Rrsig {
        type_covered: RecordType::DNSKEY.0,
        algorithm: 13,
        labels: 1,
        original_ttl: 300,
        expiration: now_secs().wrapping_add(300),
        inception: now_secs().wrapping_sub(60),
        key_tag: 1,
        signer: Name::from_str("example").unwrap(),
        signature: vec![0; 64],
    }];

    let keys = Arc::new((records, signatures));
    rec.dnskey_store(key.clone(), keys.clone(), 0);
    assert!(rec.dnskey_cached(&key).is_none());

    rec.dnskey_store(key.clone(), keys, 300);
    assert!(rec.dnskey_cached(&key).is_some());
    rec.dnskey_cache.lock(&key).put(
        key.clone(),
        DnskeyEntry {
            keys: Arc::default(),
            lifetime: TtlLifetime::expired(),
        },
    );
    assert!(rec.dnskey_cached(&key).is_none());
}

#[test]
fn key_caches_charge_what_a_key_set_holds() {
    const BLOB: usize = 512;
    let cap = 64;
    let budget = cap * usize::from(onetdns_forward::UPSTREAM_UDP_PAYLOAD);
    let rec = Recursor::new(vec![], Duration::from_secs(1)).with_ns_cache_max(cap);
    let anchors = Arc::new(Vec::new());
    let key = onetdns_dnssec::Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 8,
        public_key: vec![7; BLOB],
    };
    for index in 0..1_024 {
        let zone = Name::from_str(&format!("z{index}.example")).unwrap();
        let rdata = RData::Unknown(RecordType::DNSKEY.0, key.rdata_bytes());
        let records = vec![Record::new(zone.clone(), 3600, rdata); 4];
        let signature = onetdns_dnssec::Rrsig {
            type_covered: RecordType::DNSKEY.0,
            algorithm: 8,
            labels: 2,
            original_ttl: 3600,
            expiration: 0,
            inception: 0,
            key_tag: 1,
            signer: zone.clone(),
            signature: vec![0; BLOB],
        };
        let keys = Arc::new((records, vec![signature; 4]));
        rec.dnskey_store(zone.canonical_key(), keys, 3600);
        let trust = ZoneTrust::Secure(vec![key.clone(); 8].into());
        rec.learn(&zone, trusted(trust, &anchors, 3600));
    }
    let held = |lens: &mut dyn Iterator<Item = usize>| lens.sum::<usize>();
    let fetched = held(&mut rec.dnskey_cache.each().map(|shard| shard.len()));
    let validated = held(&mut rec.validated_keys.each().map(|shard| shard.len()));
    assert!(fetched > 0 && validated > 0);
    assert!(
        fetched * 8 * BLOB <= budget,
        "가져온 키 집합이 예산을 넘게 남았습니다: {fetched}"
    );
    assert!(
        validated * 8 * BLOB <= budget,
        "검증한 키 집합이 예산을 넘게 남았습니다: {validated}"
    );
}

#[test]
fn a_ds_lasts_as_long_as_its_signature() {
    let child = Name::from_str("child.example").unwrap();
    let ds = onetdns_dnssec::Ds {
        key_tag: 1234,
        algorithm: 13,
        digest_type: 2,
        digest: vec![7; 32],
    };
    let ds_record = Record::new(
        child.clone(),
        300,
        RData::Unknown(RecordType::DS.0, ds.rdata_bytes()),
    );
    let signature = onetdns_dnssec::Rrsig {
        type_covered: RecordType::DS.0,
        algorithm: 13,
        labels: child.num_labels() as u8,
        original_ttl: 5,
        expiration: now_secs().wrapping_add(300),
        inception: now_secs().wrapping_sub(1),
        key_tag: 5678,
        signer: Name::from_str("example").unwrap(),
        signature: vec![9; 64],
    };
    let signature_record = Record::new(
        child.clone(),
        7,
        RData::Unknown(RecordType::RRSIG.0, signature.rdata_bytes()),
    );
    let mut response = Message::default();
    response.authorities = vec![ds_record, signature_record];

    let found = DsEvidence::of(&response.authorities, &child);
    assert_eq!(found.records[0].ttl, 7);
    assert_eq!(found.rrsigs.len(), 1);
    assert!(found.is_supported);
    assert_eq!(found.lasts(now_secs()), 5);
}

#[test]
fn each_denial_signature_is_kept_once() {
    let (signing_key, key) = ecdsa_key(93);
    let child = Name::from_str("child.example").unwrap();
    let nsec = nsec_rec(
        "child.example",
        "z.example",
        &[RecordType::NS.0, RecordType::RRSIG.0, RecordType::NSEC.0],
    );
    let signature = rrsig_rec(
        &signing_key,
        &key,
        "example",
        RecordType::NSEC.0,
        std::slice::from_ref(&nsec),
    );
    let mut elsewhere = signature.clone();
    elsewhere.name = Name::from_str("other.example").unwrap();
    let authorities = [nsec.clone(), nsec, elsewhere, signature.clone()];

    let found = DsEvidence::of(&authorities, &child);
    assert_eq!(found.nsec.len(), 2, "입력 RR은 손실 없이 보존한다");
    assert_eq!(
        found.denial_rrsigs,
        [signature],
        "NSEC가 있는 이름의 서명만 한 번씩 쥔다"
    );
}

#[test]
fn a_denial_lasts_as_long_as_its_signature() {
    let (signing_key, key) = ecdsa_key(93);
    let nsec = nsec_rec(
        "child.example",
        "z.example",
        &[RecordType::NS.0, RecordType::RRSIG.0, RecordType::NSEC.0],
    );
    let signature = rrsig_rec(
        &signing_key,
        &key,
        "example",
        RecordType::NSEC.0,
        std::slice::from_ref(&nsec),
    );
    let signature = onetdns_dnssec::Rrsig::from_record(&signature).unwrap();
    let now = now_secs();
    for (record_ttl, original_ttl, left) in [(9, 3600, 3600), (3600, 8, 3600), (3600, 3600, 7)] {
        let signature = onetdns_dnssec::Rrsig {
            original_ttl,
            expiration: now.wrapping_add(left),
            inception: now.wrapping_sub(1),
            ..signature.clone()
        };
        let signature = Record::new(
            nsec.name.clone(),
            record_ttl,
            RData::Unknown(RecordType::RRSIG.0, signature.rdata_bytes()),
        );
        let found = DsEvidence::of(&[nsec.clone(), signature], &nsec.name);
        assert_eq!(
            found.lasts(now),
            record_ttl.min(original_ttl).min(left),
            "부재 증명의 서명이 허락한 것보다 오래 판정을 씁니다"
        );
    }
}

#[test]
fn a_key_set_is_cached_no_longer_than_its_signatures_allow() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("example").unwrap();
    let (signing_key, key) = ecdsa_key(95);
    let dnskey = dnskey_rec("example", &key);
    let signature = rrsig_rec(
        &signing_key,
        &key,
        "example",
        RecordType::DNSKEY.0,
        std::slice::from_ref(&dnskey),
    );
    let signature = onetdns_dnssec::Rrsig {
        original_ttl: 60,
        ..onetdns_dnssec::Rrsig::from_record(&signature).unwrap()
    };
    let mut response = Message::default();
    response.answers = vec![
        dnskey,
        Record::new(
            zone.clone(),
            3600,
            RData::Unknown(RecordType::RRSIG.0, signature.rdata_bytes()),
        ),
    ];
    rec.absorb_dnskey_response(&zone, &response);
    let (_, left) = rec
        .dnskey_cached(&name_key("example"))
        .expect("서명된 키 집합을 캐시하지 않았습니다");
    assert!(left <= 60, "서명의 Original TTL 보다 오래 캐시합니다");

    let rec = Recursor::new(vec![], Duration::from_secs(1));
    response.answers.truncate(1);
    rec.absorb_dnskey_response(&zone, &response);
    let cached = rec.dnskey_cached(&name_key("example"));
    assert!(cached.is_none(), "서명 없는 키 집합을 캐시했습니다");
}
