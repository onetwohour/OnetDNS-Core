use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::{Edns, RData, ResponseCode};

use crate::testing::{
    a_answer, bare_step, base, dnskey_rec, ecdsa_key, name_key, nsec_rec, rrsig_rec,
    spawn_cohosted_zones, spawn_server, trusted, AMPLE, BOGUS_ANSWERS, COHOSTED_TARGET,
};
use crate::RecurseError;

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

#[test]
fn keys_that_fail_validation_are_asked_for_again() {
    let (signing_key, key) = ecdsa_key(95);
    let (_, trusted_key) = ecdsa_key(96);
    let root = Name::root();
    let anchor = onetdns_dnssec::Ds::from_dnskey(&trusted_key, &root, 2).unwrap();
    let rec = Recursor::new(vec![], Duration::from_secs(1)).with_trust_anchors(vec![anchor]);
    let keys = dnskey_rec(".", &key);
    let covered = std::slice::from_ref(&keys);
    let signature = rrsig_rec(&signing_key, &key, ".", RecordType::DNSKEY.0, covered);
    let mut response = Message::default();
    response.answers = vec![keys, signature];
    rec.absorb_dnskey_response(&root, &response);
    let chain = [bare_step(&root)];
    let trust = rec.chain_trust(&chain, &[]);
    assert!(matches!(trust, Err(NoTrust::Bogus(_))));
    let trust = rec.chain_trust(&chain, &[]);
    assert!(matches!(trust, Err(NoTrust::Missing(_))));
}

#[test]
fn an_unsigned_delegation_proven_in_a_referral_is_insecure() {
    use onetdns_dnssec::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};
    let parent = Name::from_str("example").unwrap();
    let child = Name::from_str("child.example").unwrap();
    let signer = ZoneSigner::generate(parent.clone(), [94; 32]);
    let delegation = Record::new(
        child.clone(),
        3600,
        RData::Ns(Name::from_str("ns.child.example").unwrap()),
    );
    let hashed_twice = Nsec3Params {
        iterations: 1,
        ..Nsec3Params::default()
    };
    for mode in [DenialMode::Nsec, DenialMode::Nsec3(hashed_twice)] {
        let referral = sign_zone_with(
            std::slice::from_ref(&delegation),
            &signer,
            onetdns_core::unix_now(),
            &mode,
        );
        let chain = [
            ZoneStep {
                start_trust: Some(ValidatedKeyEntry {
                    trust: ZoneTrust::Secure(signer.dnskeys().into()),
                    anchors: Arc::new(Vec::new()),
                    lifetime: TtlLifetime::new(3600),
                }),
                ..bare_step(&parent)
            },
            ZoneStep {
                ds: DsEvidence::of(&referral, &child),
                ..bare_step(&child)
            },
        ];
        let recursor = Recursor::new(vec![], Duration::from_secs(1)).with_dnssec_strict(true);
        assert!(
            matches!(recursor.chain_trust(&chain, &[]), Ok(ZoneTrust::Insecure)),
            "{mode:?}: 위임에 DS 가 없다는 증명을 받아들이지 않았습니다"
        );
        let recursor = recursor.with_nsec3_max_iterations(0);
        let refused = matches!(
            recursor.chain_trust(&chain, &[]),
            Err(NoTrust::Bogus(ede_code::UNSUPPORTED_NSEC3_ITERATIONS))
        );
        assert_eq!(refused, matches!(mode, DenialMode::Nsec3(_)));
    }
}

fn below_example(
    rec: &Recursor,
    key: &onetdns_dnssec::Dnskey,
    ttl: u32,
    below: Vec<ZoneStep>,
) -> Vec<ZoneStep> {
    let keys = ZoneTrust::Secure(vec![key.clone()].into());
    let start = ZoneStep {
        start_trust: Some(trusted(keys, &rec.trust_anchors.load_full(), ttl)),
        ..bare_step(&Name::from_str("example").unwrap())
    };
    std::iter::once(start).chain(below).collect()
}

fn step(zone: &str, evidence: &[Record]) -> ZoneStep {
    let zone = Name::from_str(zone).unwrap();
    ZoneStep {
        ds: DsEvidence::of(evidence, &zone),
        ..bare_step(&zone)
    }
}

fn no_ds(types: &[u16]) -> (onetdns_dnssec::Dnskey, [Record; 2]) {
    let (signing_key, key) = ecdsa_key(96);
    let nsec = nsec_rec("child.example", "z.example", types);
    let covered = std::slice::from_ref(&nsec);
    let signature = rrsig_rec(&signing_key, &key, "example", RecordType::NSEC.0, covered);
    (key, [nsec, signature])
}

const UNSIGNED: &[u16] = &[RecordType::NS.0, RecordType::RRSIG.0, RecordType::NSEC.0];

fn seconds_left(rec: &Recursor, zone: &str) -> Option<u32> {
    let known = rec.zone_trust(&name_key(zone), rec.trust_anchors.load().as_arc())?;
    known.lifetime.remaining_secs(cache_now_millis())
}

#[test]
fn a_missing_ds_must_be_proven_only_when_strict() {
    let host = &[RecordType::A.0, RecordType::RRSIG.0, RecordType::NSEC.0];
    let (key, delegation) = no_ds(UNSIGNED);
    let (_, no_delegation) = no_ds(host);
    for (evidence, proven) in [
        (&delegation[..], true),
        (&no_delegation, false),
        (&[], false),
    ] {
        for strict in [false, true] {
            let rec = Recursor::new(vec![], Duration::from_secs(1)).with_dnssec_strict(strict);
            let below = vec![step("child.example", evidence)];
            let chain = below_example(&rec, &key, 3600, below);
            let accepted = matches!(rec.chain_trust(&chain, &[]), Ok(ZoneTrust::Insecure));
            assert_eq!(accepted, proven || !strict, "{evidence:?}");
        }
    }
}

#[test]
fn a_zone_whose_ds_this_server_cannot_use_is_unsigned() {
    let (signing_key, key) = ecdsa_key(96);
    let ds = onetdns_dnssec::Ds {
        key_tag: 1,
        algorithm: 200,
        digest_type: 2,
        digest: vec![1; 32],
    };
    let ds = RData::Unknown(RecordType::DS.0, ds.rdata_bytes());
    let ds = Record::new(Name::from_str("child.example").unwrap(), 3600, ds);
    let covered = std::slice::from_ref(&ds);
    let signed = rrsig_rec(&signing_key, &key, "example", RecordType::DS.0, covered);
    for (evidence, unsigned) in [(vec![ds.clone(), signed], true), (vec![ds], false)] {
        let rec = Recursor::new(vec![], Duration::from_secs(1));
        let chain = below_example(&rec, &key, 3600, vec![step("child.example", &evidence)]);
        let trust = rec.chain_trust(&chain, &[]);
        assert_eq!(matches!(trust, Ok(ZoneTrust::Insecure)), unsigned);
    }
}

#[test]
fn trust_ends_no_later_than_what_it_follows_from() {
    let (key, evidence) = no_ds(UNSIGNED);
    for (above, max) in [(5, u32::MAX), (3600, 5)] {
        let rec = Recursor::new(vec![], Duration::from_secs(1)).with_recursive_cache_ttl_max(max);
        let below = vec![step("child.example", &evidence)];
        let chain = below_example(&rec, &key, above, below);
        assert!(rec.chain_trust(&chain, &[]).is_ok());
        let left = seconds_left(&rec, "child.example").expect("신뢰를 남기지 않았습니다");
        assert!(left <= 5, "{left}초 남았습니다");
    }
}

#[test]
fn keys_are_trusted_no_longer_than_the_ds_or_the_keys_last() {
    let (parent_signing, parent_key) = ecdsa_key(97);
    let (child_signing, child_key) = ecdsa_key(98);
    let child = Name::from_str("child.example").unwrap();
    let ds = onetdns_dnssec::Ds::from_dnskey(&child_key, &child, 2).unwrap();
    let ds = RData::Unknown(RecordType::DS.0, ds.rdata_bytes());
    let ds = Record::new(child.clone(), 3600, ds);
    let signed = |key: (_, _), signer, rtype: RecordType, record: &Record| {
        rrsig_rec(key.0, key.1, signer, rtype.0, std::slice::from_ref(record))
    };
    let parent = (&parent_signing, &parent_key);
    let ds_signature = signed(parent, "example", RecordType::DS, &ds);
    let key = dnskey_rec("child.example", &child_key);
    let own = (&child_signing, &child_key);
    let key_signature = signed(own, "child.example", RecordType::DNSKEY, &key);
    for (ds_ttl, key_ttl, fetched) in [(3600, 7, true), (3600, 7, false), (7, 3600, true)] {
        let rec = Recursor::new(vec![], Duration::from_secs(1));
        let ds = Record {
            ttl: ds_ttl,
            ..ds.clone()
        };
        let below = vec![step("child.example", &[ds, ds_signature.clone()])];
        let chain = below_example(&rec, &parent_key, 3600, below);
        assert!(matches!(
            rec.chain_trust(&chain, &[]),
            Err(NoTrust::Missing(step)) if step.zone.eq_ignore_case(&child)
        ));

        let mut reply = Message::default();
        let key = Record {
            ttl: key_ttl,
            ..key.clone()
        };
        reply.answers = vec![key, key_signature.clone()];
        let keys = Some(rec.absorb_dnskey_response(&child, &reply));
        let zone = child.clone();
        let keys = Rc::new(FetchedKeys { zone, keys });
        let keys = if fetched { &[keys][..] } else { &[] };
        let trust = rec.chain_trust(&chain, keys);
        assert!(matches!(trust, Ok(ZoneTrust::Secure(_))));
        let left = seconds_left(&rec, "child.example").expect("신뢰를 남기지 않았습니다");
        assert!(left <= 7, "{left}초 남았습니다");
    }
}

#[test]
fn trust_kept_below_a_zone_found_unsigned_is_not_built_on() {
    let (key, evidence) = no_ds(UNSIGNED);
    let rec = Recursor::new(vec![], Duration::from_secs(1)).with_dnssec_strict(true);
    let zones = [
        "child.example",
        "sub.child.example",
        "leaf.sub.child.example",
    ];
    let below = zones.map(|zone| step(zone, &evidence)).to_vec();
    let chain = below_example(&rec, &key, 3600, below);
    let secure = ZoneTrust::Secure(vec![key].into());
    let anchors = rec.trust_anchors.load_full();
    rec.learn(&chain[2].zone, trusted(secure, &anchors, 3600));
    let trust = rec.chain_trust(&chain, &[]);
    assert!(matches!(trust, Ok(ZoneTrust::Insecure)));
}

#[test]
fn trust_already_known_needs_nothing_from_the_walk() {
    let (key, _) = no_ds(UNSIGNED);
    let secure = ZoneTrust::Secure(vec![key.clone()].into());
    for (zone, trust) in [
        ("child.example", ZoneTrust::Insecure),
        ("sub.child.example", secure),
    ] {
        let rec = Recursor::new(vec![], Duration::from_secs(1)).with_dnssec_strict(true);
        let below = ["child.example", "sub.child.example"].map(|zone| step(zone, &[]));
        let chain = below_example(&rec, &key, 3600, below.to_vec());
        let entry = trusted(trust, &rec.trust_anchors.load_full(), 3600);
        let expected = entry.is_insecure();
        rec.learn(&Name::from_str(zone).unwrap(), entry);
        let Ok(trust) = rec.chain_trust(&chain, &[]) else {
            panic!("{zone}의 신뢰를 알면서 증거를 찾았습니다");
        };
        assert_eq!(matches!(trust, ZoneTrust::Insecure), expected, "{zone}");
    }
}

#[test]
fn the_ds_of_a_cut_below_an_unsigned_delegation_is_not_asked_for() {
    const PORT: u16 = 5414;
    let (root, ds_queries) = spawn_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 52),
        Ipv4Addr::new(127, 0, 0, 53),
        PORT,
    );

    let anchor = onetdns_dnssec::Ds {
        key_tag: 1,
        algorithm: 13,
        digest_type: 2,
        digest: vec![1; 32],
    };
    let rec = validating_recursor(root, PORT, anchor).with_dnssec_permissive(true);
    let resp = rec
        .resolve(
            &Name::from_str("o-o.myaddr.l.parent.test").unwrap(),
            RecordType::A,
        )
        .expect("검증을 켜도 경계를 따라 내려가야 합니다");
    assert!(resp
        .answers
        .iter()
        .any(|record| matches!(&record.rdata, RData::A(ip) if *ip == COHOSTED_TARGET)));
    assert_eq!(ds_queries.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[expect(clippy::too_many_lines)]
fn spawn_signed_cohosted_zones(
    root_ip: Ipv4Addr,
    zone_ip: Ipv4Addr,
    port: u16,
    child_ds_seed: Option<u8>,
) -> (SocketAddr, onetdns_dnssec::Ds) {
    fn name(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }
    fn ds_rec(owner: &str, key: &onetdns_dnssec::Dnskey) -> Record {
        let ds = onetdns_dnssec::Ds::from_dnskey(key, &name(owner), 2).unwrap();
        Record::new(
            name(owner),
            3600,
            RData::Unknown(RecordType::DS.0, ds.rdata_bytes()),
        )
    }

    let (root_sk, root_key) = ecdsa_key(71);
    let (parent_sk, parent_key) = ecdsa_key(72);
    let (child_sk, child_key) = ecdsa_key(73);
    let anchor = onetdns_dnssec::Ds::from_dnskey(&root_key, &Name::root(), 2).unwrap();

    let root_dnskey = vec![dnskey_rec(".", &root_key)];
    let root_dnskey_sig = rrsig_rec(&root_sk, &root_key, ".", 48, &root_dnskey);
    let parent_ds = vec![ds_rec("parent.test", &parent_key)];
    let parent_ds_sig = rrsig_rec(&root_sk, &root_key, ".", RecordType::DS.0, &parent_ds);
    spawn_server(&root_ip.to_string(), port, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        if q.qtype == RecordType::DNSKEY && q.name.is_root() {
            m.header.authoritative = true;
            m.answers.extend(root_dnskey.iter().cloned());
            m.answers.push(root_dnskey_sig.clone());
            return m;
        }
        m.authorities.push(Record::new(
            name("parent.test"),
            3600,
            RData::Ns(name("ns.parent.test")),
        ));
        m.authorities.extend(parent_ds.iter().cloned());
        m.authorities.push(parent_ds_sig.clone());
        m.additionals
            .push(Record::new(name("ns.parent.test"), 3600, RData::A(zone_ip)));
        m
    });

    let parent_dnskey = vec![dnskey_rec("parent.test", &parent_key)];
    let parent_dnskey_sig = rrsig_rec(&parent_sk, &parent_key, "parent.test", 48, &parent_dnskey);
    let child_dnskey = vec![dnskey_rec("l.parent.test", &child_key)];
    let child_dnskey_sig = rrsig_rec(&child_sk, &child_key, "l.parent.test", 48, &child_dnskey);
    let child_ns = vec![Record::new(
        name("l.parent.test"),
        3600,
        RData::Ns(name("ns.parent.test")),
    )];
    let child_ns_sig = rrsig_rec(
        &child_sk,
        &child_key,
        "l.parent.test",
        RecordType::NS.0,
        &child_ns,
    );
    let child_ds = child_ds_seed.map(|seed| {
        let ds = vec![ds_rec("l.parent.test", &ecdsa_key(seed).1)];
        let signature = rrsig_rec(
            &parent_sk,
            &parent_key,
            "parent.test",
            RecordType::DS.0,
            &ds,
        );
        (ds, signature)
    });
    let host = vec![Record::new(
        name("host.l.parent.test"),
        3600,
        RData::A(COHOSTED_TARGET),
    )];
    let host_sig = rrsig_rec(&child_sk, &child_key, "l.parent.test", 1, &host);
    let apex = vec![Record::new(
        name("l.parent.test"),
        3600,
        RData::A(COHOSTED_TARGET),
    )];
    let apex_sig = rrsig_rec(&child_sk, &child_key, "l.parent.test", 1, &apex);
    let told_apex = std::sync::atomic::AtomicBool::new(false);
    spawn_server(&zone_ip.to_string(), port, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        m.header.authoritative = true;
        let (records, signature): (&[Record], &Record) =
            match (q.name.to_ascii_lower().as_str(), q.qtype) {
                ("parent.test", RecordType::DNSKEY) => (&parent_dnskey, &parent_dnskey_sig),
                ("l.parent.test", RecordType::DNSKEY) => (&child_dnskey, &child_dnskey_sig),
                ("l.parent.test", RecordType::NS) => {
                    m.additionals.push(Record::new(
                        name("ns.parent.test"),
                        3600,
                        RData::A(zone_ip),
                    ));
                    (&child_ns, &child_ns_sig)
                }
                ("l.parent.test", RecordType::DS) => match &child_ds {
                    Some((ds, signature)) => (ds, signature),
                    None => {
                        m.header.rcode = ResponseCode::Refused.0;
                        return m;
                    }
                },
                ("host.l.parent.test", RecordType::A) => (&host, &host_sig),
                ("l.parent.test", RecordType::A)
                    if !told_apex.swap(true, std::sync::atomic::Ordering::Relaxed) =>
                {
                    (&apex, &apex_sig)
                }
                _ => return m,
            };
        m.answers.extend(records.iter().cloned());
        m.answers.push(signature.clone());
        m
    });
    (SocketAddr::new(IpAddr::V4(root_ip), port), anchor)
}

#[test]
fn a_signed_answer_zone_cut_validates_through_the_fetched_ds() {
    const PORT: u16 = 5415;
    let (root, anchor) = spawn_signed_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 54),
        Ipv4Addr::new(127, 0, 0, 55),
        PORT,
        Some(73),
    );
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let resp = rec
        .resolve(
            &Name::from_str("host.l.parent.test").unwrap(),
            RecordType::A,
        )
        .expect("서명된 자식 영역의 답을 받아야 합니다");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0, "{resp:?}");
    assert!(
        resp.answers
            .iter()
            .any(|record| matches!(&record.rdata, RData::A(ip) if *ip == COHOSTED_TARGET)),
        "최종 답을 얻지 못했습니다: {resp:?}"
    );
    assert!(
        resp.header.authentic_data,
        "부모에게 받은 DS로 자식 키를 확인해 Secure여야 합니다"
    );
}

#[test]
fn a_signed_answer_zone_cut_with_a_mismatched_ds_is_bogus() {
    const PORT: u16 = 5416;
    let (root, anchor) = spawn_signed_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 56),
        Ipv4Addr::new(127, 0, 0, 57),
        PORT,
        Some(74),
    );
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let resp = rec
        .resolve(
            &Name::from_str("host.l.parent.test").unwrap(),
            RecordType::A,
        )
        .expect("검증 실패도 응답으로 돌아와야 합니다");
    assert_eq!(resp.header.rcode, ResponseCode::ServFail.0, "{resp:?}");
    assert!(!resp.header.authentic_data);
}

#[test]
fn an_answer_zone_cut_whose_ds_is_refused_is_not_followed() {
    const PORT: u16 = 5460;
    let (root, anchor) = spawn_signed_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 225),
        Ipv4Addr::new(127, 0, 0, 226),
        PORT,
        None,
    );
    let rec = validating_recursor(root, PORT, anchor);
    assert_eq!(
        rec.resolve(
            &Name::from_str("host.l.parent.test").unwrap(),
            RecordType::A
        )
        .err(),
        Some(RecurseError::NoReachableNs)
    );
}

#[test]
fn a_signed_answer_at_a_hidden_child_apex_validates_through_its_ds() {
    for (port, ip, child_ds_seed, secure) in [
        (5426, Ipv4Addr::new(127, 0, 0, 76), 73, true),
        (5427, Ipv4Addr::new(127, 0, 0, 78), 74, false),
    ] {
        let (root, anchor) = spawn_signed_cohosted_zones(
            Ipv4Addr::new(127, 0, 0, ip.octets()[3] - 1),
            ip,
            port,
            Some(child_ds_seed),
        );
        let rec = Recursor::new(vec![root], AMPLE)
            .with_port(port)
            .with_test_loopback()
            .with_trust_anchors(vec![anchor]);
        let resp = rec
            .resolve(&Name::from_str("l.parent.test").unwrap(), RecordType::A)
            .expect("검증 결과와 상관없이 응답으로 돌아와야 합니다");
        if secure {
            assert_eq!(resp.header.rcode, ResponseCode::NoError.0, "{resp:?}");
            assert!(
                resp.header.authentic_data,
                "자식의 DS로 확인해 Secure여야 합니다"
            );
        } else {
            assert_eq!(resp.header.rcode, ResponseCode::ServFail.0, "{resp:?}");
            assert!(!resp.header.authentic_data);
        }
    }
}

type Counter = Arc<std::sync::atomic::AtomicUsize>;

#[expect(clippy::too_many_lines)]
fn spawn_three_level_signed_hierarchy(
    port: u16,
    [root_ip, test_ip, sub_ip]: [&str; 3],
    wrong_sub_ds: bool,
) -> (SocketAddr, onetdns_dnssec::Ds, Counter, Counter) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let name = |text: &str| Name::from_str(text).unwrap();
    let (sk_root, k_root) = ecdsa_key(31);
    let (sk_test, k_test) = ecdsa_key(32);
    let (sk_sub, k_sub) = ecdsa_key(33);
    let (_, k_other) = ecdsa_key(34);

    let anchor = onetdns_dnssec::Ds::from_dnskey(&k_root, &name("."), 2).unwrap();
    let ds_record = |owner: &str, key: &onetdns_dnssec::Dnskey| {
        let ds = onetdns_dnssec::Ds::from_dnskey(key, &name(owner), 2).unwrap();
        Record::new(name(owner), 3600, RData::Unknown(43, ds.rdata_bytes()))
    };
    let test_ds = ds_record("test", &k_test);
    let sub_ds = ds_record("sub.test", if wrong_sub_ds { &k_other } else { &k_sub });
    let test_glue: Ipv4Addr = test_ip.parse().unwrap();
    let sub_glue: Ipv4Addr = sub_ip.parse().unwrap();

    let root_queries = Arc::new(AtomicUsize::new(0));
    let leaf_queries = Arc::new(AtomicUsize::new(0));
    {
        let root_queries = root_queries.clone();
        spawn_server(root_ip, port, move |req| {
            root_queries.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first().unwrap().clone();
            let mut m = base(req);
            if q.qtype == RecordType::DNSKEY && q.name.is_root() {
                m.header.authoritative = true;
                let dk = dnskey_rec(".", &k_root);
                let sig = rrsig_rec(&sk_root, &k_root, ".", RecordType::DNSKEY.0, &[dk.clone()]);
                m.answers.push(dk);
                m.answers.push(sig);
            } else {
                m.authorities
                    .push(Record::new(name("test"), 3600, RData::Ns(name("ns.test"))));
                m.authorities.push(test_ds.clone());
                m.authorities.push(rrsig_rec(
                    &sk_root,
                    &k_root,
                    ".",
                    RecordType::DS.0,
                    &[test_ds.clone()],
                ));
                m.additionals
                    .push(Record::new(name("ns.test"), 3600, RData::A(test_glue)));
            }
            m
        });
    }
    spawn_server(test_ip, port, move |req| {
        let q = req.questions.first().unwrap().clone();
        let qname = q.name.to_ascii_lower();
        let mut m = base(req);
        if qname == "sub.test" || qname.ends_with(".sub.test") {
            m.authorities.push(Record::new(
                name("sub.test"),
                3600,
                RData::Ns(name("ns.sub.test")),
            ));
            m.authorities.push(sub_ds.clone());
            m.authorities.push(rrsig_rec(
                &sk_test,
                &k_test,
                "test",
                RecordType::DS.0,
                &[sub_ds.clone()],
            ));
            m.additionals
                .push(Record::new(name("ns.sub.test"), 3600, RData::A(sub_glue)));
            return m;
        }
        m.header.authoritative = true;
        if q.qtype == RecordType::DNSKEY && qname == "test" {
            let dk = dnskey_rec("test", &k_test);
            let sig = rrsig_rec(
                &sk_test,
                &k_test,
                "test",
                RecordType::DNSKEY.0,
                &[dk.clone()],
            );
            m.answers.push(dk);
            m.answers.push(sig);
        } else if qname == "host.test" && q.qtype == RecordType::A {
            let a = Record::new(
                name("host.test"),
                3600,
                RData::A(Ipv4Addr::new(10, 0, 0, 9)),
            );
            let sig = rrsig_rec(&sk_test, &k_test, "test", RecordType::A.0, &[a.clone()]);
            m.answers.push(a);
            m.answers.push(sig);
        }
        m
    });
    {
        let leaf_queries = leaf_queries.clone();
        spawn_server(sub_ip, port, move |req| {
            let q = req.questions.first().unwrap().clone();
            let qname = q.name.to_ascii_lower();
            let mut m = base(req);
            m.header.authoritative = true;
            if q.qtype == RecordType::DNSKEY && qname == "sub.test" {
                let dk = dnskey_rec("sub.test", &k_sub);
                let sig = rrsig_rec(
                    &sk_sub,
                    &k_sub,
                    "sub.test",
                    RecordType::DNSKEY.0,
                    &[dk.clone()],
                );
                m.answers.push(dk);
                m.answers.push(sig);
            } else if qname == "host.sub.test" && q.qtype == RecordType::A {
                leaf_queries.fetch_add(1, Ordering::SeqCst);
                let a = Record::new(
                    name("host.sub.test"),
                    3600,
                    RData::A(Ipv4Addr::new(10, 0, 0, 10)),
                );
                let sig = rrsig_rec(&sk_sub, &k_sub, "sub.test", RecordType::A.0, &[a.clone()]);
                m.answers.push(a);
                m.answers.push(sig);
            }
            m
        });
    }
    let root = SocketAddr::new(IpAddr::V4(root_ip.parse().unwrap()), port);
    (root, anchor, root_queries, leaf_queries)
}

fn warmed_recursor(root: SocketAddr, port: u16, anchor: onetdns_dnssec::Ds) -> Recursor {
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(port)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let warm = rec
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::A)
        .expect("상위 영역 해석");
    assert!(warm.header.authentic_data, "상위 영역 답은 AD=1");
    rec
}

#[test]
fn a_validated_cached_start_validates_the_child_without_walking_from_the_root() {
    use std::sync::atomic::Ordering;
    let ips = ["127.0.0.110", "127.0.0.111", "127.0.0.112"];
    let (root, anchor, root_queries, leaf_queries) =
        spawn_three_level_signed_hierarchy(5430, ips, false);
    let rec = warmed_recursor(root, 5430, anchor);
    let root_before = root_queries.load(Ordering::SeqCst);

    let resp = rec
        .resolve(&Name::from_str("host.sub.test").unwrap(), RecordType::A)
        .expect("하위 영역 해석");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(
        resp.header.authentic_data,
        "상위 영역의 검증된 키에서 이어 검증한 답은 AD=1"
    );
    assert_eq!(
        root_queries.load(Ordering::SeqCst),
        root_before,
        "루트부터 다시 걸으면 안 됨"
    );
    assert_eq!(
        leaf_queries.load(Ordering::SeqCst),
        1,
        "하위 영역에 최종 질의를 한 번만 보내야 함"
    );
}

#[test]
fn each_zone_on_the_way_is_a_start_for_the_names_below_it() {
    use std::sync::atomic::Ordering;
    let ips = ["127.0.0.116", "127.0.0.117", "127.0.0.118"];
    let (root, anchor, root_queries, _) = spawn_three_level_signed_hierarchy(5470, ips, false);
    let rec = validating_recursor(root, 5470, anchor);
    let resolve = |qname: &str| {
        let answer = rec.resolve(&Name::from_str(qname).unwrap(), RecordType::A);
        assert!(answer.unwrap().header.authentic_data, "{qname}");
    };
    resolve("host.sub.test");
    let before = root_queries.load(Ordering::SeqCst);
    resolve("host.test");
    assert_eq!(
        root_queries.load(Ordering::SeqCst),
        before,
        "지나온 영역의 신뢰를 버리고 루트부터 다시 걸었습니다"
    );
}

#[test]
fn a_zone_already_trusted_is_not_asked_for_its_keys() {
    use std::sync::atomic::Ordering;
    let ips = ["127.0.0.116", "127.0.0.117", "127.0.0.118"];
    let (root, anchor, root_queries, _) = spawn_three_level_signed_hierarchy(5490, ips, false);
    let rec = validating_recursor(root, 5490, anchor);
    let host = Name::from_str("host.sub.test").unwrap();
    assert!(rec.resolve(&host, RecordType::A).is_ok());
    for zone in ["test", "sub.test"] {
        rec.deleg_evict(&Name::from_str(zone).unwrap());
    }
    let key = Name::root().canonical_key();
    assert!(rec.dnskey_cache.lock(&key).pop(&key).is_some());
    let before = root_queries.load(Ordering::SeqCst);
    let answer = rec.resolve(&host, RecordType::A).unwrap();
    assert!(answer.header.authentic_data);
    assert_eq!(root_queries.load(Ordering::SeqCst), before + 1);
}

#[test]
fn a_validated_cached_start_still_rejects_a_mismatched_child_ds() {
    let ips = ["127.0.0.113", "127.0.0.114", "127.0.0.115"];
    let (root, anchor, _, _) = spawn_three_level_signed_hierarchy(5431, ips, true);
    let rec = warmed_recursor(root, 5431, anchor);

    let resp = rec
        .resolve(&Name::from_str("host.sub.test").unwrap(), RecordType::A)
        .expect("하위 영역 해석 시도");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::ServFail.0,
        "다른 키를 가리키는 DS는 캐시된 출발점에서도 bogus"
    );
    assert!(!resp.header.authentic_data);
}

fn spawn_signed_zone_holding_its_answer(
    port: u16,
    [root_ip, test_ip]: [&str; 2],
) -> (
    SocketAddr,
    onetdns_dnssec::Ds,
    Arc<std::sync::atomic::AtomicBool>,
) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let name = |text: &str| Name::from_str(text).unwrap();
    let (sk_root, k_root) = ecdsa_key(35);
    let (sk_test, k_test) = ecdsa_key(36);
    let anchor = onetdns_dnssec::Ds::from_dnskey(&k_root, &name("."), 2).unwrap();
    let ds = onetdns_dnssec::Ds::from_dnskey(&k_test, &name("test"), 2).unwrap();
    let test_ds = Record::new(name("test"), 3600, RData::Unknown(43, ds.rdata_bytes()));
    let test_glue: Ipv4Addr = test_ip.parse().unwrap();
    let root = spawn_server(root_ip, port, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        if q.qtype == RecordType::DNSKEY && q.name.is_root() {
            m.header.authoritative = true;
            let dk = dnskey_rec(".", &k_root);
            let sig = rrsig_rec(&sk_root, &k_root, ".", RecordType::DNSKEY.0, &[dk.clone()]);
            m.answers.push(dk);
            m.answers.push(sig);
        } else {
            m.authorities
                .push(Record::new(name("test"), 3600, RData::Ns(name("ns.test"))));
            m.authorities.push(test_ds.clone());
            m.authorities.push(rrsig_rec(
                &sk_root,
                &k_root,
                ".",
                RecordType::DS.0,
                &[test_ds.clone()],
            ));
            m.additionals
                .push(Record::new(name("ns.test"), 3600, RData::A(test_glue)));
        }
        m
    });

    let keys_first = Arc::new(AtomicBool::new(false));
    let flag = keys_first.clone();
    let sock = onetdns_core::udp::bind((test_glue, port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    std::thread::spawn(move || {
        let reply = |req: &Message| {
            let q = req.questions.first().unwrap().clone();
            let owner = q.name.to_ascii_lower();
            let mut m = base(req);
            m.header.authoritative = true;
            if q.qtype == RecordType::DNSKEY && owner == "test" {
                let dk = dnskey_rec("test", &k_test);
                let sig = rrsig_rec(
                    &sk_test,
                    &k_test,
                    "test",
                    RecordType::DNSKEY.0,
                    &[dk.clone()],
                );
                m.answers.push(dk);
                m.answers.push(sig);
            } else if q.qtype == RecordType::A && owner == "host.test" {
                let a = Record::new(
                    name("host.test"),
                    3600,
                    RData::A(Ipv4Addr::new(10, 0, 0, 11)),
                );
                let sig = rrsig_rec(&sk_test, &k_test, "test", RecordType::A.0, &[a.clone()]);
                m.answers.push(a);
                m.answers.push(sig);
            }
            m.try_encode().unwrap()
        };
        let mut buf = [0u8; 4096];
        let mut held: Option<(Message, SocketAddr)> = None;
        let mut keys_asked = false;
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                if let Some((req, to)) = held.take() {
                    let _ = sock.send_to(&reply(&req), to);
                }
                continue;
            };
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            match req.questions.first().map(|q| q.qtype) {
                Some(RecordType::DNSKEY) => {
                    keys_asked = true;
                    let _ = sock.send_to(&reply(&req), from);
                    if let Some((held_req, to)) = held.take() {
                        flag.store(true, Ordering::SeqCst);
                        let _ = sock.send_to(&reply(&held_req), to);
                    }
                }
                Some(RecordType::A) if !keys_asked => held = Some((req, from)),
                Some(RecordType::A) => {
                    flag.store(true, Ordering::SeqCst);
                    let _ = sock.send_to(&reply(&req), from);
                }
                _ => {
                    let _ = sock.send_to(&reply(&req), from);
                }
            }
        }
    });
    (root, anchor, keys_first)
}

fn validating_recursor(root: SocketAddr, port: u16, anchor: onetdns_dnssec::Ds) -> Recursor {
    Recursor::new(vec![root], AMPLE)
        .with_port(port)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor])
}

#[test]
fn a_signed_zone_is_asked_for_its_keys_alongside_the_query() {
    use std::sync::atomic::Ordering;
    let (root, anchor, keys_first) =
        spawn_signed_zone_holding_its_answer(5433, ["127.0.0.119", "127.0.0.120"]);
    let rec = validating_recursor(root, 5433, anchor);

    let resp = rec
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::A)
        .expect("서명된 영역 해석");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(resp.header.authentic_data, "검증된 답은 AD=1");
    assert!(
        keys_first.load(Ordering::SeqCst),
        "답이 나가기 전에 영역 키를 물어야 함"
    );
}

#[test]
fn unfetchable_keys_are_reported_as_an_unreachable_authority() {
    const PORT: u16 = 5424;
    let root = spawn_server("127.0.0.93", PORT, |req| {
        if req.questions.first().unwrap().qtype == RecordType::DNSKEY {
            let mut m = base(req);
            m.header.id = req.header.id.wrapping_add(1);
            return m;
        }
        a_answer(req, Ipv4Addr::new(192, 0, 2, 93))
    });
    let anchor = onetdns_dnssec::Ds {
        key_tag: 1,
        algorithm: 13,
        digest_type: 2,
        digest: vec![1; 32],
    };
    let rec = Recursor::new(vec![root], Duration::from_millis(800))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);

    let before = BOGUS_ANSWERS.get();
    let resp = rec
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::A)
        .expect("SERVFAIL 응답이어야 합니다");
    assert_eq!(resp.header.rcode, ResponseCode::ServFail.0);
    let (code, _) = Edns::from_record(resp.opt().expect("OPT"))
        .expect("EDNS")
        .ede()
        .expect("EDE");
    assert_eq!(code, ede_code::NO_REACHABLE_AUTHORITY);
    assert_eq!(
        BOGUS_ANSWERS.get(),
        before,
        "키를 받지 못한 것을 검증 실패로 셌습니다"
    );
}
