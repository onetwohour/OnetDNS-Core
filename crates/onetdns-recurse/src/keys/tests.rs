use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use onetdns_proto::{Edns, RData, ResponseCode};

use crate::testing::{
    a_answer, base, dnskey_rec, ecdsa_key, name_key, nsec_rec, rrsig_rec, spawn_cohosted_zones,
    spawn_server, COHOSTED_TARGET,
};
use crate::validate::test_thread_validation_bogus_total;
use crate::walk::WalkStart;

#[test]
fn validated_key_cache_expires_and_follows_anchor_rotation() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let key = name_key("example");
    let anchors = std::sync::Arc::new(Vec::new());

    rec.validated_keys_store(
        key.clone(),
        ZoneTrust::Secure(Vec::new().into()),
        anchors.clone(),
        0,
    );
    assert!(rec.validated_keys_cached(&key, &anchors).is_none());

    rec.validated_keys_store(
        key.clone(),
        ZoneTrust::Secure(Vec::new().into()),
        anchors.clone(),
        300,
    );
    assert!(rec.validated_keys_cached(&key, &anchors).is_some());

    let rotated = std::sync::Arc::new(Vec::new());
    assert!(rec.validated_keys_cached(&key, &rotated).is_none());

    assert!(rec.validated_keys_cached(&key, &anchors).is_none());
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_validated_key_cache_hit() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone_key = name_key("bench.example");
    let anchors = rec.trust_anchors.load_full();
    let keys: Vec<onetdns_dnssec::Dnskey> = (0..2)
        .map(|seed| onetdns_dnssec::Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 13,
            public_key: vec![seed; 64],
        })
        .collect();
    rec.validated_keys_store(
        zone_key.clone(),
        ZoneTrust::Secure(keys.into()),
        anchors.clone(),
        300,
    );

    const HITS: u32 = 1_000_000;
    let started = Instant::now();
    for _ in 0..HITS {
        std::hint::black_box(
            rec.validated_keys_cached(&zone_key, &anchors)
                .expect("cache hit"),
        );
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

    rec.dnskey_store(key.clone(), records.clone(), signatures.clone(), 0);
    assert!(rec.dnskey_cached(&key).is_none());

    rec.dnskey_store(key.clone(), records, signatures, 300);
    assert!(rec.dnskey_cached(&key).is_some());
    rec.dnskey_cache.lock(&key).put(
        key.clone(),
        DnskeyEntry {
            records: vec![],
            signatures: vec![],
            lifetime: TtlLifetime::expired(),
        },
    );
    assert!(rec.dnskey_cached(&key).is_none());
}

#[test]
/// A hostile zone can publish a key set far larger than an answer, so the key caches charge each
/// set what it holds and keep no more than their count of datagram-sized sets would.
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
        rec.dnskey_store(zone.canonical_key(), records, vec![signature; 4], 3600);
        let trust = ZoneTrust::Secure(vec![key.clone(); 8].into());
        rec.validated_keys_store(zone.canonical_key(), trust, anchors.clone(), 3600);
    }
    // Each set holds at least its key and signature bytes, whatever else it costs.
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
fn ds_rrsig_ttl_bounds_validated_key_cache_lifetime() {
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

    let (ds_records, ds_rrsigs, _, _, _, parsed_ds) = extract_ds(&response.authorities, &child);
    assert_eq!(ds_records[0].ttl, 7);
    assert_eq!(ds_rrsigs.len(), 1);
    assert_eq!(parsed_ds, vec![ds]);

    let link = onetdns_dnssec::ChainLink {
        zone: child,
        dnskeys: vec![],
        dnskey_rrsigs: vec![],
        ds_records,
        ds_rrsigs,
        ds_nsec_records: vec![],
        ds_denial_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds: parsed_ds,
    };
    assert_eq!(chain_validity_ttl(&[link], now_secs()), 5);
}

#[test]
fn extract_ds_parses_each_denial_signature_once() {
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
    let mut response = Message::default();
    response.authorities = vec![nsec.clone(), nsec, signature];

    let (_, _, nsecs, _, nsec_sigs, _) = extract_ds(&response.authorities, &child);
    assert_eq!(nsecs.len(), 2, "입력 RR은 손실 없이 보존한다");
    assert_eq!(
        nsec_sigs.len(),
        1,
        "같은 owner의 NSEC가 중복돼도 RRSIG 한 개를 제곱 복제하면 안 된다"
    );
}

#[test]
fn a_denial_signature_bounds_the_chain_lifetime() {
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
        let link = onetdns_dnssec::ChainLink {
            zone: nsec.name.clone(),
            dnskeys: vec![],
            dnskey_rrsigs: vec![],
            ds_records: vec![],
            ds_rrsigs: vec![],
            ds_nsec_records: vec![nsec.clone()],
            ds_nsec3_records: vec![],
            ds_denial_rrsigs: vec![Record::new(
                nsec.name.clone(),
                record_ttl,
                RData::Unknown(RecordType::RRSIG.0, signature.rdata_bytes()),
            )],
            ds: vec![],
        };
        assert_eq!(
            chain_validity_ttl(&[link], now),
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
    let (records, _) = rec
        .dnskey_cached(&name_key("example"))
        .expect("서명된 키 집합을 캐시하지 않았습니다");
    assert!(
        records.iter().all(|record| record.ttl <= 60),
        "서명의 Original TTL 보다 오래 캐시합니다"
    );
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
    let step = |zone: &Name| ZoneStep {
        zone: zone.clone(),
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec3_records: vec![],
        ds_denial_rrsigs: vec![],
        ds: vec![],
        start_trust: None,
    };
    for mode in [DenialMode::Nsec, DenialMode::Nsec3(Nsec3Params::default())] {
        let referral = sign_zone_with(
            std::slice::from_ref(&delegation),
            &signer,
            onetdns_core::unix_now(),
            &mode,
        );
        let (ds_records, ds_rrsigs, ds_nsec_records, ds_nsec3_records, ds_denial_rrsigs, ds) =
            extract_ds(&referral, &child);
        let chain = [
            ZoneStep {
                start_trust: Some(ValidatedKeyEntry {
                    trust: ZoneTrust::Secure(signer.dnskeys().into()),
                    anchors: Arc::new(Vec::new()),
                    lifetime: TtlLifetime::new(3600),
                }),
                ..step(&parent)
            },
            ZoneStep {
                ds_records,
                ds_rrsigs,
                ds_nsec_records,
                ds_nsec3_records,
                ds_denial_rrsigs,
                ds,
                ..step(&child)
            },
        ];
        let recursor = Recursor::new(vec![], Duration::from_secs(1)).with_dnssec_strict(true);
        assert_eq!(
            recursor
                .validated_chain_keys(&chain, Instant::now() + Duration::from_secs(1))
                .err(),
            Some(SecurityStatus::Insecure),
            "{mode:?}: 위임에 DS 가 없다는 증명을 받아들이지 않았습니다"
        );
    }
}

#[test]
/// Unlike a referral, this cut comes without DS evidence; without it the signed child zone
/// would drop to Insecure unproven and validation would be disabled.
fn an_answer_zone_cut_fetches_its_ds_when_validating() {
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
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let mut budget = rec.budget();
    let qname = Name::from_str("o-o.myaddr.l.parent.test").unwrap();
    let (resp, chain) = rec
        .iterate_from(
            &qname,
            RecordType::A,
            &mut budget,
            WalkStart::root(vec![root]),
            true,
        )
        .expect("검증을 켜도 경계를 따라 내려가야 합니다");
    assert!(resp
        .answers
        .iter()
        .any(|record| matches!(&record.rdata, RData::A(ip) if *ip == COHOSTED_TARGET)));
    assert_eq!(ds_queries.load(std::sync::atomic::Ordering::Relaxed), 1);
    let child = chain
        .iter()
        .find(|step| step.zone.to_ascii_lower() == "l.parent.test")
        .expect("자식 영역이 체인에 있어야 합니다");
    assert_eq!(
        child.ds.iter().map(|ds| ds.key_tag).collect::<Vec<_>>(),
        vec![4321],
        "부모에게 받은 DS가 체인에 기록돼야 합니다"
    );
}

/// Each zone has its own key. The child's NS is answered authoritatively and its DS, signed
/// with the parent key, only to DS queries. `child_ds_seed` picks the key the DS is made from;
/// a key other than the child's gives a forged DS. Returns the root address and the root trust
/// anchor.
#[expect(clippy::too_many_lines)]
fn spawn_signed_cohosted_zones(
    root_ip: Ipv4Addr,
    zone_ip: Ipv4Addr,
    port: u16,
    child_ds_seed: u8,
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
    let (_, ds_key) = ecdsa_key(child_ds_seed);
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
    let child_ds = vec![ds_rec("l.parent.test", &ds_key)];
    let child_ds_sig = rrsig_rec(
        &parent_sk,
        &parent_key,
        "parent.test",
        RecordType::DS.0,
        &child_ds,
    );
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
                ("l.parent.test", RecordType::DS) => (&child_ds, &child_ds_sig),
                ("host.l.parent.test", RecordType::A) => (&host, &host_sig),
                ("l.parent.test", RecordType::A) => (&apex, &apex_sig),
                _ => return m,
            };
        m.answers.extend(records.iter().cloned());
        m.answers.push(signature.clone());
        m
    });
    (SocketAddr::new(IpAddr::V4(root_ip), port), anchor)
}

#[test]
/// The child key is trusted only through the DS fetched from the parent, and only then does the
/// answer get AD; without the DS the child zone drops to Insecure and AD is not set.
fn a_signed_answer_zone_cut_validates_through_the_fetched_ds() {
    const PORT: u16 = 5415;
    let (root, anchor) = spawn_signed_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 54),
        Ipv4Addr::new(127, 0, 0, 55),
        PORT,
        73,
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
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
/// The parent's signature is valid but the DS points at another key. The child's DNSKEY cannot
/// be trusted: Bogus, never Insecure with the answer passed on.
fn a_signed_answer_zone_cut_with_a_mismatched_ds_is_bogus() {
    const PORT: u16 = 5416;
    let (root, anchor) = spawn_signed_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 56),
        Ipv4Addr::new(127, 0, 0, 57),
        PORT,
        74,
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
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
/// Asked for the child's apex, the shared server answers from the child at once, so no NS
/// query reveals the cut. The answer's signer names the child; its DS from the parent and its
/// DNSKEY then validate the answer. Validating with the parent's keys instead was Bogus.
fn a_signed_answer_at_a_hidden_child_apex_validates_through_its_ds() {
    for (port, ip, child_ds_seed, secure) in [
        (5426, Ipv4Addr::new(127, 0, 0, 76), 73, true),
        (5427, Ipv4Addr::new(127, 0, 0, 78), 74, false),
    ] {
        let (root, anchor) = spawn_signed_cohosted_zones(
            Ipv4Addr::new(127, 0, 0, ip.octets()[3] - 1),
            ip,
            port,
            child_ds_seed,
        );
        let rec = Recursor::new(vec![root], Duration::from_secs(3))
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

/// Root, `test`, and `sub.test`, each signed. With `wrong_sub_ds`, the DS for `sub.test` names
/// another key. Also returns how many queries the root got and how many final
/// `host.sub.test` queries the leaf got.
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

/// Resolves `host.test`, so `test` is a cached delegation with validated keys.
fn warmed_recursor(root: SocketAddr, port: u16, anchor: onetdns_dnssec::Ds) -> Recursor {
    let rec = Recursor::new(vec![root], Duration::from_secs(2))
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
/// The child is validated from the cached keys of the zone the walk started at; walking from the
/// root instead would ask the child again.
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

#[cfg(unix)]
#[test]
fn reactor_lane_validates_the_child_of_a_validated_cached_start() {
    use crate::reactor::{Completion, Reactor, ReactorConfig, SubmitOutcome};
    use std::sync::atomic::Ordering;
    let ips = ["127.0.0.116", "127.0.0.117", "127.0.0.118"];
    let (root, anchor, root_queries, _) = spawn_three_level_signed_hierarchy(5432, ips, false);
    let rec = warmed_recursor(root, 5432, anchor);
    let root_before = root_queries.load(Ordering::SeqCst);

    let mut lane = Reactor::new(ReactorConfig::default());
    let qname = Name::from_str("host.sub.test").unwrap();
    assert!(matches!(
        lane.submit(&rec, qname, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    match crate::testing::drive_lane(&mut lane, &rec) {
        Some(Completion::Answer(_, msg)) => {
            assert_eq!(msg.header.rcode, ResponseCode::NoError.0);
            assert!(msg.header.authentic_data, "레인이 검증한 답은 AD=1");
        }
        Some(Completion::Retry(_)) => panic!("레인이 검증하지 않고 동기 경로로 넘겼다"),
        Some(Completion::Fail(..)) => panic!("해석 자체가 실패했다"),
        None => panic!("완료 통지가 없다"),
    }
    assert_eq!(
        root_queries.load(Ordering::SeqCst),
        root_before,
        "루트부터 다시 걸으면 안 됨"
    );
}

/// `test`, signed below a signed root. The `test` server holds the answer for `host.test` until
/// it is asked for the zone's DNSKEY, a second at most; the flag says whether the keys were
/// asked before the answer went out.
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
    Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(port)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor])
}

#[test]
/// Entering a signed zone asks for its keys alongside the query, so validating the answer does
/// not wait another round trip for them.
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

#[cfg(unix)]
#[test]
fn reactor_lane_asks_a_signed_zone_for_its_keys_alongside_the_query() {
    use crate::reactor::{Completion, Reactor, ReactorConfig, SubmitOutcome};
    use std::sync::atomic::Ordering;
    let (root, anchor, keys_first) =
        spawn_signed_zone_holding_its_answer(5434, ["127.0.0.121", "127.0.0.122"]);
    let rec = validating_recursor(root, 5434, anchor);

    let mut lane = Reactor::new(ReactorConfig::default());
    let qname = Name::from_str("host.test").unwrap();
    assert!(matches!(
        lane.submit(&rec, qname, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    match crate::testing::drive_lane(&mut lane, &rec) {
        Some(Completion::Answer(_, msg)) => {
            assert_eq!(msg.header.rcode, ResponseCode::NoError.0);
            assert!(msg.header.authentic_data, "레인이 검증한 답은 AD=1");
        }
        Some(Completion::Retry(_)) => panic!("레인이 검증하지 않고 동기 경로로 넘겼다"),
        Some(Completion::Fail(..)) => panic!("해석 자체가 실패했다"),
        None => panic!("완료 통지가 없다"),
    }
    assert!(
        keys_first.load(Ordering::SeqCst),
        "답이 나가기 전에 영역 키를 물어야 함"
    );
}

#[test]
/// The root answers address queries but not DNSKEY queries. With no proof of being unsigned the
/// answer is still SERVFAIL, but the code must be EDE 22 and the bogus metric must not count
/// it; EDE 6 would send operators to check sound signatures.
fn unfetchable_keys_are_reported_as_an_unreachable_authority() {
    const PORT: u16 = 5424;
    let root = spawn_server("127.0.0.93", PORT, |req| {
        if req.questions.first().unwrap().qtype == RecordType::DNSKEY {
            // Mimics a silent server by answering with an ID this server discards.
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

    let before = test_thread_validation_bogus_total();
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
        test_thread_validation_bogus_total(),
        before,
        "키를 받지 못한 것을 검증 실패로 셌습니다"
    );
}
