use super::proof::Proof;
use super::*;
use crate::resolver::layers::test_support::*;
use std::sync::atomic::AtomicU32;
use std::time::{Duration, Instant};

use onetdns_core::FilterVerdict;
use onetdns_proto::{DnsClass, Name};

fn zone_key(zone: &str) -> Vec<u8> {
    let mut key = [0u8; 257];
    name_class_key(&Name::from_str(zone).unwrap(), DnsClass::IN, &mut key)
        .unwrap()
        .to_vec()
}

fn nsec3_nodata_record(name: &str, zone: &str, salt: &[u8]) -> Record {
    let qname = Name::from_str(name).unwrap();
    let hash = onetdns_dnssec::nsec3_hash(&qname, salt, 0);
    let owner = Name::from_str(&format!("{}.{}", onetdns_core::to_base32hex(&hash), zone)).unwrap();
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
        let mut message = answer_message(1, Name::from_str(qname).unwrap(), RecordType::A, vec![]);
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
    let past = Uptime::now().checked_sub(Duration::from_secs(1)).unwrap();
    let nsec3 = nsec3_nodata_record("x.b.test", "b.test", &[]);
    let signature = rrsig_record(&nsec3);
    entry.put(
        Arc::new(Proof::new(vec![(nsec3, past)], vec![(signature, past)]).unwrap()),
        Uptime::now(),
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
fn a_zone_that_outgrows_the_store_gives_up_the_proofs_that_expire_first() {
    // Room for the SOA, the apex NSEC, and two more NSEC, each with its signature.
    let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 8, 0, 86_400);
    let response = |span: u32| {
        let mut message = answer_message(
            1,
            Name::from_str(&format!("x{span}a.example")).unwrap(),
            RecordType::A,
            vec![],
        );
        message.header.rcode = ResponseCode::NXDomain.0;
        message.header.authentic_data = true;
        let mut records = vec![
            soa_record("example"),
            nsec_record("example", "a.example", &[6, 47]),
            nsec_record(
                &format!("x{span}.example"),
                &format!("x{span}z.example"),
                &[1, 47],
            ),
        ];
        // Each response lives a second longer than the one before.
        for record in &mut records {
            record.ttl = 1_000 + span;
        }
        message.authorities = with_rrsigs(records);
        message
    };
    for span in 0..10 {
        layer.maybe_cache(&response(span));
    }

    let synthesized = |span: u32| {
        layer
            .try_synthesize(&query(&format!("x{span}a.example"), RecordType::A))
            .is_some()
    };
    assert!(
        synthesized(9) && synthesized(8),
        "상한을 넘긴 영역도 가장 늦게 만료하는 증명으로는 계속 합성해야 합니다"
    );
    assert!(
        !synthesized(0),
        "가장 먼저 만료하는 증명부터 내보내야 합니다"
    );
    assert_eq!(layer.store.lock_recover().records, 8);
}

#[test]
fn a_trimmed_zone_gives_up_the_next_expiring_proof_of_either_kind_and_keeps_its_soa() {
    let now = Uptime::now();
    let signed = |record: Record, secs: u64| {
        let expiry = now + Duration::from_secs(secs);
        let signature = rrsig_record(&record);
        Arc::new(Proof::new(vec![(record, expiry)], vec![(signature, expiry)]).unwrap())
    };
    let soa = soa_record("example");
    let nsec = nsec_record("c.example", "d.example", &[1, 47]);
    let nsec3 = nsec3_nodata_record("y.example", "example", &[]);
    let mut entry = NsecZoneEntry::default();
    entry.put(signed(soa.clone(), 50), now);
    entry.put(
        signed(nsec_record("a.example", "b.example", &[1, 47]), 10),
        now,
    );
    entry.put(
        signed(nsec3_nodata_record("x.example", "example", &[]), 20),
        now,
    );
    entry.put(signed(nsec.clone(), 30), now);
    entry.put(signed(nsec3.clone(), 40), now);
    let kept = |entry: &NsecZoneEntry| -> Vec<Name> {
        entry
            .stored()
            .filter(|record| record.rtype != RecordType::RRSIG)
            .map(|record| record.name.clone())
            .collect()
    };

    entry.trim_to(6);
    assert_eq!(
        kept(&entry),
        [&soa, &nsec, &nsec3].map(|record| record.name.clone()),
        "NSEC 과 NSEC3 를 가리지 않고 가장 먼저 만료하는 증명부터 내보내야 합니다"
    );
    entry.trim_to(4);
    assert_eq!(
        kept(&entry),
        [&soa, &nsec3].map(|record| record.name.clone())
    );
    entry.trim_to(0);
    assert_eq!(kept(&entry), [soa.name], "SOA 는 줄이지 않고 남겨야 합니다");
}

#[test]
fn a_response_with_more_proof_records_than_the_store_holds_is_not_stored() {
    let layer = AggressiveNsecLayer::new(Mock::new(1, 0), 7, 0, 86_400);
    let mut response = answer_message(
        1,
        Name::from_str("b.example.com").unwrap(),
        RecordType::A,
        vec![],
    );
    response.header.rcode = ResponseCode::NXDomain.0;
    response.header.authentic_data = true;
    response.authorities = with_rrsigs(vec![
        soa_record("example.com"),
        nsec_record("example.com", "a.example.com", &[6, 47]),
        nsec_record("a.example.com", "c.example.com", &[1, 47]),
        nsec_record("x.example.com", "y.example.com", &[1, 47]),
    ]);
    layer.maybe_cache(&response);
    assert!(
        layer
            .zones
            .get(zone_key("example.com").as_slice())
            .is_none(),
        "저장소 전체보다 많은 증명 레코드를 실은 응답은 저장하지 않아야 합니다"
    );
    assert_eq!(layer.store.lock_recover().records, 0);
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

/// `NsecNx`'s denial, handed up with the rule of a name server met on the way.
struct RuledNsecNx(NsecNx);

impl Resolver for RuledNsecNx {
    fn resolve(&self, _req: &Message) -> Option<Message> {
        None
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        ResolveOutcome::NsRule(self.0.resolve(req).unwrap(), FilterVerdict::Drop)
    }
}

#[test]
/// Proofs that came with a name server rule would answer other names without the rule.
fn a_denial_with_a_nameserver_rule_is_passed_up_stripped_and_not_stored() {
    let inner = Arc::new(RuledNsecNx(NsecNx {
        ad: true,
        calls: AtomicU32::new(0),
    }));
    let layer = AggressiveNsecLayer::new(inner.clone(), 16, 0, 86_400);

    let first = layer.resolve_outcome(&query("b.example.com", RecordType::A));
    assert!(
        matches!(&first, ResolveOutcome::NsRule(m, FilterVerdict::Drop)
            if m.authorities.iter().all(|r| r.rtype == RecordType::SOA)),
        "DO 없이 물은 클라이언트에게는 규칙이 붙은 답에서도 DNSSEC 레코드를 걷어 내야 합니다"
    );
    layer.resolve_outcome(&query("b2.example.com", RecordType::A));
    assert_eq!(
        inner.0.calls.load(Ordering::SeqCst),
        2,
        "규칙과 함께 온 증명으로 다른 이름에 답하면 안 됩니다"
    );
}
