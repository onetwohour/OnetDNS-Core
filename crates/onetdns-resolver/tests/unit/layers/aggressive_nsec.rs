use super::*;

use std::sync::atomic::AtomicU32;
use std::time::{Duration, Instant};

use onetdns_core::test_alloc::{kept, kept_blocks};
use onetdns_core::FilterVerdict;
use onetdns_proto::{DnsClass, Edns, Name, RData};

use super::proof::Proof;
use crate::cache::ENTRY_ALLOWANCE;
use crate::layers::testing::*;
use crate::outcome::ResolveOutcome;

fn zone_key(zone: &str) -> Vec<u8> {
    let mut key = [0u8; 257];
    name_class_key(&Name::from_str(zone).unwrap(), DnsClass::IN, &mut key)
        .unwrap()
        .to_vec()
}

fn denial(zone: &str) -> Message {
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
}

fn holding(bytes: usize) -> AggressiveNsecLayer {
    let mut layer = AggressiveNsecLayer::new(1 << 12, 0, 86_400);
    assert!(bytes <= layer.bytes);
    layer.bytes = bytes;
    layer.store = Mutex::new(NsecStore::within(bytes));
    layer
}

fn bytes_of(responses: &[Message]) -> usize {
    let layer = AggressiveNsecLayer::new(1 << 12, 0, 86_400);
    responses.iter().for_each(|response| layer.learn(response));
    held(&layer)
}

fn held(layer: &AggressiveNsecLayer) -> usize {
    let store = layer.store.lock_recover();
    let zones = store.order.iter().map(|(name, counted)| {
        let zone = layer.zones.get(name).expect("순서에 있는 영역이 없습니다");
        assert_eq!(*counted, zone_bytes(name, zone.entry.held()));
        *counted
    });
    assert_eq!(store.held, zones.sum::<usize>());
    assert_eq!(layer.zones.len(), store.order.len());
    store.held
}

fn knows(layer: &AggressiveNsecLayer, zone: &str) -> bool {
    layer.zones.get(&zone_key(zone)).is_some()
}

fn stored(layer: &AggressiveNsecLayer, zone: &str) -> usize {
    let zone = layer.zones.get(&zone_key(zone)).unwrap();
    zone.entry.stored().count()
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
    let layer = recursing(inner.clone(), AggressiveNsecLayer::new(16, 0, 86_400));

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
fn aggressive_nsec_skips_unvalidated() {
    let inner = Arc::new(NsecNx {
        ad: false,
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), AggressiveNsecLayer::new(16, 0, 86_400));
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
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(16, 0, 86_400));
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
    layer.learn(&response);

    let synthesized = layer
        .answer(&query("b2.example.com", RecordType::A))
        .expect("검증된 NSEC 합성");
    assert!(
        synthesized.authorities.iter().all(|record| record.ttl <= 2),
        "부정 증명은 SOA MINIMUM을 넘기면 안 됨: {:?}",
        synthesized.authorities
    );
}

#[test]
fn aggressive_nsec_honors_configured_negative_ttl_bounds() {
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(16, 5, 5));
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
    layer.learn(&response);

    let synthesized = layer
        .answer(&query("b2.example.com", RecordType::A))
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
fn aggressive_nsec_learns_proof_from_cname_to_nodata() {
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(16, 0, 7));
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

    layer.learn(&response);

    let synthesized = layer
        .answer(&query("target.example.com", RecordType::A))
        .expect("CNAME terminal의 검증된 NODATA proof 재사용");
    assert_eq!(synthesized.header.rcode, ResponseCode::NoError.0);
    assert!(synthesized.answers.is_empty());
    assert!(synthesized.authorities.iter().all(|record| record.ttl <= 7));
}

#[test]
fn aggressive_nsec_dnssec_cap_overrides_configured_minimum() {
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(16, 120, 120));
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
    layer.learn(&response);

    let synthesized = layer
        .answer(&query("b2.example.com", RecordType::A))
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
        let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(16, 0, 86_400));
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
        layer.learn(&response);
        assert_eq!(
            layer.zones.len(),
            0,
            "{case}이 있는 부정 응답을 저장했습니다"
        );
    }
}

#[test]
fn aggressive_nsec_never_caches_zero_ttl_proof_records() {
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(16, 0, 86_400));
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

    layer.learn(&response);
    assert_eq!((held(&layer), layer.zones.len()), (0, 0));
}

#[test]
fn the_store_holds_its_bytes_exactly_and_evicts_whole_zones() {
    let zones = [denial("first.test"), denial("second.test")];
    let both = bytes_of(&zones);
    for (bytes, kept) in [(both, both), (both - 1, bytes_of(&zones[1..]))] {
        let layer = holding(bytes);
        zones.iter().for_each(|zone| layer.learn(zone));
        assert_eq!(held(&layer), kept);
        assert_eq!(knows(&layer, "first.test"), kept == both);
        assert_eq!(stored(&layer, "second.test"), 6);
    }
}

#[test]
fn the_store_counts_the_most_that_its_zones_hold() {
    fn nsec3(index: u32) -> Message {
        let (zone, name) = ("three.test", format!("x{index}.three.test"));
        let owned = nsec3_nodata_record(&name, zone, &[7; 200]);
        let denial = vec![soa_record(zone), owned];
        denied_by_nsec3(&name, RecordType::AAAA, ResponseCode::NoError, denial)
    }
    fn nsec(index: u32) -> Message {
        let (zone, name) = ("one.test", format!("x{index:04}"));
        let owner = nsec_record(&format!("{name}.{zone}"), &format!("{name}z.{zone}"), &[1]);
        let mut message = denial(zone);
        message.questions[0].name = Name::from_str(&format!("{name}a.{zone}")).unwrap();
        message.authorities.extend(with_rrsigs(vec![owner]));
        message
    }
    let zones = || ReadMostly::<NsecZone>::new(1 << 15);
    let loaded = || {
        let zones = zones();
        assert_eq!(zones.len(), 0);
        zones
    };
    let slots_of_threads = kept(loaded) - kept(zones);
    let kinds: [(&str, fn(u32) -> Message); 3] = [
        ("영역", |index| denial(&format!("zone{index}.test"))),
        ("NSEC", nsec),
        ("NSEC3", nsec3),
    ];
    for (kind, message) in kinds {
        for messages in [1, 2_000] {
            let mut counted = 0;
            let really = kept(|| {
                let layer = AggressiveNsecLayer::new(1 << 15, 0, 86_400);
                (0..messages).for_each(|index| layer.learn(&message(index)));
                counted = layer.zones.capacity_bytes() + layer.store.lock_recover().held;
                assert!(held(&layer) >= messages as usize * 400);
                layer
            }) - slots_of_threads;
            assert!(counted >= really, "{kind} {messages}: {counted} < {really}");
        }
    }
}

#[test]
fn a_store_follows_what_its_claim_leaves() {
    use onetdns_core::memory::{Budget, Leftover, Share};
    let zones: Vec<Message> = (0..60)
        .map(|n| denial(&format!("zone{n:02}.test")))
        .collect();
    let one = bytes_of(&zones[..1]);
    let budget = Arc::new(Budget::firm(40 * one));
    let mut layer = holding(40 * one);
    layer.claim = Leftover::of(budget.clone()).claim(40 * one);
    zones[..40].iter().for_each(|zone| layer.learn(zone));
    assert_eq!(held(&layer), 40 * one);

    let settings = Share::new(budget);
    assert!(settings.resize(0, 30 * one));
    let mut after = Vec::new();
    for zone in &zones[40..43] {
        layer.learn(zone);
        after.push(held(&layer) / one);
    }
    assert_eq!(
        after,
        [24, 10, 10],
        "줄어든 몫은 다음 저장들에 나누어 돌려줘야 합니다"
    );
}

#[test]
fn a_zone_counts_what_it_holds() {
    let nsec3 = |salt: &[u8]| {
        let denied = "x.three.test";
        let owned = nsec3_nodata_record(denied, "three.test", salt);
        let denial = vec![soa_record("three.test"), owned];
        denied_by_nsec3(denied, RecordType::AAAA, ResponseCode::NoError, denial)
    };
    let now = Uptime::now();
    let zone = |denial: Message| {
        let mut zone = NsecZoneEntry::default();
        let mut records = denial.authorities;
        for record in &mut records {
            record.name = Name::from_str(&record.name.to_string()).unwrap();
        }
        for proof in signed_proofs(records, now).unwrap() {
            zone.put(proof, now);
        }
        zone
    };
    let denials: [&dyn Fn() -> Message; 3] =
        [&|| denial("one.test"), &|| nsec3(&[]), &|| nsec3(&[7; 200])];
    for denial in denials {
        assert_eq!(zone(denial()).held(), kept_blocks(|| zone(denial())));
    }
}

#[test]
fn an_empty_store_leaves_the_rest_of_its_allowance_to_zones() {
    for cap in [1, 256, 1 << 14] {
        let layer = AggressiveNsecLayer::new(cap, 0, 86_400);
        let whole = layer.bytes + layer.zones.capacity_bytes();
        assert_eq!(whole, cap * ENTRY_ALLOWANCE);
    }
}

#[test]
fn nothing_is_learned_once_the_settings_take_all_the_memory() {
    if !onetdns_core::test_process::in_child() {
        return onetdns_core::test_process::run_alone(
            "layers::aggressive_nsec::tests::nothing_is_learned_once_the_settings_take_all_the_memory",
        );
    }
    let layer = AggressiveNsecLayer::new(1 << 12, 0, 86_400);
    let learn = || {
        layer.learn(&denial("zone.test"));
        knows(&layer, "zone.test")
    };
    assert!(learn());
    let _taken = onetdns_core::test_process::settings_that_take_all_the_memory();
    assert!(!learn());
}

#[test]
fn a_zone_drops_its_expired_proofs_before_other_zones_are_evicted() {
    let mut layer = holding(1 << 20);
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
    layer.learn(&response("m.a.test", "a.test", "a.a.test", "z.a.test"));
    layer.learn(&response("m.b.test", "b.test", "a.b.test", "z.b.test"));

    let key = zone_key("b.test");
    let mut entry = layer.zones.get(key.as_slice()).unwrap().entry.clone();
    let past = onetdns_core::test_time::ago(Duration::from_secs(1));
    let nsec3 = nsec3_nodata_record("x.b.test", "b.test", &[]);
    let signature = rrsig_record(&nsec3);
    entry.put(
        Arc::new(Proof::new(vec![(nsec3, past)], vec![(signature, past)]).unwrap()),
        Uptime::now(),
    );
    let key: Arc<[u8]> = key.into();
    let counted = zone_bytes(&key, entry.held());
    {
        let mut store = layer.store.lock_recover();
        store.held += counted - store.order.peek(&key).unwrap();
        store.order.put(key.clone(), counted);
    }
    let used = AtomicBool::new(false);
    layer.zones.insert(key, Arc::new(NsecZone { entry, used }));

    let before = stored(&layer, "b.test");
    layer.learn(&response("m.b.test", "b.test", "a.b.test", "z.b.test"));
    assert_eq!(
        stored(&layer, "b.test"),
        before,
        "자리가 남아 있는데 만료된 증명을 찾느라 영역을 훑었습니다"
    );
    layer.bytes = held(&layer);

    layer.learn(&response("zz.b.test", "b.test", "z.b.test", "b.test"));
    assert_eq!(stored(&layer, "b.test"), 8);
    assert!(
        knows(&layer, "a.test"),
        "만료된 증명이 상한을 차지해서 살아 있는 다른 영역을 밀어내면 안 됩니다"
    );
    assert!(held(&layer) <= layer.bytes);
}

#[test]
fn a_zone_that_outgrows_the_store_gives_up_the_proofs_that_expire_first() {
    for length in [7, 23, 39, 55] {
        let zone = &"z".repeat(length);
        let response = |span: u32| {
            let mut message = answer_message(
                1,
                Name::from_str(&format!("x{span}a.{zone}")).unwrap(),
                RecordType::A,
                vec![],
            );
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            let mut records = vec![
                soa_record(zone),
                nsec_record(zone, &format!("a.{zone}"), &[6, 47]),
                nsec_record(
                    &format!("x{span}.{zone}"),
                    &format!("x{span}z.{zone}"),
                    &[1, 47],
                ),
            ];
            for record in &mut records {
                record.ttl = 1_000 + span;
            }
            message.authorities = with_rrsigs(records);
            message
        };
        let two = bytes_of(&[response(0), response(1)]);
        let layer = holding(two);
        for span in 0..10 {
            layer.learn(&response(span));
        }

        let synthesized = |span: u32| {
            layer
                .answer(&query(&format!("x{span}a.{zone}"), RecordType::A))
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
        assert_eq!((held(&layer), stored(&layer, zone)), (two, 8));
    }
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

    let room = |proofs: &[&Record]| {
        let mut entry = NsecZoneEntry::default();
        for record in proofs {
            entry.put(signed((*record).clone(), 50), now);
        }
        entry.held()
    };
    entry.trim_to(room(&[&soa, &nsec, &nsec3]));
    assert_eq!(
        kept(&entry),
        [&soa, &nsec, &nsec3].map(|record| record.name.clone()),
        "NSEC 과 NSEC3 를 가리지 않고 가장 먼저 만료하는 증명부터 내보내야 합니다"
    );
    entry.trim_to(room(&[&soa, &nsec3]));
    assert_eq!(
        kept(&entry),
        [&soa, &nsec3].map(|record| record.name.clone())
    );
    entry.trim_to(0);
    assert_eq!(kept(&entry), [soa.name], "SOA 는 줄이지 않고 남겨야 합니다");
}

#[test]
fn a_zone_too_large_for_the_store_leaves_it_and_the_others_stay() {
    let zones = [denial("other.test"), denial("large.test")];
    let layer = holding(bytes_of(&zones));
    zones.iter().for_each(|zone| layer.learn(zone));
    let mut large = denial("large.test");
    let signature = rrsig_record(&soa_record("large.test"));
    let signatures = layer.bytes / signature.footprint();
    large
        .authorities
        .extend(std::iter::repeat_n(signature, signatures));
    layer.learn(&large);
    assert!(
        !knows(&layer, "large.test"),
        "SOA 만으로 저장소보다 큰 영역은 저장하지 않아야 합니다"
    );
    assert_eq!(held(&layer), bytes_of(&zones[..1]));
}

#[test]
fn concurrent_writes_to_one_zone_lose_no_proof() {
    let layer = recursing(
        Mock::new(1, 0),
        AggressiveNsecLayer::new(1 << 16, 0, 86_400),
    );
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
            scope.spawn(move || writes.iter().for_each(|write| layer.learn(write)));
        }
    });

    assert_eq!(
        stored(&layer, "example"),
        4 + 2 * threads * spans,
        "동시에 쓴 증명 가운데 사라진 것이 있습니다"
    );
    held(&layer);
}

#[test]
fn a_used_zone_keeps_its_place_when_it_is_updated() {
    let three = 3 * bytes_of(&[denial("a.test")]);
    let layer = holding(three);
    let mark_used = |zone: &str| {
        layer
            .zones
            .with(zone_key(zone).as_slice(), |zone| {
                zone.used.store(true, Ordering::Relaxed)
            })
            .unwrap();
    };

    for zone in ["a.test", "b.test", "c.test"] {
        layer.learn(&denial(zone));
    }
    mark_used("a.test");
    layer.learn(&denial("d.test"));
    assert!(!knows(&layer, "b.test"));

    layer.learn(&denial("a.test"));
    for zone in ["e.test", "f.test", "g.test"] {
        layer.learn(&denial(zone));
    }
    assert!(
        knows(&layer, "a.test"),
        "쓰이다가 갱신된 영역이 한 번도 쓰이지 않은 영역보다 먼저 밀려나면 안 됩니다"
    );
    assert_eq!(held(&layer), three);
}

#[test]
fn heavy_zones_seen_once_do_not_push_out_a_zone_used_before() {
    let heavy = |n: usize| {
        let mut message = denial(&format!("zone{n:02}.test"));
        for record in &mut message.authorities {
            if let RData::Unknown(46, signature) = &mut record.rdata {
                signature.resize(4_096, 0);
            }
        }
        message
    };
    let layer = holding(20 * bytes_of(&[heavy(0)]));
    layer.learn(&heavy(0));
    layer
        .zones
        .with(&zone_key("zone00.test"), |zone| {
            zone.used.store(true, Ordering::Relaxed)
        })
        .unwrap();
    for n in 1..80 {
        layer.learn(&heavy(n));
        assert!(knows(&layer, "zone00.test"), "{n}");
    }
}

#[test]
fn aggressive_nsec_selects_proof_from_large_zone_cache() {
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(64, 0, 86_400));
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
    layer.learn(&response);

    assert_eq!(stored(&layer, "example.com"), 18);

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
        .answer(&request)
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
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(4096, 0, 86_400));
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
    layer.learn(&response);
    let request = query("b2.example.com", RecordType::A);
    assert!(layer.answer(&request).is_some());

    const CALLS: u32 = 1000;
    let started = Instant::now();
    for _ in 0..CALLS {
        std::hint::black_box(layer.answer(std::hint::black_box(&request)));
    }
    let elapsed = started.elapsed();
    println!(
        "aggressive-nsec-2006-cached-records: {:.1} us/call ({CALLS} calls in {elapsed:?})",
        elapsed.as_secs_f64() * 1_000_000.0 / f64::from(CALLS)
    );
}

#[test]
fn aggressive_nsec_replaces_changed_rrset_atomically() {
    let layer = recursing(Mock::new(1, 0), AggressiveNsecLayer::new(16, 0, 86_400));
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

    layer.learn(&response("c.example.com"));
    layer.learn(&response("d.example.com"));

    let zone = layer.zones.get(&zone_key("example.com")).unwrap();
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
    assert_eq!(stored(&layer, "example.com"), 6);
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

fn denied_by_nsec3(
    qname: &str,
    qtype: RecordType,
    rcode: ResponseCode,
    denial: Vec<Record>,
) -> Message {
    let mut resp = answer_message(1, Name::from_str(qname).unwrap(), qtype, vec![]);
    resp.header.rcode = rcode.0;
    resp.header.authentic_data = true;
    resp.authorities = with_rrsigs(denial);
    resp
}

fn synthesized_from(resp: Message, records: usize) -> Message {
    let (question, rcode) = (resp.questions[0].clone(), resp.header.rcode);
    let inner = Arc::new(Fixed {
        resp,
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), AggressiveNsecLayer::new(64, 0, 86_400));
    let mut asked = query(&question.name.to_ascii_lower(), question.qtype);
    let first = layer.resolve(&asked).unwrap();
    assert_eq!(first.header.rcode, rcode);
    let calls = || inner.calls.load(Ordering::SeqCst);
    assert_eq!(calls(), 1, "첫 질의는 업스트림에 물어야 합니다");
    assert_eq!(stored(&layer, "example"), records);

    let edns = Edns {
        dnssec_ok: true,
        ..Default::default()
    };
    asked.additionals.push(edns.try_to_record().unwrap());
    let synthesized = layer.resolve(&asked).unwrap();
    assert_eq!(calls(), 1, "캐시한 NSEC3 로 답하지 않았습니다");
    assert_eq!(synthesized.header.rcode, rcode);
    assert!(synthesized.header.authentic_data);
    for proof in [RecordType::NSEC3, RecordType::RRSIG] {
        let mut authorities = synthesized.authorities.iter();
        assert!(
            authorities.any(|record| record.rtype == proof),
            "합성한 응답에 {proof:?} 이 없습니다"
        );
    }
    synthesized
}

#[test]
fn aggressive_nsec3_synthesizes_nodata_from_cache() {
    let denial = vec![
        soa_record("example"),
        nsec3_nodata_record("x.example", "example", &[]),
    ];
    let resp = denied_by_nsec3("x.example", RecordType::AAAA, ResponseCode::NoError, denial);
    synthesized_from(resp, 4);
}

#[test]
fn aggressive_nsec3_rollover_discards_previous_parameters() {
    let layer = AggressiveNsecLayer::new(16, 0, 86_400);
    for salt in [&[][..], &[1]] {
        let denial = vec![
            soa_record("example"),
            nsec3_nodata_record("x.example", "example", salt),
        ];
        layer.learn(&denied_by_nsec3(
            "x.example",
            RecordType::AAAA,
            ResponseCode::NoError,
            denial,
        ));
    }

    {
        let zone = layer.zones.get(&zone_key("example")).unwrap();
        let nsec3: Vec<onetdns_dnssec::Nsec3> = zone
            .entry
            .stored()
            .filter_map(onetdns_dnssec::Nsec3::from_record)
            .collect();
        assert_eq!(nsec3.len(), 1);
        assert_eq!(nsec3[0].salt, vec![1]);
        assert_eq!(stored(&layer, "example"), 4);
    }

    let synthesized = layer
        .answer(&query("x.example", RecordType::AAAA))
        .expect("새 매개변수의 NSEC3 로 답하지 못했습니다");
    assert_eq!(synthesized.header.rcode, ResponseCode::NoError.0);
}

#[test]
fn aggressive_nsec3_synthesizes_nxdomain_from_cache() {
    fn nsec3(owner_hash: &[u8], next: [u8; 20]) -> Record {
        let hash = onetdns_core::to_base32hex(owner_hash);
        let owner = Name::from_str(&format!("{hash}.example")).unwrap();
        let mut rd = vec![1, 0, 0, 0, 0, 20];
        rd.extend_from_slice(&next);
        Record::new(owner, 3600, RData::Unknown(RecordType::NSEC3.0, rd))
    }

    let h_ce = onetdns_dnssec::nsec3_hash(&Name::from_str("example").unwrap(), b"", 0);
    let ce = nsec3(&h_ce, [0xff; 20]);
    let wide = nsec3(&[0u8; 20], [0xff; 20]);
    let mut denial = vec![soa_record("example"), ce, wide];
    for index in 1..=6 {
        denial.push(nsec3(&[index; 20], [index + 1; 20]));
    }

    let resp = denied_by_nsec3("nx.example", RecordType::A, ResponseCode::NXDomain, denial);
    let synthesized = synthesized_from(resp, 18);
    assert!(
        synthesized.authorities.len() <= 6,
        "관련 없는 NSEC3 까지 합성한 응답에 담았습니다: {}",
        synthesized.authorities.len()
    );
}

#[test]
fn a_denial_with_a_nameserver_rule_is_passed_up_stripped_and_not_stored() {
    let inner = Arc::new(NsecNx {
        ad: true,
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), AggressiveNsecLayer::new(16, 0, 86_400));
    let ruled = |request: &Message| {
        ResolveOutcome::NsRule(inner.resolve(request).unwrap(), FilterVerdict::Drop)
    };

    let first = layer.resolve_with(&query("b.example.com", RecordType::A), ruled);
    assert!(
        matches!(&first, ResolveOutcome::NsRule(m, FilterVerdict::Drop)
            if m.authorities.iter().all(|r| r.rtype == RecordType::SOA)),
        "DO 없이 물은 클라이언트에게는 규칙이 붙은 답에서도 DNSSEC 레코드를 걷어 내야 합니다"
    );
    layer.resolve_with(&query("b2.example.com", RecordType::A), ruled);
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        2,
        "규칙과 함께 온 증명으로 다른 이름에 답하면 안 됩니다"
    );
}
